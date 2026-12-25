/**
 * MeowHarness Single Mandatory Governance Dispatch Spine & Parallel Read Batching with Write Barrier.
 */

import { ToolArgumentValidator } from "@meowai/core";

import {
  ApprovalRequiredError,
  BudgetExceededError,
  CircuitOpenError,
  HookBlockedError,
  LoopDetectedError,
  PolicyDeniedError,
  ReceiptVerificationError,
  TerminalBusinessError,
  ToolResultEnvelope,
} from "../domain/errors.js";
import {
  PermissionTier,
  type Principal,
  type ToolCall,
  type ToolResult,
  createToolResult,
} from "../domain/models.js";
import type { ExecutionSurface, ToolProtocol } from "../domain/protocols.js";
import type { ContextCompactionEngine } from "../vehicles/context/compaction.js";
import type { FidesGuard } from "../vehicles/governance/fides-and-pii.js";
import {
  type HookEngine,
  HookEvent,
  type PlanModeController,
  escapeHookContext,
} from "../vehicles/governance/hooks-and-plan.js";
import type {
  GovernancePolicyEngine,
  SignedReceipt,
} from "../vehicles/governance/policy-and-receipts.js";
import {
  type OTelGenAIRecorder,
  createGenAISpan,
  parseOrMintTraceparent,
  sanitizeMetricLabel,
} from "../vehicles/observability/otel.js";
import type {
  DoomLoopDetector,
  ToolCircuitBreaker,
} from "../vehicles/resilience/budget-and-gateway.js";

export interface GovernedDispatchHost {
  readonly tool_map: Record<string, ToolProtocol>;
  readonly circuit_breaker: ToolCircuitBreaker;
  readonly policy: GovernancePolicyEngine;
  readonly plan_mode: PlanModeController;
  readonly hooks: HookEngine;
  readonly compaction: ContextCompactionEngine;
  readonly fides: FidesGuard;
  readonly doom_loop: DoomLoopDetector;
  readonly otel: OTelGenAIRecorder;
}

export interface GovernedToolDispatchOptions {
  receipts?: readonly [SignedReceipt, SignedReceipt] | null;
  humanResponseOverride?: string | null;
  runFides?: FidesGuard | null;
  runDoomLoop?: DoomLoopDetector | null;
  softWarnings?: string[] | null;
  traceId?: string | null;
}

/**
 * SINGLE MANDATORY SPINE: Tool, PTC, Subagent, Skill & Browser ALL pass through here.
 */
export async function dispatchGovernedTool(
  host: GovernedDispatchHost,
  call: ToolCall,
  tool: ToolProtocol,
  principal: Principal,
  surface: ExecutionSurface = "tool",
  idempotencyKey: string | null = null,
  options: GovernedToolDispatchOptions = {},
): Promise<ToolResult> {
  const fidesGuard = options.runFides ?? host.fides;
  const doomGuard = options.runDoomLoop ?? host.doom_loop;
  host.circuit_breaker.assertClosed(tool.spec.name);

  // Wave C-06: 4th HITL decision `respond` — human directly answers and SKIPS risky tool execution!
  if (options.humanResponseOverride !== undefined && options.humanResponseOverride !== null) {
    const cleanedReply = options.humanResponseOverride.trim();
    if (!cleanedReply) {
      throw new PolicyDeniedError(
        "Decision 'respond' requires non-empty human_response_override.",
        { ruleId: "HUMAN_RESPONSE_REQUIRED" },
      );
    }
    return createToolResult({
      call_id: call.call_id,
      tool_name: tool.spec.name,
      envelope: ToolResultEnvelope.success(
        {
          responded_by_human: true,
          tool_executed: false,
          response_text: cleanedReply,
        },
        { idempotencyKey },
      ),
      is_error: false,
    });
  }

  // Wave A-05: Strict server-side JSON Schema argument validation BEFORE authz or execution
  const schema = tool.spec.input_schema;
  const props = schema["properties"] as Record<string, unknown> | undefined;
  const req = schema["required"] as readonly unknown[] | undefined;
  const hasSchemaConstraints =
    (props && Object.keys(props).length > 0) ||
    (req && req.length > 0) ||
    schema["additionalProperties"] === false;
  const enforceSchema = hasSchemaConstraints ? schema : null;
  const val = ToolArgumentValidator.validate(enforceSchema, call.arguments);
  if (!val.ok) {
    const invalidTr = createToolResult({
      call_id: call.call_id,
      tool_name: tool.spec.name,
      envelope: ToolResultEnvelope.failure({
        errorCode: val.error_code ?? "INVALID_ARGUMENTS",
        hint: val.hint ?? "Fix tool arguments to match the tool JSON Schema.",
      }),
      is_error: true,
    });
    const warn = doomGuard.observeTool({
      toolName: tool.spec.name,
      arguments: call.arguments,
      isError: true,
    });
    if (warn && options.softWarnings) options.softWarnings.push(warn);
    return invalidTr;
  }

  let effectiveArgs = val.arguments;
  fidesGuard.assertToolSafe({ toolName: tool.spec.name, arguments: effectiveArgs });
  // Non-consuming pre-check before PreToolUse hooks so updated_input never triggers false REPLAY
  await host.policy.authorizeTool({
    spec: tool.spec,
    arguments: effectiveArgs,
    principal,
    mode: host.plan_mode.mode,
    receipts: options.receipts ?? null,
    consumeReceipt: false,
  });

  const preOutcomes = await host.hooks.dispatch(HookEvent.PRE_TOOL_USE, {
    tool_name: tool.spec.name,
    arguments: effectiveArgs,
    surface,
  });
  const hookContexts: string[] = [];
  let inputUpdatedByHook = false;
  for (const outcome of preOutcomes) {
    if (outcome.updated_input !== null) {
      const reval = ToolArgumentValidator.validate(enforceSchema, outcome.updated_input);
      if (!reval.ok) {
        throw new PolicyDeniedError(
          `PreToolUse hook returned invalid updated_input: ${reval.hint ?? reval.error_code ?? "INVALID_ARGUMENTS"}`,
          { ruleId: "HOOK_INVALID_UPDATED_INPUT" },
        );
      }
      fidesGuard.assertToolSafe({ toolName: tool.spec.name, arguments: reval.arguments });
      effectiveArgs = reval.arguments;
      inputUpdatedByHook = true;
    }
    if (outcome.additional_context && outcome.additional_context.trim()) {
      hookContexts.push(escapeHookContext(outcome.additional_context));
    }
  }
  if (inputUpdatedByHook || options.receipts) {
    await host.policy.authorizeTool({
      spec: tool.spec,
      arguments: effectiveArgs,
      principal,
      mode: host.plan_mode.mode,
      receipts: options.receipts ?? null,
      consumeReceipt: true,
    });
  }

  let tr: ToolResult;
  const startedMs = Date.now();
  const timeoutMs = Math.max(1, Math.round(tool.spec.timeout_seconds * 1000));
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const execPromise = tool.execute({
      arguments: effectiveArgs,
      principal,
      idempotencyKey,
    });
    const env = await Promise.race([
      execPromise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error("__TOOL_TIMEOUT__"));
        }, timeoutMs);
      }),
    ]);
    tr = createToolResult({
      call_id: call.call_id,
      tool_name: tool.spec.name,
      envelope: env,
      is_error: !env.ok,
    });
  } catch (exc) {
    if (exc instanceof Error && exc.message === "__TOOL_TIMEOUT__") {
      tr = createToolResult({
        call_id: call.call_id,
        tool_name: tool.spec.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "TOOL_TIMEOUT",
          hint: `Tool '${tool.spec.name}' timed out after ${tool.spec.timeout_seconds}s.`,
        }),
        is_error: true,
      });
    } else {
      const name = exc instanceof Error ? exc.name : "Error";
      const msg = exc instanceof Error ? exc.message : String(exc);
      tr = createToolResult({
        call_id: call.call_id,
        tool_name: tool.spec.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "TOOL_RUNTIME_ERROR",
          hint: `${name}: ${msg}`,
        }),
        is_error: true,
      });
    }
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }

  const durationMs = Math.max(0, Date.now() - startedMs);
  const [resolvedTraceId, toolSpanId] = parseOrMintTraceparent(null, {
    seedKey: `${options.traceId ?? "tool"}:${call.call_id}:${tool.spec.name}`,
  });
  host.otel.record(
    createGenAISpan({
      trace_id: options.traceId ?? resolvedTraceId,
      span_id: toolSpanId,
      operation_name: "execute_tool",
      status: tr.is_error ? "ERROR" : "OK",
      duration_ms: durationMs,
      attributes: {
        "gen_ai.tool.name": sanitizeMetricLabel(tool.spec.name, {
          allowlist: host.otel.allowed_tools,
        }),
        "meowharness.surface": surface,
      },
    }),
  );

  if (hookContexts.length > 0) {
    const wrappedCtx = `<hook_context>${hookContexts.join("\n")}</hook_context>`;
    const mergedHint = tr.envelope.hint ? `${tr.envelope.hint}\n${wrappedCtx}` : wrappedCtx;
    tr = createToolResult({
      call_id: tr.call_id,
      tool_name: tr.tool_name,
      envelope: new ToolResultEnvelope({
        status: tr.envelope.status,
        ok: tr.envelope.ok,
        data: tr.envelope.data,
        error_code: tr.envelope.error_code,
        hint: mergedHint,
        truncated: tr.envelope.truncated,
        has_more: tr.envelope.has_more,
        next_cursor: tr.envelope.next_cursor,
        idempotency_key: tr.envelope.idempotency_key,
      }),
      is_error: tr.is_error,
      taint: tr.taint,
    });
  }

  host.circuit_breaker.record(tool.spec.name, { failed: tr.is_error });
  tr = fidesGuard.sanitizeToolResult(tr);
  tr = host.compaction.spillToolResultIfOversized(tr);
  const softWarning = doomGuard.observeTool({
    toolName: tool.spec.name,
    arguments: effectiveArgs,
    isError: tr.is_error,
  });
  if (softWarning && options.softWarnings) {
    options.softWarnings.push(softWarning);
  }
  const postOutcomes = await host.hooks.dispatch(
    tr.is_error ? HookEvent.POST_TOOL_USE_FAILURE : HookEvent.POST_TOOL_USE,
    { tool_name: tool.spec.name, ok: tr.envelope.ok, surface },
    { dedupCallId: tr.is_error ? null : call.call_id },
  );
  if (tr.is_error) {
    // Also dispatch PostToolUse for callers observing all completed tool calls
    await host.hooks.dispatch(
      HookEvent.POST_TOOL_USE,
      { tool_name: tool.spec.name, ok: false, surface },
      { dedupCallId: call.call_id },
    );
  }
  const postCtxs = postOutcomes
    .map((o) => o.additional_context)
    .filter((c) => Boolean(c && c.trim()))
    .map((c) => escapeHookContext(c));
  if (postCtxs.length > 0) {
    const wrapped = `<hook_context>${postCtxs.join("\n")}</hook_context>`;
    const mergedHint = tr.envelope.hint ? `${tr.envelope.hint}\n${wrapped}` : wrapped;
    tr = createToolResult({
      call_id: tr.call_id,
      tool_name: tr.tool_name,
      envelope: new ToolResultEnvelope({
        status: tr.envelope.status,
        ok: tr.envelope.ok,
        data: tr.envelope.data,
        error_code: tr.envelope.error_code,
        hint: mergedHint,
        truncated: tr.envelope.truncated,
        has_more: tr.envelope.has_more,
        next_cursor: tr.envelope.next_cursor,
        idempotency_key: tr.envelope.idempotency_key,
      }),
      is_error: tr.is_error,
      taint: tr.taint,
    });
  }
  return tr;
}

async function executeToolPaired(
  host: GovernedDispatchHost,
  call: ToolCall,
  tool: ToolProtocol,
  principal: Principal,
  options: {
    idempotencyKey?: string | null;
    receipts?: readonly [SignedReceipt, SignedReceipt] | null;
    runFides: FidesGuard;
    runDoomLoop: DoomLoopDetector;
    softWarnings: string[];
    traceId?: string | null;
  },
): Promise<ToolResult> {
  try {
    return await dispatchGovernedTool(
      host,
      call,
      tool,
      principal,
      "tool",
      options.idempotencyKey ?? null,
      {
        receipts: options.receipts ?? null,
        runFides: options.runFides,
        runDoomLoop: options.runDoomLoop,
        softWarnings: options.softWarnings,
        traceId: options.traceId ?? null,
      },
    );
  } catch (exc) {
    if (
      exc instanceof LoopDetectedError ||
      exc instanceof ApprovalRequiredError ||
      exc instanceof BudgetExceededError ||
      exc instanceof ReceiptVerificationError
    ) {
      throw exc;
    }
    if (
      exc instanceof PolicyDeniedError ||
      exc instanceof HookBlockedError ||
      exc instanceof CircuitOpenError ||
      exc instanceof TerminalBusinessError
    ) {
      return createToolResult({
        call_id: call.call_id,
        tool_name: tool.spec.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: exc.error_code,
          hint: exc.message,
        }),
        is_error: true,
      });
    }
    throw exc;
  }
}

export interface ToolBatchExecutionResult {
  readonly results: ToolResult[];
  readonly workspaceMutated: boolean;
  readonly softWarnings: string[];
}

/**
 * Parallel L0 read batching with write barrier: concurrent read-only calls run via Promise.all,
 * while mutating / receipted / unknown calls flush pending reads first and run serially.
 */
export async function executeToolBatchWithBarrier(options: {
  host: GovernedDispatchHost;
  toolCalls: readonly ToolCall[];
  sortedToolKeys: readonly string[];
  principal: Principal;
  parallelReads: boolean;
  receiptsByTool?: Record<string, readonly [SignedReceipt, SignedReceipt]> | null;
  runFides: FidesGuard;
  runDoomLoop: DoomLoopDetector;
  traceId?: string | null;
  onPartialResults?: (partial: readonly ToolResult[]) => void;
}): Promise<ToolBatchExecutionResult> {
  const toolResults: ToolResult[] = [];
  const readBatch: Array<readonly [ToolCall, ToolProtocol]> = [];
  const softWarnings: string[] = [];
  let workspaceMutated = false;

  const flushReads = async (): Promise<void> => {
    if (readBatch.length === 0) return;
    const batchOut = await Promise.all(
      readBatch.map(([tc, toolObj]) =>
        executeToolPaired(options.host, tc, toolObj, options.principal, {
          runFides: options.runFides,
          runDoomLoop: options.runDoomLoop,
          softWarnings,
          traceId: options.traceId ?? null,
        }),
      ),
    );
    toolResults.push(...batchOut);
    readBatch.length = 0;
  };

  try {
    for (const tc of options.toolCalls) {
      const toolObj = Object.hasOwn(options.host.tool_map, tc.name)
        ? options.host.tool_map[tc.name]
        : undefined;
      if (!toolObj) {
        await flushReads();
        toolResults.push(
          createToolResult({
            call_id: tc.call_id,
            tool_name: tc.name,
            envelope: ToolResultEnvelope.failure({
              errorCode: "UNKNOWN_TOOL",
              hint: `Tool '${tc.name}' not found. Available: ${JSON.stringify(options.sortedToolKeys)}`,
            }),
            is_error: true,
          }),
        );
        continue;
      }
      const hasExplicitReceipt = Boolean(
        options.receiptsByTool && Object.hasOwn(options.receiptsByTool, tc.name),
      );
      if (
        options.parallelReads &&
        toolObj.spec.permission_tier === PermissionTier.L0_READ &&
        !toolObj.spec.mutates_workspace &&
        !hasExplicitReceipt
      ) {
        readBatch.push([tc, toolObj]);
      } else {
        await flushReads();
        const pair = hasExplicitReceipt ? (options.receiptsByTool![tc.name] ?? null) : null;
        const idemArg = tc.arguments["idempotency_key"];
        const tr = await executeToolPaired(options.host, tc, toolObj, options.principal, {
          idempotencyKey: typeof idemArg === "string" ? idemArg : null,
          receipts: pair,
          runFides: options.runFides,
          runDoomLoop: options.runDoomLoop,
          softWarnings,
          traceId: options.traceId ?? null,
        });
        if (toolObj.spec.mutates_workspace && tr.envelope.ok) {
          workspaceMutated = true;
        }
        toolResults.push(tr);
      }
    }
    await flushReads();
    return { results: toolResults, workspaceMutated, softWarnings };
  } catch (exc) {
    options.onPartialResults?.(toolResults);
    throw exc;
  }
}
