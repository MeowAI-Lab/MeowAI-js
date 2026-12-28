/**
 * MeowHarness Single Mandatory Governance Dispatch Spine & Parallel Read Batching with Write Barrier.
 */

import { ToolArgumentValidator, type ToolFallbackChain, isCircuitBreakerFault } from "@meowai/core";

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
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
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

class ToolTimeoutError extends Error {
  public constructor(toolName: string, timeoutSeconds: number) {
    super(`Tool '${toolName}' timed out after ${timeoutSeconds}s.`);
    this.name = "ToolTimeoutError";
  }
}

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
  consecaAllowed?: ReadonlySet<string> | null;
  unattendedReadonly?: boolean;
  agentScopes?: readonly string[] | null;
  nonInteractive?: boolean;
  userIntent?: string;
  runFides?: FidesGuard | null;
  runDoomLoop?: DoomLoopDetector | null;
  softWarnings?: string[] | null;
  traceId?: string | null;
  parentSpanId?: string | null;
  onToolExecutionEntered?: ((tool: ToolProtocol) => void) | null;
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

  if (tool.spec.requires_idempotency_key && (!idempotencyKey || !idempotencyKey.trim())) {
    const missingIdem = createToolResult({
      call_id: call.call_id,
      tool_name: tool.spec.name,
      envelope: ToolResultEnvelope.failure({
        errorCode: "IDEMPOTENCY_KEY_REQUIRED",
        hint: `Write tool '${tool.spec.name}' requires a unique non-empty idempotency_key before execution.`,
      }),
      is_error: true,
    });
    await host.hooks.dispatch(HookEvent.POST_TOOL_USE_FAILURE, {
      tool_name: tool.spec.name,
      error_code: "IDEMPOTENCY_KEY_REQUIRED",
      surface,
    });
    return missingIdem;
  }

  // Wave C-06: 4th HITL decision `respond` — human directly answers and SKIPS risky tool execution!
  // Still passes through FIDES sanitization, Spill truncation, POST_TOOL_USE hook & OTel recording.
  if (options.humanResponseOverride !== undefined && options.humanResponseOverride !== null) {
    const cleanedReply = options.humanResponseOverride.trim();
    if (!cleanedReply) {
      throw new PolicyDeniedError(
        "Decision 'respond' requires non-empty human_response_override.",
        { ruleId: "HUMAN_RESPONSE_REQUIRED" },
      );
    }
    let overrideTr = createToolResult({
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
    const [resolvedTraceId, toolSpanId] = parseOrMintTraceparent(null, {
      seedKey: `${options.traceId ?? "tool"}:${call.call_id}:${tool.spec.name}`,
    });
    host.otel.record(
      createGenAISpan({
        trace_id: options.traceId ?? resolvedTraceId,
        span_id: toolSpanId,
        parent_span_id: options.parentSpanId ?? null,
        operation_name: "execute_tool",
        status: "OK",
        duration_ms: 0,
        attributes: {
          "gen_ai.tool.name": sanitizeMetricLabel(tool.spec.name, {
            allowlist: host.otel.allowed_tools,
          }),
          "meowharness.surface": surface,
          "meowharness.human_override": true,
        },
      }),
    );
    overrideTr = fidesGuard.sanitizeToolResult(overrideTr);
    overrideTr = host.compaction.spillToolResultIfOversized(overrideTr);
    const overrideOutputChars = JSON.stringify(overrideTr.envelope.toJSON()).length;
    await host.hooks.dispatch(
      HookEvent.POST_TOOL_USE,
      {
        tool_name: tool.spec.name,
        ok: overrideTr.envelope.ok,
        surface,
        output_chars: overrideOutputChars,
        human_override: true,
      },
      { dedupCallId: call.call_id },
    );
    return overrideTr;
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
  const preOutcomes = await host.hooks.dispatch(HookEvent.PRE_TOOL_USE, {
    tool_name: tool.spec.name,
    arguments: effectiveArgs,
    surface,
  });
  const hookContexts: string[] = [];
  let deferredByHook = false;
  for (const outcome of preOutcomes) {
    if (outcome.updated_input !== null) {
      const reval = ToolArgumentValidator.validate(enforceSchema, outcome.updated_input);
      if (!reval.ok) {
        throw new PolicyDeniedError(
          `PreToolUse hook returned invalid updated_input: ${reval.hint ?? reval.error_code ?? "INVALID_ARGUMENTS"}`,
          { ruleId: "HOOK_INVALID_UPDATED_INPUT" },
        );
      }
      effectiveArgs = reval.arguments;
    }
    if (outcome.additional_context && outcome.additional_context.trim()) {
      hookContexts.push(escapeHookContext(outcome.additional_context));
    }
    if (outcome.defer) {
      deferredByHook = true;
    }
  }
  if (deferredByHook) {
    await host.hooks.dispatch(HookEvent.PERMISSION_REQUEST, {
      tool_name: tool.spec.name,
      arguments: effectiveArgs,
      reason: "hook_defer",
    });
    throw new ApprovalRequiredError(
      `Tool '${tool.spec.name}' deferred for human approval by PRE_TOOL_USE hook.`,
      {
        ticketId: `defer_${call.call_id}`,
        actionDigest: sha256Hex({ tool_name: tool.spec.name, arguments: effectiveArgs }),
      },
    );
  }

  if (
    options.unattendedReadonly &&
    (tool.spec.permission_tier !== PermissionTier.L0_READ || tool.spec.mutates_workspace)
  ) {
    throw new PolicyDeniedError(
      `Tool '${tool.spec.name}' is blocked in unattendedReadonly mode (only non-mutating L0_READ tools allowed).`,
      { ruleId: "UNATTENDED_READONLY_WRITE_DENY" },
    );
  }
  if (
    options.consecaAllowed !== undefined &&
    options.consecaAllowed !== null &&
    !options.consecaAllowed.has(tool.spec.name)
  ) {
    throw new PolicyDeniedError(
      `ConSecA allowlist denied tool '${tool.spec.name}' (not in active allowed tool set).`,
      { ruleId: "TOOL_NOT_IN_ALLOWED_SET" },
    );
  }

  fidesGuard.assertToolSafe({
    toolName: tool.spec.name,
    arguments: effectiveArgs,
    isEgress: tool.spec.is_egress,
  });
  try {
    await host.policy.authorizeTool({
      spec: tool.spec,
      arguments: effectiveArgs,
      principal,
      mode: host.plan_mode.mode,
      consecaAllowed: options.consecaAllowed ?? null,
      receipts: options.receipts ?? null,
      consumeReceipt: true,
      agentScopes: options.agentScopes ?? null,
      nonInteractive: options.nonInteractive ?? false,
      userIntent: options.userIntent ?? "",
      planModeController: host.plan_mode,
      expectedPlanHash: host.plan_mode.current_plan?.plan_hash ?? null,
    });
  } catch (exc) {
    if (exc instanceof ApprovalRequiredError) {
      await host.hooks.dispatch(HookEvent.PERMISSION_REQUEST, {
        tool_name: tool.spec.name,
        arguments: effectiveArgs,
        tier: tool.spec.permission_tier,
      });
    }
    throw exc;
  }

  let tr: ToolResult;
  const startedMs = Date.now();
  const rawTimeoutSec = tool.spec.timeout_seconds;
  const timeoutMs = Number.isFinite(rawTimeoutSec) && rawTimeoutSec > 0
    ? Math.min(2_147_483_647, Math.max(1, Math.round(rawTimeoutSec * 1000)))
    : 30_000;
  const abortController = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    options.onToolExecutionEntered?.(tool);
    const execPromise = tool.execute({
      arguments: effectiveArgs,
      principal,
      idempotencyKey,
      signal: abortController.signal,
    });
    // Prevent unhandledRejection if execPromise rejects after timeout wins the race
    execPromise.catch(() => undefined);
    const env = await Promise.race([
      execPromise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          const timeoutErr = new ToolTimeoutError(tool.spec.name, rawTimeoutSec);
          abortController.abort(timeoutErr);
          reject(timeoutErr);
        }, timeoutMs);
        timer.unref?.();
      }),
    ]);
    tr = createToolResult({
      call_id: call.call_id,
      tool_name: tool.spec.name,
      envelope: env,
      is_error: !env.ok,
    });
  } catch (exc) {
    if (
      exc instanceof ApprovalRequiredError ||
      exc instanceof PolicyDeniedError ||
      exc instanceof BudgetExceededError ||
      exc instanceof LoopDetectedError ||
      exc instanceof HookBlockedError ||
      exc instanceof ReceiptVerificationError
    ) {
      throw exc;
    }
    if (exc instanceof TerminalBusinessError) {
      tr = createToolResult({
        call_id: call.call_id,
        tool_name: tool.spec.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: exc.error_code,
          hint: `[TERMINAL_NO_RETRY] ${exc.hint}`,
          retryable: false,
        }),
        is_error: true,
      });
    } else if (exc instanceof ToolTimeoutError) {
      tr = createToolResult({
        call_id: call.call_id,
        tool_name: tool.spec.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "TOOL_TIMEOUT",
          hint: exc.message,
          retryable: true,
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
          retryable: true,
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
      parent_span_id: options.parentSpanId ?? null,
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
        response_format: tr.envelope.response_format,
        tool_references: tr.envelope.tool_references,
        dry_run: tr.envelope.dry_run,
        retryable: tr.envelope.retryable,
      }),
      is_error: tr.is_error,
      taint: tr.taint,
    });
  }

  if (!tr.is_error) {
    host.circuit_breaker.record(tool.spec.name, { failed: false });
  } else if (isCircuitBreakerFault(tr.envelope.error_code, { isError: true })) {
    host.circuit_breaker.record(tool.spec.name, { failed: true });
  }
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
  const outputChars = JSON.stringify(tr.envelope.toJSON()).length;
  const postOutcomes = await host.hooks.dispatch(
    tr.is_error ? HookEvent.POST_TOOL_USE_FAILURE : HookEvent.POST_TOOL_USE,
    { tool_name: tool.spec.name, ok: tr.envelope.ok, surface, output_chars: outputChars },
    { dedupCallId: tr.is_error ? null : call.call_id },
  );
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
        response_format: tr.envelope.response_format,
        tool_references: tr.envelope.tool_references,
        dry_run: tr.envelope.dry_run,
        retryable: tr.envelope.retryable,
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
    parentSpanId?: string | null;
    toolFallbacks?: ToolFallbackChain | null;
    agentScopes?: readonly string[] | null;
    nonInteractive?: boolean;
    userIntent?: string;
    consecaAllowed?: ReadonlySet<string> | null;
    unattendedReadonly?: boolean;
    onToolExecutionEntered?: ((tool: ToolProtocol) => void) | null;
  },
): Promise<ToolResult> {
  const invokeOne = async (c: ToolCall, t: ToolProtocol): Promise<ToolResult> =>
    await dispatchGovernedTool(host, c, t, principal, "tool", options.idempotencyKey ?? null, {
      receipts: options.receipts ?? null,
      runFides: options.runFides,
      runDoomLoop: options.runDoomLoop,
      softWarnings: options.softWarnings,
      traceId: options.traceId ?? null,
      parentSpanId: options.parentSpanId ?? null,
      agentScopes: options.agentScopes ?? null,
      nonInteractive: options.nonInteractive ?? false,
      userIntent: options.userIntent ?? "",
      consecaAllowed: options.consecaAllowed ?? null,
      unattendedReadonly: options.unattendedReadonly ?? false,
      onToolExecutionEntered: options.onToolExecutionEntered ?? null,
    });

  try {
    if (options.toolFallbacks && options.toolFallbacks.hasFallback(call.name)) {
      const fb = await options.toolFallbacks.execute(
        call.name,
        async (candName) => {
          const candTool = Object.hasOwn(host.tool_map, candName)
            ? host.tool_map[candName]
            : undefined;
          if (!candTool) {
            return createToolResult({
              call_id: call.call_id,
              tool_name: candName,
              envelope: ToolResultEnvelope.failure({
                errorCode: "UNKNOWN_TOOL",
                hint: `Fallback tool '${candName}' is not registered.`,
              }),
              is_error: true,
            });
          }
          const candCall =
            candName === call.name
              ? call
              : createToolCall({
                  call_id: call.call_id,
                  name: candName,
                  arguments: call.arguments,
                });
          return await invokeOne(candCall, candTool);
        },
        {
          isResultOk: (r) => !r.is_error && r.envelope.ok,
          getErrorCode: (r) => r.envelope.error_code,
          getRetryable: (r) => r.envelope.retryable,
        },
      );
      return fb.result;
    }
    return await invokeOne(call, tool);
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
          retryable: exc.retryable,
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
  parentSpanId?: string | null;
  toolFallbacks?: ToolFallbackChain | null;
  agentScopes?: readonly string[] | null;
  nonInteractive?: boolean;
  userIntent?: string;
  consecaAllowed?: ReadonlySet<string> | null;
  unattendedReadonly?: boolean;
  onPartialResults?: (partial: readonly ToolResult[]) => void;
}): Promise<ToolBatchExecutionResult> {
  const toolResults: ToolResult[] = [];
  const readBatch: Array<readonly [ToolCall, ToolProtocol]> = [];
  const softWarnings: string[] = [];
  let workspaceMutated = false;

  const markMutatedIfWriteEntered = (t: ToolProtocol): void => {
    if (t.spec.mutates_workspace || t.spec.permission_tier !== PermissionTier.L0_READ) {
      workspaceMutated = true;
    }
  };

  const flushReads = async (): Promise<void> => {
    if (readBatch.length === 0) return;
    const settled = await Promise.allSettled(
      readBatch.map(([tc, toolObj]) => {
        const idemArg = tc.arguments["idempotency_key"];
        return executeToolPaired(options.host, tc, toolObj, options.principal, {
          idempotencyKey: typeof idemArg === "string" ? idemArg : null,
          runFides: options.runFides,
          runDoomLoop: options.runDoomLoop,
          softWarnings,
          traceId: options.traceId ?? null,
          parentSpanId: options.parentSpanId ?? null,
          toolFallbacks: options.toolFallbacks ?? null,
          agentScopes: options.agentScopes ?? null,
          nonInteractive: options.nonInteractive ?? false,
          userIntent: options.userIntent ?? "",
          consecaAllowed: options.consecaAllowed ?? null,
          unattendedReadonly: options.unattendedReadonly ?? false,
          onToolExecutionEntered: markMutatedIfWriteEntered,
        });
      }),
    );
    readBatch.length = 0;
    let firstRejection: unknown = null;
    for (const item of settled) {
      if (item.status === "fulfilled") {
        toolResults.push(item.value);
      } else if (firstRejection === null) {
        firstRejection = item.reason;
      }
    }
    if (firstRejection !== null) {
      throw firstRejection;
    }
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
        toolObj.spec.parallel_safe !== false &&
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
          parentSpanId: options.parentSpanId ?? null,
          toolFallbacks: options.toolFallbacks ?? null,
          agentScopes: options.agentScopes ?? null,
          nonInteractive: options.nonInteractive ?? false,
          userIntent: options.userIntent ?? "",
          consecaAllowed: options.consecaAllowed ?? null,
          unattendedReadonly: options.unattendedReadonly ?? false,
          onToolExecutionEntered: markMutatedIfWriteEntered,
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
