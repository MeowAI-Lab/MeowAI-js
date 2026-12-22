/**
 * Pure Harness Minimal Native `while` Main Loop (~200 LOC, Zero Graph Frameworks).
 */

import { ToolArgumentValidator } from "@meowai/core";

import type { EventSourcedTranscriptStore } from "./transcript.js";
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
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
  type RunEvent,
  StopReason,
  type ToolCall,
  type ToolResult,
  UsageMetrics,
  VerifierStatus,
  createMessage,
  createModelResponse,
  createRunEvent,
  createToolResult,
  hasToolUse,
} from "../domain/models.js";
import { DeterministicEnv } from "../domain/ports.js";
import type {
  ExecutionSurface,
  LLMProviderProtocol,
  ToolProtocol,
  ToolSpec,
  VerifierProtocol,
} from "../domain/protocols.js";
import {
  ContextCompactionEngine,
  SystemPromptPreset,
  buildProviderCacheHints,
} from "../vehicles/context/compaction.js";
import type { ModelContextHandleRegistry } from "../vehicles/extensibility/skills-mcp-rag.js";
import { FidesGuard } from "../vehicles/governance/fides-and-pii.js";
import {
  HookEngine,
  HookEvent,
  PlanModeController,
  escapeHookContext,
} from "../vehicles/governance/hooks-and-plan.js";
import {
  GovernancePolicyEngine,
  type SignedReceipt,
} from "../vehicles/governance/policy-and-receipts.js";
import {
  OTelGenAIRecorder,
  createGenAISpan,
  parseOrMintTraceparent,
  sanitizeMetricLabel,
  withActiveSpan,
} from "../vehicles/observability/otel.js";
import {
  DoomLoopDetector,
  GatewayResilienceEngine,
  PerRunBudgetController,
  ToolCircuitBreaker,
} from "../vehicles/resilience/budget-and-gateway.js";

export interface HarnessRunResult {
  readonly run_id: string;
  readonly session_id: string;
  readonly stop_reason: StopReason;
  readonly steps_used: number;
  readonly workspace_mutated: boolean;
  readonly verifier_status: VerifierStatus | null;
  readonly final_answer: string;
  readonly messages: Message[];
  readonly total_usage: UsageMetrics;
  readonly exact_usd_spent: string;
  readonly events: RunEvent[];
}

/**
 * Dual-track interruption: Hard abort() vs Mid-Reasoning interactive steer().
 */
export class LiveTurnControl {
  private aborted = false;
  private readonly steerQueue: string[] = [];

  public get is_aborted(): boolean {
    return this.aborted;
  }

  public abort(): void {
    this.aborted = true;
  }

  public steer(instruction: string): void {
    this.steerQueue.push(instruction);
  }

  public drainSteers(): string[] {
    const out = [...this.steerQueue];
    this.steerQueue.length = 0;
    return out;
  }
}

function addUsage(a: UsageMetrics, b: UsageMetrics): UsageMetrics {
  return new UsageMetrics({
    input_tokens: a.input_tokens + b.input_tokens,
    output_tokens: a.output_tokens + b.output_tokens,
    reasoning_tokens: a.reasoning_tokens + b.reasoning_tokens,
    cache_read_tokens: a.cache_read_tokens + b.cache_read_tokens,
    cache_write_tokens: a.cache_write_tokens + b.cache_write_tokens,
    iterations: a.iterations + b.iterations,
  });
}

export interface PureHarnessLoopOptions {
  llm: LLMProviderProtocol;
  tools?: readonly ToolProtocol[];
  systemPreset?: SystemPromptPreset | null;
  compaction?: ContextCompactionEngine | null;
  budget?: PerRunBudgetController | null;
  resilience?: GatewayResilienceEngine | null;
  doomLoop?: DoomLoopDetector | null;
  circuitBreaker?: ToolCircuitBreaker | null;
  hooks?: HookEngine | null;
  planMode?: PlanModeController | null;
  policy?: GovernancePolicyEngine | null;
  fides?: FidesGuard | null;
  verifier?: VerifierProtocol | null;
  otel?: OTelGenAIRecorder | null;
  evidenceRegistry?: ModelContextHandleRegistry | null;
  transcript?: EventSourcedTranscriptStore | null;
  env?: DeterministicEnv | null;
}

/**
 * Zero-graph-framework minimal async `while` loop surrounded by 8 Heavy Outer Vehicles.
 */
export class PureHarnessLoop {
  public readonly llm: LLMProviderProtocol;
  public readonly tool_map: Record<string, ToolProtocol> = {};
  public readonly system_preset: SystemPromptPreset;
  public readonly compaction: ContextCompactionEngine;
  public readonly budget: PerRunBudgetController;
  public readonly resilience: GatewayResilienceEngine;
  public readonly doom_loop: DoomLoopDetector;
  public readonly circuit_breaker: ToolCircuitBreaker;
  public readonly hooks: HookEngine;
  public readonly plan_mode: PlanModeController;
  public readonly policy: GovernancePolicyEngine;
  public readonly fides: FidesGuard;
  public readonly verifier: VerifierProtocol | null;
  public readonly otel: OTelGenAIRecorder;
  public readonly evidence_registry: ModelContextHandleRegistry | null;
  public readonly transcript: EventSourcedTranscriptStore | null;
  public readonly env: DeterministicEnv;

  public constructor(options: PureHarnessLoopOptions) {
    this.llm = options.llm;
    for (const t of options.tools ?? []) {
      this.tool_map[t.spec.name] = t;
    }
    this.system_preset =
      options.systemPreset ??
      SystemPromptPreset.freeze(
        "You are MeowHarness, a disciplined pure-harness engineering agent.",
      );
    this.compaction = options.compaction ?? new ContextCompactionEngine();
    this.budget = options.budget ?? new PerRunBudgetController();
    this.resilience = options.resilience ?? new GatewayResilienceEngine();
    this.doom_loop = options.doomLoop ?? new DoomLoopDetector();
    this.circuit_breaker = options.circuitBreaker ?? new ToolCircuitBreaker();
    this.hooks = options.hooks ?? new HookEngine();
    this.plan_mode = options.planMode ?? new PlanModeController();
    this.policy = options.policy ?? new GovernancePolicyEngine();
    this.fides = options.fides ?? new FidesGuard();
    this.verifier = options.verifier ?? null;
    this.otel =
      options.otel ??
      new OTelGenAIRecorder({ allowedTools: Object.keys(this.tool_map) });
    this.evidence_registry = options.evidenceRegistry ?? null;
    this.transcript = options.transcript ?? null;
    this.env = options.env ?? new DeterministicEnv();
  }

  private newRunBudget(): PerRunBudgetController {
    return this.budget.forkForRun();
  }

  private newRunDoomLoop(): DoomLoopDetector {
    return new DoomLoopDetector({
      softRepeat: this.doom_loop.soft_repeat,
      hardRepeat: this.doom_loop.hard_repeat,
      mistakeHitl: this.doom_loop.mistake_hitl,
    });
  }

  private newRunFides(): FidesGuard {
    return new FidesGuard({
      pii: this.fides.pii,
      scrubber: this.fides.scrubber,
      canary: this.fides.canary,
      egressTools: this.fides.egress_tools,
    });
  }

  /**
   * SINGLE MANDATORY SPINE: Tool, PTC, Subagent, Skill & Browser ALL pass through here.
   */
  public async executeGovernedTool(
    call: ToolCall,
    tool: ToolProtocol,
    principal: Principal,
    surface: ExecutionSurface = "tool",
    idempotencyKey: string | null = null,
    options: {
      receipts?: readonly [SignedReceipt, SignedReceipt] | null;
      humanResponseOverride?: string | null;
      runFides?: FidesGuard | null;
      runDoomLoop?: DoomLoopDetector | null;
    } = {},
  ): Promise<ToolResult> {
    const fidesGuard = options.runFides ?? this.fides;
    const doomGuard = options.runDoomLoop ?? this.doom_loop;
    this.circuit_breaker.assertClosed(tool.spec.name);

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
      doomGuard.observeTool({
        toolName: tool.spec.name,
        arguments: call.arguments,
        isError: true,
      });
      return invalidTr;
    }

    let effectiveArgs = val.arguments;
    fidesGuard.assertToolSafe({ toolName: tool.spec.name, arguments: effectiveArgs });
    // Non-consuming pre-check before PreToolUse hooks so updated_input never triggers false REPLAY
    await this.policy.authorizeTool({
      spec: tool.spec,
      arguments: effectiveArgs,
      principal,
      mode: this.plan_mode.mode,
      receipts: options.receipts ?? null,
      consumeReceipt: false,
    });
    const preOutcomes = await this.hooks.dispatch(HookEvent.PRE_TOOL_USE, {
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
      await this.policy.authorizeTool({
        spec: tool.spec,
        arguments: effectiveArgs,
        principal,
        mode: this.plan_mode.mode,
        receipts: options.receipts ?? null,
        consumeReceipt: true,
      });
    }

    let tr: ToolResult;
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

    this.circuit_breaker.record(tool.spec.name, { failed: tr.is_error });
    tr = fidesGuard.sanitizeToolResult(tr);
    tr = this.compaction.spillToolResultIfOversized(tr);
    doomGuard.observeTool({
      toolName: tool.spec.name,
      arguments: effectiveArgs,
      isError: tr.is_error,
    });
    await this.hooks.dispatch(
      HookEvent.POST_TOOL_USE,
      { tool_name: tool.spec.name, ok: tr.envelope.ok, surface },
      { dedupCallId: call.call_id },
    );
    return tr;
  }

  private async executeToolPaired(
    call: ToolCall,
    tool: ToolProtocol,
    principal: Principal,
    options: {
      idempotencyKey?: string | null;
      receipts?: readonly [SignedReceipt, SignedReceipt] | null;
      runFides: FidesGuard;
      runDoomLoop: DoomLoopDetector;
    },
  ): Promise<ToolResult> {
    try {
      return await this.executeGovernedTool(
        call,
        tool,
        principal,
        "tool",
        options.idempotencyKey ?? null,
        {
          receipts: options.receipts ?? null,
          runFides: options.runFides,
          runDoomLoop: options.runDoomLoop,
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

  private async flushReadBatch(
    readBatch: Array<readonly [ToolCall, ToolProtocol]>,
    toolResults: ToolResult[],
    principal: Principal,
    options: { runFides: FidesGuard; runDoomLoop: DoomLoopDetector },
  ): Promise<void> {
    if (readBatch.length === 0) return;
    const batchOut = await Promise.all(
      readBatch.map(([tc, toolObj]) =>
        this.executeToolPaired(tc, toolObj, principal, {
          runFides: options.runFides,
          runDoomLoop: options.runDoomLoop,
        }),
      ),
    );
    toolResults.push(...batchOut);
    readBatch.length = 0;
  }

  public async arun(options: {
    userInput: string;
    principal: Principal;
    sessionId?: string;
    maxSteps?: number;
    maxTokens?: number;
    parallelReads?: boolean;
    control?: LiveTurnControl | null;
    verifierContext?: Record<string, unknown> | null;
    receiptsByTool?: Record<string, readonly [SignedReceipt, SignedReceipt]> | null;
    priorMessages?: readonly Message[] | null;
  }): Promise<HarnessRunResult> {
    const sessionId = options.sessionId ?? "sess_default";
    const maxSteps = options.maxSteps ?? 10;
    const maxTokens = options.maxTokens ?? 1024;
    const parallelReads = options.parallelReads ?? true;
    const ctrl = options.control ?? new LiveTurnControl();
    const runId = this.env.id_gen.nextId("run");
    const runBudget = this.newRunBudget();
    const runDoomLoop = this.newRunDoomLoop();
    const runFides = this.newRunFides();
    this.hooks.resetRunState();
    this.compaction.resetRunState();
    if (
      this.verifier !== null &&
      "resetRunState" in this.verifier &&
      typeof (this.verifier as { resetRunState?: unknown }).resetRunState === "function"
    ) {
      (this.verifier as { resetRunState: () => void }).resetRunState();
    }
    const events: RunEvent[] = [];
    let workspaceMutated = false;
    let totalUsageAcc: UsageMetrics | null = null;
    const getTotalUsage = (): UsageMetrics => totalUsageAcc ?? new UsageMetrics();
    let lastVerifierStatus: VerifierStatus | null = null;

    const emit = (kind: string, payload: Record<string, unknown>): void => {
      events.push(
        createRunEvent({
          seq: events.length + 1,
          run_id: runId,
          event_type: kind,
          timestamp_utc: this.env.clock.nowUtc(),
          payload,
        }),
      );
    };

    await this.hooks.dispatch(HookEvent.SESSION_START, {
      session_id: sessionId,
      run_id: runId,
    });
    const safeUser = runFides.inspectUserInput(options.userInput);
    await this.hooks.dispatch(HookEvent.USER_PROMPT_SUBMIT, { text: safeUser });

    const priorHistory = (options.priorMessages ?? []).filter((m) => m.role !== "system");
    const messages: Message[] = [
      createMessage({
        message_id: this.env.id_gen.nextId("sys"),
        role: "system",
        content: this.system_preset.static_instructions,
        pinned: true,
      }),
      ...priorHistory,
      createMessage({
        message_id: this.env.id_gen.nextId("usr"),
        role: "user",
        content: safeUser,
      }),
    ];
    if (this.transcript !== null) {
      for (const m of messages) {
        this.transcript.append({
          sessionId,
          tenantId: options.principal.tenant_id,
          message: m,
        });
      }
    }

    let stepsUsed = 0;
    let pauseTurns = 0;
    let finalAnswer = "";

    // === MINIMAL NATIVE `while` MAIN LOOP ===
    while (stepsUsed < maxSteps) {
      if (ctrl.is_aborted) {
        return {
          run_id: runId,
          session_id: sessionId,
          stop_reason: StopReason.ABORTED,
          steps_used: stepsUsed,
          workspace_mutated: workspaceMutated,
          verifier_status: lastVerifierStatus,
          final_answer: finalAnswer,
          messages,
          total_usage: getTotalUsage(),
          exact_usd_spent: runBudget.settled_usd.toString(),
          events,
        };
      }

      for (const steerMsg of ctrl.drainSteers()) {
        const mSteer = createMessage({
          message_id: this.env.id_gen.nextId("steer"),
          role: "user",
          content: `<steer>${runFides.inspectUserInput(steerMsg)}</steer>`,
        });
        messages.push(mSteer);
        emit("steer_injected", { text: steerMsg });
      }

      this.policy.control_plane.assertModelAllowed();
      const sortedToolKeys = Object.keys(this.tool_map).sort();
      const allSpecs: ToolSpec[] = sortedToolKeys.map((k) => this.tool_map[k]!.spec);
      const activeSpecs = this.plan_mode.filterToolsForMode(allSpecs);
      const activeModel = this.plan_mode.activeModel();

      const prepared = this.compaction.prepareMessages({
        messages,
        step: stepsUsed,
        sortedToolNames: activeSpecs.map((t) => t.name),
        summaryId: `${runId}_${stepsUsed}`,
      });
      const estIn = this.compaction.estimateTokens(prepared);
      const toolChoice = runBudget.isInWrapUpWindow() ? "none" : "auto";
      const cacheHints = buildProviderCacheHints({
        provider: this.llm.provider_name,
        messages: prepared,
        promptCacheKey: `${options.principal.tenant_id}:${sessionId}`,
      });
      const nowIso = this.env.clock.nowUtc().toISOString();
      const winKeys: Record<string, string> = {
        run: `run:${runId}`,
        session: `session:${sessionId}`,
        day: `day:${options.principal.tenant_id}:${nowIso.slice(0, 10)}`,
        month: `month:${options.principal.tenant_id}:${nowIso.slice(0, 7)}`,
        total: `total:${options.principal.tenant_id}`,
      };
      let res;
      try {
        res = await runBudget.reserve({
          reservationId: this.env.id_gen.nextId("res"),
          model: activeModel,
          estimatedInputTokens: estIn,
          maxOutputTokens: maxTokens,
          windowKeys: winKeys,
        });
      } catch (exc) {
        if (exc instanceof BudgetExceededError) {
          emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
          return {
            run_id: runId,
            session_id: sessionId,
            stop_reason: StopReason.BUDGET_EXCEEDED,
            steps_used: stepsUsed,
            workspace_mutated: workspaceMutated,
            verifier_status: lastVerifierStatus,
            final_answer: finalAnswer,
            messages,
            total_usage: getTotalUsage(),
            exact_usd_spent: runBudget.settled_usd.toString(),
            events,
          };
        }
        throw exc;
      }
      const [traceId, spanId] = parseOrMintTraceparent(null, {
        seedKey: `${runId}:${stepsUsed}`,
      });

      const rawCall = async (
        mName: string,
        mMsgs: Message[],
        mOpts: Record<string, unknown>,
        mMax: number,
      ): Promise<ModelResponse> => {
        return await this.llm.generate({
          model: mName,
          messages: mMsgs,
          tools: activeSpecs,
          toolChoice,
          maxTokens: mMax,
          metadata: { provider_options: mOpts },
        });
      };

      let activeRes = res;
      let billedModel = activeModel;
      let response: ModelResponse;
      try {
        response = await withActiveSpan(spanId, async () =>
          this.resilience.executeWithRecovery({
            model: activeModel,
            messages: prepared,
            providerOptions: cacheHints,
            maxTokens,
            callFn: rawCall,
            onIntermediateUsage: async (modelUsed, intermediateUsage) => {
              await runBudget.settle(activeRes, intermediateUsage, { actualModel: modelUsed });
            },
            onTokenEscalation: async (modelUsed, nextMaxTokens) => {
              activeRes = await runBudget.reserve({
                reservationId: this.env.id_gen.nextId("res"),
                model: modelUsed,
                estimatedInputTokens: estIn,
                maxOutputTokens: nextMaxTokens,
                windowKeys: winKeys,
              });
            },
            onModelSwitch: async (nextModel) => {
              billedModel = nextModel;
              activeRes = await runBudget.reserve({
                reservationId: this.env.id_gen.nextId("res"),
                model: nextModel,
                estimatedInputTokens: estIn,
                maxOutputTokens: maxTokens,
                windowKeys: winKeys,
              });
            },
          }),
        );
      } catch (exc) {
        if (exc instanceof BudgetExceededError) {
          emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
          return {
            run_id: runId,
            session_id: sessionId,
            stop_reason: StopReason.BUDGET_EXCEEDED,
            steps_used: stepsUsed,
            workspace_mutated: workspaceMutated,
            verifier_status: lastVerifierStatus,
            final_answer: finalAnswer,
            messages,
            total_usage: getTotalUsage(),
            exact_usd_spent: runBudget.settled_usd.toString(),
            events,
          };
        }
        const msg = exc instanceof Error ? exc.message : String(exc);
        await runBudget.blockFailClosed(activeRes, `Model call failed: ${msg}`);
        this.otel.record(
          createGenAISpan({
            trace_id: traceId,
            span_id: spanId,
            operation_name: "chat",
            status: "ERROR",
            attributes: {
              "gen_ai.request.model": sanitizeMetricLabel(billedModel, {
                allowlist: this.otel.allowed_models,
              }),
            },
          }),
        );
        throw exc;
      }

      const actualUsd = await runBudget.settle(activeRes, response.usage, {
        actualModel: billedModel,
      });
      this.compaction.calibrateAfterResponse(estIn, response.usage);
      const rawResponse = response;
      response = runFides.guardModelOutput(response);
      if (response !== rawResponse) {
        emit("output_blocked", {
          response_id: response.response_id,
          reason: response.message.content,
        });
      }
      if (this.evidence_registry !== null && response.message.content) {
        const [cleanedTxt, viols] = this.evidence_registry.verifyCitations(
          response.message.content,
          { tenantId: options.principal.tenant_id },
        );
        if (viols.length > 0) {
          emit("citation_violations", { violations: viols });
          response = createModelResponse({
            response_id: response.response_id,
            model: response.model,
            provider: response.provider,
            message: createMessage({
              message_id: response.message.message_id,
              role: response.message.role,
              content: cleanedTxt,
              reasoning_blocks: response.message.reasoning_blocks,
              tool_calls: response.message.tool_calls,
              tool_result: response.message.tool_result,
              taint: response.message.taint,
              pinned: response.message.pinned,
            }),
            stop_reason: response.stop_reason,
            usage: response.usage,
          });
        }
      }

      this.otel.record(
        createGenAISpan({
          trace_id: traceId,
          span_id: spanId,
          operation_name: "chat",
          status: "OK",
          cost_usd: actualUsd.toString(),
          attributes: {
            "gen_ai.request.model": sanitizeMetricLabel(response.model, {
              allowlist: this.otel.allowed_models,
            }),
            "gen_ai.response.finish_reason": response.stop_reason,
          },
        }),
      );
      stepsUsed += 1;
      totalUsageAcc =
        totalUsageAcc === null ? response.usage : addUsage(totalUsageAcc, response.usage);
      messages.push(response.message);
      finalAnswer = response.message.content;
      if (this.transcript !== null) {
        this.transcript.append({
          sessionId,
          tenantId: options.principal.tenant_id,
          message: response.message,
        });
      }

      if (response.stop_reason === StopReason.REFUSAL) {
        return {
          run_id: runId,
          session_id: sessionId,
          stop_reason: StopReason.REFUSAL,
          steps_used: stepsUsed,
          workspace_mutated: workspaceMutated,
          verifier_status: lastVerifierStatus,
          final_answer: finalAnswer,
          messages,
          total_usage: getTotalUsage(),
          exact_usd_spent: runBudget.settled_usd.toString(),
          events,
        };
      }

      if (response.stop_reason === StopReason.PAUSE_TURN && !hasToolUse(response)) {
        pauseTurns += 1;
        if (pauseTurns <= 5) continue;
        break;
      }

      // SOLE continuation truth: hasToolUse(response)
      if (hasToolUse(response)) {
        const toolResults: ToolResult[] = [];
        const readBatch: Array<readonly [ToolCall, ToolProtocol]> = [];
        const commitToolResults = (): void => {
          for (const tr of toolResults) {
            emit("tool_executed", {
              tool: tr.tool_name,
              ok: tr.envelope.ok,
              call_id: tr.call_id,
            });
            const tMsg = createMessage({
              message_id: this.env.id_gen.nextId("tr"),
              role: "tool",
              content: JSON.stringify(tr.envelope.toJSON()),
              tool_result: tr,
              taint: tr.taint,
            });
            messages.push(tMsg);
            if (this.transcript !== null) {
              this.transcript.append({
                sessionId,
                tenantId: options.principal.tenant_id,
                message: tMsg,
              });
            }
          }
          toolResults.length = 0;
        };

        try {
          for (const tc of response.message.tool_calls) {
            const toolObj = Object.hasOwn(this.tool_map, tc.name)
              ? this.tool_map[tc.name]
              : undefined;
            if (!toolObj) {
              await this.flushReadBatch(readBatch, toolResults, options.principal, {
                runFides,
                runDoomLoop,
              });
              toolResults.push(
                createToolResult({
                  call_id: tc.call_id,
                  tool_name: tc.name,
                  envelope: ToolResultEnvelope.failure({
                    errorCode: "UNKNOWN_TOOL",
                    hint: `Tool '${tc.name}' not found. Available: ${JSON.stringify(sortedToolKeys)}`,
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
              parallelReads &&
              toolObj.spec.permission_tier === PermissionTier.L0_READ &&
              !toolObj.spec.mutates_workspace &&
              !hasExplicitReceipt
            ) {
              readBatch.push([tc, toolObj]);
            } else {
              await this.flushReadBatch(readBatch, toolResults, options.principal, {
                runFides,
                runDoomLoop,
              });
              const pair = hasExplicitReceipt
                ? (options.receiptsByTool![tc.name] ?? null)
                : null;
              const idemArg = tc.arguments["idempotency_key"];
              const tr = await this.executeToolPaired(tc, toolObj, options.principal, {
                idempotencyKey: typeof idemArg === "string" ? idemArg : null,
                receipts: pair,
                runFides,
                runDoomLoop,
              });
              if (toolObj.spec.mutates_workspace && tr.envelope.ok) {
                workspaceMutated = true;
              }
              toolResults.push(tr);
            }
          }
          await this.flushReadBatch(readBatch, toolResults, options.principal, {
            runFides,
            runDoomLoop,
          });
        } catch (exc) {
          // Preserve partial tool results executed before mid-turn approval/loop interruption
          commitToolResults();
          if (exc instanceof LoopDetectedError) {
            emit("loop_detected", { error_code: exc.error_code, message: exc.message });
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.LOOP_DETECTED,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: lastVerifierStatus,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          if (exc instanceof ApprovalRequiredError) {
            const pendingToolName = exc.ticket_id.startsWith("apv_")
              ? exc.ticket_id.slice(4)
              : exc.ticket_id;
            emit("approval_required", {
              ticket_id: exc.ticket_id,
              tool_name: pendingToolName,
              action_digest: exc.action_digest,
              message: exc.message,
            });
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.REQUIRES_ACTION,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: lastVerifierStatus,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          if (exc instanceof BudgetExceededError) {
            emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.BUDGET_EXCEEDED,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: lastVerifierStatus,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          if (exc instanceof ReceiptVerificationError) {
            emit("receipt_verification_failed", {
              error_code: exc.error_code,
              message: exc.message,
            });
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.ABORTED,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: lastVerifierStatus,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          throw exc;
        }

        commitToolResults();
        continue;
      }

      // No tool calls -> Mandatory Stop Hook + External Ground-Truth Verifier Gate!
      try {
        await this.hooks.dispatch(HookEvent.STOP, { workspace_mutated: workspaceMutated });
      } catch (exc) {
        if (exc instanceof HookBlockedError) {
          if (this.hooks.stop_blocks_count > this.hooks.stop_hook_block_cap) {
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.VERIFIER_LIMIT,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: VerifierStatus.LIMIT,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("hk"),
              role: "user",
              content: exc.stderr_feedback,
            }),
          );
          continue;
        }
        throw exc;
      }

      if (this.verifier !== null) {
        const vRes = await this.verifier.verify({
          workspaceMutated,
          messages,
          context: { ...(options.verifierContext ?? {}) },
        });
        lastVerifierStatus = vRes.status;
        emit("verifier_checked", {
          status: vRes.status,
          passed: vRes.passed,
          summary: vRes.summary,
        });
        if (!vRes.passed) {
          if (
            vRes.status === VerifierStatus.LIMIT ||
            vRes.status === VerifierStatus.FAILED ||
            vRes.status === VerifierStatus.ERROR
          ) {
            return {
              run_id: runId,
              session_id: sessionId,
              stop_reason: StopReason.VERIFIER_LIMIT,
              steps_used: stepsUsed,
              workspace_mutated: workspaceMutated,
              verifier_status: vRes.status,
              final_answer: finalAnswer,
              messages,
              total_usage: getTotalUsage(),
              exact_usd_spent: runBudget.settled_usd.toString(),
              events,
            };
          }
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("ver"),
              role: "user",
              content: vRes.feedback_prompt || `Verification failed: ${vRes.summary}`,
            }),
          );
          continue;
        }
      }

      this.otel.completed_tasks += 1;
      return {
        run_id: runId,
        session_id: sessionId,
        stop_reason: StopReason.COMPLETED,
        steps_used: stepsUsed,
        workspace_mutated: workspaceMutated,
        verifier_status: lastVerifierStatus ?? VerifierStatus.ALLOW,
        final_answer: finalAnswer,
        messages,
        total_usage: getTotalUsage(),
        exact_usd_spent: runBudget.settled_usd.toString(),
        events,
      };
    }

    return {
      run_id: runId,
      session_id: sessionId,
      stop_reason: StopReason.BUDGET_EXCEEDED,
      steps_used: stepsUsed,
      workspace_mutated: workspaceMutated,
      verifier_status: lastVerifierStatus,
      final_answer: finalAnswer,
      messages,
      total_usage: getTotalUsage(),
      exact_usd_spent: runBudget.settled_usd.toString(),
      events,
    };
  }
}
