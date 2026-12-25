/**
 * Pure Harness Minimal Native `while` Main Loop (Zero Graph Frameworks).
 * Delegates session/rewind to `core/session.ts`, reactive recovery to `core/recovery.ts`,
 * and single-spine governed tool batching to `core/dispatch.ts`.
 */

import { dispatchGovernedTool, executeToolBatchWithBarrier } from "./dispatch.js";
import {
  CONTINUATION_PROMPT,
  type RecoveryState,
  createRecoveryState,
  reactiveEmergencyCompact,
} from "./recovery.js";
import { FourModeRewindController, LiveTurnControl } from "./session.js";
import type { EventSourcedTranscriptStore } from "./transcript.js";
import {
  ApprovalRequiredError,
  BudgetExceededError,
  HookBlockedError,
  LoopDetectedError,
  ReceiptVerificationError,
} from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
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
  type BudgetReservation,
  DoomLoopDetector,
  GatewayResilienceEngine,
  PerRunBudgetController,
  ToolCircuitBreaker,
} from "../vehicles/resilience/budget-and-gateway.js";

export {
  CONTINUATION_PROMPT,
  FourModeRewindController,
  LiveTurnControl,
  createRecoveryState,
  reactiveEmergencyCompact,
};
export type { RecoveryState };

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
    return await dispatchGovernedTool(this, call, tool, principal, surface, idempotencyKey, options);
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
    const runBudget = this.budget.forkForRun({
      maxSteps: Math.min(this.budget.max_steps, maxSteps),
    });
    const runDoomLoop = new DoomLoopDetector({
      softRepeat: this.doom_loop.soft_repeat,
      hardRepeat: this.doom_loop.hard_repeat,
      mistakeHitl: this.doom_loop.mistake_hitl,
    });
    const runFides = new FidesGuard({
      pii: this.fides.pii,
      scrubber: this.fides.scrubber,
      canary: this.fides.canary,
      egressTools: this.fides.egress_tools,
    });
    const recovery = createRecoveryState();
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
    let stepsUsed = 0;
    let pauseTurns = 0;
    let finalAnswer = "";
    const [rootTraceId, rootSpanId] = parseOrMintTraceparent(null, { seedKey: `root:${runId}` });
    const runStartedMs = Date.now();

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

    const buildResult = (
      stopReason: StopReason,
      messages: Message[],
      verifierStatus: VerifierStatus | null = lastVerifierStatus,
    ): HarnessRunResult => ({
      run_id: runId,
      session_id: sessionId,
      stop_reason: stopReason,
      steps_used: stepsUsed,
      workspace_mutated: workspaceMutated,
      verifier_status: verifierStatus,
      final_answer: finalAnswer,
      messages,
      total_usage: getTotalUsage(),
      exact_usd_spent: runBudget.settled_usd.toString(),
      events,
    });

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
        this.transcript.append({ sessionId, tenantId: options.principal.tenant_id, message: m });
      }
    }

    let finalOutcome: HarnessRunResult | null = null;
    try {
      while (stepsUsed < maxSteps) {
        if (ctrl.is_aborted) {
          finalOutcome = buildResult(StopReason.ABORTED, messages);
          return finalOutcome;
        }
        for (const steerMsg of ctrl.drainSteers()) {
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("steer"),
              role: "user",
              content: `<steer>${runFides.inspectUserInput(steerMsg)}</steer>`,
            }),
          );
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

        let activeRes: BudgetReservation;
        try {
          activeRes = await runBudget.reserve({
            reservationId: this.env.id_gen.nextId("res"),
            model: activeModel,
            estimatedInputTokens: estIn,
            maxOutputTokens: maxTokens,
            windowKeys: winKeys,
          });
        } catch (exc) {
          if (exc instanceof BudgetExceededError) {
            emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
            finalOutcome = buildResult(StopReason.BUDGET_EXCEEDED, messages);
            return finalOutcome;
          }
          throw exc;
        }

        const [, spanId] = parseOrMintTraceparent(null, { seedKey: `${runId}:${stepsUsed}` });
        const rawCall = async (
          mName: string,
          mMsgs: Message[],
          mOpts: Record<string, unknown>,
          mMax: number,
        ): Promise<ModelResponse> =>
          await this.llm.generate({
            model: mName,
            messages: mMsgs,
            tools: activeSpecs,
            toolChoice,
            maxTokens: mMax,
            metadata: { provider_options: mOpts },
          });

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
                recovery.fallback_switches += 1;
                billedModel = nextModel;
                activeRes = await runBudget.reserve({
                  reservationId: this.env.id_gen.nextId("res"),
                  model: nextModel,
                  estimatedInputTokens: estIn,
                  maxOutputTokens: maxTokens,
                  windowKeys: winKeys,
                });
              },
              onPromptTooLong: (curMsgs) => {
                recovery.prompt_too_long_recoveries += 1;
                emit("emergency_compaction", {
                  step: stepsUsed,
                  before_messages: curMsgs.length,
                });
                return reactiveEmergencyCompact(
                  curMsgs,
                  this.compaction,
                  `${runId}_${stepsUsed}_${recovery.prompt_too_long_recoveries}`,
                );
              },
            }),
          );
        } catch (exc) {
          if (exc instanceof BudgetExceededError) {
            emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
            finalOutcome = buildResult(StopReason.BUDGET_EXCEEDED, messages);
            return finalOutcome;
          }
          const msg = exc instanceof Error ? exc.message : String(exc);
          await runBudget.blockFailClosed(activeRes, `Model call failed: ${msg}`);
          this.otel.record(
            createGenAISpan({
              trace_id: rootTraceId,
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
            trace_id: rootTraceId,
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
          finalOutcome = buildResult(StopReason.REFUSAL, messages);
          return finalOutcome;
        }
        if (response.stop_reason === StopReason.PAUSE_TURN && !hasToolUse(response)) {
          pauseTurns += 1;
          if (pauseTurns <= 5) continue;
          break;
        }

        // SOLE continuation truth: hasToolUse(response)
        if (hasToolUse(response)) {
          const commitResults = (batch: readonly ToolResult[]): void => {
            for (const tr of batch) {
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
          };

          try {
            const batchOut = await executeToolBatchWithBarrier({
              host: this,
              toolCalls: response.message.tool_calls,
              sortedToolKeys,
              principal: options.principal,
              parallelReads,
              receiptsByTool: options.receiptsByTool ?? null,
              runFides,
              runDoomLoop,
              traceId: rootTraceId,
              onPartialResults: commitResults,
            });
            if (batchOut.workspaceMutated) workspaceMutated = true;
            commitResults(batchOut.results);
            for (const warn of batchOut.softWarnings) {
              recovery.loop_warnings += 1;
              emit("loop_soft_warning", { warning: warn });
              messages.push(
                createMessage({
                  message_id: this.env.id_gen.nextId("warn"),
                  role: "developer",
                  content: warn,
                }),
              );
            }
          } catch (exc) {
            if (exc instanceof LoopDetectedError) {
              emit("loop_detected", { error_code: exc.error_code, message: exc.message });
              finalOutcome = buildResult(StopReason.LOOP_DETECTED, messages);
              return finalOutcome;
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
              finalOutcome = buildResult(StopReason.REQUIRES_ACTION, messages);
              return finalOutcome;
            }
            if (exc instanceof BudgetExceededError) {
              emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
              finalOutcome = buildResult(StopReason.BUDGET_EXCEEDED, messages);
              return finalOutcome;
            }
            if (exc instanceof ReceiptVerificationError) {
              emit("receipt_verification_failed", {
                error_code: exc.error_code,
                message: exc.message,
              });
              finalOutcome = buildResult(StopReason.ABORTED, messages);
              return finalOutcome;
            }
            throw exc;
          }
          continue;
        }

        // No tool calls -> Mandatory Stop Hook + External Ground-Truth Verifier Gate!
        try {
          await this.hooks.dispatch(HookEvent.STOP, { workspace_mutated: workspaceMutated });
        } catch (exc) {
          if (exc instanceof HookBlockedError) {
            if (this.hooks.stop_blocks_count > this.hooks.stop_hook_block_cap) {
              finalOutcome = buildResult(StopReason.VERIFIER_LIMIT, messages, VerifierStatus.LIMIT);
              return finalOutcome;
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
              finalOutcome = buildResult(StopReason.VERIFIER_LIMIT, messages, vRes.status);
              return finalOutcome;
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
        finalOutcome = buildResult(
          StopReason.COMPLETED,
          messages,
          lastVerifierStatus ?? VerifierStatus.ALLOW,
        );
        return finalOutcome;
      }

      finalOutcome = buildResult(StopReason.BUDGET_EXCEEDED, messages);
      return finalOutcome;
    } finally {
      this.otel.record(
        createGenAISpan({
          trace_id: rootTraceId,
          span_id: rootSpanId,
          operation_name: "invoke_agent",
          status:
            finalOutcome?.stop_reason === StopReason.COMPLETED ||
            finalOutcome?.stop_reason === StopReason.REQUIRES_ACTION
              ? "OK"
              : "ERROR",
          duration_ms: Math.max(0, Date.now() - runStartedMs),
          attributes: {
            "gen_ai.agent.name": "MeowHarness",
            "meowharness.stop_reason": finalOutcome?.stop_reason ?? "exception",
            "meowharness.steps_used": stepsUsed,
          },
        }),
      );
      try {
        await this.hooks.dispatch(HookEvent.SESSION_END, {
          session_id: sessionId,
          run_id: runId,
          stop_reason: finalOutcome?.stop_reason ?? "exception",
          steps_used: stepsUsed,
        });
      } catch {
        // SessionEnd hooks must never mask the primary run outcome
      }
    }
  }
}
