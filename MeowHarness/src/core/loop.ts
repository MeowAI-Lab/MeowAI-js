/**
 * Pure Harness Minimal Native `while` Main Loop (Zero Graph Frameworks).
 * Delegates session/rewind to `core/session.ts`, reactive recovery to `core/recovery.ts`,
 * and single-spine governed tool batching to `core/dispatch.ts`.
 */

import {
  AgentTurnStateMachine,
  type ContextBuilder,
  LAST_CALL_CONVERGENCE_REMINDER,
  PrCiResumeForbiddenError,
  type SpeculativeCachePrewarmer,
  ToolFallbackChain,
  TurnPhase,
  WRAP_UP_FINAL_REMINDER,
  assertPrCiFreshSession,
  canonicalToolsJson,
  formatLinterPrompt,
  formatW3cTraceparent,
  parseW3cTraceparent,
  validateToolCallPairing,
  validateUiCard,
} from "@meowai/core";

import type { AsyncDaemonInbox } from "./daemon.js";

import {
  type GovernedDispatchHost,
  type GovernedToolDispatchOptions,
  dispatchGovernedTool,
  executeToolBatchWithBarrier,
} from "./dispatch.js";
import {
  CONTINUATION_PROMPT,
  type RecoveryState,
  createRecoveryState,
  reactiveEmergencyCompact,
} from "./recovery.js";
import { FourModeRewindController, LiveTurnControl } from "./session.js";
import { type EventSourcedTranscriptStore, repairOrphanedToolCalls } from "./transcript.js";
import {
  ApprovalRequiredError,
  BudgetExceededError,
  HookBlockedError,
  LoopDetectedError,
  PolicyDeniedError,
  ReceiptVerificationError,
  ToolResultEnvelope,
} from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionMode,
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
import type { WorkspaceCheckpointer } from "../vehicles/workspace/fs-and-repomap.js";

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
  readonly verifier_attempts?: number;
  readonly final_answer: string;
  readonly messages: Message[];
  readonly total_usage: UsageMetrics;
  readonly exact_usd_spent: string;
  readonly events: RunEvent[];
  readonly final_phase: string;
  readonly phase_history: string[];
  readonly trace_id: string;
  readonly traceparent: string;
}

function subUsage(total: UsageMetrics, alreadySettled: UsageMetrics): UsageMetrics {
  return new UsageMetrics({
    input_tokens: Math.max(0, total.input_tokens - alreadySettled.input_tokens),
    output_tokens: Math.max(0, total.output_tokens - alreadySettled.output_tokens),
    reasoning_tokens: Math.max(0, total.reasoning_tokens - alreadySettled.reasoning_tokens),
    cache_read_tokens: Math.max(0, total.cache_read_tokens - alreadySettled.cache_read_tokens),
    cache_write_tokens: Math.max(0, total.cache_write_tokens - alreadySettled.cache_write_tokens),
    iterations: Math.max(1, total.iterations - alreadySettled.iterations),
  });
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
  toolFallbacks?: Record<string, readonly string[]> | ToolFallbackChain | null;
  contextBuilder?: ContextBuilder | null;
  prewarmer?: SpeculativeCachePrewarmer | null;
  checkpointer?: WorkspaceCheckpointer | null;
  autoCheckpointBeforeWrite?: boolean;
  retryOnCitationViolation?: boolean;
  maxCitationRetries?: number;
  backgroundInbox?: AsyncDaemonInbox | null;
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
  public readonly tool_fallbacks: ToolFallbackChain | null;
  public readonly context_builder: ContextBuilder | null;
  public readonly prewarmer: SpeculativeCachePrewarmer | null;
  public readonly checkpointer: WorkspaceCheckpointer | null;
  public readonly auto_checkpoint_before_write: boolean;
  public readonly retry_on_citation_violation: boolean;
  public readonly max_citation_retries: number;
  public readonly background_inbox: AsyncDaemonInbox | null;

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
    this.tool_fallbacks =
      options.toolFallbacks instanceof ToolFallbackChain
        ? options.toolFallbacks
        : options.toolFallbacks
          ? new ToolFallbackChain(options.toolFallbacks)
          : null;
    this.context_builder = options.contextBuilder ?? null;
    this.prewarmer = options.prewarmer ?? null;
    this.checkpointer = options.checkpointer ?? null;
    this.auto_checkpoint_before_write = options.autoCheckpointBeforeWrite ?? false;
    this.retry_on_citation_violation = options.retryOnCitationViolation ?? true;
    this.max_citation_retries = Math.max(0, Math.trunc(options.maxCitationRetries ?? 2));
    this.background_inbox = options.backgroundInbox ?? null;
  }

  public async executeGovernedTool(
    call: ToolCall,
    tool: ToolProtocol,
    principal: Principal,
    surface: ExecutionSurface = "tool",
    idempotencyKey: string | null = null,
    options: GovernedToolDispatchOptions = {},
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
    agentScopes?: readonly string[] | null;
    nonInteractive?: boolean;
    unattendedReadonly?: boolean;
    triggerSource?: string;
    resumeFrom?: string | null;
    traceparent?: string | null;
  }): Promise<HarnessRunResult> {
    const sessionId = options.sessionId ?? "sess_default";
    try {
      assertPrCiFreshSession({
        triggerSource: options.triggerSource ?? "interactive",
        sessionId: sessionId !== "sess_default" ? sessionId : null,
        resumeFrom: options.resumeFrom ?? null,
        hasPriorMessages: Boolean(options.priorMessages && options.priorMessages.length > 0),
      });
    } catch (err) {
      if (err instanceof PrCiResumeForbiddenError) {
        throw new PolicyDeniedError(err.message, { ruleId: "PR_CI_SESSION_RESUME_FORBIDDEN" });
      }
      throw err;
    }
    const maxSteps = options.maxSteps ?? 10;
    const maxTokens = options.maxTokens ?? 1024;
    const parallelReads = options.parallelReads ?? true;
    const ctrl = options.control ?? new LiveTurnControl();
    if (this.prewarmer !== null) {
      this.prewarmer.cancelPending(sessionId);
    }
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
    const runHooks = this.hooks.spawnForRun();
    const runCompaction = this.compaction.forkForRun();
    const runPlanMode = this.plan_mode.forkForRun();
    const runToolMap: Record<string, ToolProtocol> = {};
    for (const [k, t] of Object.entries(this.tool_map)) {
      if (
        "forkForRun" in t &&
        typeof (t as { forkForRun?: unknown }).forkForRun === "function"
      ) {
        runToolMap[k] = (t as { forkForRun: () => ToolProtocol }).forkForRun();
      } else {
        runToolMap[k] = t;
      }
    }
    const runVerifier: VerifierProtocol | null =
      this.verifier !== null &&
      "spawnForRun" in this.verifier &&
      typeof (this.verifier as { spawnForRun?: unknown }).spawnForRun === "function"
        ? (this.verifier as { spawnForRun: () => VerifierProtocol }).spawnForRun()
        : this.verifier;
    const fsm = new AgentTurnStateMachine({
      planModeLocked: runPlanMode.mode === PermissionMode.PLAN,
      initialRevision: ctrl.revision,
    });
    const runHost: GovernedDispatchHost = {
      tool_map: runToolMap,
      circuit_breaker: this.circuit_breaker,
      policy: this.policy,
      plan_mode: runPlanMode,
      hooks: runHooks,
      compaction: runCompaction,
      fides: runFides,
      doom_loop: runDoomLoop,
      otel: this.otel,
    };

    const events: RunEvent[] = [];
    let workspaceMutated = false;
    let totalUsageAcc: UsageMetrics | null = null;
    const getTotalUsage = (): UsageMetrics => totalUsageAcc ?? new UsageMetrics();
    let lastVerifierStatus: VerifierStatus | null = null;
    let stepsUsed = 0;
    let pauseTurns = 0;
    let citationRetries = 0;
    let finalAnswer = "";
    let lastCallInjected = false;
    let wrapUpInjected = false;
    const parsedTp = parseW3cTraceparent(options.traceparent);
    let rootTraceId: string;
    let rootSpanId: string;
    let rootParentSpanId: string | null;
    let rootTraceparent: string;
    if (parsedTp !== null) {
      rootTraceId = parsedTp[0];
      rootParentSpanId = parsedTp[1];
      rootSpanId = parseOrMintTraceparent(null, { seedKey: `root:${runId}:child` })[1];
      rootTraceparent = formatW3cTraceparent(rootTraceId, rootSpanId, { sampled: true });
    } else {
      const minted = parseOrMintTraceparent(null, { seedKey: `root:${runId}` });
      rootTraceId = minted[0];
      rootSpanId = minted[1];
      rootTraceparent = minted[2];
      rootParentSpanId = null;
    }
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
    ): HarnessRunResult => {
      if (!fsm.is_terminal) {
        if (stopReason === StopReason.COMPLETED) {
          fsm.transition(TurnPhase.DONE, { reason: stopReason });
        } else if (stopReason === StopReason.REQUIRES_ACTION) {
          if (fsm.phase !== TurnPhase.WAITING_APPROVAL) {
            fsm.transition(TurnPhase.WAITING_APPROVAL, { reason: stopReason });
          }
        } else {
          fsm.transition(TurnPhase.FAILED, { reason: stopReason });
        }
      }
      return {
        run_id: runId,
        session_id: sessionId,
        stop_reason: stopReason,
        steps_used: stepsUsed,
        workspace_mutated: workspaceMutated,
        verifier_status: verifierStatus,
        verifier_attempts:
          runVerifier !== null && "attempts" in runVerifier
            ? Number((runVerifier as unknown as { attempts: number }).attempts)
            : 0,
        final_answer: finalAnswer,
        messages,
        total_usage: getTotalUsage(),
        exact_usd_spent: runBudget.settled_usd.toString(),
        events,
        final_phase: fsm.phase,
        phase_history: [...fsm.phase_history],
        trace_id: rootTraceId,
        traceparent: rootTraceparent,
      };
    };

    await runHooks.dispatch(HookEvent.SESSION_START, {
      session_id: sessionId,
      run_id: runId,
    });
    const safeUser = runFides.inspectUserInput(options.userInput);
    await runHooks.dispatch(HookEvent.USER_PROMPT_SUBMIT, { text: safeUser });

    const staticSysText =
      this.context_builder !== null
        ? this.context_builder.buildStaticPrefix()
        : this.system_preset.static_instructions;
    if (this.context_builder !== null) {
      const sysAudit = this.context_builder.auditStaticPrefix();
      if (sysAudit.exceeds_system_budget || sysAudit.volatility_warnings.length > 0) {
        emit("static_prefix_audit_warning", {
          system_tokens: sysAudit.system_prompt_tokens,
          budget_tokens: sysAudit.system_budget_tokens,
          volatility_warnings: [...sysAudit.volatility_warnings],
        });
      }
    }

    const priorHistory = (options.priorMessages ?? []).filter((m) => m.role !== "system");
    const sysMsg = createMessage({
      message_id: this.env.id_gen.nextId("sys"),
      role: "system",
      content: staticSysText,
      pinned: true,
    });
    const userMsg = createMessage({
      message_id: this.env.id_gen.nextId("usr"),
      role: "user",
      content: safeUser,
    });
    const messages: Message[] = [sysMsg, ...priorHistory, userMsg];
    if (this.transcript !== null) {
      // Only append newly produced messages (first-turn system + current user); never replay priorHistory O(N^2)!
      if (priorHistory.length === 0) {
        this.transcript.append({
          sessionId,
          tenantId: options.principal.tenant_id,
          message: sysMsg,
        });
      }
      this.transcript.append({
        sessionId,
        tenantId: options.principal.tenant_id,
        message: userMsg,
      });
    }
    const seenToolCallIds = new Set<string>();
    let skillAllowedTools: Set<string> | null = null;

    let finalOutcome: HarnessRunResult | null = null;
    try {
      while (stepsUsed < maxSteps) {
        if (ctrl.is_aborted) {
          finalOutcome = buildResult(StopReason.ABORTED, messages);
          return finalOutcome;
        }
        if (fsm.phase !== TurnPhase.PLANNING) {
          fsm.transition(TurnPhase.PLANNING, { reason: "next_step_plan" });
        }
        fsm.setPlanModeLocked(runPlanMode.mode === PermissionMode.PLAN);
        const turnRevision = ctrl.revision;

        for (const steerMsg of ctrl.drainSteers()) {
          const safeSteer = runFides.inspectUserInput(steerMsg);
          const steerMessage = createMessage({
            message_id: this.env.id_gen.nextId("steer"),
            role: "user",
            content: `<steer>${safeSteer}</steer>`,
          });
          messages.push(steerMessage);
          if (this.transcript !== null) {
            this.transcript.append({
              sessionId,
              tenantId: options.principal.tenant_id,
              message: steerMessage,
            });
          }
          emit("steer_injected", { text: safeSteer });
        }

        // Stage 8: Inject completed background tasks as standalone <task_notification> (NEVER reuse tool_use_id!)
        if (this.background_inbox !== null) {
          for (const bgItem of this.background_inbox.drainNowait()) {
            const notifText = String(bgItem["notification"] ?? "");
            if (!notifText) continue;
            const bgMsg = createMessage({
              message_id: this.env.id_gen.nextId("bgnotif"),
              role: "user",
              content: notifText,
            });
            messages.push(bgMsg);
            if (this.transcript !== null) {
              this.transcript.append({
                sessionId,
                tenantId: options.principal.tenant_id,
                message: bgMsg,
              });
            }
            emit("task_notification_injected", {
              task_id: String(bgItem["task_id"] ?? ""),
              tool_name: String(bgItem["tool_name"] ?? ""),
              status: String(bgItem["status"] ?? "completed"),
            });
          }
        }

        this.policy.control_plane.assertModelAllowed();
        const sortedToolKeys = Object.keys(runToolMap).sort();
        const allSpecs: ToolSpec[] = sortedToolKeys.map((k) => runToolMap[k]!.spec);
        const activeSpecs = runPlanMode.filterToolsForMode(allSpecs, {
          unattendedReadonly: options.unattendedReadonly,
        });
        let allowedToolNames: readonly string[] | null =
          runPlanMode.allowedToolNamesForMode(allSpecs);
        if (options.unattendedReadonly) {
          const roNames = activeSpecs.map((t) => t.name);
          const roSet = new Set(roNames);
          allowedToolNames =
            allowedToolNames !== null
              ? allowedToolNames.filter((n) => roSet.has(n))
              : roNames;
        }
        if (skillAllowedTools !== null) {
          const baseSet =
            allowedToolNames !== null
              ? new Set(allowedToolNames)
              : new Set(allSpecs.map((t) => t.name));
          allowedToolNames = allSpecs
            .filter((t) => baseSet.has(t.name) && skillAllowedTools!.has(t.name))
            .map((t) => t.name);
        }
        const effectiveAllowedSet: ReadonlySet<string> | null =
          allowedToolNames !== null
            ? new Set(allowedToolNames)
            : skillAllowedTools !== null
              ? skillAllowedTools
              : null;
        const activeModel = runPlanMode.activeModel();

        // Defensive 1:1 tool_call <-> tool_result pairing check before model call
        const pairCheck = validateToolCallPairing(messages);
        if (!pairCheck.valid) {
          const repaired = repairOrphanedToolCalls(messages);
          messages.splice(0, messages.length, ...repaired);
        }

        const inWrapUp = runBudget.isInWrapUpWindow();
        if (
          !inWrapUp &&
          !lastCallInjected &&
          maxSteps >= 3 &&
          stepsUsed === maxSteps - 2
        ) {
          lastCallInjected = true;
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("lastcall"),
              role: "user",
              content: LAST_CALL_CONVERGENCE_REMINDER,
            }),
          );
          emit("last_call_convergence_injected", { step: stepsUsed });
        }
        if (inWrapUp && !wrapUpInjected) {
          wrapUpInjected = true;
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("wrap"),
              role: "user",
              content: WRAP_UP_FINAL_REMINDER,
            }),
          );
          emit("wrap_up_final_reminder_injected", { step: stepsUsed });
        }

        const prevBreaks = runCompaction.cache_monitor.prefix_breaks;
        let prepared = runCompaction.prepareMessages({
          messages,
          step: stepsUsed,
          sortedToolNames: activeSpecs.map((t) => t.name),
          summaryId: `${runId}_${stepsUsed}`,
          tools: activeSpecs,
          seenToolCallIds,
        });
        if (runCompaction.cache_monitor.prefix_breaks > prevBreaks) {
          emit("prompt_cache_prefix_break", { step: stepsUsed });
        }

        // Tail dual-anchor: append ephemeral `<todo_recap>` at Dynamic Tail without mutating Static Prefix
        const todoTool = runToolMap["todo_write"];
        if (
          todoTool !== undefined &&
          "renderRecap" in todoTool &&
          typeof (todoTool as { renderRecap?: unknown }).renderRecap === "function"
        ) {
          const recapTxt = String(
            (todoTool as { renderRecap: () => string }).renderRecap() ?? "",
          ).trim();
          if (recapTxt && !prepared.slice(-2).some((m) => m.content.includes(recapTxt))) {
            prepared = [
              ...prepared,
              createMessage({
                message_id: this.env.id_gen.nextId("todo"),
                role: "user",
                content: recapTxt,
              }),
            ];
          }
        }

        const estIn = runCompaction.estimateTokens(prepared, { tools: activeSpecs });
        const toolChoice = inWrapUp ? "none" : "auto";
        const shardedKey = runCompaction.cache_monitor.policy_manager.buildShardedCacheKey({
          tenantId: options.principal.tenant_id,
          prefixBytes: Buffer.from(staticSysText + canonicalToolsJson(activeSpecs), "utf8"),
          shardSeed: sessionId,
        });
        const cacheHints = buildProviderCacheHints({
          provider: this.llm.provider_name,
          messages: prepared,
          promptCacheKey: shardedKey,
        });
        if (this.context_builder !== null && this.context_builder.shared_handbook.trim()) {
          cacheHints["shared_handbook"] = this.context_builder.shared_handbook.trim();
        }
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
            allowedTools: allowedToolNames,
            toolChoice,
            maxTokens: mMax,
            metadata: { provider_options: mOpts },
          });

        let billedModel = activeModel;
        let settledIntermediateUsage: UsageMetrics | null = null;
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
                settledIntermediateUsage =
                  settledIntermediateUsage === null
                    ? intermediateUsage
                    : addUsage(settledIntermediateUsage, intermediateUsage);
                await runBudget.settle(activeRes, intermediateUsage, {
                  actualModel: modelUsed,
                  incrementStep: false,
                });
              },
              onTokenEscalation: async (modelUsed, nextMaxTokens) => {
                await runBudget.release(activeRes);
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
                await runBudget.release(activeRes);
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
                  runCompaction,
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
              parent_span_id: rootSpanId,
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

        if (
          response.stop_reason === StopReason.ABORTED ||
          response.stop_reason === StopReason.BUDGET_EXCEEDED
        ) {
          await runBudget.blockFailClosed(
            activeRes,
            `Non-completed response: ${response.stop_reason}`,
          );
          finalOutcome = buildResult(response.stop_reason, messages);
          return finalOutcome;
        }

        const finalTurnUsage =
          settledIntermediateUsage !== null
            ? subUsage(response.usage, settledIntermediateUsage)
            : response.usage;
        const actualUsd = await runBudget.settle(activeRes, finalTurnUsage, {
          actualModel: billedModel,
        });
        for (const pm of prepared) {
          if (pm.tool_result !== null) {
            seenToolCallIds.add(pm.tool_result.call_id);
          }
        }
        runCompaction.calibrateAfterResponse(estIn, response.usage);
        if (ctrl.isStale(turnRevision)) {
          emit("stale_response_discarded", {
            observed_revision: turnRevision,
            current_revision: ctrl.revision,
          });
          if (ctrl.is_aborted) {
            finalOutcome = buildResult(StopReason.ABORTED, messages);
            return finalOutcome;
          }
          if (ctrl.rollback_requested) {
            const mergedTxt = ctrl.consumeRollbackMerge(options.userInput);
            messages.push(
              createMessage({
                message_id: this.env.id_gen.nextId("rbm"),
                role: "user",
                content: `<rollback_merge>${runFides.inspectUserInput(mergedTxt)}</rollback_merge>`,
              }),
            );
            emit("rollback_merge_applied", { revision: ctrl.revision });
          }
          continue;
        }
        const rawResponse = response;
        response = runFides.guardModelOutput(response);
        if (response !== rawResponse) {
          emit("output_blocked", {
            response_id: response.response_id,
            reason: response.message.content,
          });
        }
        let citationReworkNeeded = false;
        let citationNudge = "";
        if (this.evidence_registry !== null && response.message.content) {
          const [cleanedTxt, viols] = this.evidence_registry.verifyCitations(
            response.message.content,
            { tenantId: options.principal.tenant_id },
          );
          if (viols.length > 0) {
            emit("citation_violations", { violations: viols });
            if (
              this.retry_on_citation_violation &&
              !hasToolUse(response) &&
              citationRetries < this.max_citation_retries
            ) {
              citationRetries += 1;
              citationReworkNeeded = true;
              citationNudge = formatLinterPrompt({
                violation: `Unverified or missing evidence citations: ${viols.join("; ")}`,
                fix: "Re-answer citing ONLY verified chunk:// handles returned by evidence tools.",
                doc: "AGENTS.md#evidence",
              });
            } else {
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
        }

        this.otel.record(
          createGenAISpan({
            trace_id: rootTraceId,
            span_id: spanId,
            parent_span_id: rootSpanId,
            operation_name: "chat",
            status: "OK",
            cost_usd: actualUsd.toString(),
            attributes: {
              "gen_ai.request.model": sanitizeMetricLabel(response.model, {
                allowlist: this.otel.allowed_models,
              }),
              "gen_ai.response.finish_reason": response.stop_reason,
              "gen_ai.response.finish_reasons": [response.stop_reason],
            },
          }),
        );
        stepsUsed += 1;
        totalUsageAcc =
          totalUsageAcc === null ? response.usage : addUsage(totalUsageAcc, response.usage);
        if (citationReworkNeeded) {
          if (
            messages.length > 0 &&
            messages[messages.length - 1]!.message_id.startsWith("cit_")
          ) {
            messages.pop();
          }
          messages.push(
            createMessage({
              message_id: this.env.id_gen.nextId("cit"),
              role: "user",
              content: citationNudge,
            }),
          );
          continue;
        }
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
          finalOutcome = buildResult(StopReason.PAUSE_TURN, messages);
          return finalOutcome;
        }
        if (response.stop_reason === StopReason.MAX_TOKENS && !hasToolUse(response)) {
          if (recovery.max_tokens_continuations < 3) {
            recovery.max_tokens_continuations += 1;
            emit("max_tokens_continuation", {
              attempt: recovery.max_tokens_continuations,
              step: stepsUsed,
            });
            const contMsg = createMessage({
              message_id: this.env.id_gen.nextId("cont"),
              role: "user",
              content: CONTINUATION_PROMPT,
            });
            messages.push(contMsg);
            if (this.transcript !== null) {
              this.transcript.append({
                sessionId,
                tenantId: options.principal.tenant_id,
                message: contMsg,
              });
            }
            continue;
          }
          emit("max_tokens_limit_reached", {
            attempts: recovery.max_tokens_continuations,
            step: stepsUsed,
          });
          finalOutcome = buildResult(StopReason.MAX_TOKENS, messages);
          return finalOutcome;
        }

        // SOLE continuation truth: hasToolUse(response)
        if (hasToolUse(response)) {
          const hasWriteTc = response.message.tool_calls.some((tc) => {
            const tObj = Object.hasOwn(this.tool_map, tc.name) ? this.tool_map[tc.name] : undefined;
            return (
              tObj !== undefined &&
              (tObj.spec.mutates_workspace || tObj.spec.permission_tier !== PermissionTier.L0_READ)
            );
          });
          if (!(hasWriteTc && fsm.plan_mode_locked)) {
            fsm.transition(TurnPhase.ACTING, {
              reason: "execute_tool_batch",
              isWriteAction: hasWriteTc,
            });
          }

          const committedIds = new Set<string>();
          const commitResults = (batch: readonly ToolResult[]): void => {
            for (const tr of batch) {
              if (committedIds.has(tr.call_id)) continue;
              committedIds.add(tr.call_id);
              emit("tool_executed", {
                tool: tr.tool_name,
                ok: tr.envelope.ok,
                call_id: tr.call_id,
              });
              if (
                tr.envelope.ok &&
                tr.envelope.data &&
                typeof tr.envelope.data === "object" &&
                "async_task_card" in (tr.envelope.data as Record<string, unknown>)
              ) {
                const d = tr.envelope.data as Record<string, unknown>;
                const cardObj = d["async_task_card"];
                if (cardObj && typeof cardObj === "object" && !Array.isArray(cardObj)) {
                  const validated = validateUiCard(cardObj as Record<string, unknown>);
                  emit("ui_card", {
                    card: validated.surface,
                    task_id: String(d["task_id"] ?? ""),
                    tool: tr.tool_name,
                  });
                }
              }
              if (
                tr.tool_name === "activate_skill" &&
                tr.envelope.ok &&
                tr.envelope.data &&
                typeof tr.envelope.data === "object"
              ) {
                const payload = tr.envelope.data as Record<string, unknown>;
                const rawAllowed = payload["allowed_tools"];
                if (Array.isArray(rawAllowed) && rawAllowed.length > 0) {
                  const narrowed = new Set(
                    rawAllowed.map((x) => String(x).trim()).filter(Boolean),
                  );
                  narrowed.add("activate_skill");
                  skillAllowedTools =
                    skillAllowedTools === null
                      ? narrowed
                      : new Set([...skillAllowedTools].filter((n) => narrowed.has(n)));
                }
                emit("skill_activated", {
                  name: String(payload["name"] ?? ""),
                  context_fork: Boolean(payload["context_fork"] ?? false),
                  allowed_tools: skillAllowedTools ? [...skillAllowedTools].sort() : null,
                });
              }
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

          const appendOrphans = (errorCode: string, hint: string): void => {
            const missing: ToolResult[] = [];
            for (const tc of response.message.tool_calls) {
              if (committedIds.has(tc.call_id)) continue;
              missing.push(
                createToolResult({
                  call_id: tc.call_id,
                  tool_name: tc.name,
                  envelope: ToolResultEnvelope.failure({ errorCode, hint }),
                  is_error: true,
                }),
              );
            }
            commitResults(missing);
          };

          // Option A Pre-Write Auto Checkpoint: snapshot workspace + message index before mutating writes
          if (
            this.checkpointer !== null &&
            this.auto_checkpoint_before_write &&
            response.message.tool_calls.some((tc) => {
              const tObj = Object.hasOwn(this.tool_map, tc.name)
                ? this.tool_map[tc.name]
                : undefined;
              return tObj !== undefined && tObj.spec.mutates_workspace;
            })
          ) {
            const cpId = `cp_${runId}_${stepsUsed}`;
            const cpHash = await this.checkpointer.capture(cpId, {
              messageIndex: messages.length - 1,
              messageId: response.message.message_id,
              reason: "pre_write_auto",
            });
            emit("workspace_checkpoint_captured", {
              checkpoint_id: cpId,
              tree_or_hash: cpHash,
              message_index: messages.length - 1,
              message_id: response.message.message_id,
            });
          }

          try {
            const batchOut = await executeToolBatchWithBarrier({
              host: runHost,
              toolCalls: response.message.tool_calls,
              sortedToolKeys,
              principal: options.principal,
              parallelReads,
              receiptsByTool: options.receiptsByTool ?? null,
              runFides,
              runDoomLoop,
              traceId: rootTraceId,
              parentSpanId: spanId,
              toolFallbacks: this.tool_fallbacks,
              agentScopes: options.agentScopes ?? null,
              nonInteractive: options.nonInteractive ?? false,
              userIntent: safeUser,
              consecaAllowed: effectiveAllowedSet,
              unattendedReadonly: Boolean(options.unattendedReadonly),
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
            // L1 Anti-Drift TodoWrite stale-turn reminder (injects `<reminder>` after 3 tool turns without update)
            const todoToolObj = Object.hasOwn(runToolMap, "todo_write")
              ? (runToolMap["todo_write"] as unknown as {
                  recordToolTurn?: (opts: { updatedTodo: boolean }) => number;
                  consumeStaleReminder?: () => string | null;
                })
              : undefined;
            if (
              todoToolObj &&
              typeof todoToolObj.recordToolTurn === "function" &&
              typeof todoToolObj.consumeStaleReminder === "function"
            ) {
              const updatedTodo = batchOut.results.some(
                (tr) => tr.tool_name === "todo_write" && tr.envelope.ok,
              );
              todoToolObj.recordToolTurn({ updatedTodo });
              const remTxt = todoToolObj.consumeStaleReminder();
              if (remTxt && remTxt.trim()) {
                messages.push(
                  createMessage({
                    message_id: this.env.id_gen.nextId("rem"),
                    role: "user",
                    content: remTxt,
                  }),
                );
                emit("todo_stale_reminder_injected", { step: stepsUsed });
              }
            }
          } catch (exc) {
            if (exc instanceof LoopDetectedError) {
              emit("loop_detected", { error_code: exc.error_code, message: exc.message });
              appendOrphans("LOOP_DETECTED", exc.message);
              finalOutcome = buildResult(StopReason.LOOP_DETECTED, messages);
              return finalOutcome;
            }
            if (exc instanceof ApprovalRequiredError) {
              const pendingToolName = exc.ticket_id.startsWith("apv_")
                ? exc.ticket_id.slice(4)
                : exc.ticket_id;
              const matchedTc =
                response.message.tool_calls.find((tc) => tc.name === pendingToolName) ??
                response.message.tool_calls.find((tc) => !committedIds.has(tc.call_id));
              emit("approval_required", {
                ticket_id: exc.ticket_id,
                tool_name: pendingToolName,
                call_id: matchedTc?.call_id ?? null,
                tool_arguments: matchedTc ? { ...matchedTc.arguments } : {},
                action_digest: exc.action_digest,
                message: exc.message,
              });
              appendOrphans("APPROVAL_REQUIRED", exc.message);
              finalOutcome = buildResult(StopReason.REQUIRES_ACTION, messages);
              return finalOutcome;
            }
            if (exc instanceof BudgetExceededError) {
              emit("budget_exceeded", { error_code: exc.error_code, message: exc.message });
              appendOrphans("BUDGET_EXCEEDED", exc.message);
              finalOutcome = buildResult(StopReason.BUDGET_EXCEEDED, messages);
              return finalOutcome;
            }
            if (exc instanceof ReceiptVerificationError) {
              emit("receipt_verification_failed", {
                error_code: exc.error_code,
                message: exc.message,
              });
              appendOrphans("RECEIPT_VERIFICATION_FAILED", exc.message);
              finalOutcome = buildResult(StopReason.ABORTED, messages);
              return finalOutcome;
            }
            appendOrphans("TURN_INTERRUPTED", "Tool execution interrupted.");
            throw exc;
          }
          continue;
        }

        // No tool calls -> Mandatory Stop Hook + External Ground-Truth Verifier Gate!
        try {
          await runHooks.dispatch(HookEvent.STOP, { workspace_mutated: workspaceMutated });
        } catch (exc) {
          if (exc instanceof HookBlockedError) {
            if (runHooks.stop_blocks_count > runHooks.stop_hook_block_cap) {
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

        if (runVerifier !== null) {
          const vRes = await runVerifier.verify({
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
            if (vRes.status === VerifierStatus.DEFER) {
              finalAnswer = vRes.summary || "Goal verification deferred to human operator.";
              finalOutcome = buildResult(StopReason.REQUIRES_ACTION, messages, VerifierStatus.DEFER);
              return finalOutcome;
            }
            if (
              vRes.status === VerifierStatus.LIMIT ||
              vRes.status === VerifierStatus.FAILED ||
              vRes.status === VerifierStatus.ERROR
            ) {
              finalOutcome = buildResult(StopReason.VERIFIER_LIMIT, messages, vRes.status);
              return finalOutcome;
            }
            // Anti-reflection-inflation: prune superseded verbose draft & prior nudge, keep concise lessons
            if (
              messages.length > 0 &&
              messages[messages.length - 1]!.message_id === response.message.message_id
            ) {
              messages.pop();
            }
            if (
              messages.length > 0 &&
              messages[messages.length - 1]!.message_id.startsWith("ver_")
            ) {
              messages.pop();
            }
            let feedbackBody = vRes.feedback_prompt || `Verification failed: ${vRes.summary}`;
            const condensed = vRes.evidence["condensed_lessons"];
            if (Array.isArray(condensed) && condensed.length > 0) {
              const lessonsXml = `\n<reflection_lessons>\n${condensed
                .slice(-3)
                .map((item) => `- ${String(item)}`)
                .join("\n")}\n</reflection_lessons>`;
              feedbackBody = `${feedbackBody}${lessonsXml}`;
            }
            messages.push(
              createMessage({
                message_id: this.env.id_gen.nextId("ver"),
                role: "user",
                content: feedbackBody,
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
          parent_span_id: rootParentSpanId,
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
            "meowharness.final_phase": fsm.phase,
            over_budget: finalOutcome?.stop_reason === StopReason.BUDGET_EXCEEDED,
          },
        }),
      );
      this.otel.forceFlush();
      try {
        await runHooks.dispatch(HookEvent.SESSION_END, {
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
