/**
 * Slot 3: Retry, Cross-Provider Failover, 7-Tier Router, 5 Model Slots, Rate Limiter & Circuit Breaker.
 */

import {
  BidirectionalFallbackPolicy,
  BreakerState as CoreBreakerState,
  ThreeStateCircuitBreaker as CoreThreeStateCircuitBreaker,
  cleanOptionsForFallback as coreCleanOptionsForFallback,
  hasUnterminatedJsonString,
  validatePinnedModelId,
} from "@meowai/core";

import {
  CircuitOpenError,
  ErrorClass,
  MeowFlowError,
  TransientInfraError,
} from "../../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  StopReason,
  type ToolResult,
  UsageMetrics,
  createMessage,
  createModelResponse,
} from "../../domain/models.js";
import {
  type ClockPort,
  type RngPort,
  SystemClock,
  SystemRng,
} from "../../domain/ports.js";
import { BaseCapability, type ModelCallNext, type ToolCallNext } from "../bus.js";
import {
  type ModelRequest,
  type RunContext,
  type ToolExecutionRequest,
  createModelRequest,
} from "../context.js";

export enum ModelSlot {
  LLM = "llm",
  EMBEDDING = "embedding",
  RERANK = "rerank",
  STT = "stt",
  TTS = "tts",
}

export interface ModelSlotEntry {
  readonly slot: ModelSlot;
  readonly provider: string;
  readonly model: string;
  readonly is_reasoning_model: boolean;
}

export function createModelSlotEntry(input: {
  slot: ModelSlot;
  provider: string;
  model: string;
  is_reasoning_model?: boolean;
}): ModelSlotEntry {
  return Object.freeze({
    slot: input.slot,
    provider: input.provider,
    model: input.model,
    is_reasoning_model: input.is_reasoning_model ?? false,
  });
}

export class ModelSlotRegistry {
  private readonly slots = new Map<ModelSlot, ModelSlotEntry>();

  public bind(entry: ModelSlotEntry): void {
    validatePinnedModelId(entry.model, { strict: true });
    if (entry.slot === ModelSlot.EMBEDDING && entry.is_reasoning_model) {
      throw new Error(
        `Cannot bind reasoning model '${entry.model}' into EMBEDDING slot`,
      );
    }
    this.slots.set(entry.slot, entry);
  }

  public get(slot: ModelSlot): ModelSlotEntry {
    const entry = this.slots.get(slot);
    if (!entry) {
      throw new Error(`Model slot '${slot}' is not bound`);
    }
    return entry;
  }
}

export function hasUnterminatedString(text: string): boolean {
  return hasUnterminatedJsonString(text);
}

export function safeJsonRepair(text: string): Record<string, unknown> {
  let cleaned = text.trim();
  if (cleaned.startsWith("```")) {
    cleaned = cleaned.replace(/^```(?:json)?\s*|\s*```$/gi, "");
  }
  if (hasUnterminatedString(cleaned)) {
    throw new Error(
      "Refusing JSON repair on truncated output with unterminated string literal",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch {
    const fixed = cleaned.replace(/(?<!\\)\\(?!["\\/bfnrtu])/g, "\\\\");
    parsed = JSON.parse(fixed);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected JSON object");
  }
  return parsed as Record<string, unknown>;
}

const EXTRA_PROVIDER_OPT_KEYS = new Set([
  "cache_breakpoints",
  "cache_point_indices",
  "ttl_order",
  "prompt_cache_key",
  "prompt_cache_retention",
  "single_chunk_filler",
]);

export function stripProviderSpecificStateForFallback(
  request: ModelRequest,
  options: { targetProvider: string; targetModel: string },
): ModelRequest {
  const [cleanedOpts] = coreCleanOptionsForFallback(structuredClone(request.provider_options));
  for (const k of EXTRA_PROVIDER_OPT_KEYS) {
    delete cleanedOpts[k];
  }
  const cleanedMessages: Message[] = request.messages.map((msg) => {
    if (msg.reasoning_blocks.length > 0) {
      const kept = msg.reasoning_blocks.filter(
        (rb) => rb.provider === options.targetProvider && !rb.redacted,
      );
      return createMessage({
        ...msg,
        reasoning_blocks: kept,
      });
    }
    return msg;
  });

  return createModelRequest({
    model: options.targetModel,
    provider: options.targetProvider,
    messages: cleanedMessages,
    tools: request.tools,
    allowed_tools: request.allowed_tools,
    tool_choice: request.tool_choice,
    max_tokens: request.max_tokens,
    temperature: request.temperature,
    provider_options: cleanedOpts,
    metadata: structuredClone(request.metadata),
  });
}

export enum DegradationLevel {
  L0_FRONTIER = "L0_FRONTIER",
  L1_SMALL = "L1_SMALL",
  L2_CACHE_FAQ = "L2_CACHE_FAQ",
  L3_STATIC_HUMAN = "L3_STATIC_HUMAN",
}

export interface RouteDecision {
  tier: string;
  target_provider: string;
  target_model: string;
  requires_human_review: boolean;
  reason: string;
}

export class SevenTierModelRouter {
  public readonly small_model: readonly [string, string];
  public readonly frontier_model: readonly [string, string];
  public readonly system1_model: readonly [string, string];
  public readonly conflict_margin_threshold: number;
  public readonly min_confidence_threshold: number;

  public constructor(
    options: {
      smallModel?: readonly [string, string];
      frontierModel?: readonly [string, string];
      system1Model?: readonly [string, string];
      conflictMarginThreshold?: number;
      minConfidenceThreshold?: number;
    } = {},
  ) {
    this.small_model = options.smallModel ?? ["scripted", "small-default"];
    this.frontier_model = options.frontierModel ?? ["scripted", "frontier-default"];
    this.system1_model = options.system1Model ?? ["scripted", "system1-jev"];
    this.conflict_margin_threshold = options.conflictMarginThreshold ?? 0.15;
    this.min_confidence_threshold = options.minConfidenceThreshold ?? 0.4;
  }

  public route(options: {
    query: string;
    override?: readonly [string, string] | null;
    classifierScores?: readonly (readonly [string, number])[] | null;
    degradationLevel?: DegradationLevel;
  }): RouteDecision {
    const degradationLevel = options.degradationLevel ?? DegradationLevel.L0_FRONTIER;
    if (options.override) {
      return {
        tier: "override",
        target_provider: options.override[0],
        target_model: options.override[1],
        requires_human_review: false,
        reason: "Explicit caller override",
      };
    }
    if (degradationLevel === DegradationLevel.L1_SMALL) {
      return {
        tier: "degraded_small",
        target_provider: this.small_model[0],
        target_model: this.small_model[1],
        requires_human_review: false,
        reason: "Active L1_SMALL degradation policy",
      };
    }
    if (
      degradationLevel === DegradationLevel.L2_CACHE_FAQ ||
      degradationLevel === DegradationLevel.L3_STATIC_HUMAN
    ) {
      return {
        tier: degradationLevel.toLowerCase(),
        target_provider: "static",
        target_model: "fallback_human",
        requires_human_review: degradationLevel === DegradationLevel.L3_STATIC_HUMAN,
        reason: `Active ${degradationLevel} degradation policy`,
      };
    }

    if (/^(?<![\p{L}\p{N}_])(?:ping|health|status)(?![\p{L}\p{N}_])/iu.test(options.query.trim())) {
      return {
        tier: "regex_rule",
        target_provider: this.small_model[0],
        target_model: this.small_model[1],
        requires_human_review: false,
        reason: "Matched deterministic fast-path rule",
      };
    }

    if (options.classifierScores && options.classifierScores.length > 0) {
      const ranked = [...options.classifierScores].sort((a, b) => b[1] - a[1]);
      const [top1Label, top1Score] = ranked[0]!;
      const top2Score = ranked.length > 1 ? ranked[1]![1] : 0.0;
      if (
        top1Score < this.min_confidence_threshold ||
        top1Score - top2Score < this.conflict_margin_threshold
      ) {
        return {
          tier: "classifier_conflict_gate",
          target_provider: this.frontier_model[0],
          target_model: this.frontier_model[1],
          requires_human_review: true,
          reason:
            `Classifier ambiguous (top1=${top1Score.toFixed(2)}, margin=${(top1Score - top2Score).toFixed(2)}); ` +
            "escalated for review",
        };
      }
      if (top1Label === "faq" || top1Label === "simple_lookup") {
        return {
          tier: "system1_fast",
          target_provider: this.system1_model[0],
          target_model: this.system1_model[1],
          requires_human_review: false,
          reason: `High-confidence simple intent '${top1Label}'`,
        };
      }
    }

    if (
      options.query.length <= 60 &&
      !["审批", "折扣", "ROI", "故障", "补偿", "contract", "audit"].some((kw) =>
        options.query.includes(kw),
      )
    ) {
      return {
        tier: "small_default",
        target_provider: this.small_model[0],
        target_model: this.small_model[1],
        requires_human_review: false,
        reason: "Short non-critical prompt routed to small tier",
      };
    }
    return {
      tier: "frontier_default",
      target_provider: this.frontier_model[0],
      target_model: this.frontier_model[1],
      requires_human_review: false,
      reason: "Complex reasoning / high-stakes workflow routed to frontier",
    };
  }
}

export class DualBucketRateLimiter {
  public readonly rpm_limit: number;
  public readonly tpm_limit: number;
  private readonly clock: ClockPort;
  private windowStart: number | null = null;
  private usedRequests = 0;
  private usedTokens = 0;

  public constructor(
    options: { rpmLimit?: number; tpmLimit?: number; clock?: ClockPort } = {},
  ) {
    this.rpm_limit = options.rpmLimit ?? 60;
    this.tpm_limit = options.tpmLimit ?? 200_000;
    this.clock = options.clock ?? new SystemClock();
  }

  private maybeResetWindow(): void {
    const now = this.clock.monotonicSeconds();
    if (this.windowStart === null || now - this.windowStart >= 60.0) {
      this.windowStart = now;
      this.usedRequests = 0;
      this.usedTokens = 0;
    }
  }

  public reserve(estimatedTokens: number): void {
    this.maybeResetWindow();
    if (this.usedRequests + 1 > this.rpm_limit) {
      throw new TransientInfraError(
        `RPM limit reached (${this.usedRequests}/${this.rpm_limit})`,
        { errorCode: "RPM_LIMIT", statusCode: 429, retryAfterSeconds: 1.0 },
      );
    }
    if (this.usedTokens + estimatedTokens > this.tpm_limit) {
      throw new TransientInfraError(
        `TPM limit reached (${this.usedTokens + estimatedTokens}/${this.tpm_limit})`,
        { errorCode: "TPM_LIMIT", statusCode: 429, retryAfterSeconds: 1.0 },
      );
    }
    this.usedRequests += 1;
    this.usedTokens += estimatedTokens;
  }

  public reconcile(options: { estimatedTokens: number; actualTokens: number }): void {
    const delta = options.actualTokens - options.estimatedTokens;
    this.usedTokens = Math.max(0, this.usedTokens + delta);
  }
}

export class ToolCircuitBreaker {
  public readonly failure_threshold: number;
  public readonly cooldown_seconds: number;
  private readonly clock: ClockPort;
  private readonly breakers = new Map<string, CoreThreeStateCircuitBreaker>();
  private readonly openUntil = new Map<string, number>();

  public constructor(
    options: {
      failureThreshold?: number;
      cooldownSeconds?: number;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.failure_threshold = options.failureThreshold ?? 3;
    this.cooldown_seconds = options.cooldownSeconds ?? 300.0;
    this.clock = options.clock ?? new SystemClock();
  }

  private getBreaker(toolName: string): CoreThreeStateCircuitBreaker {
    let br = this.breakers.get(toolName);
    if (!br) {
      br = new CoreThreeStateCircuitBreaker({
        failureThreshold: this.failure_threshold,
        cooldownSeconds: this.cooldown_seconds,
        clock: () => this.clock.monotonicSeconds(),
      });
      this.breakers.set(toolName, br);
    }
    return br;
  }

  public assertClosed(toolName: string): void {
    const br = this.breakers.get(toolName);
    if (!br) return;
    if (!br.allowRequest()) {
      const until = this.openUntil.get(toolName) ?? this.clock.monotonicSeconds();
      throw new CircuitOpenError(toolName, Math.max(0, until - this.clock.monotonicSeconds()));
    }
  }

  public recordSuccess(toolName: string): void {
    this.getBreaker(toolName).recordSuccess();
    this.openUntil.delete(toolName);
  }

  public recordFailure(toolName: string): boolean {
    const state = this.getBreaker(toolName).recordFailure();
    if (state === CoreBreakerState.OPEN) {
      this.openUntil.set(toolName, this.clock.monotonicSeconds() + this.cooldown_seconds);
      return true;
    }
    return false;
  }
}

export interface RecoveryState {
  attempts: number;
  consecutive_529: number;
  max_tokens_escalations: number;
  used_fallback: boolean;
}

function sleepSeconds(seconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.round(seconds * 1000)));
}

export class ResilienceAndGatewayCapability extends BaseCapability {
  public override readonly capability_id = "gateway_resilience";
  public override readonly runs_after = [
    "observability",
    "budget_and_loop",
    "security_guardrails",
    "context_compaction",
  ] as const;
  public override readonly runs_before = ["policy_authz", "verifier_gate"] as const;

  public readonly max_transient_retries: number;
  public readonly base_backoff_seconds: number;
  public readonly max_backoff_seconds: number;
  public readonly fallback_target: readonly [string, string] | null;
  public readonly fallback_on_refusal: boolean;
  public readonly enable_auto_routing: boolean;
  public readonly router: SevenTierModelRouter;
  public readonly rate_limiter: DualBucketRateLimiter;
  public readonly circuit_breaker: ToolCircuitBreaker;
  private readonly fallbackPolicy: BidirectionalFallbackPolicy | null;
  private readonly rng: RngPort;
  public degradation_level: DegradationLevel = DegradationLevel.L0_FRONTIER;

  public constructor(
    options: {
      maxTransientRetries?: number;
      baseBackoffSeconds?: number;
      maxBackoffSeconds?: number;
      fallbackTarget?: readonly [string, string] | null;
      fallbackOnRefusal?: boolean;
      enableAutoRouting?: boolean;
      router?: SevenTierModelRouter | null;
      rateLimiter?: DualBucketRateLimiter | null;
      circuitBreaker?: ToolCircuitBreaker | null;
      rng?: RngPort | null;
    } = {},
  ) {
    super();
    this.max_transient_retries = options.maxTransientRetries ?? 3;
    this.base_backoff_seconds = options.baseBackoffSeconds ?? 0.5;
    this.max_backoff_seconds = options.maxBackoffSeconds ?? 32.0;
    this.fallback_target =
      options.fallbackTarget !== undefined
        ? options.fallbackTarget
        : ["fallback", "fallback-frontier"];
    this.fallback_on_refusal = options.fallbackOnRefusal ?? true;
    this.enable_auto_routing = options.enableAutoRouting ?? false;
    this.router = options.router ?? new SevenTierModelRouter();
    this.rate_limiter = options.rateLimiter ?? new DualBucketRateLimiter();
    this.circuit_breaker = options.circuitBreaker ?? new ToolCircuitBreaker();
    this.fallbackPolicy =
      this.fallback_target !== null
        ? new BidirectionalFallbackPolicy({
            fallbackProvider: this.fallback_target[0],
            fallbackModel: this.fallback_target[1],
            consecutive5xxThreshold: 2,
          })
        : null;
    this.rng = options.rng ?? new SystemRng();
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    if (!this.enable_auto_routing && request.metadata["auto_route"] !== true) {
      return request;
    }
    const lastUser = [...request.messages].reverse().find((m) => m.role === "user");
    const query = lastUser?.content ?? "";
    const scores = Array.isArray(request.metadata["classifier_scores"])
      ? (request.metadata["classifier_scores"] as Array<readonly [string, number]>)
      : null;
    const decision = this.router.route({
      query,
      classifierScores: scores,
      degradationLevel: this.degradation_level,
    });
    if (decision.target_provider !== "static") {
      request.provider = decision.target_provider;
      request.model = decision.target_model;
    }
    ctx.metadata["route_decision"] = decision;
    ctx.emitEvent("model_routed", {
      tier: decision.tier,
      provider: decision.target_provider,
      model: decision.target_model,
      requires_human_review: decision.requires_human_review,
    });
    return request;
  }

  private computeBackoff(attempt: number, retryAfter: number | null): number {
    if (retryAfter !== null && retryAfter >= 0) {
      return Math.min(retryAfter, this.max_backoff_seconds);
    }
    const cap = Math.min(this.base_backoff_seconds * 2 ** attempt, this.max_backoff_seconds);
    return cap * this.rng.random();
  }

  public override async wrapModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    callNext: ModelCallNext,
  ): Promise<ModelResponse> {
    const recovery: RecoveryState = {
      attempts: 0,
      consecutive_529: 0,
      max_tokens_escalations: 0,
      used_fallback: false,
    };
    const pristine = createModelRequest({
      model: request.model,
      provider: request.provider,
      messages: [...request.messages],
      tools: request.tools,
      allowed_tools: request.allowed_tools,
      tool_choice: request.tool_choice,
      max_tokens: request.max_tokens,
      temperature: request.temperature,
      provider_options: structuredClone(request.provider_options),
      metadata: structuredClone(request.metadata),
    });
    let activeReq = request;
    let accumulatedDiscardedUsage: UsageMetrics | null = null;

    const combineUsage = (prev: UsageMetrics | null, next: UsageMetrics): UsageMetrics => {
      if (prev === null) return next;
      return new UsageMetrics({
        input_tokens: prev.input_tokens + next.input_tokens,
        output_tokens: prev.output_tokens + next.output_tokens,
        reasoning_tokens: prev.reasoning_tokens + next.reasoning_tokens,
        cache_read_tokens: prev.cache_read_tokens + next.cache_read_tokens,
        cache_write_tokens: prev.cache_write_tokens + next.cache_write_tokens,
        iterations: prev.iterations + next.iterations,
      });
    };

    for (;;) {
      const estTokens =
        Math.max(
          1,
          Math.floor(activeReq.messages.reduce((acc, m) => acc + m.content.length, 0) / 4),
        ) + activeReq.max_tokens;
      let response: ModelResponse;
      try {
        this.rate_limiter.reserve(estTokens);
        response = await callNext(ctx, activeReq);
        this.rate_limiter.reconcile({
          estimatedTokens: estTokens,
          actualTokens: response.usage.total_tokens,
        });
      } catch (err) {
        if (err instanceof TransientInfraError) {
          recovery.attempts += 1;
          if (err.status_code === 529) {
            recovery.consecutive_529 += 1;
          } else {
            recovery.consecutive_529 = 0;
          }

          if (
            recovery.consecutive_529 >= 2 &&
            this.fallback_target !== null &&
            !recovery.used_fallback
          ) {
            const [targetProvider, targetModel] = this.fallback_target;
            activeReq = stripProviderSpecificStateForFallback(pristine, {
              targetProvider,
              targetModel,
            });
            recovery.used_fallback = true;
            ctx.emitEvent("model_failover_triggered", {
              from_model: pristine.model,
              to_provider: targetProvider,
              to_model: targetModel,
              consecutive_529: recovery.consecutive_529,
            });
            continue;
          }

          if (recovery.attempts > this.max_transient_retries) {
            throw err;
          }

          const delay = this.computeBackoff(recovery.attempts - 1, err.retry_after_seconds);
          ctx.emitEvent("transient_retry_scheduled", {
            attempt: recovery.attempts,
            delay_s: Number(delay.toFixed(4)),
            status: err.status_code,
          });
          if (delay > 0) {
            await sleepSeconds(delay);
          }
          continue;
        }
        if (err instanceof MeowFlowError) {
          if (
            err.error_class === ErrorClass.TERMINAL_BUSINESS ||
            err.error_class === ErrorClass.FATAL_SECURITY
          ) {
            throw err;
          }
          throw err;
        }
        throw err;
      }

      if (response.stop_reason === StopReason.REFUSAL) {
        if (this.fallback_on_refusal && this.fallbackPolicy !== null && !recovery.used_fallback) {
          const decision = this.fallbackPolicy.evaluate({
            stopReason: "refusal",
            alreadyUsedFallback: recovery.used_fallback,
          });
          if (decision.should_fallback && decision.target_provider && decision.target_model) {
            accumulatedDiscardedUsage = combineUsage(accumulatedDiscardedUsage, response.usage);
            ctx.scope.aux_usage.push(response.usage);
            activeReq = stripProviderSpecificStateForFallback(pristine, {
              targetProvider: decision.target_provider,
              targetModel: decision.target_model,
            });
            recovery.used_fallback = true;
            ctx.emitEvent("model_refusal_fallback_triggered", {
              from_model: pristine.model,
              to_provider: decision.target_provider,
              to_model: decision.target_model,
            });
            continue;
          }
        }
        if (accumulatedDiscardedUsage !== null) {
          return createModelResponse({
            ...response,
            usage: combineUsage(accumulatedDiscardedUsage, response.usage),
          });
        }
        return response;
      }

      if (
        response.stop_reason === StopReason.MAX_TOKENS &&
        recovery.max_tokens_escalations < 1
      ) {
        recovery.max_tokens_escalations += 1;
        // Bill the discarded MAX_TOKENS call by preserving its usage across escalation!
        accumulatedDiscardedUsage = combineUsage(accumulatedDiscardedUsage, response.usage);
        ctx.scope.aux_usage.push(response.usage);
        activeReq.max_tokens = Math.min(activeReq.max_tokens * 2, 16_384);
        ctx.emitEvent("max_tokens_escalated", {
          new_max_tokens: activeReq.max_tokens,
          discarded_tokens: response.usage.total_tokens,
        });
        continue;
      }

      if (accumulatedDiscardedUsage !== null) {
        return createModelResponse({
          ...response,
          usage: combineUsage(accumulatedDiscardedUsage, response.usage),
        });
      }
      return response;
    }
  }

  public override async wrapToolExecute(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    callNext: ToolCallNext,
  ): Promise<ToolResult> {
    const toolName = toolReq.call.name;
    this.circuit_breaker.assertClosed(toolName);
    const result = await callNext(ctx, toolReq);
    if (result.is_error || !result.envelope.ok) {
      const tripped = this.circuit_breaker.recordFailure(toolName);
      if (tripped) {
        ctx.emitEvent("tool_circuit_opened", { tool_name: toolName });
      }
    } else {
      this.circuit_breaker.recordSuccess(toolName);
    }
    return result;
  }
}
