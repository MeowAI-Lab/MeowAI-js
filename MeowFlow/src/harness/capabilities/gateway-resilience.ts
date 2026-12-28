/**
 * Slot 3: Retry, Cross-Provider Failover, 7-Tier Router, 5 Model Slots, Rate Limiter & Circuit Breaker.
 */

import {
  BidirectionalFallbackPolicy,
  CONTINUATION_PROMPT,
  BreakerState as CoreBreakerState,
  ThreeStateCircuitBreaker as CoreThreeStateCircuitBreaker,
  DegradationLevel,
  type UnifiedModelRouter,
  cleanOptionsForFallback as coreCleanOptionsForFallback,
  hasUnterminatedJsonString,
  isCircuitBreakerFault,
  resolveModelCapabilities,
  safeJsonParseAndRepair,
  validatePinnedModelId,
} from "@meowai/core";

import {
  ApprovalRequiredError,
  CircuitOpenError,
  ErrorClass,
  MeowFlowError,
  PolicyDeniedError,
  TransientInfraError,
} from "../../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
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
  sha256Hex,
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
    const caps = resolveModelCapabilities(entry.provider, entry.model);
    const effReasoning = entry.is_reasoning_model || caps.is_reasoning_model;
    if (entry.slot === ModelSlot.EMBEDDING && effReasoning) {
      throw new Error(
        `Cannot bind reasoning model '${entry.model}' into EMBEDDING slot`,
      );
    }
    if (entry.slot === ModelSlot.LLM && caps.slot !== "llm") {
      throw new Error(
        `Cannot bind non-LLM (${caps.slot}) model '${entry.model}' into LLM slot`,
      );
    }
    if (
      entry.slot === ModelSlot.EMBEDDING ||
      entry.slot === ModelSlot.RERANK ||
      entry.slot === ModelSlot.STT ||
      entry.slot === ModelSlot.TTS
    ) {
      if (caps.slot !== "llm" && caps.slot !== entry.slot) {
        throw new Error(
          `Cannot bind '${caps.slot}' model '${entry.model}' into ${entry.slot.toUpperCase()} slot`,
        );
      }
      if (entry.slot !== ModelSlot.EMBEDDING && effReasoning) {
        throw new Error(
          `Cannot bind reasoning model '${entry.model}' into ${entry.slot.toUpperCase()} slot`,
        );
      }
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

  public assertLlmCompatible(provider: string, model: string): void {
    const caps = resolveModelCapabilities(provider, model);
    if (caps.slot !== "llm") {
      throw new Error(
        `Model '${model}' belongs to slot '${caps.slot}' and cannot be invoked in the LLM gateway`,
      );
    }
  }
}

export function hasUnterminatedString(text: string): boolean {
  return hasUnterminatedJsonString(text);
}

export function safeJsonRepair(
  text: string,
  options: { allowSingleQuotedLiteralFallback?: boolean } = {},
): Record<string, unknown> {
  const [parsed] = safeJsonParseAndRepair(text, {
    allowSingleQuotedLiteralFallback: options.allowSingleQuotedLiteralFallback ?? false,
  });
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

  const nextMeta = structuredClone(request.metadata);
  const targetCaps = resolveModelCapabilities(options.targetProvider, options.targetModel);
  const rf = request.response_format as { mode?: string } | null | undefined;
  if (
    rf &&
    typeof rf === "object" &&
    (rf.mode === "lark_cfg" || rf.mode === "guided_grammar") &&
    !targetCaps.supports_lark_cfg
  ) {
    nextMeta["fallback_response_format_warning"] =
      `Target model '${options.targetModel}' (${options.targetProvider}) may not support response_format.mode='${rf.mode}'`;
  }

  return createModelRequest({
    model: options.targetModel,
    provider: options.targetProvider,
    messages: cleanedMessages,
    tools: request.tools,
    allowed_tools: request.allowed_tools,
    tool_choice: request.tool_choice,
    max_tokens: request.max_tokens,
    temperature: request.temperature,
    response_format: request.response_format,
    provider_options: cleanedOpts,
    metadata: nextMeta,
  });
}

export { DegradationLevel };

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
  private readonly buckets = new Map<string, { lastRefill: number; req: number; tok: number }>();

  public constructor(
    options: { rpmLimit?: number; tpmLimit?: number; clock?: ClockPort } = {},
  ) {
    this.rpm_limit = options.rpmLimit ?? 60;
    this.tpm_limit = options.tpmLimit ?? 200_000;
    this.clock = options.clock ?? new SystemClock();
  }

  private getBucket(tenantId?: string | null): { lastRefill: number; req: number; tok: number } {
    const key = tenantId || "__global__";
    const now = this.clock.monotonicSeconds();
    let b = this.buckets.get(key);
    if (!b) {
      b = { lastRefill: now, req: this.rpm_limit, tok: this.tpm_limit };
      this.buckets.set(key, b);
      return b;
    }
    const elapsed = Math.max(0, now - b.lastRefill);
    if (elapsed > 0) {
      b.lastRefill = now;
      b.req = Math.min(this.rpm_limit, b.req + elapsed * (this.rpm_limit / 60.0));
      b.tok = Math.min(this.tpm_limit, b.tok + elapsed * (this.tpm_limit / 60.0));
    }
    return b;
  }

  public reserve(estimatedTokens: number, tenantId?: string | null): void {
    const key = tenantId || "__global__";
    const needTok = Math.max(0, estimatedTokens);
    const b = this.getBucket(tenantId);
    if (b.req < 1.0) {
      const retryS = Math.max(0.1, Number(((1.0 - b.req) / Math.max(1e-6, this.rpm_limit / 60.0)).toFixed(2)));
      throw new TransientInfraError(`RPM limit reached for '${key}' (rpm_limit=${this.rpm_limit})`, {
        errorCode: "RPM_LIMIT",
        statusCode: 429,
        retryAfterSeconds: retryS,
      });
    }
    if (b.tok < needTok) {
      const retryS = Math.max(
        0.1,
        Number(((needTok - b.tok) / Math.max(1e-6, this.tpm_limit / 60.0)).toFixed(2)),
      );
      throw new TransientInfraError(
        `TPM limit reached for '${key}' (requested=${Math.trunc(needTok)}, limit=${this.tpm_limit})`,
        { errorCode: "TPM_LIMIT", statusCode: 429, retryAfterSeconds: retryS },
      );
    }
    b.req -= 1.0;
    b.tok -= needTok;
  }

  public reconcile(options: {
    estimatedTokens: number;
    actualTokens: number;
    tenantId?: string | null;
  }): void {
    const b = this.getBucket(options.tenantId);
    const deltaRefund = options.estimatedTokens - options.actualTokens;
    b.tok = Math.min(this.tpm_limit, Math.max(0, b.tok + deltaRefund));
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

  private bucketKey(toolName: string, tenantId?: string | null): string {
    return tenantId ? `${tenantId}::${toolName}` : toolName;
  }

  private getBreaker(bucket: string): CoreThreeStateCircuitBreaker {
    let br = this.breakers.get(bucket);
    if (!br) {
      br = new CoreThreeStateCircuitBreaker({
        failureThreshold: this.failure_threshold,
        cooldownSeconds: this.cooldown_seconds,
        clock: () => this.clock.monotonicSeconds(),
      });
      this.breakers.set(bucket, br);
    }
    return br;
  }

  public assertClosed(toolName: string, tenantId?: string | null): void {
    const key = this.bucketKey(toolName, tenantId);
    const br = this.breakers.get(key);
    if (!br) return;
    if (!br.allowRequest()) {
      const until = this.openUntil.get(key) ?? this.clock.monotonicSeconds();
      throw new CircuitOpenError(toolName, Math.max(0, until - this.clock.monotonicSeconds()));
    }
  }

  public recordSuccess(toolName: string, tenantId?: string | null): void {
    const key = this.bucketKey(toolName, tenantId);
    this.getBreaker(key).recordSuccess();
    this.openUntil.delete(key);
  }

  public recordFailure(toolName: string, tenantId?: string | null): boolean {
    const key = this.bucketKey(toolName, tenantId);
    const state = this.getBreaker(key).recordFailure();
    if (state === CoreBreakerState.OPEN) {
      this.openUntil.set(key, this.clock.monotonicSeconds() + this.cooldown_seconds);
      return true;
    }
    return false;
  }
}

export interface RecoveryState {
  attempts: number;
  consecutive_529: number;
  max_tokens_escalations: number;
  continuations_used: number;
  used_fallback: boolean;
  used_reactive_compact: boolean;
}

function sleepSeconds(seconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.round(seconds * 1000)));
}

export interface VirtualKeyPolicy {
  readonly virtual_key: string;
  readonly tenant_id: string;
  readonly allowed_models: readonly string[];
  readonly inference_geo: string;
  readonly zdr_enforced: boolean;
  readonly max_rpm: number | null;
  readonly max_tpm: number | null;
  readonly revoked: boolean;
}

export function createVirtualKeyPolicy(input: {
  virtual_key: string;
  tenant_id: string;
  allowed_models?: readonly string[];
  inference_geo?: string;
  zdr_enforced?: boolean;
  max_rpm?: number | null;
  max_tpm?: number | null;
  revoked?: boolean;
}): VirtualKeyPolicy {
  return Object.freeze({
    virtual_key: input.virtual_key,
    tenant_id: input.tenant_id,
    allowed_models: Object.freeze([...(input.allowed_models ?? [])]),
    inference_geo: input.inference_geo ?? "global",
    zdr_enforced: input.zdr_enforced ?? true,
    max_rpm: input.max_rpm ?? null,
    max_tpm: input.max_tpm ?? null,
    revoked: input.revoked ?? false,
  });
}

export class VirtualKeyRegistry {
  private readonly keys = new Map<string, VirtualKeyPolicy>();

  public issue(policy: VirtualKeyPolicy): void {
    const cleanKey = policy.virtual_key.trim();
    if (!cleanKey) {
      throw new Error("virtual_key must be non-empty");
    }
    this.keys.set(cleanKey, policy);
  }

  public revoke(virtualKey: string): boolean {
    const existing = this.keys.get(virtualKey);
    if (!existing) return false;
    this.keys.set(
      virtualKey,
      createVirtualKeyPolicy({
        ...existing,
        revoked: true,
      }),
    );
    return true;
  }

  public resolve(options: {
    virtualKey: string;
    tenantId: string;
    model?: string;
  }): VirtualKeyPolicy {
    const policy = this.keys.get(options.virtualKey);
    if (!policy) {
      throw new PolicyDeniedError("Unknown Virtual Key denied (fail-closed).", {
        ruleId: "VIRTUAL_KEY_UNKNOWN",
      });
    }
    if (policy.revoked) {
      throw new PolicyDeniedError(`Virtual Key for tenant '${policy.tenant_id}' is revoked.`, {
        ruleId: "VIRTUAL_KEY_REVOKED",
      });
    }
    if (policy.tenant_id !== options.tenantId) {
      throw new PolicyDeniedError(
        `Virtual Key tenant mismatch: bound to '${policy.tenant_id}', caller is '${options.tenantId}'.`,
        { ruleId: "VIRTUAL_KEY_TENANT_MISMATCH" },
      );
    }
    if (
      options.model &&
      policy.allowed_models.length > 0 &&
      !policy.allowed_models.includes(options.model)
    ) {
      throw new PolicyDeniedError(
        `Model '${options.model}' is not allowed for Virtual Key of tenant '${policy.tenant_id}'.`,
        { ruleId: "VIRTUAL_KEY_MODEL_DENIED" },
      );
    }
    return policy;
  }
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
  public readonly max_continuations: number;
  public readonly fallback_target: readonly [string, string] | null;
  public readonly fallback_chain: readonly (readonly [string, string])[];
  public readonly fallback_on_refusal: boolean;
  public readonly enable_auto_routing: boolean;
  public readonly route_shadow_only: boolean;
  public readonly router: SevenTierModelRouter;
  public readonly rate_limiter: DualBucketRateLimiter;
  public readonly circuit_breaker: ToolCircuitBreaker;
  public readonly slot_registry: ModelSlotRegistry | null;
  public readonly cache_router: UnifiedModelRouter | null;
  public readonly virtual_keys: VirtualKeyRegistry | null;
  public readonly faq_cache: Record<string, string>;
  public readonly human_fallback_message: string;
  private readonly fallbackPolicy: BidirectionalFallbackPolicy | null;
  private readonly rng: RngPort;
  public degradation_level: DegradationLevel = DegradationLevel.L0_FRONTIER;

  public constructor(
    options: {
      maxTransientRetries?: number;
      baseBackoffSeconds?: number;
      maxBackoffSeconds?: number;
      maxContinuations?: number;
      fallbackTarget?: readonly [string, string] | null;
      fallbackChain?: readonly (readonly [string, string])[];
      fallbackOnRefusal?: boolean;
      enableAutoRouting?: boolean;
      routeShadowOnly?: boolean;
      router?: SevenTierModelRouter | null;
      rateLimiter?: DualBucketRateLimiter | null;
      circuitBreaker?: ToolCircuitBreaker | null;
      slotRegistry?: ModelSlotRegistry | null;
      cacheRouter?: UnifiedModelRouter | null;
      virtualKeys?: VirtualKeyRegistry | null;
      faqCache?: Record<string, string> | null;
      humanFallbackMessage?: string;
      rng?: RngPort | null;
    } = {},
  ) {
    super();
    this.max_transient_retries = options.maxTransientRetries ?? 3;
    this.base_backoff_seconds = options.baseBackoffSeconds ?? 0.5;
    this.max_backoff_seconds = options.maxBackoffSeconds ?? 32.0;
    this.max_continuations = Math.max(0, options.maxContinuations ?? 2);
    this.fallback_target =
      options.fallbackTarget !== undefined
        ? options.fallbackTarget
        : ["fallback", "fallback-frontier"];
    this.fallback_chain = [...(options.fallbackChain ?? [])];
    this.fallback_on_refusal = options.fallbackOnRefusal ?? true;
    this.enable_auto_routing = options.enableAutoRouting ?? false;
    this.route_shadow_only = options.routeShadowOnly ?? false;
    this.router = options.router ?? new SevenTierModelRouter();
    this.rate_limiter = options.rateLimiter ?? new DualBucketRateLimiter();
    this.circuit_breaker = options.circuitBreaker ?? new ToolCircuitBreaker();
    this.slot_registry = options.slotRegistry ?? null;
    this.cache_router = options.cacheRouter ?? null;
    this.virtual_keys = options.virtualKeys ?? null;
    this.faq_cache = {};
    for (const [k, v] of Object.entries(options.faqCache ?? {})) {
      this.faq_cache[k.trim().toLowerCase()] = v;
    }
    this.human_fallback_message =
      options.humanFallbackMessage ??
      "[DEGRADED_L3_HUMAN_FALLBACK] Automated model path degraded; routed to human support.";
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

  private nextFallbackTarget(
    currentProvider: string,
    currentModel: string,
    tried: ReadonlySet<string>,
  ): readonly [string, string] | null {
    const candidates: Array<readonly [string, string]> = [...this.fallback_chain];
    if (
      this.fallback_target !== null &&
      !candidates.some(
        (c) => c[0] === this.fallback_target![0] && c[1] === this.fallback_target![1],
      )
    ) {
      candidates.push(this.fallback_target);
    }
    for (const cand of candidates) {
      const k = `${cand[0]}/${cand[1]}`;
      if ((cand[0] !== currentProvider || cand[1] !== currentModel) && !tried.has(k)) {
        return cand;
      }
    }
    return null;
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    if (this.slot_registry !== null) {
      this.slot_registry.assertLlmCompatible(request.provider, request.model);
    }
    if (this.virtual_keys !== null) {
      const rawVk = ctx.metadata["virtual_key"];
      if (typeof rawVk === "string" && rawVk.trim().length > 0) {
        const vkPolicy = this.virtual_keys.resolve({
          virtualKey: rawVk.trim(),
          tenantId: ctx.principal.tenant_id,
          model: request.model,
        });
        const existingHdrs =
          request.provider_options["headers"] &&
          typeof request.provider_options["headers"] === "object" &&
          !Array.isArray(request.provider_options["headers"])
            ? { ...(request.provider_options["headers"] as Record<string, string>) }
            : {};
        existingHdrs["X-Inference-Geo"] = vkPolicy.inference_geo;
        if (vkPolicy.zdr_enforced) {
          existingHdrs["X-Zero-Data-Retention"] = "true";
        }
        request.provider_options["headers"] = existingHdrs;
        ctx.metadata["inference_geo"] = vkPolicy.inference_geo;
        ctx.metadata["zdr_enforced"] = vkPolicy.zdr_enforced;
      }
    }
    if (this.cache_router !== null) {
      const systemPrefix = request.messages
        .filter((m) => m.role === "system")
        .map((m) => m.content)
        .join("\n");
      const existingHdrs =
        request.provider_options["headers"] &&
        typeof request.provider_options["headers"] === "object" &&
        !Array.isArray(request.provider_options["headers"])
          ? { ...(request.provider_options["headers"] as Record<string, string>) }
          : {};
      const plan = this.cache_router.prepareRequest({
        orgId: ctx.principal.tenant_id,
        targetProvider: request.provider,
        modelId: request.model,
        systemPrefix,
        frozenTools: request.tools.map((t) => t.name),
        allowedToolsSubset: request.allowed_tools,
        incomingHeaders: existingHdrs,
        shardKey: ctx.thread_id,
      });
      request.provider_options["prompt_cache_key"] = plan.prompt_cache_key;
      request.provider_options["prefix_affinity_replica"] = plan.prefix_affinity_replica;
      // Preserve per-tenant VirtualKey headers (e.g. X-Inference-Geo) over global router defaults.
      request.provider_options["headers"] = { ...plan.headers, ...existingHdrs };
      ctx.metadata["prompt_cache_key"] = plan.prompt_cache_key;
      if (ctx.metadata["inference_geo"] === undefined) {
        ctx.metadata["inference_geo"] = plan.inference_geo;
      }
      if (ctx.metadata["zdr_enforced"] === undefined) {
        ctx.metadata["zdr_enforced"] = plan.zdr_enforced;
      }
    }
    const autoRouteEnabled =
      this.enable_auto_routing ||
      request.metadata["auto_route"] === true ||
      ctx.metadata["enable_auto_route"] === true;
    if (!autoRouteEnabled) {
      return request;
    }
    const lastUser = [...request.messages].reverse().find((m) => m.role === "user");
    const query = lastUser?.content ?? "";
    const rawScores = request.metadata["classifier_scores"] ?? ctx.metadata["classifier_scores"];
    const scores = Array.isArray(rawScores)
      ? (rawScores as Array<readonly [string, number]>)
      : null;
    const decision = this.router.route({
      query,
      classifierScores: scores,
      degradationLevel: this.degradation_level,
    });
    ctx.metadata["route_decision"] = decision;
    const shadowOnly = this.route_shadow_only || ctx.metadata["route_shadow_only"] === true;
    if (!shadowOnly) {
      if (
        decision.requires_human_review &&
        ctx.metadata["enforce_route_review_approval"] === true
      ) {
        const ticketId = ctx.env.id_gen.nextId("apv");
        const digest = sha256Hex({ tier: decision.tier, query: query.slice(0, 200) });
        ctx.emitEvent("route_human_review_required", {
          tier: decision.tier,
          ticket_id: ticketId,
          reason: decision.reason,
        });
        throw new ApprovalRequiredError(
          decision.reason || "Router requested human review",
          { ticketId, actionDigest: digest },
        );
      }
      if (decision.target_provider === "static") {
        ctx.metadata["degraded_static_route"] = true;
        ctx.emitEvent("gateway_degraded_static_route", {
          tier: decision.tier,
          reason: decision.reason,
        });
      } else {
        request.provider = decision.target_provider;
        request.model = decision.target_model;
        if (this.slot_registry !== null) {
          this.slot_registry.assertLlmCompatible(request.provider, request.model);
        }
      }
    }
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
      continuations_used: 0,
      used_fallback: false,
      used_reactive_compact: false,
    };
    // 0-LLM short-circuit for L2_CACHE_FAQ / L3_STATIC_HUMAN degradation levels!
    if (
      this.degradation_level === DegradationLevel.L2_CACHE_FAQ ||
      this.degradation_level === DegradationLevel.L3_STATIC_HUMAN ||
      Boolean(ctx.metadata["degraded_static_route"])
    ) {
      const lastUser = [...request.messages].reverse().find((m) => m.role === "user");
      const normQ = (lastUser?.content ?? "").trim().toLowerCase();
      let cachedAnswer: string | null = null;
      if (
        this.degradation_level === DegradationLevel.L2_CACHE_FAQ &&
        Object.keys(this.faq_cache).length > 0
      ) {
        cachedAnswer = this.faq_cache[normQ] ?? null;
        if (cachedAnswer === null) {
          for (const [key, val] of Object.entries(this.faq_cache)) {
            if (key && normQ.includes(key)) {
              cachedAnswer = val;
              break;
            }
          }
        }
      }
      if (cachedAnswer !== null) {
        ctx.emitEvent("gateway_degraded_short_circuit", {
          level: "L2_CACHE_FAQ",
          cache_hit: true,
        });
        return createModelResponse({
          response_id: ctx.env.id_gen.nextId("faq"),
          model: "faq-cache",
          provider: "static_cache",
          message: createMessage({
            message_id: ctx.env.id_gen.nextId("msg"),
            role: "assistant",
            content: cachedAnswer,
          }),
          stop_reason: StopReason.COMPLETED,
        });
      }
      ctx.emitEvent("gateway_degraded_short_circuit", {
        level: this.degradation_level,
        cache_hit: false,
      });
      return createModelResponse({
        response_id: ctx.env.id_gen.nextId("hum"),
        model: "human-fallback",
        provider: "static_human",
        message: createMessage({
          message_id: ctx.env.id_gen.nextId("msg"),
          role: "assistant",
          content: this.human_fallback_message,
        }),
        stop_reason: StopReason.COMPLETED,
      });
    }

    const pristine = createModelRequest({
      model: request.model,
      provider: request.provider,
      messages: [...request.messages],
      tools: request.tools,
      allowed_tools: request.allowed_tools,
      tool_choice: request.tool_choice,
      max_tokens: request.max_tokens,
      temperature: request.temperature,
      response_format: request.response_format,
      provider_options: structuredClone(request.provider_options),
      metadata: structuredClone(request.metadata),
    });
    let activeReq = request;
    const triedTargets = new Set<string>([`${request.provider}/${request.model}`]);
    let accumulatedDiscardedUsage: UsageMetrics | null = null;
    const usageBreakdown: Array<readonly [string, UsageMetrics]> = [];
    let accumulatedText = "";
    const tenantId = ctx.principal.tenant_id;

    const reserveExtraIfConfigured = async (nextReq: ModelRequest): Promise<void> => {
      const fn = ctx.metadata["_budget_reserve_extra_fn"];
      if (typeof fn === "function") {
        await (fn as (r: ModelRequest) => Promise<unknown>)(nextReq);
      }
    };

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
        this.rate_limiter.reserve(estTokens, tenantId);
        response = await callNext(ctx, activeReq);
        this.rate_limiter.reconcile({
          estimatedTokens: estTokens,
          actualTokens: response.usage.total_tokens,
          tenantId,
        });
      } catch (err) {
        if (err instanceof TransientInfraError) {
          // 1. Single-shot emergency reactive_compact on prompt_too_long / HTTP 413
          const lowErr = err.message.toLowerCase();
          const isPtl =
            err.status_code === 413 ||
            err.error_code === "PROMPT_TOO_LONG" ||
            lowErr.includes("prompt_too_long") ||
            lowErr.includes("context_length");
          const compactFn = ctx.metadata["_reactive_compact_fn"];
          if (isPtl && !recovery.used_reactive_compact && typeof compactFn === "function") {
            recovery.used_reactive_compact = true;
            const compactedMsgs = [
              ...(compactFn as (c: RunContext<unknown>, ms: Message[]) => Message[])(
                ctx,
                activeReq.messages,
              ),
            ];
            activeReq.messages = compactedMsgs;
            // Sync pristine snapshot so any subsequent 529/429 failover won't re-trigger 413!
            pristine.messages = [...compactedMsgs];
            ctx.emitEvent("reactive_compact_triggered", { step: ctx.step });
            continue;
          }

          recovery.attempts += 1;
          const is5xx = err.status_code !== null && err.status_code >= 500;
          if (is5xx) {
            recovery.consecutive_529 += 1;
          } else {
            recovery.consecutive_529 = 0;
          }

          const next5xxTarget =
            recovery.consecutive_529 >= 2
              ? this.nextFallbackTarget(activeReq.provider, activeReq.model, triedTargets)
              : null;
          if (next5xxTarget !== null) {
            const [targetProvider, targetModel] = next5xxTarget;
            triedTargets.add(`${targetProvider}/${targetModel}`);
            activeReq = stripProviderSpecificStateForFallback(pristine, {
              targetProvider,
              targetModel,
            });
            await reserveExtraIfConfigured(activeReq);
            recovery.used_fallback = true;
            recovery.consecutive_529 = 0;
            ctx.emitEvent("model_failover_triggered", {
              from_model: pristine.model,
              to_provider: targetProvider,
              to_model: targetModel,
              consecutive_529: 2,
              reason: "consecutive_5xx",
            });
            continue;
          }

          if (recovery.attempts > this.max_transient_retries) {
            const next429Target =
              err.status_code === 429 &&
              err.error_code !== "RPM_LIMIT" &&
              err.error_code !== "TPM_LIMIT"
                ? this.nextFallbackTarget(activeReq.provider, activeReq.model, triedTargets)
                : null;
            if (next429Target !== null) {
              const [targetProvider, targetModel] = next429Target;
              triedTargets.add(`${targetProvider}/${targetModel}`);
              activeReq = stripProviderSpecificStateForFallback(pristine, {
                targetProvider,
                targetModel,
              });
              await reserveExtraIfConfigured(activeReq);
              recovery.used_fallback = true;
              recovery.attempts = 0;
              ctx.emitEvent("model_failover_triggered", {
                from_model: pristine.model,
                to_provider: targetProvider,
                to_model: targetModel,
                reason: "http_429_exhausted",
              });
              continue;
            }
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
        if (this.fallback_on_refusal) {
          let nextTarget = this.nextFallbackTarget(
            activeReq.provider,
            activeReq.model,
            triedTargets,
          );
          if (nextTarget === null && this.fallbackPolicy !== null && !recovery.used_fallback) {
            const decision = this.fallbackPolicy.evaluate({
              stopReason: "refusal",
              alreadyUsedFallback: recovery.used_fallback,
            });
            if (decision.should_fallback && decision.target_provider && decision.target_model) {
              nextTarget = [decision.target_provider, decision.target_model];
            }
          }
          if (nextTarget !== null) {
            const [targetProvider, targetModel] = nextTarget;
            triedTargets.add(`${targetProvider}/${targetModel}`);
            accumulatedDiscardedUsage = combineUsage(accumulatedDiscardedUsage, response.usage);
            usageBreakdown.push([response.model || activeReq.model, response.usage]);
            ctx.scope.aux_usage.push(response.usage);
            const nextFallbackReq = stripProviderSpecificStateForFallback(pristine, {
              targetProvider,
              targetModel,
            });
            await reserveExtraIfConfigured(nextFallbackReq);
            activeReq = nextFallbackReq;
            recovery.used_fallback = true;
            ctx.emitEvent("model_refusal_fallback_triggered", {
              from_model: pristine.model,
              to_provider: targetProvider,
              to_model: targetModel,
            });
            continue;
          }
        }
        if (usageBreakdown.length > 0) {
          usageBreakdown.push([response.model || activeReq.model, response.usage]);
          ctx.metadata["_model_usage_breakdown"] = usageBreakdown;
        }
        if (accumulatedDiscardedUsage !== null) {
          return createModelResponse({
            ...response,
            usage: combineUsage(accumulatedDiscardedUsage, response.usage),
          });
        }
        return response;
      }

      if (response.stop_reason === StopReason.MAX_TOKENS) {
        if (recovery.max_tokens_escalations < 1 && activeReq.max_tokens < 16_384) {
          recovery.max_tokens_escalations += 1;
          // Bill the discarded MAX_TOKENS call by preserving its usage across escalation!
          accumulatedDiscardedUsage = combineUsage(accumulatedDiscardedUsage, response.usage);
          usageBreakdown.push([response.model || activeReq.model, response.usage]);
          ctx.scope.aux_usage.push(response.usage);
          activeReq.max_tokens = Math.min(activeReq.max_tokens * 2, 16_384);
          await reserveExtraIfConfigured(activeReq);
          ctx.emitEvent("max_tokens_escalated", {
            new_max_tokens: activeReq.max_tokens,
            discarded_tokens: response.usage.total_tokens,
          });
          continue;
        }
        // Never stitch pure-text continuation onto truncated tool_calls responses!
        if (
          response.message.tool_calls.length === 0 &&
          recovery.continuations_used < this.max_continuations
        ) {
          recovery.continuations_used += 1;
          accumulatedDiscardedUsage = combineUsage(accumulatedDiscardedUsage, response.usage);
          usageBreakdown.push([response.model || activeReq.model, response.usage]);
          ctx.scope.aux_usage.push(response.usage);
          accumulatedText += response.message.content;
          activeReq.messages = [
            ...activeReq.messages,
            response.message,
            createMessage({
              message_id: ctx.env.id_gen.nextId("cont"),
              role: "user",
              content: CONTINUATION_PROMPT,
            }),
          ];
          await reserveExtraIfConfigured(activeReq);
          ctx.emitEvent("max_tokens_continuation_requested", {
            continuation: recovery.continuations_used,
          });
          continue;
        }
      }

      if (usageBreakdown.length > 0) {
        usageBreakdown.push([response.model || activeReq.model, response.usage]);
        ctx.metadata["_model_usage_breakdown"] = usageBreakdown;
      }

      if (accumulatedDiscardedUsage !== null || accumulatedText.length > 0) {
        return createModelResponse({
          ...response,
          message:
            accumulatedText.length > 0
              ? createMessage({
                  ...response.message,
                  content: `${accumulatedText}${response.message.content}`,
                })
              : response.message,
          usage:
            accumulatedDiscardedUsage !== null
              ? combineUsage(accumulatedDiscardedUsage, response.usage)
              : response.usage,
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
    const tenantId = ctx.principal.tenant_id;
    this.circuit_breaker.assertClosed(toolName, tenantId);

    // Option A write idempotency retry ban: never auto-retry non-L0 write tools without an idempotency_key.
    const canRetryTransient =
      toolReq.spec.permission_tier === PermissionTier.L0_READ ||
      Boolean(toolReq.idempotency_key && toolReq.idempotency_key.trim());
    const maxAttempts = canRetryTransient ? 2 : 1;

    let attempt = 0;
    for (;;) {
      attempt += 1;
      try {
        const result = await callNext(ctx, toolReq);
        if (result.is_error || !result.envelope.ok) {
          if (isCircuitBreakerFault(result.envelope.error_code)) {
            const tripped = this.circuit_breaker.recordFailure(toolName, tenantId);
            if (tripped) {
              ctx.emitEvent("tool_circuit_opened", {
                tool_name: toolName,
                tenant_id: tenantId,
                error_code: result.envelope.error_code,
              });
            }
          }
        } else {
          this.circuit_breaker.recordSuccess(toolName, tenantId);
        }
        return result;
      } catch (err) {
        if (err instanceof TransientInfraError) {
          if (attempt < maxAttempts) {
            ctx.emitEvent("tool_transient_retry", {
              tool_name: toolName,
              attempt,
              idempotent_or_keyed: canRetryTransient,
            });
            continue;
          }
          const tripped = this.circuit_breaker.recordFailure(toolName, tenantId);
          if (tripped) {
            ctx.emitEvent("tool_circuit_opened", {
              tool_name: toolName,
              tenant_id: tenantId,
              error_code: err.error_code,
            });
          }
        }
        throw err;
      }
    }
  }
}
