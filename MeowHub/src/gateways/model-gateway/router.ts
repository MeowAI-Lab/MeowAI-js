/**
 * Stage 3 Unified Model Gateway: 4-Tier Degradation, Least-Active-Tokens + Prefix-Aware & PD/Spot Routing.
 */

import crypto from "node:crypto";
import { AtomicBoundedRateLimiter, DegradationLevel, ThreeStateCircuitBreaker } from "@meowai/core";

import {
  BetaRefusalFallbackMiddleware,
  type ModelTurnOutcome,
  type ServerFallbackConfig,
  type UsageIterationRecord,
} from "./fallback.js";
import { type HistoryCompatOutput, ProviderHistoryCompat } from "./history-compat.js";
import { ComplianceScriptVectorFallback, ModelOutboundPiiGuard } from "./pii-guard.js";
import {
  type CloudTargetKind,
  CrossCloudModelIdMapper,
  FiveSlotModelRegistry,
  type KmsProviderKeyVault,
  normalizeVlmMessages,
} from "./registry.js";
import {
  type GlobalLoadSnapshot,
  SafeModelRetryExecutor,
  ShortWindowRequestCoalescer,
  ThreeLayerRateLimiter,
} from "./resilience.js";

export interface InferenceReplicaState {
  readonly replica_id: string;
  active_tokens: number;
  kv_cache_vram_ratio: number;
  readonly warm_prefixes: Set<string>;
  readonly is_spot: boolean;
  readonly pool_role: "unified" | "prefill" | "decode";
}

export interface ReplicaRoutingPlan {
  readonly selected_replica_id: string;
  readonly prefix_hit: boolean;
  readonly pd_disaggregated: boolean;
  readonly prefill_replica_id: string | null;
  readonly decode_replica_id: string | null;
  readonly spot_burst_used: boolean;
  readonly off_peak_mode: "normal" | "prewarm_or_offline_reuse";
}

export class SelfHostedReplicaRouter {
  private readonly _replicas = new Map<string, InferenceReplicaState>();
  public readonly pd_disaggregation_token_threshold: number;
  public readonly max_kv_vram_ratio: number;
  public readonly prefix_affinity_bonus_tokens: number;

  public constructor(
    replicas?: readonly InferenceReplicaState[],
    options: {
      pd_disaggregation_token_threshold?: number;
      max_kv_vram_ratio?: number;
      prefix_affinity_bonus_tokens?: number;
    } = {},
  ) {
    const initial = replicas ?? [
      {
        replica_id: "vllm-r0",
        active_tokens: 0,
        kv_cache_vram_ratio: 0.2,
        warm_prefixes: new Set<string>(),
        is_spot: false,
        pool_role: "unified" as const,
      },
      {
        replica_id: "vllm-r1",
        active_tokens: 0,
        kv_cache_vram_ratio: 0.2,
        warm_prefixes: new Set<string>(),
        is_spot: false,
        pool_role: "unified" as const,
      },
    ];
    for (const r of initial) {
      this._replicas.set(r.replica_id, r);
    }
    this.pd_disaggregation_token_threshold = Math.max(
      1024,
      Math.floor(options.pd_disaggregation_token_threshold ?? 16_384),
    );
    this.max_kv_vram_ratio = options.max_kv_vram_ratio ?? 0.85;
    this.prefix_affinity_bonus_tokens = Math.max(
      0,
      Math.floor(options.prefix_affinity_bonus_tokens ?? 4_000),
    );
  }

  public upsertReplica(replica: InferenceReplicaState): void {
    this._replicas.set(replica.replica_id, replica);
  }

  public route(input: {
    prefix_key: string;
    prompt_tokens: number;
    is_peak_burst?: boolean;
    hour_utc?: number;
  }): ReplicaRoutingPlan {
    const candidates = Array.from(this._replicas.values());
    if (candidates.length === 0) {
      throw new Error("NO_INFERENCE_REPLICAS_REGISTERED");
    }
    const healthy = candidates.filter((r) => r.kv_cache_vram_ratio < this.max_kv_vram_ratio);
    let pool = healthy.length > 0 ? healthy : candidates;

    let spotUsed = false;
    if (input.is_peak_burst) {
      const spots = pool.filter((r) => r.is_spot);
      if (spots.length > 0) {
        pool = spots;
        spotUsed = true;
      }
    }

    const score = (r: InferenceReplicaState): number => {
      const bonus = r.warm_prefixes.has(input.prefix_key) ? this.prefix_affinity_bonus_tokens : 0;
      return Math.max(0, r.active_tokens - bonus) + r.kv_cache_vram_ratio * 100;
    };

    const pickBest = (list: InferenceReplicaState[]): InferenceReplicaState =>
      list.reduce((best, cur) => (score(cur) < score(best) ? cur : best), list[0]!);

    const pdNeeded = input.prompt_tokens >= this.pd_disaggregation_token_threshold;
    let chosen: InferenceReplicaState;
    let prefillId: string | null = null;
    let decodeId: string | null = null;
    if (pdNeeded) {
      const prefills = pool.filter((r) => r.pool_role === "prefill");
      const decodes = pool.filter((r) => r.pool_role === "decode");
      const prefillRep = pickBest(prefills.length > 0 ? prefills : pool);
      const decodeRep = (decodes.length > 0 ? decodes : pool).reduce(
        (b, c) => (c.active_tokens < b.active_tokens ? c : b),
        (decodes.length > 0 ? decodes : pool)[0]!,
      );
      prefillId = prefillRep.replica_id;
      decodeId = decodeRep.replica_id;
      chosen = prefillRep;
    } else {
      chosen = pickBest(pool);
    }

    const prefixHit = chosen.warm_prefixes.has(input.prefix_key);
    chosen.warm_prefixes.add(input.prefix_key);
    const hour = input.hour_utc ?? 12;
    return Object.freeze({
      selected_replica_id: chosen.replica_id,
      prefix_hit: prefixHit,
      pd_disaggregated: pdNeeded,
      prefill_replica_id: prefillId,
      decode_replica_id: decodeId,
      spot_burst_used: spotUsed,
      off_peak_mode: hour >= 0 && hour <= 5 ? "prewarm_or_offline_reuse" : "normal",
    });
  }
}

export interface GatewayDispatchResult {
  readonly degradation_level: DegradationLevel;
  readonly provider: string;
  readonly model_id: string;
  readonly translated_cloud_model_id: string | null;
  readonly content: string;
  readonly stop_reason: string;
  readonly pii_labels_redacted: readonly string[];
  readonly vlm_placeholders_added: number;
  readonly history_compat: HistoryCompatOutput;
  readonly usage_iterations: readonly UsageIterationRecord[];
  readonly coalesced: boolean;
  readonly vip_human_queued: boolean;
  readonly compliance_script_id: string | null;
  readonly replica_plan: ReplicaRoutingPlan | null;
}

export type UpstreamInvokeFn = (
  provider: string,
  model: string,
  messages: Array<Record<string, unknown>>,
  options: Record<string, unknown>,
) => Promise<ModelTurnOutcome>;

export class EnterpriseModelGateway {
  public readonly kms_vault: KmsProviderKeyVault;
  public readonly slot_registry: FiveSlotModelRegistry;
  public readonly cloud_mapper: CrossCloudModelIdMapper;
  public readonly rate_limiter: ThreeLayerRateLimiter;
  public readonly pii_guard: ModelOutboundPiiGuard;
  public readonly compliance_fallback: ComplianceScriptVectorFallback;
  public readonly replica_router: SelfHostedReplicaRouter;
  public readonly coalescer: ShortWindowRequestCoalescer;
  public readonly retry_executor: SafeModelRetryExecutor;
  public readonly history_compat = new ProviderHistoryCompat();
  public readonly refusal_middleware = new BetaRefusalFallbackMiddleware();
  public readonly vip_human_queue: Array<Record<string, unknown>> = [];

  private readonly _l1SmallProvider: string;
  private readonly _l1SmallModel: string;
  private readonly _breakers = new Map<string, ThreeStateCircuitBreaker>();
  private readonly _l2SemanticCache = new Map<string, string>();
  private readonly _vkRpmLimiters = new Map<string, AtomicBoundedRateLimiter>();
  private readonly _realtimePatterns: readonly string[];

  public constructor(options: {
    kms_vault: KmsProviderKeyVault;
    slot_registry?: FiveSlotModelRegistry;
    cloud_mapper?: CrossCloudModelIdMapper;
    rate_limiter?: ThreeLayerRateLimiter;
    pii_guard?: ModelOutboundPiiGuard;
    compliance_fallback?: ComplianceScriptVectorFallback;
    replica_router?: SelfHostedReplicaRouter;
    coalescer?: ShortWindowRequestCoalescer;
    retry_executor?: SafeModelRetryExecutor;
    realtime_bypass_patterns?: readonly string[];
    l1_small_model?: readonly [string, string];
  }) {
    this.kms_vault = options.kms_vault;
    this.slot_registry = options.slot_registry ?? EnterpriseModelGateway.buildDefaultSlots();
    this.cloud_mapper = options.cloud_mapper ?? new CrossCloudModelIdMapper();
    this.rate_limiter = options.rate_limiter ?? new ThreeLayerRateLimiter();
    this.pii_guard = options.pii_guard ?? new ModelOutboundPiiGuard();
    this.compliance_fallback = options.compliance_fallback ?? new ComplianceScriptVectorFallback();
    this.replica_router = options.replica_router ?? new SelfHostedReplicaRouter();
    this.coalescer = options.coalescer ?? new ShortWindowRequestCoalescer({ window_seconds: 3.0 });
    this.retry_executor =
      options.retry_executor ?? new SafeModelRetryExecutor({ max_attempts: 3, base_delay_s: 0.01 });
    this._l1SmallProvider = options.l1_small_model?.[0] ?? "gemini";
    this._l1SmallModel = options.l1_small_model?.[1] ?? "gemini-2.5-flash";
    this._realtimePatterns = (options.realtime_bypass_patterns ?? [])
      .map((p) => p.trim().toLowerCase())
      .filter(Boolean);
  }

  private static buildDefaultSlots(): FiveSlotModelRegistry {
    const reg = new FiveSlotModelRegistry();
    reg.register({ slot: "llm", provider: "anthropic", model_id: "claude-sonnet-4-6", supports_vision: true });
    reg.register({ slot: "llm", provider: "anthropic", model_id: "claude-sonnet-5-5", supports_vision: true });
    reg.register({ slot: "llm", provider: "openai", model_id: "gpt-5.5", supports_vision: true });
    reg.register({ slot: "llm", provider: "gemini", model_id: "gemini-2.5-pro", supports_vision: true });
    reg.register({ slot: "llm", provider: "gemini", model_id: "gemini-2.5-flash", supports_vision: true });
    reg.register({ slot: "llm", provider: "deepseek", model_id: "deepseek-r1", supports_vision: false });
    reg.register({ slot: "embedding", provider: "openai", model_id: "text-embedding-3-large" });
    reg.register({ slot: "rerank", provider: "generic", model_id: "bge-reranker-v2-m3" });
    reg.register({ slot: "stt", provider: "openai", model_id: "whisper-1" });
    reg.register({ slot: "tts", provider: "openai", model_id: "gpt-4o-mini-tts" });
    return reg;
  }

  public breakerFor(provider: string, modelId: string): ThreeStateCircuitBreaker {
    const key = `${provider.trim().toLowerCase()}:${modelId.trim()}`;
    let brk = this._breakers.get(key);
    if (!brk) {
      brk = new ThreeStateCircuitBreaker({ failureThreshold: 2, cooldownSeconds: 30.0 });
      this._breakers.set(key, brk);
    }
    return brk;
  }

  private static l2CacheKey(tenantId: string, scopes: readonly string[], query: string): string {
    const normScopes = Array.from(
      new Set(scopes.map((s) => s.trim().toLowerCase()).filter(Boolean)),
    )
      .sort()
      .join(",");
    const normQ = query.trim().toLowerCase().replace(/\s+/g, " ");
    const digest = crypto
      .createHash("sha256")
      .update(`${tenantId}|${normScopes}|${normQ}`, "utf8")
      .digest("hex")
      .slice(0, 24);
    return `l2_${tenantId}_${digest}`;
  }

  public seedL2FaqCache(input: {
    tenant_id: string;
    scopes: readonly string[];
    query: string;
    answer: string;
  }): string {
    const k = EnterpriseModelGateway.l2CacheKey(input.tenant_id, input.scopes, input.query);
    this._l2SemanticCache.set(k, input.answer);
    return k;
  }

  public async dispatchLlm(input: {
    session_id: string;
    turn_id: string;
    tenant_id: string;
    principal_id?: string | null;
    principal_scopes: readonly string[];
    primary_provider: string;
    primary_model: string;
    messages: ReadonlyArray<Record<string, unknown>>;
    upstream_invoke: UpstreamInvokeFn;
    source_history_provider?: string;
    options?: Record<string, unknown>;
    virtual_key_id?: string | null;
    client_ip?: string;
    target_cloud?: CloudTargetKind | null;
    fallback_models?: readonly string[];
    fallback_provider_map?: Record<string, string>;
    estimated_input_tokens?: number;
    max_output_tokens?: number;
    priority?: "vip" | "standard" | "batch";
    global_load?: GlobalLoadSnapshot;
    realtime_query?: boolean;
    has_write_side_effects?: boolean;
    idempotency_key?: string | null;
    use_compliance_script_l3?: boolean;
    force_pii_failure_for_test?: boolean;
    route_self_hosted_prefix?: string | null;
  }): Promise<GatewayDispatchResult> {
    let tpmLimit: number | null = null;
    let vkPol: ReturnType<KmsProviderKeyVault["getVirtualKeyPolicy"]> = null;
    if (input.virtual_key_id) {
      vkPol = this.kms_vault.getVirtualKeyPolicy(input.virtual_key_id);
      if (!vkPol) {
        throw new Error(`UNKNOWN_VIRTUAL_KEY_POLICY_FAIL_CLOSED:${input.virtual_key_id}`);
      }
      if (vkPol.org_id !== input.tenant_id) {
        throw new Error(
          `VIRTUAL_KEY_CROSS_ORG_FORBIDDEN:key=${input.virtual_key_id}:key_org=${vkPol.org_id}:req_org=${input.tenant_id}`,
        );
      }
      vkPol.assertModelAllowed(input.primary_model);
      if (input.fallback_models) {
        for (const fbModel of input.fallback_models) {
          vkPol.assertModelAllowed(fbModel);
        }
      }
      tpmLimit = vkPol.tpm_limit;
      if (vkPol.rpm_limit != null && vkPol.rpm_limit > 0) {
        let vkLim = this._vkRpmLimiters.get(input.virtual_key_id);
        if (!vkLim) {
          vkLim = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: vkPol.rpm_limit });
          this._vkRpmLimiters.set(input.virtual_key_id, vkLim);
        }
        const vkRl = vkLim.checkAndConsume(`${input.tenant_id}:${input.virtual_key_id}`);
        if (!vkRl.allowed) {
          throw new Error(`MODEL_GATEWAY_RATE_LIMITED:virtual_key_rpm:${vkRl.reason}`);
        }
      }
    }

    const slotRec = this.slot_registry.assertModelInSlot({
      slot: "llm",
      provider: input.primary_provider,
      model_id: input.primary_model,
    });

    const translatedId = input.target_cloud
      ? this.cloud_mapper.translate(input.primary_model, input.target_cloud)
      : null;

    const vlm = normalizeVlmMessages(input.messages, { supports_vision: slotRec.supports_vision });
    const pii = this.pii_guard.redactMessages(vlm.messages, {
      force_failure_for_test: Boolean(input.force_pii_failure_for_test),
    });

    const estIn = input.estimated_input_tokens ?? 512;
    const maxOut = input.max_output_tokens ?? 512;
    const limitV = this.rate_limiter.admit({
      tenant_key: input.virtual_key_id ?? input.tenant_id,
      client_ip: input.client_ip ?? "127.0.0.1",
      estimated_input_tokens: estIn,
      max_output_tokens: maxOut,
      tpm_limit: tpmLimit,
      priority: input.priority ?? "standard",
      global_load: input.global_load,
    });
    if (!limitV.allowed) {
      throw new Error(`MODEL_GATEWAY_RATE_LIMITED:${limitV.layer_blocked}:${limitV.reason}`);
    }
    const tpmRsv = limitV.tpm_reservation;

    const compat = this.history_compat.adapt({
      source_provider: input.source_history_provider ?? input.primary_provider,
      target_provider: input.primary_provider,
      messages: pii.messages,
      options: input.options,
    });

    const extractMessageText = (content: unknown): string => {
      if (typeof content === "string") return content;
      if (Array.isArray(content)) {
        const parts: string[] = [];
        for (const blk of content) {
          if (typeof blk === "string") {
            parts.push(blk);
          } else if (blk && typeof blk === "object") {
            const b = blk as Record<string, unknown>;
            if (typeof b["text"] === "string") {
              parts.push(b["text"]);
            } else if (typeof b["type"] === "string") {
              parts.push(JSON.stringify(b));
            }
          }
        }
        return parts.join("\n");
      }
      if (content && typeof content === "object") {
        try {
          return JSON.stringify(content);
        } catch {
          return "";
        }
      }
      return String(content ?? "");
    };

    let lastUserText = "";
    for (let i = compat.messages.length - 1; i >= 0; i -= 1) {
      const m = compat.messages[i]!;
      if (String(m["role"] ?? "").toLowerCase() === "user") {
        lastUserText = extractMessageText(m["content"]);
        break;
      }
    }
    const isRealtime =
      Boolean(input.realtime_query) ||
      this._realtimePatterns.some((p) => lastUserText.toLowerCase().includes(p));

    // Safe coalescer key: bind org_id, principal_id, principal_scopes, model, full normalized history & options
    const coalescerPromptFingerprint = crypto
      .createHash("sha256")
      .update(
        JSON.stringify({
          org_id: input.tenant_id,
          principal_id: input.principal_id ?? "",
          principal_scopes: [...(input.principal_scopes ?? [])].sort(),
          model_id: input.primary_model,
          messages: compat.messages,
          options: compat.options,
        }),
        "utf8",
      )
      .digest("hex");

    const replicaPlan = input.route_self_hosted_prefix
      ? this.replica_router.route({
          prefix_key: input.route_self_hosted_prefix,
          prompt_tokens: estIn,
          is_peak_burst: (input.global_load?.system_load_ratio ?? 0) >= 0.75,
        })
      : null;

    const callTier = async (
      prov: string,
      mod: string,
      msgs: Array<Record<string, unknown>>,
      opts: Record<string, unknown>,
    ): Promise<ModelTurnOutcome> => {
      const brk = this.breakerFor(prov, mod);
      if (!brk.allowRequest()) {
        throw new Error(`CIRCUIT_OPEN:${prov}:${mod}`);
      }
      if (input.fallback_models && input.fallback_models.length > 0) {
        const fbCfg: ServerFallbackConfig = {
          primary_model: mod,
          fallback_models: input.fallback_models,
          enable_on_refusal: true,
        };
        return this.refusal_middleware.execute({
          session_id: input.session_id,
          turn_id: input.turn_id,
          primary_provider: prov,
          fallback_config: fbCfg,
          fallback_provider_map: input.fallback_provider_map ?? {},
          messages: msgs,
          invoke_fn: async (p, m, h) => {
            const fc = this.history_compat.adapt({
              source_provider: prov,
              target_provider: p,
              messages: h,
              options: opts,
            });
            const { result } = await this.retry_executor.execute(
              () => input.upstream_invoke(p, m, fc.messages, fc.options),
              {
                has_write_side_effects: input.has_write_side_effects,
                idempotency_key: input.idempotency_key,
              },
            );
            return result;
          },
        });
      }
      const { result } = await this.retry_executor.execute(
        async () => {
          try {
            const out = await input.upstream_invoke(prov, mod, msgs, opts);
            brk.recordSuccess();
            return out;
          } catch (err) {
            brk.recordFailure();
            throw err;
          }
        },
        {
          has_write_side_effects: input.has_write_side_effects,
          idempotency_key: input.idempotency_key,
        },
      );
      return result;
    };

    // L0 Frontier
    try {
      const { value: l0Out, coalesced } = await this.coalescer.execute({
        tenant_id: input.tenant_id,
        model_id: input.primary_model,
        prompt: coalescerPromptFingerprint,
        factory: () => callTier(input.primary_provider, input.primary_model, compat.messages, compat.options),
        is_realtime: isRealtime,
        has_write_side_effects: input.has_write_side_effects,
      });
      if (tpmRsv) {
        const actual = (l0Out.usage_iterations ?? []).reduce(
          (acc, it) =>
            acc +
            it.input_uncached_tokens +
            it.output_tokens +
            (it.cache_read_tokens ?? 0) +
            (it.cache_write_tokens ?? 0),
          0,
        );
        this.rate_limiter.tenant_tpm.reconcileActualUsage(tpmRsv.reservation_id, {
          actual_total_tokens: actual || estIn,
        });
      }
      return Object.freeze({
        degradation_level: DegradationLevel.L0_FRONTIER,
        provider: l0Out.active_provider,
        model_id: l0Out.active_model,
        translated_cloud_model_id: translatedId,
        content: l0Out.content,
        stop_reason: l0Out.stop_reason,
        pii_labels_redacted: pii.triggered_labels,
        vlm_placeholders_added: vlm.filled_count,
        history_compat: compat,
        usage_iterations: l0Out.usage_iterations ?? [],
        coalesced,
        vip_human_queued: false,
        compliance_script_id: null,
        replica_plan: replicaPlan,
      });
    } catch (err) {
      if (tpmRsv) this.rate_limiter.tenant_tpm.lockFailClosed(tpmRsv.reservation_id);
      if (err instanceof Error && err.message.startsWith("RETRY_FORBIDDEN_WRITE")) {
        throw err;
      }
    }

    // L1 Small Distilled Model (re-check Virtual Key model allowlist!)
    try {
      if (vkPol) {
        vkPol.assertModelAllowed(this._l1SmallModel);
      }
      const l1Compat = this.history_compat.adapt({
        source_provider: input.primary_provider,
        target_provider: this._l1SmallProvider,
        messages: compat.messages,
        options: compat.options,
      });
      const l1Brk = this.breakerFor(this._l1SmallProvider, this._l1SmallModel);
      if (!l1Brk.allowRequest()) throw new Error("CIRCUIT_OPEN_L1");
      const l1Out = await input.upstream_invoke(
        this._l1SmallProvider,
        this._l1SmallModel,
        l1Compat.messages,
        l1Compat.options,
      );
      l1Brk.recordSuccess();
      return Object.freeze({
        degradation_level: DegradationLevel.L1_SMALL,
        provider: l1Out.active_provider,
        model_id: l1Out.active_model,
        translated_cloud_model_id: null,
        content: l1Out.content,
        stop_reason: l1Out.stop_reason,
        pii_labels_redacted: pii.triggered_labels,
        vlm_placeholders_added: vlm.filled_count,
        history_compat: l1Compat,
        usage_iterations: l1Out.usage_iterations ?? [],
        coalesced: false,
        vip_human_queued: false,
        compliance_script_id: null,
        replica_plan: replicaPlan,
      });
    } catch {
      this.breakerFor(this._l1SmallProvider, this._l1SmallModel).recordFailure();
    }

    // L2 Tenant+Scope Bound Semantic FAQ Cache (NEVER realtime queries)
    if (!isRealtime) {
      const k = EnterpriseModelGateway.l2CacheKey(
        input.tenant_id,
        input.principal_scopes,
        lastUserText,
      );
      const cached = this._l2SemanticCache.get(k);
      if (cached !== undefined) {
        return Object.freeze({
          degradation_level: DegradationLevel.L2_CACHE_FAQ,
          provider: "semantic_cache",
          model_id: "l2-tenant-faq-cache",
          translated_cloud_model_id: null,
          content: cached,
          stop_reason: "cache_hit",
          pii_labels_redacted: pii.triggered_labels,
          vlm_placeholders_added: vlm.filled_count,
          history_compat: compat,
          usage_iterations: [],
          coalesced: false,
          vip_human_queued: false,
          compliance_script_id: null,
          replica_plan: replicaPlan,
        });
      }
    }

    // L3 Static Safe Fallback + VIP Human Queue + optional verbatim Compliance Vector Top-1
    let l3Text = this.compliance_fallback.default_safe_script;
    let scriptId: string | null = null;
    if (input.use_compliance_script_l3) {
      const m = this.compliance_fallback.matchTop1({
        query: lastUserText,
        tenant_id: input.tenant_id,
      });
      l3Text = m.verbatim_text;
      scriptId = m.script_id;
    }
    const vipQueued = input.priority === "vip";
    if (vipQueued) {
      this.vip_human_queue.push({
        session_id: input.session_id,
        turn_id: input.turn_id,
        tenant_id: input.tenant_id,
        reason: "L3_DEGRADATION_VIP_ESCALATION",
      });
    }
    return Object.freeze({
      degradation_level: DegradationLevel.L3_STATIC_HUMAN,
      provider: "static_fallback",
      model_id: "l3-static-compliance",
      translated_cloud_model_id: null,
      content: l3Text,
      stop_reason: "degraded_l3",
      pii_labels_redacted: pii.triggered_labels,
      vlm_placeholders_added: vlm.filled_count,
      history_compat: compat,
      usage_iterations: [],
      coalesced: false,
      vip_human_queued: vipQueued,
      compliance_script_id: scriptId,
      replica_plan: replicaPlan,
    });
  }
}
