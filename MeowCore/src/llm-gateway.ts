/**
 * Unified Cross-Provider Model Router with Prompt Cache Protection & Verbatim Reasoning Passback.
 *
 * 1. Preserves encrypted reasoning blocks verbatim (`thinking`/`signature`, `encrypted_content`, `thought_signature`).
 * 2. Strips provider-specific headers/markers (`cache-control`, `x-session-affinity`, `anthropic-beta`) when
 *    failing over to a different provider so fallback never cascades into HTTP 400.
 * 3. Protects Prompt Cache: freezes static `tools` array (sub-setting via `allowed_tools`), generates
 *    sharded `prompt_cache_key` (15 RPM shard affinity) & Prefix-Aware cluster replica routing.
 * 4. Enforces `zero_data_retention` and `inference_geo` pinning on every request.
 */

import crypto from "node:crypto";

const PROVIDER_SPECIFIC_HEADERS_TO_STRIP: Readonly<Record<string, ReadonlySet<string>>> = {
  anthropic: new Set(["x-session-affinity", "x-openai-organization"]),
  openai: new Set(["anthropic-beta", "x-session-affinity"]),
  gemini: new Set(["anthropic-beta", "x-session-affinity"]),
  vllm_local: new Set(["anthropic-beta"]),
};

const FALLBACK_INCOMPATIBLE_HEADERS = new Set([
  "cache-control",
  "cache_control",
  "x-session-affinity",
  "anthropic-beta",
]);

export interface RoutedModelPlan {
  readonly provider: string;
  readonly model_id: string;
  readonly prompt_cache_key: string;
  readonly prefix_affinity_replica: number;
  readonly headers: Record<string, string>;
  readonly preserved_reasoning_blocks: Array<Record<string, unknown>>;
  readonly stripped_incompatible_fields: string[];
  readonly zdr_enforced: boolean;
  readonly inference_geo: string;
  readonly allowed_tools_subset: string[];
}

export class UnifiedModelRouter {
  public readonly zdrEnforced: boolean;
  public readonly inferenceGeo: string;
  public readonly vllmReplicaCount: number;
  private readonly orgShardCounters = new Map<string, number>();

  public constructor(options: {
    zdrEnforced?: boolean;
    inferenceGeo?: string;
    vllmReplicaCount?: number;
  } = {}) {
    this.zdrEnforced = options.zdrEnforced ?? true;
    this.inferenceGeo = options.inferenceGeo ?? "cn-shanghai";
    this.vllmReplicaCount = Math.max(1, Math.trunc(options.vllmReplicaCount ?? 4));
  }

  public buildPromptCacheKey(params: {
    orgId: string;
    systemPrefix: string;
    frozenToolNames: readonly string[];
    rpmShardBucket?: number;
  }): string {
    // Preserve exact tool declaration order so KV-cache prefix order drift is surfaced instead of hidden!
    const canonical = `${params.orgId}|${params.systemPrefix}|${params.frozenToolNames.join(",")}`;
    const digest = crypto.createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 20);
    const shard = ((params.rpmShardBucket ?? 0) % 4 + 4) % 4;
    return `pck_${digest}_s${shard}`;
  }

  public prepareRequest(params: {
    orgId: string;
    targetProvider: string;
    modelId: string;
    systemPrefix: string;
    frozenTools: readonly string[];
    allowedToolsSubset?: readonly string[] | null;
    incomingHeaders?: Record<string, string> | null;
    reasoningBlocks?: ReadonlyArray<Record<string, unknown>> | null;
    isCrossProviderFallback?: boolean;
    rpmShardBucket?: number | null;
    shardKey?: string | null;
  }): RoutedModelPlan {
    const headers: Record<string, string> = { ...(params.incomingHeaders ?? {}) };
    const stripped: string[] = [];
    const targetLower = params.targetProvider.toLowerCase();
    const forbidden = PROVIDER_SPECIFIC_HEADERS_TO_STRIP[targetLower] ?? new Set<string>();
    const isFallback = params.isCrossProviderFallback ?? false;

    for (const hk of Object.keys(headers)) {
      const lhk = hk.toLowerCase();
      if (forbidden.has(lhk) || (isFallback && FALLBACK_INCOMPATIBLE_HEADERS.has(lhk))) {
        delete headers[hk];
        stripped.push(hk);
      }
    }

    const preserved: Array<Record<string, unknown>> = [];
    for (const blk of params.reasoningBlocks ?? []) {
      const blkProvider = String(blk["provider"] ?? params.targetProvider).toLowerCase();
      if (isFallback && blkProvider !== targetLower) {
        stripped.push(`foreign_reasoning:${blkProvider}`);
        continue;
      }
      preserved.push({ ...blk });
    }

    let resolvedShard: number;
    if (params.rpmShardBucket != null) {
      resolvedShard = params.rpmShardBucket;
    } else if (params.shardKey != null) {
      const hex8 = crypto
        .createHash("sha256")
        .update(params.shardKey, "utf8")
        .digest("hex")
        .slice(0, 8);
      resolvedShard = Number.parseInt(hex8, 16) % 4;
    } else {
      if (this.orgShardCounters.size >= 10_000 && !this.orgShardCounters.has(params.orgId)) {
        const oldestKey = this.orgShardCounters.keys().next().value;
        if (oldestKey !== undefined) this.orgShardCounters.delete(oldestKey);
      }
      resolvedShard = this.orgShardCounters.get(params.orgId) ?? 0;
      this.orgShardCounters.set(params.orgId, (resolvedShard + 1) % 4);
    }

    const cacheKey = this.buildPromptCacheKey({
      orgId: params.orgId,
      systemPrefix: params.systemPrefix,
      frozenToolNames: params.frozenTools,
      rpmShardBucket: resolvedShard,
    });
    const replicaHex = crypto.createHash("sha256").update(cacheKey, "utf8").digest("hex").slice(0, 8);
    const replica = Number.parseInt(replicaHex, 16) % this.vllmReplicaCount;

    headers["X-Inference-Geo"] = this.inferenceGeo;
    if (this.zdrEnforced) {
      headers["X-Zero-Data-Retention"] = "true";
    }

    return {
      provider: params.targetProvider,
      model_id: params.modelId,
      prompt_cache_key: cacheKey,
      prefix_affinity_replica: replica,
      headers,
      preserved_reasoning_blocks: preserved,
      stripped_incompatible_fields: stripped,
      zdr_enforced: this.zdrEnforced,
      inference_geo: this.inferenceGeo,
      allowed_tools_subset: [...(params.allowedToolsSubset ?? params.frozenTools)],
    };
  }
}
