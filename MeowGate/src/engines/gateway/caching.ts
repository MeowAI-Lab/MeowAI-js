/**
 * Engine 5A: 3-tier caching (L1 Content-Hash, L2 Prompt Cache w/ _cache_off & 15-RPM sharding, L3 Guarded Semantic) & 3s Coalescing.
 */

import {
  ExactContentHashCache as CoreExactContentHashCache,
  RequestCoalescer as CoreRequestCoalescer,
  buildCjkSearchTokens,
} from "@meowai/core";

import { type NormalizedUsage, ProviderName } from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";

interface L1Entry {
  value: unknown;
  expiresMono: number;
}

export class ExactContentHashCache {
  private readonly maxEntries: number;
  private readonly clock: ClockPort;
  private readonly store = new Map<string, L1Entry>();
  public hits = 0;
  public misses = 0;

  public constructor(options: { maxEntries?: number; clock?: ClockPort | null } = {}) {
    this.maxEntries = Math.max(1, options.maxEntries ?? 4096);
    this.clock = options.clock ?? new SystemClock();
  }

  public static buildKey(options: {
    tenantId: string;
    modelId: string;
    promptVersion: string;
    schemaHash: string;
    normalizedInput: unknown;
    decodingParams?: Record<string, unknown> | null;
  }): string {
    return CoreExactContentHashCache.hashKey({
      tenant_id: options.tenantId,
      model_id: options.modelId,
      prompt_version: options.promptVersion,
      schema_hash: options.schemaHash,
      input: options.normalizedInput,
      params: options.decodingParams ?? {},
    });
  }

  public get<T = unknown>(key: string): T | null {
    const now = this.clock.monotonicSeconds();
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return null;
    }
    if (now > entry.expiresMono) {
      this.store.delete(key);
      this.misses += 1;
      return null;
    }
    // Move to end for LRU
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits += 1;
    return structuredClone(entry.value) as T;
  }

  public set(key: string, value: unknown, options: { ttlSeconds?: number } = {}): void {
    if (value === null || value === undefined) {
      return;
    }
    const now = this.clock.monotonicSeconds();
    this.store.delete(key);
    this.store.set(key, {
      value: structuredClone(value),
      expiresMono: now + Math.max(1.0, options.ttlSeconds ?? 300.0),
    });
    while (this.store.size > this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      } else {
        break;
      }
    }
  }

  public invalidateAll(): number {
    const n = this.store.size;
    this.store.clear();
    return n;
  }
}

export class PromptCachePolicyManager {
  public readonly cliff_drop_threshold: number;
  private readonly maxAlerts: number;
  public last_prefix_hash: string | null = null;
  public last_hit_ratio: number | null = null;
  public readonly alerts: Array<Record<string, unknown>> = [];

  public constructor(options: { cliffDropThreshold?: number; maxAlerts?: number } = {}) {
    this.cliff_drop_threshold = options.cliffDropThreshold ?? 0.15;
    this.maxAlerts = Math.max(10, options.maxAlerts ?? 1000);
  }

  private pushAlert(alert: Record<string, unknown>): void {
    this.alerts.push(alert);
    if (this.alerts.length > this.maxAlerts) {
      this.alerts.splice(0, this.alerts.length - this.maxAlerts);
    }
  }

  public static shouldEnableExplicitCacheWrite(options: {
    expectedReuseCount: number;
    prefixTokens: number;
    writeMultiplier?: number;
    minCacheableTokens?: number;
  }): boolean {
    const minTok = options.minCacheableTokens ?? 1024;
    const mult = options.writeMultiplier ?? 1.25;
    if (options.prefixTokens < minTok) {
      return false;
    }
    return !(mult > 1.0 && options.expectedReuseCount < 2);
  }

  public static shouldInlineFullRubric(options: {
    ruleCount: number;
    estimatedRpm: number;
    totalRubricTokens: number;
  }): boolean {
    return (
      options.ruleCount <= 50 &&
      options.totalRubricTokens <= 12_000 &&
      options.estimatedRpm >= 5.0
    );
  }

  public static computeShardedCacheKey(options: {
    baseKey: string;
    estimatedRpm: number;
    routingHint?: string;
    rpmPerBucket?: number;
  }): string {
    const buckets = Math.max(1, Math.ceil(options.estimatedRpm / Math.max(1.0, options.rpmPerBucket ?? 15.0)));
    if (buckets === 1) {
      return options.baseKey;
    }
    const slot = Number.parseInt(
      sha256Hex(`${options.baseKey}:${options.routingHint ?? ""}`).slice(0, 8),
      16,
    ) % buckets;
    return `${options.baseKey}:b${slot}`;
  }

  public static buildProviderCacheHints(options: {
    provider: ProviderName;
    cacheKey: string;
    enableExplicitWrite: boolean;
    use1hTtl?: boolean;
  }): Record<string, unknown> {
    const hints: Record<string, unknown> = { prompt_cache_key: options.cacheKey };
    if (!options.enableExplicitWrite) {
      hints["explicit_cache_write"] = false;
      return hints;
    }
    if (options.provider === ProviderName.ANTHROPIC) {
      hints["cache_breakpoints"] = options.use1hTtl
        ? [
            { ttl: "1h", slot: "system" },
            { ttl: "5m", slot: "examples" },
          ]
        : [{ ttl: "5m", slot: "system" }];
      hints["bedrock_tool_node_cache_point"] = true;
    } else if (options.provider === ProviderName.OPENAI) {
      hints["prompt_cache_retention"] = "24h";
    } else if (options.provider === ProviderName.LOCAL) {
      hints["qwen_filler_block"] = " ";
    }
    return hints;
  }

  public auditTurn(options: {
    systemPrefix: string;
    usage: NormalizedUsage;
  }): Record<string, unknown> | null {
    const fp = sha256Hex(options.systemPrefix);
    const prev = this.last_prefix_hash;
    if (prev !== null && fp !== prev) {
      const alert = { kind: "prefix_mutation", previous: prev.slice(0, 12), current: fp.slice(0, 12) };
      this.pushAlert(alert);
      this.last_prefix_hash = fp;
      return alert;
    }
    this.last_prefix_hash = fp;
    if (options.usage.full_input_tokens <= 0) {
      return null;
    }
    const ratio = options.usage.cache_hit_ratio;
    if (this.last_hit_ratio !== null && this.last_hit_ratio - ratio > this.cliff_drop_threshold) {
      const cliffAlert = {
        kind: "cache_hit_cliff",
        previous_ratio: Number(this.last_hit_ratio.toFixed(4)),
        current_ratio: Number(ratio.toFixed(4)),
      };
      this.pushAlert(cliffAlert);
      this.last_hit_ratio = ratio;
      return cliffAlert;
    }
    this.last_hit_ratio = ratio;
    return null;
  }
}

const ENTITY_ID_RE = /(?:\b[A-Z]{2,5}-\d{2,}\b|\b\d{4,}\b|订单\s*\d+|SKU\s*[A-Za-z0-9-]+)/i;
const NEGATION_WORDS = [
  "不能",
  "不要",
  "取消",
  "退货",
  "退款",
  "拒绝",
  "禁用",
  "不是",
  "无法",
  "not ",
  "don't",
  "cancel",
  "refund",
  "disable",
  "never",
];
const VOLATILE_WORDS = [
  "价格",
  "报价",
  "库存",
  "余额",
  "状态",
  "发货",
  "物流",
  "price",
  "stock",
  "balance",
  "status",
];
const SUBJECT_NOUN_RE = /(?:键盘|鼠标|发票|合同|工单|账户|节点|服务|订单|审批|[A-Z]{2,}\d*)/g;

function tokenizeCjkAndWord(text: string): Set<string> {
  const tokenized = buildCjkSearchTokens(text, { includeUnigrams: true });
  return new Set(tokenized ? tokenized.split(" ").filter(Boolean) : []);
}

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

interface SemanticEntry {
  tenantId: string;
  aclRoles: Set<string>;
  dataVersion: string;
  queryText: string;
  tokens: Set<string>;
  entities: Set<string>;
  response: unknown;
  expiresMono: number;
}

export class RestrictedSemanticCache {
  public enabled: boolean;
  public readonly similarity_threshold: number;
  private readonly maxEntries: number;
  private readonly clock: ClockPort;
  private entries: SemanticEntry[] = [];

  public constructor(
    options: {
      enabled?: boolean;
      similarityThreshold?: number;
      maxEntries?: number;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.enabled = options.enabled ?? false;
    this.similarity_threshold = options.similarityThreshold ?? 0.93;
    this.maxEntries = Math.max(1, options.maxEntries ?? 2048);
    this.clock = options.clock ?? new SystemClock();
  }

  public static isEligible(query: string): [boolean, string] {
    const low = query.toLowerCase();
    if (ENTITY_ID_RE.test(query)) {
      return [false, "entity_id_present"];
    }
    if (NEGATION_WORDS.some((w) => low.includes(w))) {
      return [false, "negation_or_write_word_present"];
    }
    if (VOLATILE_WORDS.some((w) => low.includes(w))) {
      return [false, "volatile_realtime_fact_forbidden"];
    }
    return [true, "eligible"];
  }

  private static extractSubjectNouns(query: string): Set<string> {
    const nouns = query.match(SUBJECT_NOUN_RE) ?? [];
    return new Set(nouns.map((n) => n.toLowerCase()));
  }

  public put(options: {
    tenantId: string;
    aclRoles: readonly string[];
    dataVersion: string;
    query: string;
    response: unknown;
    ttlSeconds?: number;
  }): boolean {
    if (!this.enabled || options.response === null || options.response === undefined) {
      return false;
    }
    const [ok] = RestrictedSemanticCache.isEligible(options.query);
    if (!ok) {
      return false;
    }
    const now = this.clock.monotonicSeconds();
    this.entries.push({
      tenantId: options.tenantId,
      aclRoles: new Set(options.aclRoles),
      dataVersion: options.dataVersion,
      queryText: options.query,
      tokens: tokenizeCjkAndWord(options.query),
      entities: RestrictedSemanticCache.extractSubjectNouns(options.query),
      response: structuredClone(options.response),
      expiresMono: now + Math.max(1.0, options.ttlSeconds ?? 300.0),
    });
    if (this.entries.length > this.maxEntries) {
      this.entries = this.entries.slice(-this.maxEntries);
    }
    return true;
  }

  public lookup<T = unknown>(options: {
    tenantId: string;
    aclRoles: readonly string[];
    dataVersion: string;
    query: string;
  }): [T | null, string] {
    if (!this.enabled) {
      return [null, "disabled"];
    }
    const [ok, reason] = RestrictedSemanticCache.isEligible(options.query);
    if (!ok) {
      return [null, `bypassed:${reason}`];
    }
    const now = this.clock.monotonicSeconds();
    const qTokens = tokenizeCjkAndWord(options.query);
    const qEntities = RestrictedSemanticCache.extractSubjectNouns(options.query);
    const callerRoles = new Set(options.aclRoles);

    let bestSim = 0.0;
    let bestResp: unknown = null;

    for (const ent of this.entries) {
      if (now > ent.expiresMono) continue;
      if (ent.tenantId !== options.tenantId || ent.dataVersion !== options.dataVersion) continue;
      if (ent.aclRoles.size > 0 && ![...ent.aclRoles].every((r) => callerRoles.has(r))) continue;
      if (!setsEqual(ent.entities, qEntities)) continue;

      let inter = 0;
      for (const tok of qTokens) {
        if (ent.tokens.has(tok)) inter += 1;
      }
      const unionSize = qTokens.size + ent.tokens.size - inter;
      const sim = unionSize > 0 ? inter / unionSize : 0.0;
      if (sim >= this.similarity_threshold && sim > bestSim) {
        bestSim = sim;
        bestResp = ent.response;
      }
    }

    if (bestResp !== null) {
      return [structuredClone(bestResp) as T, `hit:${bestSim.toFixed(4)}`];
    }
    return [null, "miss"];
  }
}

export class RequestCoalescer {
  private readonly core = new CoreRequestCoalescer<unknown>();
  private readonly activeKeys = new Set<string>();
  public coalesced_count = 0;

  public async run<T>(key: string, coroFactory: () => Promise<T>): Promise<T> {
    const alreadyInflight = this.activeKeys.has(key);
    if (alreadyInflight) {
      this.coalesced_count += 1;
    } else {
      this.activeKeys.add(key);
    }
    try {
      const res = await this.core.coalesce(key, coroFactory);
      return structuredClone(res) as T;
    } finally {
      if (!alreadyInflight) {
        this.activeKeys.delete(key);
      }
    }
  }
}
