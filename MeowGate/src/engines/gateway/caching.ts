/**
 * Engine 5A: 3-tier caching (L1 Content-Hash, L2 Prompt Cache w/ _cache_off & 15-RPM sharding, L3 Guarded Semantic) & 3s Coalescing.
 */

import {
  ExactContentHashCache as CoreExactContentHashCache,
  buildCjkSearchTokens,
} from "@meowai/core";

import { TerminalBusinessError } from "../../domain/errors.js";
import { type NormalizedUsage, ProviderName } from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";

interface L1Entry {
  value: unknown;
  expiresMono: number;
  tenantId: string;
  promptVersion: string;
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

  public set(
    key: string,
    value: unknown,
    options: { ttlSeconds?: number; tenantId?: string; promptVersion?: string } = {},
  ): void {
    if (value === null || value === undefined) {
      return;
    }
    const now = this.clock.monotonicSeconds();
    this.store.delete(key);
    this.store.set(key, {
      value: structuredClone(value),
      expiresMono: now + Math.max(1.0, options.ttlSeconds ?? 300.0),
      tenantId: options.tenantId ?? "",
      promptVersion: options.promptVersion ?? "",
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

  public invalidateScope(options: { tenantId?: string | null; promptVersion?: string | null }): number {
    if (!options.tenantId && !options.promptVersion) {
      return this.invalidateAll();
    }
    let removed = 0;
    for (const [k, entry] of [...this.store.entries()]) {
      if (options.tenantId && entry.tenantId !== options.tenantId) continue;
      if (options.promptVersion && entry.promptVersion !== options.promptVersion) continue;
      this.store.delete(k);
      removed += 1;
    }
    return removed;
  }

  public invalidateAll(): number {
    const n = this.store.size;
    this.store.clear();
    return n;
  }
}

const DYNAMIC_PREFIX_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ["iso_timestamp", /\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/],
  ["uuid", /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i],
  ["request_id", /\b(?:request_id|trace_id|correlation_id|nonce)\s*[:=]\s*[A-Za-z0-9_-]{6,}/i],
];

export interface LockedPromptPrefix {
  readonly prefix_text: string;
  readonly prefix_sha256: string;
  readonly estimated_tokens: number;
  readonly dynamic_contamination_warnings: readonly string[];
  buildBreakpointHints(options: {
    provider: ProviderName;
    cacheKey?: string | null;
    expectedReuseCount?: number;
    use1hTtl?: boolean;
  }): Record<string, unknown>;
}

export class PromptPrefixAssembler {
  public static assemble(options: {
    instructions: string;
    schemaDefinitions?: string;
    sharedHandbook?: string;
    fixedFewShot?: string;
    strictRejectDynamic?: boolean;
  }): LockedPromptPrefix {
    const sections: string[] = [];
    const pairs: ReadonlyArray<readonly [string, string]> = [
      ["INSTRUCTIONS", options.instructions],
      ["SCHEMA_DEFINITIONS", options.schemaDefinitions ?? ""],
      ["SHARED_HANDBOOK", options.sharedHandbook ?? ""],
      ["FIXED_FEW_SHOT", options.fixedFewShot ?? ""],
    ];
    for (const [tag, body] of pairs) {
      const cleaned = body.trim();
      if (cleaned) {
        sections.push(`[${tag}]\n${cleaned}`);
      }
    }
    const prefixText = sections.join("\n\n");
    const warnings: string[] = [];
    for (const [kind, pat] of DYNAMIC_PREFIX_PATTERNS) {
      const m = pat.exec(prefixText);
      if (m !== null) {
        warnings.push(`DYNAMIC_PREFIX_${kind.toUpperCase()}:matched=${JSON.stringify(m[0])}`);
      }
    }
    if (options.strictRejectDynamic && warnings.length > 0) {
      throw new TerminalBusinessError(
        `Dynamic tokens detected inside locked Prompt Cache prefix: ${warnings.join("; ")}`,
        { errorCode: "DYNAMIC_PREFIX_CONTAMINATION" },
      );
    }
    const prefixSha = sha256Hex(prefixText);
    const estTokens = prefixText ? Math.max(1, Math.floor(prefixText.length / 3)) : 0;
    return Object.freeze({
      prefix_text: prefixText,
      prefix_sha256: prefixSha,
      estimated_tokens: estTokens,
      dynamic_contamination_warnings: Object.freeze(warnings),
      buildBreakpointHints(hintOpts: {
        provider: ProviderName;
        cacheKey?: string | null;
        expectedReuseCount?: number;
        use1hTtl?: boolean;
      }): Record<string, unknown> {
        const effKey = hintOpts.cacheKey ?? `prefix_${prefixSha.slice(0, 16)}`;
        const enableWrite = PromptCachePolicyManager.shouldEnableExplicitCacheWrite({
          expectedReuseCount: hintOpts.expectedReuseCount ?? 10,
          prefixTokens: estTokens,
        });
        return PromptCachePolicyManager.buildProviderCacheHints({
          provider: hintOpts.provider,
          cacheKey: effKey,
          enableExplicitWrite: enableWrite,
          use1hTtl: hintOpts.use1hTtl,
        });
      },
    });
  }
}

export class PromptCachePolicyManager {
  public readonly cliff_drop_threshold: number;
  private readonly maxAlerts: number;
  public last_prefix_hash: string | null = null;
  private lastPrefixBytes: Buffer | null = null;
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
    const curBytes = Buffer.from(options.systemPrefix, "utf8");
    const prev = this.last_prefix_hash;
    const prevBytes = this.lastPrefixBytes;
    if (prev !== null && fp !== prev) {
      let firstDiffByte: number | null = null;
      let diffPreview = "";
      if (prevBytes !== null) {
        const limit = Math.min(prevBytes.length, curBytes.length);
        firstDiffByte = limit;
        for (let i = 0; i < limit; i += 1) {
          if (prevBytes[i] !== curBytes[i]) {
            firstDiffByte = i;
            break;
          }
        }
        const start = Math.max(0, firstDiffByte - 12);
        diffPreview = curBytes.subarray(start, firstDiffByte + 24).toString("utf8");
      }
      const alert: Record<string, unknown> = {
        kind: "prefix_mutation",
        previous: prev.slice(0, 12),
        current: fp.slice(0, 12),
        first_diff_byte: firstDiffByte,
        diff_preview: diffPreview,
      };
      this.pushAlert(alert);
      this.last_prefix_hash = fp;
      this.lastPrefixBytes = curBytes;
      return alert;
    }
    this.last_prefix_hash = fp;
    this.lastPrefixBytes = curBytes;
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

function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length === 0 || a.length !== b.length) return 0.0;
  let dot = 0.0;
  let na = 0.0;
  let nb = 0.0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom > 0.0 ? dot / denom : 0.0;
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
  embedding: readonly number[] | null;
}

export class RestrictedSemanticCache {
  public enabled: boolean;
  public readonly similarity_threshold: number;
  private readonly maxEntries: number;
  private readonly clock: ClockPort;
  private readonly entityPattern: RegExp;
  private readonly embedFn: ((text: string) => readonly number[]) | null;
  private entries: SemanticEntry[] = [];

  public constructor(
    options: {
      enabled?: boolean;
      similarityThreshold?: number;
      maxEntries?: number;
      clock?: ClockPort | null;
      entityPattern?: RegExp | string | null;
      embedFn?: ((text: string) => readonly number[]) | null;
    } = {},
  ) {
    this.enabled = options.enabled ?? false;
    this.similarity_threshold = options.similarityThreshold ?? 0.93;
    this.maxEntries = Math.max(1, options.maxEntries ?? 2048);
    this.clock = options.clock ?? new SystemClock();
    this.embedFn = options.embedFn ?? null;
    if (typeof options.entityPattern === "string") {
      this.entityPattern = new RegExp(options.entityPattern, "g");
    } else if (options.entityPattern instanceof RegExp) {
      const flags = options.entityPattern.flags.includes("g")
        ? options.entityPattern.flags
        : `${options.entityPattern.flags}g`;
      this.entityPattern = new RegExp(options.entityPattern.source, flags);
    } else {
      this.entityPattern = SUBJECT_NOUN_RE;
    }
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

  private extractSubjectNouns(query: string): Set<string> {
    const nouns = query.match(this.entityPattern) ?? [];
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
    // Prune expired entries BEFORE capping length so stale entries never displace fresh hot entries
    this.entries = this.entries.filter((e) => now <= e.expiresMono);
    const embedding = this.embedFn ? [...this.embedFn(options.query)] : null;
    this.entries.push({
      tenantId: options.tenantId,
      aclRoles: new Set(options.aclRoles),
      dataVersion: options.dataVersion,
      queryText: options.query,
      tokens: tokenizeCjkAndWord(options.query),
      entities: this.extractSubjectNouns(options.query),
      response: structuredClone(options.response),
      expiresMono: now + Math.max(1.0, options.ttlSeconds ?? 300.0),
      embedding,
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
    const qEntities = this.extractSubjectNouns(options.query);
    const qEmb = this.embedFn ? [...this.embedFn(options.query)] : null;
    const callerRoles = new Set(options.aclRoles);

    let bestSim = 0.0;
    let bestResp: unknown = null;

    for (const ent of this.entries) {
      if (now > ent.expiresMono) continue;
      if (ent.tenantId !== options.tenantId || ent.dataVersion !== options.dataVersion) continue;
      if (ent.aclRoles.size > 0 && ![...ent.aclRoles].every((r) => callerRoles.has(r))) continue;
      if (!setsEqual(ent.entities, qEntities)) continue;

      let sim = 0.0;
      if (qEmb !== null && ent.embedding !== null) {
        sim = cosineSimilarity(qEmb, ent.embedding);
      } else {
        let inter = 0;
        for (const tok of qTokens) {
          if (ent.tokens.has(tok)) inter += 1;
        }
        const unionSize = qTokens.size + ent.tokens.size - inter;
        sim = unionSize > 0 ? inter / unionSize : 0.0;
      }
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
  private readonly inflight = new Map<string, Promise<unknown>>();
  public readonly window_seconds: number;
  private readonly maxWindowEntries: number;
  private readonly clock: ClockPort;
  private readonly recentWindow = new Map<string, readonly [unknown, number]>();
  public coalesced_count = 0;

  public constructor(
    options: { windowSeconds?: number; maxWindowEntries?: number; clock?: ClockPort | null } = {},
  ) {
    this.window_seconds = Math.max(0.0, options.windowSeconds ?? 0.0);
    this.maxWindowEntries = Math.max(1, options.maxWindowEntries ?? 2048);
    this.clock = options.clock ?? new SystemClock();
  }

  private getRecent<T>(key: string): readonly [boolean, T | null] {
    if (this.window_seconds <= 0.0) return [false, null] as const;
    const entry = this.recentWindow.get(key);
    if (!entry) return [false, null] as const;
    const [val, expiresMono] = entry;
    if (this.clock.monotonicSeconds() > expiresMono) {
      this.recentWindow.delete(key);
      return [false, null] as const;
    }
    this.recentWindow.delete(key);
    this.recentWindow.set(key, entry);
    return [true, structuredClone(val) as T] as const;
  }

  private putRecent(key: string, value: unknown): void {
    if (this.window_seconds <= 0.0) return;
    const now = this.clock.monotonicSeconds();
    this.recentWindow.delete(key);
    this.recentWindow.set(key, [structuredClone(value), now + this.window_seconds] as const);
    while (this.recentWindow.size > this.maxWindowEntries) {
      const oldest = this.recentWindow.keys().next().value;
      if (oldest !== undefined) {
        this.recentWindow.delete(oldest);
      } else {
        break;
      }
    }
  }

  public async runWithMeta<T>(
    key: string,
    coroFactory: () => Promise<T>,
  ): Promise<{ value: T; coalesced: boolean }> {
    const [recentHit, recentVal] = this.getRecent<T>(key);
    if (recentHit) {
      this.coalesced_count += 1;
      return { value: recentVal as T, coalesced: true };
    }

    const existing = this.inflight.get(key);
    if (existing !== undefined) {
      this.coalesced_count += 1;
      const res = await existing;
      return { value: structuredClone(res) as T, coalesced: true };
    }

    const leaderPromise = Promise.resolve().then(() => coroFactory());
    this.inflight.set(key, leaderPromise);
    try {
      const res = await leaderPromise;
      this.putRecent(key, res);
      return { value: structuredClone(res) as T, coalesced: false };
    } finally {
      if (this.inflight.get(key) === leaderPromise) {
        this.inflight.delete(key);
      }
    }
  }

  public async run<T>(key: string, coroFactory: () => Promise<T>): Promise<T> {
    const { value } = await this.runWithMeta(key, coroFactory);
    return value;
  }
}
