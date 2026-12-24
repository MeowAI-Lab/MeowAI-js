/**
 * System-1 Fast Router with Entity-Guarded FAQ Short-Circuit, Semantic Cache Redlines,
 * Conflict Gate, Rejection Gate & Redis 8 Bidirectional FAQ Sync (Stage 4).
 */

import type { RequestContext } from "../domain/context.js";
import type { Citation } from "../domain/models.js";
import { tokenizeCjkAndWords } from "../gateway/mock-provider.js";

export type RouteDecisionType =
  | "faq_cache_hit"
  | "track0_sql"
  | "fast_grep_rag"
  | "direct_rag"
  | "clarify_or_deep"
  | "agentic_rag";

const ENTITY_CODE_RE = /[A-Z]{2,}(?:-[A-Z0-9]+)+/g;
const ERROR_CODE_RE = /(?<![A-Za-z0-9_])ERR-[A-Z0-9]+-\d+(?![A-Za-z0-9_])/;
const SQL_KEYWORDS_RE = /(?:价格|多少钱|标价|库存|现货|剩余数量|有货吗|单价|list_price|stock)/;

// Stage 4 Semantic Cache Redlines — requests matching ANY of these MUST bypass semantic FAQ cache!
const CACHE_NEGATION_OR_WRITE_RE =
  /(?:取消|撤销|退订|退款|不要|别查|别用|关闭|删除|禁用|停用|修改|变更|下单|提交|审批|\b(?:cancel|refund|delete|remove|disable|revoke|modify|update|submit|order|not|never|don't|dont)\b)/i;
const CACHE_ORDER_OR_ID_RE =
  /(?:\b(?:ORD|ORDER|SO|PO|TK|TICKET|INV)[-_]?[A-Z0-9]{3,}\b|#\d{4,}|(?<!\d)\d{6,}(?!\d))/i;
const CACHE_REALTIME_RE =
  /(?:实时|当前库存|目前库存|现在库存|现货|剩余数量|有货吗|今天价格|最新报价|real-?time\s+(?:stock|inventory|price))/i;

function cosineSim(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) return 0.0;
  let dot = 0.0;
  let naSq = 0.0;
  let nbSq = 0.0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    naSq += x * x;
    nbSq += y * y;
  }
  const na = Math.sqrt(naSq);
  const nb = Math.sqrt(nbSq);
  if (na === 0.0 || nb === 0.0) return 0.0;
  return dot / (na * nb);
}

export interface FAQCacheEntry {
  readonly tenant_id: string;
  readonly corpus_version: string;
  readonly canonical_question: string;
  readonly answer: string;
  readonly citations: readonly Citation[];
  readonly entities: ReadonlySet<string>;
  readonly expires_at?: number | null;
  readonly question_embedding?: readonly number[] | null;
}

export interface RouteDecision {
  readonly route: RouteDecisionType;
  readonly confidence: number;
  readonly reason: string;
  readonly matched_faq: FAQCacheEntry | null;
  readonly intent_scores: Record<string, number>;
  readonly cache_bypass_reason?: string | null;
}

const INTENT_LEXICONS: Readonly<Record<string, readonly string[]>> = {
  track0_sql: ["价格", "单价", "标价", "库存", "现货", "数量", "报价", "多少钱"],
  fast_grep_rag: ["故障码", "报错", "err", "异常", "排查", "超时", "离线"],
  direct_rag: ["政策", "条款", "规范", "参数", "指标", "sla", "手册", "配置", "流程", "接口"],
  agentic_rag: ["对比", "方案", "综合", "多区域", "预算", "选型建议", "同时", "并且", "比较"],
};

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

export interface RedisFaqClientLike {
  hset(key: string, field: string, value: string): Promise<unknown>;
  hgetall?(key: string): Promise<Record<string, string | Buffer> | null>;
  expire?(key: string, seconds: number): Promise<unknown>;
  del(key: string): Promise<unknown>;
}

export class System1Router {
  private readonly faqThreshold: number;
  private readonly conflictGap: number;
  private readonly rejectionFloor: number;
  private readonly faqCache: FAQCacheEntry[] = [];
  private readonly redisClient: RedisFaqClientLike | null;
  private readonly redisKeyPrefix: string;
  private readonly redisTtlSeconds: number;
  private readonly localTtlSeconds: number;

  public constructor(
    options: {
      faqThreshold?: number;
      conflictGapThreshold?: number;
      rejectionFloor?: number;
      redisClient?: RedisFaqClientLike | null;
      redisKeyPrefix?: string;
      redisTtlSeconds?: number;
      localTtlSeconds?: number;
    } = {},
  ) {
    this.faqThreshold = options.faqThreshold ?? 0.93;
    this.conflictGap = options.conflictGapThreshold ?? 0.15;
    this.rejectionFloor = options.rejectionFloor ?? 0.4;
    this.redisClient = options.redisClient ?? null;
    this.redisKeyPrefix = options.redisKeyPrefix ?? "meowrag:faq:";
    this.redisTtlSeconds = Math.max(60, Math.trunc(options.redisTtlSeconds ?? 3600));
    this.localTtlSeconds = Math.max(1, Math.trunc(options.localTtlSeconds ?? 3600));
  }

  public static isFaqCacheEligible(
    question: string,
    options: {
      isPersonalized?: boolean;
      categoryFilter?: string | null;
      metadataFilter?: unknown;
    } = {},
  ): [boolean, string | null] {
    if (options.isPersonalized) {
      return [false, "personalized_session"];
    }
    if (options.categoryFilter != null || options.metadataFilter != null) {
      return [false, "filtered_query"];
    }
    if (CACHE_NEGATION_OR_WRITE_RE.test(question)) {
      return [false, "negation_or_write_intent"];
    }
    if (CACHE_ORDER_OR_ID_RE.test(question)) {
      return [false, "order_or_instance_identifier"];
    }
    if (CACHE_REALTIME_RE.test(question)) {
      return [false, "realtime_state_query"];
    }
    return [true, null];
  }

  public async syncFaqToRedis(entry: FAQCacheEntry): Promise<boolean> {
    if (!this.redisClient) return false;
    const key = `${this.redisKeyPrefix}${entry.tenant_id}`;
    const field = `${entry.corpus_version}:${entry.canonical_question}`;
    await this.redisClient.hset(
      key,
      field,
      JSON.stringify({
        tenant_id: entry.tenant_id,
        corpus_version: entry.corpus_version,
        canonical_question: entry.canonical_question,
        answer: entry.answer,
        citations: entry.citations,
        entities: [...entry.entities].sort(),
        expires_at: entry.expires_at ?? null,
        question_embedding: entry.question_embedding ? [...entry.question_embedding] : null,
      }),
    );
    if (typeof this.redisClient.expire === "function") {
      await this.redisClient.expire(key, this.redisTtlSeconds);
    }
    return true;
  }

  private async loadTenantFaqsFromRedis(tenantId: string): Promise<FAQCacheEntry[]> {
    if (!this.redisClient || typeof this.redisClient.hgetall !== "function") {
      return [];
    }
    const rawMap = await this.redisClient.hgetall(`${this.redisKeyPrefix}${tenantId}`);
    if (!rawMap || typeof rawMap !== "object") {
      return [];
    }
    const nowSec = Date.now() / 1000;
    const out: FAQCacheEntry[] = [];
    for (const rawVal of Object.values(rawMap)) {
      try {
        const text = Buffer.isBuffer(rawVal) ? rawVal.toString("utf8") : String(rawVal);
        const obj = JSON.parse(text) as Record<string, unknown>;
        const exp = obj["expires_at"];
        if (exp != null && nowSec > Number(exp)) {
          continue;
        }
        const embRaw = obj["question_embedding"];
        const emb =
          Array.isArray(embRaw) && embRaw.length > 0 ? embRaw.map((x) => Number(x)) : null;
        const entitiesRaw = Array.isArray(obj["entities"])
          ? obj["entities"].map((e) => String(e))
          : [];
        const citationsRaw = Array.isArray(obj["citations"])
          ? (obj["citations"] as Citation[])
          : [];
        out.push(
          Object.freeze({
            tenant_id: tenantId,
            corpus_version: String(obj["corpus_version"] ?? "v1"),
            canonical_question: String(obj["canonical_question"] ?? ""),
            answer: String(obj["answer"] ?? ""),
            citations: Object.freeze([...citationsRaw]),
            entities: new Set(entitiesRaw),
            expires_at: exp != null ? Number(exp) : null,
            question_embedding: emb,
          }),
        );
      } catch {
        continue;
      }
    }
    return out;
  }

  public async invalidateTenantAsync(tenantId: string): Promise<number> {
    const removed = this.invalidateTenant(tenantId);
    if (this.redisClient) {
      await this.redisClient.del(`${this.redisKeyPrefix}${tenantId}`);
    }
    return removed;
  }

  public registerPublicFaq(options: {
    tenantId: string;
    corpusVersion: string;
    canonicalQuestion: string;
    answer: string;
    citations: readonly Citation[];
    ttlSeconds?: number | null;
    questionEmbedding?: readonly number[] | null;
  }): FAQCacheEntry {
    const entities = new Set(options.canonicalQuestion.match(ENTITY_CODE_RE) ?? []);
    const ttl =
      options.ttlSeconds === undefined || options.ttlSeconds === null
        ? this.localTtlSeconds
        : Math.max(0, Math.trunc(options.ttlSeconds));
    const nowSec = Date.now() / 1000;
    const expiresAt = ttl > 0 ? nowSec + ttl : nowSec - 1;
    const entry: FAQCacheEntry = Object.freeze({
      tenant_id: options.tenantId,
      corpus_version: options.corpusVersion,
      canonical_question: options.canonicalQuestion,
      answer: options.answer,
      citations: Object.freeze([...options.citations]),
      entities,
      expires_at: expiresAt,
      question_embedding: options.questionEmbedding ? [...options.questionEmbedding] : null,
    });
    this.faqCache.push(entry);
    return entry;
  }

  public invalidateTenant(tenantId: string): number {
    let removed = 0;
    for (let i = this.faqCache.length - 1; i >= 0; i -= 1) {
      if (this.faqCache[i]!.tenant_id === tenantId) {
        this.faqCache.splice(i, 1);
        removed += 1;
      }
    }
    return removed;
  }

  private matchFaqEntries(
    entries: readonly FAQCacheEntry[],
    params: {
      tenantId: string;
      corpusVersion: string;
      qEntities: ReadonlySet<string>;
      qTokens: ReadonlySet<string>;
      queryEmbedding: readonly number[] | null;
    },
  ): [FAQCacheEntry | null, number] {
    const nowSec = Date.now() / 1000;
    let bestEntry: FAQCacheEntry | null = null;
    let bestSim = 0.0;
    for (const entry of entries) {
      if (entry.tenant_id !== params.tenantId || entry.corpus_version !== params.corpusVersion) {
        continue;
      }
      if (entry.expires_at != null && nowSec > entry.expires_at) {
        continue;
      }
      if (!setsEqual(entry.entities, params.qEntities)) {
        continue;
      }
      let sim: number;
      if (params.queryEmbedding && entry.question_embedding) {
        sim = cosineSim(params.queryEmbedding, entry.question_embedding);
      } else {
        const eTokens = new Set(tokenizeCjkAndWords(entry.canonical_question));
        let inter = 0;
        for (const t of params.qTokens) {
          if (eTokens.has(t)) inter += 1;
        }
        const union = params.qTokens.size + eTokens.size - inter;
        sim = union > 0 ? inter / union : 0.0;
      }
      if (sim > bestSim) {
        bestSim = sim;
        bestEntry = entry;
      }
    }
    if (bestEntry && bestSim >= this.faqThreshold) {
      return [bestEntry, bestSim];
    }
    return [null, 0.0];
  }

  public route(
    ctx: RequestContext,
    question: string,
    options: {
      corpusVersion?: string;
      isPersonalized?: boolean;
      categoryFilter?: string | null;
      metadataFilter?: unknown;
      queryEmbedding?: readonly number[] | null;
    } = {},
  ): RouteDecision {
    const corpusVersion = options.corpusVersion ?? "v1";
    const qEntities = new Set(question.match(ENTITY_CODE_RE) ?? []);
    const qTokens = new Set(tokenizeCjkAndWords(question));
    const [eligible, bypassReason] = System1Router.isFaqCacheEligible(question, {
      isPersonalized: options.isPersonalized ?? false,
      categoryFilter: options.categoryFilter ?? null,
      metadataFilter: options.metadataFilter ?? null,
    });

    // Layer 0: Entity-guarded, tenant-isolated, version-pinned, TTL-bounded public FAQ short-circuit
    if (eligible && this.faqCache.length > 0) {
      const [matched, bestSim] = this.matchFaqEntries(this.faqCache, {
        tenantId: ctx.tenant_id,
        corpusVersion,
        qEntities,
        qTokens,
        queryEmbedding: options.queryEmbedding ?? null,
      });
      if (matched) {
        return {
          route: "faq_cache_hit",
          confidence: Number(bestSim.toFixed(4)),
          reason: "entity_guarded_public_faq_short_circuit",
          matched_faq: matched,
          intent_scores: {},
          cache_bypass_reason: null,
        };
      }
    }

    // Layer 1: High-precision deterministic rules
    const hasErrorCode = ERROR_CODE_RE.test(question);
    const hasSqlKw = SQL_KEYWORDS_RE.test(question);
    if (hasErrorCode && !hasSqlKw) {
      return {
        route: "fast_grep_rag",
        confidence: 0.98,
        reason: "exact_error_code_rule",
        matched_faq: null,
        intent_scores: {},
        cache_bypass_reason: bypassReason,
      };
    }
    if (
      hasSqlKw &&
      !hasErrorCode &&
      !question.includes("对比") &&
      !question.includes("改造方案")
    ) {
      return {
        route: "track0_sql",
        confidence: 0.95,
        reason: "structured_price_stock_rule",
        matched_faq: null,
        intent_scores: {},
        cache_bypass_reason: bypassReason,
      };
    }

    // Layer 2: Lightweight intent scoring with Top-1/Top-2 Conflict Gate & Rejection Floor
    const scores: Record<string, number> = {};
    const lowered = question.toLowerCase();
    for (const [intent, kws] of Object.entries(INTENT_LEXICONS)) {
      let hits = 0;
      for (const kw of kws) {
        if (lowered.includes(kw)) hits += 1;
      }
      scores[intent] = Math.min(1.0, hits / 2.0);
    }

    const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
    const [top1Intent, top1Score] = ranked[0] ?? ["agentic_rag", 0.0];
    const top2Score = ranked.length > 1 ? ranked[1]![1] : 0.0;

    if (top1Score < this.rejectionFloor) {
      return {
        route: "agentic_rag",
        confidence: Number(top1Score.toFixed(4)),
        reason: "below_rejection_floor_escalate_to_agentic",
        matched_faq: null,
        intent_scores: scores,
        cache_bypass_reason: bypassReason,
      };
    }

    if (top1Score - top2Score < this.conflictGap) {
      return {
        route: "clarify_or_deep",
        confidence: Number(top1Score.toFixed(4)),
        reason: `top1_top2_conflict_gap_${(top1Score - top2Score).toFixed(2)}`,
        matched_faq: null,
        intent_scores: scores,
        cache_bypass_reason: bypassReason,
      };
    }

    return {
      route: top1Intent as RouteDecisionType,
      confidence: Number(top1Score.toFixed(4)),
      reason: "system1_lightweight_intent_match",
      matched_faq: null,
      intent_scores: scores,
      cache_bypass_reason: bypassReason,
    };
  }

  public async routeAsync(
    ctx: RequestContext,
    question: string,
    options: {
      corpusVersion?: string;
      isPersonalized?: boolean;
      categoryFilter?: string | null;
      metadataFilter?: unknown;
      queryEmbedding?: readonly number[] | null;
    } = {},
  ): Promise<RouteDecision> {
    const local = this.route(ctx, question, options);
    if (local.route === "faq_cache_hit") {
      return local;
    }
    const [eligible] = System1Router.isFaqCacheEligible(question, {
      isPersonalized: options.isPersonalized ?? false,
      categoryFilter: options.categoryFilter ?? null,
      metadataFilter: options.metadataFilter ?? null,
    });
    if (eligible && this.redisClient) {
      const redisEntries = await this.loadTenantFaqsFromRedis(ctx.tenant_id);
      if (redisEntries.length > 0) {
        const corpusVersion = options.corpusVersion ?? "v1";
        const qEntities = new Set(question.match(ENTITY_CODE_RE) ?? []);
        const qTokens = new Set(tokenizeCjkAndWords(question));
        const [matched, bestSim] = this.matchFaqEntries(redisEntries, {
          tenantId: ctx.tenant_id,
          corpusVersion,
          qEntities,
          qTokens,
          queryEmbedding: options.queryEmbedding ?? null,
        });
        if (matched) {
          return {
            route: "faq_cache_hit",
            confidence: Number(bestSim.toFixed(4)),
            reason: "redis_entity_guarded_public_faq_short_circuit",
            matched_faq: matched,
            intent_scores: {},
            cache_bypass_reason: null,
          };
        }
      }
    }
    return local;
  }
}
