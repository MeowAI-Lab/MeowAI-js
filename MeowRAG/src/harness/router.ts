/**
 * System-1 Fast Router with Entity-Guarded FAQ Short-Circuit, Conflict Gate & Rejection Gate.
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
const ERROR_CODE_RE = /(?<![\p{L}\p{N}_])ERR-[A-Z0-9]+-\d+(?![\p{L}\p{N}_])/u;
const SQL_KEYWORDS_RE = /(?:价格|多少钱|标价|库存|现货|剩余数量|有货吗|单价|list_price|stock)/;

export interface FAQCacheEntry {
  readonly tenant_id: string;
  readonly corpus_version: string;
  readonly canonical_question: string;
  readonly answer: string;
  readonly citations: readonly Citation[];
  readonly entities: ReadonlySet<string>;
}

export interface RouteDecision {
  readonly route: RouteDecisionType;
  readonly confidence: number;
  readonly reason: string;
  readonly matched_faq: FAQCacheEntry | null;
  readonly intent_scores: Record<string, number>;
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

export class System1Router {
  private readonly faqThreshold: number;
  private readonly conflictGap: number;
  private readonly rejectionFloor: number;
  private readonly faqCache: FAQCacheEntry[] = [];

  public constructor(
    options: {
      faqThreshold?: number;
      conflictGapThreshold?: number;
      rejectionFloor?: number;
    } = {},
  ) {
    this.faqThreshold = options.faqThreshold ?? 0.93;
    this.conflictGap = options.conflictGapThreshold ?? 0.15;
    this.rejectionFloor = options.rejectionFloor ?? 0.4;
  }

  public registerPublicFaq(options: {
    tenantId: string;
    corpusVersion: string;
    canonicalQuestion: string;
    answer: string;
    citations: readonly Citation[];
  }): void {
    const entities = new Set(options.canonicalQuestion.match(ENTITY_CODE_RE) ?? []);
    this.faqCache.push(
      Object.freeze({
        tenant_id: options.tenantId,
        corpus_version: options.corpusVersion,
        canonical_question: options.canonicalQuestion,
        answer: options.answer,
        citations: Object.freeze([...options.citations]),
        entities,
      }),
    );
  }

  public route(
    ctx: RequestContext,
    question: string,
    options: { corpusVersion?: string; isPersonalized?: boolean } = {},
  ): RouteDecision {
    const corpusVersion = options.corpusVersion ?? "v1";
    const isPersonalized = options.isPersonalized ?? false;
    const qEntities = new Set(question.match(ENTITY_CODE_RE) ?? []);
    const qTokens = new Set(tokenizeCjkAndWords(question));

    // Layer 0: Entity-guarded, tenant-isolated, version-pinned public FAQ short-circuit
    if (!isPersonalized && this.faqCache.length > 0) {
      let bestEntry: FAQCacheEntry | null = null;
      let bestSim = 0.0;
      for (const entry of this.faqCache) {
        if (entry.tenant_id !== ctx.tenant_id || entry.corpus_version !== corpusVersion) {
          continue;
        }
        if (!setsEqual(entry.entities, qEntities)) {
          continue;
        }
        const eTokens = new Set(tokenizeCjkAndWords(entry.canonical_question));
        let inter = 0;
        for (const t of qTokens) {
          if (eTokens.has(t)) inter += 1;
        }
        const union = qTokens.size + eTokens.size - inter;
        const sim = union > 0 ? inter / union : 0.0;
        if (sim > bestSim) {
          bestSim = sim;
          bestEntry = entry;
        }
      }
      if (bestEntry && bestSim >= this.faqThreshold) {
        return {
          route: "faq_cache_hit",
          confidence: Number(bestSim.toFixed(4)),
          reason: "entity_guarded_public_faq_short_circuit",
          matched_faq: bestEntry,
          intent_scores: {},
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
      };
    }

    if (top1Score - top2Score < this.conflictGap) {
      return {
        route: "clarify_or_deep",
        confidence: Number(top1Score.toFixed(4)),
        reason: `top1_top2_conflict_gap_${(top1Score - top2Score).toFixed(2)}`,
        matched_faq: null,
        intent_scores: scores,
      };
    }

    return {
      route: top1Intent as RouteDecisionType,
      confidence: Number(top1Score.toFixed(4)),
      reason: "system1_lightweight_intent_match",
      matched_faq: null,
      intent_scores: scores,
    };
  }
}
