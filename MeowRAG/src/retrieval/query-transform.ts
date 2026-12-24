/**
 * Stage 4 (Phase 4B): Online Query Transformation, Self-Query Extraction & Guarded HyDE.
 *
 * Four composable, zero-dependency Pre-Retrieval transformations with 0-LLM deterministic
 * defaults and optional async LLM hooks:
 * 1. `QueryRewriter`: Colloquial cleanup, typo/synonym normalization, and multi-turn coreference.
 * 2. `QueryExpander`: Controlled domain synonym expansion.
 * 3. `SelfQueryExtractor` + `mergeFilterGroups`: Natural-language -> parameterized `FilterGroup`
 *    with strict monotonic `AND` tightening.
 * 4. `HyDEGenerator`: Opt-in hypothetical answer generation with hard guardrails blocking exact
 *    codes, SKUs, price/stock lookups, and fine-tuned retriever misuse.
 */

import type { FilterGroup, FilterPredicate } from "./query-intelligence.js";

export type LLMRewriteHook = (
  query: string,
  history: ReadonlyArray<readonly [string, string]>,
) => Promise<string>;
export type LLMSelfQueryHook = (query: string) => Promise<FilterGroup | null>;
export type LLMHyDEHook = (query: string) => Promise<string>;

const PRONOUN_RE =
  /(?:^|[\s，,。?？])(?:它|它们|这个|那个|该产品|该型号|该政策|上述|前者|后者|上面提到的|it|its|they|this|that|those|the\s+above|the\s+former)(?:$|[\s，,。?？的之])/i;
const FILLER_PREFIX_RE =
  /^(?:请问|麻烦问一下|帮我查一下|帮忙看看|能不能告诉我|我想问下|please\s+tell\s+me|can\s+you\s+tell\s+me)\s*[，,：:]?\s*/i;
const EXACT_CODE_RE = /\b[A-Za-z]{2,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})?\b/g;
const PRICE_STOCK_RE = /(?:价格|多少钱|标价|库存|现货|剩余数量|单价|list_price|stock)/i;
const CONCEPTUAL_HINTS_RE =
  /(?:什么是|原理|区别|为什么|如何设计|最佳实践|架构|机制|概念|解释|介绍|what\s+is|how\s+does|why\s+does|explain|architecture|principle|best\s+practice|overview)/i;

const YEAR_AFTER_RE =
  /(?:(?:20\d{2})\s*年\s*(?:以后|之后|以来|起)|(?:after|since)\s+(20\d{2})(?:-(\d{2})-(\d{2}))?)/i;
const YEAR_BEFORE_RE =
  /(?:(?:20\d{2})\s*年\s*(?:以前|之前)|(?:before|until)\s+(20\d{2})(?:-(\d{2})-(\d{2}))?)/i;
const EXACT_YEAR_RE = /(?<!\d)(20\d{2})\s*(?:年|版)(?!\s*(?:以后|之后|以来|起|以前|之前))/;
const VERSION_RE = /\b[vV](\d+(?:\.\d+){1,2})\b/;
const PRICE_LTE_RE =
  /(?:价格|预算|费用|单价)?\s*(?:低于|不超过|小于|以内|under|below|<=)\s*[¥￥$]?\s*(\d+(?:\.\d+)?)\s*(?:元|块|cny|usd)?/i;
const PRICE_GTE_RE =
  /(?:价格|预算|费用|单价)?\s*(?:高于|不低于|大于|超过|以上|above|over|>=)\s*[¥￥$]?\s*(\d+(?:\.\d+)?)\s*(?:元|块|cny|usd)?/i;

export const DEFAULT_REGION_ALIASES: Readonly<Record<string, string>> = {
  华东: "华东",
  华东区: "华东",
  华北: "华北",
  华北区: "华北",
  华南: "华南",
  华南区: "华南",
  西南: "西南",
  西南区: "西南",
  海外: "海外",
  北美: "北美",
  欧洲: "欧洲",
  亚太: "亚太",
};

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class QueryRewriter {
  private readonly normMap: Record<string, string>;
  private readonly llmHook: LLMRewriteHook | null;

  public constructor(
    options: {
      normalizationMap?: Readonly<Record<string, string>> | null;
      llmRewriteHook?: LLMRewriteHook | null;
    } = {},
  ) {
    this.normMap = { ...(options.normalizationMap ?? {}) };
    this.llmHook = options.llmRewriteHook ?? null;
  }

  private normalizeDeterministic(query: string): string {
    let text = query.trim().split(/\s+/).filter(Boolean).join(" ");
    text = text.replace(FILLER_PREFIX_RE, "").trim();
    for (const [src, dst] of Object.entries(this.normMap)) {
      if (src && text.includes(src)) {
        text = text.replaceAll(src, dst);
      }
    }
    return text.split(/\s+/).filter(Boolean).join(" ");
  }

  private resolveCoreferenceZeroLlm(
    query: string,
    history: ReadonlyArray<readonly [string, string]>,
  ): string {
    if (history.length === 0 || !PRONOUN_RE.test(query)) {
      return query;
    }
    const [lastQ, lastA] = history[history.length - 1]!;
    const combined = `${lastQ} ${lastA}`;
    const codes = [...combined.matchAll(EXACT_CODE_RE)].map((m) => m[0]);
    if (codes.length > 0) {
      const anchor = codes[0]!;
      return query.includes(anchor) ? query : `${anchor} ${query}`;
    }
    const topic = lastQ
      .trim()
      .replace(FILLER_PREFIX_RE, "")
      .replace(/^[？?。！! ]+|[？?。！! ]+$/g, "");
    if (topic && topic.length <= 48 && !query.includes(topic)) {
      return `关于「${topic}」：${query}`;
    }
    return query;
  }

  public async rewrite(
    query: string,
    options: { conversationHistory?: ReadonlyArray<readonly [string, string]> } = {},
  ): Promise<string> {
    const history = options.conversationHistory ?? [];
    const base = this.normalizeDeterministic(query);
    if (!base) {
      return query.trim();
    }
    if (this.llmHook && (history.length > 0 || PRONOUN_RE.test(base))) {
      try {
        const rewritten = (await this.llmHook(base, history)).trim();
        if (rewritten) {
          return rewritten.split(/\s+/).filter(Boolean).join(" ");
        }
      } catch {
        // Fallback to deterministic coreference
      }
    }
    return this.resolveCoreferenceZeroLlm(base, history);
  }
}

export class QueryExpander {
  private readonly maxExpansions: number;
  private readonly lookup = new Map<string, string[]>();

  public constructor(
    options: {
      synonyms?: Readonly<Record<string, readonly string[]>> | null;
      maxExpansions?: number;
    } = {},
  ) {
    this.maxExpansions = Math.max(0, Math.trunc(options.maxExpansions ?? 2));
    for (const [canonical, alts] of Object.entries(options.synonyms ?? {})) {
      const group = [canonical.trim(), ...alts.map((a) => a.trim())].filter(Boolean);
      const deduped = [...new Set(group)];
      for (const term of deduped) {
        const others = deduped.filter((g) => g.toLowerCase() !== term.toLowerCase());
        if (others.length > 0) {
          this.lookup.set(term, others);
        }
      }
    }
  }

  public expand(query: string): string[] {
    if (this.maxExpansions === 0 || this.lookup.size === 0) {
      return [];
    }
    const normalized = query.trim().split(/\s+/).filter(Boolean).join(" ");
    const lowered = normalized.toLowerCase();
    const expansions: string[] = [];
    for (const [term, alts] of this.lookup.entries()) {
      if (lowered.includes(term.toLowerCase())) {
        const termRe = new RegExp(escapeRegExp(term), "i");
        for (const alt of alts) {
          if (lowered.includes(alt.toLowerCase())) continue;
          const variant = normalized.replace(termRe, alt);
          if (variant !== normalized && !expansions.includes(variant)) {
            expansions.push(variant);
          }
          if (expansions.length >= this.maxExpansions) {
            return expansions;
          }
        }
      }
    }
    return expansions;
  }
}

export interface SelfQueryResult {
  readonly extracted_filter: FilterGroup | null;
  readonly extracted_category: string | null;
  readonly signals: readonly string[];
}

export function mergeFilterGroups(
  explicitFilter: FilterGroup | null,
  extractedFilter: FilterGroup | null,
): FilterGroup | null {
  if (!explicitFilter) return extractedFilter;
  if (!extractedFilter) return explicitFilter;
  if (extractedFilter.predicates.length === 0 && extractedFilter.groups.length === 0) {
    return explicitFilter;
  }
  if (explicitFilter.predicates.length === 0 && explicitFilter.groups.length === 0) {
    return extractedFilter;
  }
  return {
    logic: "AND",
    predicates: [],
    groups: [explicitFilter, extractedFilter],
  };
}

export class SelfQueryExtractor {
  private readonly regions: Record<string, string>;
  private readonly categoryKeywords: Record<string, readonly string[]>;
  private readonly llmHook: LLMSelfQueryHook | null;

  public constructor(
    options: {
      regionAliases?: Readonly<Record<string, string>> | null;
      categoryKeywords?: Readonly<Record<string, readonly string[]>> | null;
      llmExtractorHook?: LLMSelfQueryHook | null;
    } = {},
  ) {
    this.regions = {
      ...(options.regionAliases !== undefined && options.regionAliases !== null
        ? options.regionAliases
        : DEFAULT_REGION_ALIASES),
    };
    this.categoryKeywords = { ...(options.categoryKeywords ?? {}) };
    this.llmHook = options.llmExtractorHook ?? null;
  }

  public extractZeroLlm(query: string): SelfQueryResult {
    const predicates: FilterPredicate[] = [];
    const signals: string[] = [];
    let extractedCategory: string | null = null;

    // 1. Temporal predicates -> updated_at
    const afterM = YEAR_AFTER_RE.exec(query);
    if (afterM) {
      const yrMatch = /(20\d{2})/.exec(afterM[0]);
      if (yrMatch) {
        const yr = yrMatch[1]!;
        const mo = afterM[2] ?? "01";
        const dy = afterM[3] ?? "01";
        predicates.push({
          field: "updated_at",
          op: "gte",
          value: `${yr}-${mo}-${dy}T00:00:00+00:00`,
        });
        signals.push(`updated_at>=${yr}-${mo}-${dy}`);
      }
    }

    const beforeM = YEAR_BEFORE_RE.exec(query);
    if (beforeM) {
      const yrMatch = /(20\d{2})/.exec(beforeM[0]);
      if (yrMatch) {
        const yr = yrMatch[1]!;
        const mo = beforeM[2] ?? "12";
        const dy = beforeM[3] ?? "31";
        predicates.push({
          field: "updated_at",
          op: "lte",
          value: `${yr}-${mo}-${dy}T23:59:59+00:00`,
        });
        signals.push(`updated_at<=${yr}-${mo}-${dy}`);
      }
    }

    if (!afterM && !beforeM) {
      const yrM = EXACT_YEAR_RE.exec(query);
      if (yrM) {
        const yr = yrM[1]!;
        predicates.push({
          field: "updated_at",
          op: "gte",
          value: `${yr}-01-01T00:00:00+00:00`,
        });
        predicates.push({
          field: "updated_at",
          op: "lte",
          value: `${yr}-12-31T23:59:59+00:00`,
        });
        signals.push(`year=${yr}`);
      }
    }

    // 2. Region -> attr.region
    const aliases = Object.keys(this.regions).sort((a, b) => b.length - a.length);
    for (const alias of aliases) {
      if (query.includes(alias)) {
        const canonicalRegion = this.regions[alias]!;
        predicates.push({ field: "attr.region", op: "eq", value: canonicalRegion });
        signals.push(`region=${canonicalRegion}`);
        break;
      }
    }

    // 3. Version -> attr.version
    const verM = VERSION_RE.exec(query);
    if (verM) {
      const verStr = `v${verM[1]!}`;
      predicates.push({ field: "attr.version", op: "eq", value: verStr });
      signals.push(`version=${verStr}`);
    }

    // 4. Price bounds -> attr.price
    const lteM = PRICE_LTE_RE.exec(query);
    if (lteM) {
      const val = Number(lteM[1]);
      if (Number.isFinite(val)) {
        predicates.push({ field: "attr.price", op: "lte", value: val });
        signals.push(`price<=${val}`);
      }
    }
    const gteM = PRICE_GTE_RE.exec(query);
    if (gteM) {
      const val = Number(gteM[1]);
      if (Number.isFinite(val)) {
        predicates.push({ field: "attr.price", op: "gte", value: val });
        signals.push(`price>=${val}`);
      }
    }

    // 5. Optional allowlisted category mapping
    const lowered = query.toLowerCase();
    for (const [cat, kws] of Object.entries(this.categoryKeywords)) {
      if (kws.some((kw) => lowered.includes(kw.toLowerCase()))) {
        extractedCategory = cat;
        signals.push(`category=${cat}`);
        break;
      }
    }

    const filt: FilterGroup | null =
      predicates.length > 0 ? { logic: "AND", predicates, groups: [] } : null;
    return {
      extracted_filter: filt,
      extracted_category: extractedCategory,
      signals,
    };
  }

  public async extract(query: string): Promise<SelfQueryResult> {
    const det = this.extractZeroLlm(query);
    if (this.llmHook) {
      try {
        const llmFilt = await this.llmHook(query);
        return {
          extracted_filter: mergeFilterGroups(det.extracted_filter, llmFilt),
          extracted_category: det.extracted_category,
          signals: llmFilt ? [...det.signals, "llm_self_query"] : det.signals,
        };
      } catch {
        // Fallback to deterministic extraction
      }
    }
    return det;
  }
}

export class HyDEGenerator {
  private readonly llmHook: LLMHyDEHook | null;
  public readonly enabled: boolean;
  public readonly disableForFinetunedRetriever: boolean;
  public readonly channelWeight: number;
  private readonly maxDocChars: number;

  public constructor(
    options: {
      llmHydeHook?: LLMHyDEHook | null;
      enabled?: boolean;
      disableForFinetunedRetriever?: boolean;
      channelWeight?: number;
      maxDocChars?: number;
    } = {},
  ) {
    this.llmHook = options.llmHydeHook ?? null;
    this.enabled = options.enabled ?? false;
    this.disableForFinetunedRetriever = options.disableForFinetunedRetriever ?? false;
    this.channelWeight = Math.max(0.1, Math.min(1.0, options.channelWeight ?? 0.65));
    this.maxDocChars = Math.max(120, Math.trunc(options.maxDocChars ?? 600));
  }

  public shouldApply(
    query: string,
    options: { exactCodes?: readonly string[] } = {},
  ): [boolean, string] {
    if (!this.enabled) return [false, "hyde_disabled"];
    if (this.disableForFinetunedRetriever) return [false, "disabled_for_finetuned_retriever"];
    if (!this.llmHook) return [false, "no_hyde_llm_hook"];
    const cleaned = query.trim();
    if (cleaned.length < 8) return [false, "query_too_short"];
    if ((options.exactCodes && options.exactCodes.length > 0) || new RegExp(EXACT_CODE_RE.source).test(cleaned)) {
      return [false, "blocked_exact_code_query"];
    }
    if (PRICE_STOCK_RE.test(cleaned)) return [false, "blocked_structured_lookup"];
    if (!CONCEPTUAL_HINTS_RE.test(cleaned)) return [false, "not_conceptual_query"];
    return [true, "eligible_conceptual_query"];
  }

  public async generate(
    query: string,
    options: { exactCodes?: readonly string[] } = {},
  ): Promise<string | null> {
    const [ok] = this.shouldApply(query, options);
    if (!ok || !this.llmHook) return null;
    try {
      const hypothetical = (await this.llmHook(query)).trim();
      return hypothetical ? hypothetical.slice(0, this.maxDocChars) : null;
    } catch {
      return null;
    }
  }
}
