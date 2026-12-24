/**
 * Wave C-02: RAG Retrieval Deepening — 0-LLM QueryPlanner, Parameterized Filter AST,
 * 3-Stage Ledger & `chunk://N` Handles.
 */

import { z } from "zod";

import type { RetrievedEvidence } from "../domain/models.js";

const EXACT_CODE_RE = /\b[A-Za-z]{2,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})?\b/g;
const MULTI_QUERY_SPLIT_RE =
  /(?:\s+(?:and\s+also|as\s+well\s+as|versus|vs\.?)\s+|(?:以及|并且|同时|还有|对比|区别于|和(?=.*(?:区别|对比)))|[;；?？]\s*)/i;
const COMPARISON_HINTS = [
  "compare",
  "comparison",
  "difference",
  "versus",
  "vs",
  "对比",
  "区别",
  "比较",
  "差异",
] as const;

const POSTGRES_COLUMN_MAP: Record<string, string> = {
  category: "d.category",
  doc_id: "c.doc_id",
  title: "c.title",
  section_path: "c.section_path",
  taint_level: "c.taint_level",
  updated_at: "c.updated_at",
};

const SQLITE_COLUMN_MAP: Record<string, string> = {
  category: "d.category",
  doc_id: "c.doc_id",
  title: "c.title",
  section_path: "c.section_path",
  taint_level: "c.taint_level",
  updated_at: "c.updated_at",
};

const CORE_FILTER_FIELDS = new Set<string>(Object.keys(POSTGRES_COLUMN_MAP));
const ATTR_FIELD_RE = /^attr\.([a-zA-Z_][a-zA-Z0-9_]{0,47})$/;

export type CoreFilterField =
  | "category"
  | "doc_id"
  | "title"
  | "section_path"
  | "taint_level"
  | "updated_at";

export type FilterField = CoreFilterField | `attr.${string}`;
export type FilterScalar = string | number;

export type FilterOp = "eq" | "neq" | "in" | "contains" | "gte" | "lte";

export type QueryIntent = "exact_code" | "comparison" | "multi_hop" | "factual";

// ---------------------------------------------------------------------------
// 1. 0-LLM First QueryPlanner (R-01)
// ---------------------------------------------------------------------------

export interface QueryPlan {
  original_query: string;
  normalized_query: string;
  rewritten_query?: string | null;
  sub_queries: string[];
  expanded_queries?: string[];
  exact_codes: string[];
  intent: QueryIntent;
  llm_rewritten: boolean;
  extracted_filter?: FilterGroup | null;
  extracted_category?: string | null;
  hyde_document?: string | null;
}

export function buildRetrievalQueries(
  plan: QueryPlan,
  options: { maxQueries?: number } = {},
): string[] {
  const maxQueries = Math.max(1, Math.trunc(options.maxQueries ?? 5));
  const anchor = (plan.rewritten_query || plan.normalized_query || plan.original_query).trim();
  const ordered: string[] = [];
  if (anchor) {
    ordered.push(anchor);
  }
  if (plan.normalized_query && !ordered.includes(plan.normalized_query)) {
    ordered.push(plan.normalized_query);
  }
  for (const sq of plan.sub_queries) {
    const cleaned = sq.trim();
    if (cleaned && !ordered.includes(cleaned)) {
      ordered.push(cleaned);
    }
  }
  for (const eq of plan.expanded_queries ?? []) {
    const cleaned = eq.trim();
    if (cleaned && !ordered.includes(cleaned)) {
      ordered.push(cleaned);
    }
  }
  return ordered.slice(0, maxQueries);
}

export interface QueryRewriterLike {
  rewrite(
    query: string,
    options?: { conversationHistory?: ReadonlyArray<readonly [string, string]> },
  ): Promise<string>;
}

export interface QueryExpanderLike {
  expand(query: string): string[];
}

export interface SelfQueryExtractorLike {
  extractZeroLlm(query: string): {
    extracted_filter: FilterGroup | null;
    extracted_category: string | null;
  };
  extract(query: string): Promise<{
    extracted_filter: FilterGroup | null;
    extracted_category: string | null;
  }>;
}

export interface HyDEGeneratorLike {
  generate(query: string, options?: { exactCodes?: readonly string[] }): Promise<string | null>;
}

export class QueryPlanner {
  private readonly maxSubQueries: number;
  private readonly llmExpander: ((query: string) => Promise<string[]>) | null;
  private readonly rewriter: QueryRewriterLike | null;
  private readonly expander: QueryExpanderLike | null;
  private readonly selfQuery: SelfQueryExtractorLike | null;
  private readonly hyde: HyDEGeneratorLike | null;
  private readonly enableSelfQuery: boolean;

  public constructor(
    options: {
      maxSubQueries?: number;
      llmExpander?: ((query: string) => Promise<string[]>) | null;
      rewriter?: QueryRewriterLike | null;
      expander?: QueryExpanderLike | null;
      selfQueryExtractor?: SelfQueryExtractorLike | null;
      hydeGenerator?: HyDEGeneratorLike | null;
      enableSelfQuery?: boolean;
    } = {},
  ) {
    this.maxSubQueries = Math.max(1, Math.trunc(options.maxSubQueries ?? 3));
    this.llmExpander = options.llmExpander ?? null;
    this.rewriter = options.rewriter ?? null;
    this.expander = options.expander ?? null;
    this.selfQuery = options.selfQueryExtractor ?? null;
    this.hyde = options.hydeGenerator ?? null;
    this.enableSelfQuery = options.enableSelfQuery ?? false;
  }

  public planZeroLlm(query: string): QueryPlan {
    const normalized = query.trim().split(/\s+/).filter(Boolean).join(" ");
    const exactCodes: string[] = [];
    for (const m of normalized.matchAll(EXACT_CODE_RE)) {
      if (!exactCodes.includes(m[0])) {
        exactCodes.push(m[0]);
      }
    }

    const lowered = normalized.toLowerCase();
    const isComparison = COMPARISON_HINTS.some((h) => lowered.includes(h));

    const rawParts = normalized
      .split(MULTI_QUERY_SPLIT_RE)
      .map((p) => p.replace(/^[ ,，、。?？]+|[ ,，、。?？]+$/g, ""));

    let subQueries: string[] = [];
    for (const part of rawParts) {
      if (part.length >= 4 && !subQueries.includes(part)) {
        subQueries.push(part);
      }
      if (subQueries.length >= this.maxSubQueries) {
        break;
      }
    }

    if (subQueries.length === 0) {
      subQueries = normalized ? [normalized] : [];
    } else if (subQueries.length === 1 && !subQueries.includes(normalized)) {
      subQueries = [normalized];
    }

    let intent: QueryIntent;
    if (exactCodes.length > 0) {
      intent = "exact_code";
    } else if (isComparison) {
      intent = "comparison";
    } else if (subQueries.length > 1) {
      intent = "multi_hop";
    } else {
      intent = "factual";
    }

    const expanded = this.expander ? this.expander.expand(normalized) : [];
    let extractedFilter: FilterGroup | null = null;
    let extractedCategory: string | null = null;
    if (this.selfQuery && this.enableSelfQuery) {
      const sqRes = this.selfQuery.extractZeroLlm(normalized);
      extractedFilter = sqRes.extracted_filter;
      extractedCategory = sqRes.extracted_category;
    }

    return {
      original_query: query,
      normalized_query: normalized,
      rewritten_query: null,
      sub_queries: subQueries.slice(0, this.maxSubQueries),
      expanded_queries: expanded,
      exact_codes: exactCodes,
      intent,
      llm_rewritten: false,
      extracted_filter: extractedFilter,
      extracted_category: extractedCategory,
      hyde_document: null,
    };
  }

  public async plan(
    query: string,
    options: {
      mode?: "auto" | "fast" | "deep";
      conversationHistory?: ReadonlyArray<readonly [string, string]>;
    } = {},
  ): Promise<QueryPlan> {
    const mode = options.mode ?? "auto";
    const history = options.conversationHistory ?? [];
    let workingQuery = query;
    let rewritten: string | null = null;
    if (this.rewriter) {
      const candidate = await this.rewriter.rewrite(query, { conversationHistory: history });
      const origNorm = query.trim().split(/\s+/).filter(Boolean).join(" ");
      if (candidate && candidate !== origNorm) {
        rewritten = candidate;
        workingQuery = candidate;
      }
    }

    const base = this.planZeroLlm(workingQuery);
    const subQueries = [...base.sub_queries];
    let llmRewritten = false;
    let extractedFilter = base.extracted_filter ?? null;
    let extractedCategory = base.extracted_category ?? null;
    let hydeDoc: string | null = null;

    if (this.selfQuery && this.enableSelfQuery) {
      const sqRes = await this.selfQuery.extract(workingQuery);
      extractedFilter = sqRes.extracted_filter;
      extractedCategory = sqRes.extracted_category;
    }

    if (mode === "deep" && this.llmExpander) {
      const expanded = await this.llmExpander(base.normalized_query);
      for (const item of expanded) {
        const cleaned = item.trim().split(/\s+/).filter(Boolean).join(" ");
        if (cleaned && !subQueries.includes(cleaned) && subQueries.length < this.maxSubQueries) {
          subQueries.push(cleaned);
        }
      }
      llmRewritten = true;
    }

    if (this.hyde) {
      hydeDoc = await this.hyde.generate(workingQuery, { exactCodes: base.exact_codes });
    }

    return {
      ...base,
      original_query: query,
      rewritten_query: rewritten,
      sub_queries: subQueries,
      llm_rewritten: llmRewritten,
      extracted_filter: extractedFilter,
      extracted_category: extractedCategory,
      hyde_document: hydeDoc,
    };
  }
}

// ---------------------------------------------------------------------------
// 2. Parameterized Metadata Filter AST (R-02)
// ---------------------------------------------------------------------------

const FilterScalarSchema = z.union([z.string(), z.number().finite()]);

export const FilterPredicateSchema = z
  .object({
    field: z.string().refine(
      (val) => CORE_FILTER_FIELDS.has(val) || ATTR_FIELD_RE.test(val),
      { message: "FILTER_FIELD_FORBIDDEN: field is not an allowed core field or safe `attr.<name>`." },
    ),
    op: z.enum(["eq", "neq", "in", "contains", "gte", "lte"]),
    value: z.union([FilterScalarSchema, z.array(FilterScalarSchema)]),
  })
  .strict()
  .superRefine((pred, ctx) => {
    if (
      pred.field === "updated_at" &&
      (pred.op === "eq" || pred.op === "neq" || pred.op === "gte" || pred.op === "lte")
    ) {
      const raw = String(pred.value).trim();
      if (!/^\d{4}-\d{2}-\d{2}/.test(raw) || Number.isNaN(Date.parse(raw))) {
        ctx.addIssue({
          code: "custom",
          path: ["value"],
          message: `FILTER_INVALID_TIMESTAMP: updated_at value ${JSON.stringify(pred.value)} must be valid ISO-8601.`,
        });
      }
    }
  });

export type FilterPredicate = z.infer<typeof FilterPredicateSchema>;

export interface FilterGroup {
  logic: "AND" | "OR";
  predicates: FilterPredicate[];
  groups: FilterGroup[];
}

export const FilterGroupSchema: z.ZodType<FilterGroup> = z.lazy(() =>
  z
    .object({
      logic: z.enum(["AND", "OR"]).default("AND"),
      predicates: z.array(FilterPredicateSchema).default([]),
      groups: z.array(FilterGroupSchema).default([]),
    })
    .strict(),
);

export function parseFilterGroup(input: unknown): FilterGroup {
  const parsed = FilterGroupSchema.parse(input);
  validateFilterBounds(parsed);
  return parsed;
}

function validateFilterBounds(group: FilterGroup, depth = 0, counter: { count: number } = { count: 0 }): void {
  if (depth > 3) {
    throw new z.ZodError([
      {
        code: "custom",
        path: ["metadata_filter"],
        message: "FILTER_AST_MAX_DEPTH_EXCEEDED: max nesting depth is 3",
      },
    ]);
  }
  counter.count += group.predicates.length;
  if (counter.count > 16) {
    throw new z.ZodError([
      {
        code: "custom",
        path: ["metadata_filter"],
        message: "FILTER_AST_MAX_PREDICATES_EXCEEDED: max predicates is 16",
      },
    ]);
  }
  for (const sub of group.groups) {
    validateFilterBounds(sub, depth + 1, counter);
  }
}

export function escapeSqlLikeWildcards(value: string): string {
  return value.replace(/[\\%_]/g, "\\$&");
}

function extractEvidenceField(ev: RetrievedEvidence, fieldName: string): unknown {
  const chunk = ev.chunk;
  switch (fieldName) {
    case "category": {
      const direct = chunk.metadata["category"] ?? chunk.metadata["doc_category"];
      return typeof direct === "string" ? direct : direct != null ? String(direct) : "";
    }
    case "doc_id":
      return chunk.doc_id;
    case "title":
      return chunk.title;
    case "section_path":
      return chunk.section_path;
    case "taint_level":
      return chunk.taint_level;
    case "updated_at":
      return chunk.updated_at.toISOString();
    default: {
      const m = ATTR_FIELD_RE.exec(fieldName);
      if (m) {
        const key = m[1]!;
        const attrs = chunk.metadata["attrs"];
        if (attrs && typeof attrs === "object" && !Array.isArray(attrs) && Object.hasOwn(attrs, key)) {
          return (attrs as Record<string, unknown>)[key];
        }
        return chunk.metadata[key];
      }
      return "";
    }
  }
}

function toFiniteNumber(val: unknown): number | null {
  if (typeof val === "boolean" || val === null || val === undefined) return null;
  if (typeof val === "number") return Number.isFinite(val) ? val : null;
  const n = Number(String(val).trim());
  return Number.isFinite(n) ? n : null;
}

function matchPredicate(ev: RetrievedEvidence, pred: FilterPredicate): boolean {
  const actual = extractEvidenceField(ev, pred.field);
  if (actual === null || actual === undefined) return false;

  if (pred.op === "eq" || pred.op === "neq") {
    let eqRes: boolean;
    if (typeof pred.value === "number") {
      const aNum = toFiniteNumber(actual);
      eqRes = aNum !== null && aNum === pred.value;
    } else {
      eqRes = String(actual) === String(pred.value);
    }
    return pred.op === "eq" ? eqRes : !eqRes;
  }
  if (pred.op === "in") {
    const allowed = Array.isArray(pred.value) ? pred.value : [pred.value];
    const aNum = toFiniteNumber(actual);
    return allowed.some((item) =>
      typeof item === "number" ? aNum !== null && aNum === item : String(actual) === String(item),
    );
  }
  if (pred.op === "contains") {
    return String(actual).toLowerCase().includes(String(pred.value).toLowerCase());
  }
  if (pred.op === "gte" || pred.op === "lte") {
    if (pred.field === "updated_at") {
      const lhs = ev.chunk.updated_at.getTime();
      const rhs = Date.parse(String(pred.value));
      if (Number.isNaN(rhs)) {
        return false;
      }
      return pred.op === "gte" ? lhs >= rhs : lhs <= rhs;
    }
    if (typeof pred.value === "number") {
      const aNum = toFiniteNumber(actual);
      if (aNum === null) return false;
      return pred.op === "gte" ? aNum >= pred.value : aNum <= pred.value;
    }
    return pred.op === "gte"
      ? String(actual) >= String(pred.value)
      : String(actual) <= String(pred.value);
  }
  return false;
}

export function evaluateFilterAst(ev: RetrievedEvidence, ast: FilterGroup): boolean {
  validateFilterBounds(ast);
  const outcomes: boolean[] = ast.predicates.map((p) => matchPredicate(ev, p));
  for (const g of ast.groups) {
    outcomes.push(evaluateFilterAst(ev, g));
  }
  if (outcomes.length === 0) {
    return true;
  }
  return ast.logic === "AND" ? outcomes.every(Boolean) : outcomes.some(Boolean);
}

export function compileFilterAstSql(
  ast: FilterGroup,
  options: { dialect?: "postgres" | "sqlite" } = {},
): [string, unknown[]] {
  const dialect = options.dialect ?? "postgres";
  validateFilterBounds(ast);
  const colMap = dialect === "postgres" ? POSTGRES_COLUMN_MAP : SQLITE_COLUMN_MAP;
  const params: unknown[] = [];

  const nextPlaceholder = (): string => {
    if (dialect === "postgres") {
      return `$${params.length}`;
    }
    return "?";
  };

  const resolveCol = (fieldName: string, numeric: boolean): string => {
    const core = colMap[fieldName];
    if (core) return core;
    const m = ATTR_FIELD_RE.exec(fieldName);
    if (!m) {
      throw new Error(`Unsupported filter field: '${fieldName}'`);
    }
    const key = m[1]!;
    if (dialect === "postgres") {
      const expr = `c.metadata->'attrs'->>'${key}'`;
      return numeric ? `(${expr})::double precision` : expr;
    }
    const expr = `json_extract(c.metadata, '$.attrs.${key}')`;
    return numeric ? `CAST(${expr} AS REAL)` : expr;
  };

  const compileGroup = (group: FilterGroup): string => {
    const clauses: string[] = [];
    for (const pred of group.predicates) {
      const isNum = typeof pred.value === "number";
      const col = resolveCol(pred.field, isNum);
      if (pred.op === "eq") {
        params.push(isNum ? pred.value : String(pred.value));
        clauses.push(`${col} = ${nextPlaceholder()}`);
      } else if (pred.op === "neq") {
        params.push(isNum ? pred.value : String(pred.value));
        clauses.push(`${col} <> ${nextPlaceholder()}`);
      } else if (pred.op === "contains") {
        const strCol = resolveCol(pred.field, false);
        params.push(`%${escapeSqlLikeWildcards(String(pred.value))}%`);
        if (dialect === "postgres") {
          clauses.push(`${strCol} ILIKE ${nextPlaceholder()} ESCAPE '\\'`);
        } else {
          clauses.push(`LOWER(${strCol}) LIKE LOWER(${nextPlaceholder()}) ESCAPE '\\'`);
        }
      } else if (pred.op === "in") {
        const vals = Array.isArray(pred.value) ? pred.value : [pred.value];
        if (vals.length === 0) {
          clauses.push("1 = 0");
        } else if (dialect === "postgres") {
          params.push(vals.map(String));
          clauses.push(`${col} = ANY(${nextPlaceholder()})`);
        } else {
          const phs: string[] = [];
          for (const v of vals) {
            params.push(String(v));
            phs.push("?");
          }
          clauses.push(`${col} IN (${phs.join(", ")})`);
        }
      } else if (pred.op === "gte") {
        params.push(isNum ? pred.value : String(pred.value));
        clauses.push(`${col} >= ${nextPlaceholder()}`);
      } else if (pred.op === "lte") {
        params.push(isNum ? pred.value : String(pred.value));
        clauses.push(`${col} <= ${nextPlaceholder()}`);
      }
    }
    for (const sub of group.groups) {
      const subSql = compileGroup(sub);
      if (subSql) {
        clauses.push(`(${subSql})`);
      }
    }
    if (clauses.length === 0) {
      return "1 = 1";
    }
    return clauses.join(` ${group.logic} `);
  };

  return [compileGroup(ast), params];
}

// ---------------------------------------------------------------------------
// 3. `chunk://N` Preview Handle Registry (R-09) & 3-Stage Retrieval Ledger (R-08)
// ---------------------------------------------------------------------------

export class ChunkHandleRegistry {
  private readonly previewChars: number;
  private readonly chunkToHandle = new Map<string, string>();
  private readonly handleToEvidence = new Map<string, RetrievedEvidence>();

  public constructor(options: { previewChars?: number } = {}) {
    this.previewChars = Math.max(64, Math.trunc(options.previewChars ?? 600));
  }

  public register(ev: RetrievedEvidence): string {
    const cid = ev.chunk.chunk_id;
    const existing = this.chunkToHandle.get(cid);
    if (existing !== undefined) {
      this.handleToEvidence.set(existing, ev);
      return existing;
    }
    const handle = `chunk://${this.chunkToHandle.size + 1}`;
    this.chunkToHandle.set(cid, handle);
    this.handleToEvidence.set(handle, ev);
    return handle;
  }

  public resolve(handle: string): RetrievedEvidence | null {
    return this.handleToEvidence.get(handle.trim()) ?? null;
  }

  public formatSearchItem(ev: RetrievedEvidence): Record<string, unknown> {
    const handle = this.register(ev);
    const full = ev.chunk.content;
    const compressedRaw = ev.chunk.metadata["compressed_content"];
    const isCompressed = typeof compressedRaw === "string" && compressedRaw.trim().length > 0;
    const displaySource = isCompressed ? compressedRaw : full;
    const truncated = displaySource.length > this.previewChars;
    const preview = truncated ? displaySource.slice(0, this.previewChars) : displaySource;
    const item: Record<string, unknown> = {
      handle,
      doc_id: ev.chunk.doc_id,
      chunk_id: ev.chunk.chunk_id,
      title: ev.chunk.title,
      section_path: ev.chunk.section_path,
      score: ev.score,
      artifact_hash: ev.artifact_hash,
      line_range: `${ev.chunk.start_line}-${ev.chunk.end_line}`,
      content: preview,
      truncated_preview: truncated || isCompressed,
      full_chars: full.length,
    };
    if (isCompressed) {
      item["context_compressed"] = true;
    }
    if (ev.chunk.metadata["rse_stitched"]) {
      item["rse_stitched"] = true;
    }
    if (truncated || isCompressed) {
      item["fetch_hint"] =
        `Call kb_fetch(doc_id='${handle}') to inspect all ${full.length} chars.`;
    }
    return item;
  }
}

import crypto from "node:crypto";

export class RetrievalLedger {
  public plan: Record<string, unknown> = {};
  public readonly candidates: Array<Record<string, unknown>> = [];
  public readonly reranked: Array<Record<string, unknown>> = [];
  public readonly cited_chunk_ids: string[] = [];
  public readonly dropped_summary: Record<string, number> = {};
  public prompt_digest: Record<string, unknown> = {};

  public recordPromptDigest(question: string): void {
    this.prompt_digest = {
      question_chars: question.length,
      question_sha256: crypto.createHash("sha256").update(question, "utf8").digest("hex").slice(0, 16),
    };
  }

  public recordDropped(reason: string, count: number): void {
    if (count > 0) {
      this.dropped_summary[reason] = (this.dropped_summary[reason] ?? 0) + Math.trunc(count);
    }
  }

  public recordCandidates(
    items: readonly RetrievedEvidence[],
    options: { channel: string },
  ): void {
    for (const ev of items) {
      const meta = ev.chunk.metadata;
      const entry: Record<string, unknown> = {
        chunk_id: ev.chunk.chunk_id,
        doc_id: ev.chunk.doc_id,
        channel: options.channel,
        raw_score: Number(ev.score.toFixed(6)),
      };
      for (const key of ["raw_dense_cosine", "raw_lexical_score", "pre_boost_score"]) {
        const v = meta[key];
        if (v !== undefined && v !== null) {
          const num = Number(v);
          if (Number.isFinite(num)) entry[key] = Number(num.toFixed(6));
        }
      }
      this.candidates.push(entry);
    }
  }

  public recordReranked(
    items: readonly RetrievedEvidence[],
    options: { registry: ChunkHandleRegistry },
  ): void {
    for (const ev of items) {
      this.reranked.push({
        handle: options.registry.register(ev),
        chunk_id: ev.chunk.chunk_id,
        doc_id: ev.chunk.doc_id,
        score: Number(ev.score.toFixed(6)),
        rerank_degraded: Boolean(ev.chunk.metadata["rerank_degraded"]),
        rse_stitched: Boolean(ev.chunk.metadata["rse_stitched"]),
        context_compressed: Boolean(ev.chunk.metadata["context_compressed"]),
      });
    }
  }

  public recordCited(chunkIds: readonly string[]): void {
    for (const cid of chunkIds) {
      if (!this.cited_chunk_ids.includes(cid)) {
        this.cited_chunk_ids.push(cid);
      }
    }
  }

  public toJSON(): Record<string, unknown> {
    return {
      plan: this.plan,
      candidates: this.candidates,
      reranked: this.reranked,
      cited_chunk_ids: this.cited_chunk_ids,
      dropped_summary: this.dropped_summary,
      prompt_digest: this.prompt_digest,
    };
  }
}
