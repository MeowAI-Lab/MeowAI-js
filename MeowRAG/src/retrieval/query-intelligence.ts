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

const POSTGRES_COLUMN_MAP: Record<FilterField, string> = {
  category: "d.category",
  doc_id: "c.doc_id",
  title: "c.title",
  section_path: "c.section_path",
  taint_level: "c.taint_level",
  updated_at: "c.updated_at",
};

const SQLITE_COLUMN_MAP: Record<FilterField, string> = {
  category: "d.category",
  doc_id: "c.doc_id",
  title: "c.title",
  section_path: "c.section_path",
  taint_level: "c.taint_level",
  updated_at: "c.updated_at",
};

export type FilterField =
  | "category"
  | "doc_id"
  | "title"
  | "section_path"
  | "taint_level"
  | "updated_at";

export type FilterOp = "eq" | "neq" | "in" | "contains" | "gte" | "lte";

export type QueryIntent = "exact_code" | "comparison" | "multi_hop" | "factual";

// ---------------------------------------------------------------------------
// 1. 0-LLM First QueryPlanner (R-01)
// ---------------------------------------------------------------------------

export interface QueryPlan {
  original_query: string;
  normalized_query: string;
  sub_queries: string[];
  exact_codes: string[];
  intent: QueryIntent;
  llm_rewritten: boolean;
}

export class QueryPlanner {
  private readonly maxSubQueries: number;
  private readonly llmExpander: ((query: string) => Promise<string[]>) | null;

  public constructor(
    options: {
      maxSubQueries?: number;
      llmExpander?: ((query: string) => Promise<string[]>) | null;
    } = {},
  ) {
    this.maxSubQueries = Math.max(1, Math.trunc(options.maxSubQueries ?? 3));
    this.llmExpander = options.llmExpander ?? null;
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

    return {
      original_query: query,
      normalized_query: normalized,
      sub_queries: subQueries.slice(0, this.maxSubQueries),
      exact_codes: exactCodes,
      intent,
      llm_rewritten: false,
    };
  }

  public async plan(
    query: string,
    options: { mode?: "auto" | "fast" | "deep" } = {},
  ): Promise<QueryPlan> {
    const mode = options.mode ?? "auto";
    const base = this.planZeroLlm(query);
    if (mode === "deep" && this.llmExpander) {
      const expanded = await this.llmExpander(base.normalized_query);
      const merged = [...base.sub_queries];
      for (const item of expanded) {
        const cleaned = item.trim().split(/\s+/).filter(Boolean).join(" ");
        if (cleaned && !merged.includes(cleaned) && merged.length < this.maxSubQueries) {
          merged.push(cleaned);
        }
      }
      return {
        ...base,
        sub_queries: merged,
        llm_rewritten: true,
      };
    }
    return base;
  }
}

// ---------------------------------------------------------------------------
// 2. Parameterized Metadata Filter AST (R-02)
// ---------------------------------------------------------------------------

export const FilterPredicateSchema = z
  .object({
    field: z.enum(["category", "doc_id", "title", "section_path", "taint_level", "updated_at"]),
    op: z.enum(["eq", "neq", "in", "contains", "gte", "lte"]),
    value: z.union([z.string(), z.array(z.string())]),
  })
  .strict();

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

function extractEvidenceField(ev: RetrievedEvidence, fieldName: FilterField): string {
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
  }
}

function matchPredicate(ev: RetrievedEvidence, pred: FilterPredicate): boolean {
  const actual = extractEvidenceField(ev, pred.field);
  if (pred.op === "eq") {
    return actual === String(pred.value);
  }
  if (pred.op === "neq") {
    return actual !== String(pred.value);
  }
  if (pred.op === "in") {
    const allowed = Array.isArray(pred.value) ? pred.value : [String(pred.value)];
    return allowed.includes(actual);
  }
  if (pred.op === "contains") {
    return actual.toLowerCase().includes(String(pred.value).toLowerCase());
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
    return pred.op === "gte" ? actual >= String(pred.value) : actual <= String(pred.value);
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

  const compileGroup = (group: FilterGroup): string => {
    const clauses: string[] = [];
    for (const pred of group.predicates) {
      const col = colMap[pred.field];
      if (pred.op === "eq") {
        params.push(String(pred.value));
        clauses.push(`${col} = ${nextPlaceholder()}`);
      } else if (pred.op === "neq") {
        params.push(String(pred.value));
        clauses.push(`${col} <> ${nextPlaceholder()}`);
      } else if (pred.op === "contains") {
        params.push(`%${escapeSqlLikeWildcards(String(pred.value))}%`);
        if (dialect === "postgres") {
          clauses.push(`${col} ILIKE ${nextPlaceholder()} ESCAPE '\\'`);
        } else {
          clauses.push(`LOWER(${col}) LIKE LOWER(${nextPlaceholder()}) ESCAPE '\\'`);
        }
      } else if (pred.op === "in") {
        const vals = Array.isArray(pred.value) ? pred.value : [String(pred.value)];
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
        params.push(String(pred.value));
        clauses.push(`${col} >= ${nextPlaceholder()}`);
      } else if (pred.op === "lte") {
        params.push(String(pred.value));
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
    const truncated = full.length > this.previewChars;
    const preview = truncated ? full.slice(0, this.previewChars) : full;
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
      truncated_preview: truncated,
      full_chars: full.length,
    };
    if (truncated) {
      item["fetch_hint"] =
        `Call kb_fetch(doc_id='${handle}') to inspect all ${full.length} chars.`;
    }
    return item;
  }
}

export class RetrievalLedger {
  public plan: Record<string, unknown> = {};
  public readonly candidates: Array<Record<string, unknown>> = [];
  public readonly reranked: Array<Record<string, unknown>> = [];
  public readonly cited_chunk_ids: string[] = [];

  public recordCandidates(
    items: readonly RetrievedEvidence[],
    options: { channel: string },
  ): void {
    for (const ev of items) {
      this.candidates.push({
        chunk_id: ev.chunk.chunk_id,
        doc_id: ev.chunk.doc_id,
        channel: options.channel,
        raw_score: Number(ev.score.toFixed(6)),
      });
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
    };
  }
}
