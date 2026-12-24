/**
 * Phase C1: Heterogeneous Tabular & FAQ Row-Level Ingestor.
 *
 * - **FAQ mode (`ingestFaqRows`)**: Splits row-by-row; sets `Chunk.index_text` STRICTLY to the
 *   question column so long answers never dilute short-query vector similarity, while keeping
 *   full Q&A in `Chunk.content` for verbatim citations and warming `System1Router` public FAQ cache.
 * - **Catalog mode (`ingestCatalogRows`)**: Splits row-by-row, coerces numeric/string scalar
 *   columns into `Chunk.metadata.attrs` for parameterized scalar pre-filtering (`attr.<col>`).
 */

import type { RequestContext } from "../domain/context.js";
import {
  computeSha256,
  createChunk,
  createDocument,
  type Chunk,
} from "../domain/models.js";
import type { DocumentStore, EmbeddingProvider, VectorIndex } from "../domain/protocols.js";
import type { System1Router } from "../harness/router.js";
import { validateFiniteVectors } from "./embedding-guard.js";

function coerceScalar(raw: unknown): string | number {
  if (typeof raw === "boolean") return String(raw);
  if (typeof raw === "number" && Number.isFinite(raw)) return raw;
  const text = String(raw ?? "").trim();
  if (!text) return "";
  if (/^-?\d+$/.test(text)) {
    const n = Number.parseInt(text, 10);
    if (Number.isSafeInteger(n)) return n;
  }
  if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(text)) {
    const f = Number.parseFloat(text);
    if (Number.isFinite(f)) return f;
  }
  return text;
}

export function parseCsvDictRows(rawCsv: string | Buffer): Array<Record<string, string>> {
  const text = (Buffer.isBuffer(rawCsv) ? rawCsv.toString("utf8") : rawCsv).replace(/^\ufeff/, "");
  const matrix: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i += 1;
      row.push(cell);
      if (row.some((c) => c.trim().length > 0)) matrix.push(row);
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim().length > 0)) matrix.push(row);
  }
  if (matrix.length < 2) return [];

  const headers = matrix[0]!.map((h) => h.trim());
  const out: Array<Record<string, string>> = [];
  for (const r of matrix.slice(1)) {
    const obj: Record<string, string> = {};
    for (let i = 0; i < headers.length; i += 1) {
      const key = headers[i];
      if (!key) continue;
      obj[key] = (r[i] ?? "").trim();
    }
    if (Object.values(obj).some((v) => v.length > 0)) {
      out.push(obj);
    }
  }
  return out;
}

export interface TabularIngestResult {
  readonly doc_id: string;
  readonly mode: string;
  readonly row_count: number;
  readonly chunk_count: number;
  readonly faq_cached_count: number;
}

export async function ingestFaqRows(params: {
  ctx: RequestContext;
  docId: string;
  title: string;
  rows: ReadonlyArray<Record<string, unknown>>;
  docStore: DocumentStore;
  vectorIndex: VectorIndex;
  embedding: EmbeddingProvider;
  questionCol?: string;
  answerCol?: string;
  scalarCols?: readonly string[];
  category?: string;
  aclRoles?: Iterable<string>;
  router?: System1Router | null;
  corpusVersion?: string;
}): Promise<TabularIngestResult> {
  const questionCol = params.questionCol ?? "question";
  const answerCol = params.answerCol ?? "answer";
  const category = params.category ?? "faq";
  const effectiveRoles = new Set(params.aclRoles ?? ["public"]);
  const corpusVersion = params.corpusVersion ?? "v1";

  const validRows: Array<{ q: string; a: string; attrs: Record<string, string | number> }> = [];
  for (const row of params.rows) {
    const q = String(row[questionCol] ?? "").trim();
    const a = String(row[answerCol] ?? "").trim();
    if (!q || !a) continue;
    const attrs: Record<string, string | number> = {};
    const cols =
      params.scalarCols && params.scalarCols.length > 0
        ? params.scalarCols
        : Object.keys(row).filter((k) => k !== questionCol && k !== answerCol);
    for (const col of cols) {
      if (Object.hasOwn(row, col) && String(row[col] ?? "").trim()) {
        attrs[col] = coerceScalar(row[col]);
      }
    }
    validRows.push({ q, a, attrs });
  }
  if (validRows.length === 0) {
    throw new Error("FAQ ingestion received zero valid question/answer rows.");
  }

  // Embed ONLY the question column so long answers never dilute short-query vector similarity!
  const questionTexts = validRows.map((r) => r.q);
  const vectors = await params.embedding.embed(questionTexts, { role: "document" });
  await validateFiniteVectors(vectors, { expectedDim: params.embedding.dimension });

  const docLines: string[] = [`# ${params.title}`];
  const chunks: Chunk[] = [];
  let faqCached = 0;
  const isPublicFaq = effectiveRoles.has("public");

  for (let i = 0; i < validRows.length; i += 1) {
    const idx = i + 1;
    const { q, a, attrs } = validRows[i]!;
    const vec = vectors[i]!;
    const startLine = docLines.length + 1;
    const rowBody = `Q: ${q}\nA: ${a}`;
    const tag = `FAQ-${String(idx).padStart(4, "0")}`;
    docLines.push(`## ${tag}\n${rowBody}`);
    const endLine = startLine + 2;
    const chunkId = `${params.docId}::faq${String(idx).padStart(4, "0")}`;

    chunks.push(
      createChunk({
        chunk_id: chunkId,
        doc_id: params.docId,
        tenant_id: params.ctx.tenant_id,
        title: params.title,
        section_path: `${params.title} › ${tag}`,
        content: rowBody,
        index_text: q, // Question-only vectorization!
        start_line: startLine,
        end_line: endLine,
        acl_roles: effectiveRoles,
        embedding: vec,
        metadata: {
          category,
          corpus_kind: "faq",
          question: q,
          attrs,
        },
      }),
    );

    if (params.router && isPublicFaq) {
      params.router.registerPublicFaq({
        tenantId: params.ctx.tenant_id,
        corpusVersion,
        canonicalQuestion: q,
        answer: a,
        citations: [
          {
            doc_id: params.docId,
            chunk_id: chunkId,
            verbatim_quote: a.slice(0, 160),
            line_range: `${startLine}-${endLine}`,
          },
        ],
      });
      faqCached += 1;
    }
  }

  const fullContent = docLines.join("\n\n");
  const doc = createDocument({
    doc_id: params.docId,
    tenant_id: params.ctx.tenant_id,
    title: params.title,
    category,
    content: fullContent,
    acl_roles: effectiveRoles,
    content_hash: computeSha256(fullContent),
    metadata: { corpus_kind: "faq", row_count: validRows.length },
  });
  await params.docStore.upsertDocument(doc, chunks, { callerCtx: params.ctx });
  if ((params.vectorIndex as unknown) !== (params.docStore as unknown)) {
    await params.vectorIndex.upsertChunks(chunks, { callerCtx: params.ctx });
  }
  return {
    doc_id: params.docId,
    mode: "faq_question_only",
    row_count: validRows.length,
    chunk_count: chunks.length,
    faq_cached_count: faqCached,
  };
}

export async function ingestCatalogRows(params: {
  ctx: RequestContext;
  docId: string;
  title: string;
  rows: ReadonlyArray<Record<string, unknown>>;
  docStore: DocumentStore;
  vectorIndex: VectorIndex;
  embedding: EmbeddingProvider;
  indexCols?: readonly string[];
  scalarCols?: readonly string[];
  category?: string;
  aclRoles?: Iterable<string>;
}): Promise<TabularIngestResult> {
  const category = params.category ?? "catalog";
  const effectiveRoles = new Set(params.aclRoles ?? ["public"]);
  const cleanedRows = params.rows.filter((r) =>
    Object.values(r).some((v) => String(v ?? "").trim().length > 0),
  );
  if (cleanedRows.length === 0) {
    throw new Error("Catalog ingestion received zero non-empty rows.");
  }

  const embedTexts: string[] = [];
  const rowBodies: string[] = [];
  const rowAttrs: Array<Record<string, string | number>> = [];

  for (const row of cleanedRows) {
    const attrs: Record<string, string | number> = {};
    const sCols =
      params.scalarCols && params.scalarCols.length > 0 ? params.scalarCols : Object.keys(row);
    for (const col of sCols) {
      if (Object.hasOwn(row, col) && String(row[col] ?? "").trim()) {
        attrs[col] = coerceScalar(row[col]);
      }
    }
    rowAttrs.push(attrs);

    const body = Object.entries(row)
      .filter(([, v]) => String(v ?? "").trim().length > 0)
      .map(([k, v]) => `${k}: ${String(v)}`)
      .join(" | ");
    rowBodies.push(body);

    if (params.indexCols && params.indexCols.length > 0) {
      const idxTxt = params.indexCols
        .map((c) => String(row[c] ?? "").trim())
        .filter(Boolean)
        .join(" ");
      embedTexts.push(idxTxt || body);
    } else {
      embedTexts.push(body);
    }
  }

  const vectors = await params.embedding.embed(embedTexts, { role: "document" });
  await validateFiniteVectors(vectors, { expectedDim: params.embedding.dimension });

  const docLines: string[] = [`# ${params.title}`];
  const chunks: Chunk[] = [];
  for (let i = 0; i < cleanedRows.length; i += 1) {
    const idx = i + 1;
    const lineNo = idx + 1;
    const body = rowBodies[i]!;
    docLines.push(body);
    chunks.push(
      createChunk({
        chunk_id: `${params.docId}::row${String(idx).padStart(4, "0")}`,
        doc_id: params.docId,
        tenant_id: params.ctx.tenant_id,
        title: params.title,
        section_path: `${params.title} › Row-${String(idx).padStart(4, "0")}`,
        content: body,
        index_text: embedTexts[i]!,
        start_line: lineNo,
        end_line: lineNo,
        acl_roles: effectiveRoles,
        embedding: vectors[i]!,
        metadata: { category, corpus_kind: "catalog", attrs: rowAttrs[i]! },
      }),
    );
  }

  const fullContent = docLines.join("\n");
  const doc = createDocument({
    doc_id: params.docId,
    tenant_id: params.ctx.tenant_id,
    title: params.title,
    category,
    content: fullContent,
    acl_roles: effectiveRoles,
    content_hash: computeSha256(fullContent),
    metadata: { corpus_kind: "catalog", row_count: cleanedRows.length },
  });
  await params.docStore.upsertDocument(doc, chunks, { callerCtx: params.ctx });
  if ((params.vectorIndex as unknown) !== (params.docStore as unknown)) {
    await params.vectorIndex.upsertChunks(chunks, { callerCtx: params.ctx });
  }
  return {
    doc_id: params.docId,
    mode: "catalog_row_scalar",
    row_count: cleanedRows.length,
    chunk_count: chunks.length,
    faq_cached_count: 0,
  };
}
