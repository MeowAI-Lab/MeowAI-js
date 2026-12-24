/**
 * Phase 8A: Standalone Pure-Algorithm Okapi BM25 Lexical Index (Zero External Dependencies).
 *
 * Kept strictly as an internal pure-algorithm module (NOT a microservice) so MeowRAG's
 * InMemoryKnowledgeStore, offline tests, and hybrid search pipelines share true Robertson-Sparck
 * Jones IDF weighting, document-length normalization (k1, b), exact-code matching, and strict
 * Tenant + ACL + Category + Metadata FilterGroup Pre-Filtering.
 */

import type { RequestContext } from "../domain/context.js";
import {
  createRetrievedEvidence,
  type Chunk,
  type RetrievedEvidence,
} from "../domain/models.js";
import { evaluateFilterAst, type FilterGroup } from "./query-intelligence.js";

const EXACT_CODE_RE = /[A-Z]{2,}(?:-[A-Z0-9]+)+/g;

export function tokenizeBm25(text: string): string[] {
  const norm = text.normalize("NFKC").toLowerCase();
  const tokens: string[] = [];
  for (const m of norm.matchAll(/[a-z0-9]+(?:[-_.][a-z0-9]+)*/g)) {
    tokens.push(m[0]);
  }
  for (const m of norm.matchAll(/[\u4e00-\u9fff]+/g)) {
    const run = m[0];
    if (run.length === 1) {
      tokens.push(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.push(run.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

interface IndexedEntry {
  readonly chunk: Chunk;
  readonly tf: ReadonlyMap<string, number>;
  readonly docLen: number;
  readonly rawText: string;
}

export class OkapiBM25Index {
  private readonly k1: number;
  private readonly b: number;
  private readonly exactCodeBoost: number;
  private readonly entries = new Map<string, IndexedEntry>();
  private readonly tenantDf = new Map<string, Map<string, number>>();
  private readonly tenantTotalLen = new Map<string, number>();
  private readonly tenantDocCount = new Map<string, number>();

  public constructor(
    options: { k1?: number; b?: number; exactCodeBoost?: number } = {},
  ) {
    this.k1 = Math.max(0.1, options.k1 ?? 1.5);
    this.b = Math.max(0.0, Math.min(1.0, options.b ?? 0.75));
    this.exactCodeBoost = Math.max(0.0, options.exactCodeBoost ?? 2.5);
  }

  private static keyOf(tenantId: string, chunkId: string): string {
    return `${tenantId}\0${chunkId}`;
  }

  private removeEntryKey(key: string): boolean {
    const prev = this.entries.get(key);
    if (!prev) return false;
    this.entries.delete(key);
    const tid = prev.chunk.tenant_id;
    const dfMap = this.tenantDf.get(tid);
    if (dfMap) {
      for (const term of prev.tf.keys()) {
        const nextVal = (dfMap.get(term) ?? 1) - 1;
        if (nextVal <= 0) {
          dfMap.delete(term);
        } else {
          dfMap.set(term, nextVal);
        }
      }
    }
    this.tenantTotalLen.set(tid, Math.max(0, (this.tenantTotalLen.get(tid) ?? 0) - prev.docLen));
    this.tenantDocCount.set(tid, Math.max(0, (this.tenantDocCount.get(tid) ?? 0) - 1));
    return true;
  }

  public upsertChunks(chunks: readonly Chunk[]): void {
    for (const ch of chunks) {
      const key = OkapiBM25Index.keyOf(ch.tenant_id, ch.chunk_id);
      if (this.entries.has(key)) {
        this.removeEntryKey(key);
      }
      const rawText = ch.index_text || `${ch.title} ${ch.section_path} ${ch.content}`;
      const toks = tokenizeBm25(rawText);
      const tf = new Map<string, number>();
      for (const tok of toks) {
        tf.set(tok, (tf.get(tok) ?? 0) + 1);
      }
      const docLen = toks.length;
      this.entries.set(key, { chunk: ch, tf, docLen, rawText });

      let dfMap = this.tenantDf.get(ch.tenant_id);
      if (!dfMap) {
        dfMap = new Map();
        this.tenantDf.set(ch.tenant_id, dfMap);
      }
      for (const term of tf.keys()) {
        dfMap.set(term, (dfMap.get(term) ?? 0) + 1);
      }
      this.tenantTotalLen.set(ch.tenant_id, (this.tenantTotalLen.get(ch.tenant_id) ?? 0) + docLen);
      this.tenantDocCount.set(ch.tenant_id, (this.tenantDocCount.get(ch.tenant_id) ?? 0) + 1);
    }
  }

  public removeDocument(tenantId: string, docId: string): number {
    const keysToDelete: string[] = [];
    for (const [k, entry] of this.entries.entries()) {
      if (entry.chunk.tenant_id === tenantId && entry.chunk.doc_id === docId) {
        keysToDelete.push(k);
      }
    }
    for (const k of keysToDelete) {
      this.removeEntryKey(k);
    }
    return keysToDelete.length;
  }

  public stats(tenantId?: string): { doc_count: number; vocab_size: number; avgdl: number } {
    if (tenantId !== undefined) {
      const n = this.tenantDocCount.get(tenantId) ?? 0;
      const totalLen = this.tenantTotalLen.get(tenantId) ?? 0;
      const vocab = this.tenantDf.get(tenantId)?.size ?? 0;
      return { doc_count: n, vocab_size: vocab, avgdl: n > 0 ? totalLen / n : 0 };
    }
    let n = 0;
    let totalLen = 0;
    let vocab = 0;
    for (const c of this.tenantDocCount.values()) n += c;
    for (const l of this.tenantTotalLen.values()) totalLen += l;
    for (const df of this.tenantDf.values()) vocab += df.size;
    return { doc_count: n, vocab_size: vocab, avgdl: n > 0 ? totalLen / n : 0 };
  }

  public search(
    ctx: RequestContext,
    query: string,
    options: {
      topK?: number;
      category?: string | null;
      metadataFilter?: FilterGroup | null;
      allowedChunkIds?: ReadonlySet<string> | null;
    } = {},
  ): RetrievedEvidence[] {
    const topK = Math.max(1, Math.trunc(options.topK ?? 10));
    const nDocs = this.tenantDocCount.get(ctx.tenant_id) ?? 0;
    if (nDocs === 0) return [];

    const qTokens = tokenizeBm25(query);
    const exactCodes = [...query.matchAll(EXACT_CODE_RE)].map((m) => m[0]);
    if (qTokens.length === 0 && exactCodes.length === 0) return [];

    const uniqueQTerms = [...new Set(qTokens)];
    const dfMap = this.tenantDf.get(ctx.tenant_id) ?? new Map<string, number>();
    const avgdl = Math.max(1.0, (this.tenantTotalLen.get(ctx.tenant_id) ?? 0) / Math.max(1, nDocs));

    const scored: Array<[number, Chunk]> = [];
    for (const entry of this.entries.values()) {
      const ch = entry.chunk;
      if (ch.tenant_id !== ctx.tenant_id) continue;
      if (!ctx.canAccessRoles(ch.acl_roles)) continue;
      if (options.allowedChunkIds && !options.allowedChunkIds.has(ch.chunk_id)) continue;
      if (
        options.category != null &&
        String(ch.metadata["category"] ?? "") !== options.category
      ) {
        continue;
      }
      if (
        options.metadataFilter &&
        !evaluateFilterAst(
          createRetrievedEvidence({ chunk: ch, score: 0, source_engine: "bm25_prefilter" }),
          options.metadataFilter,
        )
      ) {
        continue;
      }

      let rawScore = 0.0;
      const normDenomBase = this.k1 * (1.0 - this.b + this.b * (entry.docLen / avgdl));
      for (const term of uniqueQTerms) {
        const tf = entry.tf.get(term) ?? 0;
        if (tf <= 0) continue;
        const df = dfMap.get(term) ?? 0;
        const idf = Math.log(1.0 + (nDocs - df + 0.5) / (df + 0.5));
        rawScore += idf * ((tf * (this.k1 + 1.0)) / (tf + normDenomBase));
      }

      if (exactCodes.length > 0 && this.exactCodeBoost > 0) {
        for (const code of exactCodes) {
          if (ch.content.includes(code) || entry.rawText.includes(code)) {
            rawScore += this.exactCodeBoost;
          }
        }
      }

      if (rawScore > 0) {
        scored.push([rawScore, ch]);
      }
    }

    if (scored.length === 0) return [];
    scored.sort((a, b) => b[0] - a[0]);
    const maxScore = scored[0]![0] || 1.0;

    return scored.slice(0, topK).map(([raw, chunk]) =>
      createRetrievedEvidence({
        chunk: {
          ...chunk,
          metadata: { ...chunk.metadata, raw_bm25: Number(raw.toFixed(6)) },
        },
        score: Number((raw / maxScore).toFixed(6)),
        source_engine: "okapi_bm25",
      }),
    );
  }
}
