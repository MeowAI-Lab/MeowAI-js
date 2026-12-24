/**
 * Stage 5 (Phase 5C): Advanced Recall & Late-Interaction Scoring (SPLADE & ColBERT MaxSim).
 *
 * Zero mandatory heavy dependencies — compatible with BGE-M3 dense+sparse+ColBERT outputs:
 * 1. `SparseVectorProvider` + `sparseDotProduct` + `LearnedSparseRetriever` (`GraphOrTreeRetrieverProtocol`)
 *    with strict tenant/ACL/category/metadata Pre-Filtering.
 * 2. `TokenVectorProvider` + `colbertMaxsimScore` + `ColBERTLateInteractionReranker` (`RerankerProvider`).
 */

import type { RequestContext } from "../domain/context.js";
import {
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../domain/models.js";
import type { GraphOrTreeRetrieverProtocol, RerankerProvider } from "../domain/protocols.js";
import { evaluateFilterAst, type FilterGroup } from "./query-intelligence.js";

export interface SparseVectorProvider {
  model_id: string;
  encodeSparse(
    texts: readonly string[],
    options: { role: "document" | "query" },
  ): Promise<Array<Record<string, number>>>;
}

export interface TokenVectorProvider {
  model_id: string;
  encodeTokens(
    texts: readonly string[],
    options: { role: "document" | "query" },
  ): Promise<number[][][]>;
}

export function sparseDotProduct(
  queryWeights: Readonly<Record<string, number>>,
  docWeights: Readonly<Record<string, number>>,
): number {
  const qEntries = Object.entries(queryWeights);
  const dEntries = Object.entries(docWeights);
  if (qEntries.length === 0 || dEntries.length === 0) return 0.0;
  const [smaller, larger] =
    qEntries.length <= dEntries.length ? [qEntries, docWeights] : [dEntries, queryWeights];
  let total = 0.0;
  for (const [term, w] of smaller) {
    const other = larger[term];
    if (other !== undefined) {
      const prod = w * other;
      if (Number.isFinite(prod) && prod > 0) {
        total += prod;
      }
    }
  }
  return total;
}

function tokenCosine(a: readonly number[], b: readonly number[]): number {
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

export function colbertMaxsimScore(
  queryTokens: ReadonlyArray<readonly number[]>,
  docTokens: ReadonlyArray<readonly number[]>,
): number {
  if (queryTokens.length === 0 || docTokens.length === 0) return 0.0;
  let total = 0.0;
  for (const qVec of queryTokens) {
    let best = -1.0;
    for (const dVec of docTokens) {
      const sim = tokenCosine(qVec, dVec);
      if (sim > best) best = sim;
    }
    total += Math.max(0.0, best);
  }
  const avg = total / queryTokens.length;
  return Number(Math.max(0.0, Math.min(1.0, avg)).toFixed(6));
}

export class LearnedSparseRetriever implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  public readonly channel_weight: number;
  private readonly encoder: SparseVectorProvider;
  private readonly docEntries = new Map<
    string,
    Array<{ chunk: Chunk; weights: Record<string, number> }>
  >();
  private readonly inverted = new Map<string, Map<string, Array<[string, number]>>>();

  public constructor(
    sparseEncoder: SparseVectorProvider,
    options: { engineName?: string; channelWeight?: number } = {},
  ) {
    this.encoder = sparseEncoder;
    this.engine_name = options.engineName ?? "learned_sparse_splade";
    this.channel_weight = options.channelWeight ?? 0.9;
  }

  private static docKey(tenantId: string, docId: string): string {
    return `${tenantId}\0${docId}`;
  }

  private rebuildTenantInverted(tenantId: string): void {
    const inv = new Map<string, Array<[string, number]>>();
    const prefix = `${tenantId}\0`;
    for (const [k, entries] of this.docEntries.entries()) {
      if (!k.startsWith(prefix)) continue;
      const docId = k.slice(prefix.length);
      for (let idx = 0; idx < entries.length; idx += 1) {
        const weights = entries[idx]!.weights;
        for (const [term, w] of Object.entries(weights)) {
          if (w > 0) {
            const postings = inv.get(term) ?? [];
            postings.push([docId, idx]);
            inv.set(term, postings);
          }
        }
      }
    }
    this.inverted.set(tenantId, inv);
  }

  public async indexDocument(
    ctx: RequestContext,
    doc: Document,
    chunks: readonly Chunk[],
  ): Promise<void> {
    if (doc.tenant_id !== ctx.tenant_id) {
      throw new Error("Cannot index document outside caller tenant.");
    }
    const key = LearnedSparseRetriever.docKey(doc.tenant_id, doc.doc_id);
    if (chunks.length === 0) {
      this.docEntries.delete(key);
      this.rebuildTenantInverted(doc.tenant_id);
      return;
    }
    const texts = chunks.map((c) => c.index_text || c.content);
    const sparseVecs = await this.encoder.encodeSparse(texts, { role: "document" });
    const entries: Array<{ chunk: Chunk; weights: Record<string, number> }> = [];
    for (let i = 0; i < chunks.length; i += 1) {
      const rawCh = chunks[i]!;
      const ch =
        rawCh.metadata["category"] === undefined
          ? { ...rawCh, metadata: { ...rawCh.metadata, category: doc.category } }
          : rawCh;
      const rawW = sparseVecs[i] ?? {};
      const cleanW: Record<string, number> = {};
      for (const [term, val] of Object.entries(rawW)) {
        const num = Number(val);
        if (Number.isFinite(num) && num > 0) {
          cleanW[term] = num;
        }
      }
      entries.push({ chunk: ch, weights: cleanW });
    }
    this.docEntries.set(key, entries);
    this.rebuildTenantInverted(doc.tenant_id);
  }

  public async removeDocument(ctx: RequestContext, docId: string): Promise<boolean> {
    const removed = this.docEntries.delete(LearnedSparseRetriever.docKey(ctx.tenant_id, docId));
    if (removed) {
      this.rebuildTenantInverted(ctx.tenant_id);
    }
    return removed;
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 6;
    const category = options.category ?? null;
    const activeFilter =
      options.metadataFilter &&
      typeof options.metadataFilter === "object" &&
      "predicates" in options.metadataFilter
        ? (options.metadataFilter as FilterGroup)
        : null;

    const qVecs = await this.encoder.encodeSparse([query], { role: "query" });
    const rawQ = qVecs[0] ?? {};
    const qWeights: Record<string, number> = {};
    for (const [term, val] of Object.entries(rawQ)) {
      const num = Number(val);
      if (Number.isFinite(num) && num > 0) {
        qWeights[term] = num;
      }
    }
    if (Object.keys(qWeights).length === 0) return [];

    const inv = this.inverted.get(ctx.tenant_id);
    if (!inv) return [];

    const refKeys = new Set<string>();
    const refs: Array<[string, number]> = [];
    for (const term of Object.keys(qWeights)) {
      for (const [docId, idx] of inv.get(term) ?? []) {
        const rk = `${docId}\0${idx}`;
        if (!refKeys.has(rk)) {
          refKeys.add(rk);
          refs.push([docId, idx]);
        }
      }
    }

    const scored: Array<[number, Chunk]> = [];
    for (const [docId, idx] of refs) {
      const entries = this.docEntries.get(LearnedSparseRetriever.docKey(ctx.tenant_id, docId));
      const entry = entries?.[idx];
      if (!entry) continue;
      const { chunk: ch, weights: dWeights } = entry;
      if (ch.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(ch.acl_roles)) continue;
      if (category !== null && String(ch.metadata["category"] ?? "") !== category) continue;
      if (activeFilter !== null) {
        const probe = createRetrievedEvidence({ chunk: ch, score: 0, source_engine: this.engine_name });
        if (!evaluateFilterAst(probe, activeFilter)) continue;
      }
      const dot = sparseDotProduct(qWeights, dWeights);
      if (dot > 0) scored.push([dot, ch]);
    }

    if (scored.length === 0) return [];

    const maxDot = Math.max(...scored.map(([s]) => s)) || 1.0;
    scored.sort((a, b) => b[0] - a[0]);
    return scored.slice(0, topK).map(([rawDot, ch]) =>
      createRetrievedEvidence({
        chunk: {
          ...ch,
          metadata: {
            ...ch.metadata,
            raw_sparse_score: Number(rawDot.toFixed(6)),
            pre_boost_score: Number(Math.min(1.0, rawDot / (1.0 + rawDot)).toFixed(6)),
          },
        },
        score: Number(Math.min(1.0, rawDot / maxDot).toFixed(6)),
        source_engine: this.engine_name,
      }),
    );
  }
}

export class ColBERTLateInteractionReranker implements RerankerProvider {
  public readonly model_id: string;
  private readonly encoder: TokenVectorProvider;
  private readonly blendWithPrior: number;

  public constructor(
    tokenEncoder: TokenVectorProvider,
    options: { modelId?: string; blendWithPrior?: number } = {},
  ) {
    this.encoder = tokenEncoder;
    this.model_id = options.modelId ?? `colbert:${tokenEncoder.model_id}`;
    this.blendWithPrior = Math.max(0.0, Math.min(0.5, options.blendWithPrior ?? 0.0));
  }

  public async rerank(
    query: string,
    items: readonly RetrievedEvidence[],
    options: { topK: number },
  ): Promise<RetrievedEvidence[]> {
    const { topK } = options;
    if (items.length === 0 || topK <= 0) return [];

    const qBatches = await this.encoder.encodeTokens([query], { role: "query" });
    const qTokens = qBatches[0] ?? [];
    if (qTokens.length === 0) return items.slice(0, topK);

    const docTokensByIdx: Array<number[][] | null> = new Array<number[][] | null>(items.length).fill(
      null,
    );
    const missingIndices: number[] = [];
    const missingTexts: string[] = [];

    for (let i = 0; i < items.length; i += 1) {
      const cached = items[i]!.chunk.metadata["token_embeddings"];
      if (Array.isArray(cached) && cached.length > 0 && Array.isArray(cached[0])) {
        docTokensByIdx[i] = cached as number[][];
      } else {
        missingIndices.push(i);
        missingTexts.push(items[i]!.chunk.content);
      }
    }

    if (missingTexts.length > 0) {
      const encoded = await this.encoder.encodeTokens(missingTexts, { role: "document" });
      for (let m = 0; m < missingIndices.length; m += 1) {
        docTokensByIdx[missingIndices[m]!] = encoded[m] ?? [];
      }
    }

    const scored = items.map((ev, idx) => {
      const dTokens = docTokensByIdx[idx] ?? [];
      const maxsim = colbertMaxsimScore(qTokens, dTokens);
      const finalScore =
        this.blendWithPrior > 0
          ? Number(
              Math.min(1.0, (1.0 - this.blendWithPrior) * maxsim + this.blendWithPrior * ev.score).toFixed(
                6,
              ),
            )
          : maxsim;
      return createRetrievedEvidence({
        chunk: {
          ...ev.chunk,
          metadata: { ...ev.chunk.metadata, colbert_maxsim: maxsim },
        },
        score: finalScore,
        source_engine: `${ev.source_engine}+colbert_maxsim`,
      });
    });

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, topK);
  }
}
