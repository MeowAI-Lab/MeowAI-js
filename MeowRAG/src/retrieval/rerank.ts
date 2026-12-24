/**
 * 6-Step Deterministic Retrieval Rerank & Post-Retrieval Purification Pipeline (Ch 6 / Ch 22 / Stage 5).
 *
 * Strict execution order:
 * 0. Multi-channel candidate fusion via weighted RRF (`k=60`).
 * 1. [Optional Pre-Rerank] Content deduplication / coarse pool compression (`deduplicateCandidates`).
 * 2. [Core Hub] Cross-Encoder / ColBERT reranking with timeout + 3-strike circuit breaker fallback.
 * 3. [Score Calibration] Recency Decay applied STRICTLY BEFORE Top-K cut (with `recency_exempt`)
 *    + Absolute Score Floor Gate (NaN-safe `pre_boost_score` + degraded raw-signal check).
 * 4. [Refinement Mode] Either `mmr` (hybrid cosine+lexical diversity + per-doc cap) OR `rse`
 *    (Relevant Segment Extraction contiguous stitching for long contracts/reports).
 * 5. [On-Demand Slimming] Citation-safe Extractive Contextual Compression when tokens > trigger budget.
 * 6. [Final Ordering] LongContextReorder (anti-Lost-in-the-Middle).
 */

import { performance } from "node:perf_hooks";

import type { RetrievedEvidence } from "../domain/models.js";
import type { RerankerProvider } from "../domain/protocols.js";
import {
  compressEvidenceContext,
  deduplicateCandidates,
  extractRelevantSegments,
  mmrSelectHybrid,
} from "./post-retrieval.js";

export type RefinementMode = "mmr" | "rse";

export function rrfFuse(
  rankedLists: ReadonlyArray<readonly [number, readonly RetrievedEvidence[]]>,
  options: { rrfK?: number } = {},
): RetrievedEvidence[] {
  const rrfK = options.rrfK ?? 60;
  const scores = new Map<string, number>();
  const bestItem = new Map<string, RetrievedEvidence>();
  const engines = new Map<string, Set<string>>();

  for (const [weight, items] of rankedLists) {
    for (let i = 0; i < items.length; i += 1) {
      const ev = items[i]!;
      const rank = i + 1;
      const cid = ev.chunk.chunk_id;
      scores.set(cid, (scores.get(cid) ?? 0.0) + weight / (rrfK + rank));
      let engSet = engines.get(cid);
      if (!engSet) {
        engSet = new Set();
        engines.set(cid, engSet);
      }
      engSet.add(ev.source_engine);
      const prev = bestItem.get(cid);
      if (!prev || ev.score > prev.score) {
        bestItem.set(cid, ev);
      }
    }
  }

  if (scores.size === 0) {
    return [];
  }
  const maxS = Math.max(...scores.values()) || 1.0;
  const fused: RetrievedEvidence[] = [];
  for (const [cid, raw] of scores.entries()) {
    const base = bestItem.get(cid)!;
    fused.push({
      ...base,
      score: Number((raw / maxS).toFixed(6)),
      source_engine: [...(engines.get(cid) ?? [])].sort().join("+"),
    });
  }
  fused.sort((a, b) => b.score - a.score);
  return fused;
}

export function applyRecencyDecay(
  items: readonly RetrievedEvidence[],
  options: { halfLifeDays?: number; minFloor?: number; now?: Date | null } = {},
): RetrievedEvidence[] {
  const halfLifeDays = options.halfLifeDays ?? 365.0;
  const minFloor = Math.max(0.0, Math.min(1.0, options.minFloor ?? 0.7));
  const refTime = options.now ?? new Date();
  const refMs = refTime.getTime();
  const decayed = items.map((ev) => {
    if (ev.chunk.metadata["recency_exempt"] === true) {
      return ev;
    }
    const updatedMs = ev.chunk.updated_at.getTime();
    if (!Number.isFinite(updatedMs)) {
      return ev;
    }
    const ageDays = Math.max(0.0, (refMs - updatedMs) / 86_400_000);
    const decay =
      minFloor + (1.0 - minFloor) * Math.exp((-Math.LN2 * ageDays) / Math.max(1.0, halfLifeDays));
    return {
      ...ev,
      score: Number((ev.score * decay).toFixed(6)),
    };
  });
  decayed.sort((a, b) => b.score - a.score);
  return decayed;
}

export function mmrSelect(
  items: readonly RetrievedEvidence[],
  options: { topK: number; lambdaMult?: number; maxChunksPerDoc?: number | null },
): RetrievedEvidence[] {
  return mmrSelectHybrid(items, options);
}

export function longContextReorder(items: readonly RetrievedEvidence[]): RetrievedEvidence[] {
  if (items.length <= 2) {
    return [...items];
  }
  const front: RetrievedEvidence[] = [];
  const back: RetrievedEvidence[] = [];
  for (let idx = 0; idx < items.length; idx += 1) {
    if (idx % 2 === 0) {
      front.push(items[idx]!);
    } else {
      back.push(items[idx]!);
    }
  }
  back.reverse();
  return [...front, ...back];
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const err = new Error("Reranker timeout exceeded");
      err.name = "TimeoutError";
      reject(err);
    }, timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

export interface RerankExecutionResult {
  readonly items: RetrievedEvidence[];
  readonly degraded: boolean;
  readonly degraded_reason: string | null;
}

export interface SixStepRerankOptions {
  rrfK?: number;
  rerankCandidatePool?: number | null;
  enablePreRerankDedup?: boolean;
  preRerankDedupThreshold?: number;
  enableRecencyDecay?: boolean;
  recencyHalfLifeDays?: number;
  recencyMinFloor?: number;
  refinementMode?: RefinementMode;
  mmrLambda?: number;
  maxChunksPerDoc?: number | null;
  rseIrrelevantPenalty?: number;
  rseMaxGapLines?: number;
  enableContextualCompression?: boolean;
  compressionTriggerTokens?: number;
  compressionTargetRatio?: number;
  scoreFloor?: number;
  enableLongContextReorder?: boolean;
  rerankTimeoutSeconds?: number;
  circuitFailureThreshold?: number;
  circuitRecoverySeconds?: number;
}

export class SixStepRerankPipeline {
  private readonly reranker: RerankerProvider;
  private readonly rrfK: number;
  private readonly rerankCandidatePool: number | null;
  private readonly enablePreDedup: boolean;
  private readonly preDedupThreshold: number;
  private readonly enableRecencyDecay: boolean;
  private readonly halfLife: number;
  private readonly recencyMinFloor: number;
  private readonly refinementMode: RefinementMode;
  private readonly mmrLambda: number;
  private readonly maxChunksPerDoc: number | null;
  private readonly rsePenalty: number;
  private readonly rseMaxGapLines: number;
  private readonly enableCompression: boolean;
  private readonly compressionTriggerTokens: number;
  private readonly compressionRatio: number;
  private readonly scoreFloor: number;
  private readonly enableLcr: boolean;
  private readonly rerankTimeoutMs: number;
  private readonly circuitFailureThreshold: number;
  private readonly circuitRecoveryMs: number;
  private consecutiveFailures = 0;
  private circuitOpenUntil = 0.0;
  private _lastDegraded = false;
  private _lastDegradedReason: string | null = null;

  public constructor(reranker: RerankerProvider, options: SixStepRerankOptions = {}) {
    this.reranker = reranker;
    this.rrfK = options.rrfK ?? 60;
    this.rerankCandidatePool =
      options.rerankCandidatePool != null
        ? Math.max(1, Math.trunc(options.rerankCandidatePool))
        : null;
    this.enablePreDedup = options.enablePreRerankDedup ?? true;
    this.preDedupThreshold = options.preRerankDedupThreshold ?? 0.92;
    this.enableRecencyDecay = options.enableRecencyDecay ?? true;
    this.halfLife = options.recencyHalfLifeDays ?? 365.0;
    this.recencyMinFloor = options.recencyMinFloor ?? 0.7;
    this.refinementMode = options.refinementMode ?? "mmr";
    this.mmrLambda = options.mmrLambda ?? 0.75;
    this.maxChunksPerDoc = options.maxChunksPerDoc ?? null;
    this.rsePenalty = options.rseIrrelevantPenalty ?? 0.2;
    this.rseMaxGapLines = options.rseMaxGapLines ?? 8;
    this.enableCompression = options.enableContextualCompression ?? false;
    this.compressionTriggerTokens = Math.max(
      100,
      Math.trunc(options.compressionTriggerTokens ?? 6000),
    );
    this.compressionRatio = options.compressionTargetRatio ?? 0.55;
    this.scoreFloor = options.scoreFloor ?? 0.12;
    this.enableLcr = options.enableLongContextReorder ?? true;
    this.rerankTimeoutMs = Math.max(10, (options.rerankTimeoutSeconds ?? 5.0) * 1000);
    this.circuitFailureThreshold = Math.max(1, Math.trunc(options.circuitFailureThreshold ?? 3));
    this.circuitRecoveryMs = Math.max(100, (options.circuitRecoverySeconds ?? 30.0) * 1000);
  }

  public get lastDegraded(): boolean {
    return this._lastDegraded;
  }

  public get lastDegradedReason(): string | null {
    return this._lastDegradedReason;
  }

  public get circuitOpen(): boolean {
    return performance.now() < this.circuitOpenUntil;
  }

  private static tagDegraded(
    items: readonly RetrievedEvidence[],
    reason: string,
  ): RetrievedEvidence[] {
    return items.map((ev) => ({
      ...ev,
      chunk: {
        ...ev.chunk,
        metadata: {
          ...ev.chunk.metadata,
          rerank_degraded: true,
          rerank_fallback_reason: reason,
        },
      },
    }));
  }

  public static effectiveFloorScore(ev: RetrievedEvidence): number {
    const score = Number.isFinite(ev.score) ? ev.score : 0.0;
    const meta = ev.chunk.metadata;
    const preBoostRaw = meta["pre_boost_score"];
    if (preBoostRaw !== undefined && preBoostRaw !== null) {
      const preVal = Number(preBoostRaw);
      if (!Number.isFinite(preVal)) {
        return 0.0;
      }
      return Math.min(score, preVal);
    }

    // Stage 5A.1: When reranker degrades to batch-normalized RRF (top-1 == 1.0), check
    // unnormalized raw recall signals (`raw_dense_cosine` / `raw_lexical_score`) if present!
    if (meta["rerank_degraded"] === true) {
      const rawSignals: number[] = [];
      for (const key of ["raw_dense_cosine", "raw_lexical_score"] as const) {
        const val = meta[key];
        if (val !== undefined && val !== null) {
          const fval = Number(val);
          if (Number.isFinite(fval)) {
            rawSignals.push(Math.max(0.0, fval));
          }
        }
      }
      if (rawSignals.length > 0) {
        return Math.min(score, Math.max(...rawSignals));
      }
    }
    return score;
  }

  /**
   * Concurrency-safe per-call execution returning degradation metadata without mutating shared
   * instance state across concurrent awaits.
   */
  public async executeWithMeta(
    query: string,
    channels: ReadonlyArray<readonly [number, readonly RetrievedEvidence[]]>,
    options: { topK?: number; now?: Date | null } = {},
  ): Promise<RerankExecutionResult> {
    const topK = options.topK ?? 6;
    let degraded = false;
    let degradedReason: string | null = null;

    // Step 0: Weighted RRF Fusion
    const fused = rrfFuse(channels, { rrfK: this.rrfK });
    if (fused.length === 0) {
      return { items: [], degraded: false, degraded_reason: null };
    }

    // Step ①: Optional Pre-Rerank Content Deduplication to trim duplicate compute before Cross-Encoder
    const candidatePoolSize =
      this.rerankCandidatePool !== null ? this.rerankCandidatePool : Math.max(topK * 3, 18);
    const candidates = this.enablePreDedup
      ? deduplicateCandidates(fused, {
          similarityThreshold: this.preDedupThreshold,
          maxCandidates: candidatePoolSize,
        })
      : fused.slice(0, candidatePoolSize);

    // Step ②: Cross-Encoder / Late-Interaction Reranking with timeout + circuit-breaker RRF fallback
    const nowMono = performance.now();
    let reranked: RetrievedEvidence[];

    if (nowMono < this.circuitOpenUntil) {
      degraded = true;
      degradedReason = "rerank_circuit_open";
      reranked = SixStepRerankPipeline.tagDegraded(candidates, degradedReason);
    } else {
      try {
        reranked = await withTimeout(
          this.reranker.rerank(query, candidates, { topK: candidates.length }),
          this.rerankTimeoutMs,
        );
        this.consecutiveFailures = 0;
        this.circuitOpenUntil = 0.0;
      } catch (err) {
        this.consecutiveFailures += 1;
        if (this.consecutiveFailures >= this.circuitFailureThreshold) {
          this.circuitOpenUntil = performance.now() + this.circuitRecoveryMs;
        }
        degraded = true;
        const errName = err instanceof Error ? err.name || err.constructor.name : "Error";
        degradedReason = `rerank_fallback:${errName}`;
        reranked = SixStepRerankPipeline.tagDegraded(candidates, degradedReason);
      }
    }

    // Step ③: Recency Decay STRICTLY BEFORE Top-K Cut
    const decayed = this.enableRecencyDecay
      ? applyRecencyDecay(reranked, {
          halfLifeDays: this.halfLife,
          minFloor: this.recencyMinFloor,
          now: options.now ?? null,
        })
      : [...reranked];

    // Absolute Score Floor Gate (NaN-safe pre_boost_score + degraded raw-signal check)
    const aboveFloor = decayed.filter(
      (e) => SixStepRerankPipeline.effectiveFloorScore(e) >= this.scoreFloor,
    );
    if (aboveFloor.length === 0) {
      return { items: [], degraded, degraded_reason: degradedReason };
    }

    // Step ④: Refinement Mode — MMR diversity vs RSE contiguous long-segment stitching
    const refined =
      this.refinementMode === "rse"
        ? extractRelevantSegments(aboveFloor, {
            topK,
            irrelevantChunkPenalty: this.rsePenalty,
            maxGapLines: this.rseMaxGapLines,
          })
        : mmrSelect(aboveFloor, {
            topK,
            lambdaMult: this.mmrLambda,
            maxChunksPerDoc: this.maxChunksPerDoc,
          });

    // Step ⑤: On-Demand Citation-Safe Extractive Contextual Compression
    const purified = this.enableCompression
      ? compressEvidenceContext(query, refined, {
          triggerTokens: this.compressionTriggerTokens,
          targetRatio: this.compressionRatio,
        })
      : refined;

    // Step ⑥: LongContextReorder (zero-compute anti-Lost-in-the-Middle)
    const finalItems = this.enableLcr ? longContextReorder(purified) : purified;
    return {
      items: finalItems,
      degraded,
      degraded_reason: degradedReason,
    };
  }

  public async execute(
    query: string,
    channels: ReadonlyArray<readonly [number, readonly RetrievedEvidence[]]>,
    options: { topK?: number; now?: Date | null } = {},
  ): Promise<RetrievedEvidence[]> {
    const res = await this.executeWithMeta(query, channels, options);
    this._lastDegraded = res.degraded;
    this._lastDegradedReason = res.degraded_reason;
    return res.items;
  }
}
