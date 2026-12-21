/**
 * 6-Step Deterministic Retrieval Rerank Pipeline (Ch 6 / Ch 22).
 *
 * Pipeline order (strictly enforced):
 * 1. Multi-channel candidate fusion via weighted RRF (k=60).
 * 2. Cross-encoder / reranker scoring with timeout + circuit-breaker graceful fallback to RRF.
 * 3. Recency Decay — applied STRICTLY BEFORE Top-K cut so newer policies beat stale ones.
 * 4. Score Floor Gate (including WeKnora `pre_boost_score` invariant).
 * 5. MMR diversity deduplication (prevents single section flooding Top-K).
 * 6. LongContextReorder — places highest-relevance chunks at start & end (anti-Lost-in-the-Middle).
 */

import { performance } from "node:perf_hooks";

import type { RetrievedEvidence } from "../domain/models.js";
import type { RerankerProvider } from "../domain/protocols.js";
import { tokenizeCjkAndWords } from "../gateway/mock-provider.js";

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
  const minFloor = options.minFloor ?? 0.7;
  const refTime = options.now ?? new Date();
  const decayed = items.map((ev) => {
    const ageDays = Math.max(0.0, (refTime.getTime() - ev.chunk.updated_at.getTime()) / 86_400_000);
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
  options: { topK: number; lambdaMult?: number },
): RetrievedEvidence[] {
  const topK = options.topK;
  const lambdaMult = options.lambdaMult ?? 0.75;
  if (items.length <= 1 || topK <= 0) {
    return items.slice(0, Math.max(0, topK));
  }

  const tokenSets = items.map((e) => new Set(tokenizeCjkAndWords(e.chunk.content)));
  const selectedIndices: number[] = [0];
  const remaining: number[] = [];
  for (let i = 1; i < items.length; i += 1) {
    remaining.push(i);
  }

  while (remaining.length > 0 && selectedIndices.length < topK) {
    let bestIdx = remaining[0]!;
    let bestMmr = -1e9;
    for (const idx of remaining) {
      const rel = items[idx]!.score;
      let maxSim = 0.0;
      const a = tokenSets[idx]!;
      for (const sel of selectedIndices) {
        const b = tokenSets[sel]!;
        let inter = 0;
        for (const t of a) {
          if (b.has(t)) inter += 1;
        }
        const union = a.size + b.size - inter;
        const sim = union > 0 ? inter / union : 0.0;
        if (sim > maxSim) {
          maxSim = sim;
        }
      }
      const mmr = lambdaMult * rel - (1.0 - lambdaMult) * maxSim;
      if (mmr > bestMmr) {
        bestMmr = mmr;
        bestIdx = idx;
      }
    }
    selectedIndices.push(bestIdx);
    const pos = remaining.indexOf(bestIdx);
    if (pos >= 0) {
      remaining.splice(pos, 1);
    }
  }

  return selectedIndices.map((i) => items[i]!);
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

export class SixStepRerankPipeline {
  private readonly reranker: RerankerProvider;
  private readonly rrfK: number;
  private readonly halfLife: number;
  private readonly mmrLambda: number;
  private readonly scoreFloor: number;
  private readonly enableLcr: boolean;
  private readonly rerankTimeoutMs: number;
  private readonly circuitFailureThreshold: number;
  private readonly circuitRecoveryMs: number;
  private consecutiveFailures = 0;
  private circuitOpenUntil = 0.0;
  private _lastDegraded = false;
  private _lastDegradedReason: string | null = null;

  public constructor(
    reranker: RerankerProvider,
    options: {
      rrfK?: number;
      recencyHalfLifeDays?: number;
      mmrLambda?: number;
      scoreFloor?: number;
      enableLongContextReorder?: boolean;
      rerankTimeoutSeconds?: number;
      circuitFailureThreshold?: number;
      circuitRecoverySeconds?: number;
    } = {},
  ) {
    this.reranker = reranker;
    this.rrfK = options.rrfK ?? 60;
    this.halfLife = options.recencyHalfLifeDays ?? 365.0;
    this.mmrLambda = options.mmrLambda ?? 0.75;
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

    // Step 1: Weighted RRF Fusion
    const fused = rrfFuse(channels, { rrfK: this.rrfK });
    if (fused.length === 0) {
      return { items: [], degraded: false, degraded_reason: null };
    }

    // Step 2: Cross-Encoder Reranking with timeout + circuit-breaker graceful fallback to RRF
    const candidatePoolSize = Math.max(topK * 3, 18);
    const candidates = fused.slice(0, candidatePoolSize);
    const nowMono = performance.now();
    let reranked: RetrievedEvidence[];

    if (nowMono < this.circuitOpenUntil) {
      degraded = true;
      degradedReason = "rerank_circuit_open";
      reranked = SixStepRerankPipeline.tagDegraded(candidates, degradedReason);
    } else {
      try {
        reranked = await withTimeout(
          this.reranker.rerank(query, candidates, { topK: candidatePoolSize }),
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

    // Step 3: Recency Decay BEFORE Top-K Cut
    const decayed = applyRecencyDecay(reranked, {
      halfLifeDays: this.halfLife,
      now: options.now ?? null,
    });

    // Step 6a: Score Floor Gate (WeKnora pre_boost_score invariant!)
    const aboveFloor = decayed.filter((e) => {
      const preBoostRaw = e.chunk.metadata["pre_boost_score"];
      const preBoost = preBoostRaw !== undefined ? Number(preBoostRaw) : e.score;
      return Math.min(e.score, preBoost) >= this.scoreFloor;
    });
    if (aboveFloor.length === 0) {
      return { items: [], degraded, degraded_reason: degradedReason };
    }

    // Step 4: MMR Diversity Selection down to topK
    const diverse = mmrSelect(aboveFloor, { topK, lambdaMult: this.mmrLambda });

    // Step 5: LongContextReorder (anti-Lost-in-the-Middle)
    const finalItems = this.enableLcr ? longContextReorder(diverse) : diverse;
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
