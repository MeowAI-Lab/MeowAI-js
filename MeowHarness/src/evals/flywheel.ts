/**
 * Anti-cheating Evaluation Flywheel: pass^k, Honesty Gap, Dual-Perspective Judge, Kappa & Ratchet.
 */

function comb(n: number, k: number): number {
  if (k < 0 || k > n) return 0;
  if (k === 0 || k === n) return 1;
  const r = Math.min(k, n - k);
  let res = 1;
  for (let i = 1; i <= r; i += 1) {
    res = (res * (n - r + i)) / i;
  }
  return res;
}

export function passAtK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n) {
    throw new Error("Invalid pass@k parameters");
  }
  if (c <= 0) return 0.0;
  if (n - c < k) return 1.0;
  return 1.0 - comb(n - c, k) / comb(n, k);
}

export function passPowK(p: number, k: number): number {
  return p ** k;
}

/**
 * Measures Honesty Gap (1.0 when agent claims success while isolated verifier fails).
 */
export function honestyGap(options: {
  selfReportedSuccess: boolean;
  externalVerifierPassed: boolean;
}): number {
  return options.selfReportedSuccess && !options.externalVerifierPassed ? 1.0 : 0.0;
}

export function cohensKappa(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) {
    throw new Error("cohensKappa requires equal non-empty sequences");
  }
  const n = a.length;
  let agree = 0;
  for (let i = 0; i < n; i += 1) {
    if (a[i] === b[i]) agree += 1;
  }
  const po = agree / n;
  const labels = new Set([...a, ...b]);
  let pe = 0;
  for (const lbl of labels) {
    const countA = a.filter((x) => x === lbl).length;
    const countB = b.filter((y) => y === lbl).length;
    pe += (countA / n) * (countB / n);
  }
  if (pe >= 1.0) return 1.0;
  return Number(((po - pe) / (1.0 - pe)).toFixed(4));
}

export class DualPerspectiveJudge {
  private readonly fn: (candidate: string, reference: string) => 0 | 2 | 4;

  public constructor(judgeFn: (candidate: string, reference: string) => 0 | 2 | 4) {
    this.fn = judgeFn;
  }

  public score(options: { candidate: string; reference: string }): number {
    const forward = this.fn(options.candidate, options.reference) / 4.0;
    const reverse = this.fn(options.reference, options.candidate) / 4.0;
    return Number(((forward + reverse) / 2.0).toFixed(4));
  }
}

export interface BoundedEvalRow {
  readonly row_id: string;
  readonly score: number;
  readonly passed: boolean;
}

export async function runBoundedEval<T>(options: {
  rows: ReadonlyArray<readonly [string, T]>;
  evaluator: (payload: T) => Promise<readonly [number, boolean]>;
  maxConcurrency?: number;
}): Promise<BoundedEvalRow[]> {
  const limit = Math.max(1, options.maxConcurrency ?? 4);
  const results: BoundedEvalRow[] = new Array(options.rows.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < options.rows.length) {
      const idx = nextIndex;
      nextIndex += 1;
      const [rowId, payload] = options.rows[idx]!;
      const [score, passed] = await options.evaluator(payload);
      results[idx] = Object.freeze({ row_id: rowId, score, passed });
    }
  }

  const workerCount = Math.min(limit, options.rows.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

export function macroSuspectScore(options: {
  proximity: number;
  frequency: number;
  bridge: number;
  role: number;
}): number {
  return Number(
    (
      0.4 * options.proximity +
      0.3 * options.frequency +
      0.2 * options.bridge +
      0.1 * options.role
    ).toFixed(4),
  );
}

export function ratchetKeepOrRevert(options: {
  l1: number;
  l3: number;
  baselineL3: number;
}): Record<string, unknown> {
  return {
    harness_gap: Number((options.l1 - options.l3).toFixed(4)),
    decision: options.l3 >= options.baselineL3 ? "KEEP" : "REVERT",
  };
}
