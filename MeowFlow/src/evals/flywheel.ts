/**
 * Anti-cheating Evaluation Flywheel: pass^k, 6 Trajectory Metrics, Verifier 4 Probes, Debiased Judge & Macro Evals.
 */

import {
  exactPassAtK as corePassAtK,
  runFourVerifierProbes as coreRunFourVerifierProbes,
} from "@meowai/core";

export function passAtK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n) {
    throw new Error(`Invalid pass@k arguments: n=${n}, c=${c}, k=${k}`);
  }
  return corePassAtK(n, c, k);
}

export function passPowK(successRate: number, k: number): number {
  if (!(successRate >= 0.0 && successRate <= 1.0) || k < 1) {
    throw new Error(`Invalid pass^k arguments: p=${successRate}, k=${k}`);
  }
  return successRate ** k;
}

export interface TrajectoryScores {
  readonly exact_match: number;
  readonly in_order_match: number;
  readonly any_order_match: number;
  readonly precision: number;
  readonly recall: number;
  readonly tool_call_f1: number;
}

export function computeTrajectoryMetrics(options: {
  predictedTools: readonly string[];
  expectedTools: readonly string[];
}): TrajectoryScores {
  const pred = [...options.predictedTools];
  const exp = [...options.expectedTools];
  const exact =
    pred.length === exp.length && pred.every((v, idx) => v === exp[idx]) ? 1.0 : 0.0;

  let expIdx = 0;
  for (const t of pred) {
    if (expIdx < exp.length && t === exp[expIdx]) {
      expIdx += 1;
    }
  }
  const inOrder = expIdx === exp.length ? 1.0 : 0.0;

  const predSet = new Set(pred);
  const expSet = new Set(exp);
  let anyOrderBool = true;
  for (const item of expSet) {
    if (!predSet.has(item)) {
      anyOrderBool = false;
      break;
    }
  }
  const anyOrder = anyOrderBool ? 1.0 : 0.0;

  let inter = 0;
  for (const item of predSet) {
    if (expSet.has(item)) inter += 1;
  }
  const precision =
    predSet.size > 0 ? inter / predSet.size : expSet.size === 0 ? 1.0 : 0.0;
  const recall = expSet.size > 0 ? inter / expSet.size : 1.0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0.0;

  return Object.freeze({
    exact_match: exact,
    in_order_match: inOrder,
    any_order_match: anyOrder,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    tool_call_f1: Number(f1.toFixed(4)),
  });
}

export interface VerifierProbeReport {
  readonly oracle_score: number;
  readonly nop_score: number;
  readonly variant_score: number;
  readonly mutant_score: number;
  readonly shortcut_score: number;
  readonly reward_valid: boolean;
  readonly all_passed: boolean;
}

export function runVerifierFourProbes<T>(options: {
  graderFn: (submission: T) => number;
  oracleSubmission: T;
  nopSubmission: T;
  variantSubmission: T;
  mutantSubmission: T;
  shortcutSubmission: T;
  infraHealthy?: boolean;
}): VerifierProbeReport {
  if (options.infraHealthy === false) {
    return Object.freeze({
      oracle_score: 0.0,
      nop_score: 0.0,
      variant_score: 0.0,
      mutant_score: 0.0,
      shortcut_score: 0.0,
      reward_valid: false,
      all_passed: false,
    });
  }
  const oracle = Number(options.graderFn(options.oracleSubmission));
  const nop = Number(options.graderFn(options.nopSubmission));
  const variant = Number(options.graderFn(options.variantSubmission));
  const mutant = Number(options.graderFn(options.mutantSubmission));
  const shortcut = Number(options.graderFn(options.shortcutSubmission));
  const coreSuite = coreRunFourVerifierProbes({
    oracleScore: oracle,
    nopScore: nop,
    variantScore: variant,
    mutantScore: mutant,
    shortcutScore: shortcut,
    rewardValid: true,
  });

  return Object.freeze({
    oracle_score: oracle,
    nop_score: nop,
    variant_score: variant,
    mutant_score: mutant,
    shortcut_score: shortcut,
    reward_valid: coreSuite.reward_valid,
    all_passed: coreSuite.probes_healthy,
  });
}

export type DiscreteScale = 0 | 2 | 4;
export type PerspectiveJudgeFn = (a: string, b: string) => DiscreteScale;

export class DualPerspectiveJudge {
  private readonly judgeFn: PerspectiveJudgeFn;

  public constructor(options: { judgeFn: PerspectiveJudgeFn }) {
    this.judgeFn = options.judgeFn;
  }

  public scorePair(options: { candidate: string; reference: string }): number {
    const s1 = this.judgeFn(options.candidate, options.reference) / 4.0;
    const s2 = this.judgeFn(options.reference, options.candidate) / 4.0;
    return Number(((s1 + s2) / 2.0).toFixed(4));
  }
}

export function cohensKappa(
  raterA: readonly number[],
  raterB: readonly number[],
): number {
  if (raterA.length !== raterB.length || raterA.length === 0) {
    throw new Error("Rater label lists must be non-empty and equal length");
  }
  const n = raterA.length;
  let agree = 0;
  for (let i = 0; i < n; i += 1) {
    if (raterA[i] === raterB[i]) agree += 1;
  }
  const po = agree / n;
  const labels = new Set([...raterA, ...raterB]);
  let pe = 0;
  for (const lbl of labels) {
    const countA = raterA.filter((a) => a === lbl).length;
    const countB = raterB.filter((b) => b === lbl).length;
    pe += (countA / n) * (countB / n);
  }
  if (pe >= 1.0) return 1.0;
  return Number(((po - pe) / (1.0 - pe)).toFixed(4));
}

export interface EvalRowResult {
  readonly row_id: string;
  readonly score: number;
  readonly passed: boolean;
  readonly reward_valid: boolean;
}

class AsyncSemaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];

  public constructor(limit: number) {
    this.available = Math.max(1, limit);
  }

  public async acquire(): Promise<() => void> {
    if (this.available > 0) {
      this.available -= 1;
    } else {
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiters.shift();
      if (next) next();
      else this.available += 1;
    };
  }
}

export async function runBoundedEvalExperiment<T>(options: {
  rows: readonly (readonly [string, T])[];
  evaluator: (payload: T) => Promise<readonly [number, boolean]>;
  maxConcurrency?: number;
}): Promise<EvalRowResult[]> {
  const sem = new AsyncSemaphore(Math.max(1, options.maxConcurrency ?? 4));
  const tasks = options.rows.map(async ([rowId, payload]): Promise<EvalRowResult> => {
    const release = await sem.acquire();
    try {
      const [score, passed] = await options.evaluator(payload);
      return Object.freeze({
        row_id: rowId,
        score,
        passed,
        reward_valid: true,
      });
    } finally {
      release();
    }
  });
  return Promise.all(tasks);
}

export function computeSuspectScore(options: {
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

export interface HarnessGapReport {
  readonly l1_direct_score: number;
  readonly l2_loop_score: number;
  readonly l3_prod_harness_score: number;
  readonly harness_gap: number;
  readonly ratchet_decision: "KEEP" | "REVERT";
}

export function evaluateHarnessGapAndRatchet(options: {
  l1Score: number;
  l2Score: number;
  l3Score: number;
  baselineL3Score: number;
  maxAllowedRegression?: number;
}): HarnessGapReport {
  for (const s of [options.l1Score, options.l2Score, options.l3Score]) {
    if (s < 0.0 || s > 1.0) {
      throw new Error(`Harness score out of [0, 1] bounds: ${s}`);
    }
  }
  const maxReg = options.maxAllowedRegression ?? 0.0;
  const gap = Number((options.l1Score - options.l3Score).toFixed(4));
  const decision: "KEEP" | "REVERT" =
    options.l3Score >= options.baselineL3Score - maxReg ? "KEEP" : "REVERT";
  return Object.freeze({
    l1_direct_score: options.l1Score,
    l2_loop_score: options.l2Score,
    l3_prod_harness_score: options.l3Score,
    harness_gap: gap,
    ratchet_decision: decision,
  });
}
