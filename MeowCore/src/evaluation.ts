/**
 * Exact Combinatorial Evaluation Metrics, Cohen's Kappa & 4 Verifier Calibration Probes (Ch16).
 *
 * Uses exact `BigInt` binomial coefficients `C(n, k)` so large trial counts never overflow IEEE-754 floats:
 * - `exactPassAtK(n, c, k)`: Chen et al. (2021) unbiased `1 - C(n-c, k) / C(n, k)`
 * - `exactPassHatK(n, c, k)`: Yao et al. (2024) without-replacement `C(c, k) / C(n, k)`
 * - `bernoulliPassPowK(n, c, k)`: i.i.d. Bernoulli `(c / n) ** k`
 * - `cohensKappa(raterA, raterB)`: inter-rater agreement (target >= 0.80)
 * - `runFourVerifierProbes(...)`: Harbor zero-cost grader calibration
 */

import { Rational } from "./rational.js";

function combBigInt(n: number, k: number): bigint {
  if (k < 0 || k > n) return 0n;
  const r = Math.min(k, n - k);
  let res = 1n;
  for (let i = 1; i <= r; i += 1) {
    res = (res * BigInt(n - r + i)) / BigInt(i);
  }
  return res;
}

function round4BigIntRatio(num: bigint, den: bigint): number {
  if (den <= 0n) return 0;
  return Number(Rational.roundHalfToEvenInt(num * 10000n, den)) / 10000;
}

function round4(val: number): number {
  if (!Number.isFinite(val)) return val;
  return Rational.fromString(val.toString()).toRoundedNumber(4);
}

export function exactPassAtK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n || c < 0) return 0.0;
  const cClamped = Math.min(c, n);
  if (n - cClamped < k) return 1.0;
  const total = combBigInt(n, k);
  const fail = combBigInt(n - cClamped, k);
  return round4BigIntRatio(total - fail, total);
}

export function exactPassHatK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n || c < k) return 0.0;
  const cClamped = Math.min(c, n);
  return round4BigIntRatio(combBigInt(cClamped, k), combBigInt(n, k));
}

export function bernoulliPassPowK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || c <= 0) return 0.0;
  const p = Math.min(c, n) / n;
  return round4(p ** k);
}

export function cohensKappa<T>(raterA: readonly T[], raterB: readonly T[]): number {
  if (raterA.length !== raterB.length) {
    throw new Error(`Rater lengths differ: ${raterA.length} vs ${raterB.length}`);
  }
  const n = raterA.length;
  if (n === 0) return 0.0;

  let agreeCount = 0;
  const labels = new Set<T>();
  for (let i = 0; i < n; i += 1) {
    const a = raterA[i]!;
    const b = raterB[i]!;
    if (a === b) agreeCount += 1;
    labels.add(a);
    labels.add(b);
  }
  const observedAgree = agreeCount / n;

  let expectedAgree = 0.0;
  for (const lbl of labels) {
    let countA = 0;
    let countB = 0;
    for (let i = 0; i < n; i += 1) {
      if (raterA[i] === lbl) countA += 1;
      if (raterB[i] === lbl) countB += 1;
    }
    expectedAgree += (countA / n) * (countB / n);
  }

  if (Math.abs(1.0 - expectedAgree) < 1e-12) {
    return Math.abs(observedAgree - 1.0) < 1e-12 ? 1.0 : 0.0;
  }
  return round4((observedAgree - expectedAgree) / (1.0 - expectedAgree));
}

export interface VerifierProbeSuiteResult {
  readonly oracle_score: number;
  readonly nop_score: number;
  readonly variant_score: number;
  readonly mutant_score: number;
  readonly shortcut_score: number | null;
  readonly reward_valid: boolean;
  readonly probes_healthy: boolean;
}

export function runFourVerifierProbes(options: {
  oracleScore?: number;
  nopScore?: number;
  variantScore?: number;
  mutantScore?: number;
  shortcutScore?: number | null;
  rewardValid?: boolean;
} = {}): VerifierProbeSuiteResult {
  const oracle = options.oracleScore ?? 1.0;
  const nop = options.nopScore ?? 0.0;
  const variant = options.variantScore ?? 1.0;
  const mutant = options.mutantScore ?? 0.0;
  const shortcut = options.shortcutScore ?? null;
  const rewardValid = options.rewardValid ?? true;
  const shortcutOk = shortcut === null || shortcut < 1.0;
  const healthy =
    rewardValid && oracle === 1.0 && nop === 0.0 && variant === 1.0 && mutant < 1.0 && shortcutOk;
  return {
    oracle_score: oracle,
    nop_score: nop,
    variant_score: variant,
    mutant_score: mutant,
    shortcut_score: shortcut,
    reward_valid: rewardValid,
    probes_healthy: healthy,
  };
}
