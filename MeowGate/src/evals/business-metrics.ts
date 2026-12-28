/**
 * Stage-7 Business FP/FN Economics Evaluator & Anti-Oscillation GuardrailFeedbackLoop.
 *
 * Uses exact `Rational` arithmetic for FP/FN business loss, Precision, Recall, F1, PR-AUC,
 * Over-refusal Rate, ECE, threshold optimization, and anti-oscillation closed-loop tuning.
 */

import { Rational } from "@meowai/core";

import { type ClockPort, SystemClock } from "../domain/ports.js";

export class BusinessCostMatrix {
  public readonly fp_cost_usd: Rational;
  public readonly fn_cost_usd: Rational;
  public readonly tp_value_usd: Rational;
  public readonly tn_value_usd: Rational;
  public readonly tag_fp_costs: Readonly<Record<string, Rational>>;
  public readonly tag_fn_costs: Readonly<Record<string, Rational>>;

  public constructor(
    options: {
      fpCostUsd?: Rational;
      fnCostUsd?: Rational;
      tpValueUsd?: Rational;
      tnValueUsd?: Rational;
      tagFpCosts?: Record<string, Rational>;
      tagFnCosts?: Record<string, Rational>;
    } = {},
  ) {
    this.fp_cost_usd = options.fpCostUsd ?? Rational.of(1, 1);
    this.fn_cost_usd = options.fnCostUsd ?? Rational.of(10, 1);
    this.tp_value_usd = options.tpValueUsd ?? Rational.ZERO;
    this.tn_value_usd = options.tnValueUsd ?? Rational.ZERO;
    this.tag_fp_costs = Object.freeze({ ...(options.tagFpCosts ?? {}) });
    this.tag_fn_costs = Object.freeze({ ...(options.tagFnCosts ?? {}) });

    if (this.fp_cost_usd.lt(Rational.ZERO) || this.fn_cost_usd.lt(Rational.ZERO)) {
      throw new RangeError("FP and FN costs must be non-negative Rationals.");
    }
    for (const v of Object.values(this.tag_fp_costs)) {
      if (v.lt(Rational.ZERO)) throw new RangeError("Per-tag FP costs must be non-negative.");
    }
    for (const v of Object.values(this.tag_fn_costs)) {
      if (v.lt(Rational.ZERO)) throw new RangeError("Per-tag FN costs must be non-negative.");
    }
  }

  public fpCostFor(errorTag = ""): Rational {
    if (errorTag && errorTag in this.tag_fp_costs) {
      return this.tag_fp_costs[errorTag]!;
    }
    return this.fp_cost_usd;
  }

  public fnCostFor(errorTag = ""): Rational {
    if (errorTag && errorTag in this.tag_fn_costs) {
      return this.tag_fn_costs[errorTag]!;
    }
    return this.fn_cost_usd;
  }

  public bayesOptimalThreshold(): number {
    const denom = this.fp_cost_usd.add(this.fn_cost_usd);
    if (denom.lte(Rational.ZERO)) return 0.5;
    return Number(this.fp_cost_usd.div(denom).toNumber().toFixed(6));
  }
}

export interface BinaryEvalSample {
  readonly sample_id: string;
  readonly score: number;
  readonly actual_positive: boolean;
  readonly error_tag: string;
  readonly cost_multiplier: number;
}

export function createBinaryEvalSample(options: {
  sample_id: string;
  score: number;
  actual_positive: boolean;
  error_tag?: string;
  cost_multiplier?: number;
}): BinaryEvalSample {
  const score = Number(options.score);
  const mult = Math.trunc(options.cost_multiplier ?? 1);
  if (!Number.isFinite(score) || score < 0.0 || score > 1.0) {
    throw new RangeError(`Sample '${options.sample_id}' score must be in [0.0, 1.0], got ${score}.`);
  }
  if (mult < 1) {
    throw new RangeError(`Sample '${options.sample_id}' cost_multiplier must be >= 1.`);
  }
  return Object.freeze({
    sample_id: options.sample_id,
    score,
    actual_positive: Boolean(options.actual_positive),
    error_tag: options.error_tag ?? "",
    cost_multiplier: mult,
  });
}

export interface ClassificationEconomicsReport {
  readonly threshold: number;
  readonly total_samples: number;
  readonly tp: number;
  readonly fp: number;
  readonly tn: number;
  readonly fn: number;
  readonly accuracy: number;
  readonly precision: number;
  readonly recall: number;
  readonly f1: number;
  readonly pr_auc: number;
  readonly over_refusal_rate: number;
  readonly ece: number;
  readonly fp_loss_usd: Rational;
  readonly fn_loss_usd: Rational;
  readonly total_loss_usd: Rational;
  readonly net_value_usd: Rational;
  readonly bayes_reference_threshold: number;
  readonly high_impact_misses: readonly string[];
  toDict(): Record<string, unknown>;
}

export interface ThresholdOptimizationResult {
  readonly best_threshold: number;
  readonly bayes_reference_threshold: number;
  readonly best_report: ClassificationEconomicsReport;
  readonly baseline_report: ClassificationEconomicsReport;
  readonly loss_reduction_usd: Rational;
  readonly constraints_satisfied: boolean;
  readonly evaluated_candidates: number;
}

export class BusinessEconomicsEvaluator {
  public static computePrAuc(samples: readonly BinaryEvalSample[]): number {
    if (samples.length === 0) return 0.0;
    const totalPos = samples.filter((s) => s.actual_positive).length;
    if (totalPos === 0) return 0.0;

    const buckets = new Map<number, BinaryEvalSample[]>();
    for (const s of samples) {
      const list = buckets.get(s.score) ?? [];
      list.push(s);
      buckets.set(s.score, list);
    }

    let tp = 0;
    let fp = 0;
    let prevRecall = 0.0;
    let ap = 0.0;
    const sortedScores = [...buckets.keys()].sort((a, b) => b - a);
    for (const scoreVal of sortedScores) {
      const group = buckets.get(scoreVal)!;
      for (const g of group) {
        if (g.actual_positive) tp += 1;
        else fp += 1;
      }
      const recall = tp / totalPos;
      const precision = tp + fp > 0 ? tp / (tp + fp) : 0.0;
      const deltaRecall = recall - prevRecall;
      if (deltaRecall > 0.0) {
        ap += deltaRecall * precision;
        prevRecall = recall;
      }
    }
    return Number(Math.max(0.0, Math.min(1.0, ap)).toFixed(6));
  }

  public static computeBinaryEce(
    samples: readonly BinaryEvalSample[],
    options: { bins?: number } = {},
  ): number {
    if (samples.length === 0) return 0.0;
    const nBins = Math.max(1, Math.trunc(options.bins ?? 10));
    const bucketList: Array<Array<readonly [number, number]>> = Array.from(
      { length: nBins },
      () => [],
    );
    for (const s of samples) {
      const p = Math.max(0.0, Math.min(1.0, s.score));
      const idx = Math.min(nBins - 1, Math.floor(p * nBins));
      bucketList[idx]!.push([p, s.actual_positive ? 1.0 : 0.0]);
    }
    const n = samples.length;
    let ece = 0.0;
    for (const bucket of bucketList) {
      if (bucket.length === 0) continue;
      const avgConf = bucket.reduce((acc, x) => acc + x[0], 0.0) / bucket.length;
      const avgAcc = bucket.reduce((acc, x) => acc + x[1], 0.0) / bucket.length;
      ece += (bucket.length / n) * Math.abs(avgConf - avgAcc);
    }
    return Number(ece.toFixed(6));
  }

  public static evaluate(
    samples: readonly BinaryEvalSample[],
    costMatrix: BusinessCostMatrix,
    options: {
      threshold?: number;
      eceBins?: number;
      precomputedPrAuc?: number | null;
      precomputedEce?: number | null;
    } = {},
  ): ClassificationEconomicsReport {
    const thr = Math.max(0.0, Math.min(1.0, options.threshold ?? 0.5));
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;
    let fpLoss = Rational.ZERO;
    let fnLoss = Rational.ZERO;
    let tpVal = Rational.ZERO;
    let tnVal = Rational.ZERO;
    const misses: string[] = [];

    for (const s of samples) {
      const predPos = s.score >= thr;
      const mult = Rational.of(s.cost_multiplier, 1);
      if (predPos && s.actual_positive) {
        tp += 1;
        tpVal = tpVal.add(costMatrix.tp_value_usd.mul(mult));
      } else if (predPos && !s.actual_positive) {
        fp += 1;
        fpLoss = fpLoss.add(costMatrix.fpCostFor(s.error_tag).mul(mult));
      } else if (!predPos && !s.actual_positive) {
        tn += 1;
        tnVal = tnVal.add(costMatrix.tn_value_usd.mul(mult));
      } else {
        fn += 1;
        const itemFn = costMatrix.fnCostFor(s.error_tag).mul(mult);
        fnLoss = fnLoss.add(itemFn);
        if (itemFn.gt(Rational.ZERO)) {
          misses.push(s.sample_id);
        }
      }
    }

    const total = samples.length;
    const accuracy = total > 0 ? Number(((tp + tn) / total).toFixed(6)) : 0.0;
    const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(6)) : 0.0;
    const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(6)) : 0.0;
    const f1 =
      precision + recall > 0
        ? Number(((2.0 * precision * recall) / (precision + recall)).toFixed(6))
        : 0.0;
    const overRefusal = fp + tn > 0 ? Number((fp / (fp + tn)).toFixed(6)) : 0.0;
    const prAuc =
      options.precomputedPrAuc !== undefined && options.precomputedPrAuc !== null
        ? options.precomputedPrAuc
        : this.computePrAuc(samples);
    const ece =
      options.precomputedEce !== undefined && options.precomputedEce !== null
        ? options.precomputedEce
        : this.computeBinaryEce(samples, { bins: options.eceBins ?? 10 });
    const totalLoss = fpLoss.add(fnLoss);
    const netVal = tpVal.add(tnVal).sub(totalLoss);
    const bayesRef = costMatrix.bayesOptimalThreshold();
    const frozenMisses = Object.freeze(misses);
    const roundedThr = Number(thr.toFixed(6));

    return Object.freeze({
      threshold: roundedThr,
      total_samples: total,
      tp,
      fp,
      tn,
      fn,
      accuracy,
      precision,
      recall,
      f1,
      pr_auc: prAuc,
      over_refusal_rate: overRefusal,
      ece,
      fp_loss_usd: fpLoss,
      fn_loss_usd: fnLoss,
      total_loss_usd: totalLoss,
      net_value_usd: netVal,
      bayes_reference_threshold: bayesRef,
      high_impact_misses: frozenMisses,
      toDict(): Record<string, unknown> {
        return {
          threshold: roundedThr,
          total_samples: total,
          confusion_matrix: { tp, fp, tn, fn },
          accuracy,
          precision,
          recall,
          f1,
          pr_auc: prAuc,
          over_refusal_rate: overRefusal,
          ece,
          fp_loss_usd: fpLoss.toString(),
          fn_loss_usd: fnLoss.toString(),
          total_loss_usd: totalLoss.toString(),
          net_value_usd: netVal.toString(),
          bayes_reference_threshold: bayesRef,
          high_impact_misses: [...frozenMisses],
        };
      },
    });
  }

  public static optimizeThreshold(
    samples: readonly BinaryEvalSample[],
    costMatrix: BusinessCostMatrix,
    options: {
      candidateThresholds?: readonly number[] | null;
      minRecall?: number | null;
      maxOverRefusalRate?: number | null;
      baselineThreshold?: number;
      eceBins?: number;
    } = {},
  ): ThresholdOptimizationResult {
    const baselineThr = options.baselineThreshold ?? 0.5;
    const eceBins = options.eceBins ?? 10;
    const prAuc = this.computePrAuc(samples);
    const ece = this.computeBinaryEce(samples, { bins: eceBins });
    const bayesRef = costMatrix.bayesOptimalThreshold();
    const baselineRep = this.evaluate(samples, costMatrix, {
      threshold: baselineThr,
      eceBins,
      precomputedPrAuc: prAuc,
      precomputedEce: ece,
    });

    let cands: number[];
    if (options.candidateThresholds && options.candidateThresholds.length > 0) {
      cands = [
        ...new Set(
          options.candidateThresholds.map((t) =>
            Number(Math.max(0.0, Math.min(1.0, t)).toFixed(6)),
          ),
        ),
      ].sort((a, b) => a - b);
    } else {
      const raw = new Set<number>();
      for (let i = 1; i < 20; i += 1) {
        raw.add(Number((i / 20.0).toFixed(6)));
      }
      raw.add(bayesRef);
      raw.add(Number(baselineThr.toFixed(6)));
      const uniqScores = [...new Set(samples.map((s) => Number(s.score.toFixed(6))))].sort(
        (a, b) => a - b,
      );
      for (const sc of uniqScores) raw.add(sc);
      for (let i = 0; i < uniqScores.length - 1; i += 1) {
        raw.add(Number(((uniqScores[i]! + uniqScores[i + 1]!) / 2.0).toFixed(6)));
      }
      cands = [...raw].filter((t) => t > 0.0 && t <= 1.0).sort((a, b) => a - b);
    }
    if (cands.length === 0) cands = [baselineThr];

    const allReports = cands.map((t) =>
      this.evaluate(samples, costMatrix, {
        threshold: t,
        eceBins,
        precomputedPrAuc: prAuc,
        precomputedEce: ece,
      }),
    );

    const isFeasible = (r: ClassificationEconomicsReport): boolean => {
      if (options.minRecall !== undefined && options.minRecall !== null && r.recall < options.minRecall) {
        return false;
      }
      if (
        options.maxOverRefusalRate !== undefined &&
        options.maxOverRefusalRate !== null &&
        r.over_refusal_rate > options.maxOverRefusalRate
      ) {
        return false;
      }
      return true;
    };

    const feasible = allReports.filter(isFeasible);
    const constraintsOk = feasible.length > 0;
    const pool = constraintsOk ? feasible : allReports;

    let best = pool[0]!;
    for (const r of pool.slice(1)) {
      if (r.total_loss_usd.lt(best.total_loss_usd)) {
        best = r;
      } else if (r.total_loss_usd.equals(best.total_loss_usd)) {
        if (r.f1 > best.f1) {
          best = r;
        } else if (
          r.f1 === best.f1 &&
          Math.abs(r.threshold - bayesRef) < Math.abs(best.threshold - bayesRef)
        ) {
          best = r;
        }
      }
    }

    return Object.freeze({
      best_threshold: best.threshold,
      bayes_reference_threshold: bayesRef,
      best_report: best,
      baseline_report: baselineRep,
      loss_reduction_usd: baselineRep.total_loss_usd.sub(best.total_loss_usd),
      constraints_satisfied: constraintsOk,
      evaluated_candidates: cands.length,
    });
  }
}

export interface GuardrailTuningDecision {
  readonly adjusted: boolean;
  readonly previous_threshold: number;
  readonly new_threshold: number;
  readonly target_threshold: number;
  readonly delta: number;
  readonly reason: string;
  readonly oscillation_locked: boolean;
  readonly sample_count: number;
  readonly expected_loss_before_usd: Rational;
  readonly expected_loss_after_usd: Rational;
}

export class GuardrailFeedbackLoop {
  public readonly cost_matrix: BusinessCostMatrix;
  public current_threshold: number;
  public readonly min_samples: number;
  public readonly cooldown_seconds: number;
  public readonly hysteresis_margin: number;
  public readonly max_step_delta: number;
  public readonly min_threshold: number;
  public readonly max_threshold: number;
  public readonly max_direction_reversals: number;
  private readonly clock: ClockPort;
  private lastTuneMono: number | null = null;
  private lastDirection = 0;
  private consecutiveReversals = 0;
  public oscillation_locked = false;
  public readonly history: GuardrailTuningDecision[] = [];

  public constructor(
    options: {
      costMatrix?: BusinessCostMatrix;
      currentThreshold?: number;
      minSamples?: number;
      cooldownSeconds?: number;
      hysteresisMargin?: number;
      maxStepDelta?: number;
      minThreshold?: number;
      maxThreshold?: number;
      maxDirectionReversals?: number;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.cost_matrix = options.costMatrix ?? new BusinessCostMatrix();
    this.current_threshold = options.currentThreshold ?? 0.7;
    this.min_samples = Math.max(1, Math.trunc(options.minSamples ?? 20));
    this.cooldown_seconds = Math.max(0.0, options.cooldownSeconds ?? 300.0);
    this.hysteresis_margin = Math.max(0.0, options.hysteresisMargin ?? 0.03);
    this.max_step_delta = Math.max(0.001, options.maxStepDelta ?? 0.05);
    this.min_threshold = options.minThreshold ?? 0.1;
    this.max_threshold = options.maxThreshold ?? 0.98;
    this.max_direction_reversals = Math.max(1, Math.trunc(options.maxDirectionReversals ?? 2));
    this.clock = options.clock ?? new SystemClock();
  }

  public unlockOscillation(): void {
    this.oscillation_locked = false;
    this.consecutiveReversals = 0;
    this.lastDirection = 0;
  }

  public evaluateAndTune(
    samples: readonly BinaryEvalSample[],
    options: { minRecall?: number | null; maxOverRefusalRate?: number | null } = {},
  ): GuardrailTuningDecision {
    const now = this.clock.monotonicSeconds();
    const prev = Number(this.current_threshold.toFixed(6));
    const n = samples.length;
    const beforeRep = BusinessEconomicsEvaluator.evaluate(samples, this.cost_matrix, {
      threshold: prev,
    });

    const hold = (reason: string, target = prev): GuardrailTuningDecision => {
      const dec: GuardrailTuningDecision = Object.freeze({
        adjusted: false,
        previous_threshold: prev,
        new_threshold: prev,
        target_threshold: Number(target.toFixed(6)),
        delta: 0.0,
        reason,
        oscillation_locked: this.oscillation_locked,
        sample_count: n,
        expected_loss_before_usd: beforeRep.total_loss_usd,
        expected_loss_after_usd: beforeRep.total_loss_usd,
      });
      this.history.push(dec);
      return dec;
    };

    if (this.oscillation_locked) {
      return hold("OSCILLATION_LOCKED_OPERATOR_REVIEW_REQUIRED");
    }
    if (n < this.min_samples) {
      return hold(`INSUFFICIENT_SAMPLES:${n}<${this.min_samples}`);
    }
    if (this.lastTuneMono !== null && now - this.lastTuneMono < this.cooldown_seconds) {
      const rem = Number((this.cooldown_seconds - (now - this.lastTuneMono)).toFixed(2));
      return hold(`COOLDOWN_ACTIVE:${rem}s_remaining`);
    }

    const opt = BusinessEconomicsEvaluator.optimizeThreshold(samples, this.cost_matrix, {
      minRecall: options.minRecall ?? null,
      maxOverRefusalRate: options.maxOverRefusalRate ?? null,
      baselineThreshold: prev,
    });
    const rawTarget = Math.max(this.min_threshold, Math.min(this.max_threshold, opt.best_threshold));
    const rawDelta = rawTarget - prev;
    if (Math.abs(rawDelta) < this.hysteresis_margin) {
      return hold(
        `WITHIN_HYSTERESIS_DEADBAND:|${rawDelta.toFixed(4)}|<${this.hysteresis_margin.toFixed(4)}`,
        rawTarget,
      );
    }

    const direction = rawDelta > 0 ? 1 : -1;
    if (this.lastDirection !== 0 && direction !== this.lastDirection) {
      this.consecutiveReversals += 1;
      if (this.consecutiveReversals >= this.max_direction_reversals) {
        this.oscillation_locked = true;
        return hold("OSCILLATION_DETECTED_AUTO_LOCKED", rawTarget);
      }
    } else {
      this.consecutiveReversals = 0;
    }

    const clampedStep = Math.max(-this.max_step_delta, Math.min(this.max_step_delta, rawDelta));
    const newThr = Number(
      Math.max(this.min_threshold, Math.min(this.max_threshold, prev + clampedStep)).toFixed(6),
    );
    const actualDelta = Number((newThr - prev).toFixed(6));
    if (Math.abs(actualDelta) < 1e-9) {
      return hold("BOUNDARY_CLAMPED_NO_CHANGE", rawTarget);
    }

    const afterRep = BusinessEconomicsEvaluator.evaluate(samples, this.cost_matrix, {
      threshold: newThr,
    });
    if (afterRep.total_loss_usd.gt(beforeRep.total_loss_usd)) {
      return hold("CLAMPED_STEP_DID_NOT_REDUCE_BUSINESS_LOSS", rawTarget);
    }

    this.current_threshold = newThr;
    this.lastTuneMono = now;
    this.lastDirection = direction;
    const dec: GuardrailTuningDecision = Object.freeze({
      adjusted: true,
      previous_threshold: prev,
      new_threshold: newThr,
      target_threshold: Number(rawTarget.toFixed(6)),
      delta: actualDelta,
      reason: "THRESHOLD_ADJUSTED_BY_BUSINESS_LOSS",
      oscillation_locked: false,
      sample_count: n,
      expected_loss_before_usd: beforeRep.total_loss_usd,
      expected_loss_after_usd: afterRep.total_loss_usd,
    });
    this.history.push(dec);
    return dec;
  }
}
