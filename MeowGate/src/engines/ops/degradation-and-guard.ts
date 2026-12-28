/**
 * Stage-8 Production Ops Controls:
 * 1. `GracefulDegradationController`: 4-tier ladder (`L0_FRONTIER -> L1_SMALL -> L2_CACHE_FAQ -> L3_STATIC_HUMAN`)
 * 2. `AutoencoderAnomalyDetector`: Feature-level reconstruction error anomaly interceptor
 * 3. `HeterogeneousShadowMonitor`: Parallel heterogeneous shadow model monitor w/ rule-engine circuit breaker
 * 4. `BatchDualGuard`: Default `dry_run=true` + explicit approval token safety lock
 */

import { DegradationLevel, timingSafeEqualStr } from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError } from "../../domain/errors.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import { inferModelFamily } from "../sidecar/cheap-judge.js";

const LADDER: readonly DegradationLevel[] = [
  DegradationLevel.L0_FRONTIER,
  DegradationLevel.L1_SMALL,
  DegradationLevel.L2_CACHE_FAQ,
  DegradationLevel.L3_STATIC_HUMAN,
];

export interface DegradationExecutionResult<T = unknown> {
  readonly level_used: DegradationLevel;
  readonly configured_level: DegradationLevel;
  readonly degraded: boolean;
  readonly attempted_levels: readonly DegradationLevel[];
  readonly payload: T;
  readonly fallback_reasons: readonly string[];
}

export class GracefulDegradationController {
  public readonly error_rate_threshold: number;
  public readonly p95_latency_ms_threshold: number;
  public readonly budget_pressure_threshold: number;
  public readonly recovery_cooldown_seconds: number;
  public readonly healthy_windows_to_recover: number;
  private readonly clock: ClockPort;
  public current_level: DegradationLevel = DegradationLevel.L0_FRONTIER;
  public manual_override: DegradationLevel | null = null;
  private lastTransitionMono = 0.0;
  private consecutiveHealthy = 0;
  public readonly transitions: Array<Record<string, unknown>> = [];

  public constructor(
    options: {
      errorRateThreshold?: number;
      p95LatencyMsThreshold?: number;
      budgetPressureThreshold?: number;
      recoveryCooldownSeconds?: number;
      healthyWindowsToRecover?: number;
      clock?: ClockPort | null;
      initialLevel?: DegradationLevel;
    } = {},
  ) {
    this.error_rate_threshold = options.errorRateThreshold ?? 0.05;
    this.p95_latency_ms_threshold = options.p95LatencyMsThreshold ?? 1500.0;
    this.budget_pressure_threshold = options.budgetPressureThreshold ?? 0.85;
    this.recovery_cooldown_seconds = Math.max(0.0, options.recoveryCooldownSeconds ?? 120.0);
    this.healthy_windows_to_recover = Math.max(1, Math.trunc(options.healthyWindowsToRecover ?? 3));
    this.clock = options.clock ?? new SystemClock();
    this.current_level = options.initialLevel ?? DegradationLevel.L0_FRONTIER;
  }

  public get effective_level(): DegradationLevel {
    return this.manual_override !== null ? this.manual_override : this.current_level;
  }

  public forceLevel(
    level: DegradationLevel | null,
    options: { reason?: string } = {},
  ): DegradationLevel {
    this.manual_override = level;
    const eff = this.effective_level;
    this.transitions.push({
      at_mono: Number(this.clock.monotonicSeconds().toFixed(3)),
      level: eff,
      manual: level !== null,
      reason: options.reason ?? "operator_override",
    });
    return eff;
  }

  public evaluateHealth(
    options: {
      errorRate?: number;
      p95LatencyMs?: number;
      budgetUtilization?: number;
      degradationAlerts?: readonly string[];
      severeOutage?: boolean;
    } = {},
  ): DegradationLevel {
    if (this.manual_override !== null) return this.manual_override;

    const now = this.clock.monotonicSeconds();
    const curIdx = LADDER.indexOf(this.current_level);
    const reasons: string[] = [];
    if (options.severeOutage) reasons.push("severe_outage");
    if ((options.errorRate ?? 0.0) >= this.error_rate_threshold) {
      reasons.push(
        `error_rate:${(options.errorRate ?? 0.0).toFixed(4)}>=${this.error_rate_threshold.toFixed(4)}`,
      );
    }
    if ((options.p95LatencyMs ?? 0.0) >= this.p95_latency_ms_threshold) {
      reasons.push(
        `p95_latency_ms:${(options.p95LatencyMs ?? 0.0).toFixed(1)}>=${this.p95_latency_ms_threshold.toFixed(1)}`,
      );
    }
    if ((options.budgetUtilization ?? 0.0) >= this.budget_pressure_threshold) {
      reasons.push(
        `budget_utilization:${(options.budgetUtilization ?? 0.0).toFixed(4)}>=${this.budget_pressure_threshold.toFixed(4)}`,
      );
    }
    if (options.degradationAlerts && options.degradationAlerts.length > 0) {
      reasons.push(`early_alerts:${options.degradationAlerts.length}`);
    }

    if (reasons.length > 0) {
      this.consecutiveHealthy = 0;
      const nextIdx = options.severeOutage
        ? LADDER.length - 1
        : Math.min(LADDER.length - 1, curIdx + 1);
      if (nextIdx !== curIdx) {
        const prev = this.current_level;
        this.current_level = LADDER[nextIdx]!;
        this.lastTransitionMono = now;
        this.transitions.push({
          at_mono: Number(now.toFixed(3)),
          from: prev,
          to: this.current_level,
          direction: "degrade",
          reasons,
        });
      }
      return this.current_level;
    }

    this.consecutiveHealthy += 1;
    if (
      curIdx > 0 &&
      this.consecutiveHealthy >= this.healthy_windows_to_recover &&
      now - this.lastTransitionMono >= this.recovery_cooldown_seconds
    ) {
      const prev = this.current_level;
      this.current_level = LADDER[curIdx - 1]!;
      this.lastTransitionMono = now;
      this.consecutiveHealthy = 0;
      this.transitions.push({
        at_mono: Number(now.toFixed(3)),
        from: prev,
        to: this.current_level,
        direction: "recover",
        reasons: ["healthy_hysteresis_met"],
      });
    }
    return this.current_level;
  }

  public async executeWithLadder<T>(options: {
    l0FrontierFn?: (() => Promise<T | null | undefined>) | null;
    l1SmallFn?: (() => Promise<T | null | undefined>) | null;
    l2CacheOrRuleFn?: (() => Promise<T | null | undefined>) | null;
    l3StaticHumanFn: () => Promise<T>;
  }): Promise<DegradationExecutionResult<T>> {
    const configured = this.effective_level;
    const startIdx = LADDER.indexOf(configured);
    const handlers: Record<DegradationLevel, (() => Promise<T | null | undefined>) | null> = {
      [DegradationLevel.L0_FRONTIER]: options.l0FrontierFn ?? null,
      [DegradationLevel.L1_SMALL]: options.l1SmallFn ?? null,
      [DegradationLevel.L2_CACHE_FAQ]: options.l2CacheOrRuleFn ?? null,
      [DegradationLevel.L3_STATIC_HUMAN]: options.l3StaticHumanFn,
    };
    const attempted: DegradationLevel[] = [];
    const fallbackReasons: string[] = [];

    for (const lvl of LADDER.slice(startIdx)) {
      const fn = handlers[lvl];
      if (!fn) {
        fallbackReasons.push(`${lvl}:unconfigured`);
        continue;
      }
      attempted.push(lvl);
      try {
        const res = await fn();
        if (
          (res !== null && res !== undefined) ||
          lvl === DegradationLevel.L3_STATIC_HUMAN
        ) {
          return Object.freeze({
            level_used: lvl,
            configured_level: configured,
            degraded: lvl !== DegradationLevel.L0_FRONTIER,
            attempted_levels: Object.freeze(attempted),
            payload: res as T,
            fallback_reasons: Object.freeze(fallbackReasons),
          });
        }
        fallbackReasons.push(`${lvl}:empty_result`);
      } catch (err) {
        if (lvl === DegradationLevel.L3_STATIC_HUMAN) throw err;
        const msg = err instanceof Error ? `${err.name}:${err.message}` : String(err);
        fallbackReasons.push(`${lvl}:${msg}`);
      }
    }

    const out = await options.l3StaticHumanFn();
    attempted.push(DegradationLevel.L3_STATIC_HUMAN);
    return Object.freeze({
      level_used: DegradationLevel.L3_STATIC_HUMAN,
      configured_level: configured,
      degraded: true,
      attempted_levels: Object.freeze(attempted),
      payload: out,
      fallback_reasons: Object.freeze(fallbackReasons),
    });
  }
}

export interface AnomalyDetectionVerdict {
  readonly anomalous: boolean;
  readonly reconstruction_mse: number;
  readonly threshold: number;
  readonly action: "allow" | "intercept_to_rule_or_human";
  readonly reason: string;
}

export class AutoencoderAnomalyDetector {
  public readonly bottleneck_dim: number;
  public threshold: number;
  public readonly threshold_margin: number;
  private readonly reconstructFn: ((features: readonly number[]) => readonly number[]) | null;
  private mean: number[] = [];
  private std: number[] = [];
  private basis: number[][] = [];
  private fitted: boolean;

  public constructor(
    options: {
      bottleneckDim?: number;
      threshold?: number | null;
      thresholdMargin?: number;
      reconstructFn?: ((features: readonly number[]) => readonly number[]) | null;
    } = {},
  ) {
    this.bottleneck_dim = Math.max(1, Math.trunc(options.bottleneckDim ?? 2));
    this.threshold = options.threshold ?? 0.5;
    this.threshold_margin = Math.max(1.0, options.thresholdMargin ?? 1.5);
    this.reconstructFn = options.reconstructFn ?? null;
    this.fitted = this.reconstructFn !== null;
  }

  public fit(
    normalVectors: ReadonlyArray<readonly number[]>,
    options: { quantile?: number } = {},
  ): number {
    if (normalVectors.length === 0) {
      throw new RangeError("normalVectors must be non-empty.");
    }
    const dim = normalVectors[0]!.length;
    if (dim === 0 || normalVectors.some((v) => v.length !== dim)) {
      throw new RangeError("All feature vectors must have identical positive dimension.");
    }
    const n = normalVectors.length;
    const means = Array.from(
      { length: dim },
      (_, d) => normalVectors.reduce((acc, v) => acc + v[d]!, 0.0) / n,
    );
    const stds = Array.from({ length: dim }, (_, d) => {
      const variance =
        normalVectors.reduce((acc, v) => acc + (v[d]! - means[d]!) ** 2, 0.0) / n;
      return Math.max(1e-6, Math.sqrt(variance));
    });

    const zRows = normalVectors.map((v) => v.map((val, d) => (val - means[d]!) / stds[d]!));
    const cov: number[][] = Array.from({ length: dim }, () => Array<number>(dim).fill(0.0));
    for (const z of zRows) {
      for (let i = 0; i < dim; i += 1) {
        for (let j = 0; j < dim; j += 1) {
          cov[i]![j] = cov[i]![j]! + z[i]! * z[j]!;
        }
      }
    }
    for (let i = 0; i < dim; i += 1) {
      for (let j = 0; j < dim; j += 1) {
        cov[i]![j] = cov[i]![j]! / n;
      }
    }

    const k = dim > 1 ? Math.min(this.bottleneck_dim, Math.max(1, dim - 1)) : 1;
    const basis: number[][] = [];
    const workCov = cov.map((r) => [...r]);
    for (let comp = 0; comp < k; comp += 1) {
      let vec: number[] = Array.from({ length: dim }, (_, j) => (j === comp % dim ? 1.0 : 0.1));
      for (let it = 0; it < 40; it += 1) {
        let nxt = Array.from({ length: dim }, (_, i) =>
          workCov[i]!.reduce((acc, c, j) => acc + c * vec[j]!, 0.0),
        );
        for (const b of basis) {
          const proj = nxt.reduce((acc, val, j) => acc + val * b[j]!, 0.0);
          nxt = nxt.map((val, j) => val - proj * b[j]!);
        }
        const norm = Math.sqrt(nxt.reduce((acc, x) => acc + x * x, 0.0));
        if (norm < 1e-12) break;
        vec = nxt.map((x) => x / norm);
      }
      const norm = Math.sqrt(vec.reduce((acc, x) => acc + x * x, 0.0));
      if (norm < 1e-12) break;
      vec = vec.map((x) => x / norm);
      basis.push(vec);

      const eigApprox = vec.reduce(
        (acc, vi, i) => acc + vi * workCov[i]!.reduce((s, c, j) => s + c * vec[j]!, 0.0),
        0.0,
      );
      for (let i = 0; i < dim; i += 1) {
        for (let j = 0; j < dim; j += 1) {
          workCov[i]![j] = workCov[i]![j]! - eigApprox * vec[i]! * vec[j]!;
        }
      }
    }

    this.mean = means;
    this.std = stds;
    this.basis = basis;
    this.fitted = true;

    const mses = normalVectors.map((v) => this.computeMse(v)).sort((a, b) => a - b);
    const quantile = options.quantile ?? 0.99;
    const qIdx = Math.min(mses.length - 1, Math.max(0, Math.ceil(quantile * mses.length) - 1));
    this.threshold = Number(Math.max(1e-4, mses[qIdx]! * this.threshold_margin).toFixed(6));
    return this.threshold;
  }

  private computeMse(features: readonly number[]): number {
    if (this.reconstructFn !== null) {
      const recon = this.reconstructFn(features);
      if (recon.length !== features.length || features.length === 0) {
        throw new RangeError("External reconstructFn must return vector matching input length.");
      }
      let acc = 0.0;
      for (let i = 0; i < features.length; i += 1) {
        acc += (features[i]! - recon[i]!) ** 2;
      }
      return acc / features.length;
    }
    if (!this.fitted) {
      throw new Error("AutoencoderAnomalyDetector must be fitted or given reconstructFn.");
    }
    const dim = this.mean.length;
    if (features.length !== dim) {
      throw new RangeError(`Expected feature vector of length ${dim}, got ${features.length}.`);
    }
    const z = features.map((val, d) => (val - this.mean[d]!) / this.std[d]!);
    if (dim === 1) return z[0]! * z[0]!;
    const reconZ = Array<number>(dim).fill(0.0);
    for (const b of this.basis) {
      const code = z.reduce((acc, val, d) => acc + val * b[d]!, 0.0);
      for (let d = 0; d < dim; d += 1) {
        reconZ[d] = reconZ[d]! + code * b[d]!;
      }
    }
    return z.reduce((acc, val, d) => acc + (val - reconZ[d]!) ** 2, 0.0) / dim;
  }

  public inspect(features: readonly number[]): AnomalyDetectionVerdict {
    const mse = Number(this.computeMse(features).toFixed(6));
    const anomalous = mse > this.threshold;
    return Object.freeze({
      anomalous,
      reconstruction_mse: mse,
      threshold: this.threshold,
      action: anomalous ? "intercept_to_rule_or_human" : "allow",
      reason: anomalous
        ? `Feature reconstruction MSE (${mse.toFixed(6)}) exceeded threshold (${this.threshold.toFixed(6)}); potential evasion.`
        : "Feature vector within normal manifold.",
    });
  }
}

export interface ShadowEvaluationOutcome<T = unknown> {
  readonly decision: T;
  readonly source: "primary" | "deterministic_rule_engine";
  readonly shadow_executed: boolean;
  readonly shadow_matched: boolean | null;
  readonly divergence_rate: number;
  readonly circuit_open: boolean;
  readonly reason: string;
}

export class HeterogeneousShadowMonitor {
  public readonly primary_model: string;
  public readonly shadow_model: string;
  public readonly primary_family: string;
  public readonly shadow_family: string;
  public readonly max_divergence_rate: number;
  public readonly min_samples: number;
  private readonly windowSize: number;
  private readonly agreements: boolean[] = [];
  public circuit_open = false;
  public total_comparisons = 0;

  public constructor(options: {
    primaryModel: string;
    shadowModel: string;
    maxDivergenceRate?: number;
    windowSize?: number;
    minSamples?: number;
    strictHeterogeneous?: boolean;
  }) {
    this.primary_model = options.primaryModel;
    this.shadow_model = options.shadowModel;
    this.primary_family = inferModelFamily(options.primaryModel);
    this.shadow_family = inferModelFamily(options.shadowModel);
    if ((options.strictHeterogeneous ?? true) && this.primary_family === this.shadow_family) {
      throw new TerminalBusinessError(
        `Shadow monitor requires heterogeneous model families; got '${options.primaryModel}' and '${options.shadowModel}' (${this.primary_family}).`,
        { errorCode: "HOMOGENEOUS_SHADOW_MODEL_FORBIDDEN" },
      );
    }
    this.max_divergence_rate = Math.max(0.0, Math.min(1.0, options.maxDivergenceRate ?? 0.15));
    this.min_samples = Math.max(1, Math.trunc(options.minSamples ?? 10));
    this.windowSize = Math.max(5, Math.trunc(options.windowSize ?? 50));
  }

  public get divergence_rate(): number {
    if (this.agreements.length === 0) return 0.0;
    const disagrees = this.agreements.filter((ok) => !ok).length;
    return Number((disagrees / this.agreements.length).toFixed(6));
  }

  public resetCircuit(): void {
    this.circuit_open = false;
    this.agreements.length = 0;
  }

  public async evaluate<T>(options: {
    primaryFn: () => Promise<T>;
    shadowFn: () => Promise<T>;
    deterministicRuleFn: () => T;
    shadowHasWriteSideEffects?: boolean;
    comparator?: ((a: T, b: T) => boolean) | null;
  }): Promise<ShadowEvaluationOutcome<T>> {
    if (this.circuit_open) {
      return Object.freeze({
        decision: options.deterministicRuleFn(),
        source: "deterministic_rule_engine",
        shadow_executed: false,
        shadow_matched: null,
        divergence_rate: this.divergence_rate,
        circuit_open: true,
        reason: "SHADOW_DIVERGENCE_CIRCUIT_OPEN_RULE_FALLBACK",
      });
    }

    if (options.shadowHasWriteSideEffects) {
      const primaryRes = await options.primaryFn();
      return Object.freeze({
        decision: primaryRes,
        source: "primary",
        shadow_executed: false,
        shadow_matched: null,
        divergence_rate: this.divergence_rate,
        circuit_open: false,
        reason: "BLOCKED_SHADOW_WRITE_SIDE_EFFECT",
      });
    }

    const [pSettle, sSettle] = await Promise.allSettled([options.primaryFn(), options.shadowFn()]);
    if (pSettle.status === "rejected") {
      const name = pSettle.reason instanceof Error ? pSettle.reason.name : "Error";
      return Object.freeze({
        decision: options.deterministicRuleFn(),
        source: "deterministic_rule_engine",
        shadow_executed: sSettle.status === "fulfilled",
        shadow_matched: false,
        divergence_rate: this.divergence_rate,
        circuit_open: this.circuit_open,
        reason: `PRIMARY_FAILED_RULE_FALLBACK:${name}`,
      });
    }

    if (sSettle.status === "rejected") {
      const name = sSettle.reason instanceof Error ? sSettle.reason.name : "Error";
      return Object.freeze({
        decision: pSettle.value,
        source: "primary",
        shadow_executed: true,
        shadow_matched: null,
        divergence_rate: this.divergence_rate,
        circuit_open: false,
        reason: `SHADOW_ERROR_ISOLATED:${name}`,
      });
    }

    const matched = options.comparator
      ? options.comparator(pSettle.value, sSettle.value)
      : JSON.stringify(pSettle.value) === JSON.stringify(sSettle.value);
    this.agreements.push(Boolean(matched));
    if (this.agreements.length > this.windowSize) {
      this.agreements.splice(0, this.agreements.length - this.windowSize);
    }
    this.total_comparisons += 1;

    const divRate = this.divergence_rate;
    if (this.agreements.length >= this.min_samples && divRate > this.max_divergence_rate) {
      this.circuit_open = true;
      return Object.freeze({
        decision: options.deterministicRuleFn(),
        source: "deterministic_rule_engine",
        shadow_executed: true,
        shadow_matched: Boolean(matched),
        divergence_rate: divRate,
        circuit_open: true,
        reason: `SHADOW_DIVERGENCE_TRIPPED:${divRate.toFixed(4)}>${this.max_divergence_rate.toFixed(4)}`,
      });
    }

    return Object.freeze({
      decision: pSettle.value,
      source: "primary",
      shadow_executed: true,
      shadow_matched: Boolean(matched),
      divergence_rate: divRate,
      circuit_open: false,
      reason: "ok",
    });
  }
}

export interface DualGuardVerdict {
  readonly mode: "dry_run_preview" | "live_authorized";
  readonly allow_side_effects: boolean;
  readonly item_count: number;
  readonly reason: string;
}

export class BatchDualGuard {
  public readonly default_dry_run: boolean;
  private readonly expectedApprovalToken: string;
  public readonly max_live_items: number;
  public dry_run_previews = 0;
  public live_authorizations = 0;
  public blocked_attempts = 0;

  public constructor(
    options: {
      defaultDryRun?: boolean;
      expectedApprovalToken?: string;
      maxLiveItems?: number;
    } = {},
  ) {
    this.default_dry_run = options.defaultDryRun ?? true;
    this.expectedApprovalToken = options.expectedApprovalToken ?? "";
    this.max_live_items = Math.max(1, Math.trunc(options.maxLiveItems ?? 10_000));
  }

  public authorizeExecution(options: {
    itemCount: number;
    dryRun?: boolean | null;
    approvalToken?: string | null;
  }): DualGuardVerdict {
    const effDry =
      options.dryRun !== undefined && options.dryRun !== null
        ? Boolean(options.dryRun)
        : this.default_dry_run;
    if (effDry) {
      this.dry_run_previews += 1;
      return Object.freeze({
        mode: "dry_run_preview",
        allow_side_effects: false,
        item_count: options.itemCount,
        reason: "Dual Guard active (dry_run=true): previewing plan with zero external writes.",
      });
    }

    if (
      !this.expectedApprovalToken ||
      !options.approvalToken ||
      !timingSafeEqualStr(this.expectedApprovalToken, options.approvalToken)
    ) {
      this.blocked_attempts += 1;
      throw new PolicyDeniedError(
        "Batch Dual Guard blocked live execution: valid explicit approvalToken required when dryRun=false.",
        { ruleId: "DUAL_GUARD_APPROVAL_REQUIRED" },
      );
    }
    if (options.itemCount > this.max_live_items) {
      this.blocked_attempts += 1;
      throw new PolicyDeniedError(
        `Batch Dual Guard blocked live execution: itemCount (${options.itemCount}) exceeds maxLiveItems (${this.max_live_items}).`,
        { ruleId: "DUAL_GUARD_MAX_LIVE_ITEMS_EXCEEDED" },
      );
    }
    this.live_authorizations += 1;
    return Object.freeze({
      mode: "live_authorized",
      allow_side_effects: true,
      item_count: options.itemCount,
      reason: "Dual Guard satisfied (dry_run=false + verified approvalToken).",
    });
  }
}
