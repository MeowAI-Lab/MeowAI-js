/**
 * Stage-8 Early Degradation & Concept Drift Monitor (4 Online Signals):
 * 1. Mean confidence drop
 * 2. Concept drift via PSI (>= 0.20)
 * 3. Abstention / human-review rate spike
 * 4. JSON validation failure rate > 1%
 */

export interface DecisionTelemetryPoint {
  readonly label: string;
  readonly confidence: number;
  readonly abstained: boolean;
  readonly escalated: boolean;
  readonly json_valid: boolean;
  readonly degradation_level: string;
  readonly latency_ms: number;
}

export interface EarlyDegradationReport {
  readonly window_size: number;
  readonly mean_confidence: number;
  readonly baseline_confidence: number | null;
  readonly confidence_drop: number;
  readonly concept_drift_psi: number;
  readonly abstention_rate: number;
  readonly baseline_abstention_rate: number | null;
  readonly json_failure_rate: number;
  readonly escalation_rate: number;
  readonly p95_latency_ms: number;
  readonly alerts: readonly string[];
  readonly healthy: boolean;
  toDict(): Record<string, unknown>;
}

export function computeDistributionPsi(
  baselineDist: Readonly<Record<string, number>>,
  currentDist: Readonly<Record<string, number>>,
  options: { epsilon?: number } = {},
): number {
  const eps = options.epsilon ?? 1e-4;
  const keys = new Set([...Object.keys(baselineDist), ...Object.keys(currentDist)]);
  if (keys.size === 0) return 0.0;
  const baseSum = Object.values(baselineDist).reduce((a, v) => a + Math.max(0.0, v), 0.0);
  const curSum = Object.values(currentDist).reduce((a, v) => a + Math.max(0.0, v), 0.0);
  if (baseSum <= 0.0 || curSum <= 0.0) return 0.0;

  let psi = 0.0;
  for (const k of keys) {
    const pBase = Math.max(eps, Math.max(0.0, baselineDist[k] ?? 0.0) / baseSum);
    const pCur = Math.max(eps, Math.max(0.0, currentDist[k] ?? 0.0) / curSum);
    psi += (pCur - pBase) * Math.log(pCur / pBase);
  }
  return Number(Math.max(0.0, psi).toFixed(6));
}

export class EarlyDegradationMonitor {
  public readonly window_size: number;
  public readonly min_samples_for_alerts: number;
  public readonly confidence_drop_threshold: number;
  public readonly psi_alert_threshold: number;
  public readonly max_abstention_rate: number;
  public readonly abstention_spike_delta: number;
  public readonly max_json_failure_rate: number;
  public baseline_mean_confidence: number | null = null;
  public baseline_abstention_rate: number | null = null;
  public baseline_label_distribution: Record<string, number> = {};
  private readonly window: DecisionTelemetryPoint[] = [];

  public constructor(
    options: {
      windowSize?: number;
      minSamplesForAlerts?: number;
      confidenceDropThreshold?: number;
      psiAlertThreshold?: number;
      maxAbstentionRate?: number;
      abstentionSpikeDelta?: number;
      maxJsonFailureRate?: number;
    } = {},
  ) {
    this.window_size = Math.max(10, Math.trunc(options.windowSize ?? 200));
    this.min_samples_for_alerts = Math.max(1, Math.trunc(options.minSamplesForAlerts ?? 20));
    this.confidence_drop_threshold = options.confidenceDropThreshold ?? 0.08;
    this.psi_alert_threshold = options.psiAlertThreshold ?? 0.2;
    this.max_abstention_rate = options.maxAbstentionRate ?? 0.15;
    this.abstention_spike_delta = options.abstentionSpikeDelta ?? 0.08;
    this.max_json_failure_rate = options.maxJsonFailureRate ?? 0.01;
  }

  public setBaseline(options: {
    meanConfidence: number;
    labelDistribution: Readonly<Record<string, number>>;
    abstentionRate?: number;
  }): void {
    this.baseline_mean_confidence = Number(
      Math.max(0.0, Math.min(1.0, options.meanConfidence)).toFixed(6),
    );
    this.baseline_abstention_rate = Number(
      Math.max(0.0, Math.min(1.0, options.abstentionRate ?? 0.02)).toFixed(6),
    );
    const total = Object.values(options.labelDistribution).reduce(
      (a, v) => a + Math.max(0.0, v),
      0.0,
    );
    const norm: Record<string, number> = {};
    if (total > 0.0) {
      for (const [k, v] of Object.entries(options.labelDistribution)) {
        norm[k] = Number((Math.max(0.0, v) / total).toFixed(6));
      }
    }
    this.baseline_label_distribution = norm;
  }

  public record(point: DecisionTelemetryPoint): void {
    this.window.push(Object.freeze({ ...point }));
    if (this.window.length > this.window_size) {
      this.window.splice(0, this.window.length - this.window_size);
    }
  }

  public recordEvent(options: {
    label: string;
    confidence: number;
    abstained?: boolean;
    escalated?: boolean;
    jsonValid?: boolean;
    degradationLevel?: string;
    latencyMs?: number;
  }): void {
    this.record({
      label: String(options.label),
      confidence: Math.max(0.0, Math.min(1.0, options.confidence)),
      abstained: Boolean(options.abstained ?? false),
      escalated: Boolean(options.escalated ?? false),
      json_valid: options.jsonValid ?? true,
      degradation_level: options.degradationLevel ?? "L0_FRONTIER",
      latency_ms: Math.max(0.0, options.latencyMs ?? 0.0),
    });
  }

  public snapshot(): EarlyDegradationReport {
    const n = this.window.length;
    if (n === 0) {
      const emptyAlerts: readonly string[] = Object.freeze([]);
      return Object.freeze({
        window_size: 0,
        mean_confidence: 0.0,
        baseline_confidence: this.baseline_mean_confidence,
        confidence_drop: 0.0,
        concept_drift_psi: 0.0,
        abstention_rate: 0.0,
        baseline_abstention_rate: this.baseline_abstention_rate,
        json_failure_rate: 0.0,
        escalation_rate: 0.0,
        p95_latency_ms: 0.0,
        alerts: emptyAlerts,
        healthy: true,
        toDict: () => ({
          window_size: 0,
          mean_confidence: 0.0,
          baseline_confidence: this.baseline_mean_confidence,
          confidence_drop: 0.0,
          concept_drift_psi: 0.0,
          abstention_rate: 0.0,
          baseline_abstention_rate: this.baseline_abstention_rate,
          json_failure_rate: 0.0,
          escalation_rate: 0.0,
          p95_latency_ms: 0.0,
          alerts: [],
          healthy: true,
        }),
      });
    }

    const meanConf = Number(
      (this.window.reduce((acc, p) => acc + p.confidence, 0.0) / n).toFixed(6),
    );
    const confDrop =
      this.baseline_mean_confidence !== null
        ? Number(Math.max(0.0, this.baseline_mean_confidence - meanConf).toFixed(6))
        : 0.0;
    const abstRate = Number(
      (this.window.filter((p) => p.abstained).length / n).toFixed(6),
    );
    const jsonFailRate = Number(
      (this.window.filter((p) => !p.json_valid).length / n).toFixed(6),
    );
    const escRate = Number(
      (this.window.filter((p) => p.escalated).length / n).toFixed(6),
    );

    const counts: Record<string, number> = {};
    for (const p of this.window) {
      counts[p.label] = (counts[p.label] ?? 0) + 1;
    }
    const curDist: Record<string, number> = {};
    for (const [k, v] of Object.entries(counts)) {
      curDist[k] = v / n;
    }
    const psi =
      Object.keys(this.baseline_label_distribution).length > 0
        ? computeDistributionPsi(this.baseline_label_distribution, curDist)
        : 0.0;

    const lats = this.window.map((p) => p.latency_ms).sort((a, b) => a - b);
    const p95Idx = Math.min(n - 1, Math.max(0, Math.ceil(0.95 * n) - 1));
    const p95Lat = Number(lats[p95Idx]!.toFixed(3));

    const alerts: string[] = [];
    if (n >= this.min_samples_for_alerts) {
      if (this.baseline_mean_confidence !== null && confDrop >= this.confidence_drop_threshold) {
        alerts.push(
          `CONFIDENCE_MEAN_DROP:${meanConf.toFixed(4)}<${this.baseline_mean_confidence.toFixed(4)}(drop=${confDrop.toFixed(4)})`,
        );
      }
      if (
        Object.keys(this.baseline_label_distribution).length > 0 &&
        psi >= this.psi_alert_threshold
      ) {
        alerts.push(`CONCEPT_DRIFT_PSI:${psi.toFixed(4)}>=${this.psi_alert_threshold.toFixed(4)}`);
      }
      const abstSpiked =
        abstRate > this.max_abstention_rate ||
        (this.baseline_abstention_rate !== null &&
          abstRate - this.baseline_abstention_rate >= this.abstention_spike_delta);
      if (abstSpiked) {
        alerts.push(`ABSTENTION_OR_HITL_SPIKE:${abstRate.toFixed(4)}`);
      }
      if (jsonFailRate > this.max_json_failure_rate) {
        alerts.push(
          `JSON_VALIDATION_FAILURE_RATE_EXCEEDED:${jsonFailRate.toFixed(4)}>${this.max_json_failure_rate.toFixed(4)}`,
        );
      }
    }

    const frozenAlerts = Object.freeze(alerts);
    const healthy = alerts.length === 0;
    const baseConf = this.baseline_mean_confidence;
    const baseAbst = this.baseline_abstention_rate;

    return Object.freeze({
      window_size: n,
      mean_confidence: meanConf,
      baseline_confidence: baseConf,
      confidence_drop: confDrop,
      concept_drift_psi: psi,
      abstention_rate: abstRate,
      baseline_abstention_rate: baseAbst,
      json_failure_rate: jsonFailRate,
      escalation_rate: escRate,
      p95_latency_ms: p95Lat,
      alerts: frozenAlerts,
      healthy,
      toDict(): Record<string, unknown> {
        return {
          window_size: n,
          mean_confidence: meanConf,
          baseline_confidence: baseConf,
          confidence_drop: confDrop,
          concept_drift_psi: psi,
          abstention_rate: abstRate,
          baseline_abstention_rate: baseAbst,
          json_failure_rate: jsonFailRate,
          escalation_rate: escRate,
          p95_latency_ms: p95Lat,
          alerts: [...frozenAlerts],
          healthy,
        };
      },
    });
  }
}
