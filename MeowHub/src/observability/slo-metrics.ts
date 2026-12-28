/**
 * Stage 6 100%-Sampled Gateway SLO Metrics Monitor & Streaming `UNSET`-Exempt Alert Evaluator.
 */

import { isTruncationFinishReason, type MeowSpanRecord } from "@meowai/core";
import { utcNowIso } from "../models.js";

export interface SloThresholds {
  readonly max_ttft_p95_ms: number;
  readonly max_tpot_ms: number;
  readonly max_cache_hit_drop_pct: number;
  readonly max_kv_vram_ratio: number;
  readonly max_p95_steps_surge_pct: number;
  readonly max_tool_error_rate_5m: number;
}

export interface SloAlert {
  readonly metric: string;
  readonly severity: string;
  readonly value: number;
  readonly threshold: number;
  readonly detail: string;
  readonly triggered_at: string;
}

function percentile(values: readonly number[], pct: number): number {
  if (values.length === 0) return 0;
  const ordered = [...values].sort((a, b) => a - b);
  const idx = Math.min(ordered.length - 1, Math.max(0, Math.round((pct / 100) * (ordered.length - 1))));
  return ordered[idx]!;
}

export class GatewaySloMonitor {
  public readonly thresholds: SloThresholds;
  public readonly baseline_cache_hit_ratio: number;
  public readonly baseline_p95_steps: number;
  public readonly tool_window_seconds: number;

  private readonly _ttftSamples: number[] = [];
  private readonly _tpotSamples: number[] = [];
  private _cacheHits = 0;
  private _cacheTotal = 0;
  private _kvVramRatio = 0;
  private readonly _stepCounts: number[] = [];
  private readonly _toolEvents = new Map<string, Array<[number, boolean]>>();

  public constructor(options: {
    thresholds?: Partial<SloThresholds>;
    baseline_cache_hit_ratio?: number;
    baseline_p95_steps?: number;
    tool_window_seconds?: number;
  } = {}) {
    this.thresholds = Object.freeze({
      max_ttft_p95_ms: options.thresholds?.max_ttft_p95_ms ?? 2500.0,
      max_tpot_ms: options.thresholds?.max_tpot_ms ?? 50.0,
      max_cache_hit_drop_pct: options.thresholds?.max_cache_hit_drop_pct ?? 15.0,
      max_kv_vram_ratio: options.thresholds?.max_kv_vram_ratio ?? 0.85,
      max_p95_steps_surge_pct: options.thresholds?.max_p95_steps_surge_pct ?? 30.0,
      max_tool_error_rate_5m: options.thresholds?.max_tool_error_rate_5m ?? 0.02,
    });
    this.baseline_cache_hit_ratio = options.baseline_cache_hit_ratio ?? 0.75;
    this.baseline_p95_steps = Math.max(1.0, options.baseline_p95_steps ?? 10.0);
    this.tool_window_seconds = options.tool_window_seconds ?? 300.0;
  }

  public recordTurnMetrics(input: {
    ttft_ms?: number;
    tpot_ms?: number;
    prompt_cache_hit?: boolean;
    kv_vram_ratio?: number;
    agent_steps?: number;
  }): void {
    if (input.ttft_ms !== undefined) {
      this._ttftSamples.push(Math.max(0, input.ttft_ms));
      if (this._ttftSamples.length > 5000) this._ttftSamples.shift();
    }
    if (input.tpot_ms !== undefined) {
      this._tpotSamples.push(Math.max(0, input.tpot_ms));
      if (this._tpotSamples.length > 5000) this._tpotSamples.shift();
    }
    if (input.prompt_cache_hit !== undefined) {
      this._cacheTotal += 1;
      if (input.prompt_cache_hit) this._cacheHits += 1;
    }
    if (input.kv_vram_ratio !== undefined) {
      this._kvVramRatio = Math.max(0, Math.min(1, input.kv_vram_ratio));
    }
    if (input.agent_steps !== undefined) {
      this._stepCounts.push(Math.max(0, input.agent_steps));
      if (this._stepCounts.length > 5000) this._stepCounts.shift();
    }
  }

  public recordToolOutcome(
    toolName: string,
    options: { is_error: boolean; now_ts?: number },
  ): void {
    const ts = options.now_ts ?? Date.now() / 1000;
    const list = this._toolEvents.get(toolName) ?? [];
    list.push([ts, options.is_error]);
    const cutoff = ts - this.tool_window_seconds;
    while (list.length > 0 && list[0]![0] < cutoff) list.shift();
    if (list.length > 5000) list.shift();
    this._toolEvents.set(toolName, list);
  }

  public static evaluateSpanAlert(span: MeowSpanRecord): Record<string, unknown> {
    if (span.status === "ERROR") {
      return { alert: true, reason: "SPAN_STATUS_ERROR", span_id: span.span_id, name: span.name };
    }
    if (isTruncationFinishReason(span.attributes)) {
      return {
        alert: true,
        reason: "STOP_REASON_MAX_TOKENS_TRUNCATION",
        span_id: span.span_id,
        name: span.name,
      };
    }
    return {
      alert: false,
      reason: span.status === "UNSET" ? "STREAM_UNSET_EXEMPT" : "OK",
      span_id: span.span_id,
      name: span.name,
    };
  }

  public evaluateSloAlerts(options: { now_ts?: number } = {}): Record<string, unknown> {
    const ts = options.now_ts ?? Date.now() / 1000;
    const alerts: SloAlert[] = [];
    const ttftP95 = percentile(this._ttftSamples, 95);
    const tpotP95 = percentile(this._tpotSamples, 95);
    const cacheRatio =
      this._cacheTotal > 0 ? this._cacheHits / this._cacheTotal : this.baseline_cache_hit_ratio;
    const kvVram = this._kvVramRatio;
    const p95Steps = percentile(this._stepCounts, 95);

    if (this._ttftSamples.length > 0 && ttftP95 > this.thresholds.max_ttft_p95_ms) {
      alerts.push({
        metric: "ttft_p95_ms",
        severity: "warning",
        value: Number(ttftP95.toFixed(2)),
        threshold: this.thresholds.max_ttft_p95_ms,
        detail: `TTFT P95 ${ttftP95.toFixed(1)}ms > ${this.thresholds.max_ttft_p95_ms}ms`,
        triggered_at: utcNowIso(),
      });
    }
    if (this._tpotSamples.length > 0 && tpotP95 > this.thresholds.max_tpot_ms) {
      alerts.push({
        metric: "tpot_p95_ms",
        severity: "warning",
        value: Number(tpotP95.toFixed(2)),
        threshold: this.thresholds.max_tpot_ms,
        detail: `TPOT P95 ${tpotP95.toFixed(1)}ms > ${this.thresholds.max_tpot_ms}ms`,
        triggered_at: utcNowIso(),
      });
    }
    if (this._cacheTotal > 0) {
      const dropPct = (this.baseline_cache_hit_ratio - cacheRatio) * 100;
      if (dropPct > this.thresholds.max_cache_hit_drop_pct) {
        alerts.push({
          metric: "prompt_cache_hit_drop_pct",
          severity: "critical",
          value: Number(dropPct.toFixed(2)),
          threshold: this.thresholds.max_cache_hit_drop_pct,
          detail: `Prompt cache hit ratio dropped ${dropPct.toFixed(1)}%`,
          triggered_at: utcNowIso(),
        });
      }
    }
    if (kvVram > this.thresholds.max_kv_vram_ratio) {
      alerts.push({
        metric: "self_hosted_kv_vram_ratio",
        severity: "critical",
        value: Number(kvVram.toFixed(4)),
        threshold: this.thresholds.max_kv_vram_ratio,
        detail: `KV Cache VRAM ${(kvVram * 100).toFixed(1)}% > ${(this.thresholds.max_kv_vram_ratio * 100).toFixed(0)}%`,
        triggered_at: utcNowIso(),
      });
    }
    if (this._stepCounts.length > 0) {
      const surgePct = ((p95Steps - this.baseline_p95_steps) / this.baseline_p95_steps) * 100;
      if (surgePct > this.thresholds.max_p95_steps_surge_pct) {
        alerts.push({
          metric: "p95_agent_steps_surge_pct",
          severity: "warning",
          value: Number(surgePct.toFixed(2)),
          threshold: this.thresholds.max_p95_steps_surge_pct,
          detail: `P95 agent steps surged +${surgePct.toFixed(1)}%`,
          triggered_at: utcNowIso(),
        });
      }
    }

    const toolErrorRates: Record<string, number> = {};
    const cutoff = ts - this.tool_window_seconds;
    for (const [tName, list] of this._toolEvents.entries()) {
      while (list.length > 0 && list[0]![0] < cutoff) list.shift();
      if (list.length === 0) continue;
      const errCnt = list.filter(([, isErr]) => isErr).length;
      const rate = errCnt / list.length;
      toolErrorRates[tName] = Number(rate.toFixed(4));
      if (rate > this.thresholds.max_tool_error_rate_5m) {
        alerts.push({
          metric: `tool_error_rate_5m:${tName}`,
          severity: "critical",
          value: Number(rate.toFixed(4)),
          threshold: this.thresholds.max_tool_error_rate_5m,
          detail: `Tool '${tName}' 5m error rate ${(rate * 100).toFixed(1)}% > ${(this.thresholds.max_tool_error_rate_5m * 100).toFixed(0)}%`,
          triggered_at: utcNowIso(),
        });
      }
    }

    return {
      metrics: {
        ttft_p95_ms: Number(ttftP95.toFixed(2)),
        tpot_p95_ms: Number(tpotP95.toFixed(2)),
        prompt_cache_hit_ratio: Number(cacheRatio.toFixed(4)),
        self_hosted_kv_vram_ratio: Number(kvVram.toFixed(4)),
        p95_agent_steps: Number(p95Steps.toFixed(2)),
        tool_error_rates_5m: toolErrorRates,
      },
      alerts,
      alert_count: alerts.length,
    };
  }
}
