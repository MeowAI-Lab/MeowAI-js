/**
 * Stage-2 Calibration & Human-Review Feedback Loop (delegates core math to @meowai/core).
 */

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import {
  type CalibrationReport,
  CoreTemperatureScaler,
  logsumexpPair,
  softmaxLogprobs,
} from "@meowai/core";

export { type CalibrationReport, logsumexpPair, softmaxLogprobs };

export class TemperatureScaler {
  public temperature: number;

  public constructor(temperature = 1.0) {
    this.temperature = Math.max(0.05, temperature);
  }

  private core(): CoreTemperatureScaler {
    return new CoreTemperatureScaler(this.temperature);
  }

  public calibrateProbs(probs: Readonly<Record<string, number>>): Record<string, number> {
    return this.core().calibrateDistribution(probs);
  }

  public calibrateLogprobs(logprobs: Readonly<Record<string, number>>): Record<string, number> {
    return this.core().calibrateLogprobs(logprobs);
  }

  public static computeNll(
    samples: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: { temperature?: number } = {},
  ): number {
    return CoreTemperatureScaler.computeNll(samples, { temperature: options.temperature ?? 1.0 });
  }

  public static computeEce(
    samples: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: { bins?: number; temperature?: number | null } = {},
  ): number {
    return CoreTemperatureScaler.computeEce(samples, options);
  }

  public fitWithReport(
    heldout: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: {
      tMin?: number;
      tMax?: number;
      steps?: number;
      allowSharpening?: boolean;
      bins?: number;
    } = {},
  ): CalibrationReport {
    const core = this.core();
    const report = core.fitLabeled(heldout, options);
    this.temperature = core.temperature;
    return report;
  }

  public fit(
    heldout: ReadonlyArray<readonly [Readonly<Record<string, number>>, string]>,
    options: {
      tMin?: number;
      tMax?: number;
      steps?: number;
      allowSharpening?: boolean;
    } = {},
  ): [number, number, number] {
    const report = this.fitWithReport(heldout, options);
    return [report.best_temperature, report.nll_before, report.nll_after];
  }
}

export interface ReviewFeedbackItem {
  readonly case_id: string;
  readonly tenant_id: string;
  readonly text: string;
  readonly predicted_label: string;
  readonly predicted_target: string;
  readonly calibrated_probability: number;
  readonly margin_top2: number;
  readonly probabilities: Readonly<Record<string, number>>;
  readonly stage_resolved: string;
  readonly reason: string;
  readonly escalated: boolean;
  readonly gold_label: string | null;
  readonly should_have_escalated: boolean | null;
  readonly resolved: boolean;
}

export class CalibrationFeedbackStore {
  public readonly maxItems: number;
  public readonly jsonlPath: string | null;
  private readonly items = new Map<string, ReviewFeedbackItem>();

  public constructor(options: { maxItems?: number; jsonlPath?: string | null } = {}) {
    this.maxItems = Math.max(1, options.maxItems ?? 4096);
    this.jsonlPath = options.jsonlPath ?? null;
  }

  public enqueueReview(options: {
    tenantId: string;
    text: string;
    predictedLabel: string;
    predictedTarget: string;
    calibratedProbability: number;
    marginTop2: number;
    probabilities: Readonly<Record<string, number>>;
    stageResolved: string;
    reason: string;
    escalated?: boolean;
    caseId?: string;
  }): string {
    const cid = options.caseId ?? `rev_${randomUUID().replaceAll("-", "").slice(0, 12)}`;
    if (this.items.size >= this.maxItems && !this.items.has(cid)) {
      const oldest = this.items.keys().next().value;
      if (oldest !== undefined) {
        this.items.delete(oldest);
      }
    }
    const cleanProbs: Record<string, number> = {};
    for (const [k, v] of Object.entries(options.probabilities)) {
      cleanProbs[k] = Number(v.toFixed(6));
    }
    const item: ReviewFeedbackItem = Object.freeze({
      case_id: cid,
      tenant_id: options.tenantId,
      text: options.text,
      predicted_label: options.predictedLabel,
      predicted_target: options.predictedTarget,
      calibrated_probability: Number(options.calibratedProbability.toFixed(6)),
      margin_top2: Number(options.marginTop2.toFixed(6)),
      probabilities: Object.freeze(cleanProbs),
      stage_resolved: options.stageResolved,
      reason: options.reason,
      escalated: options.escalated ?? true,
      gold_label: null,
      should_have_escalated: null,
      resolved: false,
    });
    this.items.set(cid, item);
    this.persist(item);
    return cid;
  }

  public recordHumanVerdict(
    caseId: string,
    options: { goldLabel: string; shouldHaveEscalated?: boolean | null },
  ): readonly [ReviewFeedbackItem, boolean, boolean] {
    const existing = this.items.get(caseId);
    if (!existing) {
      throw new Error(`Unknown review feedback case_id: ${caseId}`);
    }
    const inferredShouldEscalate =
      options.shouldHaveEscalated !== undefined && options.shouldHaveEscalated !== null
        ? options.shouldHaveEscalated
        : options.goldLabel !== existing.predicted_label;
    const falseNonEscalation = !existing.escalated && inferredShouldEscalate;
    const falseEscalation = existing.escalated && !inferredShouldEscalate;
    const updated: ReviewFeedbackItem = Object.freeze({
      ...existing,
      gold_label: options.goldLabel,
      should_have_escalated: inferredShouldEscalate,
      resolved: true,
    });
    this.items.set(caseId, updated);
    this.persist(updated);
    return [updated, falseNonEscalation, falseEscalation] as const;
  }

  public get(caseId: string): ReviewFeedbackItem | null {
    return this.items.get(caseId) ?? null;
  }

  public pendingCases(): ReviewFeedbackItem[] {
    return [...this.items.values()].filter((it) => !it.resolved);
  }

  public resolvedCases(): ReviewFeedbackItem[] {
    return [...this.items.values()].filter((it) => it.resolved);
  }

  public heldoutSamples(): Array<readonly [Record<string, number>, string]> {
    const out: Array<readonly [Record<string, number>, string]> = [];
    for (const it of this.items.values()) {
      if (it.resolved && it.gold_label && Object.keys(it.probabilities).length > 0) {
        out.push([{ ...it.probabilities }, it.gold_label]);
      }
    }
    return out;
  }

  public refitScaler(
    scaler: TemperatureScaler,
    options: { minSamples?: number; allowSharpening?: boolean; bins?: number } = {},
  ): CalibrationReport | null {
    const samples = this.heldoutSamples();
    if (samples.length < Math.max(1, options.minSamples ?? 4)) {
      return null;
    }
    return scaler.fitWithReport(samples, {
      allowSharpening: options.allowSharpening ?? false,
      bins: options.bins ?? 10,
    });
  }

  public exportTrainingSamples(): Array<Record<string, unknown>> {
    const rows: Array<Record<string, unknown>> = [];
    for (const it of this.items.values()) {
      if (!it.resolved || !it.gold_label) continue;
      rows.push({
        case_id: it.case_id,
        tenant_id: it.tenant_id,
        text: it.text,
        gold_label: it.gold_label,
        predicted_label: it.predicted_label,
        calibrated_probability: it.calibrated_probability,
        margin_top2: it.margin_top2,
        stage_resolved: it.stage_resolved,
        was_error: it.gold_label !== it.predicted_label,
      });
    }
    return rows;
  }

  private persist(item: ReviewFeedbackItem): void {
    if (!this.jsonlPath) return;
    fs.mkdirSync(path.dirname(this.jsonlPath), { recursive: true });
    fs.appendFileSync(this.jsonlPath, `${JSON.stringify(item)}\n`, "utf8");
  }

  public loadFromJsonl(filePath?: string | null): number {
    const src = filePath ?? this.jsonlPath;
    if (!src || !fs.existsSync(src)) return 0;
    let loaded = 0;
    for (const raw of fs.readFileSync(src, "utf8").split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      const rec = parsed as Record<string, unknown>;
      if (typeof rec["case_id"] !== "string" || !rec["case_id"]) continue;
      const cid = rec["case_id"];
      if (this.items.size >= this.maxItems && !this.items.has(cid)) {
        const oldest = this.items.keys().next().value;
        if (oldest !== undefined) this.items.delete(oldest);
      }
      const rawProbs = rec["probabilities"];
      const probsClean: Record<string, number> = {};
      if (rawProbs && typeof rawProbs === "object" && !Array.isArray(rawProbs)) {
        for (const [k, v] of Object.entries(rawProbs as Record<string, unknown>)) {
          if (typeof v === "number") probsClean[k] = v;
        }
      }
      this.items.set(
        cid,
        Object.freeze({
          case_id: cid,
          tenant_id: typeof rec["tenant_id"] === "string" ? rec["tenant_id"] : "default",
          text: typeof rec["text"] === "string" ? rec["text"] : "",
          predicted_label: typeof rec["predicted_label"] === "string" ? rec["predicted_label"] : "",
          predicted_target:
            typeof rec["predicted_target"] === "string" ? rec["predicted_target"] : "",
          calibrated_probability:
            typeof rec["calibrated_probability"] === "number" ? rec["calibrated_probability"] : 0.0,
          margin_top2: typeof rec["margin_top2"] === "number" ? rec["margin_top2"] : 0.0,
          probabilities: Object.freeze(probsClean),
          stage_resolved: typeof rec["stage_resolved"] === "string" ? rec["stage_resolved"] : "",
          reason: typeof rec["reason"] === "string" ? rec["reason"] : "",
          escalated: Boolean(rec["escalated"]),
          gold_label: typeof rec["gold_label"] === "string" ? rec["gold_label"] : null,
          should_have_escalated:
            typeof rec["should_have_escalated"] === "boolean"
              ? rec["should_have_escalated"]
              : null,
          resolved: Boolean(rec["resolved"]),
        }),
      );
      loaded += 1;
    }
    return loaded;
  }

  public toBinaryEvalSamples(
    options: { positiveLabel?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const out: Array<Record<string, unknown>> = [];
    for (const it of this.items.values()) {
      if (!it.resolved || it.gold_label === null) continue;
      let score: number;
      let actualPos: boolean;
      if (options.positiveLabel !== undefined && options.positiveLabel !== null) {
        score = it.probabilities[options.positiveLabel] ?? it.calibrated_probability;
        actualPos = it.gold_label === options.positiveLabel;
      } else {
        score = it.calibrated_probability;
        actualPos = it.gold_label === it.predicted_label;
      }
      out.push({
        sample_id: it.case_id,
        score: Math.max(0.0, Math.min(1.0, score)),
        actual_positive: actualPos,
        error_tag: it.stage_resolved,
      });
    }
    return out;
  }
}
