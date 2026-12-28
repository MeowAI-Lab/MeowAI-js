/**
 * Stage-7 Six-Stage Iteration Waterfall Governance (Blocks Premature Fine-Tuning).
 *
 * 1. Model / Thinking Effort -> 2. Prompt -> 3. Dynamic Few-Shot RAG ->
 * 4. Deterministic Code/Rule Gate -> 5. Cascade Routing -> 6. Distillation / Fine-Tuning.
 */

import { Rational } from "@meowai/core";

import { TerminalBusinessError } from "../domain/errors.js";
import type { ClassificationEconomicsReport } from "./business-metrics.js";

export enum IterationStage {
  MODEL_AND_THINKING_BUDGET = 1,
  PROMPT_ENGINEERING = 2,
  DYNAMIC_FEW_SHOT_RAG = 3,
  DETERMINISTIC_CODE_GATE = 4,
  CASCADE_ROUTING = 5,
  DISTILLATION_FINETUNE = 6,
}

const ALL_STAGES: readonly IterationStage[] = [
  IterationStage.MODEL_AND_THINKING_BUDGET,
  IterationStage.PROMPT_ENGINEERING,
  IterationStage.DYNAMIC_FEW_SHOT_RAG,
  IterationStage.DETERMINISTIC_CODE_GATE,
  IterationStage.CASCADE_ROUTING,
  IterationStage.DISTILLATION_FINETUNE,
];

const PRE_FINETUNE_STAGES: readonly IterationStage[] = ALL_STAGES.slice(0, 5);

export interface WaterfallStageRecord {
  readonly stage: IterationStage;
  readonly label: string;
  readonly report: ClassificationEconomicsReport;
  readonly unit_cost_per_1k_usd: Rational;
  readonly avg_latency_ms: number;
  readonly notes: string;
}

export interface WaterfallGateDecision {
  readonly allowed: boolean;
  readonly recommended_next_stage: IterationStage | null;
  readonly reason: string;
  readonly missing_prerequisite_stages: readonly IterationStage[];
  readonly target_met: boolean;
}

export class SixStageIterationWaterfall {
  public readonly target_max_loss_usd: Rational;
  public readonly target_min_recall: number;
  public readonly target_max_over_refusal: number;
  private readonly records = new Map<IterationStage, WaterfallStageRecord>();

  public constructor(
    options: {
      targetMaxLossUsd?: Rational;
      targetMinRecall?: number;
      targetMaxOverRefusal?: number;
    } = {},
  ) {
    this.target_max_loss_usd = options.targetMaxLossUsd ?? Rational.ZERO;
    this.target_min_recall = options.targetMinRecall ?? 0.95;
    this.target_max_over_refusal = options.targetMaxOverRefusal ?? 0.05;
  }

  private meetsTarget(report: ClassificationEconomicsReport): boolean {
    return (
      report.total_loss_usd.lte(this.target_max_loss_usd) &&
      report.recall >= this.target_min_recall &&
      report.over_refusal_rate <= this.target_max_over_refusal
    );
  }

  public canAdvanceTo(targetStage: IterationStage): WaterfallGateDecision {
    for (const st of ALL_STAGES) {
      if (st < targetStage) {
        const rec = this.records.get(st);
        if (rec && this.meetsTarget(rec.report)) {
          return Object.freeze({
            allowed: targetStage !== IterationStage.DISTILLATION_FINETUNE,
            recommended_next_stage: null,
            reason: `Business target already met at Stage ${st} (${IterationStage[st]}); skip unnecessary Stage ${targetStage}.`,
            missing_prerequisite_stages: Object.freeze([]),
            target_met: true,
          });
        }
      }
    }

    if (targetStage === IterationStage.DISTILLATION_FINETUNE) {
      const missing = PRE_FINETUNE_STAGES.filter((st) => !this.records.has(st));
      if (missing.length > 0) {
        return Object.freeze({
          allowed: false,
          recommended_next_stage: missing[0]!,
          reason: `Premature fine-tuning blocked: complete stages [${missing.join(", ")}] before Stage 6 distillation/fine-tuning.`,
          missing_prerequisite_stages: Object.freeze(missing),
          target_met: false,
        });
      }
    }

    return Object.freeze({
      allowed: true,
      recommended_next_stage: targetStage,
      reason: `Stage ${targetStage} (${IterationStage[targetStage]}) permitted.`,
      missing_prerequisite_stages: Object.freeze([]),
      target_met: false,
    });
  }

  public recordStage(
    stage: IterationStage,
    options: {
      label: string;
      report: ClassificationEconomicsReport;
      unitCostPer1kUsd?: Rational;
      avgLatencyMs?: number;
      notes?: string;
      allowOverride?: boolean;
    },
  ): WaterfallStageRecord {
    const gate = this.canAdvanceTo(stage);
    if (!gate.allowed && !options.allowOverride) {
      throw new TerminalBusinessError(gate.reason, {
        errorCode: "PREMATURE_FINETUNE_BLOCKED",
      });
    }
    const rec: WaterfallStageRecord = Object.freeze({
      stage,
      label: options.label,
      report: options.report,
      unit_cost_per_1k_usd: options.unitCostPer1kUsd ?? Rational.ZERO,
      avg_latency_ms: Number((options.avgLatencyMs ?? 0.0).toFixed(2)),
      notes: options.notes ?? "",
    });
    this.records.set(stage, rec);
    return rec;
  }

  public recommendNextStep(): WaterfallGateDecision {
    for (const st of ALL_STAGES) {
      const rec = this.records.get(st);
      if (rec && this.meetsTarget(rec.report)) {
        return Object.freeze({
          allowed: true,
          recommended_next_stage: null,
          reason: `Target met at Stage ${st} (${IterationStage[st]}); freeze and promote to CI gate.`,
          missing_prerequisite_stages: Object.freeze([]),
          target_met: true,
        });
      }
    }
    for (const st of ALL_STAGES) {
      if (!this.records.has(st)) {
        return Object.freeze({
          allowed: true,
          recommended_next_stage: st,
          reason: `Target unmet; advance next to Stage ${st} (${IterationStage[st]}).`,
          missing_prerequisite_stages: Object.freeze([]),
          target_met: false,
        });
      }
    }
    return Object.freeze({
      allowed: true,
      recommended_next_stage: null,
      reason: "All 6 waterfall stages evaluated; inspect error slices or route residual cases to HITL.",
      missing_prerequisite_stages: Object.freeze([]),
      target_met: false,
    });
  }

  public summary(): Record<string, unknown> {
    const ordered = ALL_STAGES.map((st) => this.records.get(st)).filter(
      (r): r is WaterfallStageRecord => r !== undefined,
    );
    const baselineLoss = ordered.length > 0 ? ordered[0]!.report.total_loss_usd : Rational.ZERO;
    let bestRec: WaterfallStageRecord | null = ordered[0] ?? null;
    for (const r of ordered.slice(1)) {
      if (
        bestRec === null ||
        r.report.total_loss_usd.lt(bestRec.report.total_loss_usd) ||
        (r.report.total_loss_usd.equals(bestRec.report.total_loss_usd) &&
          r.unit_cost_per_1k_usd.lt(bestRec.unit_cost_per_1k_usd))
      ) {
        bestRec = r;
      }
    }
    return {
      recorded_stages: ordered.map((r) => Number(r.stage)),
      best_stage: bestRec ? Number(bestRec.stage) : null,
      target_met: ordered.some((r) => this.meetsTarget(r.report)),
      stages: ordered.map((r) => ({
        stage: Number(r.stage),
        name: IterationStage[r.stage],
        label: r.label,
        total_loss_usd: r.report.total_loss_usd.toString(),
        loss_delta_vs_baseline_usd: r.report.total_loss_usd.sub(baselineLoss).toString(),
        recall: r.report.recall,
        precision: r.report.precision,
        over_refusal_rate: r.report.over_refusal_rate,
        ece: r.report.ece,
        unit_cost_per_1k_usd: r.unit_cost_per_1k_usd.toString(),
        avg_latency_ms: r.avg_latency_ms,
        notes: r.notes,
      })),
    };
  }
}
