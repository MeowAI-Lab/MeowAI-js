/**
 * Off-Hot-Path Async Batch QA & Compliance Scoring Exporter (Stage 7 Ch17 — 50% Batch Discount).
 */

import crypto from "node:crypto";

import { FailClosedPiiRedactor } from "../governance/compliance.js";
import { utcNowIso } from "../models.js";

export interface BatchQaTaskRecord {
  readonly task_id: string;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly redacted_transcript: string;
  readonly diarized_speaker_count: number;
  readonly compliance_flags: string[];
  readonly estimated_realtime_cost_usd: number;
  readonly estimated_batch_cost_usd: number;
  readonly created_at: string;
}

export function batchQaTaskToJsonlDict(task: BatchQaTaskRecord): Record<string, unknown> {
  return {
    custom_id: task.task_id,
    method: "POST",
    url: "/v1/qa/batch",
    body: {
      session_id: task.session_id,
      tenant_id: task.tenant_id,
      redacted_transcript: task.redacted_transcript,
      diarized_speaker_count: task.diarized_speaker_count,
      compliance_flags: [...task.compliance_flags],
      created_at: task.created_at,
    },
    cost_estimate: {
      realtime_usd: task.estimated_realtime_cost_usd,
      batch_usd: task.estimated_batch_cost_usd,
    },
  };
}

export class AsyncBatchQaExporter {
  public readonly batch_discount_ratio: number;
  private readonly maxQueuedTasks: number;
  private readonly _tasks: BatchQaTaskRecord[] = [];

  public constructor(options: { batchDiscountRatio?: number; maxQueuedTasks?: number } = {}) {
    this.batch_discount_ratio = Math.max(0.1, Math.min(1.0, options.batchDiscountRatio ?? 0.5));
    this.maxQueuedTasks = Math.max(16, options.maxQueuedTasks ?? 2000);
  }

  public enqueueFromSession(input: {
    session_id: string;
    tenant_id: string;
    turn_texts: readonly string[];
    diarized_speaker_count?: number;
    compliance_flags?: readonly string[];
  }): BatchQaTaskRecord {
    const combined = input.turn_texts
      .map((t) => t.trim())
      .filter((t) => t.length > 0)
      .join("\n");
    const safeText = FailClosedPiiRedactor.redact(combined);
    const estTokens = Math.max(64, safeText.length * 2);
    const realtimeCost = Math.round((estTokens / 1_000_000.0) * 8.0 * 1_000_000) / 1_000_000;
    const batchCost = Math.round(realtimeCost * this.batch_discount_ratio * 1_000_000) / 1_000_000;
    const rec: BatchQaTaskRecord = Object.freeze({
      task_id: `bqa_${crypto.randomBytes(5).toString("hex")}`,
      session_id: input.session_id,
      tenant_id: input.tenant_id,
      redacted_transcript: safeText,
      diarized_speaker_count: input.diarized_speaker_count ?? 1,
      compliance_flags: [...(input.compliance_flags ?? [])],
      estimated_realtime_cost_usd: realtimeCost,
      estimated_batch_cost_usd: batchCost,
      created_at: utcNowIso(),
    });
    this._tasks.push(rec);
    if (this._tasks.length > this.maxQueuedTasks) {
      this._tasks.splice(0, this._tasks.length - this.maxQueuedTasks);
    }
    return rec;
  }

  public exportJsonl(): string {
    return this._tasks.map((t) => JSON.stringify(batchQaTaskToJsonlDict(t))).join("\n");
  }

  public get tasks(): BatchQaTaskRecord[] {
    return [...this._tasks];
  }

  public get stats(): Record<string, unknown> {
    const rtSum = this._tasks.reduce((acc, t) => acc + t.estimated_realtime_cost_usd, 0);
    const btSum = this._tasks.reduce((acc, t) => acc + t.estimated_batch_cost_usd, 0);
    const round6 = (v: number): number => Math.round(v * 1_000_000) / 1_000_000;
    return {
      queued_tasks: this._tasks.length,
      batch_discount_ratio: this.batch_discount_ratio,
      estimated_realtime_cost_usd: round6(rtSum),
      estimated_batch_cost_usd: round6(btSum),
      estimated_savings_usd: round6(Math.max(0.0, rtSum - btSum)),
    };
  }
}
