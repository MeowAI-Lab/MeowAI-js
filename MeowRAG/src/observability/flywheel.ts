/**
 * Operational Self-Evolution Flywheel: Feedback Store, Run Traces & Blind-Spot Clustering (Stage 7C).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  FAULT_CATALOG,
  classifyFailureP01P12,
  type FaultCode,
} from "../evals/diagnostics.js";

export type SignalType =
  | "thumbs_up"
  | "thumbs_down"
  | "low_confidence_refusal"
  | "human_escalation";

export interface FeedbackSignal {
  readonly signal_id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  readonly run_id: string;
  readonly signal_type: SignalType;
  readonly question: string;
  readonly comment: string;
  readonly refusal_reason: string | null;
  readonly fault_code: FaultCode | null;
  readonly created_at: string;
}

export interface RunTraceRecord {
  readonly run_id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  readonly question: string;
  readonly route: string;
  readonly refused: boolean;
  readonly refusal_reason: string | null;
  readonly turns_used: number;
  readonly cost_usd_exact: string;
  readonly ttlt_ms: number;
  readonly citation_count: number;
  readonly citation_verified: boolean;
  readonly cited_tenant_ids: readonly string[];
  readonly retrieval_ledger: Record<string, unknown>;
  readonly created_at: string;
}

export interface BlindSpotCluster {
  readonly cluster_id: string;
  readonly topic_label: string;
  readonly count: number;
  readonly impact_score: number;
  readonly dominant_fault_code: FaultCode;
  readonly representative_question: string;
  readonly sample_run_ids: readonly string[];
  readonly signal_types: readonly string[];
  readonly recommended_steward_action: string;
}

export function createFeedbackSignal(
  input: Omit<FeedbackSignal, "signal_id" | "created_at" | "question" | "comment" | "refusal_reason" | "fault_code"> & {
    signal_id?: string;
    question?: string;
    comment?: string;
    refusal_reason?: string | null;
    fault_code?: FaultCode | null;
    created_at?: string;
  },
): FeedbackSignal {
  return {
    signal_id: input.signal_id ?? `fb_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    user_id: input.user_id,
    run_id: input.run_id,
    signal_type: input.signal_type,
    question: input.question ?? "",
    comment: input.comment ?? "",
    refusal_reason: input.refusal_reason ?? null,
    fault_code: input.fault_code ?? null,
    created_at: input.created_at ?? new Date().toISOString(),
  };
}

function tokenizeForCluster(text: string): Set<string> {
  const norm = text.normalize("NFKC").toLowerCase();
  const tokens = new Set<string>();
  for (const m of norm.matchAll(/[a-z0-9]+(?:[-_][a-z0-9]+)*/g)) {
    if (m[0]) tokens.add(m[0]);
  }
  for (const m of norm.matchAll(/[\u4e00-\u9fff]+/g)) {
    const run = m[0] ?? "";
    if (run.length === 1) {
      tokens.add(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.add(run.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

export function clusterKnowledgeBlindSpots(
  signals: readonly FeedbackSignal[],
  options: { similarityThreshold?: number } = {},
): BlindSpotCluster[] {
  const threshold = options.similarityThreshold ?? 0.35;
  const negative = signals.filter(
    (s) =>
      s.signal_type === "thumbs_down" ||
      s.signal_type === "low_confidence_refusal" ||
      s.signal_type === "human_escalation",
  );
  if (negative.length === 0) return [];

  const groups: Array<{ tokens: Set<string>; items: FeedbackSignal[] }> = [];
  for (const sig of negative) {
    const qToks = tokenizeForCluster(
      sig.question || sig.comment || sig.refusal_reason || "unknown",
    );
    let placed = false;
    for (const grp of groups) {
      let inter = 0;
      for (const t of qToks) {
        if (grp.tokens.has(t)) inter += 1;
      }
      const unionSize = grp.tokens.size + qToks.size - inter;
      const sim = unionSize > 0 ? inter / unionSize : 0.0;
      if (sim >= threshold) {
        grp.items.push(sig);
        for (const t of qToks) grp.tokens.add(t);
        placed = true;
        break;
      }
    }
    if (!placed) {
      groups.push({ tokens: new Set(qToks), items: [sig] });
    }
  }

  groups.sort((a, b) => b.items.length - a.items.length);
  const totalNeg = negative.length;

  return groups.map((grp, idx) => {
    const faultCounter = new Map<FaultCode, number>();
    for (const it of grp.items) {
      const code: FaultCode = it.fault_code ?? "P04";
      faultCounter.set(code, (faultCounter.get(code) ?? 0) + 1);
    }
    const dominantCode = [...faultCounter.entries()].sort((a, b) => b[1] - a[1])[0]![0];
    const repQ = grp.items[0]!.question || grp.items[0]!.comment || "(未记录问题)";
    const topic = repQ.length > 48 ? `${repQ.slice(0, 48)}...` : repQ;
    const spec = FAULT_CATALOG[dominantCode];
    const sigTypes = [...new Set(grp.items.map((it) => it.signal_type))].sort();
    return {
      cluster_id: `bs_${String(idx + 1).padStart(3, "0")}`,
      topic_label: topic,
      count: grp.items.length,
      impact_score: Number((grp.items.length / totalNeg).toFixed(4)),
      dominant_fault_code: dominantCode,
      representative_question: repQ,
      sample_run_ids: grp.items.slice(0, 5).map((it) => it.run_id),
      signal_types: sigTypes,
      recommended_steward_action: `[${dominantCode} ${spec.title}] 知识主理人审订补充/更新标准文档后并入黄金回归集；工程侧建议：${spec.minimal_structural_fix}`,
    };
  });
}

export function exportGoldenRegressionJsonl(
  clusters: readonly BlindSpotCluster[],
  options: { tenantId?: string } = {},
): string {
  const tenantId = options.tenantId ?? "tenant_default";
  return clusters
    .map((cl, idx) =>
      JSON.stringify({
        id: `golden_${cl.cluster_id}_${String(idx + 1).padStart(3, "0")}`,
        question: cl.representative_question,
        expected_doc_ids: [],
        expected_keywords: [],
        ground_truths: [],
        tenant_id: tenantId,
        acl_roles: ["public"],
        source_fault_code: cl.dominant_fault_code,
        source_run_ids: cl.sample_run_ids,
      }),
    )
    .join("\n");
}

export class FeedbackStore {
  private readonly maxTraces: number;
  private readonly maxSignals: number;
  private readonly traces = new Map<string, RunTraceRecord>();
  private signals: FeedbackSignal[] = [];
  private db: DatabaseSync | null = null;

  public constructor(
    options: {
      sqlitePath?: string | null;
      maxInMemoryTraces?: number;
      maxInMemorySignals?: number;
    } = {},
  ) {
    this.maxTraces = Math.max(64, Math.trunc(options.maxInMemoryTraces ?? 5000));
    this.maxSignals = Math.max(64, Math.trunc(options.maxInMemorySignals ?? 10000));
    const sp = options.sqlitePath;
    if (sp && sp !== ":memory:") {
      fs.mkdirSync(path.dirname(sp), { recursive: true });
      this.db = new DatabaseSync(sp);
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS run_traces (
          tenant_id  TEXT NOT NULL,
          run_id     TEXT NOT NULL,
          payload    TEXT NOT NULL,
          created_at TEXT NOT NULL,
          PRIMARY KEY (tenant_id, run_id)
        );
        CREATE TABLE IF NOT EXISTS feedback_signals (
          signal_id  TEXT PRIMARY KEY,
          tenant_id  TEXT NOT NULL,
          run_id     TEXT NOT NULL,
          payload    TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
      `);
      const traceRows = this.db
        .prepare("SELECT payload FROM run_traces ORDER BY created_at DESC LIMIT ?")
        .all(this.maxTraces) as Array<{ payload: string }>;
      for (const row of traceRows.reverse()) {
        const rec = JSON.parse(row.payload) as RunTraceRecord;
        this.traces.set(this.key(rec.tenant_id, rec.run_id), rec);
      }
      const sigRows = this.db
        .prepare("SELECT payload FROM feedback_signals ORDER BY created_at DESC LIMIT ?")
        .all(this.maxSignals) as Array<{ payload: string }>;
      for (const row of sigRows.reverse()) {
        this.signals.push(JSON.parse(row.payload) as FeedbackSignal);
      }
    }
  }

  private key(tenantId: string, runId: string): string {
    return `${tenantId}\0${runId}`;
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public recordRunTrace(trace: RunTraceRecord): void {
    const k = this.key(trace.tenant_id, trace.run_id);
    if (this.traces.has(k)) this.traces.delete(k);
    this.traces.set(k, trace);
    while (this.traces.size > this.maxTraces) {
      const oldest = this.traces.keys().next();
      if (oldest.done) break;
      this.traces.delete(oldest.value);
    }
    if (this.db !== null) {
      this.db
        .prepare(
          `INSERT INTO run_traces (tenant_id, run_id, payload, created_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT (tenant_id, run_id) DO UPDATE SET
             payload = excluded.payload,
             created_at = excluded.created_at`,
        )
        .run(trace.tenant_id, trace.run_id, JSON.stringify(trace), trace.created_at);
    }

    if (trace.refused) {
      const sigType: SignalType =
        trace.refusal_reason === "HUMAN_ESCALATION_REQUIRED"
          ? "human_escalation"
          : "low_confidence_refusal";
      const diag = classifyFailureP01P12(trace as unknown as Record<string, unknown>);
      this.recordFeedback(
        createFeedbackSignal({
          tenant_id: trace.tenant_id,
          user_id: trace.user_id,
          run_id: trace.run_id,
          signal_type: sigType,
          question: trace.question,
          refusal_reason: trace.refusal_reason,
          fault_code: diag.code,
        }),
      );
    }
  }

  public getRunTrace(tenantId: string, runId: string): RunTraceRecord | null {
    return this.traces.get(this.key(tenantId, runId)) ?? null;
  }

  public listRunTraces(tenantId: string, options: { limit?: number } = {}): RunTraceRecord[] {
    const safeLimit = Math.max(1, Math.min(2000, Math.trunc(options.limit ?? 200)));
    const items = [...this.traces.values()].filter((t) => t.tenant_id === tenantId);
    return items.reverse().slice(0, safeLimit);
  }

  public recordFeedback(signal: FeedbackSignal): FeedbackSignal {
    this.signals.push(signal);
    if (this.signals.length > this.maxSignals) {
      this.signals = this.signals.slice(-this.maxSignals);
    }
    if (this.db !== null) {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO feedback_signals (signal_id, tenant_id, run_id, payload, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(signal.signal_id, signal.tenant_id, signal.run_id, JSON.stringify(signal), signal.created_at);
    }
    return signal;
  }

  public listFeedback(
    tenantId: string,
    options: { signalTypes?: ReadonlySet<string> | null; limit?: number } = {},
  ): FeedbackSignal[] {
    const safeLimit = Math.max(1, Math.min(5000, Math.trunc(options.limit ?? 500)));
    const items = this.signals.filter(
      (s) =>
        s.tenant_id === tenantId &&
        (!options.signalTypes || options.signalTypes.has(s.signal_type)),
    );
    return items.reverse().slice(0, safeLimit);
  }
}
