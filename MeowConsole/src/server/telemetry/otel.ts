/**
 * OTel GenAI SemConv + W3C `traceparent` Telemetry & Feedback Store (Ch15).
 *
 * Enforces all 4 OTel streaming/billing traps:
 * 1. Privacy Default: `contentMode = "metadata_only"` (NEVER logs raw prompts/PII).
 * 2. Streaming `UNSET` status is NORMAL — alerts ONLY on `ERROR` or `stop_reason = "length"`.
 * 3. Single-Side `SERVER` cost accounting (prevents CLIENT + SERVER 2x double-billing).
 * 4. Explicit + Implicit Feedback Score attachment bound to `traceId`.
 */

import { randomBytes } from "node:crypto";

export interface W3CTraceContext {
  readonly traceId: string;
  readonly spanId: string;
  readonly traceparent: string;
}

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseOrCreateTraceparent(incoming?: string | null): W3CTraceContext {
  if (incoming) {
    const m = TRACEPARENT_RE.exec(incoming.trim().toLowerCase());
    if (m) {
      const traceId = m[1]!;
      const childSpanId = randomBytes(8).toString("hex");
      return {
        traceId,
        spanId: childSpanId,
        traceparent: `00-${traceId}-${childSpanId}-01`,
      };
    }
  }
  const traceId = randomBytes(16).toString("hex");
  const spanId = randomBytes(8).toString("hex");
  return {
    traceId,
    spanId,
    traceparent: `00-${traceId}-${spanId}-01`,
  };
}

export interface GenAiSpanRecord {
  readonly traceId: string;
  readonly spanId: string;
  readonly operation: string;
  readonly backend: string;
  readonly tenantId: string;
  readonly spanKind: "SERVER" | "CLIENT";
  /** Streaming spans naturally end `UNSET`; alert ONLY on `ERROR` or `stopReason === "length"`! */
  readonly status: "UNSET" | "OK" | "ERROR";
  readonly stopReason?: string;
  readonly contentMode: "metadata_only";
  readonly ttftMs?: number;
  readonly durationMs: number;
  readonly costMicroUsd: string;
  readonly cacheHitRatio: number;
  readonly alertTriggered: boolean;
  readonly alertReason?: string;
  readonly createdAt: string;
}

export interface FeedbackScoreRecord {
  readonly traceId: string;
  readonly runId: string;
  readonly tenantId: string;
  readonly kind: "explicit_thumbs" | "operator_edit_diff" | "approval_rejection" | "implicit_frustration";
  readonly score: number; // 0.0 to 1.0
  readonly reason?: string;
  readonly createdAt: string;
}

export class TelemetryRecorder {
  private readonly spans: GenAiSpanRecord[] = [];
  private readonly feedbacks: FeedbackScoreRecord[] = [];
  private readonly maxSpans = 200;

  recordSpan(input: Omit<GenAiSpanRecord, "contentMode" | "alertTriggered" | "alertReason" | "createdAt">): GenAiSpanRecord {
    let alertTriggered = false;
    let alertReason: string | undefined;

    // Ch15 §15.2 Trap 2: Streaming UNSET is NORMAL; alert ONLY on ERROR, max_tokens, or TTFT>3000ms
    if (input.status === "ERROR") {
      alertTriggered = true;
      alertReason = "SPAN_ERROR";
    } else if (input.stopReason === "length" || input.stopReason === "max_tokens") {
      alertTriggered = true;
      alertReason = "MAX_TOKENS_TRUNCATION";
    } else if (input.ttftMs !== undefined && input.ttftMs > 3000) {
      alertTriggered = true;
      alertReason = "TTFT_SLA_BREACH";
    }

    const record: GenAiSpanRecord = {
      ...input,
      contentMode: "metadata_only",
      alertTriggered,
      alertReason,
      createdAt: new Date().toISOString(),
    };
    this.spans.unshift(record);
    if (this.spans.length > this.maxSpans) {
      this.spans.pop();
    }
    return record;
  }

  recordFeedback(score: Omit<FeedbackScoreRecord, "createdAt">): FeedbackScoreRecord {
    const rec: FeedbackScoreRecord = {
      ...score,
      createdAt: new Date().toISOString(),
    };
    this.feedbacks.unshift(rec);
    if (this.feedbacks.length > 200) {
      this.feedbacks.pop();
    }
    return rec;
  }

  /** Ch15 §15.2 Trap 3: Single-Side `SERVER` Cost Accounting (NEVER double-count CLIENT spans!). */
  getTotalServerCostMicroUsd(tenantId: string): bigint {
    let total = 0n;
    for (const s of this.spans) {
      if (s.tenantId === tenantId && s.spanKind === "SERVER") {
        total += BigInt(s.costMicroUsd || "0");
      }
    }
    return total;
  }

  listSpans(tenantId: string, limit = 40): GenAiSpanRecord[] {
    return this.spans.filter((s) => s.tenantId === tenantId).slice(0, limit);
  }

  listFeedbacks(tenantId: string, limit = 40): FeedbackScoreRecord[] {
    return this.feedbacks.filter((f) => f.tenantId === tenantId).slice(0, limit);
  }

  /**
   * Correlates tenant spans & explicit/implicit feedback records by `traceId` into
   * NDJSON (JSONL) strictly preserving `contentMode: "metadata_only"` (zero raw prompts or PII).
   */
  exportEvalDatasetJsonl(tenantId: string, limit = 200): string {
    const tenantSpans = this.spans.filter((s) => s.tenantId === tenantId).slice(0, limit);
    const tenantFeedbacks = this.feedbacks.filter((f) => f.tenantId === tenantId).slice(0, limit);
    const feedbackByTrace = new Map<string, FeedbackScoreRecord[]>();
    for (const fb of tenantFeedbacks) {
      const list = feedbackByTrace.get(fb.traceId) ?? [];
      list.push(fb);
      feedbackByTrace.set(fb.traceId, list);
    }

    const emittedTraces = new Set<string>();
    const lines: string[] = [];

    for (const span of tenantSpans) {
      emittedTraces.add(span.traceId);
      const attachedFeedbacks = feedbackByTrace.get(span.traceId) ?? [];
      lines.push(
        JSON.stringify({
          schema_version: "meowconsole.eval_case.v1",
          content_mode: "metadata_only",
          tenant_id: span.tenantId,
          trace_id: span.traceId,
          span_id: span.spanId,
          operation: span.operation,
          backend: span.backend,
          status: span.status,
          stop_reason: span.stopReason ?? null,
          ttft_ms: span.ttftMs ?? null,
          duration_ms: span.durationMs,
          cost_micro_usd: span.costMicroUsd,
          cache_hit_ratio: span.cacheHitRatio,
          alert_triggered: span.alertTriggered,
          alert_reason: span.alertReason ?? null,
          feedbacks: attachedFeedbacks.map((f) => ({
            kind: f.kind,
            score: f.score,
            reason: f.reason ?? "",
            run_id: f.runId,
            created_at: f.createdAt,
          })),
          created_at: span.createdAt,
        }),
      );
    }

    // Include feedback-only traces (e.g. standalone approval rejections / implicit frustration)
    for (const [traceId, fbs] of feedbackByTrace.entries()) {
      if (emittedTraces.has(traceId)) continue;
      lines.push(
        JSON.stringify({
          schema_version: "meowconsole.eval_case.v1",
          content_mode: "metadata_only",
          tenant_id: tenantId,
          trace_id: traceId,
          span_id: null,
          operation: "feedback_only",
          backend: "meowconsole",
          status: "UNSET",
          stop_reason: null,
          ttft_ms: null,
          duration_ms: 0,
          cost_micro_usd: "0",
          cache_hit_ratio: 0,
          alert_triggered: fbs.some((f) => f.score < 0.5),
          alert_reason: fbs.some((f) => f.score < 0.5) ? "NEGATIVE_FEEDBACK" : null,
          feedbacks: fbs.map((f) => ({
            kind: f.kind,
            score: f.score,
            reason: f.reason ?? "",
            run_id: f.runId,
            created_at: f.createdAt,
          })),
          created_at: fbs[0]?.createdAt ?? new Date().toISOString(),
        }),
      );
    }

    return lines.join("\n");
  }
}
