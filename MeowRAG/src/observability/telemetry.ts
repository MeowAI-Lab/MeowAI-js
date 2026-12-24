/**
 * OTel GenAI Semantic Conventions Telemetry with Five Production Guardrails (Ch 15 / Ch 17).
 */

import crypto from "node:crypto";

import { Rational } from "@meowai/core";

import type { TokenUsage } from "../domain/models.js";

export type ContentExportMode = "metadata_only" | "redacted_sample";
export type SpanKindType = "SERVER" | "CLIENT" | "INTERNAL";
export type SpanStatusType = "OK" | "ERROR" | "UNSET";

export const REGISTERED_TOOL_LABELS: ReadonlySet<string> = new Set([
  "kb_search",
  "kb_outline",
  "kb_fetch",
  "kb_grep",
  "kb_ask",
  "kb_sql_query",
  "kb_graph_global",
  "track0_sql",
  "wiki_map",
  "wiki_search",
  "wiki_read_page",
  "wiki_read_raw",
  "wiki_query",
  "wiki_lint",
  "wiki_ingest_source",
  "wiki_propose_edit",
  "wiki_file_back",
]);

export const REGISTERED_ROUTE_LABELS: ReadonlySet<string> = new Set([
  "faq_cache_hit",
  "track0_sql",
  "fast_grep_rag",
  "direct_rag",
  "clarify_or_deep",
  "agentic_rag",
  "wiki_standalone",
]);

export const REGISTERED_WIKI_OPS: ReadonlySet<string> = new Set([
  "ingest",
  "query",
  "lint",
  "dream",
  "file_back",
  "retract",
  "edit",
  "rollback",
]);

export function sanitizeMetricLabel(
  value: string,
  options: { allowed: ReadonlySet<string> },
): string {
  const cleaned = value.trim();
  return options.allowed.has(cleaned) ? cleaned : "_unregistered_";
}

export interface GenAISpanRecord {
  readonly trace_id: string;
  readonly run_id: string;
  readonly tenant_id: string;
  readonly operation_name: string;
  readonly span_kind: SpanKindType;
  readonly status: SpanStatusType;
  readonly attributes: Record<string, unknown>;
  readonly ttlt_ms: number;
  readonly ttft_ms: number;
  readonly cost_usd: Rational;
  readonly completed_task: boolean;
  readonly refused: boolean;
  readonly citation_failed: boolean;
}

export class GenAITelemetryRecorder {
  private readonly contentMode: ContentExportMode;
  private readonly highCost: Rational;
  private readonly highLatencyMs: number;
  private readonly normalSampleRate: number;
  private readonly maxSpans: number;
  private readonly _spans: GenAISpanRecord[] = [];
  private _totalBilledUsd: Rational = Rational.ZERO;
  private _completedTasks = 0;

  public constructor(options: {
    contentMode?: ContentExportMode;
    highCostThresholdUsd?: Rational | string;
    highLatencyMs?: number;
    normalSampleRate?: number;
    maxSpans?: number;
  } = {}) {
    this.contentMode = options.contentMode ?? "metadata_only";
    const hc = options.highCostThresholdUsd ?? Rational.fromString("0.05");
    this.highCost = typeof hc === "string" ? Rational.fromString(hc) : hc;
    this.highLatencyMs = options.highLatencyMs ?? 5000.0;
    this.normalSampleRate = options.normalSampleRate ?? 0.1;
    this.maxSpans = Math.max(64, Math.trunc(options.maxSpans ?? 5000));
  }

  public get spans(): GenAISpanRecord[] {
    return [...this._spans];
  }

  public get totalBilledUsd(): Rational {
    return this._totalBilledUsd;
  }

  public get costPerCompletedTask(): Rational {
    if (this._completedTasks === 0) return Rational.ZERO;
    return this._totalBilledUsd.div(Rational.of(this._completedTasks));
  }

  public recordSpan(params: {
    traceId: string;
    runId: string;
    tenantId: string;
    operationName: string;
    spanKind: SpanKindType;
    modelId?: string;
    route?: string;
    toolName?: string | null;
    usage?: TokenUsage | null;
    costUsd?: Rational;
    ttltMs?: number;
    ttftMs?: number;
    promptText?: string | null;
    answerText?: string | null;
    completedTask?: boolean;
    refused?: boolean;
    citationFailed?: boolean;
    streamClientCancelled?: boolean;
    errorCode?: string | null;
  }): GenAISpanRecord {
    let status: SpanStatusType;
    if (params.streamClientCancelled) status = "UNSET";
    else if (params.errorCode) status = "ERROR";
    else status = "OK";

    const attrs: Record<string, unknown> = {
      "gen_ai.operation.name": params.operationName,
      "gen_ai.request.model": params.modelId ?? "",
      "meowrag.tenant_id": params.tenantId,
      "meowrag.route": sanitizeMetricLabel(params.route ?? "agentic_rag", {
        allowed: REGISTERED_ROUTE_LABELS,
      }),
      "meowrag.content_mode": this.contentMode,
    };
    if (params.toolName != null) {
      attrs["meowrag.tool.name"] = sanitizeMetricLabel(params.toolName, {
        allowed: REGISTERED_TOOL_LABELS,
      });
    }
    if (params.errorCode) {
      attrs["error.type"] = params.errorCode;
    }

    let billedCost = Rational.ZERO;
    if (params.spanKind === "SERVER") {
      if (params.usage) {
        attrs["gen_ai.usage.input_tokens"] = params.usage.input_tokens;
        attrs["gen_ai.usage.output_tokens"] = params.usage.billableOutputTokens;
        attrs["gen_ai.usage.cache_read_input_tokens"] = params.usage.cache_read_input_tokens;
        attrs["gen_ai.usage.reasoning_tokens"] = params.usage.reasoning_tokens;
      }
      billedCost = params.costUsd ?? Rational.ZERO;
      this._totalBilledUsd = this._totalBilledUsd.add(billedCost);
      if (params.completedTask) {
        this._completedTasks += 1;
      }
    }

    if (params.promptText != null) {
      attrs["meowrag.prompt.chars"] = params.promptText.length;
      attrs["meowrag.prompt.sha256"] = crypto
        .createHash("sha256")
        .update(params.promptText, "utf8")
        .digest("hex")
        .slice(0, 16);
      if (this.contentMode === "redacted_sample") {
        attrs["gen_ai.prompt.sample"] = params.promptText.slice(0, 256);
      }
    }
    if (params.answerText != null) {
      attrs["meowrag.answer.chars"] = params.answerText.length;
      attrs["meowrag.answer.sha256"] = crypto
        .createHash("sha256")
        .update(params.answerText, "utf8")
        .digest("hex")
        .slice(0, 16);
      if (this.contentMode === "redacted_sample") {
        attrs["gen_ai.completion.sample"] = params.answerText.slice(0, 256);
      }
    }

    const rec: GenAISpanRecord = {
      trace_id: params.traceId,
      run_id: params.runId,
      tenant_id: params.tenantId,
      operation_name: params.operationName,
      span_kind: params.spanKind,
      status,
      attributes: attrs,
      ttlt_ms: params.ttltMs ?? 0.0,
      ttft_ms: params.ttftMs ?? 0.0,
      cost_usd: billedCost,
      completed_task: params.completedTask ?? false,
      refused: params.refused ?? false,
      citation_failed: params.citationFailed ?? false,
    };
    this._spans.push(rec);
    if (this._spans.length > this.maxSpans) {
      this._spans.splice(0, this._spans.length - this.maxSpans);
    }
    return rec;
  }

  public shouldTailSample(span: GenAISpanRecord): boolean {
    if (
      span.status === "ERROR" ||
      span.refused ||
      span.citation_failed ||
      span.cost_usd.gte(this.highCost) ||
      span.ttlt_ms >= this.highLatencyMs
    ) {
      return true;
    }
    const hex8 = crypto.createHash("sha256").update(span.trace_id, "utf8").digest("hex").slice(0, 8);
    const bucket = Number.parseInt(hex8, 16) / 0xffffffff;
    return bucket < this.normalSampleRate;
  }

  public latencyPercentiles(): Record<string, number> {
    const ttlts = this._spans
      .filter((s) => s.span_kind === "SERVER" && s.ttlt_ms > 0)
      .map((s) => s.ttlt_ms)
      .sort((a, b) => a - b);
    const ttfts = this._spans
      .filter((s) => s.span_kind === "SERVER" && s.ttft_ms > 0)
      .map((s) => s.ttft_ms)
      .sort((a, b) => a - b);

    const pct = (vals: number[], p: number): number => {
      if (vals.length === 0) return 0.0;
      const idx = Math.max(0, Math.min(vals.length - 1, Math.ceil(p * vals.length) - 1));
      return vals[idx] ?? 0.0;
    };

    return {
      p50_ttlt_ms: pct(ttlts, 0.5),
      p90_ttlt_ms: pct(ttlts, 0.9),
      p95_ttlt_ms: pct(ttlts, 0.95),
      p99_ttlt_ms: pct(ttlts, 0.99),
      p50_ttft_ms: pct(ttfts, 0.5),
      p90_ttft_ms: pct(ttfts, 0.9),
      p95_ttft_ms: pct(ttfts, 0.95),
      p99_ttft_ms: pct(ttfts, 0.99),
    };
  }

  public summary(options: { tenantId?: string | null } = {}): Record<string, unknown> {
    const tenantId = options.tenantId ?? null;
    const serverSpans = this._spans.filter(
      (s) => s.span_kind === "SERVER" && (tenantId === null || s.tenant_id === tenantId),
    );
    const total = serverSpans.length;
    const refusedCnt = serverSpans.filter((s) => s.refused).length;
    const citFailCnt = serverSpans.filter((s) => s.citation_failed).length;
    const faqHits = serverSpans.filter(
      (s) => s.attributes["meowrag.route"] === "faq_cache_hit",
    ).length;
    const tailSampled = serverSpans.filter((s) => this.shouldTailSample(s)).length;
    const completed = serverSpans.filter((s) => s.completed_task).length;
    let billed = Rational.ZERO;
    for (const s of serverSpans) billed = billed.add(s.cost_usd);
    const costPerTask = completed > 0 ? billed.div(Rational.of(completed)) : Rational.ZERO;
    return {
      tenant_id: tenantId ?? "all",
      total_server_spans: total,
      completed_tasks: completed,
      refusal_rate: total > 0 ? Number((refusedCnt / total).toFixed(4)) : 0.0,
      citation_failure_rate: total > 0 ? Number((citFailCnt / total).toFixed(4)) : 0.0,
      faq_cache_hit_rate: total > 0 ? Number((faqHits / total).toFixed(4)) : 0.0,
      tail_sampled_count: tailSampled,
      total_billed_usd: billed.toString(),
      cost_per_completed_task: costPerTask.toString(),
      latency_percentiles: this.latencyPercentiles(),
    };
  }

  public recordWikiSpan(params: {
    traceId: string;
    runId: string;
    tenantId: string;
    wikiOperation: string;
    spanKind?: SpanKindType;
    hopCount?: number;
    defectCount?: number;
    antiShrinkBlocked?: boolean;
    bm25ShortCircuit?: boolean;
    costUsd?: Rational;
    ttltMs?: number;
    completedTask?: boolean;
    refused?: boolean;
  }): GenAISpanRecord {
    const cleanOp = sanitizeMetricLabel(params.wikiOperation, { allowed: REGISTERED_WIKI_OPS });
    const span = this.recordSpan({
      traceId: params.traceId,
      runId: params.runId,
      tenantId: params.tenantId,
      operationName: `wiki.${cleanOp}`,
      spanKind: params.spanKind ?? "SERVER",
      route: "wiki_standalone",
      costUsd: params.costUsd,
      ttltMs: params.ttltMs,
      completedTask: params.completedTask ?? true,
      refused: params.refused ?? false,
    });
    span.attributes["wiki.operation"] = cleanOp;
    span.attributes["wiki.hop_count"] = params.hopCount ?? 0;
    span.attributes["wiki.lint.defect_count"] = params.defectCount ?? 0;
    span.attributes["wiki.anti_shrink_blocked"] = params.antiShrinkBlocked ?? false;
    span.attributes["wiki.bm25_short_circuit"] = params.bm25ShortCircuit ?? false;
    return span;
  }
}

export interface AuditFinding {
  readonly stage: "stage1_structural" | "stage2_anomaly";
  readonly severity: "HIGH" | "MEDIUM" | "LOW";
  readonly code: string;
  readonly run_id: string;
  readonly detail: string;
}

export class SecurityAuditReport {
  public readonly total_records_scanned: number;
  public readonly findings: AuditFinding[];

  public constructor(totalRecordsScanned: number, findings: AuditFinding[] = []) {
    this.total_records_scanned = totalRecordsScanned;
    this.findings = findings;
  }

  public get highSeverityCount(): number {
    return this.findings.filter((f) => f.severity === "HIGH").length;
  }

  public get passed(): boolean {
    return this.highSeverityCount === 0;
  }
}
