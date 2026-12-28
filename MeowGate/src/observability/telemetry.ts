/**
 * Observability: W3C traceparent child-span stitching, single-side cost accounting, tail sampling & $/1000 items.
 */

import {
  MeowSpanRecord,
  type OtlpHttpSpanExporter,
  Rational,
  TailBasedSampler as CoreTailBasedSampler,
  computeUnitEconomics,
  formatW3cTraceparent,
  parseW3cTraceparent,
  sanitizeMetricLabel,
} from "@meowai/core";

import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import {
  EarlyDegradationMonitor,
  type EarlyDegradationReport,
} from "./drift-monitor.js";

export { formatW3cTraceparent, parseW3cTraceparent, sanitizeMetricLabel };

export interface GenAISpanRecord {
  readonly trace_id: string;
  readonly span_id: string;
  readonly parent_span_id: string | null;
  readonly span_kind: "SERVER" | "CLIENT";
  readonly operation_name: string;
  readonly status: "OK" | "ERROR" | "UNSET";
  readonly duration_ms: number;
  readonly cost_usd: string;
  readonly attributes: Record<string, unknown>;
  readonly content_mode: "metadata_only" | "scrubbed";
}

export class TailBasedSampler {
  public readonly base_sample_rate: number;
  public readonly slow_ms_threshold: number;
  private readonly core: CoreTailBasedSampler;

  public constructor(options: { baseSampleRate?: number; slowMsThreshold?: number } = {}) {
    this.base_sample_rate = options.baseSampleRate ?? 0.1;
    this.slow_ms_threshold = options.slowMsThreshold ?? 2000.0;
    this.core = new CoreTailBasedSampler({
      baseSampleRate: this.base_sample_rate,
      slowMsThreshold: this.slow_ms_threshold,
    });
  }

  public shouldKeep(
    span: GenAISpanRecord,
    options: { rngUnit: number; negativeFeedback?: boolean; overBudget?: boolean },
  ): boolean {
    const attrs = span.attributes;
    if (attrs["meowgate.guardrail.action"] === "deny") {
      return true;
    }
    const score = attrs["meowgate.judge.score"];
    if (typeof score === "number" && score < 0.5) {
      return true;
    }
    return this.core.shouldKeep({
      status: span.status,
      durationMs: span.duration_ms,
      attributes: attrs,
      rngUnit: options.rngUnit,
      negativeFeedback: options.negativeFeedback,
      overBudget: options.overBudget,
    });
  }
}

export class MeowGateTelemetry {
  public readonly env: DeterministicEnv;
  public readonly sampler: TailBasedSampler;
  public readonly drift_monitor: EarlyDegradationMonitor;
  public readonly content_mode: "metadata_only" | "scrubbed";
  public readonly allowed_models: ReadonlySet<string>;
  private readonly buffer: GenAISpanRecord[] = [];
  public readonly exported_spans: GenAISpanRecord[] = [];
  private readonly maxBufferSize: number;
  private readonly maxExportedSpans: number;
  public total_requests = 0;
  public zero_llm_requests = 0;
  public completed_items = 0;
  public error_count = 0;
  public total_server_cost_usd: Rational = Rational.ZERO;
  public flushed_batches = 0;

  public constructor(
    options: {
      env?: DeterministicEnv;
      sampler?: TailBasedSampler;
      driftMonitor?: EarlyDegradationMonitor;
      contentMode?: "metadata_only" | "scrubbed";
      allowedModels?: ReadonlySet<string>;
      maxBufferSize?: number;
      maxExportedSpans?: number;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.live();
    this.sampler = options.sampler ?? new TailBasedSampler();
    this.drift_monitor = options.driftMonitor ?? new EarlyDegradationMonitor();
    this.content_mode = options.contentMode ?? "metadata_only";
    this.maxBufferSize = Math.max(100, options.maxBufferSize ?? 10_000);
    this.maxExportedSpans = Math.max(100, options.maxExportedSpans ?? 10_000);
    this.allowed_models =
      options.allowedModels ??
      new Set([
        "system1-fast",
        "system1-jev",
        "decisions-api",
        "encoder-deberta",
        "gpt-oss-safeguard",
        "fast-mini",
        "balanced-sonnet",
        "frontier-strong",
        "deterministic",
        "zero_llm_fts5",
        "zero_llm_meowwiki_probe",
        "encoder_prototype",
        "semantic_embedding",
      ]);
  }

  public recordSpan(options: {
    operationName: string;
    spanKind?: "SERVER" | "CLIENT";
    incomingTraceparent?: string | null;
    status?: "OK" | "ERROR" | "UNSET";
    durationMs?: number;
    costUsd?: Rational;
    modelLabel?: string;
    tenantId?: string;
    cacheHit?: boolean;
    extraAttributes?: Record<string, unknown> | null;
    promptTextForHash?: string | null;
  }): [GenAISpanRecord, string] {
    const spanKind = options.spanKind ?? "SERVER";
    const status = options.status ?? "OK";
    const durationMs = options.durationMs ?? 1.0;
    const costUsd = options.costUsd ?? Rational.ZERO;
    const modelLabel = options.modelLabel ?? "deterministic";
    const tenantId = options.tenantId ?? "default";
    const cacheHit = options.cacheHit ?? false;

    const parsed = parseW3cTraceparent(options.incomingTraceparent);
    const traceId = parsed ? parsed[0] : sha256Hex(this.env.id_gen.nextId("tr")).slice(0, 32);
    const parentSpanId = parsed ? parsed[1] : null;
    const spanId = sha256Hex(this.env.id_gen.nextId("sp")).slice(0, 16);

    const safeModel = sanitizeMetricLabel(modelLabel, { allowlist: this.allowed_models });
    const attrs: Record<string, unknown> = {
      "gen_ai.operation.name": options.operationName,
      "gen_ai.request.model": safeModel,
      "tenant.id": tenantId,
      "cache.hit": cacheHit,
    };

    if (options.promptTextForHash != null) {
      attrs["prompt.sha256"] = sha256Hex(options.promptTextForHash).slice(0, 16);
      attrs["prompt.chars"] = options.promptTextForHash.length;
    }

    if (options.extraAttributes) {
      for (const [k, v] of Object.entries(options.extraAttributes)) {
        if (
          this.content_mode === "metadata_only" &&
          (k === "prompt" || k === "raw_input" || k === "raw_output")
        ) {
          continue;
        }
        attrs[k] = v;
      }
    }

    if (spanKind === "SERVER") {
      this.total_requests += 1;
      if (
        safeModel === "deterministic" ||
        safeModel === "zero_llm_fts5" ||
        safeModel === "zero_llm_meowwiki_probe" ||
        safeModel === "encoder_prototype" ||
        safeModel === "semantic_embedding" ||
        safeModel === "encoder-deberta"
      ) {
        this.zero_llm_requests += 1;
      }
      if (status === "ERROR") {
        this.error_count += 1;
      } else {
        this.completed_items += 1;
      }
      this.total_server_cost_usd = this.total_server_cost_usd.add(costUsd);
    }

    const rec: GenAISpanRecord = Object.freeze({
      trace_id: traceId,
      span_id: spanId,
      parent_span_id: parentSpanId,
      span_kind: spanKind,
      operation_name: options.operationName,
      status,
      duration_ms: Number(durationMs.toFixed(3)),
      cost_usd: spanKind === "SERVER" ? costUsd.toString() : "0",
      attributes: attrs,
      content_mode: this.content_mode,
    });

    if (this.sampler.shouldKeep(rec, { rngUnit: this.env.rng.random() })) {
      this.buffer.push(rec);
      if (this.buffer.length > this.maxBufferSize) {
        this.buffer.splice(0, this.buffer.length - this.maxBufferSize);
      }
    }
    return [rec, formatW3cTraceparent(traceId, spanId)];
  }

  public flush(): number {
    const count = this.buffer.length;
    if (count > 0) {
      this.exported_spans.push(...this.buffer);
      if (this.exported_spans.length > this.maxExportedSpans) {
        this.exported_spans.splice(0, this.exported_spans.length - this.maxExportedSpans);
      }
      this.buffer.length = 0;
      this.flushed_batches += 1;
    }
    return count;
  }

  public async exportToOtlp(exporter: OtlpHttpSpanExporter): Promise<Record<string, unknown>> {
    const batch = this.buffer.length > 0 ? [...this.buffer] : [...this.exported_spans];
    if (this.buffer.length > 0) {
      this.flush();
    }
    const otelSpans = batch.map(
      (rec) =>
        new MeowSpanRecord({
          spanId: rec.span_id,
          traceId: rec.trace_id,
          parentSpanId: rec.parent_span_id,
          name: rec.operation_name,
          kind: rec.span_kind,
          status: rec.status,
          attributes: {
            ...rec.attributes,
            "meowgate.cost_usd": rec.cost_usd,
            "meowgate.duration_ms": rec.duration_ms,
          },
        }),
    );
    return exporter.exportSpans(otelSpans);
  }

  public recordDecisionSpan(options: {
    operationName: string;
    label: string;
    confidence: number;
    abstained?: boolean;
    escalated?: boolean;
    jsonValid?: boolean;
    degradationLevel?: string;
    durationMs?: number;
    costUsd?: Rational;
    modelLabel?: string;
    tenantId?: string;
    incomingTraceparent?: string | null;
    promptTextForHash?: string | null;
    extraAttributes?: Record<string, unknown> | null;
  }): [GenAISpanRecord, string] {
    const abstained = Boolean(options.abstained ?? false);
    const escalated = Boolean(options.escalated ?? false);
    const jsonValid = options.jsonValid ?? true;
    const degradationLevel = options.degradationLevel ?? "L0_FRONTIER";
    const durationMs = options.durationMs ?? 1.0;

    this.drift_monitor.recordEvent({
      label: options.label,
      confidence: options.confidence,
      abstained,
      escalated,
      jsonValid,
      degradationLevel,
      latencyMs: durationMs,
    });
    const attrs: Record<string, unknown> = {
      "meowgate.decision.label": options.label,
      "meowgate.decision.confidence": Number(
        Math.max(0.0, Math.min(1.0, options.confidence)).toFixed(6),
      ),
      "meowgate.decision.abstained": abstained,
      "meowgate.decision.escalated": escalated,
      "meowgate.schema.valid": jsonValid,
      "meowgate.degradation.level": degradationLevel,
      ...(options.extraAttributes ?? {}),
    };
    return this.recordSpan({
      operationName: options.operationName,
      incomingTraceparent: options.incomingTraceparent ?? null,
      status: jsonValid ? "OK" : "ERROR",
      durationMs,
      costUsd: options.costUsd ?? Rational.ZERO,
      modelLabel: options.modelLabel ?? "deterministic",
      tenantId: options.tenantId ?? "default",
      promptTextForHash: options.promptTextForHash ?? null,
      extraAttributes: attrs,
    });
  }

  public earlyDegradationSnapshot(): EarlyDegradationReport {
    return this.drift_monitor.snapshot();
  }

  public unitEconomicsSnapshot(): Record<string, unknown> {
    return computeUnitEconomics({
      totalRequests: this.total_requests,
      completedItems: this.completed_items,
      zeroLlmRequests: this.zero_llm_requests,
      errorCount: this.error_count,
      totalServerCostUsd: this.total_server_cost_usd,
    });
  }

  public exportEvalCandidates(options: { maxItems?: number } = {}): Array<Record<string, unknown>> {
    const maxItems = Math.max(1, Math.trunc(options.maxItems ?? 200));
    const candidates: Array<Record<string, unknown>> = [];
    const combined = [...this.exported_spans, ...this.buffer];
    for (const sp of combined) {
      const attrs = sp.attributes;
      const reasons: string[] = [];
      if (sp.status === "ERROR") reasons.push("span_error");
      const finishReasons = attrs["gen_ai.response.finish_reasons"];
      if (
        (Array.isArray(finishReasons) &&
          finishReasons.some((r) => r === "max_tokens" || r === "length")) ||
        attrs["gen_ai.response.finish_reason"] === "max_tokens" ||
        attrs["gen_ai.response.finish_reason"] === "length"
      ) {
        reasons.push("truncation");
      }
      if (
        attrs["meowgate.guardrail.action"] === "deny" ||
        attrs["guardrail.action"] === "deny"
      ) {
        reasons.push("guardrail_deny");
      }
      const score = attrs["meowgate.judge.score"] ?? attrs["judge.score"];
      if (typeof score === "number" && score < 0.5) reasons.push("low_judge_score");
      if (attrs["feedback.negative"] === true) reasons.push("negative_feedback");
      if (attrs["over_budget"] === true) reasons.push("over_budget");
      if (reasons.length === 0) continue;

      candidates.push({
        trace_id: sp.trace_id,
        span_id: sp.span_id,
        operation: sp.operation_name,
        tenant_id: typeof attrs["tenant.id"] === "string" ? attrs["tenant.id"] : "default",
        model:
          typeof attrs["gen_ai.request.model"] === "string"
            ? attrs["gen_ai.request.model"]
            : "unknown",
        prompt_sha256: attrs["prompt.sha256"] ?? null,
        duration_ms: sp.duration_ms,
        reasons,
      });
      if (candidates.length >= maxItems) break;
    }
    return candidates;
  }
}
