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

  public shouldKeep(span: GenAISpanRecord, options: { rngUnit: number }): boolean {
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
    });
  }
}

export class MeowGateTelemetry {
  public readonly env: DeterministicEnv;
  public readonly sampler: TailBasedSampler;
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
      contentMode?: "metadata_only" | "scrubbed";
      allowedModels?: ReadonlySet<string>;
      maxBufferSize?: number;
      maxExportedSpans?: number;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.live();
    this.sampler = options.sampler ?? new TailBasedSampler();
    this.content_mode = options.contentMode ?? "metadata_only";
    this.maxBufferSize = Math.max(100, options.maxBufferSize ?? 10_000);
    this.maxExportedSpans = Math.max(100, options.maxExportedSpans ?? 10_000);
    this.allowed_models =
      options.allowedModels ??
      new Set([
        "system1-fast",
        "fast-mini",
        "balanced-sonnet",
        "frontier-strong",
        "deterministic",
        "zero_llm_fts5",
        "zero_llm_meowwiki_probe",
        "encoder_prototype",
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
        safeModel === "encoder_prototype"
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

  public unitEconomicsSnapshot(): Record<string, unknown> {
    return computeUnitEconomics({
      totalRequests: this.total_requests,
      completedItems: this.completed_items,
      zeroLlmRequests: this.zero_llm_requests,
      errorCount: this.error_count,
      totalServerCostUsd: this.total_server_cost_usd,
    });
  }
}
