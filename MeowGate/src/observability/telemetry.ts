/**
 * Observability: W3C traceparent child-span stitching, single-side cost accounting, tail sampling & $/1000 items.
 */

import { Rational } from "@meowai/core";

import { DeterministicEnv, sha256Hex } from "../domain/ports.js";

const TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;

export function parseW3cTraceparent(header: string | null | undefined): [string, string] | null {
  if (!header) {
    return null;
  }
  const m = TRACEPARENT_RE.exec(header.trim().toLowerCase());
  if (!m) {
    return null;
  }
  return [m[1]!, m[2]!];
}

export function formatW3cTraceparent(
  traceId: string,
  spanId: string,
  options: { sampled?: boolean } = {},
): string {
  const flags = (options.sampled ?? true) ? "01" : "00";
  return `00-${traceId}-${spanId}-${flags}`;
}

export function sanitizeMetricLabel(
  value: string,
  options: { allowlist: ReadonlySet<string>; fallback?: string },
): string {
  return options.allowlist.has(value) ? value : (options.fallback ?? "other");
}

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

  public constructor(options: { baseSampleRate?: number; slowMsThreshold?: number } = {}) {
    this.base_sample_rate = options.baseSampleRate ?? 0.1;
    this.slow_ms_threshold = options.slowMsThreshold ?? 2000.0;
  }

  public shouldKeep(span: GenAISpanRecord, options: { rngUnit: number }): boolean {
    if (span.status === "ERROR") {
      return true;
    }
    const attrs = span.attributes;
    if (attrs["gen_ai.response.finish_reason"] === "length") {
      return true;
    }
    if (attrs["meowgate.guardrail.action"] === "deny") {
      return true;
    }
    const score = attrs["meowgate.judge.score"];
    if (typeof score === "number" && score < 0.5) {
      return true;
    }
    if (span.duration_ms >= this.slow_ms_threshold) {
      return true;
    }
    return options.rngUnit < this.base_sample_rate;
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

  public unitEconomicsSnapshot(): Record<string, unknown> {
    const n = Math.max(1, this.completed_items);
    const usdPer1k = this.total_server_cost_usd
      .div(Rational.of(n))
      .mul(Rational.of(1000));
    return {
      total_requests: this.total_requests,
      completed_items: this.completed_items,
      zero_llm_offload_rate: Number(
        (this.zero_llm_requests / Math.max(1, this.total_requests)).toFixed(4),
      ),
      total_server_cost_usd: this.total_server_cost_usd.toString(),
      usd_per_1000_items: usdPer1k.toNumber().toFixed(6),
      error_rate: Number((this.error_count / Math.max(1, this.total_requests)).toFixed(4)),
    };
  }
}
