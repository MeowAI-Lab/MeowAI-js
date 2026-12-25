/**
 * Slot 6: OTel GenAI SemConv Observability enforcing all 7 anti-pitfall production invariants.
 */

import { AsyncLocalStorage } from "node:async_hooks";

import {
  MeowSpanRecord,
  type OtlpHttpSpanExporter,
  Rational,
  formatW3cTraceparent,
  parseW3cTraceparent,
  sanitizeMetricLabel as coreSanitizeMetricLabel,
} from "@meowai/core";

import { scrubTextSecrets } from "../../domain/errors.js";
import { type ModelResponse, StopReason, type ToolResult } from "../../domain/models.js";
import { type RngPort, SeededRng, sha256Hex } from "../../domain/ports.js";
import { BaseCapability, type ModelCallNext, type ToolCallNext } from "../bus.js";
import type { ModelRequest, RunContext, ToolExecutionRequest } from "../context.js";

const CURRENT_SPAN_STORAGE = new AsyncLocalStorage<string | null>();
const BASE64_BLOB_RE = /(?:data:[^;]+;base64,)?[A-Za-z0-9+/]{120,}={0,2}/g;

export function sanitizeMetricLabel(
  rawValue: string,
  options: { allowlist: ReadonlySet<string>; fallback?: string },
): string {
  return coreSanitizeMetricLabel(rawValue, {
    allowlist: options.allowlist,
    fallback: options.fallback ?? "unknown_hallucinated",
  });
}

export function parseOrMintTraceparent(
  traceparent: string | null | undefined,
  options: { seedKey: string },
): readonly [string, string, string] {
  const parsed = parseW3cTraceparent(traceparent);
  if (parsed !== null) {
    return [parsed[0], parsed[1], traceparent!.trim()];
  }
  const digest = sha256Hex(options.seedKey);
  const traceId = digest.slice(0, 32);
  const spanId = digest.slice(32, 48);
  return [traceId, spanId, formatW3cTraceparent(traceId, spanId)];
}

export function redactTelemetryValue(
  value: unknown,
  options: { contentMode: "metadata_only" | "full" },
): unknown {
  if (typeof value === "string") {
    let cleaned = value.replace(BASE64_BLOB_RE, "[BASE64_REDACTED]");
    cleaned = scrubTextSecrets(cleaned);
    if (options.contentMode === "metadata_only" && cleaned.length > 128) {
      return `[REDACTED_CONTENT len=${cleaned.length} sha256=${sha256Hex(cleaned).slice(0, 12)}]`;
    }
    return cleaned;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactTelemetryValue(item, options));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[String(k)] = redactTelemetryValue(v, options);
    }
    return out;
  }
  return value;
}

export interface GenAISpan {
  readonly trace_id: string;
  readonly span_id: string;
  readonly parent_span_id: string | null;
  readonly operation_name: "invoke_agent" | "chat" | "execute_tool" | "embeddings";
  readonly status: "OK" | "UNSET" | "ERROR";
  readonly is_streaming: boolean;
  readonly billing_side: "SERVER" | "CLIENT";
  readonly attributes: Record<string, unknown>;
  readonly duration_ms: number;
  readonly cost_usd: string;
}

export function createGenAISpan(input: {
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  operation_name: "invoke_agent" | "chat" | "execute_tool" | "embeddings";
  status?: "OK" | "UNSET" | "ERROR";
  is_streaming?: boolean;
  billing_side?: "SERVER" | "CLIENT";
  attributes?: Record<string, unknown>;
  duration_ms?: number;
  cost_usd?: string;
}): GenAISpan {
  return Object.freeze({
    trace_id: input.trace_id,
    span_id: input.span_id,
    parent_span_id: input.parent_span_id ?? null,
    operation_name: input.operation_name,
    status: input.status ?? "OK",
    is_streaming: input.is_streaming ?? false,
    billing_side: input.billing_side ?? "SERVER",
    attributes: { ...(input.attributes ?? {}) },
    duration_ms: input.duration_ms ?? 0.0,
    cost_usd: input.cost_usd ?? "0",
  });
}

export function shouldAlertSpan(span: GenAISpan): boolean {
  if (span.status === "ERROR") return true;
  return span.attributes["gen_ai.response.finish_reason"] === StopReason.MAX_TOKENS;
}

export function withSpanContext<T>(spanId: string, fn: () => Promise<T> | T): Promise<T> {
  return Promise.resolve(CURRENT_SPAN_STORAGE.run(spanId, fn));
}

export function currentActiveSpanId(): string | null {
  return CURRENT_SPAN_STORAGE.getStore() ?? null;
}

function parseCostRational(raw: string): Rational {
  return Rational.fromString(raw || "0");
}

export class TailSampler {
  public readonly normal_sample_rate: number;
  public readonly slow_threshold_ms: number;
  public readonly high_cost_usd: Rational;
  private readonly rng: RngPort;

  public constructor(
    options: {
      normalSampleRate?: number;
      slowThresholdMs?: number;
      highCostUsd?: Rational;
      rng?: RngPort;
    } = {},
  ) {
    this.normal_sample_rate = options.normalSampleRate ?? 0.1;
    this.slow_threshold_ms = options.slowThresholdMs ?? 5000.0;
    this.high_cost_usd = options.highCostUsd ?? Rational.of(1, 2);
    this.rng = options.rng ?? new SeededRng(99);
  }

  public shouldKeepTrace(spans: readonly GenAISpan[]): boolean {
    for (const span of spans) {
      if (shouldAlertSpan(span)) return true;
      if (span.attributes["policy_blocked"] === true) return true;
      if (span.duration_ms >= this.slow_threshold_ms) return true;
      if (parseCostRational(span.cost_usd).gte(this.high_cost_usd)) return true;
    }
    return this.rng.random() < this.normal_sample_rate;
  }
}

export class UnitEconomicsSnapshot {
  public readonly total_cost_usd: Rational;
  public readonly completed_tasks: number;

  public constructor(options: { totalCostUsd: Rational; completedTasks: number }) {
    this.total_cost_usd = options.totalCostUsd;
    this.completed_tasks = options.completedTasks;
  }

  public get usd_per_completed_task(): Rational {
    if (this.completed_tasks <= 0) return Rational.ZERO;
    return this.total_cost_usd.div(Rational.of(this.completed_tasks));
  }
}

export class ObservabilityCapability extends BaseCapability {
  public override readonly capability_id = "observability";
  public override readonly runs_before = [
    "budget_and_loop",
    "security_guardrails",
    "context_compaction",
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;

  public readonly allowed_tools: ReadonlySet<string>;
  public readonly allowed_models: ReadonlySet<string>;
  public readonly billing_side: "SERVER" | "CLIENT";
  public readonly content_mode: "metadata_only" | "full";
  public readonly tail_sampler: TailSampler;
  public readonly recorded_spans: GenAISpan[] = [];
  public readonly flushed_spans: GenAISpan[] = [];
  public readonly metric_counters: Record<string, number> = {};
  private readonly seenReplayKeys = new Set<string>();
  private readonly billedSidesSeen = new Set<string>();
  private readonly maxRetainedSpans: number;
  private readonly maxReplayKeys: number;
  public total_billed_usd: Rational = Rational.ZERO;
  public completed_tasks = 0;

  public constructor(
    options: {
      allowedTools?: Iterable<string>;
      allowedModels?: Iterable<string>;
      billingSide?: "SERVER" | "CLIENT";
      contentMode?: "metadata_only" | "full";
      tailSampler?: TailSampler | null;
      maxRetainedSpans?: number;
      maxReplayKeys?: number;
    } = {},
  ) {
    super();
    this.allowed_tools = new Set(options.allowedTools ?? []);
    this.allowed_models = new Set(
      options.allowedModels ?? [
        "frontier-default",
        "small-default",
        "fallback-frontier",
        "mock-frontier",
        "system1-jev",
      ],
    );
    this.billing_side = options.billingSide ?? "SERVER";
    this.content_mode = options.contentMode ?? "metadata_only";
    this.tail_sampler = options.tailSampler ?? new TailSampler();
    this.maxRetainedSpans = Math.max(100, options.maxRetainedSpans ?? 10_000);
    this.maxReplayKeys = Math.max(100, options.maxReplayKeys ?? 50_000);
  }

  private incrementMetric(metricKey: string, amount = 1): void {
    this.metric_counters[metricKey] = (this.metric_counters[metricKey] ?? 0) + amount;
  }

  public recordSpan(
    span: GenAISpan,
    options: { replayKey?: string | null } = {},
  ): boolean {
    if (options.replayKey != null) {
      if (this.seenReplayKeys.has(options.replayKey)) {
        return false;
      }
      if (this.seenReplayKeys.size >= this.maxReplayKeys) {
        const oldest = this.seenReplayKeys.values().next().value;
        if (oldest !== undefined) this.seenReplayKeys.delete(oldest);
      }
      this.seenReplayKeys.add(options.replayKey);
    }

    let finalSpan = span;
    if (span.billing_side !== this.billing_side) {
      finalSpan = createGenAISpan({ ...span, cost_usd: "0" });
    } else {
      this.billedSidesSeen.add(span.billing_side);
      this.total_billed_usd = this.total_billed_usd.add(parseCostRational(span.cost_usd));
    }

    if (this.recorded_spans.length >= this.maxRetainedSpans) {
      this.recorded_spans.shift();
    }
    this.recorded_spans.push(finalSpan);
    this.incrementMetric(`span.${finalSpan.operation_name}.${finalSpan.status.toLowerCase()}`);
    return true;
  }

  public forceFlush(): GenAISpan[] {
    if (this.recorded_spans.length === 0) return [];
    const kept = this.tail_sampler.shouldKeepTrace(this.recorded_spans)
      ? [...this.recorded_spans]
      : [];
    for (const s of kept) {
      if (this.flushed_spans.length >= this.maxRetainedSpans) {
        this.flushed_spans.shift();
      }
      this.flushed_spans.push(s);
    }
    this.recorded_spans.length = 0;
    return kept;
  }

  public async exportToOtlp(exporter: OtlpHttpSpanExporter): Promise<Record<string, unknown>> {
    const toExport =
      this.recorded_spans.length > 0 ? this.forceFlush() : [...this.flushed_spans];
    const otelSpans = toExport.map(
      (sp) =>
        new MeowSpanRecord({
          spanId: sp.span_id,
          traceId: sp.trace_id,
          parentSpanId: sp.parent_span_id,
          name: sp.operation_name,
          kind: sp.billing_side,
          status: sp.status,
          attributes: {
            ...sp.attributes,
            "meowflow.cost_usd": sp.cost_usd,
            "meowflow.duration_ms": sp.duration_ms,
          },
        }),
    );
    return exporter.exportSpans(otelSpans);
  }

  public unitEconomics(): UnitEconomicsSnapshot {
    return new UnitEconomicsSnapshot({
      totalCostUsd: this.total_billed_usd,
      completedTasks: this.completed_tasks,
    });
  }

  private spanSeq = 0;

  private nextChildSpanId(seed: string): string {
    this.spanSeq += 1;
    return sha256Hex(`${seed}:${this.spanSeq}`).slice(0, 16);
  }

  public override async wrapModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    callNext: ModelCallNext,
  ): Promise<ModelResponse> {
    const rawTp = ctx.metadata["traceparent"];
    const [traceId, incomingSpanId, traceparent] = parseOrMintTraceparent(
      typeof rawTp === "string" ? rawTp : null,
      { seedKey: `${ctx.thread_id}:${ctx.run_id}:chat:${ctx.step}` },
    );
    ctx.metadata["traceparent"] = traceparent;
    const parentSpanId = currentActiveSpanId() ?? (typeof rawTp === "string" ? incomingSpanId : null);
    const spanId = this.nextChildSpanId(`${traceId}:chat:${ctx.step}`);
    const safeModel = sanitizeMetricLabel(request.model, { allowlist: this.allowed_models });
    const t0 = ctx.env.clock.monotonicSeconds();
    const isReplay = Boolean(ctx.metadata["is_durable_replay"]);
    const replayKey = isReplay ? `${ctx.thread_id}:chat:${ctx.step}` : null;

    let response: ModelResponse;
    try {
      response = await withSpanContext(spanId, () => callNext(ctx, request));
    } catch (err) {
      const durationMs = (ctx.env.clock.monotonicSeconds() - t0) * 1000.0;
      const errName = err instanceof Error ? err.name : "Error";
      const errMsg = err instanceof Error ? err.message : String(err);
      this.recordSpan(
        createGenAISpan({
          trace_id: traceId,
          span_id: spanId,
          parent_span_id: parentSpanId,
          operation_name: "chat",
          status: "ERROR",
          billing_side: this.billing_side,
          duration_ms: durationMs,
          attributes: {
            "gen_ai.provider.name": request.provider,
            "gen_ai.request.model": safeModel,
            "error.type": errName,
            "error.message": redactTelemetryValue(errMsg, { contentMode: this.content_mode }),
          },
        }),
        { replayKey },
      );
      throw err;
    }

    const durationMs = (ctx.env.clock.monotonicSeconds() - t0) * 1000.0;
    const isStreaming = Boolean(request.metadata["streaming"]);
    const spanStatus: "OK" | "UNSET" | "ERROR" = isStreaming ? "UNSET" : "OK";
    const attrs: Record<string, unknown> = {
      "gen_ai.provider.name": response.provider,
      "gen_ai.request.model": safeModel,
      "gen_ai.usage.input_tokens": response.usage.input_tokens,
      "gen_ai.usage.output_tokens": response.usage.output_tokens,
      "gen_ai.usage.cache_read_tokens": response.usage.cache_read_tokens,
      "gen_ai.response.finish_reason": response.stop_reason,
      "tenant.id": ctx.principal.tenant_id,
      content_mode: this.content_mode,
    };
    if (this.content_mode === "full") {
      attrs["gen_ai.response.preview"] = redactTelemetryValue(response.message.content, {
        contentMode: "full",
      });
    } else {
      attrs["gen_ai.response.chars"] = response.message.content.length;
    }

    const settledCostRaw = ctx.metadata["last_model_cost_usd"];
    const costUsdStr =
      typeof settledCostRaw === "string" && settledCostRaw.trim().length > 0
        ? settledCostRaw.trim()
        : "0";
    delete ctx.metadata["last_model_cost_usd"];

    this.recordSpan(
      createGenAISpan({
        trace_id: traceId,
        span_id: spanId,
        parent_span_id: parentSpanId,
        operation_name: "chat",
        status: spanStatus,
        is_streaming: isStreaming,
        billing_side: this.billing_side,
        duration_ms: durationMs,
        cost_usd: costUsdStr,
        attributes: attrs,
      }),
      { replayKey },
    );
    return response;
  }

  public override async wrapToolExecute(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    callNext: ToolCallNext,
  ): Promise<ToolResult> {
    const rawTp = ctx.metadata["traceparent"];
    const [traceId, incomingSpanId] = parseOrMintTraceparent(
      typeof rawTp === "string" ? rawTp : null,
      { seedKey: `${ctx.thread_id}:${ctx.run_id}:tool:${toolReq.call.call_id}` },
    );
    const parentSpanId = currentActiveSpanId() ?? (typeof rawTp === "string" ? incomingSpanId : null);
    const spanId = this.nextChildSpanId(`${traceId}:tool:${toolReq.call.call_id}`);
    const effectiveAllowlist = new Set(this.allowed_tools);
    effectiveAllowlist.add(toolReq.spec.name);
    const safeTool = sanitizeMetricLabel(toolReq.call.name, { allowlist: effectiveAllowlist });
    const t0 = ctx.env.clock.monotonicSeconds();

    const result = await withSpanContext(spanId, () => callNext(ctx, toolReq));

    const durationMs = (ctx.env.clock.monotonicSeconds() - t0) * 1000.0;
    this.recordSpan(
      createGenAISpan({
        trace_id: traceId,
        span_id: spanId,
        parent_span_id: parentSpanId,
        operation_name: "execute_tool",
        status: result.is_error ? "ERROR" : "OK",
        billing_side: this.billing_side,
        duration_ms: durationMs,
        attributes: {
          "gen_ai.tool.name": safeTool,
          surface: toolReq.surface,
          ok: result.envelope.ok,
          content_mode: this.content_mode,
        },
      }),
    );
    return result;
  }
}
