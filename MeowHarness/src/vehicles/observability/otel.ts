/**
 * Vehicle 8: OTel GenAI SemConv enforcing all 7 anti-pitfall invariants, Tail Sampling & $/completed task.
 */

import { AsyncLocalStorage } from "node:async_hooks";

import {
  type FeedbackKind,
  MeowSpanRecord,
  type OtlpHttpSpanExporter,
  Rational,
  type TraceFeedbackRecord,
  TraceFeedbackStore,
  formatW3cTraceparent,
  isTruncationFinishReason,
  parseW3cTraceparent,
  sanitizeMetricLabel as coreSanitizeMetricLabel,
} from "@meowai/core";

import { scrubTextSecrets } from "../../domain/errors.js";
import { StopReason } from "../../domain/models.js";
import { type RngPort, SeededRng, sha256Hex } from "../../domain/ports.js";

const ACTIVE_SPAN = new AsyncLocalStorage<string | null>();
const B64_RE = /(?:data:[^;]+;base64,)?[A-Za-z0-9+/]{120,}={0,2}/g;
export function sanitizeMetricLabel(
  raw: string,
  options: { allowlist: ReadonlySet<string> },
): string {
  return coreSanitizeMetricLabel(raw, {
    allowlist: options.allowlist,
    fallback: "unknown_hallucinated",
  });
}

export function parseOrMintTraceparent(
  traceparent: string | null | undefined,
  options: { seedKey: string },
): readonly [string, string, string] {
  const parsed = parseW3cTraceparent(traceparent);
  if (parsed) {
    return [parsed[0], parsed[1], traceparent!.trim()];
  }
  const d = sha256Hex(options.seedKey);
  const tid = d.slice(0, 32);
  const sid = d.slice(32, 48);
  return [tid, sid, formatW3cTraceparent(tid, sid, { sampled: true })];
}

export function redactTelemetry(
  val: unknown,
  options: { contentMode: "metadata_only" | "full" },
  activeStack: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof val === "string") {
    const clean = scrubTextSecrets(val.replace(B64_RE, "[BASE64_REDACTED]"));
    if (options.contentMode === "metadata_only" && clean.length > 128) {
      return `[REDACTED len=${clean.length} sha256=${sha256Hex(clean).slice(0, 12)}]`;
    }
    return clean;
  }
  if (val !== null && typeof val === "object") {
    if (activeStack.has(val)) {
      return "[Circular]";
    }
    activeStack.add(val);
    try {
      if (Array.isArray(val)) {
        return val.map((item) => redactTelemetry(item, options, activeStack));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[String(k)] = redactTelemetry(v, options, activeStack);
      }
      return out;
    } finally {
      activeStack.delete(val);
    }
  }
  return val;
}

export type SpanOperationName = "invoke_agent" | "chat" | "execute_tool";
export type SpanStatus = "OK" | "UNSET" | "ERROR";
export type BillingSide = "SERVER" | "CLIENT";

export interface GenAISpan {
  readonly trace_id: string;
  readonly span_id: string;
  readonly parent_span_id: string | null;
  readonly operation_name: SpanOperationName;
  readonly status: SpanStatus;
  readonly is_streaming: boolean;
  readonly billing_side: BillingSide;
  readonly duration_ms: number;
  readonly cost_usd: string;
  readonly attributes: Record<string, unknown>;
}

export function createGenAISpan(input: {
  trace_id: string;
  span_id: string;
  parent_span_id?: string | null;
  operation_name: SpanOperationName;
  status?: SpanStatus;
  is_streaming?: boolean;
  billing_side?: BillingSide;
  duration_ms?: number;
  cost_usd?: string;
  attributes?: Record<string, unknown>;
}): GenAISpan {
  return Object.freeze({
    trace_id: input.trace_id,
    span_id: input.span_id,
    parent_span_id: input.parent_span_id ?? null,
    operation_name: input.operation_name,
    status: input.status ?? "OK",
    is_streaming: input.is_streaming ?? false,
    billing_side: input.billing_side ?? "SERVER",
    duration_ms: input.duration_ms ?? 0.0,
    cost_usd: input.cost_usd ?? "0",
    attributes: { ...(input.attributes ?? {}) },
  });
}

export function shouldAlertSpan(span: GenAISpan): boolean {
  if (span.status === "ERROR") {
    return true;
  }
  if (isTruncationFinishReason(span.attributes)) {
    return true;
  }
  return span.attributes["gen_ai.response.finish_reason"] === StopReason.MAX_TOKENS;
}

export async function withActiveSpan<T>(
  spanId: string,
  fn: (spanId: string) => Promise<T> | T,
): Promise<T> {
  return await ACTIVE_SPAN.run(spanId, async () => await fn(spanId));
}

export function activeSpanId(): string | null {
  return ACTIVE_SPAN.getStore() ?? null;
}

function parseCostRational(costUsd: string): Rational {
  const s = costUsd.trim();
  if (s.includes("/")) {
    const [numStr, denStr] = s.split("/");
    return Rational.of(BigInt(numStr!), BigInt(denStr!));
  }
  return Rational.fromString(s || "0");
}

export class TailSampler {
  public readonly normal_rate: number;
  public readonly slow_ms: number;
  public readonly high_cost_usd: Rational;
  public readonly rng: RngPort;

  public constructor(
    options: {
      normalRate?: number;
      slowMs?: number;
      highCostUsd?: Rational;
      rng?: RngPort | null;
    } = {},
  ) {
    this.normal_rate = options.normalRate ?? 0.1;
    this.slow_ms = options.slowMs ?? 5000.0;
    this.high_cost_usd = options.highCostUsd ?? Rational.of(1, 2);
    this.rng = options.rng ?? new SeededRng(7);
  }

  public keep(spans: readonly GenAISpan[], options: { negativeFeedback?: boolean } = {}): boolean {
    if (options.negativeFeedback) {
      return true;
    }
    for (const s of spans) {
      if (
        shouldAlertSpan(s) ||
        s.attributes["policy_blocked"] === true ||
        s.attributes["over_budget"] === true ||
        s.attributes["feedback.negative"] === true ||
        s.duration_ms >= this.slow_ms ||
        parseCostRational(s.cost_usd).gte(this.high_cost_usd)
      ) {
        return true;
      }
    }
    return this.rng.random() < this.normal_rate;
  }
}

export class OTelGenAIRecorder {
  public readonly allowed_models: ReadonlySet<string>;
  public readonly allowed_tools: ReadonlySet<string>;
  public readonly billing_side: BillingSide;
  public readonly content_mode: "metadata_only" | "full";
  public readonly sampler: TailSampler;
  public readonly feedback_store: TraceFeedbackStore;
  public readonly spans: GenAISpan[] = [];
  public readonly flushed: GenAISpan[] = [];
  private readonly replayKeys = new Set<string>();
  public total_billed_usd: Rational = Rational.ZERO;
  public completed_tasks = 0;

  public constructor(
    options: {
      allowedModels?: Iterable<string>;
      allowedTools?: Iterable<string>;
      billingSide?: BillingSide;
      contentMode?: "metadata_only" | "full";
      sampler?: TailSampler | null;
      feedbackStore?: TraceFeedbackStore | null;
    } = {},
  ) {
    this.allowed_models = new Set(
      options.allowedModels ?? [
        "frontier-default",
        "plan-reasoner",
        "act-coder",
        "small-default",
        "fallback-frontier",
        "system1-jev",
      ],
    );
    this.allowed_tools = new Set(options.allowedTools ?? []);
    this.billing_side = options.billingSide ?? "SERVER";
    this.content_mode = options.contentMode ?? "metadata_only";
    this.sampler = options.sampler ?? new TailSampler();
    this.feedback_store = options.feedbackStore ?? new TraceFeedbackStore();
  }

  public recordFeedback(input: {
    traceId: string;
    score: number;
    kind?: FeedbackKind;
    runId?: string;
    tenantId?: string;
    reason?: string;
  }): TraceFeedbackRecord {
    return this.feedback_store.record(input);
  }

  public record(span: GenAISpan, options: { replayKey?: string | null } = {}): boolean {
    if (options.replayKey !== undefined && options.replayKey !== null) {
      if (this.replayKeys.has(options.replayKey)) {
        return false;
      }
      this.replayKeys.add(options.replayKey);
    }
    const redactedAttributes = redactTelemetry(span.attributes, {
      contentMode: this.content_mode,
    }) as Record<string, unknown>;
    const normalized = createGenAISpan({
      ...span,
      cost_usd: span.billing_side !== this.billing_side ? "0" : span.cost_usd,
      attributes: redactedAttributes,
    });
    if (span.billing_side === this.billing_side) {
      this.total_billed_usd = this.total_billed_usd.add(parseCostRational(span.cost_usd));
    }
    this.spans.push(normalized);
    return true;
  }

  public forceFlush(): GenAISpan[] {
    if (this.spans.length === 0) return [];
    const hasNeg = this.spans.some((s) => this.feedback_store.hasNegativeFeedback(s.trace_id));
    const kept = this.sampler.keep(this.spans, { negativeFeedback: hasNeg }) ? [...this.spans] : [];
    this.flushed.push(...kept);
    this.spans.length = 0;
    return kept;
  }

  public get usd_per_completed_task(): Rational {
    return this.completed_tasks > 0
      ? this.total_billed_usd.div(Rational.of(this.completed_tasks, 1))
      : Rational.ZERO;
  }

  public async exportToOtlp(exporter: OtlpHttpSpanExporter): Promise<Record<string, unknown>> {
    const sourceSpans = this.spans.length > 0 ? this.forceFlush() : this.flushed;
    const records = sourceSpans.map(
      (s) =>
        new MeowSpanRecord({
          spanId: s.span_id,
          traceId: s.trace_id,
          parentSpanId: s.parent_span_id,
          name: s.operation_name,
          kind: s.billing_side,
          status: s.status,
          attributes: {
            ...s.attributes,
            "meowharness.cost_usd": s.cost_usd,
            "meowharness.duration_ms": s.duration_ms,
          },
        }),
    );
    return await exporter.exportSpans(records);
  }
}
