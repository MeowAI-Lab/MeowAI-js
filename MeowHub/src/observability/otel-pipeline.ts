/**
 * Stage 6 OTel GenAI Pipeline: W3C `traceparent` AsyncLocalStorage Propagation,
 * Server-Side Span Stitching, Single-Side SERVER Dedup, Tail Sampling & ZDR Internal Sink.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import crypto from "node:crypto";
import net from "node:net";
import {
  FailClosedPiiRedactor,
  formatW3cTraceparent,
  MeowSpanRecord,
  parseW3cTraceparent,
  type Rational,
  redactByokTelemetryCopy,
  type SpanStatus,
  TailBasedSampler,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import { utcNowIso } from "../models.js";

export class ZdrTelemetryDestinationBlockedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ZdrTelemetryDestinationBlockedError";
  }
}

export interface TraceContextCarrier {
  readonly trace_id: string;
  readonly parent_span_id: string | null;
  readonly span_id: string;
  readonly sampled: boolean;
}

export const TRACE_CTX = new AsyncLocalStorage<TraceContextCarrier>();

export function getCurrentTraceContext(): TraceContextCarrier | undefined {
  return TRACE_CTX.getStore();
}

export function buildOutboundTraceparent(options: {
  trace_id?: string;
  span_id?: string;
  sampled?: boolean;
} = {}): string {
  const ctx = TRACE_CTX.getStore();
  let tid = (options.trace_id ?? ctx?.trace_id ?? crypto.randomBytes(16).toString("hex")).replace(/^tr_/, "");
  if (tid.length !== 32) {
    tid = crypto.createHash("sha256").update(tid, "utf8").digest("hex").slice(0, 32);
  }
  let sid = (options.span_id ?? ctx?.span_id ?? crypto.randomBytes(8).toString("hex")).replace(/^sp_/, "");
  if (sid.length !== 16) {
    sid = crypto.createHash("sha256").update(sid, "utf8").digest("hex").slice(0, 16);
  }
  return formatW3cTraceparent(tid, sid, { sampled: options.sampled ?? true });
}

export function registerTraceparentHook(app: FastifyInstance): void {
  app.addHook("onRequest", (request: FastifyRequest, reply: FastifyReply, done) => {
    const raw = typeof request.headers["traceparent"] === "string" ? request.headers["traceparent"] : null;
    const parsed = parseW3cTraceparent(raw);
    const traceId = parsed ? parsed[0] : crypto.randomBytes(16).toString("hex");
    const parentSpanId = parsed ? parsed[1] : null;
    const spanId = crypto.randomBytes(8).toString("hex");
    const carrier: TraceContextCarrier = Object.freeze({
      trace_id: traceId,
      parent_span_id: parentSpanId,
      span_id: spanId,
      sampled: true,
    });
    reply.header(
      "traceparent",
      parsed && raw ? raw.trim().toLowerCase() : formatW3cTraceparent(traceId, spanId, { sampled: true }),
    );
    TRACE_CTX.run(carrier, () => done());
  });
}

export function buildRootBusinessAttributes(input: {
  tenant_id: string;
  customer_tier?: string;
  routed_model?: string;
  release_version?: string;
  extra?: Record<string, unknown>;
}): Record<string, unknown> {
  const attrs: Record<string, unknown> = { ...(input.extra ?? {}) };
  attrs["tenant.id"] = input.tenant_id;
  attrs["customer.tier"] = input.customer_tier ?? "standard";
  if (input.routed_model) attrs["routed.model"] = input.routed_model;
  attrs["release_version"] = input.release_version ?? "0.1.0";
  return attrs;
}

export class ServerSideSpanStitcher {
  private readonly _spansByTrace = new Map<string, MeowSpanRecord[]>();

  public ingestSpan(span: MeowSpanRecord): void {
    const list = this._spansByTrace.get(span.trace_id) ?? [];
    list.push(span);
    this._spansByTrace.set(span.trace_id, list);
  }

  public ingestProviderConsoleSpan(input: {
    trace_id: string;
    parent_span_id: string;
    operation_name: string;
    provider: string;
    attributes?: Record<string, unknown>;
    status?: SpanStatus;
  }): MeowSpanRecord {
    const safeAttrs = redactByokTelemetryCopy({ ...(input.attributes ?? {}) });
    safeAttrs["gen_ai.system"] = input.provider;
    safeAttrs["meowhub.stitched_source"] = "provider_console_otlp";
    const rec = new MeowSpanRecord({
      spanId: `sp_srv_${crypto.randomBytes(5).toString("hex")}`,
      traceId: input.trace_id,
      parentSpanId: input.parent_span_id,
      name: input.operation_name,
      kind: "INTERNAL",
      status: input.status ?? "OK",
      attributes: safeAttrs,
      startedAt: utcNowIso(),
      endedAt: utcNowIso(),
    });
    this.ingestSpan(rec);
    return rec;
  }

  public getStitchedTree(traceId: string): MeowSpanRecord[] {
    return [...(this._spansByTrace.get(traceId) ?? [])];
  }

  public static deduplicateSingleSideBillableSpans(
    spans: readonly MeowSpanRecord[],
  ): {
    billable_server_spans: MeowSpanRecord[];
    dropped_non_server_span_ids: string[];
    single_side_dedup_enforced: boolean;
  } {
    const billable: MeowSpanRecord[] = [];
    const dropped: string[] = [];
    const seen = new Set<string>();
    for (const sp of spans) {
      if (seen.has(sp.span_id)) continue;
      seen.add(sp.span_id);
      if (sp.kind === "SERVER") billable.push(sp);
      else dropped.push(sp.span_id);
    }
    return {
      billable_server_spans: billable,
      dropped_non_server_span_ids: dropped,
      single_side_dedup_enforced: true,
    };
  }
}

export class InternalEnterpriseTraceSink {
  public readonly records: Array<Record<string, unknown>> = [];

  public emit(span: MeowSpanRecord, reason = "zdr_internal_direct"): void {
    this.records.push({
      trace_id: span.trace_id,
      span_id: span.span_id,
      parent_span_id: span.parent_span_id,
      name: span.name,
      kind: span.kind,
      status: span.status,
      attributes: { ...span.attributes },
      sink_route: reason,
      recorded_at: utcNowIso(),
    });
  }
}

function isPrivateOrLoopbackIp(host: string): boolean {
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    const parts = host.split(".").map(Number);
    if (parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1]! >= 16 && parts[1]! <= 31) return true;
    return false;
  }
  if (ipVer === 6) {
    const low = host.toLowerCase();
    return low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:");
  }
  return false;
}

function isInternalZdrHost(host: string, allowedHosts: Set<string>): boolean {
  const h = host.trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return false;
  if (h === "localhost" || h === "127.0.0.1" || h === "::1" || allowedHosts.has(h)) return true;
  if (h.endsWith(".internal") || h.endsWith(".local") || h.endsWith(".svc.cluster.local")) return true;
  return isPrivateOrLoopbackIp(h);
}

export class ZdrSafeOtelPipeline {
  public readonly zdr_enforced: boolean;
  public readonly otlp_endpoint: string;
  public readonly zdr_allowed_internal_hosts: Set<string>;
  public readonly sampler: TailBasedSampler;
  public readonly pii_redactor: FailClosedPiiRedactor;
  public readonly internal_sink: InternalEnterpriseTraceSink;
  public readonly stitcher: ServerSideSpanStitcher;
  private readonly _exportedExternal: MeowSpanRecord[] = [];
  private _droppedSampledOut = 0;
  private readonly _blockedZdrExports: Array<{ endpoint: string; host: string; timestamp: string }> = [];

  public constructor(options: {
    zdr_enforced?: boolean;
    otlp_endpoint?: string | null;
    zdr_allowed_internal_hosts?: readonly string[];
    base_sample_rate?: number;
    slow_ms_threshold?: number;
    high_cost_usd?: Rational | null;
  } = {}) {
    this.zdr_enforced = options.zdr_enforced ?? true;
    this.otlp_endpoint = (options.otlp_endpoint ?? "").trim();
    this.zdr_allowed_internal_hosts = new Set(
      (options.zdr_allowed_internal_hosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean),
    );
    this.sampler = new TailBasedSampler({
      baseSampleRate: options.base_sample_rate ?? 0.1,
      slowMsThreshold: options.slow_ms_threshold ?? 2000.0,
      highCostUsd: options.high_cost_usd ?? null,
    });
    this.pii_redactor = new FailClosedPiiRedactor();
    this.internal_sink = new InternalEnterpriseTraceSink();
    this.stitcher = new ServerSideSpanStitcher();
  }

  public assertEndpointAllowedForZdr(endpoint: string, tenantZdr?: boolean): void {
    const enforce = tenantZdr ?? this.zdr_enforced;
    if (!enforce || !endpoint.trim()) return;
    let host = "";
    try {
      host = new URL(endpoint.trim()).hostname;
    } catch {
      host = "";
    }
    if (!isInternalZdrHost(host, this.zdr_allowed_internal_hosts)) {
      this._blockedZdrExports.push({ endpoint, host, timestamp: utcNowIso() });
      throw new ZdrTelemetryDestinationBlockedError(
        `ZDR_EXTERNAL_OTLP_EXPORT_FORBIDDEN:host=${host}`,
      );
    }
  }

  public sanitizeSpanInProcess(span: MeowSpanRecord): MeowSpanRecord {
    const safeAttrs = redactByokTelemetryCopy({ ...span.attributes });
    for (const [k, v] of Object.entries(safeAttrs)) {
      if (typeof v === "string" && v) {
        safeAttrs[k] = this.pii_redactor.redact(v).redacted_text;
      }
    }
    return new MeowSpanRecord({
      spanId: span.span_id,
      traceId: span.trace_id,
      parentSpanId: span.parent_span_id,
      name: span.name,
      kind: span.kind,
      status: span.status,
      attributes: safeAttrs,
      startedAt: span.started_at,
      endedAt: span.ended_at,
    });
  }

  public processSpan(
    span: MeowSpanRecord,
    options: {
      duration_ms?: number;
      negative_feedback?: boolean;
      over_budget?: boolean;
      cost_usd?: Rational | null;
      rng_unit?: number;
      tenant_zdr?: boolean;
      target_endpoint?: string | null;
    } = {},
  ): Record<string, unknown> {
    const clean = this.sanitizeSpanInProcess(span);
    this.stitcher.ingestSpan(clean);

    const hashHex = crypto.createHash("sha256").update(clean.trace_id, "utf8").digest("hex").slice(0, 8);
    const unit = options.rng_unit ?? Number.parseInt(hashHex, 16) / 0xffffffff;
    const kept = this.sampler.shouldKeep({
      status: clean.status,
      durationMs: options.duration_ms ?? 0,
      attributes: clean.attributes,
      rngUnit: unit,
      negativeFeedback: options.negative_feedback ?? false,
      overBudget: options.over_budget ?? false,
      costUsd: options.cost_usd ?? null,
    });
    if (!kept) {
      this._droppedSampledOut += 1;
      return { kept: false, route: "tail_sampled_out", span_id: clean.span_id };
    }

    const endpoint = (options.target_endpoint ?? this.otlp_endpoint).trim();
    const enforceZdr = options.tenant_zdr ?? this.zdr_enforced;
    if (endpoint) {
      if (enforceZdr) {
        let host = "";
        try {
          host = new URL(endpoint).hostname;
        } catch {
          host = "";
        }
        if (!isInternalZdrHost(host, this.zdr_allowed_internal_hosts)) {
          this._blockedZdrExports.push({ endpoint, host, timestamp: utcNowIso() });
          this.internal_sink.emit(clean, "zdr_rerouted_blocked_external_otlp");
          return {
            kept: true,
            route: "internal_sink_zdr_reroute",
            blocked_external_host: host,
            span_id: clean.span_id,
          };
        }
      }
      this._exportedExternal.push(clean);
      return { kept: true, route: "otlp_exporter", endpoint, span_id: clean.span_id };
    }

    this.internal_sink.emit(clean, "internal_enterprise_sink");
    return { kept: true, route: "internal_enterprise_sink", span_id: clean.span_id };
  }

  public get blocked_zdr_exports(): Array<{ endpoint: string; host: string; timestamp: string }> {
    return [...this._blockedZdrExports];
  }

  public get exported_external_spans(): MeowSpanRecord[] {
    return [...this._exportedExternal];
  }

  public get dropped_sampled_out_count(): number {
    return this._droppedSampledOut;
  }
}
