/**
 * Wave 4 P5: Standard OTLP/HTTP Trace Exporter (`POST /v1/traces`) + Optional OTel SDK Bridge.
 *
 * Exports `MeowSpanRecord` batches directly to Jaeger, Grafana Tempo, Honeycomb, Langfuse, or any
 * OpenTelemetry Collector over OTLP/HTTP JSON using built-in `fetch` (zero extra deps required),
 * with optional native `@opentelemetry/sdk-trace-node` bridge.
 */

import crypto from "node:crypto";

import type { MeowSpanRecord } from "./observability.js";
import { redactByokTelemetryCopy } from "./security.js";

const SPAN_KIND_TO_OTLP: Readonly<Record<string, number>> = {
  INTERNAL: 1,
  SERVER: 2,
  CLIENT: 3,
};

const STATUS_TO_OTLP: Readonly<Record<string, number>> = {
  UNSET: 0,
  OK: 1,
  ERROR: 2,
};

function hexId(raw: string, length: number): string {
  const cleaned = raw.replace(/^(?:tr_|sp_)/, "");
  if (cleaned.length === length && /^[0-9a-fA-F]+$/.test(cleaned)) {
    return cleaned.toLowerCase();
  }
  return crypto.createHash("sha256").update(raw, "utf8").digest("hex").slice(0, length);
}

function isoToUnixNanos(isoTs: string): string {
  const ms = Date.parse(isoTs);
  const safeMs = Number.isNaN(ms) ? Date.now() : ms;
  return (BigInt(safeMs) * 1_000_000n).toString();
}

function encodeOtlpAttr(key: string, value: unknown): Record<string, unknown> {
  if (typeof value === "boolean") {
    return { key, value: { boolValue: value } };
  }
  if (typeof value === "number") {
    if (Number.isInteger(value)) {
      return { key, value: { intValue: String(value) } };
    }
    return { key, value: { doubleValue: value } };
  }
  return { key, value: { stringValue: String(value) } };
}

export function parseOtlpHeaders(raw: string): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const pair of raw.split(",")) {
    const idx = pair.indexOf("=");
    if (idx < 0) continue;
    const kClean = pair.slice(0, idx).trim();
    if (kClean) {
      headers[kClean] = pair.slice(idx + 1).trim();
    }
  }
  return headers;
}

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export class OtlpHttpSpanExporter {
  public readonly endpoint: string;
  public readonly serviceName: string;
  public readonly headers: Record<string, string>;
  public readonly timeoutSeconds: number;
  private readonly fetchImpl: FetchLike;

  public constructor(options: {
    endpoint?: string;
    serviceName?: string;
    headers?: Record<string, string>;
    timeoutSeconds?: number;
    fetchImpl?: FetchLike;
  } = {}) {
    this.endpoint = (options.endpoint ?? "http://127.0.0.1:4318").replace(/\/+$/, "");
    this.serviceName = options.serviceName ?? "meow-service";
    this.headers = { ...(options.headers ?? {}) };
    this.timeoutSeconds = options.timeoutSeconds ?? 10.0;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  public static fromEnv(options: {
    defaultServiceName?: string;
    fetchImpl?: FetchLike;
    env?: NodeJS.ProcessEnv;
  } = {}): OtlpHttpSpanExporter {
    const env = options.env ?? process.env;
    const defaultServiceName = options.defaultServiceName ?? "meow-service";
    const endpoint = (env["OTEL_EXPORTER_OTLP_ENDPOINT"] ?? "http://127.0.0.1:4318").trim();
    const serviceName = (env["OTEL_SERVICE_NAME"] ?? defaultServiceName).trim() || defaultServiceName;
    const headers = parseOtlpHeaders(env["OTEL_EXPORTER_OTLP_HEADERS"] ?? "");
    return new OtlpHttpSpanExporter({
      endpoint,
      serviceName,
      headers,
      fetchImpl: options.fetchImpl,
    });
  }

  public buildOtlpPayload(spans: readonly MeowSpanRecord[]): Record<string, unknown> {
    const encodedSpans = spans.map((sp) => {
      const safeAttrs = redactByokTelemetryCopy({ ...sp.attributes });
      const startNs = isoToUnixNanos(sp.started_at);
      const endNs = isoToUnixNanos(sp.ended_at || sp.started_at);
      const sortedKeys = Object.keys(safeAttrs).sort();
      return {
        traceId: hexId(sp.trace_id, 32),
        spanId: hexId(sp.span_id, 16),
        ...(sp.parent_span_id ? { parentSpanId: hexId(sp.parent_span_id, 16) } : {}),
        name: sp.name,
        kind: SPAN_KIND_TO_OTLP[sp.kind] ?? 1,
        startTimeUnixNano: startNs,
        endTimeUnixNano: BigInt(endNs) >= BigInt(startNs) ? endNs : startNs,
        attributes: sortedKeys.map((k) => encodeOtlpAttr(k, safeAttrs[k])),
        status: { code: STATUS_TO_OTLP[sp.status] ?? 0 },
      };
    });

    return {
      resourceSpans: [
        {
          resource: {
            attributes: [
              encodeOtlpAttr("service.name", this.serviceName),
              encodeOtlpAttr("meowcore.privacy_mode", "metadata_only"),
            ],
          },
          scopeSpans: [
            {
              scope: { name: "meowcore.otel", version: "0.1.0" },
              spans: encodedSpans,
            },
          ],
        },
      ],
    };
  }

  public async exportSpans(spans: readonly MeowSpanRecord[]): Promise<Record<string, unknown>> {
    if (spans.length === 0) {
      return { exported: 0, status_code: 200 };
    }
    const url = this.endpoint.endsWith("/v1/traces")
      ? this.endpoint
      : `${this.endpoint}/v1/traces`;
    const reqHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.headers,
    };
    const payload = this.buildOtlpPayload(spans);
    const resp = await this.fetchImpl(url, {
      method: "POST",
      headers: reqHeaders,
      body: JSON.stringify(payload),
      redirect: "manual",
      signal: AbortSignal.timeout(Math.max(100, Math.round(this.timeoutSeconds * 1000))),
    });
    if (resp.status < 200 || resp.status >= 300) {
      const errText = await resp.text().catch(() => "");
      throw new Error(`OTLP_EXPORT_FAILED: HTTP ${resp.status} (${errText.slice(0, 200)})`);
    }
    // Always consume/cancel body on 2xx to prevent undici keep-alive socket leaks
    if (resp.body) {
      await resp.body.cancel().catch(() => undefined);
    }
    return { exported: spans.length, status_code: resp.status, endpoint: url };
  }
}

export class AsyncBatchOtlpExporter {
  public readonly exporter: OtlpHttpSpanExporter;
  public readonly maxQueueSize: number;
  private readonly buffer: MeowSpanRecord[] = [];
  private dropped = 0;

  public constructor(exporter: OtlpHttpSpanExporter, options: { maxQueueSize?: number } = {}) {
    this.exporter = exporter;
    this.maxQueueSize = Math.max(16, options.maxQueueSize ?? 4096);
  }

  public enqueue(span: MeowSpanRecord): boolean {
    if (this.buffer.length >= this.maxQueueSize) {
      this.dropped += 1;
      return false;
    }
    this.buffer.push(span);
    return true;
  }

  public get droppedCount(): number {
    return this.dropped;
  }

  public get pendingCount(): number {
    return this.buffer.length;
  }

  public async flush(): Promise<Record<string, unknown>> {
    if (this.buffer.length === 0) {
      return { exported: 0, dropped: this.dropped, status_code: 200 };
    }
    const batch = this.buffer.splice(0, this.buffer.length);
    const res = await this.exporter.exportSpans(batch);
    return { ...res, dropped: this.dropped };
  }
}

import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

async function importOptionalOtelPeer(specifier: string): Promise<Record<string, unknown>> {
  try {
    const cwdRequire = createRequire(path.join(process.cwd(), "package.json"));
    const resolved = cwdRequire.resolve(specifier);
    return (await import(pathToFileURL(resolved).href)) as Record<string, unknown>;
  } catch {
    return (await import(specifier)) as Record<string, unknown>;
  }
}

export async function buildNativeOtelTracerProvider(options: {
  serviceName?: string;
  otlpEndpoint?: string | null;
} = {}): Promise<unknown> {
  const serviceName = options.serviceName ?? "meow-service";
  try {
    const resMod = await importOptionalOtelPeer("@opentelemetry/resources");
    const traceMod = await importOptionalOtelPeer("@opentelemetry/sdk-trace-node");
    const expMod = await importOptionalOtelPeer("@opentelemetry/exporter-trace-otlp-http");

    const resourceFromAttributes = resMod["resourceFromAttributes"] as
      | ((attrs: Record<string, string>) => unknown)
      | undefined;
    const NodeTracerProvider = traceMod["NodeTracerProvider"] as new (cfg: unknown) => unknown;
    const BatchSpanProcessor = traceMod["BatchSpanProcessor"] as new (exp: unknown) => unknown;
    const OTLPTraceExporter = expMod["OTLPTraceExporter"] as new (cfg: unknown) => unknown;

    const exporter = new OTLPTraceExporter(
      options.otlpEndpoint ? { url: options.otlpEndpoint } : {},
    );
    const resource = resourceFromAttributes
      ? resourceFromAttributes({ "service.name": serviceName })
      : undefined;
    return new NodeTracerProvider({
      resource,
      spanProcessors: [new BatchSpanProcessor(exporter)],
    });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code ?? "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_MODULE_NOT_FOUND" || msg.includes("Cannot find package")) {
      throw new Error(
        "OpenTelemetry SDK is not installed. Install optional peer packages " +
          "`@opentelemetry/sdk-trace-node @opentelemetry/exporter-trace-otlp-http @opentelemetry/resources` " +
          "or use `OtlpHttpSpanExporter` for zero-extra OTLP/HTTP JSON export.",
      );
    }
    throw err;
  }
}
