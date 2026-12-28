/**
 * Layer-0 HTTP Governance Primitives (Fastify v5):
 * - `MeowMetricsRegistry`: Zero-dependency Prometheus text-format (0.0.4) exporter
 * - `RedactingJsonLogger` & `configureRuntimeLogging`: Single-line JSON structured logging with secret/PII redaction (stderr default for MCP Stdio hygiene)
 * - `TenantRateLimiter`: Reuses `AtomicBoundedRateLimiter` + optional Redis atomic Lua script
 * - `installStandardHttpGovernance`, `makeTenantRateLimitPreHandler`, `registerMcpBearerAuthHook`, `mountMetricsRoute`
 */

import { createRequire } from "node:module";
import { isIP } from "node:net";
import path from "node:path";
import { Readable } from "node:stream";
import type { ReadableStream as NodeWebReadableStream } from "node:stream/web";
import { pathToFileURL } from "node:url";

import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import { AtomicBoundedRateLimiter, type RateLimitVerdict } from "./billing.js";
import { isDevEnvironment, resolveStrictEnvironment } from "./config-base.js";
import { timingSafeEqualStr, utcNowIso } from "./crypto.js";
import {
  EightEncodingStreamRedactor,
  FailClosedPiiRedactor,
  scrubUrlsForLogs,
} from "./security.js";
import { containsPlaintextCredential } from "./tombstone-store.js";

const DEFAULT_PII_REDACTOR = new FailClosedPiiRedactor();
const DEFAULT_SECRET_REDACTOR = new EightEncodingStreamRedactor();

const RESERVED_LOG_KEYS: ReadonlySet<string> = new Set([
  "timestamp",
  "level",
  "service",
  "logger",
  "message",
]);

const HOP_BY_HOP_HEADERS: ReadonlySet<string> = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

export const PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";

export const DEFAULT_EXEMPT_OPS_PATHS: ReadonlySet<string> = new Set([
  "/healthz",
  "/health",
  "/v1/health",
  "/readyz",
  "/ping",
  "/metrics",
  "/v1/metrics",
  "/.well-known/oauth-protected-resource",
  "/.well-known/agent-card.json",
]);

const SENSITIVE_LOG_KEYS: ReadonlySet<string> = new Set([
  "authorization",
  "api_key",
  "apikey",
  "password",
  "passwd",
  "secret",
  "token",
  "access_token",
  "refresh_token",
  "client_secret",
  "cookie",
  "set-cookie",
  "private_key",
  "hmac_secret",
]);

const DYNAMIC_SEGMENT_RE =
  /^(?:[0-9a-fA-F]{8,}|[0-9]+|(?:run|sess|doc|req|job|batch|tkt|usr|call|prop|rev|trace)_[A-Za-z0-9_-]{4,})$/;
const BEARER_INLINE_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;

export function normalizeRouteBucket(routePath: string): string {
  let raw = (routePath || "/").split("?")[0]!.trim();
  if (!raw.startsWith("/")) raw = `/${raw}`;
  if (raw === "/mcp" || raw.startsWith("/mcp/")) return "/mcp";
  const parts = raw.split("/").filter(Boolean);
  const normalized = parts.map((seg) => (DYNAMIC_SEGMENT_RE.test(seg) ? ":id" : seg.toLowerCase()));
  return `/${normalized.join("/")}`;
}

function escapePromLabel(value: string): string {
  return value.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n");
}

function formatPromLabels(labels: ReadonlyArray<readonly [string, string]>): string {
  if (labels.length === 0) return "";
  const pairs = labels.map(([k, v]) => `${k}="${escapePromLabel(v)}"`);
  return `{${pairs.join(",")}}`;
}

export type ExtraGaugeTuple = readonly [string, string, Record<string, string>, number];

export class MeowMetricsRegistry {
  public readonly serviceName: string;
  private readonly types = new Map<string, string>([
    ["meow_http_requests_total", "counter"],
    ["meow_http_errors_total", "counter"],
    ["meow_rate_limit_rejected_total", "counter"],
    ["meow_llm_calls_total", "counter"],
    ["meow_tool_calls_total", "counter"],
    ["meow_budget_usd_total", "counter"],
    ["meow_kill_switch_active", "gauge"],
  ]);
  private readonly help = new Map<string, string>([
    ["meow_http_requests_total", "Total HTTP requests processed by the service."],
    ["meow_http_errors_total", "Total HTTP requests resulting in 4xx or 5xx responses."],
    [
      "meow_rate_limit_rejected_total",
      "Total requests rejected by tenant rate limiter (HTTP 429 / WS 4429).",
    ],
    ["meow_llm_calls_total", "Total model adapter calls executed by the service."],
    ["meow_tool_calls_total", "Total tool executions dispatched by the service."],
    ["meow_budget_usd_total", "Cumulative LLM and compute spend in USD."],
    ["meow_kill_switch_active", "1 when service kill switch is active (non-normal), else 0."],
  ]);
  private readonly values = new Map<
    string,
    { name: string; labels: Array<readonly [string, string]>; value: number }
  >();

  public constructor(options: { serviceName?: string } = {}) {
    this.serviceName = options.serviceName ?? "meow-service";
  }

  private static seriesKey(
    name: string,
    labels: ReadonlyArray<readonly [string, string]>,
  ): string {
    return `${name}\0${labels.map(([k, v]) => `${k}=${v}`).join("\0")}`;
  }

  public inc(
    name: string,
    amount = 1.0,
    options: { labels?: Record<string, string>; helpText?: string } = {},
  ): void {
    const lblItems = Object.entries(options.labels ?? {})
      .map(([k, v]) => [String(k), String(v)] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    if (!this.types.has(name)) this.types.set(name, "counter");
    if (options.helpText && !this.help.has(name)) this.help.set(name, options.helpText);
    const key = MeowMetricsRegistry.seriesKey(name, lblItems);
    const existing = this.values.get(key);
    this.values.set(key, {
      name,
      labels: lblItems,
      value: (existing?.value ?? 0) + amount,
    });
  }

  public setGauge(
    name: string,
    value: number,
    options: { labels?: Record<string, string>; helpText?: string } = {},
  ): void {
    const lblItems = Object.entries(options.labels ?? {})
      .map(([k, v]) => [String(k), String(v)] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    this.types.set(name, "gauge");
    if (options.helpText && !this.help.has(name)) this.help.set(name, options.helpText);
    const key = MeowMetricsRegistry.seriesKey(name, lblItems);
    this.values.set(key, { name, labels: lblItems, value });
  }

  public snapshot(): Record<string, Array<{ labels: Record<string, string>; value: number }>> {
    const out: Record<string, Array<{ labels: Record<string, string>; value: number }>> = {};
    const sorted = [...this.values.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    for (const [, entry] of sorted) {
      const list = out[entry.name] ?? [];
      list.push({ labels: Object.fromEntries(entry.labels), value: entry.value });
      out[entry.name] = list;
    }
    return out;
  }

  public renderPrometheusText(options: {
    killSwitchLevel?: string | null;
    extraGauges?: readonly ExtraGaugeTuple[];
  } = {}): string {
    const grouped = new Map<
      string,
      Array<{ labels: ReadonlyArray<readonly [string, string]>; value: number }>
    >();
    const sorted = [...this.values.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    for (const [, entry] of sorted) {
      const list = grouped.get(entry.name) ?? [];
      list.push({ labels: entry.labels, value: entry.value });
      grouped.set(entry.name, list);
    }

    const typesCopy = new Map(this.types);
    const helpCopy = new Map(this.help);

    if (options.killSwitchLevel != null) {
      const normLv = options.killSwitchLevel.trim().toLowerCase() || "normal";
      const activeVal = normLv === "normal" ? 0.0 : 1.0;
      grouped.set("meow_kill_switch_active", [
        {
          labels: [
            ["level", normLv],
            ["service", this.serviceName],
          ],
          value: activeVal,
        },
      ]);
      typesCopy.set("meow_kill_switch_active", "gauge");
      if (!helpCopy.has("meow_kill_switch_active")) {
        helpCopy.set(
          "meow_kill_switch_active",
          "1 when service kill switch is active (non-normal), else 0.",
        );
      }
    }

    for (const [gName, gHelp, gLabels, gVal] of options.extraGauges ?? []) {
      typesCopy.set(gName, "gauge");
      if (gHelp && !helpCopy.has(gName)) helpCopy.set(gName, gHelp);
      const lblTuple = Object.entries(gLabels)
        .map(([k, v]) => [String(k), String(v)] as const)
        .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      const list = grouped.get(gName) ?? [];
      list.push({ labels: lblTuple, value: gVal });
      grouped.set(gName, list);
    }

    const lines: string[] = [];
    for (const metricName of [...grouped.keys()].sort()) {
      const helpLine = helpCopy.get(metricName);
      if (helpLine) lines.push(`# HELP ${metricName} ${helpLine}`);
      lines.push(`# TYPE ${metricName} ${typesCopy.get(metricName) ?? "counter"}`);
      for (const item of grouped.get(metricName) ?? []) {
        const renderedVal = Number.isInteger(item.value)
          ? String(Math.trunc(item.value))
          : item.value.toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
        lines.push(`${metricName}${formatPromLabels(item.labels)} ${renderedVal}`);
      }
    }
    return `${lines.join("\n")}\n`;
  }
}

// ---------------------------------------------------------------------------
// Redacting JSON Structured Logging (B-04)
// ---------------------------------------------------------------------------

export function redactLogText(
  text: string,
  options: {
    piiRedactor?: FailClosedPiiRedactor;
    secretRedactor?: EightEncodingStreamRedactor;
  } = {},
): string {
  const pii = options.piiRedactor ?? DEFAULT_PII_REDACTOR;
  const sec = options.secretRedactor ?? DEFAULT_SECRET_REDACTOR;
  let cleaned = scrubUrlsForLogs(text);
  cleaned = cleaned.replace(BEARER_INLINE_RE, "Bearer [REDACTED_TOKEN]");
  [cleaned] = sec.redactText(cleaned);
  cleaned = pii.redact(cleaned).redacted_text;
  if (containsPlaintextCredential(cleaned)) {
    cleaned = "[REDACTED_CREDENTIAL_PAYLOAD]";
  }
  return cleaned;
}

function redactExtraValue(
  key: string,
  value: unknown,
  pii: FailClosedPiiRedactor,
  sec: EightEncodingStreamRedactor,
  activeStack: WeakSet<object> = new WeakSet(),
): unknown {
  if (SENSITIVE_LOG_KEYS.has(key.trim().toLowerCase())) {
    return "[REDACTED]";
  }
  if (typeof value === "string") {
    return redactLogText(value, { piiRedactor: pii, secretRedactor: sec });
  }
  if (value !== null && typeof value === "object") {
    if (activeStack.has(value)) {
      return "[Circular]";
    }
    activeStack.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item) => redactExtraValue(key, item, pii, sec, activeStack));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = redactExtraValue(k, v, pii, sec, activeStack);
      }
      return out;
    } finally {
      activeStack.delete(value);
    }
  }
  return value;
}

export type LogLevelName = "DEBUG" | "INFO" | "WARNING" | "ERROR";

const LOG_LEVEL_ORDER: Readonly<Record<LogLevelName, number>> = {
  DEBUG: 10,
  INFO: 20,
  WARNING: 30,
  ERROR: 40,
};

export interface LogSink {
  write(line: string): void;
}

function safeJsonStringify(value: unknown): string {
  const ancestors: object[] = [];
  return JSON.stringify(value, function (_key, val: unknown) {
    if (typeof val === "bigint") {
      return val.toString();
    }
    if (val !== null && typeof val === "object") {
      const parent = this as object;
      while (ancestors.length > 0 && ancestors[ancestors.length - 1] !== parent) {
        ancestors.pop();
      }
      if (ancestors.includes(val)) {
        return "[Circular]";
      }
      ancestors.push(val);
    }
    return val;
  });
}

export class RedactingJsonLogger {
  public readonly serviceName: string;
  public readonly loggerName: string;
  public level: LogLevelName;
  private readonly sink: LogSink;
  private readonly pii = new FailClosedPiiRedactor();
  private readonly secret: EightEncodingStreamRedactor;

  public constructor(options: {
    serviceName: string;
    loggerName?: string;
    level?: LogLevelName;
    sink?: LogSink;
    secretsToGuard?: readonly string[];
  }) {
    this.serviceName = options.serviceName;
    this.loggerName = options.loggerName ?? options.serviceName;
    this.level = options.level ?? "INFO";
    this.sink = options.sink ?? { write: (line) => process.stderr.write(line) };
    this.secret = new EightEncodingStreamRedactor(options.secretsToGuard ?? []);
  }

  public formatRecord(
    level: LogLevelName,
    message: string,
    extra: Record<string, unknown> = {},
  ): string {
    const entry: Record<string, unknown> = {
      timestamp: utcNowIso(),
      level,
      service: this.serviceName,
      logger: this.loggerName,
      message: redactLogText(message, { piiRedactor: this.pii, secretRedactor: this.secret }),
    };
    const seen = new WeakSet<object>();
    seen.add(extra);
    for (const [k, v] of Object.entries(extra)) {
      if (k.startsWith("_") || RESERVED_LOG_KEYS.has(k)) continue;
      entry[k] = redactExtraValue(k, v, this.pii, this.secret, seen);
    }
    return safeJsonStringify(entry);
  }

  public log(level: LogLevelName, message: string, extra: Record<string, unknown> = {}): void {
    if (LOG_LEVEL_ORDER[level] < LOG_LEVEL_ORDER[this.level]) return;
    this.sink.write(`${this.formatRecord(level, message, extra)}\n`);
  }

  public debug(message: string, extra?: Record<string, unknown>): void {
    this.log("DEBUG", message, extra);
  }

  public info(message: string, extra?: Record<string, unknown>): void {
    this.log("INFO", message, extra);
  }

  public warn(message: string, extra?: Record<string, unknown>): void {
    this.log("WARNING", message, extra);
  }

  public error(message: string, extra?: Record<string, unknown>): void {
    this.log("ERROR", message, extra);
  }
}

export function configureRuntimeLogging(
  serviceName: string,
  options: {
    level?: LogLevelName;
    sink?: LogSink;
    loggerName?: string;
    secretsToGuard?: readonly string[];
  } = {},
): RedactingJsonLogger {
  return new RedactingJsonLogger({
    serviceName,
    level: options.level ?? "INFO",
    sink: options.sink,
    loggerName: options.loggerName,
    secretsToGuard: options.secretsToGuard,
  });
}

// ---------------------------------------------------------------------------
// Unified Tenant Rate Limiting (B-02: Local AtomicBoundedRateLimiter + Optional Redis)
// ---------------------------------------------------------------------------

const REDIS_FIXED_WINDOW_LUA = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
local ttl = redis.call('TTL', KEYS[1])
return {current, ttl}
`;

export interface AsyncRedisEvalLike {
  eval(script: string, numKeys: number, key: string, ttl: number): Promise<unknown>;
  quit?(): Promise<unknown>;
  disconnect?(): void;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

async function importOptionalPeer(specifier: string): Promise<Record<string, unknown>> {
  // Resolve from host service cwd first so symlinked `@meowai/core` finds peer deps installed in sibling repos.
  try {
    const cwdRequire = createRequire(path.join(process.cwd(), "package.json"));
    const resolved = cwdRequire.resolve(specifier);
    return (await import(pathToFileURL(resolved).href)) as Record<string, unknown>;
  } catch {
    return (await import(specifier)) as Record<string, unknown>;
  }
}

export class TenantRateLimiter {
  public readonly maxRequestsPerMinute: number;
  private readonly local: AtomicBoundedRateLimiter;
  private readonly keyPrefix: string;
  private redisClient: AsyncRedisEvalLike | null;
  private readonly ownsRedisClient: boolean;
  private readonly redisUrl: string | null;
  private redisInitPromise: Promise<AsyncRedisEvalLike | null> | null = null;
  private redisLoadFailed = false;
  private closed = false;

  public constructor(options: {
    maxRequestsPerMinute?: number;
    maxTrackedKeys?: number;
    redisClient?: AsyncRedisEvalLike | null;
    redisUrl?: string | null;
    keyPrefix?: string;
  } = {}) {
    this.maxRequestsPerMinute = Math.max(1, Math.trunc(options.maxRequestsPerMinute ?? 300));
    this.local = new AtomicBoundedRateLimiter({
      maxRequestsPerMinute: this.maxRequestsPerMinute,
      maxTrackedKeys: options.maxTrackedKeys ?? 10_000,
    });
    this.keyPrefix = options.keyPrefix ?? "meow:rl";
    this.redisClient = options.redisClient ?? null;
    this.ownsRedisClient = options.redisClient == null && Boolean(options.redisUrl);
    this.redisUrl = options.redisUrl ?? null;
  }

  public get usesRedis(): boolean {
    if (this.closed) return false;
    return this.redisClient !== null || (Boolean(this.redisUrl) && !this.redisLoadFailed);
  }

  private async resolveRedisClient(): Promise<AsyncRedisEvalLike | null> {
    if (this.closed) return null;
    if (this.redisClient !== null) return this.redisClient;
    if (!this.redisUrl || this.redisLoadFailed) return null;
    if (!this.redisInitPromise) {
      this.redisInitPromise = (async () => {
        try {
          const mod = (await importOptionalPeer("ioredis")) as {
            default?: new (url: string, opts?: Record<string, unknown>) => AsyncRedisEvalLike;
            Redis?: new (url: string, opts?: Record<string, unknown>) => AsyncRedisEvalLike;
          };
          const RedisCtor = mod.default ?? mod.Redis;
          if (RedisCtor && !this.closed) {
            const client = new RedisCtor(this.redisUrl!, {
              lazyConnect: true,
              maxRetriesPerRequest: 1,
            });
            // Attach error handler so transient Redis outages never emit unhandled EventEmitter errors
            client.on?.("error", () => undefined);
            this.redisClient = client;
          } else {
            this.redisLoadFailed = true;
          }
        } catch {
          this.redisClient = null;
          this.redisLoadFailed = true;
        }
        return this.redisClient;
      })();
    }
    return this.redisInitPromise;
  }

  public async close(): Promise<void> {
    this.closed = true;
    const pendingInit = this.redisInitPromise;
    this.redisInitPromise = null;
    if (pendingInit) {
      try {
        await pendingInit;
      } catch {
        // ignore failed lazy init on close
      }
    }
    if (this.ownsRedisClient && this.redisClient) {
      const client = this.redisClient;
      this.redisClient = null;
      try {
        if (typeof client.quit === "function") {
          await client.quit();
        } else {
          client.disconnect?.();
        }
      } catch {
        client.disconnect?.();
      }
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async check(
    tenantId: string,
    route: string,
    method = "POST",
    options: { nowTs?: number | null } = {},
  ): Promise<RateLimitVerdict> {
    const normTenant = (tenantId || "anonymous").trim().toLowerCase() || "anonymous";
    const normRoute = normalizeRouteBucket(route);
    const bucketKey = `${normTenant}:${method.toUpperCase()}:${normRoute}`;
    const nowSec = options.nowTs ?? Date.now() / 1000;

    const client = await this.resolveRedisClient();
    if (client !== null) {
      const minuteSlot = Math.floor(nowSec / 60);
      const redisKey = `${this.keyPrefix}:${bucketKey}:${minuteSlot}`;
      try {
        const res = (await client.eval(
          REDIS_FIXED_WINDOW_LUA,
          1,
          redisKey,
          60,
        )) as unknown[];
        const count = Number(res[0] ?? 0);
        const rawTtl = res.length > 1 ? Number(res[1]) : 60;
        const ttl = rawTtl > 0 ? Math.max(1, Math.trunc(rawTtl)) : 60;
        if (count > this.maxRequestsPerMinute) {
          return {
            allowed: false,
            retry_after_seconds: ttl,
            remaining: 0,
            reason: "REDIS_RPM_LIMIT_EXCEEDED",
          };
        }
        return {
          allowed: true,
          retry_after_seconds: 0.0,
          remaining: Math.max(0, this.maxRequestsPerMinute - count),
          reason: "OK",
        };
      } catch {
        // Fail-closed fallback onto bounded local limiter (using unified epoch clock)
        return this.local.checkAndConsume(bucketKey, { nowTs: nowSec });
      }
    }

    return this.local.checkAndConsume(bucketKey, { nowTs: nowSec });
  }
}

export function extractRateLimitTenant(
  headers: Record<string, string | string[] | undefined>,
  clientHost?: string | null,
  options: { trustTenantHeader?: boolean; trustedProxies?: ReadonlySet<string> | null } = {},
): string {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") lower[k.toLowerCase()] = v;
    else if (Array.isArray(v) && v.length > 0) lower[k.toLowerCase()] = v[0] ?? "";
  }
  if (options.trustTenantHeader) {
    const explicit = (lower["x-tenant-id"] || lower["x-org-id"] || "").trim();
    if (explicit) return explicit.slice(0, 128);
  }
  const peer = (clientHost || "local").trim() || "local";
  if (options.trustedProxies && options.trustedProxies.has(peer)) {
    const rawXff = (lower["x-forwarded-for"] || "").trim();
    if (rawXff) {
      const hops = rawXff
        .split(",")
        .map((h) => h.trim())
        .filter(Boolean);
      for (let i = hops.length - 1; i >= 0; i -= 1) {
        const hop = hops[i]!;
        if (options.trustedProxies.has(hop)) continue;
        if (isIP(hop) !== 0) {
          return `ip:${hop}`;
        }
      }
    }
  }
  return `ip:${peer}`;
}

interface FastifyGovernanceState {
  metricsRegistry?: MeowMetricsRegistry;
  rateLimiter?: TenantRateLimiter;
}

const APP_GOV_STATE = new WeakMap<FastifyInstance, FastifyGovernanceState>();

function getOrInitAppState(app: FastifyInstance): FastifyGovernanceState {
  let state = APP_GOV_STATE.get(app);
  if (!state) {
    state = {};
    APP_GOV_STATE.set(app, state);
  }
  return state;
}

export function getAppMetricsRegistry(app: FastifyInstance): MeowMetricsRegistry | undefined {
  return APP_GOV_STATE.get(app)?.metricsRegistry;
}

export function getAppRateLimiter(app: FastifyInstance): TenantRateLimiter | undefined {
  return APP_GOV_STATE.get(app)?.rateLimiter;
}

const MCP_AUTH_PRINCIPALS = new WeakMap<FastifyRequest, unknown>();

/** Retrieve the verified principal attached by `registerMcpBearerAuthHook` for the current request. */
export function getMcpAuthPrincipal<T = unknown>(request: FastifyRequest): T | undefined {
  return MCP_AUTH_PRINCIPALS.get(request) as T | undefined;
}

export function makeTenantRateLimitPreHandler(options: {
  limiter?: TenantRateLimiter;
  maxRequestsPerMinute?: number;
  redisClient?: AsyncRedisEvalLike | null;
  metrics?: MeowMetricsRegistry;
  serviceName?: string;
  tenantExtractor?: (request: FastifyRequest) => string;
  trustTenantHeader?: boolean;
} = {}): (request: FastifyRequest, reply: FastifyReply) => Promise<void> {
  const resolvedLimiter =
    options.limiter ??
    new TenantRateLimiter({
      maxRequestsPerMinute: options.maxRequestsPerMinute ?? 300,
      redisClient: options.redisClient,
    });
  const serviceName = options.serviceName ?? "meow-service";

  return async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const tenantId = options.tenantExtractor
      ? options.tenantExtractor(request)
      : extractRateLimitTenant(request.headers, request.ip || "local", {
          trustTenantHeader: options.trustTenantHeader,
        });
    const matchedRoute = request.routeOptions?.url;
    const routeBucket = matchedRoute
      ? normalizeRouteBucket(matchedRoute)
      : "__unmatched__";
    const verdict = await resolvedLimiter.check(tenantId, routeBucket, request.method);
    if (!verdict.allowed) {
      if (options.metrics) {
        options.metrics.inc("meow_rate_limit_rejected_total", 1, {
          labels: { service: serviceName, route: routeBucket, reason: verdict.reason },
        });
      }
      const retryAfter = String(Math.max(1, Math.ceil(verdict.retry_after_seconds)));
      reply
        .code(429)
        .header("Retry-After", retryAfter)
        .header("X-RateLimit-Remaining", "0")
        .send({
          code: "RATE_LIMIT_EXCEEDED",
          message: "Tenant rate limit exceeded; retry after cooldown.",
          reason: verdict.reason,
          retry_after_seconds: verdict.retry_after_seconds,
        });
      return reply;
    }
  };
}

export function registerMcpBearerAuthHook(
  app: FastifyInstance,
  options: {
    verifier: (authHeader: string | null) => unknown;
    requireAuth?: boolean;
    mcpPrefix?: string;
    resourceMetadataPath?: string;
  },
): void {
  const requireAuth = options.requireAuth ?? true;
  const prefix = (options.mcpPrefix ?? "/mcp").replace(/\/+$/, "") || "/mcp";
  const resourceMetadata =
    options.resourceMetadataPath ?? "/.well-known/oauth-protected-resource";

  app.addHook("onRequest", async (request, reply) => {
    const reqPath = request.url.split("?")[0] ?? "";
    if (reqPath !== prefix && !reqPath.startsWith(`${prefix}/`)) {
      return;
    }

    const rawAuth = request.headers["authorization"];
    const authHeader = typeof rawAuth === "string" ? rawAuth : null;
    if (!authHeader) {
      if (!requireAuth) return;
      reply
        .code(401)
        .header("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadata}"`)
        .header("Cache-Control", "private, no-store")
        .send({
          error: "AUTH_CONTEXT_MISSING",
          message: "Bearer token required for /mcp.",
        });
      return reply;
    }

    try {
      const principal = await options.verifier(authHeader);
      if (principal !== undefined) {
        MCP_AUTH_PRINCIPALS.set(request, principal);
      }
    } catch (err) {
      const errObj = err as { code?: string; error_code?: string; statusCode?: number; status_code?: number };
      const errCode = String(errObj.code ?? errObj.error_code ?? "AUTH_INVALID");
      let status = Number(
        errObj.statusCode ?? errObj.status_code ?? (errCode.includes("AUD_MISMATCH") ? 403 : 401),
      );
      if (status !== 401 && status !== 403) status = 401;
      reply
        .code(status)
        .header("WWW-Authenticate", `Bearer resource_metadata="${resourceMetadata}"`)
        .header("Cache-Control", "private, no-store")
        .send({
          error: errCode,
          message: "Unauthorized MCP Bearer token.",
        });
      return reply;
    }
  });
}

export function mountMetricsRoute(
  app: FastifyInstance,
  options: {
    serviceName: string;
    metricsRegistry?: MeowMetricsRegistry | null;
    killSwitchProvider?: (() => string) | null;
    extraGaugesProvider?: (() => readonly ExtraGaugeTuple[]) | null;
    metricsBearerToken?: string | null;
    environment?: string | null;
  },
): MeowMetricsRegistry {
  const state = getOrInitAppState(app);
  const registry =
    options.metricsRegistry ??
    state.metricsRegistry ??
    new MeowMetricsRegistry({ serviceName: options.serviceName });
  state.metricsRegistry = registry;

  if (app.hasRoute({ method: "GET", url: "/metrics" })) {
    return registry;
  }

  const expectedToken =
    options.metricsBearerToken !== undefined && options.metricsBearerToken !== null
      ? options.metricsBearerToken
      : (process.env["MEOW_METRICS_BEARER_TOKEN"] ?? "").trim();
  const svcPrefix = options.serviceName
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, "_");
  const runtimeEnv = resolveStrictEnvironment(svcPrefix || "MEOW", process.env, {
    explicitEnvironment: options.environment ?? null,
    fallbackToMeow: true,
  });
  const requireAuthInProd = !isDevEnvironment(runtimeEnv);

  app.get("/metrics", async (request, reply) => {
    if (expectedToken || requireAuthInProd) {
      if (!expectedToken) {
        return reply.code(503).send({ detail: "METRICS_BEARER_TOKEN_NOT_CONFIGURED_IN_PROD" });
      }
      if (
        requireAuthInProd &&
        (expectedToken.length < 16 ||
          /^(?:dev|test|changeme|placeholder|example|default)/i.test(expectedToken))
      ) {
        return reply.code(503).send({ detail: "METRICS_BEARER_TOKEN_WEAK_IN_PROD" });
      }
      const auth =
        typeof request.headers["authorization"] === "string"
          ? request.headers["authorization"]
          : "";
      if (!auth.startsWith("Bearer ")) {
        return reply.code(401).send({ detail: "METRICS_BEARER_TOKEN_REQUIRED" });
      }
      const provided = auth.slice(7).trim();
      if (!timingSafeEqualStr(provided, expectedToken)) {
        return reply.code(403).send({ detail: "INVALID_METRICS_BEARER_TOKEN" });
      }
    }
    const ksLevel = options.killSwitchProvider ? options.killSwitchProvider() : "normal";
    const extra = options.extraGaugesProvider ? options.extraGaugesProvider() : [];
    const body = registry.renderPrometheusText({
      killSwitchLevel: ksLevel,
      extraGauges: extra,
    });
    return reply.type(PROMETHEUS_CONTENT_TYPE).send(body);
  });

  return registry;
}

export function installStandardHttpGovernance(
  app: FastifyInstance,
  options: {
    serviceName: string;
    maxRequestsPerMinute?: number | null;
    redisClient?: AsyncRedisEvalLike | null;
    redisUrl?: string | null;
    metricsRegistry?: MeowMetricsRegistry | null;
    killSwitchProvider?: (() => string) | null;
    extraGaugesProvider?: (() => readonly ExtraGaugeTuple[]) | null;
    metricsBearerToken?: string | null;
    environment?: string | null;
    mountMetrics?: boolean;
    exemptPaths?: ReadonlySet<string>;
    deferWebsocketRateLimit?: boolean;
    trustTenantHeader?: boolean;
    trustedProxies?: ReadonlySet<string> | null;
  },
): [TenantRateLimiter, MeowMetricsRegistry] {
  let resolvedRpm: number;
  if (options.maxRequestsPerMinute == null) {
    const rawRpm = (process.env["MEOW_RATE_LIMIT_RPM"] ?? "").trim();
    const parsed = Number.parseInt(rawRpm, 10);
    resolvedRpm = !Number.isNaN(parsed) && parsed > 0 ? parsed : 300;
  } else {
    resolvedRpm = Math.max(1, Math.trunc(options.maxRequestsPerMinute));
  }

  const resolvedRedisUrl =
    options.redisUrl !== undefined
      ? options.redisUrl
      : (process.env["REDIS_URL"] ?? "").trim() || null;

  const state = getOrInitAppState(app);
  const registry =
    options.metricsRegistry ??
    state.metricsRegistry ??
    new MeowMetricsRegistry({ serviceName: options.serviceName });
  const limiter = new TenantRateLimiter({
    maxRequestsPerMinute: resolvedRpm,
    redisClient: options.redisClient,
    redisUrl: options.redisClient ? null : resolvedRedisUrl,
  });
  state.metricsRegistry = registry;
  state.rateLimiter = limiter;

  app.addHook("onClose", async () => {
    await limiter.close();
  });

  const exemptPaths = options.exemptPaths ?? DEFAULT_EXEMPT_OPS_PATHS;
  const trustTenantHeader = options.trustTenantHeader ?? false;

  app.addHook("onRequest", async (request, reply) => {
    const reqPath = request.url.split("?")[0] ?? "/";
    const matchedUrl = request.routeOptions?.url;
    const routeBucket = matchedUrl ? normalizeRouteBucket(matchedUrl) : "__unmatched__";
    const upgradeHdr = request.headers["upgrade"];
    const connHdr = request.headers["connection"];
    const isWsHeader =
      typeof upgradeHdr === "string" &&
      upgradeHdr.trim().toLowerCase() === "websocket" &&
      typeof connHdr === "string" &&
      connHdr.toLowerCase().includes("upgrade");
    const isWsRoute =
      matchedUrl !== undefined &&
      (/(?:^|\/)(?:ws|websocket|realtime|media|stream)(?:\/|$)/i.test(matchedUrl) ||
        Boolean((request.routeOptions?.config as unknown as Record<string, unknown> | undefined)?.["websocket"]));
    const isWsUpgrade = isWsHeader && isWsRoute;
    if (isWsUpgrade && options.deferWebsocketRateLimit) {
      // Handler will perform WS-bucket check and close with WS 4429 (`RATE_LIMIT_EXCEEDED`)
      return;
    }
    const method = isWsUpgrade ? "WS" : request.method.toUpperCase();
    if (!exemptPaths.has(reqPath)) {
      const rateLimitKey = extractRateLimitTenant(request.headers, request.ip || "local", {
        trustTenantHeader,
        trustedProxies: options.trustedProxies ?? null,
      });
      const verdict = await limiter.check(rateLimitKey, routeBucket, method);
      if (!verdict.allowed) {
        registry.inc("meow_rate_limit_rejected_total", 1, {
          labels: {
            service: options.serviceName,
            route: routeBucket,
            reason: verdict.reason,
          },
        });
        const retryAfter = String(Math.max(1, Math.ceil(verdict.retry_after_seconds)));
        reply
          .code(429)
          .header("Retry-After", retryAfter)
          .header("X-RateLimit-Remaining", "0")
          .send({
            code: "RATE_LIMIT_EXCEEDED",
            message: "Tenant rate limit exceeded; retry after cooldown.",
            reason: verdict.reason,
            retry_after_seconds: verdict.retry_after_seconds,
          });
        return reply;
      }
      reply.header("X-RateLimit-Remaining", String(verdict.remaining));
    }
  });

  app.addHook("onResponse", async (request, reply) => {
    const matchedUrl = request.routeOptions?.url;
    const routeBucket = matchedUrl ? normalizeRouteBucket(matchedUrl) : "__unmatched__";
    const method = request.method.toUpperCase();
    const statusStr = String(reply.statusCode);
    registry.inc("meow_http_requests_total", 1, {
      labels: {
        service: options.serviceName,
        method,
        route: routeBucket,
        status: statusStr,
      },
    });
    if (reply.statusCode >= 400) {
      registry.inc("meow_http_errors_total", 1, {
        labels: {
          service: options.serviceName,
          method,
          route: routeBucket,
          status: statusStr,
        },
      });
    }
  });

  if (options.mountMetrics ?? true) {
    mountMetricsRoute(app, {
      serviceName: options.serviceName,
      metricsRegistry: registry,
      killSwitchProvider: options.killSwitchProvider,
      extraGaugesProvider: options.extraGaugesProvider,
      metricsBearerToken: options.metricsBearerToken,
      environment: options.environment,
    });
  }

  return [limiter, registry];
}

// ---------------------------------------------------------------------------
// Unified Fastify <-> Web Standard MCP Streamable HTTP Bridge Helpers
// ---------------------------------------------------------------------------

/**
 * Normalize `Accept` header for `@modelcontextprotocol/sdk` Streamable HTTP transport.
 * Real clients (`curl`, `fetch`, browsers) send `Accept: *\/\*` or `application/json`,
 * which otherwise triggers HTTP 406 from MCP SDK's dual-MIME negotiation check.
 */
export function normalizeMcpStreamableAccept(headers: Headers): void {
  const raw = (headers.get("accept") ?? "").toLowerCase();
  const hasJson = raw.includes("application/json");
  const hasSse = raw.includes("text/event-stream");
  if (!raw || raw.includes("*/*") || !hasJson || !hasSse) {
    headers.set("accept", "application/json, text/event-stream");
  }
}

/**
 * Convert a Fastify request into a clean Web Standard `Request` for MCP Streamable HTTP,
 * stripping stale `content-length`/`transfer-encoding`, guarding malformed `Host`, and normalizing `Accept`.
 */
export function buildWebRequestFromFastify(request: FastifyRequest): Request {
  const proto = request.protocol === "https" ? "https" : "http";
  const rawHost = typeof request.headers.host === "string" ? request.headers.host.trim() : "";
  const safePath = request.url.startsWith("/") ? request.url : `/${request.url}`;
  let url: string;
  try {
    url = new URL(safePath, `${proto}://${rawHost || "127.0.0.1"}`).toString();
  } catch {
    url = new URL(safePath, `${proto}://127.0.0.1`).toString();
  }
  const headers = new Headers();
  for (const [k, v] of Object.entries(request.headers)) {
    const lk = k.toLowerCase();
    if (lk === "content-length" || lk === "transfer-encoding") continue;
    if (typeof v === "string") headers.set(k, v);
    else if (Array.isArray(v)) headers.set(k, v.join(", "));
  }
  normalizeMcpStreamableAccept(headers);

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD" && request.body !== undefined;
  let body: string | undefined;
  if (hasBody) {
    body = typeof request.body === "string" ? request.body : JSON.stringify(request.body);
    if (!headers.has("content-type")) {
      headers.set("content-type", "application/json");
    }
  }
  return new Request(url, { method, headers, body });
}

/**
 * Forward a Web Standard `Response` returned by `@modelcontextprotocol/sdk` onto Fastify `reply`.
 * Streams `text/event-stream` bodies without buffering and strips hop-by-hop headers.
 */
export async function writeWebResponseToFastify(
  reply: FastifyReply,
  webResponse: Response,
): Promise<FastifyReply> {
  reply.code(webResponse.status);
  webResponse.headers.forEach((value, key) => {
    if (!HOP_BY_HOP_HEADERS.has(key.toLowerCase())) {
      reply.header(key, value);
    }
  });
  const ct = (webResponse.headers.get("content-type") ?? "").toLowerCase();
  if (ct.includes("text/event-stream") && webResponse.body) {
    return reply.send(
      Readable.fromWeb(webResponse.body as unknown as NodeWebReadableStream),
    );
  }
  const text = await webResponse.text();
  return reply.send(text);
}
