/**
 * Cross-Template Wire Protocol Helpers (Fastify v5):
 * - Signed HMAC-SHA256 Bearer Tokens (`v1.<payload_b64>.<sig_b64>`)
 * - Fail-closed Admin Bearer preHandler
 * - Standard `MeowErrorEnvelope`, `KillSwitchPayload`, `formatAguiSse`, `parseOrgAndTraceHeaders`
 * - `mountStandardOpsRoutes` (`GET /healthz`, `GET /readyz`, `GET /metrics`, `POST /v1/admin/kill-switch`)
 */

import crypto from "node:crypto";

import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { Transform } from "node:stream";
import { z } from "zod";

import {
  b64urlDecode,
  b64urlEncode,
  canonicalizeJcs,
  timingSafeEqualStr,
  utcNowIso,
} from "./crypto.js";
import { StandardKillSwitchController } from "./governance.js";
import { MeowMetricsRegistry, mountMetricsRoute } from "./http-ops.js";

export class BearerAuthError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  public constructor(code: string, message: string, options: { statusCode?: number } = {}) {
    super(message);
    this.name = "BearerAuthError";
    this.code = code;
    this.statusCode = options.statusCode ?? 401;
  }
}

export const SignedBearerClaimsSchema = z.object({
  tenant_id: z.string(),
  user_id: z.string(),
  roles: z.array(z.string()).default(["engineer"]),
  scopes: z.array(z.string()).default(["read", "write"]),
  audience: z.string().default("meow"),
  exp: z.number().int().nullable().optional().default(null),
});

export type SignedBearerClaims = z.output<typeof SignedBearerClaimsSchema>;

export function issueSignedBearerToken(params: {
  secret: string;
  tenantId: string;
  userId: string;
  roles?: readonly string[];
  scopes?: readonly string[];
  audience?: string;
  ttlSeconds?: number;
  nowTs?: number | null;
}): string {
  if (!params.secret) {
    throw new Error("Signing secret must not be empty");
  }
  const now = params.nowTs ?? Math.floor(Date.now() / 1000);
  const payload = {
    tenant_id: params.tenantId,
    user_id: params.userId,
    roles: [...(params.roles ?? ["engineer"])],
    scopes: [...(params.scopes ?? ["read", "write"])],
    audience: params.audience ?? "meow",
    exp: now + (params.ttlSeconds ?? 3600),
  };
  const payloadB64 = b64urlEncode(canonicalizeJcs(payload));
  const sig = crypto
    .createHmac("sha256", Buffer.from(params.secret, "utf8"))
    .update(payloadB64, "ascii")
    .digest();
  return `v1.${payloadB64}.${b64urlEncode(sig)}`;
}

export function verifySignedBearerToken(
  authorization: string | null | undefined,
  options: {
    secret: string;
    expectedAudience?: string | null;
    nowTs?: number | null;
  },
): SignedBearerClaims {
  if (!options.secret || !options.secret.trim()) {
    throw new BearerAuthError("INVALID_SECRET_CONFIG", "Signing secret must be non-empty", {
      statusCode: 500,
    });
  }
  if (!authorization || !authorization.startsWith("Bearer ")) {
    throw new BearerAuthError("MISSING_BEARER_TOKEN", "Missing Bearer Authorization header", {
      statusCode: 401,
    });
  }
  const rawToken = authorization.slice(7).trim();
  const parts = rawToken.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new BearerAuthError("INVALID_TOKEN_FORMAT", "Unsupported or unsigned Bearer token", {
      statusCode: 401,
    });
  }
  const payloadB64 = parts[1]!;
  const sigB64 = parts[2]!;
  const expectedSig = b64urlEncode(
    crypto
      .createHmac("sha256", Buffer.from(options.secret, "utf8"))
      .update(payloadB64, "ascii")
      .digest(),
  );
  if (!timingSafeEqualStr(sigB64, expectedSig)) {
    throw new BearerAuthError("INVALID_TOKEN_SIGNATURE", "Bearer token signature mismatch", {
      statusCode: 401,
    });
  }

  let claims: SignedBearerClaims;
  try {
    const raw = JSON.parse(b64urlDecode(payloadB64).toString("utf8")) as unknown;
    claims = SignedBearerClaimsSchema.parse(raw);
  } catch {
    throw new BearerAuthError("MALFORMED_TOKEN_CLAIMS", "Malformed Bearer token payload", {
      statusCode: 401,
    });
  }

  const now = options.nowTs ?? Math.floor(Date.now() / 1000);
  if (claims.exp == null || !Number.isFinite(claims.exp) || now >= claims.exp) {
    throw new BearerAuthError("TOKEN_EXPIRED", "Bearer token has expired or lacks exp", {
      statusCode: 401,
    });
  }
  if (options.expectedAudience != null && claims.audience !== options.expectedAudience) {
    throw new BearerAuthError(
      "OAUTH_AUD_MISMATCH",
      `Token audience '${claims.audience}' does not match '${options.expectedAudience}'`,
      { statusCode: 403 },
    );
  }
  return claims;
}

export type FastifyPreHandler = (
  request: FastifyRequest,
  reply: FastifyReply,
) => Promise<unknown> | void;

export function makeBearerAdminPreHandler(options: {
  adminToken?: string | null;
  hmacSecret?: string | null;
  expectedAudience?: string | null;
} = {}): FastifyPreHandler {
  return async (request: FastifyRequest, reply: FastifyReply) => {
    const rawHeader = request.headers["authorization"];
    const authorization = typeof rawHeader === "string" ? rawHeader : null;
    if (!authorization || !authorization.startsWith("Bearer ")) {
      reply.code(401).send({ detail: "ADMIN_BEARER_TOKEN_REQUIRED" });
      return reply;
    }
    const raw = authorization.slice(7).trim();
    if (options.adminToken && timingSafeEqualStr(raw, options.adminToken)) {
      return;
    }
    if (options.hmacSecret) {
      try {
        const claims = verifySignedBearerToken(authorization, {
          secret: options.hmacSecret,
          expectedAudience: options.expectedAudience,
        });
        if (!claims.roles.includes("admin")) {
          reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
          return reply;
        }
        return;
      } catch (err) {
        if (err instanceof BearerAuthError) {
          reply.code(err.statusCode).send({ detail: err.code });
          return reply;
        }
        reply.code(401).send({ detail: "INVALID_ADMIN_BEARER_TOKEN" });
        return reply;
      }
    }
    reply.code(403).send({ detail: "INVALID_ADMIN_BEARER_TOKEN" });
    return reply;
  };
}

export const MeowErrorEnvelopeSchema = z.object({
  code: z.string(),
  message: z.string(),
  request_id: z.string().nullable().default(null),
  retryable: z.boolean().default(false),
  trace_id: z.string().nullable().default(null),
  details: z.record(z.string(), z.unknown()).default({}),
});

export type MeowErrorEnvelopeInput = z.input<typeof MeowErrorEnvelopeSchema>;
export type MeowErrorEnvelope = z.output<typeof MeowErrorEnvelopeSchema>;

export function createMeowErrorEnvelope(input: MeowErrorEnvelopeInput): MeowErrorEnvelope {
  return MeowErrorEnvelopeSchema.parse(input);
}

export const KillSwitchPayloadSchema = z.object({
  level: z.string().nullable().optional(),
  active: z.boolean().nullable().optional(),
  reason: z.string().optional().default(""),
  updated_by: z.string().optional().default("ops"),
  shed_lanes: z.array(z.string()).nullable().optional(),
  shed_tools: z.array(z.string()).nullable().optional(),
});

export type KillSwitchPayload = z.output<typeof KillSwitchPayloadSchema>;

export function escapeSseData(rawJson: string): string {
  return rawJson
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029")
    .replace(/\u0085/g, "\\u0085")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n");
}

export function formatAguiSse(
  eventType: string,
  payload: Record<string, unknown>,
  options: { seq?: number | null } = {},
): string {
  if (!eventType || /[\r\n]/.test(eventType)) {
    throw new Error("INVALID_SSE_EVENT_TYPE");
  }
  const frame: Record<string, unknown> = {
    ...payload,
    type: eventType,
    timestamp: utcNowIso(),
  };
  if (options.seq != null) {
    frame["seq"] = options.seq;
  }
  const lines: string[] = [];
  if (options.seq != null) {
    lines.push(`id: ${options.seq}`);
  }
  lines.push(`event: ${eventType}`);
  lines.push(`data: ${escapeSseData(JSON.stringify(frame))}`);
  return `${lines.join("\n")}\n\n`;
}

export function parseOrgAndTraceHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string> {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") lower[k.toLowerCase()] = v;
    else if (Array.isArray(v) && v.length > 0) lower[k.toLowerCase()] = v[0] ?? "";
  }
  const orgId = lower["x-org-id"] || lower["x-tenant-id"] || "org-default";
  return {
    org_id: orgId,
    tenant_id: orgId,
    traceparent: lower["traceparent"] || "",
    request_id: lower["x-request-id"] || "",
  };
}

export const CANONICAL_SSE_EVENTS: readonly string[] = Object.freeze([
  "plan_updated",
  "tool_call",
  "ui_card",
  "approval_required",
  "token_delta",
  "async_task_card",
  "completed",
  "failed",
]);

export function sseResponseHeaders(): Record<string, string> {
  return {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache, no-transform",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
  };
}

export function formatSseHeartbeat(): string {
  return ": ping\n\n";
}

/**
 * Pure-Fastify streaming request-body byte cap defending against both Content-Length and
 * Transfer-Encoding: chunked payload DoS with guaranteed HTTP 413 response.
 */
export function registerStreamingBodyLimitHook(
  app: FastifyInstance,
  options: { maxBodyBytes?: number } = {},
): void {
  const rawLimit = options.maxBodyBytes ?? 2 * 1024 * 1024;
  const maxBodyBytes =
    typeof rawLimit === "number" && Number.isFinite(rawLimit)
      ? Math.max(1024, Math.trunc(rawLimit))
      : 2 * 1024 * 1024;
  const payload = {
    code: "PAYLOAD_TOO_LARGE",
    message: `Request body exceeded limit (${maxBodyBytes} bytes)`,
    retryable: false,
  };

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const rawLen = request.headers["content-length"];
    if (rawLen !== undefined) {
      const lenStr = Array.isArray(rawLen) ? rawLen[0] : rawLen;
      const trimmed = typeof lenStr === "string" ? lenStr.trim() : "";
      if (!/^\d+$/.test(trimmed)) {
        reply.code(400).send({
          code: "INVALID_CONTENT_LENGTH",
          message: "Content-Length header must be a non-negative integer",
          retryable: false,
        });
        return reply;
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isSafeInteger(parsed) || parsed > maxBodyBytes) {
        reply.code(413).send(payload);
        return reply;
      }
    }
    return undefined;
  });

  app.addHook("preParsing", async (_request: FastifyRequest, _reply: FastifyReply, stream) => {
    let seen = 0;
    const limiter = new Transform({
      transform(chunk: Buffer | string, _encoding, callback) {
        const size = Buffer.isBuffer(chunk) ? chunk.byteLength : Buffer.byteLength(chunk);
        seen += size;
        if (seen > maxBodyBytes) {
          const err = Object.assign(new Error(payload.message), {
            statusCode: 413,
            code: "FST_ERR_CTP_BODY_TOO_LARGE",
          });
          callback(err);
          return;
        }
        callback(null, chunk);
      },
    });
    stream.on("error", (err) => {
      limiter.destroy(err);
    });
    return stream.pipe(limiter);
  });
}

export function mountStandardOpsRoutes(
  app: FastifyInstance,
  options: {
    serviceName: string;
    version?: string;
    killSwitch?: StandardKillSwitchController | null;
    mountHealthz?: boolean;
    mountReadyz?: boolean;
    mountMetrics?: boolean;
    mountKillSwitch?: boolean;
    metricsRegistry?: MeowMetricsRegistry | null;
    metricsBearerToken?: string | null;
    environment?: string | null;
    adminPreHandler?: FastifyPreHandler | null;
    adminBearerToken?: string | null;
    adminHmacSecret?: string | null;
    adminExpectedAudience?: string | null;
    extraHealthProvider?: (() => Record<string, unknown>) | null;
    readinessProbe?: (() => boolean) | null;
  },
): StandardKillSwitchController {
  const controller = options.killSwitch ?? new StandardKillSwitchController();
  const version = options.version ?? "0.1.0";

  if ((options.mountHealthz ?? true) && !app.hasRoute({ method: "GET", url: "/healthz" })) {
    app.get("/healthz", async () => {
      const extra = options.extraHealthProvider ? options.extraHealthProvider() : {};
      return {
        status: "ok",
        service: options.serviceName,
        version,
        kill_switch: controller.state.level,
        ...extra,
      };
    });
  }

  if ((options.mountReadyz ?? true) && !app.hasRoute({ method: "GET", url: "/readyz" })) {
    app.get("/readyz", async (_request, reply) => {
      const ready = options.readinessProbe ? options.readinessProbe() : true;
      const payload = {
        status: ready ? "ready" : "draining",
        ready,
        service: options.serviceName,
        version,
        kill_switch: controller.state.level,
      };
      if (!ready) {
        return reply.code(503).send(payload);
      }
      return payload;
    });
  }

  if (
    (options.mountKillSwitch ?? true) &&
    !app.hasRoute({ method: "POST", url: "/v1/admin/kill-switch" })
  ) {
    const resolvedAdminPreHandler =
      options.adminPreHandler ??
      makeBearerAdminPreHandler({
        adminToken: options.adminBearerToken,
        hmacSecret: options.adminHmacSecret,
        expectedAudience: options.adminExpectedAudience,
      });

    app.post(
      "/v1/admin/kill-switch",
      { preHandler: [resolvedAdminPreHandler] },
      async (request, reply) => {
        const parsed = KillSwitchPayloadSchema.safeParse(request.body ?? {});
        if (!parsed.success) {
          return reply.code(422).send({ detail: parsed.error.message });
        }
        try {
          const state = controller.update({
            level: parsed.data.level,
            active: parsed.data.active,
            reason: parsed.data.reason,
            updatedBy: parsed.data.updated_by,
          });
          return {
            ok: true,
            service: options.serviceName,
            ...state.toDict(),
          };
        } catch (err) {
          return reply
            .code(422)
            .send({ detail: err instanceof Error ? err.message : String(err) });
        }
      },
    );
  }

  if (options.mountMetrics ?? true) {
    mountMetricsRoute(app, {
      serviceName: options.serviceName,
      metricsRegistry: options.metricsRegistry,
      killSwitchProvider: () => controller.state.level,
      metricsBearerToken: options.metricsBearerToken,
      environment: options.environment,
    });
  }

  return controller;
}
