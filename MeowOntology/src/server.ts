/**
 * Hardened Fastify v5 REST Service for Standalone MeowOntology (:8050)
 * with HS256 JWT Auth (RFC 8707 aud), @meowai/core Governance Shell,
 * Kill-Switch, DNS Rebinding / CORS Guard, and Strict RBAC/ACL.
 */

import { createHmac, timingSafeEqual } from "node:crypto";

import {
  isDevEnvironment,
  parseEnvStringList,
  resolveAllowedHosts,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core/config-base";
import { b64urlDecode, b64urlEncode } from "@meowai/core/crypto";
import {
  StandardKillSwitchController,
  StandardKillSwitchLevel,
} from "@meowai/core/governance";
import {
  installStandardHttpGovernance,
  RedactingJsonLogger,
} from "@meowai/core/http-ops";
import {
  KillSwitchPayloadSchema,
  registerStreamingBodyLimitHook,
} from "@meowai/core/protocol";
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from "fastify";
import { z, ZodError } from "zod";

import { OntologyActionRuntime } from "./actions-runtime.js";
import { OntologyCompiler } from "./compiler.js";
import { OntologyContext } from "./domain/context.js";
import {
  type ActionBindingSchema,
  type CausalRuleSchema,
  type LinkTypeSchema,
  type ObjectInstanceSchema,
  type ObjectLinkSchema,
  type ObjectTypeSchema,
} from "./domain/models.js";
import { OntologyPackSchema } from "./domain/specs.js";
import { OntologyEngine, OntologyPermissionError, OntologyValidationError } from "./engine.js";
import { handleMcpJsonRpc } from "./mcp-handler.js";
import { DefaultOntologyPathPruner, EntityResolver } from "./resolution.js";

export const MEOWONTOLOGY_VERSION = "0.1.0";
export const DEFAULT_DEV_ONTOLOGY_SECRET =
  "meowontology-dev-only-hmac-secret-change-in-production-32b";
export const DEFAULT_ONTOLOGY_AUDIENCE = "https://meowontology.local/api";

const B64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+$/;
const BEARER_HEADER_RE = /^\s*Bearer\s+(\S+)\s*$/i;
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  "127.0.0.1",
  "localhost",
  "::1",
  "[::1]",
]);

const DEFAULT_ALLOWED_ORIGINS: readonly string[] = [
  "http://localhost:3000",
  "http://127.0.0.1:3000",
  "http://meowconsole:3000",
  "http://localhost:8050",
  "http://127.0.0.1:8050",
  "http://meowontology:8050",
  "https://meowontology.local",
];

const GLOBAL_KILL_EXEMPT_PREFIXES: readonly string[] = [
  "/healthz",
  "/readyz",
  "/metrics",
  "/.well-known/",
  "/v1/admin/kill-switch",
];

const DEGRADED_WRITE_PATHS: ReadonlySet<string> = new Set([
  "/v1/ontology/object-types",
  "/v1/ontology/link-types",
  "/v1/ontology/objects",
  "/v1/ontology/links",
  "/v1/ontology/rules",
  "/v1/ontology/actions",
]);

export class AuthError extends Error {
  public readonly statusCode: number;

  public constructor(message: string, statusCode = 401) {
    super(message);
    this.name = "AuthError";
    this.statusCode = statusCode;
  }
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function isLoopbackHost(host: string | null | undefined): boolean {
  if (!host) return true;
  return LOOPBACK_HOSTS.has(host.trim().toLowerCase());
}

function normalizeAllowedHost(host: string): string {
  const lower = host.trim().toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

function extractHostnameFromHostHeader(rawHost: string | null): string | null {
  if (!rawHost) return null;
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed || /[\s/\\@]/.test(trimmed)) return null;
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1) return null;
    const rest = trimmed.slice(closeIdx + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return null;
    return trimmed.slice(1, closeIdx);
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx !== -1) {
    const portPart = trimmed.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(portPart)) return null;
    return trimmed.slice(0, colonIdx) || null;
  }
  return trimmed;
}

export function resolveOntologyJwtSecret(
  explicitSecret: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
  options?: { environment?: string | null; host?: string | null },
): string {
  const resolvedEnv = resolveStrictEnvironment("MEOWONTOLOGY", env, {
    explicitEnvironment: options?.environment ?? null,
    fallbackToMeow: true,
  });
  const effectiveEnv =
    isDevEnvironment(resolvedEnv) && options?.host && !isLoopbackHost(options.host)
      ? "production"
      : resolvedEnv;

  let candidate: string;
  if (explicitSecret !== undefined) {
    if (explicitSecret.trim().length === 0) {
      throw new Error("MEOWONTOLOGY_JWT_SECRET must not be empty.");
    }
    candidate = explicitSecret;
  } else if (env["MEOWONTOLOGY_JWT_SECRET"] !== undefined) {
    if (env["MEOWONTOLOGY_JWT_SECRET"].trim().length === 0) {
      throw new Error("MEOWONTOLOGY_JWT_SECRET must not be empty.");
    }
    candidate = env["MEOWONTOLOGY_JWT_SECRET"];
  } else if (env["MEOW_HMAC_SECRET"] !== undefined) {
    if (env["MEOW_HMAC_SECRET"].trim().length === 0) {
      throw new Error("MEOW_HMAC_SECRET must not be empty.");
    }
    candidate = env["MEOW_HMAC_SECRET"];
  } else if (isDevEnvironment(effectiveEnv)) {
    candidate = DEFAULT_DEV_ONTOLOGY_SECRET;
  } else {
    candidate = "";
  }

  validateProductionSecret(candidate, {
    fieldName: "MEOWONTOLOGY_JWT_SECRET",
    environment: effectiveEnv,
    minLength: 32,
  });

  if (!isDevEnvironment(effectiveEnv) && candidate === DEFAULT_DEV_ONTOLOGY_SECRET) {
    throw new Error(
      "MEOWONTOLOGY_JWT_SECRET cannot use the default development secret in non-dev environments.",
    );
  }

  if (Buffer.byteLength(candidate, "utf8") < 32) {
    throw new Error("MEOWONTOLOGY_JWT_SECRET must be at least 32 bytes.");
  }

  return candidate;
}

export function issueOntologyJwt(opts: {
  tenantId: string;
  userId: string;
  aclRoles?: readonly string[];
  secret?: string;
  audience?: string;
  ttlSeconds?: number;
  nbf?: number;
}): string {
  const secret =
    opts.secret !== undefined ? opts.secret : resolveOntologyJwtSecret(undefined, process.env);
  if (secret.trim().length === 0) {
    throw new Error("Cannot issue JWT with an empty secret.");
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const header = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const claims: Record<string, unknown> = {
    sub: opts.userId,
    tenant_id: opts.tenantId,
    acl_roles: opts.aclRoles ? [...opts.aclRoles] : ["public"],
    aud: opts.audience ?? DEFAULT_ONTOLOGY_AUDIENCE,
    iat: nowSec,
    exp: nowSec + (opts.ttlSeconds ?? 3600),
  };
  if (opts.nbf !== undefined) {
    claims["nbf"] = opts.nbf;
  }
  const payload = b64urlEncode(JSON.stringify(claims));
  const sig = createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

export function verifyOntologyJwt(
  authorization: string | undefined | null,
  opts?: { secret?: string; expectedAudience?: string },
): OntologyContext {
  if (typeof authorization !== "string") {
    throw new AuthError("Missing Bearer token.", 401);
  }
  const match = BEARER_HEADER_RE.exec(authorization);
  if (!match || !match[1]) {
    throw new AuthError("Missing Bearer token.", 401);
  }
  const token = match[1];
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AuthError("Malformed JWT.", 401);
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];
  if (
    !B64URL_SEGMENT_RE.test(headerB64) ||
    !B64URL_SEGMENT_RE.test(payloadB64) ||
    !B64URL_SEGMENT_RE.test(sigB64)
  ) {
    throw new AuthError("Malformed JWT encoding.", 401);
  }

  let header: unknown;
  try {
    header = JSON.parse(b64urlDecode(headerB64).toString("utf8"));
  } catch {
    throw new AuthError("Invalid JWT header.", 401);
  }
  if (!isPlainObject(header) || header["alg"] !== "HS256") {
    throw new AuthError("Unsupported JWT algorithm; HS256 required.", 401);
  }

  const secret =
    opts?.secret !== undefined ? opts.secret : resolveOntologyJwtSecret(undefined, process.env);
  if (secret.trim().length === 0) {
    throw new AuthError("JWT secret is not configured.", 500);
  }

  const expectedSig = createHmac("sha256", secret)
    .update(`${headerB64}.${payloadB64}`)
    .digest();
  let providedSig: Buffer;
  try {
    providedSig = b64urlDecode(sigB64);
  } catch {
    throw new AuthError("Invalid JWT signature encoding.", 401);
  }
  if (providedSig.length !== expectedSig.length || !timingSafeEqual(providedSig, expectedSig)) {
    throw new AuthError("Invalid JWT signature.", 401);
  }

  let claims: unknown;
  try {
    claims = JSON.parse(b64urlDecode(payloadB64).toString("utf8"));
  } catch {
    throw new AuthError("Invalid JWT payload.", 401);
  }
  if (!isPlainObject(claims)) {
    throw new AuthError("Invalid JWT payload structure.", 401);
  }

  const exp = claims["exp"];
  if (typeof exp !== "number" || !Number.isFinite(exp)) {
    throw new AuthError("Invalid or missing JWT exp claim.", 401);
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (nowSec >= exp) {
    throw new AuthError("Expired JWT.", 401);
  }

  if (claims["nbf"] !== undefined) {
    const nbf = claims["nbf"];
    if (typeof nbf !== "number" || !Number.isFinite(nbf) || nowSec < nbf) {
      throw new AuthError("JWT not yet valid (nbf).", 401);
    }
  }

  const expectedAud = (opts?.expectedAudience ?? DEFAULT_ONTOLOGY_AUDIENCE).trim();
  if (!expectedAud) {
    throw new AuthError("Expected JWT audience is not configured.", 403);
  }
  const rawAud = claims["aud"];
  if (rawAud === undefined || rawAud === null) {
    throw new AuthError("Missing JWT audience (RFC 8707 aud).", 403);
  }
  const audMatches =
    typeof rawAud === "string"
      ? rawAud === expectedAud
      : Array.isArray(rawAud) &&
        rawAud.every((item) => typeof item === "string") &&
        rawAud.includes(expectedAud);
  if (!audMatches) {
    throw new AuthError("JWT audience (RFC 8707 aud) mismatch.", 403);
  }

  const rawTenantId = claims["tenant_id"];
  const rawUserId = claims["sub"];
  if (typeof rawTenantId !== "string" || typeof rawUserId !== "string") {
    throw new AuthError("Missing tenant_id or sub in JWT.", 401);
  }
  const tenantId = rawTenantId.trim();
  const userId = rawUserId.trim();
  if (!tenantId || !userId) {
    throw new AuthError("Missing tenant_id or sub in JWT.", 401);
  }

  const rawRoles = claims["acl_roles"];
  let aclRoles: string[] | undefined;
  if (rawRoles === undefined) {
    aclRoles = ["public"];
  } else if (Array.isArray(rawRoles) && rawRoles.every((r) => typeof r === "string")) {
    aclRoles = rawRoles;
  } else {
    throw new AuthError("Malformed acl_roles claim in JWT.", 401);
  }

  try {
    return new OntologyContext({ tenantId, userId, aclRoles });
  } catch {
    throw new AuthError("Invalid principal identifiers in JWT.", 401);
  }
}

const SearchPayloadSchema = z
  .object({
    query: z.string().min(1).max(4000),
    top_k: z.number().int().min(1).max(50).default(6),
    for_llm: z.boolean().optional(),
    as_of: z.string().max(64).nullable().optional(),
    use_hub_damping: z.boolean().optional(),
  })
  .strict();

const TraversePayloadSchema = z
  .object({
    start_object_id: z.string().min(1).max(128),
    max_hops: z.number().int().min(0).max(5).default(2),
    link_names: z.array(z.string().min(1).max(128)).max(64).nullable().optional(),
    for_llm: z.boolean().optional(),
    as_of: z.string().max(64).nullable().optional(),
    use_hub_damping: z.boolean().optional(),
  })
  .strict();

const ActionValidatePayloadSchema = z
  .object({
    action_name: z.string().min(1).max(128),
    target_object_id: z.string().min(1).max(128),
    params: z.record(z.string().max(128), z.unknown()).default({}),
  })
  .strict();

const ActionProposePayloadSchema = z
  .object({
    action_name: z.string().min(1).max(128),
    target_object_id: z.string().min(1).max(128),
    params: z.record(z.string().max(128), z.unknown()).default({}),
    agent_roles: z.array(z.string().min(1).max(64)).max(64).nullable().optional(),
    expected_version: z.number().int().min(1).nullable().optional(),
    idempotency_key: z.string().min(1).max(128).optional(),
  })
  .strict();

const ApprovalResumePayloadSchema = z
  .object({
    approved: z.boolean(),
    comment: z.string().max(1024).optional(),
    approver_key_id: z.string().min(1).max(128).optional(),
    agent_key_id: z.string().min(1).max(128).optional(),
  })
  .strict();

const PackCompilePayloadSchema = z
  .object({
    pack: OntologyPackSchema,
    apply: z.boolean().default(false),
  })
  .strict();

const EntityResolvePayloadSchema = z
  .object({
    type_name: z.string().min(1).max(128).optional(),
    threshold: z.number().min(0).max(1).default(0.65),
    match_keys: z.array(z.string().min(1).max(128)).max(32).default([]),
    as_of: z.string().max(64).nullable().optional(),
  })
  .strict();

export interface CreateAppOptions {
  jwtSecret?: string;
  expectedAudience?: string;
  environment?: string | null;
  host?: string | null;
  allowedHosts?: Iterable<string> | null;
  allowedOrigins?: Iterable<string> | null;
  corsAllowCredentials?: boolean;
  maxBodyBytes?: number;
  rateLimitRpm?: number | null;
  metricsBearerToken?: string | null;
  killSwitch?: StandardKillSwitchController | null;
  actionRuntime?: OntologyActionRuntime;
  env?: NodeJS.ProcessEnv;
}

function isGlobalKillExempt(urlPath: string): boolean {
  return GLOBAL_KILL_EXEMPT_PREFIXES.some(
    (prefix) => urlPath === prefix || urlPath.startsWith(prefix),
  );
}

function isWriteRoute(method: string, urlPath: string): boolean {
  const m = method.toUpperCase();
  if (m === "DELETE") return true;
  if (m === "POST" && DEGRADED_WRITE_PATHS.has(urlPath)) return true;
  return false;
}

export function createApp(
  engine?: OntologyEngine,
  opts?: CreateAppOptions,
): FastifyInstance {
  const env = opts?.env ?? process.env;
  const resolvedEnv = resolveStrictEnvironment("MEOWONTOLOGY", env, {
    explicitEnvironment: opts?.environment ?? null,
    fallbackToMeow: true,
  });
  const jwtSecret = resolveOntologyJwtSecret(opts?.jwtSecret, env, {
    environment: resolvedEnv,
    host: opts?.host ?? null,
  });
  const expectedAudience = (
    opts?.expectedAudience ??
    env["MEOWONTOLOGY_JWT_AUDIENCE"] ??
    DEFAULT_ONTOLOGY_AUDIENCE
  ).trim();
  const maxBodyBytes = opts?.maxBodyBytes ?? 2 * 1024 * 1024;
  const corsAllowCredentials = opts?.corsAllowCredentials ?? false;

  const envOriginsRaw =
    env["MEOWONTOLOGY_CORS_ALLOWED_ORIGINS"] ?? env["MEOW_CORS_ALLOWED_ORIGINS"] ?? "";
  const allowedOriginsList = opts?.allowedOrigins
    ? [...opts.allowedOrigins]
    : envOriginsRaw.trim()
      ? parseEnvStringList(envOriginsRaw)
      : [...DEFAULT_ALLOWED_ORIGINS];
  const allowedOrigins = new Set(allowedOriginsList.map((o) => o.trim().toLowerCase()).filter(Boolean));
  if (corsAllowCredentials && allowedOrigins.has("*")) {
    throw new Error("CORS wildcard '*' cannot be combined with corsAllowCredentials=true.");
  }

  const allowedHosts = new Set(
    opts?.allowedHosts
      ? [...opts.allowedHosts].map(normalizeAllowedHost)
      : [...resolveAllowedHosts("meowontology", { env })].map(normalizeAllowedHost),
  );

  const ownsEngine = !engine;
  const eng = engine ?? new OntologyEngine();
  const actionRuntime = opts?.actionRuntime ?? new OntologyActionRuntime();
  const compiler = new OntologyCompiler();
  const killSwitch = opts?.killSwitch ?? new StandardKillSwitchController();
  const logger = new RedactingJsonLogger({
    serviceName: "MeowOntology",
    secretsToGuard: [jwtSecret],
  });

  const app = Fastify({ logger: false, bodyLimit: maxBodyBytes });
  const requestContexts = new WeakMap<FastifyRequest, OntologyContext>();

  function getVerifiedCtx(req: FastifyRequest): OntologyContext {
    const ctx = requestContexts.get(req);
    if (!ctx) {
      throw new AuthError("Missing verified authentication context.", 401);
    }
    return ctx;
  }

  // 1. Streaming request-body byte limit (Content-Length + chunked Transfer-Encoding -> 413)
  registerStreamingBodyLimitHook(app, { maxBodyBytes });

  // 2. DNS-Rebinding Host guard + CORS / Origin guard
  const k8sProbePaths = new Set(["/healthz", "/readyz"]);
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    const method = request.method.toUpperCase();
    const isK8sProbe = method === "GET" && k8sProbePaths.has(reqPath);
    if (!isK8sProbe) {
      const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : null;
      const hostHeader = extractHostnameFromHostHeader(rawHost);
      if (!hostHeader || !allowedHosts.has(hostHeader)) {
        logger.warn("dns_rebinding_blocked", { path: reqPath, host: rawHost ?? "" });
        return reply.code(403).send({
          error: "DNS_REBINDING_BLOCKED",
          detail: "Disallowed Host header.",
        });
      }
    }

    const rawOrigin = typeof request.headers["origin"] === "string" ? request.headers["origin"].trim() : "";
    if (rawOrigin) {
      const originLower = rawOrigin.toLowerCase();
      const originOk = allowedOrigins.has("*") || allowedOrigins.has(originLower);
      if (!originOk) {
        logger.warn("cors_origin_blocked", { path: reqPath, origin: rawOrigin });
        return reply.code(403).send({
          error: "ORIGIN_BLOCKED",
          detail: "Disallowed Origin header.",
        });
      }
      reply.header("Access-Control-Allow-Origin", allowedOrigins.has("*") ? "*" : rawOrigin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS");
      reply.header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-Id, traceparent");
      if (corsAllowCredentials) {
        reply.header("Access-Control-Allow-Credentials", "true");
      }
      if (method === "OPTIONS") {
        return reply.code(204).send();
      }
    }
    return undefined;
  });

  // 3. Layer-0 standard HTTP governance (/metrics, rate limit, request-id, security headers)
  const metricsToken =
    opts?.metricsBearerToken !== undefined
      ? opts.metricsBearerToken
      : (env["MEOW_METRICS_BEARER_TOKEN"] ?? null);
  installStandardHttpGovernance(app, {
    serviceName: "MeowOntology",
    maxRequestsPerMinute: opts?.rateLimitRpm ?? null,
    killSwitchProvider: () => killSwitch.state.level,
    environment: resolvedEnv,
    metricsBearerToken: metricsToken,
  });

  // 4. Pre-body JWT authentication hook on all /v1/* and /mcp endpoints
  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    const requiresAuth = reqPath.startsWith("/v1/") || reqPath === "/mcp";
    if (!requiresAuth || request.method.toUpperCase() === "OPTIONS") {
      return undefined;
    }
    try {
      const ctx = verifyOntologyJwt(request.headers.authorization, {
        secret: jwtSecret,
        expectedAudience,
      });
      requestContexts.set(request, ctx);
      return undefined;
    } catch (err) {
      if (err instanceof AuthError) {
        logger.warn("auth_rejected", { path: reqPath, status: err.statusCode, reason: err.message });
        if (err.statusCode === 401) {
          reply.header(
            "WWW-Authenticate",
            `Bearer realm="MeowOntology", resource_metadata="/.well-known/oauth-protected-resource"`,
          );
        }
        return reply.code(err.statusCode).send({ detail: err.message });
      }
      throw err;
    }
  });

  // 5. Kill-Switch enforcement on all non-ops routes
  app.addHook("preHandler", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    if (isGlobalKillExempt(reqPath)) {
      return undefined;
    }
    const level = killSwitch.state.level;
    if (level === StandardKillSwitchLevel.GLOBAL_KILL) {
      return reply.code(503).send({
        detail: "Service unavailable: global kill switch active.",
        kill_switch: level,
      });
    }
    if (level === StandardKillSwitchLevel.DEGRADED_READ_ONLY && isWriteRoute(request.method, reqPath)) {
      return reply.code(503).send({
        detail: "Service in degraded read-only mode: write operations suspended.",
        kill_switch: level,
      });
    }
    return undefined;
  });

  // 6. Unified fail-closed error handler (never leaks internal 500 error details)
  app.setErrorHandler((err: unknown, request: FastifyRequest, reply: FastifyReply) => {
    if (err instanceof AuthError) {
      return reply.code(err.statusCode).send({ detail: err.message });
    }
    if (err instanceof OntologyPermissionError) {
      return reply.code(403).send({ detail: err.message });
    }
    if (err instanceof OntologyValidationError || err instanceof ZodError) {
      return reply.code(400).send({ detail: err.message });
    }
    const fastifyErr = err as { statusCode?: number; code?: string; message?: string };
    if (fastifyErr?.code === "FST_ERR_CTP_BODY_TOO_LARGE" || fastifyErr?.statusCode === 413) {
      return reply.code(413).send({
        code: "PAYLOAD_TOO_LARGE",
        detail: `Request body exceeded limit (${maxBodyBytes} bytes).`,
      });
    }
    if (typeof fastifyErr?.statusCode === "number" && fastifyErr.statusCode >= 400 && fastifyErr.statusCode < 500) {
      return reply.code(fastifyErr.statusCode).send({
        detail: fastifyErr.message ?? "Bad request.",
      });
    }
    logger.error("unhandled_request_error", {
      path: request.url,
      error: err instanceof Error ? err.message : String(err),
    });
    return reply.code(500).send({ detail: "Internal server error." });
  });

  // ------------------------------------------------------------------
  // Ops / Discovery / Admin Routes
  // ------------------------------------------------------------------
  app.get("/healthz", async () => ({
    status: "ok",
    service: "MeowOntology",
    version: MEOWONTOLOGY_VERSION,
    kill_switch: killSwitch.state.level,
  }));

  app.get("/readyz", async (_req, reply) => {
    const killed = killSwitch.state.level === StandardKillSwitchLevel.GLOBAL_KILL;
    const ready = !killed;
    return reply.code(ready ? 200 : 503).send({
      status: ready ? "ready" : "killed",
      ready,
      service: "MeowOntology",
      version: MEOWONTOLOGY_VERSION,
      kill_switch: killSwitch.state.level,
    });
  });

  app.get("/.well-known/oauth-protected-resource", async () => ({
    resource: expectedAudience,
    bearer_methods_supported: ["header"],
    scopes_supported: ["ontology:read", "ontology:write", "ontology:admin"],
  }));

  app.post("/v1/admin/kill-switch", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required." });
    }
    const parsed = KillSwitchPayloadSchema.parse(req.body ?? {});
    const state = killSwitch.update({
      level: parsed.level ?? null,
      active: parsed.active ?? null,
      reason: parsed.reason,
      updatedBy: parsed.updated_by || ctx.userId,
    });
    logger.info("kill_switch_updated", {
      tenant_id: ctx.tenantId,
      user_id: ctx.userId,
      level: state.level,
      reason: state.reason,
    });
    return {
      ok: true,
      service: "MeowOntology",
      ...state.toDict(),
    };
  });

  // ------------------------------------------------------------------
  // Ontology REST Routes (/v1/ontology/*)
  // ------------------------------------------------------------------
  app.post("/v1/ontology/object-types", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required." });
    }
    return eng.registerObjectType(ctx, req.body as z.input<typeof ObjectTypeSchema>);
  });

  app.get("/v1/ontology/object-types", async (req) => {
    const ctx = getVerifiedCtx(req);
    return { object_types: eng.listObjectTypes(ctx) };
  });

  app.post("/v1/ontology/link-types", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required." });
    }
    return eng.registerLinkType(ctx, req.body as z.input<typeof LinkTypeSchema>);
  });

  app.get("/v1/ontology/link-types", async (req) => {
    const ctx = getVerifiedCtx(req);
    return { link_types: eng.listLinkTypes(ctx) };
  });

  app.post("/v1/ontology/objects", async (req) => {
    const ctx = getVerifiedCtx(req);
    return eng.upsertObject(ctx, req.body as z.input<typeof ObjectInstanceSchema>);
  });

  app.get<{
    Params: { object_id: string };
    Querystring: { for_llm?: string; as_of?: string };
  }>("/v1/ontology/objects/:object_id", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    const forLlm = req.query.for_llm === "true" || req.query.for_llm === "1";
    const asOf = req.query.as_of?.trim() || null;
    const obj = eng.getObject(ctx, req.params.object_id, { forLlm, asOf });
    if (!obj) {
      return reply.code(404).send({ detail: "Object not found or access denied." });
    }
    return obj;
  });

  app.delete<{ Params: { object_id: string } }>("/v1/ontology/objects/:object_id", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    const deleted = eng.deleteObject(ctx, req.params.object_id);
    if (!deleted) {
      return reply.code(404).send({ detail: "Object not found or access denied." });
    }
    return { deleted: true, object_id: req.params.object_id };
  });

  app.post("/v1/ontology/links", async (req) => {
    const ctx = getVerifiedCtx(req);
    return eng.upsertLink(ctx, req.body as z.input<typeof ObjectLinkSchema>);
  });

  app.post("/v1/ontology/rules", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required." });
    }
    return eng.registerCausalRule(ctx, req.body as z.input<typeof CausalRuleSchema>);
  });

  app.post("/v1/ontology/actions", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required." });
    }
    return eng.registerActionBinding(ctx, req.body as z.input<typeof ActionBindingSchema>);
  });

  app.post("/v1/ontology/search", async (req) => {
    const ctx = getVerifiedCtx(req);
    const body = SearchPayloadSchema.parse(req.body);
    return {
      hits: eng.search(ctx, body.query, {
        topK: body.top_k,
        forLlm: body.for_llm,
        asOf: body.as_of ?? null,
        pathPruner: body.use_hub_damping ? new DefaultOntologyPathPruner() : undefined,
      }),
    };
  });

  app.post("/v1/ontology/traverse", async (req) => {
    const ctx = getVerifiedCtx(req);
    const body = TraversePayloadSchema.parse(req.body);
    return eng.traverse(ctx, body.start_object_id, {
      maxHops: body.max_hops,
      linkNames: body.link_names ?? null,
      forLlm: body.for_llm,
      asOf: body.as_of ?? null,
      pathPruner: body.use_hub_damping ? new DefaultOntologyPathPruner() : undefined,
    });
  });

  app.get<{ Params: { object_id: string } }>("/v1/ontology/evaluate/:object_id", async (req) => {
    const ctx = getVerifiedCtx(req);
    return {
      object_id: req.params.object_id,
      results: eng.evaluateRules(ctx, req.params.object_id),
    };
  });

  app.post("/v1/ontology/actions/validate", async (req) => {
    const ctx = getVerifiedCtx(req);
    const body = ActionValidatePayloadSchema.parse(req.body);
    return eng.validateAction(ctx, {
      actionName: body.action_name,
      targetObjectId: body.target_object_id,
      params: body.params,
    });
  });

  app.post("/v1/ontology/actions/propose", async (req) => {
    const ctx = getVerifiedCtx(req);
    const body = ActionProposePayloadSchema.parse(req.body);
    return actionRuntime.proposeAction(eng, ctx, {
      actionName: body.action_name,
      targetObjectId: body.target_object_id,
      params: body.params,
      agentRoles: body.agent_roles ?? null,
      expectedVersion: body.expected_version ?? null,
      idempotencyKey: body.idempotency_key,
    });
  });

  app.post<{ Params: { ticketId: string } }>(
    "/v1/ontology/actions/approvals/:ticketId/resume",
    async (req, reply) => {
      const ctx = getVerifiedCtx(req);
      const body = ApprovalResumePayloadSchema.parse(req.body);
      try {
        return actionRuntime.resumeApproval(eng, ctx, req.params.ticketId, {
          approved: body.approved,
          comment: body.comment,
          approverKeyId: body.approver_key_id,
          agentKeyId: body.agent_key_id,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes("not found")) {
          return reply.code(404).send({ detail: msg });
        }
        if (msg.includes("lacks authority")) {
          return reply.code(403).send({ detail: msg });
        }
        return reply.code(400).send({ detail: msg });
      }
    },
  );

  app.get("/v1/ontology/schema-hints", async (req) => {
    const ctx = getVerifiedCtx(req);
    return eng.exportSqlSchemaHints(ctx);
  });

  app.get("/v1/ontology/version", async (req) => {
    const ctx = getVerifiedCtx(req);
    return eng.getOntologyVersion(ctx);
  });

  app.get("/v1/ontology/glossary", async (req) => {
    const ctx = getVerifiedCtx(req);
    return eng.listGlossary(ctx);
  });

  app.get("/v1/ontology/taxonomy", async (req) => {
    const ctx = getVerifiedCtx(req);
    return { nodes: eng.listTaxonomy(ctx) };
  });

  app.post("/v1/ontology/packs/compile", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    if (!ctx.isAdmin()) {
      return reply.code(403).send({ detail: "Admin role required to compile ontology pack." });
    }
    const body = PackCompilePayloadSchema.parse(req.body);
    const validation = compiler.validatePack(body.pack);
    if (!validation.valid) {
      return reply.code(422).send({
        validation,
        compiled: false,
      });
    }
    if (body.apply) {
      eng.loadPack(ctx, body.pack);
    }
    return {
      compiled: true,
      applied: body.apply,
      validation,
      json_schema: compiler.emitJsonSchema(body.pack),
      pg_ddl: compiler.emitPgDdl(body.pack),
      cypher_constraints: compiler.emitCypherConstraints(body.pack),
      prompt_bundle: compiler.emitPromptBundle(body.pack),
    };
  });

  app.post("/v1/ontology/entities/resolve", async (req) => {
    const ctx = getVerifiedCtx(req);
    const body = EntityResolvePayloadSchema.parse(req.body ?? {});
    const objects = eng.listObjects(ctx, {
      typeName: body.type_name,
      asOf: body.as_of ?? null,
    });
    const resolver = new EntityResolver({
      threshold: body.threshold,
      matchKeys: body.match_keys,
    });
    const clusters = resolver.resolve(objects);
    return {
      total_entities: objects.length,
      cluster_count: clusters.length,
      clusters,
    };
  });

  // ------------------------------------------------------------------
  // Stateless Authenticated JSON-RPC 2.0 MCP Endpoint (`POST /mcp`)
  // ------------------------------------------------------------------
  app.post("/mcp", async (req, reply) => {
    const ctx = getVerifiedCtx(req);
    const response = handleMcpJsonRpc(eng, ctx, req.body);
    if (response === null) {
      return reply.code(202).send();
    }
    return reply.code(200).send(response);
  });

  if (ownsEngine) {
    app.addHook("onClose", async () => {
      eng.close();
    });
  }

  return app;
}
