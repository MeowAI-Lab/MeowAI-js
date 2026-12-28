/**
 * OAuth 2.1 / JWT Bearer Verification, RFC 9728 Metadata, RFC 8707 `aud` Check & DNS-Rebinding Guard.
 */

import crypto from "node:crypto";

import {
  isDevEnvironment,
  resolveAllowedHosts,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import { RequestContext, SAFE_ACL_ROLE_RE } from "../domain/context.js";
import { AudienceMismatchError, AuthContextError, WikiWriteForbiddenError } from "../domain/errors.js";

export const DEFAULT_DEV_JWT_SECRET = "meowwiki-dev-only-hmac-secret-change-in-production-32b";
export const DEFAULT_RESOURCE_AUD = "https://meowwiki.local/api";

export const WIKI_WRITE_ROLES: ReadonlySet<string> = new Set([
  "admin",
  "editor",
  "engineer",
  "writer",
  "maintainer",
  "wiki:write",
  "wiki:admin",
]);

export function requireWikiWriter(ctx: RequestContext): void {
  for (const role of ctx.acl_roles) {
    if (WIKI_WRITE_ROLES.has(role)) {
      return;
    }
  }
  throw new WikiWriteForbiddenError();
}

export function resolveRuntimeEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  options: { explicitEnvironment?: string | null } = {},
): string {
  return resolveStrictEnvironment("MEOWWIKI", env, {
    explicitEnvironment: options.explicitEnvironment ?? null,
    fallbackToMeow: true,
  });
}

export function resolveJwtSecret(
  explicitSecret?: string | null,
  env: NodeJS.ProcessEnv = process.env,
  options: { environment?: string | null } = {},
): string {
  const runtimeEnv = resolveRuntimeEnvironment(env, {
    explicitEnvironment: options.environment ?? null,
  });
  const candidate =
    explicitSecret?.trim() ||
    env["MEOWWIKI_JWT_SECRET"]?.trim() ||
    env["MEOW_HMAC_SECRET"]?.trim() ||
    "";
  if (!isDevEnvironment(runtimeEnv)) {
    if (!candidate || candidate === DEFAULT_DEV_JWT_SECRET) {
      throw new Error(
        `MEOWWIKI_JWT_SECRET must be explicitly configured with a strong secret in non-dev environment '${runtimeEnv}' (Fail-Closed).`,
      );
    }
    validateProductionSecret(candidate, {
      fieldName: "MEOWWIKI_JWT_SECRET",
      environment: runtimeEnv,
    });
    return candidate;
  }
  return candidate || DEFAULT_DEV_JWT_SECRET;
}

export function extractHostnameFromHostHeader(rawHost: string | undefined | null): string | null {
  if (typeof rawHost !== "string") {
    return null;
  }
  const trimmed = rawHost.trim();
  if (!trimmed || /[\s/@]/.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(`http://${trimmed}`);
    if (
      parsed.pathname !== "/" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return null;
    }
    let host = parsed.hostname.toLowerCase();
    if (host.startsWith("[") && host.endsWith("]")) {
      host = host.slice(1, -1);
    }
    return host || null;
  } catch {
    return null;
  }
}

function b64urlEncode(buf: Buffer | string): string {
  const b = typeof buf === "string" ? Buffer.from(buf, "utf8") : buf;
  return b.toString("base64url");
}

function b64urlDecodeJson(seg: string): Record<string, unknown> {
  const raw = Buffer.from(seg, "base64url").toString("utf8");
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JWT segment must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

export function buildProtectedResourceMetadata(
  options: {
    resourceUrl?: string;
    authorizationServers?: string[];
    scopesSupported?: string[];
  } = {},
): Record<string, unknown> {
  const resourceUrl = options.resourceUrl ?? DEFAULT_RESOURCE_AUD;
  return {
    resource: resourceUrl,
    authorization_servers: options.authorizationServers ?? ["https://auth.example.internal"],
    bearer_methods_supported: ["header"],
    scopes_supported: options.scopesSupported ?? ["wiki:read", "wiki:write", "wiki:admin"],
    resource_documentation: `${resourceUrl}/docs`,
  };
}

export function issueDevJwt(options: {
  tenantId: string;
  userId: string;
  aclRoles?: string[] | null;
  audience?: string;
  secret?: string;
  ttlSeconds?: number;
  nbf?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSeconds = options.ttlSeconds ?? 3600;
  const header = { alg: "HS256", typ: "JWT" };
  const payload: Record<string, unknown> = {
    sub: options.userId,
    tenant_id: options.tenantId,
    acl_roles: options.aclRoles ?? ["public"],
    aud: options.audience ?? DEFAULT_RESOURCE_AUD,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  if (options.nbf !== undefined) {
    payload["nbf"] = options.nbf;
  }
  const signingSecret = resolveJwtSecret(options.secret);
  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
  const sig = crypto
    .createHmac("sha256", signingSecret)
    .update(signingInput, "utf8")
    .digest();
  return `${signingInput}.${b64urlEncode(sig)}`;
}

export class BearerAuthVerifier {
  private readonly secret: string;
  private readonly expectedAudience: string;
  private readonly algorithms: ReadonlySet<string>;

  public constructor(
    options: {
      secret?: string;
      expectedAudience?: string;
      algorithms?: readonly string[];
      environment?: string | null;
    } = {},
  ) {
    this.secret = resolveJwtSecret(options.secret, process.env, {
      environment: options.environment ?? null,
    });
    this.expectedAudience = options.expectedAudience ?? DEFAULT_RESOURCE_AUD;
    this.algorithms = new Set(options.algorithms ?? ["HS256"]);
  }

  public verifyAuthorizationHeader(authorization: string | undefined | null): RequestContext {
    if (!authorization || !authorization.toLowerCase().startsWith("bearer ")) {
      throw new AuthContextError("Missing Bearer Authorization header.");
    }
    const rawToken = authorization.slice(7).trim();
    if (!rawToken) {
      throw new AuthContextError("Empty Bearer token.");
    }

    const parts = rawToken.split(".");
    if (parts.length !== 3) {
      throw new AuthContextError("Invalid Bearer token: MalformedToken");
    }
    const [headSeg, bodySeg, sigSeg] = parts as [string, string, string];

    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    try {
      header = b64urlDecodeJson(headSeg);
      claims = b64urlDecodeJson(bodySeg);
    } catch {
      throw new AuthContextError("Invalid Bearer token: DecodeError");
    }

    const alg = String(header["alg"] ?? "");
    if (!this.algorithms.has(alg) || alg !== "HS256") {
      throw new AuthContextError("Invalid Bearer token: UnsupportedAlgorithm");
    }

    const signingInput = `${headSeg}.${bodySeg}`;
    const expectedSig = crypto
      .createHmac("sha256", this.secret)
      .update(signingInput, "utf8")
      .digest();
    let providedSig: Buffer;
    try {
      providedSig = Buffer.from(sigSeg, "base64url");
    } catch {
      throw new AuthContextError("Invalid Bearer token: InvalidSignature");
    }
    if (
      providedSig.length !== expectedSig.length ||
      !crypto.timingSafeEqual(providedSig, expectedSig)
    ) {
      throw new AuthContextError("Invalid Bearer token: InvalidSignatureError");
    }

    if (
      typeof claims["sub"] !== "string" ||
      !claims["sub"] ||
      typeof claims["tenant_id"] !== "string" ||
      !claims["tenant_id"] ||
      typeof claims["exp"] !== "number" ||
      !Number.isFinite(claims["exp"]) ||
      claims["aud"] === undefined
    ) {
      throw new AuthContextError("Invalid Bearer token: MissingRequiredClaimError");
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec >= claims["exp"]) {
      throw new AuthContextError("Invalid Bearer token: ExpiredSignatureError");
    }
    if (claims["nbf"] !== undefined) {
      if (typeof claims["nbf"] !== "number" || !Number.isFinite(claims["nbf"])) {
        throw new AuthContextError("Invalid Bearer token: InvalidNotBeforeError");
      }
      if (nowSec < claims["nbf"]) {
        throw new AuthContextError("Invalid Bearer token: ImmatureSignatureError");
      }
    }

    const rawAud = claims["aud"];
    const audMatches = Array.isArray(rawAud)
      ? rawAud.some((a) => String(a) === this.expectedAudience)
      : String(rawAud) === this.expectedAudience;
    if (!audMatches) {
      throw new AudienceMismatchError("Token audience (RFC 8707 aud) mismatch.");
    }

    const rawRoles = claims["acl_roles"];
    const roles = rawRoles === undefined || rawRoles === null ? ["public"] : rawRoles;
    if (!Array.isArray(roles) || !roles.every((r) => typeof r === "string" && SAFE_ACL_ROLE_RE.test(r))) {
      throw new AuthContextError("Malformed acl_roles claim.");
    }
    const effectiveRoles = roles.length > 0 ? [...roles] : ["public"];

    // Align OAuth 2.1 scope/scopes claim with RFC 9728 wiki:write / wiki:admin scopes
    const rawScope = claims["scope"];
    const rawScopes = claims["scopes"];
    const parsedScopes: string[] = [];
    if (typeof rawScope === "string") {
      parsedScopes.push(...rawScope.split(/\s+/).filter(Boolean));
    }
    if (Array.isArray(rawScopes)) {
      for (const s of rawScopes) {
        if (typeof s === "string" && s.trim()) {
          parsedScopes.push(s.trim());
        }
      }
    }
    for (const scope of parsedScopes) {
      if ((scope === "wiki:write" || scope === "wiki:admin") && !effectiveRoles.includes(scope)) {
        effectiveRoles.push(scope);
      }
    }

    return new RequestContext({
      tenant_id: claims["tenant_id"],
      user_id: claims["sub"],
      acl_roles: effectiveRoles,
    });
  }
}

function normalizeAllowedHost(host: string): string {
  const lower = host.trim().toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

export function registerDnsRebindingGuard(
  app: FastifyInstance,
  options: {
    allowedHosts?: Iterable<string> | null;
    allowedOrigins?: Iterable<string> | null;
  } = {},
): void {
  const allowedHosts = new Set(
    options.allowedHosts
      ? [...options.allowedHosts].map(normalizeAllowedHost)
      : [...resolveAllowedHosts("meowwiki")].map(normalizeAllowedHost),
  );
  const defaultOrigins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://meowconsole:3000",
    "http://localhost:8020",
    "http://meowwiki:8020",
    "https://meowwiki.local",
  ];
  const allowedOrigins = new Set(
    options.allowedOrigins
      ? [...options.allowedOrigins].map((o) => o.trim().toLowerCase()).filter(Boolean)
      : defaultOrigins,
  );
  // Always ensure internal MeowConsole origin is permitted unless explicitly empty
  if (allowedOrigins.size > 0 && !options.allowedOrigins) {
    allowedOrigins.add("http://meowconsole:3000");
  }

  const k8sProbePaths = new Set(["/healthz", "/readyz"]);
  const allowedCorsHeaders =
    "Authorization, Content-Type, Accept, X-Request-ID, X-Tenant-ID, X-Audience, traceparent, tracestate";
  const allowedCorsMethods = "GET, POST, PUT, PATCH, DELETE, OPTIONS";

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    const method = request.method.toUpperCase();
    const isK8sProbe = method === "GET" && k8sProbePaths.has(reqPath);
    if (!isK8sProbe) {
      const rawHost = typeof request.headers["host"] === "string" ? request.headers["host"] : null;
      const hostHeader = extractHostnameFromHostHeader(rawHost);
      if (!hostHeader || !allowedHosts.has(hostHeader)) {
        return reply.status(403).send({
          error: "DNS_REBINDING_BLOCKED",
          message: "Disallowed Host header.",
        });
      }
    }

    const rawOrigin = typeof request.headers["origin"] === "string" ? request.headers["origin"].trim() : "";
    const originLower = rawOrigin.toLowerCase();
    if (originLower) {
      if (!allowedOrigins.has(originLower)) {
        return reply.status(403).send({
          error: "ORIGIN_BLOCKED",
          message: "Disallowed Origin header.",
        });
      }
      reply.header("Access-Control-Allow-Origin", rawOrigin);
      reply.header("Vary", "Origin");
      reply.header("Access-Control-Allow-Credentials", "true");
      reply.header("Access-Control-Allow-Methods", allowedCorsMethods);
      reply.header("Access-Control-Allow-Headers", allowedCorsHeaders);
      if (method === "OPTIONS") {
        return reply.status(204).send();
      }
    }
    return undefined;
  });
}
