/**
 * OAuth 2.1 / JWT Bearer Verification, RFC 9728 Metadata, RFC 8707 `aud` Check & DNS-Rebinding Guard.
 *
 * Security invariants enforced (Ch 7 / Ch 14 / Ch 22):
 * - Validates RFC 8707 `aud` audience claim on every JWT/OAuth Bearer token.
 * - Strictly requires HS256 (blocks `alg: none` and asymmetric confusion attacks).
 * - NEVER passes raw upstream Bearer tokens through to downstream stores or tools (No Token Passthrough).
 * - Exposes RFC 9728 `/.well-known/oauth-protected-resource` discovery document.
 * - Blocks DNS-Rebinding attacks by validating `Host` and `Origin` against explicit allowlists.
 */

import crypto from "node:crypto";

import {
  isDevEnvironment,
  resolveAllowedHosts,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import { RequestContext } from "../domain/context.js";
import { AuthContextError } from "../domain/errors.js";

export const DEFAULT_DEV_JWT_SECRET = "meowrag-dev-only-hmac-secret-change-in-production-32b";
export const DEFAULT_RESOURCE_AUD = "https://meowrag.local/api";
export const SAFE_ACL_ROLE_RE = /^[A-Za-z0-9_:-]{1,64}$/;

/** Unified write-authorized roles/scopes consistent with RFC 9728 `scopes_supported`. */
export const DOCUMENT_WRITE_ROLES: ReadonlySet<string> = Object.freeze(
  new Set([
    "admin",
    "editor",
    "writer",
    "ops",
    "engineer",
    "steward",
    "kb:write",
    "kb:admin",
  ]),
);

export function resolveRuntimeEnvironment(
  env: NodeJS.ProcessEnv = process.env,
  options: { explicitEnvironment?: string | null } = {},
): string {
  return resolveStrictEnvironment("MEOWRAG", env, {
    explicitEnvironment: options.explicitEnvironment ?? null,
    fallbackToMeow: true,
  });
}

export function resolveJwtSecret(options: {
  secret?: string | null;
  envVarName?: string;
  devFallback?: string;
  environment?: string;
  env?: NodeJS.ProcessEnv;
} = {}): string {
  const env = options.env ?? process.env;
  const envVarName = options.envVarName ?? "MEOWRAG_JWT_SECRET";
  const devFallback = options.devFallback ?? DEFAULT_DEV_JWT_SECRET;
  const runtimeEnv = resolveRuntimeEnvironment(env, {
    explicitEnvironment: options.environment ?? null,
  });

  let candidate: string | undefined;
  if (options.secret !== undefined && options.secret !== null) {
    candidate = options.secret;
  } else {
    const fromEnv = env[envVarName];
    const fromShared = env["MEOW_HMAC_SECRET"];
    if (fromEnv !== undefined && fromEnv.trim() !== "") {
      candidate = fromEnv;
    } else if (fromShared !== undefined && fromShared.trim() !== "") {
      candidate = fromShared;
    } else if (isDevEnvironment(runtimeEnv)) {
      candidate = devFallback;
    }
  }

  if (!isDevEnvironment(runtimeEnv)) {
    if (!candidate || !candidate.trim()) {
      throw new Error(
        `FAIL_CLOSED_SECRET_VIOLATION: ${envVarName} must be explicitly configured in '${runtimeEnv}'.`,
      );
    }
    if (candidate.trim() === devFallback) {
      throw new Error(
        `FAIL_CLOSED_SECRET_VIOLATION: dev fallback ${envVarName} is forbidden in '${runtimeEnv}'.`,
      );
    }
    validateProductionSecret(candidate, {
      fieldName: envVarName,
      environment: runtimeEnv,
      minLength: 32,
    });
  }

  return candidate ?? devFallback;
}

export function extractHostnameFromHostHeader(rawHost: string | undefined): string | null {
  const trimmed = (rawHost ?? "").trim();
  if (!trimmed) {
    return null;
  }
  if (
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("@") ||
    /\s/.test(trimmed)
  ) {
    return null;
  }
  try {
    const parsed = new URL(`http://${trimmed}`);
    if (parsed.username || parsed.password) {
      return null;
    }
    const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    return hostname || null;
  } catch {
    return null;
  }
}

const HMAC_ALG_MAP: Readonly<Record<string, string>> = {
  HS256: "sha256",
  HS384: "sha384",
  HS512: "sha512",
};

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
    scopes_supported: options.scopesSupported ?? ["kb:read", "kb:write", "kb:admin"],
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
  algorithm?: "HS256" | "HS384" | "HS512";
  notBeforeSeconds?: number | null;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSeconds = options.ttlSeconds ?? 3600;
  const alg = options.algorithm ?? "HS256";
  const hashAlg = Object.hasOwn(HMAC_ALG_MAP, alg) ? HMAC_ALG_MAP[alg]! : "sha256";
  const resolvedRoles =
    options.aclRoles && options.aclRoles.length > 0 ? options.aclRoles : ["public"];
  const header = { alg, typ: "JWT" };
  const payload: Record<string, unknown> = {
    sub: options.userId,
    tenant_id: options.tenantId,
    acl_roles: resolvedRoles,
    aud: options.audience ?? DEFAULT_RESOURCE_AUD,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  if (options.notBeforeSeconds !== undefined && options.notBeforeSeconds !== null) {
    payload["nbf"] = options.notBeforeSeconds;
  }
  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
  const sig = crypto
    .createHmac(hashAlg, options.secret ?? DEFAULT_DEV_JWT_SECRET)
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
      environment?: string;
      env?: NodeJS.ProcessEnv;
    } = {},
  ) {
    this.secret = resolveJwtSecret({
      secret: options.secret,
      envVarName: "MEOWRAG_JWT_SECRET",
      devFallback: DEFAULT_DEV_JWT_SECRET,
      environment: options.environment,
      env: options.env,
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
    const hashAlg = Object.hasOwn(HMAC_ALG_MAP, alg) ? HMAC_ALG_MAP[alg] : undefined;
    if (!this.algorithms.has(alg) || !hashAlg) {
      throw new AuthContextError("Invalid Bearer token: UnsupportedAlgorithm");
    }

    const signingInput = `${headSeg}.${bodySeg}`;
    const expectedSig = crypto
      .createHmac(hashAlg, this.secret)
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

    // Required claims check: sub, exp, aud, tenant_id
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

    // Expiry & Not-Before checks
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec >= claims["exp"]) {
      throw new AuthContextError("Invalid Bearer token: ExpiredSignatureError");
    }
    if ("nbf" in claims && claims["nbf"] !== undefined) {
      const nbf = claims["nbf"];
      if (typeof nbf !== "number" || !Number.isFinite(nbf) || nowSec < nbf) {
        throw new AuthContextError("Invalid Bearer token: ImmatureSignatureError");
      }
    }

    // RFC 8707 audience check -> HTTP 403 Forbidden (OAUTH_AUD_MISMATCH)
    const rawAud = claims["aud"];
    const audMatches = Array.isArray(rawAud)
      ? rawAud.some((a) => String(a) === this.expectedAudience)
      : String(rawAud) === this.expectedAudience;
    if (!audMatches) {
      throw new AuthContextError("Token audience (RFC 8707 aud) mismatch.", {
        statusCode: 403,
        code: "OAUTH_AUD_MISMATCH",
      });
    }

    const rawRoles = claims["acl_roles"];
    let roles: string[];
    if (rawRoles === undefined || rawRoles === null) {
      roles = ["public"];
    } else if (Array.isArray(rawRoles) && rawRoles.every((r) => typeof r === "string")) {
      for (const r of rawRoles) {
        if (!SAFE_ACL_ROLE_RE.test(r)) {
          throw new AuthContextError("Malformed acl_roles claim: invalid role characters.");
        }
      }
      roles = rawRoles.length > 0 ? rawRoles : ["public"];
    } else {
      throw new AuthContextError("Malformed acl_roles claim.");
    }

    // Raw Bearer token is discarded here — NEVER attached to RequestContext (No Token Passthrough!)
    return new RequestContext({
      tenant_id: claims["tenant_id"],
      user_id: claims["sub"],
      acl_roles: roles,
    });
  }
}

export function registerDnsRebindingGuard(
  app: FastifyInstance,
  options: {
    allowedHosts?: Iterable<string> | null;
    allowedOrigins?: Iterable<string> | null;
  } = {},
): void {
  const allowedHosts = new Set(
    (options.allowedHosts
      ? [...options.allowedHosts]
      : [...resolveAllowedHosts("meowrag")]
    ).map((h) => h.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "")),
  );
  const allowedOrigins = new Set(
    options.allowedOrigins
      ? [...options.allowedOrigins].map((o) => o.toLowerCase())
      : [
          "http://localhost:3000",
          "http://127.0.0.1:3000",
          "http://meowconsole:3000",
          "http://localhost:8000",
          "http://meowrag:8000",
          "https://meowrag.local",
        ],
  );

  const k8sProbePaths = new Set(["/healthz", "/readyz"]);

  app.addHook("onRequest", async (request: FastifyRequest, reply: FastifyReply) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    const isK8sProbe = request.method.toUpperCase() === "GET" && k8sProbePaths.has(reqPath);
    if (!isK8sProbe) {
      const rawHost =
        typeof request.headers["host"] === "string" ? request.headers["host"] : undefined;
      const hostHeader = extractHostnameFromHostHeader(rawHost);
      if (!hostHeader || !allowedHosts.has(hostHeader)) {
        return reply.status(403).send({
          error: "DNS_REBINDING_BLOCKED",
          message: "Missing or disallowed Host header.",
        });
      }
    }

    const originHeader = String(request.headers["origin"] ?? "").trim().toLowerCase();
    if (originHeader && !allowedOrigins.has(originHeader)) {
      return reply.status(403).send({
        error: "ORIGIN_BLOCKED",
        message: "Disallowed Origin header.",
      });
    }
    return undefined;
  });
}
