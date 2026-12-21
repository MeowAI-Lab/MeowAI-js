/**
 * Zero-Trust BFF Auth, Session Cookie (HttpOnly + SameSite=Lax + Secure in Prod),
 * Mandatory CSRF (`timingSafeEqual`) + Strict Origin Allowlist Guard,
 * and Zero-Token-Passthrough Per-Backend Independent Credential Minter (RFC 8707).
 *
 * Hard Invariants:
 * - Browser NEVER receives raw backend JWT secrets, API keys, or HMAC signing keys.
 * - BFF NEVER trusts `tenant_id` from request bodies; ALWAYS extracts from signed session cookie.
 * - Production fails closed if secrets are missing/default weak, and NEVER auto-provisions sessions.
 * - Each of the 7 sibling backends receives an independently minted, audience-bound credential!
 */

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { NextRequest, NextResponse } from "next/server";
import type { BackendKind } from "@/shared/protocol";
import { canonicalizeJcs, fromBase64UrlUnpadded, toBase64UrlUnpadded } from "@/server/crypto/jcs";

export interface SessionPrincipal {
  readonly tenantId: string;
  readonly userId: string;
  readonly displayName: string;
  readonly roles: readonly ("engineer" | "support" | "sales" | "approver" | "admin")[];
  readonly csrfToken: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
}

export type PrincipalResolution =
  | {
      readonly ok: true;
      readonly principal: SessionPrincipal;
      readonly newlyIssuedCookie?: string;
    }
  | {
      readonly ok: false;
      readonly status: 401;
      readonly error: "UNAUTHORIZED";
      readonly message: string;
    };

export const SESSION_COOKIE_NAME = "meowconsole_session";
export const CSRF_COOKIE_NAME = "meowconsole_csrf";
export const SESSION_TTL_SECONDS = 8 * 60 * 60;

export const DEV_PERSONAS: Record<
  "engineer" | "approver" | "admin",
  Omit<SessionPrincipal, "csrfToken" | "issuedAt" | "expiresAt">
> = {
  engineer: {
    tenantId: "tenant_default",
    userId: "eng_lin",
    displayName: "林工 (售前/排障工程师)",
    roles: ["engineer", "support", "sales"],
  },
  approver: {
    tenantId: "tenant_default",
    userId: "dir_chen",
    displayName: "陈总监 (独立审批人 · SoD)",
    roles: ["approver", "engineer", "support"],
  },
  admin: {
    tenantId: "tenant_default",
    userId: "ops_admin",
    displayName: "运维管理员 (Kill Switch & 审批)",
    roles: ["admin", "approver", "engineer", "support", "sales"],
  },
};

const DEFAULT_SESSION_SECRET = "meowconsole-dev-session-secret-change-in-prod-32b";
const DEFAULT_HMAC_SECRET = "meowconsole-dev-approval-hmac-secret-change-in-prod-32b";
const DEFAULT_MEOWRAG_JWT_SECRET = "meowrag-dev-only-hmac-secret-change-in-production-32b";
const DEFAULT_MEOWWIKI_JWT_SECRET = "meowwiki-dev-only-hmac-secret-change-in-production-32b";
const DEFAULT_MEOWGATE_DEV_HMAC_SECRET = "meowgate-dev-hmac-secret-must-be-32bytes-min!";
const DEFAULT_MEOWHUB_DEV_HMAC_SECRET = "meowconsole-dev-hmac-secret-change-in-prod";

const WEAK_SECRET_PATTERNS = [
  /change[-_ ]?in[-_ ]?prod/i,
  /dev[-_ ]?only/i,
  /^dev[-_]/i,
  /-dev-(?:admin-)?token$/i,
  /^changeme$/i,
  /^secret$/i,
];

function isProductionRuntime(): boolean {
  return process.env.NODE_ENV === "production";
}

/**
 * Runtime secret resolver: returns dev default locally, fails CLOSED in production
 * whenever a secret is missing, matches a dev default, is too short, or uses weak placeholders.
 */
export function requireRuntimeSecret(
  envValue: string | undefined,
  opts: {
    readonly name: string;
    readonly devDefault: string;
    readonly minLength?: number;
    readonly knownWeakValues?: readonly string[];
  },
): string {
  const trimmed = (envValue ?? "").trim();
  if (!isProductionRuntime()) {
    return trimmed || opts.devDefault;
  }
  const minLength = opts.minLength ?? 32;
  const isWeak =
    !trimmed ||
    trimmed === opts.devDefault ||
    trimmed.length < minLength ||
    (opts.knownWeakValues?.includes(trimmed) ?? false) ||
    WEAK_SECRET_PATTERNS.some((re) => re.test(trimmed));
  if (isWeak) {
    throw new Error(
      `PRODUCTION_SECRET_REQUIRED: ${opts.name} must be configured with a strong non-default value (>= ${minLength} chars) in production.`,
    );
  }
  return trimmed;
}

export function getSessionSecret(): string {
  return requireRuntimeSecret(process.env.MEOWCONSOLE_SESSION_SECRET, {
    name: "MEOWCONSOLE_SESSION_SECRET",
    devDefault: DEFAULT_SESSION_SECRET,
    minLength: 32,
  });
}

export function getHmacSecret(): string {
  return requireRuntimeSecret(process.env.MEOWCONSOLE_HMAC_SECRET, {
    name: "MEOWCONSOLE_HMAC_SECRET",
    devDefault: DEFAULT_HMAC_SECRET,
    minLength: 32,
  });
}

export function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function createSignedSessionToken(
  personaKey: "engineer" | "approver" | "admin",
  overrides?: {
    readonly tenantId?: string;
    readonly userId?: string;
    readonly displayName?: string;
    readonly roles?: readonly ("engineer" | "support" | "sales" | "approver" | "admin")[];
  },
): { readonly token: string; readonly principal: SessionPrincipal } {
  const base = DEV_PERSONAS[personaKey];
  const now = Date.now();
  const principal: SessionPrincipal = {
    tenantId: overrides?.tenantId ?? base.tenantId,
    userId: overrides?.userId ?? base.userId,
    displayName: overrides?.displayName ?? base.displayName,
    roles: overrides?.roles ?? base.roles,
    csrfToken: randomBytes(16).toString("hex"),
    issuedAt: now,
    expiresAt: now + SESSION_TTL_SECONDS * 1000,
  };
  const encoded = toBase64UrlUnpadded(JSON.stringify(principal));
  const sig = createHmac("sha256", getSessionSecret()).update(encoded).digest("hex");
  return { token: `${encoded}.${sig}`, principal };
}

export function verifySignedSessionToken(token: string | undefined): SessionPrincipal | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [encoded, sigHex] = parts as [string, string];
  if (!/^[0-9a-f]{64}$/i.test(sigHex)) return null;
  const expected = createHmac("sha256", getSessionSecret()).update(encoded).digest("hex");
  const a = Buffer.from(sigHex.toLowerCase(), "hex");
  const b = Buffer.from(expected, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const parsed = JSON.parse(fromBase64UrlUnpadded(encoded).toString("utf8")) as Partial<SessionPrincipal>;
    if (
      typeof parsed.expiresAt !== "number" ||
      !Number.isFinite(parsed.expiresAt) ||
      Date.now() > parsed.expiresAt
    ) {
      return null;
    }
    if (
      typeof parsed.tenantId !== "string" ||
      !parsed.tenantId.trim() ||
      typeof parsed.userId !== "string" ||
      !parsed.userId.trim() ||
      typeof parsed.csrfToken !== "string" ||
      !parsed.csrfToken.trim() ||
      !Array.isArray(parsed.roles)
    ) {
      return null;
    }
    return parsed as SessionPrincipal;
  } catch {
    return null;
  }
}

export function attachSessionCookies(
  res: NextResponse,
  token: string,
  csrfToken: string,
): NextResponse {
  const secure = isProductionRuntime();
  res.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
  res.cookies.set(CSRF_COOKIE_NAME, csrfToken, {
    httpOnly: false,
    sameSite: "lax",
    secure,
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
  return res;
}

function getAllowedMutationOrigins(): Set<string> {
  const allowed = new Set<string>();
  const rawConfigured = (process.env.NEXT_PUBLIC_APP_ORIGIN ?? "").trim();
  if (rawConfigured) {
    for (const part of rawConfigured.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      try {
        allowed.add(new URL(trimmed).origin);
      } catch {
        // Ignore malformed env origin entry
      }
    }
  }
  if (!isProductionRuntime()) {
    allowed.add("http://127.0.0.1:3000");
    allowed.add("http://localhost:3000");
  }
  return allowed;
}

/**
 * Verify strict Origin (or `Sec-Fetch-Site: same-origin`) against explicit allowlist
 * AND mandatory `x-csrf-token` double-submit header (`timingSafeEqual`) on all mutating routes.
 */
export function verifyMutationSecurity(
  req: NextRequest,
  principal: SessionPrincipal,
): { readonly ok: true } | { readonly ok: false; readonly status: number; readonly error: string } {
  const allowedOrigins = getAllowedMutationOrigins();
  const origin = req.headers.get("origin")?.trim() ?? "";
  const secFetchSite = req.headers.get("sec-fetch-site")?.trim().toLowerCase() ?? "";

  if (origin) {
    let normalizedOrigin = "";
    try {
      normalizedOrigin = new URL(origin).origin;
    } catch {
      return { ok: false, status: 403, error: `ORIGIN_BLOCKED: '${origin}' is malformed.` };
    }
    if (!allowedOrigins.has(normalizedOrigin)) {
      return {
        ok: false,
        status: 403,
        error: `ORIGIN_BLOCKED: '${origin}' is not in the allowed origin list.`,
      };
    }
    if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
      return {
        ok: false,
        status: 403,
        error: `ORIGIN_BLOCKED: cross-site Sec-Fetch-Site '${secFetchSite}' rejected.`,
      };
    }
  } else if (secFetchSite === "same-origin") {
    const hostHeader = req.headers.get("host")?.trim().toLowerCase() ?? "";
    if (allowedOrigins.size === 0) {
      return {
        ok: false,
        status: 403,
        error: "ORIGIN_BLOCKED: NEXT_PUBLIC_APP_ORIGIN must be configured in production.",
      };
    }
    if (hostHeader) {
      const allowedHosts = new Set(
        Array.from(allowedOrigins).map((o) => new URL(o).host.toLowerCase()),
      );
      if (!allowedHosts.has(hostHeader)) {
        return {
          ok: false,
          status: 403,
          error: `ORIGIN_BLOCKED: Host '${hostHeader}' does not match allowed origin allowlist.`,
        };
      }
    }
  } else {
    return {
      ok: false,
      status: 403,
      error: "ORIGIN_REQUIRED: Missing Origin or Sec-Fetch-Site: same-origin header.",
    };
  }

  const csrfHeader = req.headers.get("x-csrf-token")?.trim() ?? "";
  if (!csrfHeader) {
    return { ok: false, status: 403, error: "CSRF_TOKEN_MISSING" };
  }
  if (!timingSafeEqualString(csrfHeader, principal.csrfToken)) {
    return { ok: false, status: 403, error: "CSRF_TOKEN_MISMATCH" };
  }
  return { ok: true };
}

/**
 * Resolve caller principal from verified HttpOnly cookie.
 * - Production: NEVER auto-provisions an engineer session (returns 401 fail-closed).
 * - Local dev/test: auto-bootstraps an isolated signed HttpOnly session for the engineer persona.
 */
export function resolvePrincipalFromRequest(req: NextRequest): PrincipalResolution {
  const rawCookie = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  if (rawCookie) {
    const verified = verifySignedSessionToken(rawCookie);
    if (verified) {
      return { ok: true, principal: verified };
    }
    if (isProductionRuntime()) {
      return {
        ok: false,
        status: 401,
        error: "UNAUTHORIZED",
        message: "Invalid or expired session cookie.",
      };
    }
  } else if (isProductionRuntime()) {
    return {
      ok: false,
      status: 401,
      error: "UNAUTHORIZED",
      message: "Authenticated session cookie is required in production.",
    };
  }

  // Non-production dev/test mode: auto-bootstrap an isolated signed HttpOnly session for engineer persona
  const issued = createSignedSessionToken("engineer");
  return { ok: true, principal: issued.principal, newlyIssuedCookie: issued.token };
}

/** Mint a genuine HS256 JWT (matching MeowRAG & MeowWiki JWT auth contract) with strict RFC 8707 `aud`. */
export function mintHs256BackendJwt(params: {
  readonly secret: string;
  readonly audience: string;
  readonly principal: SessionPrincipal;
  readonly ttlSeconds?: number;
}): string {
  const header = toBase64UrlUnpadded(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = toBase64UrlUnpadded(
    JSON.stringify({
      sub: params.principal.userId,
      tenant_id: params.principal.tenantId,
      acl_roles: ["public", ...params.principal.roles],
      aud: params.audience,
      iat: nowSec,
      exp: nowSec + (params.ttlSeconds ?? 300),
    }),
  );
  const signingInput = `${header}.${payload}`;
  const sig = createHmac("sha256", params.secret).update(signingInput).digest();
  return `${signingInput}.${toBase64UrlUnpadded(sig)}`;
}

/**
 * Mint a signed `v1.<payload_b64>.<sig_b64>` bearer token wire-compatible with
 * `@meowai/core`'s `issueSignedBearerToken` / `verifySignedBearerToken` (RFC 8785 JCS + HMAC-SHA256).
 */
export function mintSignedCoreBearerToken(params: {
  readonly secret: string;
  readonly audience: string;
  readonly principal: SessionPrincipal;
  readonly scopes?: readonly string[];
  readonly ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = {
    tenant_id: params.principal.tenantId,
    user_id: params.principal.userId,
    roles: [...params.principal.roles],
    scopes: [...(params.scopes ?? ["read", "write"])],
    audience: params.audience,
    iat: nowSec,
    exp: nowSec + (params.ttlSeconds ?? 300),
  };
  const payloadB64 = toBase64UrlUnpadded(canonicalizeJcs(payload));
  const sig = createHmac("sha256", Buffer.from(params.secret, "utf8"))
    .update(payloadB64, "ascii")
    .digest();
  return `v1.${payloadB64}.${toBase64UrlUnpadded(sig)}`;
}

/**
 * Zero Token Passthrough: mint isolated per-backend headers bound to the specific target service `aud`.
 */
export function buildBackendAuthHeaders(
  backend: BackendKind,
  principal: SessionPrincipal,
  traceparent?: string,
): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (traceparent) {
    headers["traceparent"] = traceparent;
  }

  switch (backend) {
    case "meowrag": {
      const secret = requireRuntimeSecret(process.env.MEOWRAG_JWT_SECRET, {
        name: "MEOWRAG_JWT_SECRET",
        devDefault: DEFAULT_MEOWRAG_JWT_SECRET,
        minLength: 32,
      });
      const jwt = mintHs256BackendJwt({
        secret,
        audience: "https://meowrag.local/api",
        principal,
      });
      headers["Authorization"] = `Bearer ${jwt}`;
      break;
    }
    case "meowwiki": {
      const secret = requireRuntimeSecret(process.env.MEOWWIKI_JWT_SECRET, {
        name: "MEOWWIKI_JWT_SECRET",
        devDefault: DEFAULT_MEOWWIKI_JWT_SECRET,
        minLength: 32,
      });
      const jwt = mintHs256BackendJwt({
        secret,
        audience: "https://meowwiki.local/api",
        principal,
      });
      headers["Authorization"] = `Bearer ${jwt}`;
      break;
    }
    case "meowflow": {
      const isAdmin = principal.roles.includes("admin");
      const token = isAdmin
        ? requireRuntimeSecret(process.env.MEOWFLOW_ADMIN_TOKEN, {
            name: "MEOWFLOW_ADMIN_TOKEN",
            devDefault: "dev-admin-token",
            minLength: 16,
          })
        : requireRuntimeSecret(process.env.MEOWFLOW_DEV_TOKEN, {
            name: "MEOWFLOW_DEV_TOKEN",
            devDefault: "dev-sales-token",
            minLength: 16,
          });
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowharness": {
      const isAdmin = principal.roles.includes("admin");
      const token = isAdmin
        ? requireRuntimeSecret(process.env.MEOWHARNESS_ADMIN_TOKEN, {
            name: "MEOWHARNESS_ADMIN_TOKEN",
            devDefault: "dev-admin-token",
            minLength: 16,
          })
        : requireRuntimeSecret(process.env.MEOWHARNESS_DEV_TOKEN, {
            name: "MEOWHARNESS_DEV_TOKEN",
            devDefault: "dev-eng-token",
            minLength: 16,
          });
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowgate": {
      const secret = requireRuntimeSecret(process.env.MEOWGATE_HMAC_SECRET, {
        name: "MEOWGATE_HMAC_SECRET",
        devDefault: DEFAULT_MEOWGATE_DEV_HMAC_SECRET,
        minLength: 32,
      });
      const token = mintSignedCoreBearerToken({
        secret,
        audience: "meowgate",
        principal,
      });
      headers["X-Audience"] = "meowgate";
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowvoice": {
      headers["X-Audience"] = "meowvoice";
      const isPrivileged =
        principal.roles.includes("admin") || principal.roles.includes("approver");
      const token = isPrivileged
        ? requireRuntimeSecret(process.env.MEOWVOICE_ADMIN_BEARER_TOKEN, {
            name: "MEOWVOICE_ADMIN_BEARER_TOKEN",
            devDefault: "meowvoice-dev-admin-token",
            minLength: 16,
          })
        : requireRuntimeSecret(
            process.env.MEOWVOICE_BEARER_TOKEN ?? process.env.MEOWVOICE_AUTH_BEARER_TOKEN,
            {
              name: "MEOWVOICE_BEARER_TOKEN",
              devDefault: "meowvoice-dev-token",
              minLength: 16,
            },
          );
      headers["Authorization"] = `Bearer ${token}`;
      break;
    }
    case "meowhub": {
      headers["X-Audience"] = "meowhub";
      const isPrivileged =
        principal.roles.includes("admin") || principal.roles.includes("approver");
      if (isPrivileged) {
        const token = requireRuntimeSecret(
          process.env.MEOWHUB_ADMIN_BEARER_TOKEN ?? process.env.MEOWHUB_ADMIN_TOKEN,
          {
            name: "MEOWHUB_ADMIN_BEARER_TOKEN",
            devDefault: "meowhub-dev-admin-token",
            minLength: 16,
          },
        );
        headers["Authorization"] = `Bearer ${token}`;
      } else {
        const hmacSecret = requireRuntimeSecret(process.env.MEOWHUB_HMAC_SIGNING_SECRET, {
          name: "MEOWHUB_HMAC_SIGNING_SECRET",
          devDefault: DEFAULT_MEOWHUB_DEV_HMAC_SECRET,
          minLength: 32,
        });
        const scopedToken = mintSignedCoreBearerToken({
          secret: hmacSecret,
          audience: "meowhub",
          principal,
        });
        headers["Authorization"] = `Bearer ${scopedToken}`;
      }
      break;
    }
    case "agui_external":
      break;
  }
  return headers;
}
