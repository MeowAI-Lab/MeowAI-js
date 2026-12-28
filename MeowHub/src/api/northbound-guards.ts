/**
 * Stage 1 Northbound Edge Guards: Credential-in-URL/Body Blocker, mTLS Verification,
 * Security Headers, RFC 9728 Metadata & Shared Auth Context for Fastify Sub-Routers.
 */

import crypto from "node:crypto";
import { parseW3cTraceparent } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";

import type { HubCallerPrincipal } from "./mcp-server.js";

export const FORBIDDEN_URL_CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  "api_key",
  "apikey",
  "access_token",
  "refresh_token",
  "token",
  "bearer",
  "bearer_token",
  "auth",
  "authorization",
  "secret",
  "client_secret",
  "password",
  "passwd",
  "private_key",
]);

export const FORBIDDEN_BODY_CREDENTIAL_KEYS: ReadonlySet<string> = new Set([
  "authorization",
  "bearer_token",
  "access_token",
  "refresh_token",
  "api_key",
  "client_secret",
  "oauth_token",
  "private_key",
]);

export interface NorthboundAuthContext {
  readonly requireApiAuth: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
  readonly getCaller: (request: FastifyRequest) => HubCallerPrincipal;
  readonly tryAuthenticateHeader: (authHeader: string | null) => HubCallerPrincipal | null;
  readonly ensureCallerPrincipal: (caller: HubCallerPrincipal, teamId?: string | null) => void;
}

export class MtlsRequiredError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "MtlsRequiredError";
  }
}

function normalizeIpAddress(rawIp: string | null | undefined): string {
  if (!rawIp) return "";
  const trimmed = rawIp.trim().toLowerCase();
  if (trimmed.startsWith("::ffff:")) return trimmed.slice(7);
  return trimmed;
}

export function verifyMtlsClientHeaders(
  headers: Record<string, string | string[] | undefined>,
  options: {
    required: boolean;
    remoteIp?: string | null;
    trustedProxies?: readonly string[] | ReadonlySet<string> | null;
    isNonDev?: boolean;
  },
): Record<string, string> {
  const readHdr = (key: string): string => {
    const raw = headers[key];
    if (typeof raw === "string") return raw.trim();
    if (Array.isArray(raw) && raw.length > 0) return String(raw[0] ?? "").trim();
    return "";
  };

  const remoteIp = normalizeIpAddress(options.remoteIp);
  const trustedList = options.trustedProxies
    ? [...options.trustedProxies].map((ip) => normalizeIpAddress(ip)).filter(Boolean)
    : [];
  let fromTrustedProxy = false;
  if (trustedList.length > 0) {
    fromTrustedProxy = Boolean(remoteIp && trustedList.includes(remoteIp));
  } else if (!options.isNonDev) {
    // In dev/test without explicit trusted_proxies, only trust loopback peer IP
    fromTrustedProxy = !remoteIp || remoteIp === "127.0.0.1" || remoteIp === "::1";
  }

  const verified = fromTrustedProxy ? readHdr("x-client-cert-verified").toUpperCase() : "";
  const fingerprint = fromTrustedProxy ? readHdr("x-client-cert-fingerprint") : "";
  const subject = fromTrustedProxy ? readHdr("x-client-cert-subject") : "";
  const isValid =
    fromTrustedProxy &&
    (verified === "SUCCESS" || verified === "TRUE" || verified === "1") &&
    Boolean(fingerprint);
  if (options.required && !isValid) {
    throw new MtlsRequiredError(
      fromTrustedProxy
        ? "MTLS_CLIENT_CERT_REQUIRED: valid mTLS client certificate verification headers required"
        : "MTLS_UNTRUSTED_PROXY_PEER: mTLS headers only accepted from configured trusted_proxies",
    );
  }
  return {
    mtls_verified: isValid ? "true" : "false",
    fingerprint,
    subject,
  };
}

export function buildOauthProtectedResourceMetadata(input: {
  serviceName: string;
  resourceUrl: string;
  scopes?: readonly string[];
}): Record<string, unknown> {
  return {
    resource: input.resourceUrl,
    resource_name: input.serviceName,
    bearer_methods_supported: ["header"],
    scopes_supported: [...(input.scopes ?? [
      "harness.session.create",
      "harness.session.read",
      "harness.session.prompt",
      "harness.approval.resolve",
      "finops.billing.read",
      "a2a.tasks.write",
    ])],
    resource_documentation: `${input.resourceUrl.replace(/\/+$/, "")}/docs`,
  };
}

export function registerCredentialLocationGuardHook(app: FastifyInstance): void {
  // 1. Block credentials in URL query parameters
  app.addHook("onRequest", async (request, reply) => {
    const rawUrl = request.url ?? "";
    const qIdx = rawUrl.indexOf("?");
    if (qIdx >= 0) {
      const params = new URLSearchParams(rawUrl.slice(qIdx + 1));
      for (const [key] of params.entries()) {
        const norm = key.trim().toLowerCase();
        if (FORBIDDEN_URL_CREDENTIAL_KEYS.has(norm)) {
          const detail = `CREDENTIAL_IN_URL_FORBIDDEN:${norm}`;
          return reply
            .code(400)
            .header("Cache-Control", "private, no-store")
            .send({
              code: detail,
              detail,
              message:
                "Credentials MUST be passed exclusively via Authorization/mTLS headers, never in URL query or JSON body.",
              retryable: false,
            });
        }
      }
    }
    return undefined;
  });

  // 2. Block credentials in JSON body top-level fields
  app.addHook("preValidation", async (request, reply) => {
    const body = request.body;
    if (body !== null && typeof body === "object" && !Array.isArray(body)) {
      for (const key of Object.keys(body as Record<string, unknown>)) {
        const norm = key.trim().toLowerCase();
        if (FORBIDDEN_BODY_CREDENTIAL_KEYS.has(norm)) {
          const detail = `CREDENTIAL_IN_BODY_FORBIDDEN:${norm}`;
          return reply
            .code(400)
            .header("Cache-Control", "private, no-store")
            .send({
              code: detail,
              detail,
              message:
                "Credentials MUST be passed exclusively via Authorization/mTLS headers, never in URL query or JSON body.",
              retryable: false,
            });
        }
      }
    }
    return undefined;
  });
}

export function registerNorthboundSecurityHeadersHook(app: FastifyInstance): void {
  app.addHook("onSend", async (request, reply, payload) => {
    if (!reply.hasHeader("x-content-type-options")) {
      reply.header("X-Content-Type-Options", "nosniff");
    }
    if (!reply.hasHeader("referrer-policy")) {
      reply.header("Referrer-Policy", "no-referrer");
    }
    const rawReqId = request.headers["x-request-id"];
    const reqId =
      typeof rawReqId === "string" && rawReqId.trim()
        ? rawReqId.trim().slice(0, 128)
        : `req_${crypto.randomBytes(8).toString("hex")}`;
    if (!reply.hasHeader("x-request-id")) {
      reply.header("X-Request-ID", reqId);
    }
    const rawTp = request.headers["traceparent"];
    if (typeof rawTp === "string" && parseW3cTraceparent(rawTp.trim()) !== null) {
      if (!reply.hasHeader("traceparent")) {
        reply.header("traceparent", rawTp.trim());
      }
    }
    if (typeof request.headers["authorization"] === "string" && !reply.hasHeader("cache-control")) {
      reply.header("Cache-Control", "private, no-store");
    }
    return payload;
  });
}
