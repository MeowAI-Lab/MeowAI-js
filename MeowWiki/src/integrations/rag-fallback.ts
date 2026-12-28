/**
 * Loose-coupled Remote MeowRAG Evidence Fallback Client (independent `aud=https://meowrag.local/api`,
 * per-request multi-tenant ctx JWT minting, zero Token Passthrough, SSRF/IP pinning guard,
 * ThreeStateCircuitBreaker, and response normalization).
 */

import crypto from "node:crypto";

import {
  DialTimeDnsPinningGuard,
  SsrfBlockedError,
  ThreeStateCircuitBreaker,
  pinnedHttpFetch,
} from "@meowai/core";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";

export const DEFAULT_MEOWRAG_AUDIENCE = "https://meowrag.local/api";
export const DEFAULT_MAX_RAG_RESPONSE_BYTES = 2 * 1024 * 1024;

const DEFAULT_CONTROLLED_INTERNAL_RAG_HOSTS: ReadonlySet<string> = new Set([
  "localhost",
  "127.0.0.1",
  "::1",
  "meowrag",
  "meowrag.local",
]);

export type RagRetrieveBackend = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<Array<Record<string, unknown>>>;

function normalizeHostname(rawHost: string): string {
  const lower = rawHost.trim().toLowerCase();
  if (lower.startsWith("[") && lower.endsWith("]")) {
    return lower.slice(1, -1);
  }
  return lower;
}

function mintShortLivedHs256Jwt(params: {
  secret: string;
  sub: string;
  tenantId: string;
  aclRoles: readonly string[];
  aud: string;
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = Math.max(5, Math.min(300, Math.trunc(params.ttlSeconds ?? 60)));
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }), "utf8").toString(
    "base64url",
  );
  const payload = Buffer.from(
    JSON.stringify({
      sub: params.sub,
      tenant_id: params.tenantId,
      acl_roles: [...new Set(params.aclRoles)].sort(),
      aud: params.aud,
      iat: nowSec,
      exp: nowSec + ttl,
    }),
    "utf8",
  ).toString("base64url");
  const signingInput = `${header}.${payload}`;
  const sig = crypto.createHmac("sha256", params.secret).update(signingInput, "utf8").digest();
  return `${signingInput}.${sig.toString("base64url")}`;
}

export function normalizeRagFallbackEvidence(raw: unknown): Array<Record<string, unknown>> {
  const toRecordList = (items: unknown[]): Array<Record<string, unknown>> =>
    items.map((item, idx) => {
      if (item !== null && typeof item === "object" && !Array.isArray(item)) {
        return item as Record<string, unknown>;
      }
      return { index: idx, text: String(item ?? "") };
    });

  if (Array.isArray(raw)) {
    return toRecordList(raw);
  }
  if (raw !== null && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    for (const key of ["rag_evidence", "evidence", "citations", "hits", "chunks", "results"]) {
      if (Array.isArray(obj[key])) {
        return toRecordList(obj[key] as unknown[]);
      }
    }
    if (typeof obj["answer"] === "string" && obj["answer"].trim()) {
      return [
        {
          text: obj["answer"],
          ...(typeof obj["confidence"] === "number" ? { score: obj["confidence"] } : {}),
        },
      ];
    }
    return [obj];
  }
  return [];
}

async function readBoundedResponseBuffer(resp: Response, maxBytes: number): Promise<Buffer> {
  if (!resp.body) {
    const buf = Buffer.from(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`MeowRAG response exceeded ${maxBytes} bytes cap.`);
    }
    return buf;
  }
  const reader = resp.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new Error(`MeowRAG response exceeded ${maxBytes} bytes cap.`);
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

export class RemoteRagFallbackClient {
  public readonly rag_base_url: string | null;
  public readonly service_token: string | null;
  public readonly rag_jwt_secret: string | null;
  public readonly rag_audience: string;
  public readonly allow_static_single_tenant_token: boolean;
  public readonly pinned_tenant_id: string | null;
  public readonly backend_fn: RagRetrieveBackend | null;
  public readonly fallback_score_threshold: number;
  public readonly circuit_breaker: ThreeStateCircuitBreaker;
  private readonly fetchImpl: typeof fetch | null;
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly allowedInternalHosts: Set<string>;
  private readonly ssrfGuard: DialTimeDnsPinningGuard;

  public constructor(
    options: {
      ragBaseUrl?: string | null;
      serviceToken?: string | null;
      ragJwtSecret?: string | null;
      ragAudience?: string;
      allowStaticSingleTenantToken?: boolean;
      pinnedTenantId?: string | null;
      backendFn?: RagRetrieveBackend | null;
      fallbackScoreThreshold?: number;
      fetchImpl?: typeof fetch;
      maxResponseBytes?: number;
      timeoutMs?: number;
      allowedInternalHosts?: Iterable<string>;
      allowedExternalDomains?: Iterable<string>;
      circuitFailureThreshold?: number;
      circuitCooldownSeconds?: number;
      circuitClock?: () => number;
    } = {},
  ) {
    this.rag_base_url = options.ragBaseUrl ?? null;
    this.service_token = options.serviceToken ?? null;
    this.rag_jwt_secret =
      options.ragJwtSecret !== undefined
        ? options.ragJwtSecret?.trim() || null
        : process.env["MEOWRAG_JWT_SECRET"]?.trim() ||
          process.env["MEOW_HMAC_SECRET"]?.trim() ||
          null;
    this.rag_audience = options.ragAudience ?? DEFAULT_MEOWRAG_AUDIENCE;
    this.allow_static_single_tenant_token = options.allowStaticSingleTenantToken ?? false;
    this.pinned_tenant_id = options.pinnedTenantId?.trim() || null;
    this.backend_fn = options.backendFn ?? null;
    this.fallback_score_threshold = options.fallbackScoreThreshold ?? 0.55;
    this.fetchImpl = options.fetchImpl ?? null;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RAG_RESPONSE_BYTES;
    this.timeoutMs = options.timeoutMs ?? 10_000;

    const envInternal = (process.env["MEOWWIKI_RAG_ALLOWED_HOSTS"] ?? "")
      .split(",")
      .map((s) => normalizeHostname(s))
      .filter(Boolean);
    this.allowedInternalHosts = new Set([
      ...DEFAULT_CONTROLLED_INTERNAL_RAG_HOSTS,
      ...envInternal,
      ...(options.allowedInternalHosts
        ? [...options.allowedInternalHosts].map(normalizeHostname).filter(Boolean)
        : []),
    ]);
    this.ssrfGuard = new DialTimeDnsPinningGuard({
      allowedDomains: options.allowedExternalDomains,
    });
    this.circuit_breaker = new ThreeStateCircuitBreaker({
      failureThreshold: options.circuitFailureThreshold ?? 3,
      cooldownSeconds: options.circuitCooldownSeconds ?? 30,
      clock: options.circuitClock,
    });
  }

  public buildAuthHeaders(ctx: RequestContext): Record<string, string> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-Audience": "meowrag",
    };
    if (this.rag_jwt_secret) {
      const token = mintShortLivedHs256Jwt({
        secret: this.rag_jwt_secret,
        sub: ctx.user_id,
        tenantId: ctx.tenant_id,
        aclRoles: [...ctx.acl_roles],
        aud: this.rag_audience,
        ttlSeconds: 60,
      });
      headers["Authorization"] = `Bearer ${token}`;
      return headers;
    }
    if (this.service_token) {
      if (!this.allow_static_single_tenant_token) {
        throw new TenantAccessDeniedError(
          "MULTI_TENANT_STATIC_SERVICE_TOKEN_FORBIDDEN: Configure ragJwtSecret (MEOWRAG_JWT_SECRET) for per-request tenant/ACL JWT minting, or explicitly opt into allowStaticSingleTenantToken for single-tenant deployments.",
        );
      }
      if (!this.pinned_tenant_id) {
        throw new TenantAccessDeniedError(
          "STATIC_SERVICE_TOKEN_PINNED_TENANT_REQUIRED: allowStaticSingleTenantToken requires an explicit pinnedTenantId.",
        );
      }
      if (ctx.tenant_id !== this.pinned_tenant_id) {
        throw new TenantAccessDeniedError(
          `Static single-tenant MeowRAG token is pinned to '${this.pinned_tenant_id}', rejecting tenant '${ctx.tenant_id}'.`,
        );
      }
      headers["Authorization"] = `Bearer ${this.service_token}`;
    }
    return headers;
  }

  private parseAndValidateTargetUrl(baseUrl: string): { targetUrl: string; isControlledInternal: boolean } {
    let parsed: URL;
    try {
      parsed = new URL(`${baseUrl.replace(/\/+$/, "")}/v1/query`);
    } catch {
      throw new SsrfBlockedError(`Invalid MeowRAG fallback URL: ${baseUrl}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new SsrfBlockedError(`Unsupported MeowRAG URL scheme: ${parsed.protocol}`);
    }
    if (parsed.username || parsed.password) {
      throw new SsrfBlockedError("Credentials embedded in MeowRAG fallback URL are forbidden.");
    }
    const host = normalizeHostname(parsed.hostname);
    if (!host) {
      throw new SsrfBlockedError("MeowRAG fallback URL hostname is empty.");
    }
    return {
      targetUrl: parsed.toString(),
      isControlledInternal: this.allowedInternalHosts.has(host),
    };
  }

  public async fallbackIfNeeded(
    ctx: RequestContext,
    options: {
      query: string;
      wikiTopScore: number;
      wikiContested?: boolean;
      verifyVerbatim?: boolean;
      topK?: number;
    },
  ): Promise<Record<string, unknown>> {
    const topK = options.topK ?? 4;
    const needsFallback =
      Boolean(options.verifyVerbatim) ||
      Boolean(options.wikiContested) ||
      options.wikiTopScore < this.fallback_score_threshold;

    if (!needsFallback) {
      return { triggered: false, reason: "wiki_sufficient", rag_evidence: [] };
    }

    if (this.backend_fn) {
      const hits = await this.backend_fn(ctx, options.query, topK);
      return {
        triggered: true,
        reason: "remote_rag_l3_evidence",
        rag_evidence: normalizeRagFallbackEvidence(hits),
      };
    }

    if (this.rag_base_url) {
      if (!this.circuit_breaker.allowRequest()) {
        return {
          triggered: false,
          reason: "rag_circuit_open",
          rag_evidence: [],
          circuit_state: this.circuit_breaker.state,
        };
      }

      const { targetUrl, isControlledInternal } = this.parseAndValidateTargetUrl(this.rag_base_url);
      const headers = this.buildAuthHeaders(ctx);
      const requestBody = JSON.stringify({ question: options.query, top_k: topK });

      if (!isControlledInternal) {
        // Enforce full @meowai/core Dial-Time DNS Pinning & SSRF guard (blocks IMDS/private IPs/3xx)
        if (this.fetchImpl) {
          await this.ssrfGuard.validateAndPinAsync(targetUrl, {
            allowHttpPlain: targetUrl.startsWith("http://"),
          });
        } else {
          try {
            const pinnedResp = await pinnedHttpFetch(targetUrl, {
              method: "POST",
              headers,
              body: requestBody,
              allowHttpPlain: targetUrl.startsWith("http://"),
              timeoutMs: this.timeoutMs,
              maxResponseBytes: this.maxResponseBytes,
            });
            if (pinnedResp.status_code < 200 || pinnedResp.status_code >= 300) {
              throw new Error(`MeowRAG fallback failed with HTTP ${pinnedResp.status_code}`);
            }
            const parsed: unknown = JSON.parse(pinnedResp.body.toString("utf8"));
            this.circuit_breaker.recordSuccess();
            return {
              triggered: true,
              reason: "http_meowrag_fallback",
              rag_evidence: normalizeRagFallbackEvidence(parsed),
            };
          } catch (err) {
            if (!(err instanceof SsrfBlockedError)) {
              this.circuit_breaker.recordFailure();
            }
            throw err;
          }
        }
      }

      const activeFetch = this.fetchImpl ?? fetch;
      try {
        const resp = await activeFetch(targetUrl, {
          method: "POST",
          headers,
          redirect: "manual",
          signal: AbortSignal.timeout(this.timeoutMs),
          body: requestBody,
        });
        if (resp.status >= 300 && resp.status < 400) {
          await resp.body?.cancel().catch(() => undefined);
          throw new SsrfBlockedError(
            `MeowRAG fallback redirect blocked fail-closed (HTTP ${resp.status}).`,
          );
        }
        if (!resp.ok) {
          await resp.body?.cancel().catch(() => undefined);
          throw new Error(`MeowRAG fallback failed with HTTP ${resp.status}`);
        }
        const rawBuf = await readBoundedResponseBuffer(resp, this.maxResponseBytes);
        const parsed: unknown = JSON.parse(rawBuf.toString("utf8"));
        this.circuit_breaker.recordSuccess();
        return {
          triggered: true,
          reason: "http_meowrag_fallback",
          rag_evidence: normalizeRagFallbackEvidence(parsed),
        };
      } catch (err) {
        if (!(err instanceof SsrfBlockedError)) {
          this.circuit_breaker.recordFailure();
        }
        throw err;
      }
    }

    return { triggered: false, reason: "rag_fallback_not_configured", rag_evidence: [] };
  }
}
