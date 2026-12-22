/**
 * Loose-coupled Remote MeowRAG Evidence Fallback Client (independent `aud=https://meowrag.local/api`,
 * per-request multi-tenant ctx JWT minting, zero Token Passthrough).
 */

import crypto from "node:crypto";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";

export const DEFAULT_MEOWRAG_AUDIENCE = "https://meowrag.local/api";

export type RagRetrieveBackend = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<Array<Record<string, unknown>>>;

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

export class RemoteRagFallbackClient {
  public readonly rag_base_url: string | null;
  public readonly service_token: string | null;
  public readonly rag_jwt_secret: string | null;
  public readonly rag_audience: string;
  public readonly allow_static_single_tenant_token: boolean;
  public readonly pinned_tenant_id: string | null;
  public readonly backend_fn: RagRetrieveBackend | null;
  public readonly fallback_score_threshold: number;
  private readonly fetchImpl: typeof fetch;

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
    } = {},
  ) {
    this.rag_base_url = options.ragBaseUrl ?? null;
    this.service_token = options.serviceToken ?? null;
    this.rag_jwt_secret =
      options.ragJwtSecret !== undefined
        ? options.ragJwtSecret?.trim() || null
        : process.env["MEOWRAG_JWT_SECRET"]?.trim() || null;
    this.rag_audience = options.ragAudience ?? DEFAULT_MEOWRAG_AUDIENCE;
    this.allow_static_single_tenant_token = options.allowStaticSingleTenantToken ?? false;
    this.pinned_tenant_id = options.pinnedTenantId?.trim() || null;
    this.backend_fn = options.backendFn ?? null;
    this.fallback_score_threshold = options.fallbackScoreThreshold ?? 0.55;
    this.fetchImpl = options.fetchImpl ?? fetch;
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
      if (this.pinned_tenant_id && ctx.tenant_id !== this.pinned_tenant_id) {
        throw new TenantAccessDeniedError(
          `Static single-tenant MeowRAG token is pinned to '${this.pinned_tenant_id}', rejecting tenant '${ctx.tenant_id}'.`,
        );
      }
      headers["Authorization"] = `Bearer ${this.service_token}`;
    }
    return headers;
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
      return { triggered: true, reason: "remote_rag_l3_evidence", rag_evidence: hits };
    }

    if (this.rag_base_url) {
      const headers = this.buildAuthHeaders(ctx);
      const resp = await this.fetchImpl(`${this.rag_base_url.replace(/\/+$/, "")}/v1/query`, {
        method: "POST",
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
        body: JSON.stringify({ question: options.query, top_k: topK }),
      });
      if (!resp.ok) {
        throw new Error(`MeowRAG fallback failed with HTTP ${resp.status}`);
      }
      return {
        triggered: true,
        reason: "http_meowrag_fallback",
        rag_evidence: await resp.json(),
      };
    }

    return { triggered: false, reason: "rag_fallback_not_configured", rag_evidence: [] };
  }
}
