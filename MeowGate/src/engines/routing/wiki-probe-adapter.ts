/**
 * Loose-coupled MeowWiki 0-LLM `/v1/wiki/probe` Adapter for MeowGate Pre-Router.
 */

import crypto from "node:crypto";

import { b64urlEncode, validateUrlSsrfAsync } from "@meowai/core";

import { type Principal, type RouteDecision, RouteTarget } from "../../domain/models.js";

export type WikiProbeFn = (
  principal: Principal,
  query: string,
) => Promise<Record<string, unknown>>;

export interface WikiProbeOutcome {
  readonly shortcut_eligible: boolean;
  readonly top_score: number;
  readonly score_gap: number;
  readonly coverage: number;
  readonly top_slug: string | null;
  readonly top_title: string | null;
  readonly top_snippet: string | null;
  readonly version: number;
}

const DEFAULT_MEOWWIKI_AUDIENCE = "https://meowwiki.local/api";
const MAX_WIKI_PROBE_QUERY_LEN = 2000;

function firstNonEmptyEnv(...values: Array<string | null | undefined>): string | null {
  for (const v of values) {
    if (typeof v === "string" && v.trim().length > 0) {
      return v.trim();
    }
  }
  return null;
}

function issueHs256Jwt(params: {
  secret: string;
  sub: string;
  tenantId: string;
  roles: readonly string[];
  audience: string;
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = b64urlEncode(
    JSON.stringify({
      sub: params.sub,
      tenant_id: params.tenantId,
      acl_roles: [...params.roles],
      roles: [...params.roles],
      scopes: ["read"],
      aud: params.audience,
      iat: nowSec,
      exp: nowSec + Math.max(10, Math.trunc(params.ttlSeconds ?? 60)),
    }),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.createHmac("sha256", params.secret).update(signingInput, "utf8").digest();
  return `${signingInput}.${b64urlEncode(sig)}`;
}

export class RemoteMeowWikiProbeAdapter {
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly probeFn: WikiProbeFn | null;
  private readonly conceptThreshold: number;
  private readonly timeoutSeconds: number;
  private readonly enforceSsrfGuard: boolean;
  private readonly fetchImpl: typeof fetch;
  public degraded_calls = 0;

  public constructor(
    options: {
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      hmacSecret?: string | null;
      audience?: string;
      probeFn?: WikiProbeFn | null;
      conceptRouteThreshold?: number;
      timeoutSeconds?: number;
      enforceSsrfGuard?: boolean;
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? false;
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.hmacSecret = firstNonEmptyEnv(
      options.hmacSecret,
      process.env["MEOWWIKI_JWT_SECRET"],
      process.env["MEOW_HMAC_SECRET"],
    );
    this.audience = options.audience ?? DEFAULT_MEOWWIKI_AUDIENCE;
    this.probeFn = options.probeFn ?? null;
    this.conceptThreshold = options.conceptRouteThreshold ?? 0.55;
    this.timeoutSeconds = options.timeoutSeconds ?? 2.5;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public async probe(options: {
    principal: Principal;
    query: string;
    traceparent?: string | null;
  }): Promise<WikiProbeOutcome | null> {
    const trimmedQuery = options.query.trim();
    if (!trimmedQuery || trimmedQuery.length > MAX_WIKI_PROBE_QUERY_LEN) {
      return null;
    }
    let raw: Record<string, unknown>;
    try {
      raw = await this.callRemote(options.principal, trimmedQuery, {
        traceparent: options.traceparent ?? null,
      });
    } catch {
      this.degraded_calls += 1;
      return null;
    }
    if (!raw || Object.keys(raw).length === 0) {
      return null;
    }
    const clamp01 = (v: unknown): number => {
      const n = Number(v ?? 0.0);
      return Number.isFinite(n) ? Math.max(0.0, Math.min(1.0, n)) : 0.0;
    };
    const rawSlug = raw["hit_slug"] ?? raw["top_slug"];
    const rawTitle = raw["hit_title"] ?? raw["top_title"];
    const rawSnippet = raw["digest_snippet"] ?? raw["top_snippet"];
    const rawCoverage = raw["lexical_coverage"] ?? raw["coverage"];
    const rawVersion = Number(raw["version"]);
    const safeVersion = Number.isInteger(rawVersion) && rawVersion > 0 ? rawVersion : 1;
    return Object.freeze({
      shortcut_eligible: Boolean(raw["shortcut_eligible"] ?? false),
      top_score: clamp01(raw["top_score"]),
      score_gap: clamp01(raw["score_gap"]),
      coverage: clamp01(rawCoverage),
      top_slug: rawSlug ? String(rawSlug) : null,
      top_title: rawTitle ? String(rawTitle) : null,
      top_snippet: rawSnippet ? String(rawSnippet) : null,
      version: safeVersion,
    });
  }

  public async evaluateRoute(options: {
    principal: Principal;
    query: string;
    traceparent?: string | null;
  }): Promise<RouteDecision | null> {
    const outcome = await this.probe(options);
    if (!outcome || !outcome.top_slug) {
      return null;
    }

    if (outcome.shortcut_eligible && outcome.top_snippet) {
      return Object.freeze({
        target: RouteTarget.DIRECT_ANSWER,
        stage_resolved: "L1_meowwiki_0llm_probe",
        category: "wiki_direct_hit",
        calibrated_confidence: Number(outcome.top_score.toFixed(4)),
        margin_top2: Number(outcome.score_gap.toFixed(4)),
        reason:
          `MeowWiki /v1/wiki/probe 0-LLM shortcut matched '${outcome.top_slug}' ` +
          `(score=${outcome.top_score.toFixed(2)}, gap=${outcome.score_gap.toFixed(2)}, cov=${outcome.coverage.toFixed(2)}).`,
        model_tier: "zero_llm_meowwiki_probe",
        effort: "none",
        direct_payload: {
          slug: outcome.top_slug,
          title: outcome.top_title ?? outcome.top_slug,
          version: outcome.version,
          answer: outcome.top_snippet,
          source: "meowwiki",
        },
        requires_clarification: false,
        escalation: null,
      });
    }

    if (outcome.top_score >= this.conceptThreshold) {
      return Object.freeze({
        target: RouteTarget.MEOWWIKI,
        stage_resolved: "L1b_meowwiki_concept_route",
        category: "wiki_knowledge_query",
        calibrated_confidence: Number(outcome.top_score.toFixed(4)),
        margin_top2: Number(outcome.score_gap.toFixed(4)),
        reason:
          `MeowWiki concept index matched '${outcome.top_slug}' ` +
          `(score=${outcome.top_score.toFixed(2)}); delegating to standalone MeowWiki.`,
        model_tier: "zero_llm_meowwiki_probe",
        effort: "none",
        direct_payload: {
          candidate_slug: outcome.top_slug,
          candidate_title: outcome.top_title ?? outcome.top_slug,
        },
        requires_clarification: false,
        escalation: null,
      });
    }
    return null;
  }

  private async callRemote(
    principal: Principal,
    query: string,
    options: { traceparent?: string | null },
  ): Promise<Record<string, unknown>> {
    if (this.probeFn !== null) {
      return this.probeFn(principal, query);
    }
    if (!this.baseUrl) {
      return {};
    }
    const targetUrl = `${this.baseUrl}/v1/wiki/probe`;
    if (this.enforceSsrfGuard) {
      await validateUrlSsrfAsync(targetUrl);
    }
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Meow-Tenant-Id": principal.tenant_id,
      "X-Meow-Roles": principal.roles.join(","),
    };
    if (this.hmacSecret) {
      const perReqJwt = issueHs256Jwt({
        secret: this.hmacSecret,
        sub: principal.user_id,
        tenantId: principal.tenant_id,
        roles: principal.roles,
        audience: this.audience,
        ttlSeconds: 60,
      });
      headers["Authorization"] = `Bearer ${perReqJwt}`;
    } else if (this.serviceToken) {
      headers["Authorization"] = `Bearer ${this.serviceToken}`;
    }
    if (options.traceparent) {
      headers["traceparent"] = options.traceparent;
    }
    const resp = await this.fetchImpl(targetUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({ query }),
      redirect: "error",
      signal: AbortSignal.timeout(Math.max(100, this.timeoutSeconds * 1000)),
    });
    if (!resp.ok) {
      throw new Error(`MeowWiki probe failed with HTTP ${resp.status}`);
    }
    return (await resp.json()) as Record<string, unknown>;
  }
}
