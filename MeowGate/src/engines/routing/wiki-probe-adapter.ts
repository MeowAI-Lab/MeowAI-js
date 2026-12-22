/**
 * Loose-coupled MeowWiki 0-LLM `/v1/wiki/probe` Adapter for MeowGate Pre-Router.
 */

import { issueSignedBearerToken } from "@meowai/core";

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

export class RemoteMeowWikiProbeAdapter {
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly probeFn: WikiProbeFn | null;
  private readonly conceptThreshold: number;
  private readonly timeoutSeconds: number;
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
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.hmacSecret =
      options.hmacSecret ??
      process.env["MEOWWIKI_HMAC_SECRET"] ??
      process.env["MEOW_HMAC_SECRET"] ??
      null;
    this.audience = options.audience ?? "meowwiki";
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
    let raw: Record<string, unknown>;
    try {
      raw = await this.callRemote(options.principal, options.query, {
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
    return Object.freeze({
      shortcut_eligible: Boolean(raw["shortcut_eligible"] ?? false),
      top_score: clamp01(raw["top_score"]),
      score_gap: clamp01(raw["score_gap"]),
      coverage: clamp01(raw["coverage"]),
      top_slug: raw["top_slug"] ? String(raw["top_slug"]) : null,
      top_title: raw["top_title"] ? String(raw["top_title"]) : null,
      top_snippet: raw["top_snippet"] ? String(raw["top_snippet"]) : null,
      version: Number(raw["version"] ?? 1),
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
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Meow-Tenant-Id": principal.tenant_id,
      "X-Meow-Roles": principal.roles.join(","),
    };
    if (this.hmacSecret) {
      const perReqJwt = issueSignedBearerToken({
        secret: this.hmacSecret,
        tenantId: principal.tenant_id,
        userId: principal.user_id,
        roles: principal.roles,
        scopes: ["read"],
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
    const resp = await this.fetchImpl(`${this.baseUrl}/v1/wiki/probe`, {
      method: "POST",
      headers,
      body: JSON.stringify({ query }),
      signal: AbortSignal.timeout(Math.max(100, this.timeoutSeconds * 1000)),
    });
    if (!resp.ok) {
      throw new Error(`MeowWiki probe failed with HTTP ${resp.status}`);
    }
    return (await resp.json()) as Record<string, unknown>;
  }
}
