/**
 * Stage 6 Part 6: RFC 8693 OAuth Token Exchange for On-Behalf-Of (OBO) Least-Privilege Downstream Tokens.
 */

import { intersectOnBehalfOfScopes, timingSafeEqualStr } from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import type { Principal } from "../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../domain/ports.js";

export const RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const RFC8693_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

export function assertNoTokenPassthrough(subjectToken: string, downstreamToken: string): void {
  const subj = subjectToken.trim();
  const down = downstreamToken.trim();
  if (!down) {
    throw new PolicyDeniedError(
      "RFC 8693 token exchange returned an empty downstream access_token.",
      { ruleId: "TOKEN_EXCHANGE_EMPTY_TOKEN" },
    );
  }
  if (subj && timingSafeEqualStr(subj, down)) {
    throw new PolicyDeniedError(
      "Token passthrough forbidden: downstream token equals raw upstream user subject_token.",
      { ruleId: "TOKEN_PASSTHROUGH_FORBIDDEN" },
    );
  }
}

export interface ExchangedAccessToken {
  readonly access_token: string;
  readonly token_type: string;
  readonly audience: string;
  readonly scopes: readonly string[];
  readonly tenant_id: string;
  readonly user_id: string;
  readonly issued_at_utc: Date;
  readonly expires_at_utc: Date;
  readonly subject_token_digest: string;
}

export type TokenExchangeHandlerFn = (
  req: Record<string, unknown>,
) => Promise<Record<string, unknown>> | Record<string, unknown>;

export class Rfc8693TokenExchangeClient {
  public readonly token_endpoint: string;
  public readonly max_ttl_seconds: number;
  public readonly refresh_margin_seconds: number;
  private readonly clock: ClockPort;
  private readonly handler: TokenExchangeHandlerFn | null;
  private readonly enableHttp: boolean;
  private readonly httpTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly maxCacheEntries: number;
  private readonly cache = new Map<string, ExchangedAccessToken>();

  public constructor(
    options: {
      tokenEndpoint?: string;
      maxTtlSeconds?: number;
      refreshMarginSeconds?: number;
      clock?: ClockPort | null;
      exchangeHandler?: TokenExchangeHandlerFn | null;
      enableHttp?: boolean;
      httpTimeoutSeconds?: number;
      fetchImpl?: typeof fetch;
      maxCacheEntries?: number;
    } = {},
  ) {
    this.token_endpoint = (options.tokenEndpoint ?? "").trim();
    this.max_ttl_seconds = Math.max(10.0, Math.min(options.maxTtlSeconds ?? 300.0, 3600.0));
    this.refresh_margin_seconds = Math.max(0.0, options.refreshMarginSeconds ?? 15.0);
    this.clock = options.clock ?? new SystemClock();
    this.handler = options.exchangeHandler ?? null;
    this.enableHttp = Boolean(options.enableHttp || options.fetchImpl);
    this.httpTimeoutMs = Math.max(500, Math.round((options.httpTimeoutSeconds ?? 5.0) * 1000));
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.maxCacheEntries = Math.max(16, options.maxCacheEntries ?? 1024);
  }

  private async exchangeViaHttp(formPayload: Record<string, string>): Promise<Record<string, unknown>> {
    if (!this.token_endpoint) {
      throw new PolicyDeniedError("RFC 8693 token_endpoint is not configured.", {
        ruleId: "TOKEN_EXCHANGE_UNCONFIGURED",
      });
    }
    const body = new URLSearchParams(formPayload);
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), this.httpTimeoutMs);
    try {
      const resp = await this.fetchImpl(this.token_endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body,
        signal: ac.signal,
      });
      if (resp.status !== 200) {
        throw new PolicyDeniedError(
          `RFC 8693 token endpoint returned HTTP ${resp.status}; failing closed.`,
          { ruleId: "TOKEN_EXCHANGE_HTTP_ERROR" },
        );
      }
      const parsed: unknown = await resp.json();
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new PolicyDeniedError("RFC 8693 token endpoint returned non-object JSON.", {
          ruleId: "TOKEN_EXCHANGE_INVALID_RESPONSE",
        });
      }
      return parsed as Record<string, unknown>;
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
      throw new PolicyDeniedError(
        `RFC 8693 HTTP token exchange failed (${err instanceof Error ? err.name : "Error"}); failing closed.`,
        { ruleId: "TOKEN_EXCHANGE_FAILED" },
      );
    } finally {
      clearTimeout(timer);
    }
  }

  public async exchangeOnBehalfOf(options: {
    principal: Principal;
    subjectToken: string;
    audience: string;
    agentScopes: readonly string[];
    actorToken?: string | null;
    requestedTtlSeconds?: number | null;
  }): Promise<ExchangedAccessToken> {
    const cleanSubject = options.subjectToken.trim();
    const cleanAud = options.audience.trim();
    if (!cleanSubject) {
      throw new PolicyDeniedError("RFC 8693 exchange requires a non-empty subjectToken.", {
        ruleId: "TOKEN_EXCHANGE_MISSING_SUBJECT",
      });
    }
    if (!cleanAud) {
      throw new PolicyDeniedError("RFC 8693 exchange requires an explicit target audience.", {
        ruleId: "TOKEN_EXCHANGE_MISSING_AUDIENCE",
      });
    }
    const effectiveScopes = intersectOnBehalfOfScopes(options.principal.scopes, options.agentScopes);
    if (effectiveScopes.length === 0) {
      throw new PolicyDeniedError(
        `OBO permission intersection for '${options.principal.user_id}' and agent scopes is empty; exchange denied.`,
        { ruleId: "OBO_EMPTY_SCOPE_INTERSECTION" },
      );
    }

    const now = this.clock.nowUtc();
    const subjDigest = sha256Hex(cleanSubject).slice(0, 24);
    const cacheKey = `${options.principal.tenant_id}\0${options.principal.user_id}\0${cleanAud}\0${effectiveScopes.join(" ")}\0${subjDigest}`;
    const cached = this.cache.get(cacheKey);
    if (cached !== undefined) {
      if ((cached.expires_at_utc.getTime() - now.getTime()) / 1000 > this.refresh_margin_seconds) {
        this.cache.delete(cacheKey);
        this.cache.set(cacheKey, cached);
        return cached;
      }
      this.cache.delete(cacheKey);
    }

    const clampedTtl =
      options.requestedTtlSeconds == null
        ? this.max_ttl_seconds
        : Math.max(1.0, Math.min(options.requestedTtlSeconds, this.max_ttl_seconds));

    const formPayload: Record<string, string> = {
      grant_type: RFC8693_GRANT_TYPE,
      subject_token: cleanSubject,
      subject_token_type: RFC8693_ACCESS_TOKEN_TYPE,
      audience: cleanAud,
      scope: effectiveScopes.join(" "),
      requested_ttl: String(Math.trunc(clampedTtl)),
    };
    if (options.actorToken && options.actorToken.trim()) {
      formPayload["actor_token"] = options.actorToken.trim();
      formPayload["actor_token_type"] = RFC8693_ACCESS_TOKEN_TYPE;
    }

    let body: Record<string, unknown>;
    if (this.handler !== null) {
      body = await this.handler({
        ...formPayload,
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
        effective_scopes: [...effectiveScopes],
        clamped_ttl_seconds: clampedTtl,
      });
    } else if (this.enableHttp) {
      body = await this.exchangeViaHttp(formPayload);
    } else {
      throw new PolicyDeniedError(
        "Rfc8693TokenExchangeClient has no exchangeHandler and enableHttp=false; failing closed.",
        { ruleId: "TOKEN_EXCHANGE_UNCONFIGURED" },
      );
    }

    const returnedToken = String(body["access_token"] ?? "").trim();
    assertNoTokenPassthrough(cleanSubject, returnedToken);

    const rawScope = body["scope"];
    let grantedScopes: string[];
    if (typeof rawScope === "string" && rawScope.trim()) {
      grantedScopes = [...new Set(rawScope.split(/\s+/).map((s) => s.trim()).filter(Boolean))];
    } else if (Array.isArray(rawScope)) {
      grantedScopes = [...new Set(rawScope.map((s) => String(s).trim()).filter(Boolean))];
    } else {
      grantedScopes = [...effectiveScopes];
    }

    const allowedSet = new Set(effectiveScopes);
    if (!grantedScopes.every((s) => allowedSet.has(s))) {
      throw new PolicyDeniedError(
        `RFC 8693 scope escalation blocked: granted=${JSON.stringify(grantedScopes)} exceeds OBO intersection=${JSON.stringify(effectiveScopes)}.`,
        { ruleId: "OBO_SCOPE_ESCALATION_DENIED" },
      );
    }

    const rawExp = body["expires_in"] ?? clampedTtl;
    const expiresIn = Number(rawExp);
    if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
      throw new PolicyDeniedError("Invalid expires_in returned by RFC 8693 token endpoint.", {
        ruleId: "TOKEN_EXCHANGE_INVALID_TTL",
      });
    }
    const effectiveTtl = Math.min(expiresIn, this.max_ttl_seconds);

    const exchanged: ExchangedAccessToken = Object.freeze({
      access_token: returnedToken,
      token_type: String(body["token_type"] ?? "Bearer"),
      audience: cleanAud,
      scopes: Object.freeze(grantedScopes),
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      issued_at_utc: now,
      expires_at_utc: new Date(now.getTime() + effectiveTtl * 1000),
      subject_token_digest: subjDigest,
    });
    if (this.cache.size >= this.maxCacheEntries) {
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
    this.cache.set(cacheKey, exchanged);
    return exchanged;
  }

  public clearCache(): void {
    this.cache.clear();
  }
}
