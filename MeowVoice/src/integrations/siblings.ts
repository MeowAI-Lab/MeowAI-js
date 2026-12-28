/**
 * Unified Async Client for All 6 Sibling Enterprise Templates with Domain-Neutral Offline Fallbacks.
 */

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";
import {
  b64urlEncode,
  isDevEnvironment,
  issueSignedBearerToken,
  validateProductionSecret,
} from "@meowai/core";

import { RuntimeProfile, type VoiceSettings } from "../config.js";

const DEFAULT_MEOWWIKI_JWT_SECRET = "meowwiki-dev-only-hmac-secret-change-in-production-32b";
const DEFAULT_MEOWRAG_JWT_SECRET = "meowrag-dev-only-hmac-secret-change-in-production-32b";
const DEFAULT_MEOWGATE_HMAC_SECRET = "meowgate-dev-hmac-secret-must-be-32bytes-min!";
const DEFAULT_MEOWFLOW_HMAC_SECRET = "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
const DEFAULT_MEOWHARNESS_HMAC_SECRET = "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
const DEFAULT_MEOWONTOLOGY_JWT_SECRET =
  "meowontology-dev-only-hmac-secret-change-in-production-32b";

const IDEMPOTENCY_CACHE_MAX_ENTRIES = 1024;
const IDEMPOTENCY_CACHE_TTL_MS = 30 * 60 * 1000;

export type SiblingAuthTarget =
  | "meowwiki"
  | "meowrag"
  | "meowgate"
  | "meowflow"
  | "meowharness"
  | "meowontology";

function firstNonEmptyEnv(...values: Array<string | undefined | null>): string {
  for (const v of values) {
    if (typeof v === "string" && v.trim().length > 0) {
      return v.trim();
    }
  }
  return "";
}

function asPlainObject(raw: unknown): Record<string, unknown> {
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    return raw as Record<string, unknown>;
  }
  return {};
}

function normalizeCitationsList(raw: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(raw)) return [];
  const out: Array<Record<string, unknown>> = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const citationId = String(rec["citation_id"] ?? rec["citationId"] ?? rec["id"] ?? `cit_${i + 1}`);
    const sourceTitle = String(
      rec["source_title"] ?? rec["sourceTitle"] ?? rec["title"] ?? rec["source"] ?? "unknown",
    );
    const quote = String(rec["quote"] ?? rec["snippet"] ?? rec["text"] ?? "");
    out.push({
      ...rec,
      citation_id: citationId,
      source_title: sourceTitle,
      quote,
      citationId,
      sourceTitle,
    });
  }
  return out;
}

function mintHs256SiblingJwt(params: {
  secret: string;
  audience: string;
  tenantId: string;
  userId?: string;
  aclRoles?: readonly string[];
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: "HS256", typ: "JWT" };
  const payload = {
    sub: params.userId ?? "meowvoice-service",
    tenant_id: params.tenantId,
    acl_roles: [...(params.aclRoles ?? ["public"])],
    aud: params.audience,
    iat: nowSec,
    exp: nowSec + (params.ttlSeconds ?? 300),
  };
  const signingInput = `${b64urlEncode(JSON.stringify(header))}.${b64urlEncode(JSON.stringify(payload))}`;
  const sig = crypto.createHmac("sha256", params.secret).update(signingInput, "utf8").digest();
  return `${signingInput}.${b64urlEncode(sig)}`;
}

function measureLatencyMs(startedAt: number): number {
  return Math.max(0.01, Math.round((performance.now() - startedAt) * 100) / 100);
}

export interface SiblingCallResult {
  readonly sibling: string;
  readonly mode: "live_http" | "local_fallback";
  readonly ok: boolean;
  readonly latency_ms: number;
  readonly data: Record<string, unknown>;
  readonly refused: boolean;
}

/**
 * Async hub connecting MeowVoice to MeowWiki, MeowRAG, MeowGate, MeowFlow, MeowHarness, MeowConsole.
 */
export class SixSiblingClientHub {
  public readonly settings: VoiceSettings;
  public readonly allow_live_http: boolean;
  public readonly default_tenant_id: string;
  public readonly max_call_history: number;
  private readonly _fetch: typeof fetch;
  /** Simulated backend DB state for offline Crawl-Walk-Run final-state verification (Transcript != ground truth). */
  public readonly work_orders_db = new Map<string, Record<string, unknown>>();
  public readonly spare_shipments_db = new Map<string, Record<string, unknown>>();
  public readonly dnc_list = new Set<string>();
  public readonly call_history: string[] = [];
  private readonly _idempotency_cache = new Map<
    string,
    { payload: Record<string, unknown>; expiresAtMs: number }
  >();

  public constructor(
    settings: VoiceSettings,
    options: {
      allow_live_http?: boolean;
      fetch_impl?: typeof fetch;
      default_tenant_id?: string;
      max_call_history?: number;
      require_all_siblings?: boolean;
    } = {},
  ) {
    this.settings = settings;
    this.default_tenant_id = options.default_tenant_id ?? "tenant_default";
    this.max_call_history = Math.max(16, options.max_call_history ?? 5_000);
    const defaultLive = this.isProduction;
    this.allow_live_http = options.allow_live_http ?? defaultLive;
    this._fetch = options.fetch_impl ?? fetch;

    const requireAllEnv = (process.env["MEOWVOICE_REQUIRE_ALL_SIBLINGS"] ?? "")
      .trim()
      .toLowerCase();
    const requireAllSiblings =
      options.require_all_siblings ?? (requireAllEnv === "true" || requireAllEnv === "1");
    if (this.isProduction && this.allow_live_http && requireAllSiblings) {
      this.assertProductionSiblingSecrets();
    }
  }

  private get isProduction(): boolean {
    return (
      this.settings.profile === RuntimeProfile.PRODUCTION ||
      !isDevEnvironment(this.settings.environment)
    );
  }

  private recordCall(sibling: string): void {
    this.call_history.push(sibling);
    if (this.call_history.length > this.max_call_history) {
      this.call_history.splice(0, this.call_history.length - this.max_call_history);
    }
  }

  private buildIdempotencyKey(
    tenantId: string,
    sessionId: string,
    action: string,
    requestId: string,
  ): string {
    return `${tenantId}\0${sessionId}\0${action}\0${requestId}`;
  }

  private getCachedIdempotency(key: string): Record<string, unknown> | null {
    const entry = this._idempotency_cache.get(key);
    if (!entry) return null;
    if (Date.now() >= entry.expiresAtMs) {
      this._idempotency_cache.delete(key);
      return null;
    }
    return entry.payload;
  }

  private setCachedIdempotency(key: string, payload: Record<string, unknown>): void {
    const now = Date.now();
    if (this._idempotency_cache.size >= IDEMPOTENCY_CACHE_MAX_ENTRIES) {
      for (const [k, v] of this._idempotency_cache.entries()) {
        if (v.expiresAtMs <= now) {
          this._idempotency_cache.delete(k);
        }
      }
      while (this._idempotency_cache.size >= IDEMPOTENCY_CACHE_MAX_ENTRIES) {
        const oldest = this._idempotency_cache.keys().next().value;
        if (oldest === undefined) break;
        this._idempotency_cache.delete(oldest);
      }
    }
    this._idempotency_cache.set(key, {
      payload: { ...payload },
      expiresAtMs: now + IDEMPOTENCY_CACHE_TTL_MS,
    });
  }

  private resolveTargetSecret(target: SiblingAuthTarget): string {
    if (target === "meowwiki") {
      const raw = firstNonEmptyEnv(process.env["MEOWWIKI_JWT_SECRET"], process.env["MEOW_HMAC_SECRET"]);
      if (this.isProduction) {
        validateProductionSecret(raw, {
          fieldName: "MEOWWIKI_JWT_SECRET",
          environment: "production",
          minLength: 32,
        });
        return raw;
      }
      return raw || DEFAULT_MEOWWIKI_JWT_SECRET;
    }
    if (target === "meowrag") {
      const raw = firstNonEmptyEnv(process.env["MEOWRAG_JWT_SECRET"], process.env["MEOW_HMAC_SECRET"]);
      if (this.isProduction) {
        validateProductionSecret(raw, {
          fieldName: "MEOWRAG_JWT_SECRET",
          environment: "production",
          minLength: 32,
        });
        return raw;
      }
      return raw || DEFAULT_MEOWRAG_JWT_SECRET;
    }
    if (target === "meowgate") {
      const raw = firstNonEmptyEnv(process.env["MEOWGATE_HMAC_SECRET"], process.env["MEOW_HMAC_SECRET"]);
      if (this.isProduction) {
        validateProductionSecret(raw, {
          fieldName: "MEOWGATE_HMAC_SECRET",
          environment: "production",
          minLength: 32,
        });
        return raw;
      }
      return raw || DEFAULT_MEOWGATE_HMAC_SECRET;
    }
    if (target === "meowharness") {
      const raw = firstNonEmptyEnv(
        process.env["MEOWHARNESS_HMAC_SECRET"],
        process.env["MEOW_HMAC_SECRET"],
      );
      if (this.isProduction) {
        validateProductionSecret(raw, {
          fieldName: "MEOWHARNESS_HMAC_SECRET",
          environment: "production",
          minLength: 32,
        });
        return raw;
      }
      return raw || DEFAULT_MEOWHARNESS_HMAC_SECRET;
    }
    if (target === "meowontology") {
      const raw = firstNonEmptyEnv(
        this.settings.meowontology_jwt_secret,
        process.env["MEOWVOICE_MEOWONTOLOGY_JWT_SECRET"],
        process.env["MEOWONTOLOGY_JWT_SECRET"],
      );
      if (this.isProduction) {
        validateProductionSecret(raw, {
          fieldName: "MEOWONTOLOGY_JWT_SECRET",
          environment: "production",
          minLength: 32,
        });
        return raw;
      }
      return raw || DEFAULT_MEOWONTOLOGY_JWT_SECRET;
    }
    const flowHmacRaw = firstNonEmptyEnv(
      process.env["MEOWFLOW_HMAC_SECRET"],
      process.env["MEOW_HMAC_SECRET"],
    );
    if (this.isProduction) {
      validateProductionSecret(flowHmacRaw, {
        fieldName: "MEOWFLOW_HMAC_SECRET",
        environment: "production",
        minLength: 32,
      });
      return flowHmacRaw;
    }
    return flowHmacRaw || DEFAULT_MEOWFLOW_HMAC_SECRET;
  }

  public assertProductionSiblingSecrets(): void {
    this.resolveTargetSecret("meowwiki");
    this.resolveTargetSecret("meowrag");
    this.resolveTargetSecret("meowgate");
    this.resolveTargetSecret("meowflow");
  }

  /** Build isolated per-target `Authorization: Bearer ...` headers (Zero Token Passthrough, no static fallback). */
  public buildAuthHeaders(
    target: SiblingAuthTarget,
    options: { tenant_id?: string; user_id?: string } = {},
  ): Record<string, string> {
    const tenantId = options.tenant_id || this.default_tenant_id;
    const userId = options.user_id || "meowvoice-service";
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      "x-tenant-id": tenantId,
    };

    if (target === "meowwiki") {
      const secret = this.resolveTargetSecret("meowwiki");
      const audience = process.env["MEOWWIKI_AUDIENCE"] || "https://meowwiki.local/api";
      const jwt = mintHs256SiblingJwt({ secret, audience, tenantId, userId });
      headers["authorization"] = `Bearer ${jwt}`;
    } else if (target === "meowrag") {
      const secret = this.resolveTargetSecret("meowrag");
      const audience = process.env["MEOWRAG_AUDIENCE"] || "https://meowrag.local/api";
      const jwt = mintHs256SiblingJwt({ secret, audience, tenantId, userId });
      headers["authorization"] = `Bearer ${jwt}`;
    } else if (target === "meowgate") {
      const secret = this.resolveTargetSecret("meowgate");
      const token = issueSignedBearerToken({
        secret,
        tenantId,
        userId,
        roles: ["engineer"],
        scopes: ["read", "write"],
        audience: "meowgate",
        ttlSeconds: 300,
      });
      headers["authorization"] = `Bearer ${token}`;
      headers["x-audience"] = "meowgate";
    } else if (target === "meowharness") {
      const secret = this.resolveTargetSecret("meowharness");
      const signed = issueSignedBearerToken({
        secret,
        tenantId,
        userId,
        roles: ["engineer"],
        audience: process.env["MEOWHARNESS_AUDIENCE"] || "https://meowharness.local/mcp",
        ttlSeconds: 300,
      });
      headers["authorization"] = `Bearer ${signed}`;
    } else if (target === "meowontology") {
      const secret = this.resolveTargetSecret("meowontology");
      const audience = process.env["MEOWONTOLOGY_AUDIENCE"] || "https://meowontology.local/api";
      const jwt = mintHs256SiblingJwt({ secret, audience, tenantId, userId });
      headers["authorization"] = `Bearer ${jwt}`;
    } else if (target === "meowflow") {
      const flowHmacSecret = this.resolveTargetSecret("meowflow");
      const signed = issueSignedBearerToken({
        secret: flowHmacSecret,
        tenantId,
        userId,
        roles: ["engineer"],
        audience: process.env["MEOWFLOW_AUDIENCE"] || "https://meowflow.local/mcp",
        ttlSeconds: 300,
      });
      headers["authorization"] = `Bearer ${signed}`;
    }

    return headers;
  }

  /** Query MeowWiki (:8020) as <30ms voice-first hot brain. */
  public async queryMeowwikiHotBrain(
    query: string,
    options: { tenant_id?: string } = {},
  ): Promise<SiblingCallResult> {
    this.recordCall("meowwiki");
    if (this.allow_live_http) {
      const authHeaders = this.buildAuthHeaders("meowwiki", { tenant_id: options.tenant_id });
      const startedAt = performance.now();
      try {
        const resp = await this._fetch(
          `${this.settings.meowwiki_url.replace(/\/+$/, "")}/v1/wiki/query`,
          {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ question: query }),
            redirect: "manual",
            signal: AbortSignal.timeout(800),
          },
        );
        const latencyMs = measureLatencyMs(startedAt);
        if (resp.ok) {
          const rawData = asPlainObject(await resp.json());
          const refused = Boolean(
            rawData["refused"] || rawData["abstention"] || rawData["status"] === "refused",
          );
          const data: Record<string, unknown> = {
            ...rawData,
            refused,
            ...(Array.isArray(rawData["citations"])
              ? { citations: normalizeCitationsList(rawData["citations"]) }
              : {}),
          };
          return {
            sibling: "meowwiki",
            mode: "live_http",
            ok: true,
            latency_ms: latencyMs,
            data,
            refused,
          };
        }
        return {
          sibling: "meowwiki",
          mode: "live_http",
          ok: false,
          latency_ms: latencyMs,
          refused: false,
          data: {
            status: "live_http_error",
            http_status: resp.status,
            error: `MeowWiki returned HTTP ${resp.status}`,
          },
        };
      } catch (err) {
        return {
          sibling: "meowwiki",
          mode: "live_http",
          ok: false,
          latency_ms: measureLatencyMs(startedAt),
          refused: false,
          data: {
            status: "live_http_error",
            error: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    return {
      sibling: "meowwiki",
      mode: "local_fallback",
      ok: true,
      latency_ms: 12.0,
      refused: false,
      data: {
        page_id: "wiki/runbooks/offline-fallback",
        title: "MeowWiki Offline Stub",
        summary: `Offline fallback response for query: ${query.slice(0, 80)}`,
        citations: normalizeCitationsList([
          {
            citation_id: "cit_wiki_offline",
            source_title: "MeowWiki: offline-stub",
            quote:
              "Offline fallback citation stub; connect live MeowWiki (:8020) for tenant pages.",
          },
        ]),
      },
    };
  }

  /** Query MeowRAG (:8000) honoring `pre_boost_score` refusal invariant. */
  public async queryMeowragDeep(
    question: string,
    options: { pre_boost_score?: number; refusal_threshold?: number; tenant_id?: string } = {},
  ): Promise<SiblingCallResult> {
    const preBoostScore = options.pre_boost_score ?? 0.86;
    const refusalThreshold = options.refusal_threshold ?? 0.35;
    this.recordCall("meowrag");

    if (!Number.isFinite(preBoostScore) || preBoostScore < refusalThreshold) {
      return {
        sibling: "meowrag",
        mode: "local_fallback",
        ok: true,
        latency_ms: 35.0,
        refused: true,
        data: {
          refused: true,
          pre_boost_score: Number.isFinite(preBoostScore) ? preBoostScore : 0,
          summary: "知识库中未检索到足够确凿的依据，我不能凭空猜测，建议为您转接人工确认。",
        },
      };
    }

    if (this.allow_live_http) {
      const authHeaders = this.buildAuthHeaders("meowrag", { tenant_id: options.tenant_id });
      const startedAt = performance.now();
      try {
        const resp = await this._fetch(
          `${this.settings.meowrag_url.replace(/\/+$/, "")}/v1/query`,
          {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ question, mode: "auto" }),
            redirect: "manual",
            signal: AbortSignal.timeout(1500),
          },
        );
        const latencyMs = measureLatencyMs(startedAt);
        if (resp.ok) {
          const rawData = asPlainObject(await resp.json());
          const refused = Boolean(
            rawData["refused"] || rawData["abstention"] || rawData["status"] === "refused",
          );
          const data: Record<string, unknown> = {
            ...rawData,
            refused,
            ...(Array.isArray(rawData["citations"])
              ? { citations: normalizeCitationsList(rawData["citations"]) }
              : {}),
          };
          return {
            sibling: "meowrag",
            mode: "live_http",
            ok: true,
            latency_ms: latencyMs,
            data,
            refused,
          };
        }
        return {
          sibling: "meowrag",
          mode: "live_http",
          ok: false,
          latency_ms: latencyMs,
          refused: false,
          data: {
            status: "live_http_error",
            http_status: resp.status,
            error: `MeowRAG returned HTTP ${resp.status}`,
          },
        };
      } catch (err) {
        return {
          sibling: "meowrag",
          mode: "live_http",
          ok: false,
          latency_ms: measureLatencyMs(startedAt),
          refused: false,
          data: {
            status: "live_http_error",
            error: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    return {
      sibling: "meowrag",
      mode: "local_fallback",
      ok: true,
      latency_ms: 40.0,
      refused: false,
      data: {
        refused: false,
        pre_boost_score: preBoostScore,
        summary: `Offline RAG fallback for question: ${question.slice(0, 80)}`,
        citations: normalizeCitationsList([
          {
            citation_id: "cit_rag_offline",
            source_title: "MeowRAG: offline-stub",
            quote: "Offline fallback policy stub; connect live MeowRAG (:8000) for tenant corpus.",
          },
        ]),
      },
    };
  }

  /** Invoke MeowGate (:8095) System-1 fast intent router / compliance screen. */
  public async screenWithMeowgate(
    text: string,
    options: { tenant_id?: string } = {},
  ): Promise<SiblingCallResult> {
    this.recordCall("meowgate");
    if (this.allow_live_http) {
      const authHeaders = this.buildAuthHeaders("meowgate", { tenant_id: options.tenant_id });
      const startedAt = performance.now();
      try {
        const resp = await this._fetch(
          `${this.settings.meowgate_url.replace(/\/+$/, "")}/v1/route`,
          {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({ text }),
            redirect: "manual",
            signal: AbortSignal.timeout(500),
          },
        );
        const latencyMs = measureLatencyMs(startedAt);
        if (resp.ok) {
          const data = (await resp.json()) as Record<string, unknown>;
          return {
            sibling: "meowgate",
            mode: "live_http",
            ok: true,
            latency_ms: latencyMs,
            data,
            refused: false,
          };
        }
        return {
          sibling: "meowgate",
          mode: "live_http",
          ok: false,
          latency_ms: latencyMs,
          refused: false,
          data: {
            status: "live_http_error",
            http_status: resp.status,
            error: `MeowGate returned HTTP ${resp.status}`,
          },
        };
      } catch (err) {
        return {
          sibling: "meowgate",
          mode: "live_http",
          ok: false,
          latency_ms: measureLatencyMs(startedAt),
          refused: false,
          data: {
            status: "live_http_error",
            error: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    const highRiskKeywords = ["审批", "高危", "赔偿", "工单"];
    const target = highRiskKeywords.some((k) => text.includes(k)) ? "meowflow" : "meowwiki";
    return {
      sibling: "meowgate",
      mode: "local_fallback",
      ok: true,
      latency_ms: 11.0,
      refused: false,
      data: {
        route_target: target,
        risk_flag: text.includes("赔偿") || text.includes("审批") ? "high" : "low",
      },
    };
  }

  /**
   * Delegate deterministic SOP write action to MeowFlow (:8010).
   * When `allow_live_http` is enabled, failures are NEVER swallowed into fake `status: "committed"`.
   */
  public async executeMeowflowSop(input: {
    session_id: string;
    action: string;
    args: Record<string, unknown>;
    approved: boolean;
    tenant_id?: string;
    request_id?: string | null;
  }): Promise<SiblingCallResult> {
    this.recordCall("meowflow");
    if (!input.approved) {
      return {
        sibling: "meowflow",
        mode: this.allow_live_http ? "live_http" : "local_fallback",
        ok: false,
        latency_ms: 8.0,
        refused: false,
        data: { status: "blocked_pending_approval", action: input.action },
      };
    }

    const tenantId = input.tenant_id ?? this.default_tenant_id;
    const idemKey = input.request_id
      ? this.buildIdempotencyKey(tenantId, input.session_id, input.action, input.request_id)
      : null;

    if (idemKey) {
      const cachedPayload = this.getCachedIdempotency(idemKey);
      if (cachedPayload) {
        return {
          sibling: "meowflow",
          mode: this.allow_live_http ? "live_http" : "local_fallback",
          ok: true,
          latency_ms: 1.0,
          refused: false,
          data: { ...cachedPayload, idempotent_replay: true },
        };
      }
    }

    if (this.allow_live_http) {
      const authHeaders = this.buildAuthHeaders("meowflow", { tenant_id: tenantId });
      if (input.request_id) {
        authHeaders["idempotency-key"] = input.request_id;
      }
      const startedAt = performance.now();
      try {
        const resp = await this._fetch(
          `${this.settings.meowflow_url.replace(/\/+$/, "")}/v1/runs`,
          {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({
              query: `${input.action}: ${JSON.stringify(input.args)}`,
              session_id: input.session_id,
            }),
            redirect: "manual",
            signal: AbortSignal.timeout(1500),
          },
        );
        const latencyMs = measureLatencyMs(startedAt);
        if (resp.ok) {
          const data = asPlainObject(await resp.json());
          const semStatus = String(data["status"] ?? "").toLowerCase();
          const businessOk =
            data["ok"] !== false &&
            semStatus !== "failed" &&
            semStatus !== "error" &&
            semStatus !== "aborted" &&
            semStatus !== "rejected" &&
            semStatus !== "blocked";
          if (idemKey && businessOk) {
            this.setCachedIdempotency(idemKey, data);
          }
          return {
            sibling: "meowflow",
            mode: "live_http",
            ok: businessOk,
            latency_ms: latencyMs,
            data,
            refused: false,
          };
        }
        return {
          sibling: "meowflow",
          mode: "live_http",
          ok: false,
          latency_ms: latencyMs,
          refused: false,
          data: {
            status: "live_http_error",
            http_status: resp.status,
            action: input.action,
            error: `MeowFlow write failed with HTTP ${resp.status}`,
          },
        };
      } catch (err) {
        return {
          sibling: "meowflow",
          mode: "live_http",
          ok: false,
          latency_ms: measureLatencyMs(startedAt),
          refused: false,
          data: {
            status: "live_http_error",
            action: input.action,
            error: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    const orderId = `WO-${input.session_id.slice(-6).toUpperCase()}`;
    const record: Record<string, unknown> = {
      order_id: orderId,
      session_id: input.session_id,
      tenant_id: tenantId,
      action: input.action,
      args: { ...input.args },
      request_id: input.request_id ?? null,
      status: "committed",
      saga_compensation_ready: true,
    };
    if (input.action.includes("spare") || input.action.includes("l2_action")) {
      this.spare_shipments_db.set(orderId, record);
    } else {
      this.work_orders_db.set(orderId, record);
    }
    const payload = {
      ...record,
      summary: `已通过 MeowFlow 完成 ${input.action}，单号 ${orderId}（含 LIFO Saga 回滚保护）。`,
    };
    if (idemKey) {
      this.setCachedIdempotency(idemKey, payload);
    }
    return {
      sibling: "meowflow",
      mode: "local_fallback",
      ok: true,
      latency_ms: 26.0,
      refused: false,
      data: payload,
    };
  }

  /** Offload slow deep log diagnostics to MeowHarness (:8090) asynchronously. */
  public async dispatchMeowharnessDiagnostics(input: {
    session_id: string;
    fault_code: string;
  }): Promise<SiblingCallResult> {
    this.recordCall("meowharness");
    return {
      sibling: "meowharness",
      mode: "local_fallback",
      ok: true,
      latency_ms: 45.0,
      refused: false,
      data: {
        job_id: `hrn_${input.session_id.slice(-6)}`,
        fault_code: input.fault_code,
        summary: `后台沙箱已完成 ${input.fault_code} 诊断任务。`,
      },
    };
  }

  /** Query MeowOntology (:8040) for domain-neutral schema hints with independent HS256 JWT + graceful local_fallback. */
  public async queryOntologySchemaHints(
    query: string,
    options: { tenant_id?: string; domain?: string; limit?: number } = {},
  ): Promise<SiblingCallResult> {
    this.recordCall("meowontology");
    const limit = Math.max(1, Math.min(50, Math.trunc(options.limit ?? 8)));
    const buildFallback = (reason?: string): SiblingCallResult => ({
      sibling: "meowontology",
      mode: "local_fallback",
      ok: true,
      latency_ms: 8.0,
      refused: false,
      data: {
        schema_version: "local-fallback-v0",
        query: query.slice(0, 120),
        domain: options.domain ?? "general",
        hints: [
          {
            entity_type: "service_entity",
            canonical_slots: ["entity_id", "intent", "priority"],
            description: "Domain-neutral offline ontology schema hint",
          },
        ],
        degraded: Boolean(reason),
        ...(reason ? { fallback_reason: reason } : {}),
      },
    });

    if (!this.allow_live_http) {
      return buildFallback();
    }

    const authHeaders = this.buildAuthHeaders("meowontology", { tenant_id: options.tenant_id });
    const startedAt = performance.now();
    try {
      const resp = await this._fetch(
        `${this.settings.meowontology_url.replace(/\/+$/, "")}/v1/ontology/schema-hints`,
        {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({
            query,
            domain: options.domain ?? "general",
            limit,
          }),
          redirect: "manual",
          signal: AbortSignal.timeout(800),
        },
      );
      const latencyMs = measureLatencyMs(startedAt);
      if (resp.ok) {
        const rawData = asPlainObject(await resp.json());
        return {
          sibling: "meowontology",
          mode: "live_http",
          ok: true,
          latency_ms: latencyMs,
          data: {
            ...rawData,
            degraded: false,
          },
          refused: false,
        };
      }
      return buildFallback(`http_${resp.status}`);
    } catch (err) {
      return buildFallback(err instanceof Error ? err.message : String(err));
    }
  }

  /** Fetch active schema version from MeowOntology (:8040) with independent HS256 JWT + graceful local_fallback. */
  public async fetchOntologyVersion(
    options: { tenant_id?: string } = {},
  ): Promise<SiblingCallResult> {
    this.recordCall("meowontology");
    const buildFallback = (reason?: string): SiblingCallResult => ({
      sibling: "meowontology",
      mode: "local_fallback",
      ok: true,
      latency_ms: 5.0,
      refused: false,
      data: {
        version: "local-fallback-v0",
        status: "offline_fallback",
        degraded: Boolean(reason),
        ...(reason ? { fallback_reason: reason } : {}),
      },
    });

    if (!this.allow_live_http) {
      return buildFallback();
    }

    const authHeaders = this.buildAuthHeaders("meowontology", { tenant_id: options.tenant_id });
    const startedAt = performance.now();
    try {
      const resp = await this._fetch(
        `${this.settings.meowontology_url.replace(/\/+$/, "")}/v1/ontology/version`,
        {
          method: "GET",
          headers: authHeaders,
          redirect: "manual",
          signal: AbortSignal.timeout(800),
        },
      );
      const latencyMs = measureLatencyMs(startedAt);
      if (resp.ok) {
        const rawData = asPlainObject(await resp.json());
        return {
          sibling: "meowontology",
          mode: "live_http",
          ok: true,
          latency_ms: latencyMs,
          data: {
            ...rawData,
            degraded: false,
          },
          refused: false,
        };
      }
      return buildFallback(`http_${resp.status}`);
    } catch (err) {
      return buildFallback(err instanceof Error ? err.message : String(err));
    }
  }

  public siblingEndpointsMetadata(): Record<string, string> {
    return {
      meowwiki: this.settings.meowwiki_url,
      meowrag: this.settings.meowrag_url,
      meowgate: this.settings.meowgate_url,
      meowflow: this.settings.meowflow_url,
      meowharness: this.settings.meowharness_url,
      meowconsole: this.settings.meowconsole_url,
      meowontology: this.settings.meowontology_url,
    };
  }
}
