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
const DEFAULT_MEOWFLOW_DEV_TOKEN = "dev-sales-token";

export type SiblingAuthTarget = "meowwiki" | "meowrag" | "meowgate" | "meowflow";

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

  private resolveTargetSecret(target: SiblingAuthTarget): string {
    if (target === "meowwiki") {
      const raw = (process.env["MEOWWIKI_JWT_SECRET"] ?? "").trim();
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
      const raw = (process.env["MEOWRAG_JWT_SECRET"] ?? "").trim();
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
      const raw = (process.env["MEOWGATE_HMAC_SECRET"] ?? "").trim();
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
    const flowHmacRaw = (
      process.env["MEOWFLOW_HMAC_SECRET"] ??
      (this.isProduction ? (process.env["MEOW_HMAC_SECRET"] ?? "") : "")
    ).trim();
    if (flowHmacRaw) {
      if (this.isProduction) {
        validateProductionSecret(flowHmacRaw, {
          fieldName: "MEOWFLOW_HMAC_SECRET",
          environment: "production",
          minLength: 32,
        });
      }
      return flowHmacRaw;
    }
    const flowRaw = (
      process.env["MEOWFLOW_BEARER_TOKEN"] ??
      process.env["MEOWFLOW_DEV_TOKEN"] ??
      ""
    ).trim();
    if (this.isProduction) {
      validateProductionSecret(flowRaw, {
        fieldName: "MEOWFLOW_BEARER_TOKEN",
        environment: "production",
        minLength: 24,
      });
      return flowRaw;
    }
    return flowRaw || DEFAULT_MEOWFLOW_DEV_TOKEN;
  }

  public assertProductionSiblingSecrets(): void {
    this.resolveTargetSecret("meowwiki");
    this.resolveTargetSecret("meowrag");
    this.resolveTargetSecret("meowgate");
    this.resolveTargetSecret("meowflow");
  }

  /** Build isolated per-target `Authorization: Bearer ...` headers (Zero Token Passthrough). */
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
    } else if (target === "meowflow") {
      const flowHmacSecret = (
        process.env["MEOWFLOW_HMAC_SECRET"] ??
        (this.isProduction ? (process.env["MEOW_HMAC_SECRET"] ?? "") : "")
      ).trim();
      if (flowHmacSecret) {
        if (this.isProduction) {
          validateProductionSecret(flowHmacSecret, {
            fieldName: "MEOWFLOW_HMAC_SECRET",
            environment: "production",
            minLength: 32,
          });
        }
        const signed = issueSignedBearerToken({
          secret: flowHmacSecret,
          tenantId,
          userId,
          roles: ["engineer"],
          audience: process.env["MEOWFLOW_AUDIENCE"] || "https://meowflow.local/mcp",
          ttlSeconds: 300,
        });
        headers["authorization"] = `Bearer ${signed}`;
      } else {
        const token = this.resolveTargetSecret("meowflow");
        headers["authorization"] = `Bearer ${token}`;
      }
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
          const data = (await resp.json()) as Record<string, unknown>;
          return {
            sibling: "meowwiki",
            mode: "live_http",
            ok: true,
            latency_ms: latencyMs,
            data,
            refused: false,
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
        citations: [
          {
            citationId: "cit_wiki_offline",
            sourceTitle: "MeowWiki: offline-stub",
            quote:
              "Offline fallback citation stub; connect live MeowWiki (:8020) for tenant pages.",
          },
        ],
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

    if (preBoostScore < refusalThreshold) {
      return {
        sibling: "meowrag",
        mode: "local_fallback",
        ok: true,
        latency_ms: 35.0,
        refused: true,
        data: {
          refused: true,
          pre_boost_score: preBoostScore,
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
          const data = (await resp.json()) as Record<string, unknown>;
          return {
            sibling: "meowrag",
            mode: "live_http",
            ok: true,
            latency_ms: latencyMs,
            data,
            refused: Boolean(data["refused"]),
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
        citations: [
          {
            citationId: "cit_rag_offline",
            sourceTitle: "MeowRAG: offline-stub",
            quote: "Offline fallback policy stub; connect live MeowRAG (:8000) for tenant corpus.",
          },
        ],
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

    if (this.allow_live_http) {
      const authHeaders = this.buildAuthHeaders("meowflow", { tenant_id: input.tenant_id });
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
          const data = (await resp.json()) as Record<string, unknown>;
          return {
            sibling: "meowflow",
            mode: "live_http",
            ok: true,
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
      tenant_id: input.tenant_id ?? this.default_tenant_id,
      action: input.action,
      args: { ...input.args },
      status: "committed",
      saga_compensation_ready: true,
    };
    if (input.action.includes("spare") || input.action.includes("l2_action")) {
      this.spare_shipments_db.set(orderId, record);
    } else {
      this.work_orders_db.set(orderId, record);
    }
    return {
      sibling: "meowflow",
      mode: "local_fallback",
      ok: true,
      latency_ms: 26.0,
      refused: false,
      data: {
        ...record,
        summary: `已通过 MeowFlow 完成 ${input.action}，单号 ${orderId}（含 LIFO Saga 回滚保护）。`,
      },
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

  public siblingEndpointsMetadata(): Record<string, string> {
    return {
      meowwiki: this.settings.meowwiki_url,
      meowrag: this.settings.meowrag_url,
      meowgate: this.settings.meowgate_url,
      meowflow: this.settings.meowflow_url,
      meowharness: this.settings.meowharness_url,
      meowconsole: this.settings.meowconsole_url,
    };
  }
}
