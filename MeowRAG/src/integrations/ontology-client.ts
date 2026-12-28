/**
 * Phase 8D: Loose-Coupled Remote MeowOntology Client (`RemoteOntologyClient`).
 *
 * Strictly zero shared DB tables, zero in-process `@meowai/ontology` imports, zero Token Passthrough:
 * - Calls standalone sibling service `MeowOntology` (`:8050`) over HTTP REST or injectable async
 *   backends, minting short-lived tenant/ACL-scoped HS256 JWTs per request.
 * - Implements BOTH `OntologyClientProtocol` (traverse, evaluateRules, validateAction,
 *   getSqlSchemaHints) AND `GraphOrTreeRetrieverProtocol` (so it plugs into federated retrieval).
 * - Enforces WeKnora `pre_boost_score` invariant + graceful circuit-breaker degradation.
 */

import { performance } from "node:perf_hooks";

import type { RequestContext } from "../domain/context.js";
import {
  createChunk,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../domain/models.js";
import type {
  GraphOrTreeRetrieverProtocol,
  OntologyClientProtocol,
} from "../domain/protocols.js";
import { issueDevJwt } from "../transports/auth.js";

export type RemoteOntologyCallFn = (
  ctx: RequestContext,
  endpoint: string,
  payload: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export class RemoteOntologyClient implements OntologyClientProtocol, GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  public degraded_calls = 0;

  private readonly baseUrl: string | null;
  private readonly ontologyJwtSecret: string | null;
  private readonly ontologyAudience: string;
  private readonly callFn: RemoteOntologyCallFn | null;
  private readonly boost: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly circuitFailureThreshold: number;
  private readonly circuitRecoveryMs: number;
  private consecutiveFailures = 0;
  private circuitOpenUntil = 0.0;

  public constructor(
    options: {
      ontologyBaseUrl?: string | null;
      ontologyJwtSecret?: string | null;
      ontologyAudience?: string;
      callFn?: RemoteOntologyCallFn | null;
      engineName?: string;
      boostMultiplier?: number;
      timeoutSeconds?: number;
      circuitFailureThreshold?: number;
      circuitRecoverySeconds?: number;
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    this.baseUrl = options.ontologyBaseUrl ? options.ontologyBaseUrl.replace(/\/+$/, "") : null;
    this.ontologyJwtSecret =
      options.ontologyJwtSecret !== undefined
        ? options.ontologyJwtSecret?.trim() || null
        : process.env["MEOWONTOLOGY_JWT_SECRET"]?.trim() ||
          process.env["MEOW_HMAC_SECRET"]?.trim() ||
          null;
    this.ontologyAudience = options.ontologyAudience ?? "https://meowontology.local/api";
    this.callFn = options.callFn ?? null;
    this.engine_name = options.engineName ?? "remote_meowontology";
    this.boost = options.boostMultiplier ?? 1.1;
    this.timeoutMs = Math.max(100, (options.timeoutSeconds ?? 5.0) * 1000);
    this.circuitFailureThreshold = Math.max(1, Math.trunc(options.circuitFailureThreshold ?? 3));
    this.circuitRecoveryMs = Math.max(100, (options.circuitRecoverySeconds ?? 30.0) * 1000);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public get circuitOpen(): boolean {
    return performance.now() < this.circuitOpenUntil;
  }

  private buildAuthHeaders(ctx: RequestContext): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.ontologyJwtSecret) {
      const tok = issueDevJwt({
        tenantId: ctx.tenant_id,
        userId: ctx.user_id,
        aclRoles: [...ctx.acl_roles].sort(),
        audience: this.ontologyAudience,
        secret: this.ontologyJwtSecret,
        ttlSeconds: 60,
      });
      headers["Authorization"] = `Bearer ${tok}`;
    }
    return headers;
  }

  private recordFailure(): void {
    this.degraded_calls += 1;
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.circuitFailureThreshold) {
      this.circuitOpenUntil = performance.now() + this.circuitRecoveryMs;
    }
  }

  private recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.circuitOpenUntil = 0.0;
  }

  private async requestJson(
    ctx: RequestContext,
    method: "GET" | "POST",
    path: string,
    payload?: Record<string, unknown> | null,
  ): Promise<Record<string, unknown>> {
    if (this.circuitOpen) {
      this.degraded_calls += 1;
      throw new Error("MeowOntology circuit breaker open.");
    }
    if (this.callFn) {
      try {
        const res = await this.callFn(ctx, path, payload ?? {});
        this.recordSuccess();
        return res;
      } catch (err) {
        this.recordFailure();
        throw err;
      }
    }
    if (!this.baseUrl) {
      return {};
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      let targetUrl = `${this.baseUrl}${path}`;
      if (method === "GET" && payload && Object.keys(payload).length > 0) {
        const qs = new URLSearchParams();
        for (const [k, v] of Object.entries(payload)) {
          if (v !== undefined && v !== null) {
            qs.set(k, String(v));
          }
        }
        const sep = targetUrl.includes("?") ? "&" : "?";
        targetUrl = `${targetUrl}${sep}${qs.toString()}`;
      }
      const resp = await this.fetchImpl(targetUrl, {
        method,
        headers: this.buildAuthHeaders(ctx),
        body: method === "POST" ? JSON.stringify(payload ?? {}) : undefined,
        redirect: "manual",
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status} from MeowOntology ${path}`);
      }
      const data = (await resp.json()) as Record<string, unknown>;
      this.recordSuccess();
      return data;
    } catch (err) {
      this.recordFailure();
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  public async indexDocument(
    _ctx: RequestContext,
    _doc: Document,
    _chunks: readonly Chunk[],
  ): Promise<void> {
    // Ontology objects are managed by MeowOntology (:8050); RAG is a read/query consumer.
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 6;
    if (!this.callFn && !this.baseUrl) return [];
    let data: Record<string, unknown>;
    try {
      data = await this.requestJson(ctx, "POST", "/v1/ontology/search", {
        query,
        top_k: topK,
        for_llm: true,
      });
    } catch {
      return [];
    }
    const rawHits = Array.isArray(data["hits"]) ? (data["hits"] as Array<Record<string, unknown>>) : [];
    const results: RetrievedEvidence[] = [];
    for (const hit of rawHits.slice(0, topK)) {
      const objId = String(hit["object_id"] ?? "");
      const summary = String(hit["summary"] ?? "");
      if (!objId || !summary) continue;
      const preBoost = Math.max(0, Math.min(1, Number(hit["score"] ?? 0.5)));
      const boosted = Math.min(1, Number((preBoost * this.boost).toFixed(6)));
      const ch = createChunk({
        chunk_id: `ontology::${objId}`,
        doc_id: `ontology://${String(hit["type_name"] ?? "Object")}/${objId}`,
        tenant_id: ctx.tenant_id,
        title: String(hit["display_name"] ?? objId),
        section_path: `MeowOntology › ${String(hit["type_name"] ?? "Object")}`,
        content: summary,
        start_line: 1,
        end_line: 1,
        acl_roles: ctx.acl_roles,
        metadata: {
          category: "ontology",
          pre_boost_score: Number(preBoost.toFixed(6)),
          boost_multiplier: this.boost,
          object_id: objId,
          type_name: hit["type_name"],
          available_actions: hit["available_actions"] ?? [],
          triggered_rules: hit["triggered_rules"] ?? [],
        },
      });
      results.push(
        createRetrievedEvidence({
          chunk: ch,
          score: boosted,
          source_engine: this.engine_name,
        }),
      );
    }
    return results;
  }

  public async searchObjects(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    try {
      const data = await this.requestJson(ctx, "POST", "/v1/ontology/search", {
        query,
        top_k: options.topK ?? 6,
        for_llm: true,
      });
      return Array.isArray(data["hits"]) ? (data["hits"] as Array<Record<string, unknown>>) : [];
    } catch {
      return [];
    }
  }

  public async traverse(
    ctx: RequestContext,
    startObjectId: string,
    options: { maxHops?: number; linkNames?: readonly string[] | null } = {},
  ): Promise<Record<string, unknown>> {
    try {
      return await this.requestJson(ctx, "POST", "/v1/ontology/traverse", {
        start_object_id: startObjectId,
        max_hops: options.maxHops ?? 2,
        link_names: options.linkNames ? [...options.linkNames] : null,
      });
    } catch {
      return { start_object_id: startObjectId, visited_objects: [], traversed_links: [] };
    }
  }

  public async evaluateRules(
    ctx: RequestContext,
    objectId: string,
  ): Promise<Array<Record<string, unknown>>> {
    try {
      const data = await this.requestJson(
        ctx,
        "GET",
        `/v1/ontology/evaluate/${encodeURIComponent(objectId)}`,
      );
      return Array.isArray(data["results"])
        ? (data["results"] as Array<Record<string, unknown>>)
        : [];
    } catch {
      return [];
    }
  }

  public async validateAction(
    ctx: RequestContext,
    input: {
      actionName: string;
      targetObjectId: string;
      params?: Record<string, unknown> | null;
    },
  ): Promise<Record<string, unknown>> {
    try {
      return await this.requestJson(ctx, "POST", "/v1/ontology/actions/validate", {
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        params: input.params ?? {},
      });
    } catch (err) {
      return {
        allowed: false,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        requires_hitl_approval: true,
        reason: `Ontology service unavailable (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  public async getSqlSchemaHints(ctx: RequestContext): Promise<Record<string, unknown>> {
    try {
      return await this.requestJson(ctx, "GET", "/v1/ontology/schema-hints", {
        for_llm: true,
      });
    } catch {
      return { tables: [], er_links: [], formulas: [], glossary_aliases: {}, ontology_version: null };
    }
  }

  public async fetchOntologyVersion(ctx: RequestContext): Promise<string | null> {
    if (!this.callFn && !this.baseUrl) {
      return null;
    }
    try {
      const data = await this.requestJson(ctx, "GET", "/v1/ontology/version");
      const raw = data["ontology_version"] ?? data["version"];
      if (typeof raw === "string" && raw.trim()) {
        return raw.trim();
      }
    } catch {
      // Fallback to schema-hints if /v1/ontology/version is not exposed
    }
    try {
      const hints = await this.getSqlSchemaHints(ctx);
      const raw = hints["ontology_version"] ?? hints["version"];
      if (typeof raw === "string" && raw.trim()) {
        return raw.trim();
      }
    } catch {
      // Ignore fallback error
    }
    return null;
  }
}
