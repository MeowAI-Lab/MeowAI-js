/**
 * Phase C3: Standard External Knowledge API Federated Client (`POST /retrieval`).
 *
 * Zero-migration federated retrieval over existing enterprise ES / Milvus / Dify / Cloud KBs:
 * - Implements `GraphOrTreeRetrieverProtocol` so multiple external KBs run concurrently in
 *   `AgenticRAGHarness` and merge cleanly into `SixStepRerankPipeline`.
 * - Enforces DNS-Pinning SSRF check, independent service API Key (zero Token Passthrough),
 *   circuit-breaker degradation, and finite `pre_boost_score` preservation.
 */

import crypto from "node:crypto";

import type { RequestContext } from "../domain/context.js";
import {
  TaintLevel,
  createChunk,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../domain/models.js";
import type { GraphOrTreeRetrieverProtocol } from "../domain/protocols.js";
import { validateIngestionUrlSsrfAsync } from "../ingestion/security.js";
import { evaluateFilterAst, type FilterGroup } from "../retrieval/query-intelligence.js";
import { detectPromptInjection, stripInvisibleControls } from "../security/injection.js";

const RESERVED_EXTERNAL_META_KEYS: ReadonlySet<string> = new Set([
  "source_url",
  "compressed_content",
  "images",
  "recency_exempt",
  "pre_boost_score",
  "token_embeddings",
  "taint_level",
  "acl_roles",
  "tenant_id",
  "external_knowledge_id",
  "__proto__",
  "constructor",
  "prototype",
]);

export type ExternalKbFetchFn = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal },
) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

export class ExternalKnowledgeAPIClient implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  public readonly channel_weight: number;
  public degradedCalls = 0;

  private readonly baseUrl: string;
  private readonly knowledgeId: string;
  private readonly apiKey: string | null;
  private readonly endpointPath: string;
  private readonly scoreThreshold: number;
  private readonly timeoutMs: number;
  private readonly allowPrivateEndpoint: boolean;
  private readonly fetchImpl: ExternalKbFetchFn | null;

  private consecutiveFailures = 0;
  private circuitOpenUntilMs = 0;
  private readonly circuitFailureThreshold = 3;
  private readonly circuitRecoveryMs = 30_000;

  public constructor(options: {
    baseUrl: string;
    knowledgeId: string;
    apiKey?: string | null;
    endpointPath?: string;
    engineName?: string;
    scoreThreshold?: number;
    channelWeight?: number;
    timeoutSeconds?: number;
    allowPrivateEndpoint?: boolean;
    fetchImpl?: ExternalKbFetchFn | null;
  }) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.knowledgeId = options.knowledgeId;
    this.apiKey = options.apiKey ?? null;
    const ep = options.endpointPath ?? "/retrieval";
    this.endpointPath = `/${ep.replace(/^\/+/, "")}`;
    this.engine_name = options.engineName ?? `external_kb:${options.knowledgeId}`;
    this.scoreThreshold = options.scoreThreshold ?? 0.0;
    this.channel_weight = options.channelWeight ?? 0.7;
    this.timeoutMs = Math.max(500, Math.round((options.timeoutSeconds ?? 5.0) * 1000));
    this.allowPrivateEndpoint = options.allowPrivateEndpoint ?? false;
    this.fetchImpl = options.fetchImpl ?? null;
  }

  public async indexDocument(
    _ctx: RequestContext,
    _doc: Document,
    _chunks: readonly Chunk[],
  ): Promise<void> {
    // Zero-migration read-only federation: external KB owns its own indexing lifecycle
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const category = options.category ?? null;
    const activeFilter =
      options.metadataFilter &&
      typeof options.metadataFilter === "object" &&
      "predicates" in options.metadataFilter
        ? (options.metadataFilter as FilterGroup)
        : null;

    if (Date.now() < this.circuitOpenUntilMs) {
      this.degradedCalls += 1;
      return [];
    }

    const targetUrl = `${this.baseUrl}${this.endpointPath}`;
    if (!this.allowPrivateEndpoint && !this.fetchImpl) {
      await validateIngestionUrlSsrfAsync(targetUrl);
    }

    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Meow-Tenant-Id": ctx.tenant_id,
      "X-Meow-Acl-Roles": [...ctx.acl_roles].sort().join(","),
    };
    if (this.apiKey) {
      headers["Authorization"] = `Bearer ${this.apiKey}`;
    }

    const payloadObj: Record<string, unknown> = {
      knowledge_id: this.knowledgeId,
      query,
      retrieval_setting: {
        top_k: Math.max(1, Math.trunc(options.topK ?? 6)),
        score_threshold: this.scoreThreshold,
      },
    };
    const conditions: Array<Record<string, unknown>> = [];
    if (category !== null) {
      conditions.push({ name: "category", comparison_operator: "is", value: category });
    }
    if (activeFilter !== null) {
      for (const pred of activeFilter.predicates) {
        conditions.push({
          name: pred.field,
          comparison_operator: pred.op,
          value: pred.value,
        });
      }
    }
    if (conditions.length > 0) {
      payloadObj["metadata_condition"] = {
        logical_operator: activeFilter === null || activeFilter.logic === "AND" ? "and" : "or",
        conditions,
      };
    }
    const body = JSON.stringify(payloadObj);

    let data: unknown;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const resp = this.fetchImpl
        ? await this.fetchImpl(targetUrl, { method: "POST", headers, body, signal: ctrl.signal })
        : await fetch(targetUrl, {
            method: "POST",
            headers,
            body,
            redirect: "manual",
            signal: ctrl.signal,
          });
      if (!resp.ok) {
        throw new Error(`External KB HTTP ${resp.status}`);
      }
      data = await resp.json();
      this.consecutiveFailures = 0;
      this.circuitOpenUntilMs = 0;
    } catch {
      this.degradedCalls += 1;
      this.consecutiveFailures += 1;
      if (this.consecutiveFailures >= this.circuitFailureThreshold) {
        this.circuitOpenUntilMs = Date.now() + this.circuitRecoveryMs;
      }
      return [];
    } finally {
      clearTimeout(timer);
    }

    const records =
      data && typeof data === "object" && Array.isArray((data as { records?: unknown }).records)
        ? (data as { records: unknown[] }).records
        : [];

    const out: RetrievedEvidence[] = [];
    for (let i = 0; i < records.length; i += 1) {
      const rec = records[i];
      if (!rec || typeof rec !== "object") continue;
      const r = rec as Record<string, unknown>;
      const content = stripInvisibleControls(String(r["content"] ?? "")).trim();
      if (!content) continue;
      const rawNum = Number(r["score"] ?? 0);
      const rawScore = Number.isFinite(rawNum) ? Math.max(0, Math.min(1, rawNum)) : 0;
      if (rawScore < this.scoreThreshold) continue;

      const idx = i + 1;
      const title = stripInvisibleControls(String(r["title"] ?? `${this.knowledgeId}#${idx}`)).trim();
      const metaVal = r["metadata"];
      const rawMeta: Record<string, unknown> =
        metaVal && typeof metaVal === "object" && !Array.isArray(metaVal)
          ? (metaVal as Record<string, unknown>)
          : {};

      // Enforce remote tenant_id match when present (fail-closed)
      if (Object.hasOwn(rawMeta, "tenant_id") && rawMeta["tenant_id"] != null) {
        const remoteTenant = String(rawMeta["tenant_id"]).trim();
        if (remoteTenant !== ctx.tenant_id) {
          continue;
        }
      }

      let recAcl: ReadonlySet<string> = ctx.acl_roles;
      if (Object.hasOwn(rawMeta, "acl_roles") && rawMeta["acl_roles"] !== undefined && rawMeta["acl_roles"] !== null) {
        const rawAcl = rawMeta["acl_roles"];
        if (!Array.isArray(rawAcl)) {
          continue;
        }
        const parsedAcl = new Set(rawAcl.map((x) => String(x).trim()).filter(Boolean));
        // Fail-Closed: explicit empty acl_roles denies non-admin access
        if (parsedAcl.size === 0) {
          if (!ctx.acl_roles.has("admin")) {
            continue;
          }
        } else if (!ctx.canAccessRoles(parsedAcl)) {
          continue;
        } else {
          recAcl = parsedAcl;
        }
      }
      if (
        category !== null &&
        Object.hasOwn(rawMeta, "category") &&
        String(rawMeta["category"] ?? "") !== category
      ) {
        continue;
      }

      const docId = String(
        rawMeta["doc_id"] ?? rawMeta["path"] ?? `ext::${this.knowledgeId}::${idx}`,
      );
      const digest = crypto
        .createHash("sha256")
        .update(`${docId}:${content}`, "utf8")
        .digest("hex")
        .slice(0, 10);
      const chunkId = String(rawMeta["chunk_id"] ?? `ext::${this.knowledgeId}::${digest}`);
      const pageRaw = rawMeta["page_no"];
      const pageNo =
        typeof pageRaw === "number" && Number.isInteger(pageRaw) && pageRaw >= 1 ? pageRaw : null;

      // Whitelist-copy safe scalar metadata only; NEVER spread untrusted rawMeta or overwrite reserved keys
      const safeMeta: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rawMeta)) {
        if (RESERVED_EXTERNAL_META_KEYS.has(k.toLowerCase())) continue;
        if (
          typeof v === "string" ||
          typeof v === "number" ||
          typeof v === "boolean" ||
          v === null
        ) {
          safeMeta[k] = typeof v === "string" ? stripInvisibleControls(v) : v;
        }
      }
      const injectionHit = detectPromptInjection(content);
      if (injectionHit !== null) {
        safeMeta["prompt_injection_flagged"] = true;
      }

      const ch = createChunk({
        chunk_id: chunkId,
        doc_id: docId,
        tenant_id: ctx.tenant_id,
        title,
        section_path: `ExternalKB › ${this.knowledgeId} › ${title}`,
        content,
        start_line: 1,
        end_line: Math.max(1, content.split(/\r?\n/).length),
        page_no: pageNo,
        acl_roles: recAcl,
        taint_level: TaintLevel.UNTRUSTED,
        metadata: {
          ...safeMeta,
          pre_boost_score: Number(rawScore.toFixed(6)),
          external_knowledge_id: this.knowledgeId,
        },
      });
      const ev = createRetrievedEvidence({
        chunk: ch,
        score: Number(rawScore.toFixed(6)),
        source_engine: this.engine_name,
      });
      if (activeFilter !== null && !evaluateFilterAst(ev, activeFilter)) {
        continue;
      }
      out.push(ev);
    }
    return out;
  }
}
