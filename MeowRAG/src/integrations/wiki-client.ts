/**
 * Loose-coupled Remote MeowWiki Client (`RemoteWikiHotBrainClient`) for MeowRAG.
 *
 * Zero shared DB tables, zero in-process `@meowai/wiki` imports, zero Token Passthrough:
 * - Calls external `MeowWiki` (`:8020`) over HTTP REST or injectable async backend.
 * - Enforces WeKnora `pre_boost_score` invariant: refusal floor gates MUST compare
 *   against `pre_boost_score`, NEVER the boosted score!
 * - Graceful circuit-breaker degradation: if MeowWiki is unreachable, core RAG keeps running.
 */

import { performance } from "node:perf_hooks";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import {
  createChunk,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type RetrievedEvidence,
} from "../domain/models.js";
import type { GraphOrTreeRetrieverProtocol } from "../domain/protocols.js";
import { issueDevJwt } from "../transports/auth.js";

export type RemoteWikiSearchFn = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<Array<Record<string, unknown>>>;

export type RemoteWikiProposeFn = (
  ctx: RequestContext,
  payload: Record<string, unknown>,
) => Promise<Record<string, unknown>>;

export type FetchLike = typeof fetch;

export class RemoteWikiHotBrainClient implements GraphOrTreeRetrieverProtocol {
  public readonly engine_name: string;
  public degraded_calls = 0;

  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly wikiJwtSecret: string | null;
  private readonly wikiAudience: string;
  private readonly allowStaticSingleTenantToken: boolean;
  private readonly pinnedTenantId: string | null;
  private readonly searchFn: RemoteWikiSearchFn | null;
  private readonly proposeFn: RemoteWikiProposeFn | null;
  private readonly boost: number;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private readonly circuitFailureThreshold: number;
  private readonly circuitRecoveryMs: number;
  private consecutiveFailures = 0;
  private circuitOpenUntil = 0.0;

  public constructor(
    options: {
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      wikiJwtSecret?: string | null;
      wikiAudience?: string;
      allowStaticSingleTenantToken?: boolean;
      pinnedTenantId?: string | null;
      searchFn?: RemoteWikiSearchFn | null;
      proposeFn?: RemoteWikiProposeFn | null;
      engineName?: string;
      boostMultiplier?: number;
      timeoutSeconds?: number;
      circuitFailureThreshold?: number;
      circuitRecoverySeconds?: number;
      fetchImpl?: FetchLike;
    } = {},
  ) {
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.wikiJwtSecret =
      options.wikiJwtSecret !== undefined
        ? options.wikiJwtSecret?.trim() || null
        : process.env["MEOWWIKI_JWT_SECRET"]?.trim() ||
          process.env["MEOW_HMAC_SECRET"]?.trim() ||
          null;
    this.wikiAudience = options.wikiAudience ?? "https://meowwiki.local/api";
    this.allowStaticSingleTenantToken = options.allowStaticSingleTenantToken ?? false;
    this.pinnedTenantId = options.pinnedTenantId?.trim() || null;
    this.searchFn = options.searchFn ?? null;
    this.proposeFn = options.proposeFn ?? null;
    this.engine_name = options.engineName ?? "remote_meowwiki_hot_brain";
    this.boost = options.boostMultiplier ?? 1.15;
    this.timeoutMs = Math.max(100, (options.timeoutSeconds ?? 5.0) * 1000);
    this.circuitFailureThreshold = Math.max(1, Math.trunc(options.circuitFailureThreshold ?? 3));
    this.circuitRecoveryMs = Math.max(100, (options.circuitRecoverySeconds ?? 30.0) * 1000);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public get circuitOpen(): boolean {
    return performance.now() < this.circuitOpenUntil;
  }

  public buildAuthHeaders(ctx: RequestContext): Record<string, string> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.wikiJwtSecret) {
      const tok = issueDevJwt({
        tenantId: ctx.tenant_id,
        userId: ctx.user_id,
        aclRoles: [...ctx.acl_roles].sort(),
        audience: this.wikiAudience,
        secret: this.wikiJwtSecret,
        ttlSeconds: 60,
      });
      headers["Authorization"] = `Bearer ${tok}`;
      return headers;
    }
    if (this.serviceToken) {
      if (!this.allowStaticSingleTenantToken) {
        throw new TenantAccessDeniedError(
          "MULTI_TENANT_STATIC_SERVICE_TOKEN_FORBIDDEN: Configure wikiJwtSecret (MEOWWIKI_JWT_SECRET) for per-request tenant/ACL JWT minting, or explicitly opt into allowStaticSingleTenantToken for single-tenant deployments.",
        );
      }
      if (this.pinnedTenantId && ctx.tenant_id !== this.pinnedTenantId) {
        throw new TenantAccessDeniedError(
          `Static single-tenant MeowWiki token is pinned to '${this.pinnedTenantId}', rejecting tenant '${ctx.tenant_id}'.`,
        );
      }
      headers["Authorization"] = `Bearer ${this.serviceToken}`;
    }
    return headers;
  }

  public async indexDocument(
    ctx: RequestContext,
    doc: Document,
    _chunks: readonly Chunk[],
  ): Promise<void> {
    if (!this.proposeFn && !this.baseUrl) {
      return;
    }
    if (performance.now() < this.circuitOpenUntil) {
      this.degraded_calls += 1;
      return;
    }
    try {
      await this.promoteRagEvidenceToWiki(ctx, {
        title: doc.title,
        bodyMarkdown: doc.content,
        sourceRefs: [{ rag_doc_id: doc.doc_id, category: doc.category }],
      });
      this.consecutiveFailures = 0;
      this.circuitOpenUntil = 0.0;
    } catch (err) {
      if (err instanceof TenantAccessDeniedError) {
        throw err;
      }
      // Graceful isolation: MeowWiki offline/5xx failures must never abort RAG document ingestion
      this.degraded_calls += 1;
      this.consecutiveFailures += 1;
      if (this.consecutiveFailures >= this.circuitFailureThreshold) {
        this.circuitOpenUntil = performance.now() + this.circuitRecoveryMs;
      }
    }
  }

  public async retrieve(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<RetrievedEvidence[]> {
    const rawTopK = options.topK ?? 6;
    const topK = Number.isFinite(rawTopK) ? Math.max(1, Math.min(20, Math.trunc(rawTopK))) : 6;
    if (performance.now() < this.circuitOpenUntil) {
      this.degraded_calls += 1;
      return [];
    }
    try {
      const rawHits = await this.fetchHits(ctx, query, topK);
      this.consecutiveFailures = 0;
      this.circuitOpenUntil = 0.0;
      const out: RetrievedEvidence[] = [];
      for (const hit of rawHits) {
        const slug = String(hit["slug"] ?? "unknown");
        const versionRaw = Number(hit["version"] ?? 1);
        const version = Number.isFinite(versionRaw) ? Math.trunc(versionRaw) : 1;
        const rawScoreRaw = Number(hit["score"] ?? 0.0);
        const rawScore = Number.isFinite(rawScoreRaw) ? Math.max(0.0, rawScoreRaw) : 0.0;
        const boosted = Number(Math.min(1.0, rawScore * this.boost).toFixed(6));
        const ch = createChunk({
          chunk_id: `wiki::${slug}::v${version}`,
          doc_id: slug,
          tenant_id: ctx.tenant_id,
          title: String(hit["title"] ?? slug),
          section_path: `MeowWiki › ${String(hit["type"] ?? "concept")} › ${String(hit["title"] ?? slug)}`,
          content: String(hit["snippet"] || hit["body"] || " "),
          start_line: 1,
          end_line: Math.max(1, Math.trunc(Number(hit["line_count"] ?? 1))),
          acl_roles: ctx.acl_roles,
          metadata: {
            pre_boost_score: Number(rawScore.toFixed(6)),
            boost_multiplier: this.boost,
            wiki_status: String(hit["status"] ?? "active"),
          },
        });
        out.push(
          createRetrievedEvidence({
            chunk: ch,
            score: boosted,
            source_engine: this.engine_name,
          }),
        );
      }
      return out;
    } catch (err) {
      if (err instanceof TenantAccessDeniedError) {
        throw err;
      }
      this.degraded_calls += 1;
      this.consecutiveFailures += 1;
      if (this.consecutiveFailures >= this.circuitFailureThreshold) {
        this.circuitOpenUntil = performance.now() + this.circuitRecoveryMs;
      }
      return [];
    }
  }

  public static passesRefusalFloor(
    evidence: RetrievedEvidence,
    options: { minThreshold: number },
  ): boolean {
    const rawVal = evidence.chunk.metadata["pre_boost_score"] ?? evidence.score;
    return Number(rawVal) >= options.minThreshold;
  }

  public async promoteRagEvidenceToWiki(
    ctx: RequestContext,
    options: {
      title: string;
      bodyMarkdown: string;
      sourceRefs: Array<Record<string, unknown>>;
      idempotencyKey?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const payload: Record<string, unknown> = {
      kind: "synthesis_file_back",
      tenant_id: ctx.tenant_id,
      title: options.title,
      body_markdown: options.bodyMarkdown,
      source_refs: options.sourceRefs,
      taint_level: "rag_verified",
    };
    if (this.proposeFn) {
      return this.proposeFn(ctx, payload);
    }
    if (this.baseUrl) {
      const headers: Record<string, string> = {
        ...this.buildAuthHeaders(ctx),
        "Content-Type": "application/json",
      };
      if (options.idempotencyKey) {
        headers["X-Idempotency-Key"] = options.idempotencyKey;
      }
      const resp = await this.fetchImpl(`${this.baseUrl}/v1/wiki/raw/sessions`, {
        method: "POST",
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
        body: JSON.stringify({
          session_id: options.idempotencyKey || ctx.run_id,
          title: options.title,
          content: options.bodyMarkdown,
          thread_polluted: false,
          verifier_passed: true,
          origin: "meowrag",
        }),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki promote failed with HTTP ${resp.status}`);
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    return { promoted: false, reason: "wiki_not_configured" };
  }

  private async fetchHits(
    ctx: RequestContext,
    query: string,
    topK: number,
  ): Promise<Array<Record<string, unknown>>> {
    const clampedTopK = Number.isFinite(topK) ? Math.max(1, Math.min(20, Math.trunc(topK))) : 6;
    if (this.searchFn) {
      return this.searchFn(ctx, query, clampedTopK);
    }
    if (!this.baseUrl) {
      return [];
    }

    const headers: Record<string, string> = {
      ...this.buildAuthHeaders(ctx),
      "Content-Type": "application/json",
    };
    const resp = await this.fetchImpl(`${this.baseUrl}/v1/wiki/search`, {
      method: "POST",
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(this.timeoutMs),
      body: JSON.stringify({ query, top_k: clampedTopK }),
    });
    if (!resp.ok) {
      throw new Error(`MeowWiki search failed with HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const rawHits = data["hits"] ?? data["results"] ?? [];
    if (!Array.isArray(rawHits)) {
      return [];
    }
    return rawHits.filter(
      (h): h is Record<string, unknown> => Boolean(h) && typeof h === "object" && !Array.isArray(h),
    );
  }
}
