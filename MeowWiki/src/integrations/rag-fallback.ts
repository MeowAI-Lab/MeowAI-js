/**
 * Loose-coupled Remote MeowRAG Evidence Fallback Client (independent `aud=meowrag`, zero Token Passthrough).
 */

import type { RequestContext } from "../domain/context.js";

export type RagRetrieveBackend = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<Array<Record<string, unknown>>>;

export class RemoteRagFallbackClient {
  public readonly rag_base_url: string | null;
  public readonly service_token: string | null;
  public readonly backend_fn: RagRetrieveBackend | null;
  public readonly fallback_score_threshold: number;
  private readonly fetchImpl: typeof fetch;

  public constructor(
    options: {
      ragBaseUrl?: string | null;
      serviceToken?: string | null;
      backendFn?: RagRetrieveBackend | null;
      fallbackScoreThreshold?: number;
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    this.rag_base_url = options.ragBaseUrl ?? null;
    this.service_token = options.serviceToken ?? null;
    this.backend_fn = options.backendFn ?? null;
    this.fallback_score_threshold = options.fallbackScoreThreshold ?? 0.55;
    this.fetchImpl = options.fetchImpl ?? fetch;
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
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Audience": "meowrag",
      };
      if (this.service_token) {
        headers["Authorization"] = `Bearer ${this.service_token}`;
      }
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
