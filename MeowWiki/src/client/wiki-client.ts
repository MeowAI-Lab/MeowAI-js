/**
 * Zero-lock-in MeowWikiClient SDK for MeowRAG, MeowGate, MeowFlow & MeowHarness (HTTP + injectable fetch).
 */

import crypto from "node:crypto";

export type WikiClientFetch = typeof fetch;

export class MeowWikiHttpError extends Error {
  public readonly status: number;

  public constructor(message: string, status: number) {
    super(message);
    this.name = "MeowWikiHttpError";
    this.status = status;
  }
}

export class MeowWikiClient {
  public readonly base_url: string;
  public readonly bearer_token: string | null;
  public readonly timeout_seconds: number;
  private readonly fetchImpl: WikiClientFetch;

  public constructor(
    options: {
      baseUrl?: string;
      bearerToken?: string | null;
      timeoutSeconds?: number;
      fetchImpl?: WikiClientFetch;
    } = {},
  ) {
    this.base_url = (options.baseUrl ?? "http://127.0.0.1:8020").replace(/\/+$/, "");
    this.bearer_token = options.bearerToken ?? null;
    this.timeout_seconds = options.timeoutSeconds ?? 15.0;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private headers(options: {
    traceparent?: string | null;
    idempotencyKey?: string | null;
    contentType?: string | null;
  } = {}): Record<string, string> {
    const hdrs: Record<string, string> = { Accept: "application/json" };
    if (options.contentType) {
      hdrs["Content-Type"] = options.contentType;
    }
    if (this.bearer_token) {
      hdrs["Authorization"] = `Bearer ${this.bearer_token}`;
    }
    if (options.traceparent) {
      hdrs["traceparent"] = options.traceparent;
    }
    if (options.idempotencyKey) {
      hdrs["X-Idempotency-Key"] = options.idempotencyKey;
    }
    return hdrs;
  }

  private async requestJson(
    method: string,
    path: string,
    options: {
      body?: Record<string, unknown>;
      traceparent?: string | null;
      idempotencyKey?: string | null;
    } = {},
  ): Promise<Record<string, unknown>> {
    const resp = await this.fetchImpl(`${this.base_url}${path}`, {
      method,
      headers: this.headers({
        traceparent: options.traceparent,
        idempotencyKey: options.idempotencyKey,
        contentType: options.body ? "application/json" : null,
      }),
      body: options.body ? JSON.stringify(options.body) : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(Math.max(100, this.timeout_seconds * 1000)),
    });
    if (!resp.ok) {
      throw new MeowWikiHttpError(
        `MeowWikiClient ${method} ${path} failed with HTTP ${resp.status}`,
        resp.status,
      );
    }
    return (await resp.json()) as Record<string, unknown>;
  }

  public async probe(
    query: string,
    options: { traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/wiki/probe", {
      body: { query },
      traceparent: options.traceparent,
    });
  }

  public async search(
    query: string,
    options: { topK?: number; traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/wiki/search", {
      body: { query, top_k: options.topK ?? 6 },
      traceparent: options.traceparent,
    });
  }

  public async getPage(
    slug: string,
    options: { traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    const encodedSlug = slug
      .replace(/^\/+|\/+$/g, "")
      .split("/")
      .map((seg) => encodeURIComponent(seg))
      .join("/");
    return this.requestJson("GET", `/v1/wiki/pages/${encodedSlug}`, {
      traceparent: options.traceparent,
    });
  }

  public async proposeEdit(options: {
    slug: string;
    patchBody?: string;
    proposedBody?: string;
    reason: string;
    expectedVersion?: number | null;
    idempotencyKey?: string | null;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    const patchBody = options.patchBody ?? options.proposedBody ?? "";
    const expectedVersion = options.expectedVersion ?? 1;
    const idempotencyKey =
      options.idempotencyKey || `idem_${crypto.randomBytes(8).toString("hex")}`;
    return this.requestJson("POST", "/v1/wiki/propose-edit", {
      body: {
        slug: options.slug,
        expected_version: expectedVersion,
        patch_body: patchBody,
        reason: options.reason,
        idempotency_key: idempotencyKey,
      },
      idempotencyKey,
      traceparent: options.traceparent,
    });
  }

  public async commitProposal(options: {
    ticketId: string;
    humanReceipt: Record<string, unknown>;
    agentReceipt: Record<string, unknown>;
    idempotencyKey?: string | null;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    return this.requestJson(
      "POST",
      `/v1/wiki/approvals/${encodeURIComponent(options.ticketId)}/resume`,
      {
        body: {
          human_receipt: options.humanReceipt,
          agent_receipt: options.agentReceipt,
        },
        idempotencyKey: options.idempotencyKey,
        traceparent: options.traceparent,
      },
    );
  }

  public async commitApprovedProposal(options: {
    ticketId: string;
    humanReceipt: Record<string, unknown>;
    agentReceipt: Record<string, unknown>;
    idempotencyKey?: string | null;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    return this.commitProposal(options);
  }

  public async rollbackRevision(options: {
    slug: string;
    version: number;
    idempotencyKey?: string | null;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    return this.requestJson(
      "POST",
      `/v1/wiki/revisions/${encodeURIComponent(String(options.version))}/rollback`,
      {
        body: { slug: options.slug },
        idempotencyKey: options.idempotencyKey,
        traceparent: options.traceparent,
      },
    );
  }

  public async exportSkillPack(options: {
    skillName: string;
    descriptionScope: string;
  }): Promise<Buffer> {
    const resp = await this.fetchImpl(`${this.base_url}/v1/wiki/export/skill-pack`, {
      method: "POST",
      headers: this.headers({ contentType: "application/json" }),
      body: JSON.stringify({
        skill_name: options.skillName,
        description_scope: options.descriptionScope,
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(Math.max(100, this.timeout_seconds * 1000)),
    });
    if (!resp.ok) {
      throw new MeowWikiHttpError(
        `MeowWikiClient exportSkillPack failed with HTTP ${resp.status}`,
        resp.status,
      );
    }
    return Buffer.from(await resp.arrayBuffer());
  }

  public async ingestSessionTrace(options: {
    sessionId: string;
    title: string;
    content: string;
    threadPolluted: boolean;
    verifierPassed: boolean;
    origin?: string;
  }): Promise<Record<string, unknown>> {
    return this.requestJson("POST", "/v1/wiki/raw/sessions", {
      body: {
        session_id: options.sessionId,
        title: options.title,
        content: options.content,
        thread_polluted: options.threadPolluted,
        verifier_passed: options.verifierPassed,
        origin: options.origin ?? "meowharness",
      },
    });
  }
}
