/**
 * Extension Slot 5: Loose-coupled MeowWiki Connector (Read Grounding + Governed Write + Saga Rollback).
 *
 * Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` service token),
 * W3C `traceparent` propagation, `ModelContextHandleRegistry` + `VerbatimCitationGate` on reads,
 * and `propose -> HITL plan_hash -> commit -> LIFO Saga rollback_revision` on writes.
 */

import crypto from "node:crypto";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import type { Principal } from "../../domain/models.js";
import { type ToolProtocol, ToolSpec } from "../../domain/protocols.js";
import {
  type EvidenceItem,
  type ModelContextHandleRegistry,
  createEvidenceItem,
} from "./knowledge-mcp-slot.js";

export type WikiSearchFn = (
  query: string,
  principal: Principal,
  topK: number,
) => Promise<EvidenceItem[]>;
export type WikiProposeFn = (
  principal: Principal,
  payload: Record<string, unknown>,
) => Promise<Record<string, unknown>>;
export type WikiCommitFn = (
  principal: Principal,
  payload: Record<string, unknown>,
) => Promise<Record<string, unknown>>;
export type WikiRollbackFn = (
  principal: Principal,
  slug: string,
  targetVersion: number,
) => Promise<Record<string, unknown>>;

export interface WikiProposalReceipt {
  readonly proposal_id: string;
  readonly slug: string;
  readonly expected_version: number;
  readonly plan_hash: string;
  readonly idempotency_key: string;
}

export interface WikiCommitReceipt {
  readonly proposal_id: string;
  readonly slug: string;
  readonly previous_version: number;
  readonly new_version: number;
  readonly approval_receipt_id: string;
  readonly rolled_back: boolean;
}

export class MeowWikiConnector {
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly searchFn: WikiSearchFn | null;
  private readonly proposeFn: WikiProposeFn | null;
  private readonly commitFn: WikiCommitFn | null;
  private readonly rollbackFn: WikiRollbackFn | null;
  private readonly timeoutSeconds: number;

  public constructor(
    options: {
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      searchFn?: WikiSearchFn | null;
      proposeFn?: WikiProposeFn | null;
      commitFn?: WikiCommitFn | null;
      rollbackFn?: WikiRollbackFn | null;
      timeoutSeconds?: number;
    } = {},
  ) {
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = options.serviceToken ?? null;
    this.searchFn = options.searchFn ?? null;
    this.proposeFn = options.proposeFn ?? null;
    this.commitFn = options.commitFn ?? null;
    this.rollbackFn = options.rollbackFn ?? null;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
  }

  private headers(options: {
    traceparent?: string | null;
    idempotencyKey?: string | null;
  } = {}): Record<string, string> {
    const out: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.serviceToken) {
      out["Authorization"] = `Bearer ${this.serviceToken}`;
    }
    if (options.traceparent) {
      out["traceparent"] = options.traceparent;
    }
    if (options.idempotencyKey) {
      out["X-Idempotency-Key"] = options.idempotencyKey;
    }
    return out;
  }

  public async searchEvidence(options: {
    query: string;
    principal: Principal;
    topK?: number;
    traceparent?: string | null;
  }): Promise<EvidenceItem[]> {
    const topK = options.topK ?? 5;
    let rawItems: EvidenceItem[] = [];

    if (this.searchFn) {
      rawItems = await this.searchFn(options.query, options.principal, topK);
    } else if (this.baseUrl) {
      const resp = await fetch(`${this.baseUrl}/v1/wiki/search`, {
        method: "POST",
        headers: this.headers({ traceparent: options.traceparent }),
        body: JSON.stringify({ query: options.query, top_k: topK }),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki search failed with HTTP ${resp.status}`);
      }
      const json = (await resp.json()) as { hits?: unknown[] };
      const hits = Array.isArray(json.hits) ? json.hits : [];
      const roles = options.principal.roles.length > 0 ? options.principal.roles : ["public"];
      for (const h of hits) {
        if (h !== null && typeof h === "object" && "slug" in h) {
          const rec = h as Record<string, unknown>;
          const slug = String(rec["slug"]);
          const ver = Number(rec["version"] ?? 1);
          rawItems.push(
            createEvidenceItem({
              evidence_id: `wiki::${slug}::v${ver}`,
              tenant_id: options.principal.tenant_id,
              acl_roles: roles,
              source_uri: `wiki://${slug}`,
              locator: `slug=${slug}@v${ver}`,
              verbatim_text: String(rec["snippet"] || rec["title"] || ""),
              score: Math.max(0.0, Number(rec["score"] ?? 0.0)),
            }),
          );
        }
      }
    }

    const principalRoles = new Set<string>([...options.principal.roles, "public"]);
    const filtered = rawItems.filter(
      (it) =>
        it.tenant_id === options.principal.tenant_id &&
        it.acl_roles.some((r) => principalRoles.has(r)),
    );
    return filtered.sort((a, b) => b.score - a.score).slice(0, topK);
  }

  public async proposeRemote(
    principal: Principal,
    payload: Record<string, unknown>,
    options: { traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    if (this.proposeFn) {
      return this.proposeFn(principal, payload);
    }
    if (this.baseUrl) {
      const bodyPayload: Record<string, unknown> = {
        slug: String(payload["slug"] ?? ""),
        expected_version: Number(payload["expected_version"] ?? 1),
        patch_body: String(payload["patch_body"] ?? payload["candidate_markdown"] ?? ""),
        reason: String(payload["reason"] ?? payload["summary"] ?? "proposed edit"),
        idempotency_key: String(payload["idempotency_key"] ?? ""),
      };
      const resp = await fetch(`${this.baseUrl}/v1/wiki/propose-edit`, {
        method: "POST",
        headers: this.headers({
          traceparent: options.traceparent,
          idempotencyKey: String(bodyPayload["idempotency_key"]),
        }),
        body: JSON.stringify(bodyPayload),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki propose failed with HTTP ${resp.status}`);
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    throw new PolicyDeniedError("MeowWiki write backend is not configured.", {
      ruleId: "WIKI_WRITE_UNCONFIGURED",
    });
  }

  public async commitRemote(
    principal: Principal,
    payload: Record<string, unknown>,
    options: { traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    if (this.commitFn) {
      return this.commitFn(principal, payload);
    }
    if (this.baseUrl) {
      const ticketId = encodeURIComponent(
        String(payload["ticket_id"] ?? payload["proposal_id"] ?? ""),
      );
      const bodyPayload =
        "human_receipt" in payload && "agent_receipt" in payload
          ? {
              human_receipt: payload["human_receipt"],
              agent_receipt: payload["agent_receipt"],
            }
          : payload;
      const resp = await fetch(`${this.baseUrl}/v1/wiki/approvals/${ticketId}/resume`, {
        method: "POST",
        headers: this.headers({
          traceparent: options.traceparent,
          idempotencyKey: String(payload["idempotency_key"] ?? ""),
        }),
        body: JSON.stringify(bodyPayload),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki commit failed with HTTP ${resp.status}`);
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    throw new PolicyDeniedError("MeowWiki commit backend is not configured.", {
      ruleId: "WIKI_COMMIT_UNCONFIGURED",
    });
  }

  public async rollbackRemote(
    principal: Principal,
    slug: string,
    targetVersion: number,
    options: { traceparent?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    if (this.rollbackFn) {
      return this.rollbackFn(principal, slug, targetVersion);
    }
    if (this.baseUrl) {
      const resp = await fetch(`${this.baseUrl}/v1/wiki/revisions/${targetVersion}/rollback`, {
        method: "POST",
        headers: this.headers({ traceparent: options.traceparent }),
        body: JSON.stringify({ slug }),
        signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
      });
      if (!resp.ok) {
        throw new Error(`MeowWiki rollback failed with HTTP ${resp.status}`);
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    throw new PolicyDeniedError("MeowWiki rollback backend is not configured.", {
      ruleId: "WIKI_ROLLBACK_UNCONFIGURED",
    });
  }
}

export class MeowWikiReadTool implements ToolProtocol {
  private readonly connector: MeowWikiConnector;
  private readonly registry: ModelContextHandleRegistry;
  private readonly _spec: ToolSpec;

  public constructor(options: {
    connector: MeowWikiConnector;
    registry: ModelContextHandleRegistry;
  }) {
    this.connector = options.connector;
    this.registry = options.registry;
    this._spec = new ToolSpec({
      name: "wiki_search_evidence",
      description:
        "Search standalone MeowWiki curated pages and return verbatim evidence handles.",
      input_schema: {
        type: "object",
        properties: {
          query: { type: "string" },
          top_k: { type: "integer" },
        },
        required: ["query", "top_k"],
        additionalProperties: false,
      },
      strict: true,
    });
  }

  public get spec(): ToolSpec {
    return this._spec;
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const query = String(options.arguments["query"] ?? "");
    const rawTopK = Number(options.arguments["top_k"] ?? 5);
    const topK = Math.max(1, Math.min(20, Math.trunc(Number.isFinite(rawTopK) ? rawTopK : 5)));
    const items = await this.connector.searchEvidence({
      query,
      principal: options.principal,
      topK,
    });
    const payload = items.map((item) => ({
      handle: this.registry.register(item),
      locator: item.locator,
      score: Number(item.score.toFixed(4)),
      verbatim_text: item.verbatim_text,
    }));
    return ToolResultEnvelope.success(
      { evidence: payload },
      { idempotencyKey: options.idempotencyKey ?? null },
    );
  }
}

export class MeowWikiGovernanceAdapter {
  private readonly connector: MeowWikiConnector;

  public constructor(options: { connector: MeowWikiConnector }) {
    this.connector = options.connector;
  }

  public static computePlanHash(options: {
    slug: string;
    candidateMarkdown: string;
    expectedVersion: number;
  }): string {
    const raw = `${options.slug}\n${options.expectedVersion}\n${options.candidateMarkdown}`;
    return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
  }

  public async proposeEdit(options: {
    principal: Principal;
    slug: string;
    candidateMarkdown: string;
    expectedVersion: number;
    summary: string;
    idempotencyKey: string;
    traceparent?: string | null;
  }): Promise<WikiProposalReceipt> {
    const planHash = MeowWikiGovernanceAdapter.computePlanHash({
      slug: options.slug,
      candidateMarkdown: options.candidateMarkdown,
      expectedVersion: options.expectedVersion,
    });
    const res = await this.connector.proposeRemote(
      options.principal,
      {
        slug: options.slug,
        candidate_markdown: options.candidateMarkdown,
        expected_version: options.expectedVersion,
        summary: options.summary,
        plan_hash: planHash,
        idempotency_key: options.idempotencyKey,
      },
      { traceparent: options.traceparent },
    );
    return Object.freeze({
      proposal_id: String(res["proposal_id"] ?? res["ticket_id"] ?? ""),
      slug: options.slug,
      expected_version: options.expectedVersion,
      plan_hash: planHash,
      idempotency_key: options.idempotencyKey,
    });
  }

  public async commitWithApproval(options: {
    principal: Principal;
    proposal: WikiProposalReceipt;
    approvedPlanHash: string;
    approvalReceiptId: string;
    traceparent?: string | null;
  }): Promise<WikiCommitReceipt> {
    if (options.approvedPlanHash !== options.proposal.plan_hash) {
      throw new PolicyDeniedError(
        "Wiki commit rejected: approved plan_hash does not match proposed edit (TOCTOU guard).",
        { ruleId: "WIKI_PLAN_HASH_MISMATCH" },
      );
    }
    if (!options.approvalReceiptId.trim()) {
      throw new PolicyDeniedError(
        "Wiki commit rejected: missing cryptographic approval receipt.",
        { ruleId: "WIKI_APPROVAL_MISSING" },
      );
    }
    const res = await this.connector.commitRemote(
      options.principal,
      {
        proposal_id: options.proposal.proposal_id,
        slug: options.proposal.slug,
        expected_version: options.proposal.expected_version,
        plan_hash: options.proposal.plan_hash,
        approval_receipt_id: options.approvalReceiptId,
        idempotency_key: options.proposal.idempotency_key,
      },
      { traceparent: options.traceparent },
    );
    return Object.freeze({
      proposal_id: options.proposal.proposal_id,
      slug: options.proposal.slug,
      previous_version: options.proposal.expected_version,
      new_version: Number(
        res["version"] ?? res["new_version"] ?? options.proposal.expected_version + 1,
      ),
      approval_receipt_id: options.approvalReceiptId,
      rolled_back: false,
    });
  }

  public async compensateRollback(options: {
    principal: Principal;
    commitReceipt: WikiCommitReceipt;
    traceparent?: string | null;
  }): Promise<Record<string, unknown>> {
    return this.connector.rollbackRemote(
      options.principal,
      options.commitReceipt.slug,
      options.commitReceipt.previous_version,
      { traceparent: options.traceparent },
    );
  }
}
