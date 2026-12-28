/**
 * Extension Slot 5: Loose-coupled MeowWiki Connector (Read Grounding + Governed Write + Saga Rollback).
 *
 * Zero cross-package imports, zero Token Passthrough (independent `aud=meowwiki` service token),
 * W3C `traceparent` propagation, `ModelContextHandleRegistry` + `VerbatimCitationGate` on reads,
 * and `propose -> HITL plan_hash -> commit -> LIFO Saga rollback_revision` on writes.
 */

import crypto from "node:crypto";

import { b64urlEncode, timingSafeEqualStr } from "@meowai/core";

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

const DEFAULT_MEOWWIKI_AUDIENCE = "https://meowwiki.local/api";

function firstNonEmpty(...values: ReadonlyArray<string | null | undefined>): string | null {
  for (const val of values) {
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function issueHs256Jwt(params: {
  secret: string;
  sub: string;
  tenantId: string;
  aclRoles: readonly string[];
  scopes: readonly string[];
  audience: string;
  ttlSeconds?: number;
}): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = Math.max(10, Math.trunc(params.ttlSeconds ?? 60));
  const headerB64 = b64urlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payloadB64 = b64urlEncode(
    JSON.stringify({
      sub: params.sub,
      tenant_id: params.tenantId,
      acl_roles: [...params.aclRoles],
      scopes: [...params.scopes],
      aud: params.audience,
      iat: nowSec,
      exp: nowSec + ttl,
    }),
  );
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto
    .createHmac("sha256", params.secret)
    .update(signingInput, "utf8")
    .digest();
  return `${signingInput}.${b64urlEncode(sig)}`;
}

export class MeowWikiConnector {
  private readonly baseUrl: string | null;
  private readonly serviceToken: string | null;
  private readonly hmacSecret: string | null;
  private readonly audience: string;
  private readonly searchFn: WikiSearchFn | null;
  private readonly proposeFn: WikiProposeFn | null;
  private readonly commitFn: WikiCommitFn | null;
  private readonly rollbackFn: WikiRollbackFn | null;
  private readonly timeoutSeconds: number;

  public constructor(
    options: {
      wikiBaseUrl?: string | null;
      serviceToken?: string | null;
      hmacSecret?: string | null;
      audience?: string;
      searchFn?: WikiSearchFn | null;
      proposeFn?: WikiProposeFn | null;
      commitFn?: WikiCommitFn | null;
      rollbackFn?: WikiRollbackFn | null;
      timeoutSeconds?: number;
    } = {},
  ) {
    this.baseUrl = options.wikiBaseUrl ? options.wikiBaseUrl.replace(/\/+$/, "") : null;
    this.serviceToken = firstNonEmpty(options.serviceToken);
    this.hmacSecret = firstNonEmpty(
      options.hmacSecret,
      process.env["MEOWWIKI_JWT_SECRET"],
      process.env["MEOWWIKI_HMAC_SECRET"],
      process.env["MEOW_HMAC_SECRET"],
    );
    this.audience = options.audience ?? DEFAULT_MEOWWIKI_AUDIENCE;
    this.searchFn = options.searchFn ?? null;
    this.proposeFn = options.proposeFn ?? null;
    this.commitFn = options.commitFn ?? null;
    this.rollbackFn = options.rollbackFn ?? null;
    this.timeoutSeconds = options.timeoutSeconds ?? 5.0;
  }

  private headers(options: {
    principal?: Principal | null;
    traceparent?: string | null;
    idempotencyKey?: string | null;
    scopes?: readonly string[];
  } = {}): Record<string, string> {
    const out: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (options.principal) {
      out["X-Meow-Tenant-Id"] = options.principal.tenant_id;
      out["X-Meow-Roles"] = options.principal.roles.join(",");
    }
    if (this.hmacSecret && options.principal) {
      const perReqJwt = issueHs256Jwt({
        secret: this.hmacSecret,
        sub: options.principal.user_id,
        tenantId: options.principal.tenant_id,
        aclRoles: options.principal.roles,
        scopes: options.scopes ?? ["read"],
        audience: this.audience,
        ttlSeconds: 60,
      });
      out["Authorization"] = `Bearer ${perReqJwt}`;
    } else if (this.serviceToken) {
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

  private async postJsonNoRedirect(
    url: string,
    body: unknown,
    options: {
      principal?: Principal | null;
      traceparent?: string | null;
      idempotencyKey?: string | null;
      scopes?: readonly string[];
      label: string;
    },
  ): Promise<Record<string, unknown>> {
    const resp = await fetch(url, {
      method: "POST",
      headers: this.headers({
        principal: options.principal,
        traceparent: options.traceparent,
        idempotencyKey: options.idempotencyKey,
        scopes: options.scopes,
      }),
      body: JSON.stringify(body),
      redirect: "manual",
      signal: AbortSignal.timeout(Math.round(this.timeoutSeconds * 1000)),
    });
    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel();
      throw new PolicyDeniedError(
        `MeowWiki ${options.label} rejected unexpected HTTP ${resp.status} redirect.`,
        { ruleId: "WIKI_REDIRECT_DENY" },
      );
    }
    if (!resp.ok) {
      await resp.body?.cancel();
      throw new Error(`MeowWiki ${options.label} failed with HTTP ${resp.status}`);
    }
    return (await resp.json()) as Record<string, unknown>;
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
      const json = (await this.postJsonNoRedirect(
        `${this.baseUrl}/v1/wiki/search`,
        { query: options.query, top_k: topK },
        { principal: options.principal, traceparent: options.traceparent, scopes: ["read"], label: "search" },
      )) as { hits?: unknown[] };
      const hits = Array.isArray(json.hits) ? json.hits : [];
      for (const h of hits) {
        if (h !== null && typeof h === "object" && "slug" in h) {
          const rec = h as Record<string, unknown>;
          const slug = String(rec["slug"]);
          const ver = Number(rec["version"] ?? 1);
          // Preserve remote item's tenant_id and acl_roles (fail-closed if mismatched!)
          const remoteTenantId =
            typeof rec["tenant_id"] === "string" && rec["tenant_id"].trim().length > 0
              ? rec["tenant_id"].trim()
              : options.principal.tenant_id;
          const remoteAclRoles = Array.isArray(rec["acl_roles"])
            ? rec["acl_roles"].map(String)
            : ["public"];
          const rawScore = Number(rec["score"] ?? 0.0);
          rawItems.push(
            createEvidenceItem({
              evidence_id: `wiki::${slug}::v${ver}`,
              tenant_id: remoteTenantId,
              acl_roles: remoteAclRoles,
              source_uri: `wiki://${slug}`,
              locator: `slug=${slug}@v${ver}`,
              verbatim_text: String(rec["snippet"] || rec["title"] || ""),
              score: Number.isFinite(rawScore) ? Math.max(0.0, rawScore) : 0.0,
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
      return this.postJsonNoRedirect(`${this.baseUrl}/v1/wiki/propose-edit`, bodyPayload, {
        principal,
        traceparent: options.traceparent,
        idempotencyKey: String(bodyPayload["idempotency_key"]),
        scopes: ["read", "write"],
        label: "propose",
      });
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
      const rawTicketId = String(payload["ticket_id"] ?? payload["proposal_id"] ?? "").trim();
      if (!rawTicketId) {
        throw new PolicyDeniedError("MeowWiki commit rejected: missing proposal/ticket ID.", {
          ruleId: "WIKI_PROPOSAL_ID_MISSING",
        });
      }
      const ticketId = encodeURIComponent(rawTicketId);
      const bodyPayload =
        "human_receipt" in payload && "agent_receipt" in payload
          ? {
              human_receipt: payload["human_receipt"],
              agent_receipt: payload["agent_receipt"],
            }
          : payload;
      return this.postJsonNoRedirect(
        `${this.baseUrl}/v1/wiki/approvals/${ticketId}/resume`,
        bodyPayload,
        {
          principal,
          traceparent: options.traceparent,
          idempotencyKey: String(payload["idempotency_key"] ?? ""),
          scopes: ["read", "write"],
          label: "commit",
        },
      );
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
      return this.postJsonNoRedirect(
        `${this.baseUrl}/v1/wiki/revisions/${targetVersion}/rollback`,
        { slug },
        { principal, traceparent: options.traceparent, scopes: ["read", "write"], label: "rollback" },
      );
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
    humanReceipt?: Record<string, unknown>;
    agentReceipt?: Record<string, unknown>;
    traceparent?: string | null;
  }): Promise<WikiCommitReceipt> {
    if (!options.proposal.proposal_id || !options.proposal.proposal_id.trim()) {
      throw new PolicyDeniedError(
        "Wiki commit rejected: missing non-empty proposal_id.",
        { ruleId: "WIKI_PROPOSAL_ID_MISSING" },
      );
    }
    if (!timingSafeEqualStr(options.approvedPlanHash, options.proposal.plan_hash)) {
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
    const commitPayload: Record<string, unknown> =
      options.humanReceipt && options.agentReceipt
        ? {
            ticket_id: options.proposal.proposal_id,
            proposal_id: options.proposal.proposal_id,
            human_receipt: options.humanReceipt,
            agent_receipt: options.agentReceipt,
            idempotency_key: options.proposal.idempotency_key,
          }
        : {
            proposal_id: options.proposal.proposal_id,
            slug: options.proposal.slug,
            expected_version: options.proposal.expected_version,
            plan_hash: options.proposal.plan_hash,
            approval_receipt_id: options.approvalReceiptId,
            idempotency_key: options.proposal.idempotency_key,
          };
    const res = await this.connector.commitRemote(
      options.principal,
      commitPayload,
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
