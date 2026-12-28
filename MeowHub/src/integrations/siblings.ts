/**
 * Unified 8-Sibling Template Hub & Enterprise MCP Gateway (w/ Cross-Turn ACL Revocation Erasure
 * and dedicated MeowOntology audience-scoped JWT issuance).
 */

import { issueSignedBearerToken } from "@meowai/core";

import type { HubSettings } from "../config.js";
import { ToolRugPullGuard } from "../governance/fides-taint.js";

export const MEOWONTOLOGY_JWT_AUDIENCE = "https://meowontology.local/api";

export interface IssueOntologyTokenInput {
  readonly tenantId: string;
  readonly userId: string;
  readonly roles?: readonly string[];
  readonly scopes?: readonly string[];
  readonly ttlSeconds?: number;
  readonly nowTs?: number;
}

export function issueMeowOntologyToken(
  settings: HubSettings,
  input: IssueOntologyTokenInput,
): string {
  const secret = settings.meowontologyJwtSecret;
  if (!secret || secret.trim().length === 0) {
    throw new Error(
      "MEOWONTOLOGY_JWT_SECRET_REQUIRED: configure meowontologyJwtSecret / MEOWHUB_MEOWONTOLOGY_JWT_SECRET",
    );
  }
  return issueSignedBearerToken({
    secret,
    tenantId: input.tenantId,
    userId: input.userId,
    roles: input.roles ?? ["service"],
    scopes: input.scopes ?? ["ontology:read"],
    audience: MEOWONTOLOGY_JWT_AUDIENCE,
    ttlSeconds: input.ttlSeconds ?? 300,
    ...(input.nowTs !== undefined ? { nowTs: input.nowTs } : {}),
  });
}

export interface KnowledgeChunkEvidence {
  readonly doc_id: string;
  readonly tenant_id: string;
  readonly source: "meowwiki" | "meowrag";
  readonly text: string;
}

/**
 * Shared MCP Gateway enforcing pre-retrieval ACL, Rug-Pull pinning & cross-turn revocation erasure.
 */
export class EnterpriseMcpKnowledgeGateway {
  public readonly settings: HubSettings;
  public readonly rug_pull_guard = new ToolRugPullGuard();
  public readonly pinned_tools: Record<string, string>;
  private readonly _revoked_doc_ids = new Set<string>();

  public constructor(settings: HubSettings) {
    this.settings = settings;
    this.pinned_tools = this.rug_pull_guard.pinCatalog([
      {
        name: "wiki_query",
        description: "Read-only query to MeowWiki hot-brain knowledge pages",
        input_schema: { type: "object", properties: { question: { type: "string" } } },
      },
      {
        name: "kb_search",
        description: "Tenant-scoped retrieval against MeowRAG with refusal threshold",
        input_schema: { type: "object", properties: { question: { type: "string" } } },
      },
    ]);
  }

  /** Mark a document ACL revoked so subsequent turns erase prior historical evidence (Dify rule!). */
  public revokeDocumentAcl(docId: string): void {
    this._revoked_doc_ids.add(docId);
  }

  /** Dify `without_historical_knowledge_evidence`: prevent leakage after ACL revocation. */
  public stripRevokedHistoricalEvidence(
    historyEvidence: readonly KnowledgeChunkEvidence[],
  ): KnowledgeChunkEvidence[] {
    return historyEvidence.filter((ev) => !this._revoked_doc_ids.has(ev.doc_id));
  }

  /** Deterministic offline MeowWiki + MeowRAG knowledge injection with pre-retrieval ACL. */
  public queryEnterpriseKnowledge(input: {
    tenant_id: string;
    question: string;
  }): KnowledgeChunkEvidence[] {
    const candidates: KnowledgeChunkEvidence[] = [
      {
        doc_id: "wiki/runbooks/err-sys-402",
        tenant_id: "org-default",
        source: "meowwiki",
        text: "ERR-SYS-402: Service guard threshold alert; isolate affected worker pool and inspect logs.",
      },
      {
        doc_id: "rag/security/prod-release-policy",
        tenant_id: "org-default",
        source: "meowrag",
        text: "Production release policy: all L2 production deployments require dual-authority cryptographic approval.",
      },
    ];
    void input.question;
    return candidates.filter(
      (c) => c.tenant_id === input.tenant_id && !this._revoked_doc_ids.has(c.doc_id),
    );
  }

  public siblingUrls(): Record<string, string> {
    return {
      meowrag: this.settings.meowrag_url,
      meowflow: this.settings.meowflow_url,
      meowwiki: this.settings.meowwiki_url,
      meowvoice: this.settings.meowvoice_url,
      meowharness: this.settings.meowharness_url,
      meowgate: this.settings.meowgate_url,
      meowconsole: this.settings.meowconsole_url,
      meowontology: this.settings.meowontology_url,
    };
  }

  /** Issue an audience-pinned (`aud="https://meowontology.local/api"`) signed token for MeowOntology. */
  public issueOntologyBearerToken(input: IssueOntologyTokenInput): string {
    return issueMeowOntologyToken(this.settings, input);
  }

  /** Build Authorization headers for outbound MeowOntology API calls. */
  public buildOntologyAuthHeaders(input: IssueOntologyTokenInput): Record<string, string> {
    const token = this.issueOntologyBearerToken(input);
    return {
      Authorization: `Bearer ${token}`,
      "X-Meow-Audience": MEOWONTOLOGY_JWT_AUDIENCE,
    };
  }
}
