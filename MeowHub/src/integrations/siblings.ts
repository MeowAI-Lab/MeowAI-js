/**
 * Unified 7-Sibling Template Hub & Enterprise MCP Gateway (w/ Cross-Turn ACL Revocation Erasure).
 */

import type { HubSettings } from "../config.js";
import { ToolRugPullGuard } from "../governance/fides-taint.js";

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
        name: "mcp__meowwiki__query",
        description: "Read-only query to MeowWiki hot-brain knowledge pages",
        input_schema: { type: "object", properties: { question: { type: "string" } } },
      },
      {
        name: "mcp__meowrag__retrieve",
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
    };
  }
}
