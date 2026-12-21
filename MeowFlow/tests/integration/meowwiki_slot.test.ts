/**
 * D4 integration contract tests: MeowFlow <-> Standalone MeowWiki (Read Grounding, Governed Write & Saga Rollback).
 */

import { describe, expect, it, vi } from "vitest";

import {
  MeowWikiConnector,
  MeowWikiGovernanceAdapter,
  MeowWikiReadTool,
  ModelContextHandleRegistry,
  PolicyDeniedError,
  Principal,
  VerbatimCitationGate,
  createEvidenceItem,
} from "../../src/index.js";

describe("MeowFlow <-> MeowWiki loose-coupled integration contract", () => {
  it("enforces read grounding, tenant+role ACL isolation, and VerbatimCitationGate", async () => {
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "ops_01",
      roles: ["engineer"],
    });

    const fakeSearch = async () => [
      createEvidenceItem({
        evidence_id: "wiki::entities/err-sys-402::v2",
        tenant_id: "tenant_default",
        acl_roles: ["engineer"],
        source_uri: "wiki://entities/err-sys-402",
        locator: "slug=entities/err-sys-402@v2",
        verbatim_text: "ERR-SYS-402 排查第一步：确认标准服务端口健康探针返回 HTTP 200。",
        score: 0.92,
      }),
      createEvidenceItem({
        evidence_id: "wiki::secrets/finance::v1",
        tenant_id: "tenant_default",
        acl_roles: ["finance"],
        source_uri: "wiki://secrets/finance",
        locator: "slug=secrets/finance@v1",
        verbatim_text: "机密底价 120 元",
        score: 0.99,
      }),
      createEvidenceItem({
        evidence_id: "wiki::tenant_b/doc::v1",
        tenant_id: "tenant_b",
        acl_roles: ["engineer"],
        source_uri: "wiki://tenant_b/doc",
        locator: "slug=tenant_b/doc@v1",
        verbatim_text: "异租户数据",
        score: 0.99,
      }),
    ];

    const registry = new ModelContextHandleRegistry();
    const connector = new MeowWikiConnector({ searchFn: fakeSearch });
    const tool = new MeowWikiReadTool({ connector, registry });

    const env = await tool.execute({
      arguments: { query: "ERR-SYS-402", top_k: 5 },
      principal,
    });
    expect(env.ok).toBe(true);
    const data = env.data as { evidence: Array<Record<string, unknown>> };
    expect(data.evidence).toHaveLength(1);
    expect(data.evidence[0]!["handle"]).toBe("chunk://1");

    const [sanitized, violations] = VerbatimCitationGate.verifyResponse({
      text: "依据 [chunk://1] 需先确认 HTTP 200，另有伪造来源 [chunk://99]。",
      registry,
      requiredQuotes: ["HTTP 200"],
    });
    expect(sanitized).toContain("[chunk://1]");
    expect(sanitized).toContain("[UNVERIFIED_CITATION_STRIPPED]");
    expect(violations).toHaveLength(1);
  });

  it("enforces governed propose -> HITL plan_hash -> commit -> LIFO Saga rollback", async () => {
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "workflow_bot",
      roles: ["engineer", "approver"],
    });
    const state: { version: number; rollbacks: Array<[string, number]> } = {
      version: 2,
      rollbacks: [],
    };

    const connector = new MeowWikiConnector({
      proposeFn: async (_p, payload) => ({
        proposal_id: `prop_${String(payload["slug"])}`,
        status: "pending_approval",
      }),
      commitFn: async (_p, payload) => {
        expect(payload["expected_version"]).toBe(state.version);
        state.version += 1;
        return { slug: payload["slug"], version: state.version, status: "committed" };
      },
      rollbackFn: async (_p, slug, targetVersion) => {
        state.version = targetVersion;
        state.rollbacks.push([slug, targetVersion]);
        return { slug, rolled_back_to: targetVersion };
      },
    });
    const gov = new MeowWikiGovernanceAdapter({ connector });

    const proposal = await gov.proposeEdit({
      principal,
      slug: "entities/err-sys-402",
      candidateMarkdown: "# ERR-SYS-402\n补充新的电压波动排查步骤。",
      expectedVersion: 2,
      summary: "SOP update from RMA workflow",
      idempotencyKey: "idem_wf_001",
    });

    let mismatchErr: unknown;
    try {
      await gov.commitWithApproval({
        principal,
        proposal,
        approvedPlanHash: "0".repeat(64),
        approvalReceiptId: "rcpt_ed25519_001",
      });
    } catch (err) {
      mismatchErr = err;
    }
    expect(mismatchErr).toBeInstanceOf(PolicyDeniedError);
    expect((mismatchErr as PolicyDeniedError).error_code).toBe("WIKI_PLAN_HASH_MISMATCH");
    expect(state.version).toBe(2);

    const commitRcpt = await gov.commitWithApproval({
      principal,
      proposal,
      approvedPlanHash: proposal.plan_hash,
      approvalReceiptId: "rcpt_ed25519_001",
    });
    expect(commitRcpt.previous_version).toBe(2);
    expect(commitRcpt.new_version).toBe(3);
    expect(state.version).toBe(3);

    const rb = await gov.compensateRollback({ principal, commitReceipt: commitRcpt });
    expect(rb["rolled_back_to"]).toBe(2);
    expect(state.version).toBe(2);
    expect(state.rollbacks).toEqual([["entities/err-sys-402", 2]]);
  });

  it("aligns HTTP MeowWikiConnector routes with real MeowWiki REST endpoints and empty snippet fallback", async () => {
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "ops_02",
      roles: ["engineer"],
    });
    const calls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {};
      calls.push({ url, body });
      if (url.endsWith("/v1/wiki/search")) {
        return new Response(
          JSON.stringify({
            hits: [{ slug: "entities/item-1", title: "Fallback Title", snippet: "", score: 0.85 }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/wiki/propose-edit")) {
        return new Response(
          JSON.stringify({ ticket_id: "tkt_wiki_42", status: "pending_approval" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/wiki/approvals/tkt_wiki_42/resume")) {
        return new Response(
          JSON.stringify({ slug: "entities/item-1", new_version: 3, status: "committed" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    });

    try {
      const connector = new MeowWikiConnector({
        wikiBaseUrl: "http://meowwiki.internal:8020",
        serviceToken: "wiki-service-token",
      });
      const items = await connector.searchEvidence({ query: "item-1", principal, topK: 3 });
      expect(items).toHaveLength(1);
      expect(items[0]!.verbatim_text).toBe("Fallback Title");

      const gov = new MeowWikiGovernanceAdapter({ connector });
      const proposal = await gov.proposeEdit({
        principal,
        slug: "entities/item-1",
        candidateMarkdown: "# Updated Item 1\nVerified body.",
        expectedVersion: 2,
        summary: "Align runbook",
        idempotencyKey: "idem_http_1",
      });
      expect(proposal.proposal_id).toBe("tkt_wiki_42");
      expect(calls[1]!.url).toBe("http://meowwiki.internal:8020/v1/wiki/propose-edit");
      expect(calls[1]!.body).toEqual({
        slug: "entities/item-1",
        expected_version: 2,
        patch_body: "# Updated Item 1\nVerified body.",
        reason: "Align runbook",
        idempotency_key: "idem_http_1",
      });

      const committed = await gov.commitWithApproval({
        principal,
        proposal,
        approvedPlanHash: proposal.plan_hash,
        approvalReceiptId: "rcpt_1",
      });
      expect(calls[2]!.url).toBe(
        "http://meowwiki.internal:8020/v1/wiki/approvals/tkt_wiki_42/resume",
      );
      expect(committed.new_version).toBe(3);
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
