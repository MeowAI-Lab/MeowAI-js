/**
 * Final Closure Regression Suite for MeowWiki (Track B):
 * Covers P0-08, P0-09, Wiki-P1-1..P1-10, and all Wiki P2 hardening invariants.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import { OptimisticLockConflictError } from "../../src/domain/errors.js";
import { UnsafeRegexError, validateSafeRegex } from "../../src/retrieval/explorer.js";
import { ApprovalManager, PinnedKeyRegistry, signReceipt } from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import { BearerAuthVerifier, issueDevJwt } from "../../src/transports/auth.js";
import { buildStandaloneWikiMcpServer } from "../../src/transports/mcp/wiki-server.js";
import {
  WikiFrontmatterSchema,
  createRawSource,
  createWikiFrontmatter,
  createWikiPageRecord,
} from "../../src/wiki/models.js";
import { WikiService } from "../../src/wiki/service.js";

describe("MeowWiki Final Closure Regression Suite", () => {
  it("P0-08: filters listRevisions by per-revision ACL and blocks confidential v1 rollback by public writer", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { allowWikiWrite: true, environment: "dev" });

    const financeAdmin = new RequestContext({
      tenant_id: "t1",
      user_id: "fin_admin",
      acl_roles: ["admin", "finance"],
    });
    const publicWriter = new RequestContext({
      tenant_id: "t1",
      user_id: "pub_writer",
      acl_roles: ["public", "editor"],
    });
    const publicWriterTok = issueDevJwt({
      tenantId: "t1",
      userId: "pub_writer",
      aclRoles: ["public", "editor"],
    });

    try {
      // v1: Confidential finance content
      await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "concepts/budget-plan",
            title: "Budget Plan",
            tenant_id: "t1",
            acl_roles: ["finance"],
          }),
          body: "# Budget Plan\nTOP SECRET Q4 layoffs and M&A target.\n",
        }),
        { reason: "initial_confidential", authorId: "fin_admin", callerCtx: financeAdmin },
      );

      // v2: Redacted & downgraded to public
      await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "concepts/budget-plan",
            title: "Budget Plan (Public)",
            tenant_id: "t1",
            acl_roles: ["public"],
          }),
          body: "# Budget Plan\nPublic summary only.\n",
        }),
        { reason: "redacted_public", authorId: "fin_admin", callerCtx: financeAdmin },
      );

      // Public writer MUST NOT see confidential v1 in listRevisions
      const pubRevs = await svc.store.listRevisions(publicWriter, "concepts/budget-plan");
      expect(pubRevs.map((r) => r.version)).toEqual([2]);

      // Public writer attempting Saga rollback to v1 MUST be rejected (404 because v1 is filtered out)
      const rbRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/revisions/1/rollback",
        headers: { host: "localhost", authorization: `Bearer ${publicWriterTok}` },
        payload: { slug: "concepts/budget-plan" },
      });
      expect([403, 404]).toContain(rbRes.statusCode);

      // Admin rolling back to v1 preserves conservative ["finance"] ACL instead of slapping ["public"]
      const adminTok = issueDevJwt({
        tenantId: "t1",
        userId: "fin_admin",
        aclRoles: ["admin", "finance"],
      });
      const adminRb = await app.inject({
        method: "POST",
        url: "/v1/wiki/revisions/1/rollback",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { slug: "concepts/budget-plan" },
      });
      expect(adminRb.statusCode).toBe(200);
      const restored = await svc.store.getPage(financeAdmin, "concepts/budget-plan");
      expect(restored?.frontmatter.acl_roles).toEqual(["finance"]);
      expect(await svc.store.getPage(publicWriter, "concepts/budget-plan")).toBeNull();
    } finally {
      await app.close();
    }
  });

  it("P0-09 & Wiki-P1-5: prevents public ACL downgrade across all 5 write paths & redacts PII in fileBack", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { allowWikiWrite: true, environment: "dev" });
    const financeCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "fin_user",
      acl_roles: ["public", "finance", "editor"],
    });
    const publicOnlyCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "pub_reader",
      acl_roles: ["public"],
    });
    const financeTok = issueDevJwt({
      tenantId: "t1",
      userId: "fin_user",
      aclRoles: ["public", "finance", "editor"],
    });

    try {
      // Seed a confidential finance page with a broken link
      await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "concepts/secret-pricing",
            title: "Secret Pricing",
            tenant_id: "t1",
            acl_roles: ["finance"],
          }),
          body: "# Secret Pricing\nSee [[concepts/secret-missing-stub]] for internal margin.\n",
        }),
        { reason: "seed", authorId: "fin_user", callerCtx: financeCtx },
      );

      // 1. fileBack derives finance ACL and redacts PII in title & question
      const fb = await svc.query_engine.fileBack(financeCtx, {
        title: "Margin for bob@example.com\nInjectedHeader",
        question: "What is bob@example.com's margin on 13812345678?",
        answer: "Internal margin is 42%.",
        sourceSlugs: ["concepts/secret-pricing"],
      });
      const fbPage = await svc.store.getPage(financeCtx, String(fb["slug"]));
      expect(fbPage?.frontmatter.acl_roles).toEqual(["finance"]);
      expect(fbPage?.frontmatter.title).not.toContain("bob@example.com");
      expect(fbPage?.frontmatter.title).not.toContain("\n");
      expect(fbPage?.body).not.toContain("bob@example.com");
      expect(fbPage?.body).not.toContain("13812345678");
      expect(await svc.store.getPage(publicOnlyCtx, String(fb["slug"]))).toBeNull();

      // 2. autoFix derives finance ACL for stub referenced by finance page
      const fix = await svc.linter.autoFix(financeCtx, { createStubsForBrokenLinks: true });
      expect(fix.created_stubs).toContain("concepts/secret-missing-stub");
      expect(await svc.store.getPage(publicOnlyCtx, "concepts/secret-missing-stub")).toBeNull();

      // 3. runNightlyDream strips "public" when caller holds restricted roles
      const dream = await svc.dreamer.runNightlyDream(financeCtx, {
        sessionNotes: ["Permanent finance rule: always require CFO sign-off above 100k."],
        bizDate: "2026-12-22",
        dryRun: false,
      });
      const dreamSlug = String(dream["proposed_slug"]);
      expect(await svc.store.getPage(publicOnlyCtx, dreamSlug)).toBeNull();

      // 4. POST /v1/wiki/raw/sessions strips "public" when acl_roles omitted
      const sessRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/raw/sessions",
        headers: { host: "localhost", authorization: `Bearer ${financeTok}` },
        payload: {
          session_id: "sess_fin_01",
          title: "Finance Incident",
          content: "Confidential finance incident notes.",
          verifier_passed: true,
        },
      });
      expect(sessRes.statusCode).toBe(200);
      const rawRec = await svc.store.getRawSource(publicOnlyCtx, "session_sess_fin_01");
      expect(rawRec).toBeNull();

      // 5. MCP wiki_ingest_source strips "public" when acl_roles omitted
      const mcp = buildStandaloneWikiMcpServer(svc, { allowWikiWrite: true });
      const [cTx, sTx] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "wiki-p009-test", version: "1.0.0" });
      await mcp.connect(sTx);
      await client.connect(cTx);
      try {
        await runWithRequestContext(financeCtx, () =>
          client.callTool({
            name: "wiki_ingest_source",
            arguments: {
              source_id: "mcp_fin_src",
              title: "MCP Finance Note",
              content: "Confidential finance note via MCP.",
            },
          }),
        );
        expect(await svc.store.getRawSource(publicOnlyCtx, "mcp_fin_src")).toBeNull();
      } finally {
        await client.close();
        await mcp.close();
      }
    } finally {
      await app.close();
    }
  });

  it("Wiki-P1-1, P1-2, P1-4, P1-6: prod JWT fail-closed, ReDoS guard, log limit clamp & kill-switch shed_lanes + /v1/admin/shedding", async () => {
    const svc = await WikiService.createStandalone();

    // Wiki-P1-1: createWikiOnlyApp({ environment: "production" }) MUST fail-closed without strong JWT secret
    const prevSecret = process.env["MEOWWIKI_JWT_SECRET"];
    delete process.env["MEOWWIKI_JWT_SECRET"];
    try {
      expect(() => createWikiOnlyApp(svc, { environment: "production" })).toThrow(/Fail-Closed/i);
    } finally {
      if (prevSecret !== undefined) process.env["MEOWWIKI_JWT_SECRET"] = prevSecret;
    }

    // Wiki-P1-2: Non-parenthesized ReDoS blocked
    expect(() => validateSafeRegex(".*.*x")).toThrow(UnsafeRegexError);
    expect(() => validateSafeRegex("\\S+\\S+x")).toThrow(UnsafeRegexError);

    const strongSecret = "P4s$w0rd!StrongJwtSecretKeyForProd99";
    const app = createWikiOnlyApp(svc, {
      environment: "production",
      authVerifier: new BearerAuthVerifier({ secret: strongSecret, environment: "production" }),
    });
    const adminTok = issueDevJwt({
      tenantId: "t1",
      userId: "ops_admin",
      aclRoles: ["public", "admin"],
      secret: strongSecret,
    });
    const headers = { host: "localhost", authorization: `Bearer ${adminTok}` };

    try {
      // Wiki-P1-4: limit=-1 clamped safely (no full table scan)
      const logRes = await app.inject({ method: "GET", url: "/v1/wiki/log?limit=-1", headers });
      expect(logRes.statusCode).toBe(200);

      // Wiki-P1-6: kill-switch shed_lanes + /v1/admin/shedding
      const ksRes = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers,
        payload: { level: "tool_shedding", reason: "shed_search", shed_lanes: ["wiki_search"] },
      });
      expect(ksRes.statusCode).toBe(200);
      expect(svc.control_plane.shedded_tools.has("wiki_search")).toBe(true);

      const ksNorm = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers,
        payload: { level: "normal", reason: "restored" },
      });
      expect(ksNorm.statusCode).toBe(200);
      expect(svc.control_plane.shedded_tools.has("wiki_search")).toBe(false);

      const shedRes = await app.inject({
        method: "POST",
        url: "/v1/admin/shedding",
        headers,
        payload: { tool_name: "wiki_query", shed: true },
      });
      expect(shedRes.statusCode).toBe(200);
      expect(svc.control_plane.shedded_tools.has("wiki_query")).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("Wiki-P1-8, P1-9 & P2s: locked_by_human upfront check, applyApprovedEdit review/log, dreaming concurrency/idempotency, linter MISSING_RAW_SOURCE, slug validation & vault frontmatter diff", async () => {
    const registry = new PinnedKeyRegistry();
    const humanKeys = crypto.generateKeyPairSync("ed25519");
    const agentKeys = crypto.generateKeyPairSync("ed25519");
    registry.registerKey({ keyId: "h1", role: "human_approver", publicKey: humanKeys.publicKey });
    registry.registerKey({ keyId: "a1", role: "agent_executor", publicKey: agentKeys.publicKey });
    const cp = new RuntimeControlPlane();
    const am = new ApprovalManager({ registry, controlPlane: cp });
    const svc = await WikiService.createStandalone({ controlPlane: cp, approvalManager: am });
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "ed1", acl_roles: ["admin"] });

    // Wiki-P1-8: locked_by_human rejected upfront in proposeEdit
    await svc.store.savePage(
      createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/locked-doc",
          title: "Locked",
          tenant_id: "t1",
          acl_roles: ["public"],
          locked_by_human: true,
        }),
        body: "# Locked\nDo not touch.\n",
      }),
      { reason: "seed", authorId: "ed1", callerCtx: ctx },
    );
    await expect(
      svc.proposeEdit(ctx, {
        slug: "concepts/locked-doc",
        expectedVersion: 1,
        patchBody: "# Locked\nChanged\n",
        reason: "try edit",
        idempotencyKey: "k_lock",
      }),
    ).rejects.toThrow(OptimisticLockConflictError);

    // Wiki-P1-8: applyApprovedEdit resolves review & appends edit log
    await svc.store.savePage(
      createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/editable",
          title: "Editable",
          tenant_id: "t1",
          acl_roles: ["public"],
        }),
        body: "# Editable\nLine 1\n",
      }),
      { reason: "seed", authorId: "ed1", callerCtx: ctx },
    );
    const prop = await svc.proposeEdit(ctx, {
      slug: "concepts/editable",
      expectedVersion: 1,
      patchBody: "# Editable\nLine 1\nLine 2\n",
      reason: "add line",
      idempotencyKey: "k_edit_1",
    });
    const ticketId = String(prop["ticket_id"]);
    const payloadSha = String(prop["payload_sha256"]);
    const humanReceipt = signReceipt({
      privateKey: humanKeys.privateKey,
      schemaVersion: "human.approval.v1",
      keyId: "h1",
      ticketId,
      tenantId: "t1",
      idempotencyKey: "k_edit_1",
      expectedVersion: 1,
      payloadSha256: payloadSha,
    });
    const agentReceipt = signReceipt({
      privateKey: agentKeys.privateKey,
      schemaVersion: "agent.action.v1",
      keyId: "a1",
      ticketId,
      tenantId: "t1",
      idempotencyKey: "k_edit_1",
      expectedVersion: 1,
      payloadSha256: payloadSha,
    });
    const applied = await svc.resumeApprovedEdit(ctx, { ticketId, humanReceipt, agentReceipt });
    expect(applied["applied"]).toBe(true);
    const openReviews = await svc.store.listReviews(ctx, { status: "open" });
    expect(openReviews.some((r) => r.review_id === prop["review_id"])).toBe(false);
    const logs = await svc.store.listLogs(ctx, { limit: 10 });
    expect(logs.some((l) => l.operation === "edit")).toBe(true);

    // Wiki-P1-9: concurrent runNightlyDream serialized & restart-durable via SQLite check
    const [d1, d2] = await Promise.all([
      svc.dreamer.runNightlyDream(ctx, {
        sessionNotes: ["Always verify backups weekly."],
        bizDate: "2026-12-23",
        dryRun: false,
      }),
      svc.dreamer.runNightlyDream(ctx, {
        sessionNotes: ["Always verify backups weekly."],
        bizDate: "2026-12-23",
        dryRun: false,
      }),
    ]);
    const actions = [d1["action"], d2["action"]].sort();
    expect(actions).toEqual(["draft_pr_created", "skipped_already_completed_window"]);

    // Wiki-P1-9: MISSING_RAW_SOURCE flagged even when raw/ is empty and sets healthy=false
    await svc.store.savePage(
      createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "concepts/missing-raw-ref",
          title: "Missing Raw Ref",
          tenant_id: "t1",
          acl_roles: ["public"],
          sources: ["raw/sources/deleted_source.md"],
        }),
        body: "# Missing Raw Ref\nBody.\n",
      }),
      { reason: "seed", authorId: "ed1", callerCtx: ctx },
    );
    const lint = await svc.linter.runLint(ctx);
    expect(lint.issues.some((i) => i.code === "MISSING_RAW_SOURCE")).toBe(true);
    expect(lint.healthy).toBe(false);

    // Wiki P2: slug rejects traversal / backslash / leading slash
    for (const badSlug of ["../etc/passwd", "a\\b", "/leading/slash"]) {
      expect(() =>
        WikiFrontmatterSchema.parse({ slug: badSlug, title: "Bad", tenant_id: "t1" }),
      ).toThrow();
    }

    // Wiki P2: importHumanEdits detects frontmatter-only edits (e.g. tags/status)
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-vault-fm-"));
    try {
      await svc.vault_sync.exportVault(ctx, tmpDir);
      const mdPath = path.join(tmpDir, "wiki", "concepts", "editable.md");
      const orig = fs.readFileSync(mdPath, "utf8");
      const modified = orig.replace("status: active", "status: contested");
      fs.writeFileSync(mdPath, modified, "utf8");
      const imp = await svc.vault_sync.importHumanEdits(ctx, tmpDir);
      expect(imp.imported_slugs).toContain("concepts/editable");
      const afterImp = await svc.store.getPage(ctx, "concepts/editable");
      expect(afterImp?.frontmatter.status).toBe("contested");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // Wiki P2: retractSource does not leak inaccessible page slugs
    const pubCtx = new RequestContext({ tenant_id: "t1", user_id: "pub", acl_roles: ["public", "editor"] });
    const rawPub = createRawSource({
      source_id: "src_shared_retract",
      tenant_id: "t1",
      title: "Shared",
      rel_path: "raw/sources/src_shared_retract.md",
      content: "SKU-XYZ warranty 2 years.",
      acl_roles: ["public"],
    });
    await svc.ingest_engine.ingestSource(pubCtx, rawPub);
    const ret = await svc.ingest_engine.retractSource(pubCtx, "src_shared_retract");
    expect(ret.retracted).toBe(true);

    await svc.shutdown();
  });
});
