/**
 * Wave R2 Hardening Regression Suite for MeowWiki:
 * Covers all P0 & P1 security, isolation, correctness, and Node 24+ native fixes.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../../src/cli.js";
import { MeowWikiClient } from "../../src/client/wiki-client.js";
import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  CitationVerificationError,
  PromptInjectionBlockedError,
  TenantAccessDeniedError,
} from "../../src/domain/errors.js";
import { createChunk, createRetrievedEvidence } from "../../src/domain/models.js";
import { passPowK } from "../../src/evals/metrics.js";
import { RemoteRagFallbackClient } from "../../src/integrations/rag-fallback.js";
import { VerbatimCitationGate } from "../../src/retrieval/citation-gate.js";
import {
  ApprovalManager,
  PinnedKeyRegistry,
  ReceiptVerificationError,
  signReceipt,
} from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { DualEndPIIGateway } from "../../src/security/pii.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import {
  DEFAULT_DEV_JWT_SECRET,
  extractHostnameFromHostHeader,
  issueDevJwt,
  resolveJwtSecret,
} from "../../src/transports/auth.js";
import { buildStandaloneWikiMcpServer } from "../../src/transports/mcp/wiki-server.js";
import {
  WikiSchemaError,
  createRawSource,
  createWikiFrontmatter,
  createWikiPageRecord,
  createWikiReviewItem,
  safeLoadFrontmatterYaml,
} from "../../src/wiki/models.js";
import {
  PostgresWikiStore,
  loadPgWikiSchemaSql,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/wiki/postgres-store.js";
import { WikiService } from "../../src/wiki/service.js";
import { buildZipBuffer, parseZipEntries } from "../../src/wiki/skill-exporter.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";
import { ObsidianVaultSync } from "../../src/wiki/vault.js";

function extractToolJson(res: Record<string, unknown>): Record<string, unknown> {
  if (res["structuredContent"] && typeof res["structuredContent"] === "object") {
    return res["structuredContent"] as Record<string, unknown>;
  }
  const content = res["content"] as Array<{ text?: string }> | undefined;
  return JSON.parse(content?.[0]?.text ?? "{}") as Record<string, unknown>;
}

describe("Wave R2 MeowWiki Security, Isolation & Node 24+ Hardening", () => {
  it("P0-2: fails closed on prod JWT secrets and enforces IPv6/empty-Host DNS rebinding guard", async () => {
    expect(() => resolveJwtSecret(undefined, { NODE_ENV: "production" })).toThrow(/Fail-Closed/i);
    expect(() => resolveJwtSecret(DEFAULT_DEV_JWT_SECRET, { MEOWWIKI_ENV: "production" })).toThrow(
      /Fail-Closed/i,
    );
    expect(() => resolveJwtSecret("short-weak", { MEOWWIKI_ENVIRONMENT: "prod" })).toThrow(
      /FAIL_CLOSED_SECRET_VIOLATION/,
    );
    expect(() => resolveJwtSecret(undefined, { MEOW_ENV: "staging" })).toThrow(/Fail-Closed/i);

    const strongSecret = "X8q!mR4vL9nK2pW7zT5yB3cD6fG1hJ0sA";
    expect(
      resolveJwtSecret(undefined, {
        NODE_ENV: "production",
        MEOWWIKI_JWT_SECRET: strongSecret,
      }),
    ).toBe(strongSecret);

    // IPv6 Host parsing & empty/malformed Host fail-closed
    expect(extractHostnameFromHostHeader("[::1]:8020")).toBe("::1");
    expect(extractHostnameFromHostHeader("localhost:8020")).toBe("localhost");
    expect(extractHostnameFromHostHeader("")).toBeNull();
    expect(extractHostnameFromHostHeader("   ")).toBeNull();
    expect(extractHostnameFromHostHeader(undefined)).toBeNull();
    expect(extractHostnameFromHostHeader("user@localhost:8020")).toBeNull();

    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { allowedHosts: ["localhost", "::1"] });
    try {
      const ipv6Ok = await app.inject({
        method: "GET",
        url: "/.well-known/agent-card.json",
        headers: { host: "[::1]:8020" },
      });
      expect(ipv6Ok.statusCode).toBe(200);

      const blankHost = await app.inject({
        method: "GET",
        url: "/.well-known/agent-card.json",
        headers: { host: "   " },
      });
      expect(blankHost.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("P0-3: isolates MCP continuation_token per (tenantId, userId), uses 128-bit tokens & guards unhandled rejections", async () => {
    const svc = await WikiService.createStandalone();
    svc.mcp_chunk_timeout_seconds = 0.01;

    const ctxA = new RequestContext({ tenant_id: "tenant_a", user_id: "alice", acl_roles: ["public"] });
    const ctxB = new RequestContext({ tenant_id: "tenant_b", user_id: "bob", acl_roles: ["public"] });

    let resolveSlow!: (v: Awaited<ReturnType<typeof svc.query_engine.query>>) => void;
    const origQuery = svc.query_engine.query.bind(svc.query_engine);
    svc.query_engine.query = async () =>
      new Promise((resolve) => {
        resolveSlow = resolve;
      });

    const mcp = buildStandaloneWikiMcpServer(svc, { allowWikiWrite: false });
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-r2-cont", version: "1.0.0" });
    await mcp.connect(serverTx);
    await client.connect(clientTx);

    try {
      const firstRaw = await runWithRequestContext(
        ctxA,
        async () =>
          (await client.callTool({
            name: "wiki_query",
            arguments: { question: "slow query" },
          })) as Record<string, unknown>,
      );
      const first = extractToolJson(firstRaw);
      expect(first["status"]).toBe("in_progress");
      const token = String(first["continuation_token"]);
      expect(token.startsWith("wcont_")).toBe(true);
      expect(token.length).toBeGreaterThanOrEqual(24);

      // Cross-tenant hijack attempt MUST fail
      const crossTenantRes = (await runWithRequestContext(ctxB, async () =>
        client.callTool({
          name: "wiki_query",
          arguments: { question: "slow query", continuation_token: token },
        }),
      )) as Record<string, unknown>;
      expect(crossTenantRes["isError"]).toBe(true);
      expect(JSON.stringify(crossTenantRes["content"])).toMatch(/continuation_token/);

      // Same-tenant different-user hijack attempt MUST fail
      const ctxAOtherUser = new RequestContext({
        tenant_id: "tenant_a",
        user_id: "eve",
        acl_roles: ["public"],
      });
      expect(svc.getQueryTask(token, ctxAOtherUser)).toBeUndefined();

      // Original owner completes cleanly
      resolveSlow({
        run_id: ctxA.run_id,
        question: "slow query",
        answer: "Authorized answer",
        citations: [],
        consulted_slugs: [],
        raw_sources_checked: [],
        hop_count: 1,
        bm25_short_circuit: false,
        refused: false,
        refusal_reason: null,
        needs_human_verification: false,
        verification_warnings: [],
      });
      svc.mcp_chunk_timeout_seconds = 5.0;
      const resumedRaw = await runWithRequestContext(
        ctxA,
        async () =>
          (await client.callTool({
            name: "wiki_query",
            arguments: { question: "slow query", continuation_token: token },
          })) as Record<string, unknown>,
      );
      const resumed = extractToolJson(resumedRaw);
      expect(resumed["status"]).toBe("completed");
      expect(resumed["answer"]).toBe("Authorized answer");

      // Background task rejection does NOT trigger unhandledRejection in Node 24+
      let unhandled = false;
      const onUnhandled = (): void => {
        unhandled = true;
      };
      process.once("unhandledRejection", onUnhandled);
      const failingTask = Promise.reject(new Error("simulated background crash"));
      svc.registerQueryTask("wcont_fail_test", failingTask, ctxA);
      await new Promise((r) => setTimeout(r, 20));
      process.removeListener("unhandledRejection", onUnhandled);
      expect(unhandled).toBe(false);
    } finally {
      svc.query_engine.query = origQuery;
      await client.close();
      await mcp.close();
      await svc[Symbol.asyncDispose]();
    }
  });

  it("P0-4: verifies PG16 FORCE RLS + WITH CHECK on all 7 tables, PG write ACL guard, CLI env & /readyz 503", async () => {
    const schemaSql = await loadPgWikiSchemaSql();
    for (const tbl of [
      "wiki_raw_sources",
      "wiki_pages",
      "wiki_page_links",
      "wiki_contributions",
      "wiki_page_revisions",
      "wiki_review_queue",
      "wiki_log_entries",
    ]) {
      expect(schemaSql).toMatch(new RegExp(`ALTER TABLE\\s+${tbl}\\s+FORCE ROW LEVEL SECURITY`));
    }
    expect((schemaSql.match(/WITH CHECK/g) ?? []).length).toBeGreaterThanOrEqual(7);

    // PG store upsertPage simulates real PG16 FORCE RLS filtering on app.tenant_id & app.acl_roles:
    // inspecting with admin bind reveals the ["finance"] row so TypeScript cleanly rejects with 403 TenantAccessDeniedError!
    const executed: Array<{ sql: string; params?: readonly unknown[] }> = [];
    const storedRows = [
      {
        tenant_id: "t1",
        slug: "decisions/secret-budget",
        version: 2,
        acl_roles: ["finance"],
      },
    ];
    let rlsTenant = "";
    let rlsRoles: string[] = [];
    const fakeClient: PgClientLike = {
      async query(sql: string, params?: readonly unknown[]) {
        executed.push({ sql: sql.trim(), params });
        if (sql.includes("set_config('app.tenant_id'")) {
          rlsTenant = String(params?.[0] ?? "");
          return { rows: [] };
        }
        if (sql.includes("set_config('app.acl_roles'")) {
          rlsRoles = String(params?.[0] ?? "")
            .split(",")
            .map((r) => r.trim())
            .filter(Boolean);
          return { rows: [] };
        }
        if (sql.includes("FROM wiki_pages WHERE tenant_id = $1 AND slug = $2 FOR UPDATE")) {
          // Enforce real PG16 FORCE RLS visibility predicate
          const matching = storedRows.filter((row) => {
            if (!rlsTenant || row.tenant_id !== rlsTenant) return false;
            if (row.tenant_id !== params?.[0] || row.slug !== params?.[1]) return false;
            return (
              row.acl_roles.includes("public") ||
              rlsRoles.includes("admin") ||
              row.acl_roles.some((r) => rlsRoles.includes(r))
            );
          });
          return { rows: matching.map((m) => ({ version: m.version, acl_roles: m.acl_roles })) };
        }
        return { rows: [] };
      },
      release() {},
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
      async end() {},
    };
    const pgStore = new PostgresWikiStore("postgresql://fake", { pool: fakePool });
    const pubCtx = new RequestContext({ tenant_id: "t1", user_id: "u_pub", acl_roles: ["public"] });
    const page = createWikiPageRecord({
      frontmatter: createWikiFrontmatter({
        slug: "decisions/secret-budget",
        title: "Attempted Overwrite",
        type: "decision",
        tenant_id: "t1",
        acl_roles: ["public"],
      }),
      body: "overwritten",
    });
    await expect(pgStore.upsertPage(page, { callerCtx: pubCtx })).rejects.toThrow(
      TenantAccessDeniedError,
    );
    expect(
      executed.some((e) => e.sql.includes("set_config('app.acl_roles'") && e.params?.[0] === "admin"),
    ).toBe(true);
    expect(executed.some((e) => e.sql.includes("INSERT INTO wiki_pages"))).toBe(false);
    await pgStore[Symbol.asyncDispose]();

    // CLI honors MEOWWIKI_HOST, MEOWWIKI_PORT, MEOWWIKI_SQLITE_PATH
    const parsed = parseCliArgs(["serve"], {
      MEOWWIKI_HOST: "0.0.0.0",
      MEOWWIKI_PORT: "8099",
      MEOWWIKI_SQLITE_PATH: "/tmp/custom-wiki.db",
    });
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.args.host).toBe("0.0.0.0");
      expect(parsed.args.port).toBe(8099);
      expect(parsed.args.sqlitePath).toBe("/tmp/custom-wiki.db");
    }

    // /readyz returns 503 when ready === false
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc);
    try {
      const okRz = await app.inject({ method: "GET", url: "/readyz", headers: { host: "localhost" } });
      expect(okRz.statusCode).toBe(200);

      svc.ready = false;
      const failRz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "localhost" },
      });
      expect(failRz.statusCode).toBe(503);
      expect(failRz.json()["ready"]).toBe(false);
    } finally {
      await app.close();
    }
  });

  it("P0-6: blocks ASI06 string coercion, cross-ACL overwrites, restricted log/review leaks & namespaces vault exports", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-r2-p06-"));
    const svc = await WikiService.createStandalone({ dbPath: path.join(tmpDir, "nested", "dir", "wiki.db") });
    const exportRoot = path.join(tmpDir, "vault_exports");
    const app = createWikiOnlyApp(svc, { vaultExportRoot: exportRoot });

    const finCtx = new RequestContext({
      tenant_id: "tenant_iso",
      user_id: "fin_user",
      acl_roles: ["finance", "admin"],
    });
    const pubCtx = new RequestContext({
      tenant_id: "tenant_iso",
      user_id: "pub_user",
      acl_roles: ["public"],
    });
    const finTok = issueDevJwt({
      tenantId: "tenant_iso",
      userId: "fin_user",
      aclRoles: ["finance", "admin"],
    });
    const pubTok = issueDevJwt({
      tenantId: "tenant_iso",
      userId: "pub_user",
      aclRoles: ["public"],
    });
    const engTok = issueDevJwt({
      tenantId: "tenant_iso",
      userId: "eng_user",
      aclRoles: ["public", "engineer"],
    });
    const tenantBAdminTok = issueDevJwt({
      tenantId: "tenant_b",
      userId: "admin_b",
      aclRoles: ["public", "admin"],
    });

    try {
      // 1. ASI06 strict Zod: string "false" for verifier_passed MUST return 422 (NOT truthy bypass!)
      const stringFalseRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/raw/sessions",
        headers: { host: "localhost", authorization: `Bearer ${engTok}` },
        payload: {
          session_id: "s_bypass",
          title: "Bypass Attempt",
          content: "Should be rejected",
          thread_polluted: false,
          verifier_passed: "false",
        },
      });
      expect(stringFalseRes.statusCode).toBe(422);

      const probeExtraField = await app.inject({
        method: "POST",
        url: "/v1/wiki/probe",
        headers: { host: "localhost", authorization: `Bearer ${pubTok}` },
        payload: { query: "test", unexpected: true },
      });
      expect(probeExtraField.statusCode).toBe(422);

      // 2. Finance user ingests restricted source -> creates restricted page, log & review
      const finIngest = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: { host: "localhost", authorization: `Bearer ${finTok}` },
        payload: {
          source_id: "src_fin_secret",
          title: "Confidential Margin Plan",
          category: "finance",
          acl_roles: ["finance"],
          content: "# Margin Plan\nFIN-900 margin floor is 42%.\n",
          auto_compile: true,
        },
      });
      expect(finIngest.statusCode).toBe(201);

      // Authorized writer without finance role tries to overwrite finance raw source -> 403 TENANT_ACCESS_DENIED!
      const overwriteRaw = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: { host: "localhost", authorization: `Bearer ${engTok}` },
        payload: {
          source_id: "src_fin_secret",
          title: "Hijacked Public Title",
          category: "general",
          acl_roles: ["public"],
          content: "Hijacked content",
          auto_compile: false,
        },
      });
      expect(overwriteRaw.statusCode).toBe(403);
      expect(overwriteRaw.json()["error"]).toBe("TENANT_ACCESS_DENIED");

      const stillSecret = await svc.store.getRawSource(finCtx, "src_fin_secret");
      expect(stillSecret?.content).toContain("42%");
      expect(await svc.store.getRawSource(pubCtx, "src_fin_secret")).toBeNull();

      // 3. Public caller tries to overwrite restricted page via ObsidianVaultSync.importHumanEdits -> 403!
      const fakeVault = path.join(tmpDir, "attacker_vault");
      fs.mkdirSync(path.join(fakeVault, "wiki", "sources"), { recursive: true });
      const forgedPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "sources/src_fin_secret",
          title: "Forged Public Copy",
          type: "source",
          tenant_id: "tenant_iso",
          acl_roles: ["public"],
        }),
        body: "Hijacked via vault import",
      });
      fs.writeFileSync(
        path.join(fakeVault, "wiki", "sources", "src_fin_secret.md"),
        forgedPage.markdown,
        "utf8",
      );
      await expect(new ObsidianVaultSync(svc.store).importHumanEdits(pubCtx, fakeVault)).rejects.toThrow(
        TenantAccessDeniedError,
      );

      // 4. Public caller running autoFix on a red link pointing to a restricted finance page MUST NOT overwrite it!
      await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "concepts/public-ref",
            title: "Public Ref",
            type: "concept",
            tenant_id: "tenant_iso",
            acl_roles: ["public"],
          }),
          body: "# Public Ref\nSee [[sources/src_fin_secret]].\n",
        }),
      );
      const fixRes = await svc.linter.autoFix(pubCtx, { createStubsForBrokenLinks: true });
      expect(fixRes.created_stubs).not.toContain("sources/src_fin_secret");
      const finPageAfterFix = await svc.store.getPage(finCtx, "sources/src_fin_secret");
      expect(finPageAfterFix?.frontmatter.acl_roles).toEqual(["finance"]);

      // 5. Logs & Reviews ACL filtering + sweepReviews isolation
      const pubLogs = await svc.store.renderLogMd(pubCtx);
      expect(pubLogs).not.toContain("src_fin_secret");
      const finLogs = await svc.store.renderLogMd(finCtx);
      expect(finLogs).toContain("src_fin_secret");

      const finReview = await svc.store.createReview(
        createWikiReviewItem({
          tenant_id: "tenant_iso",
          kind: "stale",
          slug: "sources/src_fin_secret",
          summary: "Secret finance review item",
          acl_roles: ["finance"],
        }),
      );
      expect(await svc.store.listReviews(pubCtx, { status: "open" })).toEqual([]);
      expect((await svc.store.listReviews(finCtx, { status: "open" })).map((r) => r.review_id)).toContain(
        finReview.review_id,
      );
      expect(await svc.store.resolveReview(pubCtx, finReview.review_id)).toBe(false);

      // sweepReviews by public caller MUST NOT sweep finance review!
      await svc.linter.sweepReviews(pubCtx);
      expect((await svc.store.listReviews(finCtx, { status: "open" })).map((r) => r.review_id)).toContain(
        finReview.review_id,
      );

      // 6. Obsidian Vault export is namespaced under tenant_id
      const expA = await app.inject({
        method: "POST",
        url: "/v1/wiki/export/obsidian-vault",
        headers: { host: "localhost", authorization: `Bearer ${finTok}` },
        payload: { vault_dir: "shared_vault" },
      });
      const expB = await app.inject({
        method: "POST",
        url: "/v1/wiki/export/obsidian-vault",
        headers: { host: "localhost", authorization: `Bearer ${tenantBAdminTok}` },
        payload: { vault_dir: "shared_vault" },
      });
      expect(expA.statusCode).toBe(200);
      expect(expB.statusCode).toBe(200);
      expect(expA.json()["vault_dir"]).not.toBe(expB.json()["vault_dir"]);
      expect(String(expA.json()["vault_dir"])).toContain("tenant_iso");
      expect(String(expB.json()["vault_dir"])).toContain("tenant_b");
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P1: enforces 3-tier kill switch across REST, MCP resources & wiki_file_back", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { allowWikiWrite: true });
    const adminTok = issueDevJwt({
      tenantId: "tenant_ks",
      userId: "admin_ks",
      aclRoles: ["public", "admin"],
    });
    const hdrs = { host: "localhost", authorization: `Bearer ${adminTok}` };

    const mcp = buildStandaloneWikiMcpServer(svc, { allowWikiWrite: true });
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-r2-ks", version: "1.0.0" });
    await mcp.connect(serverTx);
    await client.connect(clientTx);

    try {
      // Seed 1 page
      const seed = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: hdrs,
        payload: {
          source_id: "src_ks_1",
          title: "Kill Switch Spec",
          content: "# Kill Switch Spec\nKS-100 runs at 24V.\n",
          acl_roles: ["public"],
        },
      });
      expect(seed.statusCode).toBe(201);

      // 1. degraded_read_only: reads succeed (200), ALL mutating REST routes & MCP wiki_file_back blocked (503/McpError)
      const setRo = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: hdrs,
        payload: { level: "degraded_read_only", reason: "drill" },
      });
      expect(setRo.statusCode).toBe(200);

      expect((await app.inject({ method: "GET", url: "/v1/wiki/index", headers: hdrs })).statusCode).toBe(
        200,
      );
      const searchRo = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers: hdrs,
        payload: { query: "KS-100" },
      });
      expect(searchRo.statusCode).toBe(200);
      // Verify search hit contract includes version and line_count
      const firstHit = (searchRo.json()["hits"] as Array<Record<string, unknown>>)[0]!;
      expect(typeof firstHit["version"]).toBe("number");
      expect(typeof firstHit["line_count"]).toBe("number");

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/file-back",
            headers: hdrs,
            payload: { title: "T", question: "Q", answer: "A", source_slugs: [] },
          })
        ).statusCode,
      ).toBe(503);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/lint/autofix",
            headers: hdrs,
            payload: {},
          })
        ).statusCode,
      ).toBe(503);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/dream",
            headers: hdrs,
            payload: { session_notes: ["Important durable rule note"], dry_run: false },
          })
        ).statusCode,
      ).toBe(503);
      expect(
        (
          await app.inject({
            method: "DELETE",
            url: "/v1/wiki/sources/src_ks_1",
            headers: hdrs,
          })
        ).statusCode,
      ).toBe(503);

      const mcpFileBackRo = (await client.callTool({
        name: "wiki_file_back",
        arguments: { title: "T", question: "Q", answer: "A", source_slugs: [] },
      })) as Record<string, unknown>;
      expect(mcpFileBackRo["isError"]).toBe(true);
      expect(JSON.stringify(mcpFileBackRo["content"])).toContain("wiki_file_back");

      // 2. global_kill: blocks REST reads AND all MCP wiki://* resources
      const setKill = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: hdrs,
        payload: { level: "global_kill", reason: "emergency" },
      });
      expect(setKill.statusCode).toBe(200);

      expect((await app.inject({ method: "GET", url: "/v1/wiki/index", headers: hdrs })).statusCode).toBe(
        503,
      );
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/wiki/search",
            headers: hdrs,
            payload: { query: "KS-100" },
          })
        ).statusCode,
      ).toBe(503);
      await expect(client.readResource({ uri: "wiki://index" })).rejects.toThrow();
      await expect(client.readResource({ uri: "wiki://log" })).rejects.toThrow();
      await expect(client.readResource({ uri: "wiki://sub-index/entities" })).rejects.toThrow();
      await expect(client.readResource({ uri: "wiki://page/entities/ks-100" })).rejects.toThrow();
      await expect(client.readResource({ uri: "wiki://raw/src_ks_1" })).rejects.toThrow();

      // Health & kill-switch recovery remain reachable
      expect((await app.inject({ method: "GET", url: "/healthz", headers: { host: "localhost" } })).statusCode).toBe(
        200,
      );
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: hdrs,
            payload: { level: "normal", reason: "recovered" },
          })
        ).statusCode,
      ).toBe(200);
    } finally {
      await client.close();
      await mcp.close();
      await app.close();
    }
  });

  it("P1: hardens PII counter/citation redaction, CitationGate, Approval receipts, URL decode, skill_name/biz_date, ZIP bomb, ACL retract, CJK fileBack, YAML AST, passPowK & redirect:manual", async () => {
    // 1. PII placeholder counter does NOT overwrite <PHONE_2>
    const pii = new DualEndPIIGateway();
    const piiRes = await pii.redactForLlm("Call 13900001111 now", {
      existingMap: { "<PHONE_2>": "13811112222" },
    });
    expect(piiRes.placeholder_map["<PHONE_2>"]).toBe("13811112222");
    expect(piiRes.placeholder_map["<PHONE_3>"]).toBe("13900001111");

    // 2. QueryEngine redacts PII inside citations[].verbatim_quote too
    const svc = await WikiService.createStandalone();
    const ctx = new RequestContext({
      tenant_id: "t_p1",
      user_id: "u1",
      acl_roles: ["public", "finance", "engineer"],
    });
    try {
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_contact",
          tenant_id: "t_p1",
          title: "On-Call Contact Spec",
          rel_path: "raw/sources/src_contact.md",
          content: "# On-Call\nMOD-888 emergency hotline is 13812345678 and ops@example.com.\n",
          acl_roles: ["public"],
        }),
      );
      const qRes = await svc.query_engine.query(ctx, "MOD-888 emergency hotline");
      expect(qRes.refused).toBe(false);
      expect(qRes.answer).not.toContain("13812345678");
      expect(qRes.citations.every((c) => !c.verbatim_quote.includes("13812345678"))).toBe(true);

      // 3. fileBack uses slugifySegment so distinct CJK titles never collide
      const fb1 = await svc.query_engine.fileBack(ctx, {
        title: "园区配电巡检指南",
        question: "配电怎么巡检？",
        answer: "每月检查一次",
        sourceSlugs: [],
      });
      const fb2 = await svc.query_engine.fileBack(ctx, {
        title: "应急备电维护规范",
        question: "备电怎么维护？",
        answer: "每季度放电测试",
        sourceSlugs: [],
      });
      expect(fb1["slug"]).not.toBe(fb2["slug"]);
      expect(String(fb1["slug"])).toMatch(/^syntheses\/doc-[a-f0-9]{8}$/);

      // 4. retractSource uses wiki_contributions per-slug so unrelated finance sources NEVER bleed into public pages
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_pub_part",
          tenant_id: "t_p1",
          title: "Public Spec",
          rel_path: "raw/sources/src_pub_part.md",
          content: "# Public\nRET-777 public dimensions 100mm.\n",
          acl_roles: ["public"],
        }),
      );
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_fin_part",
          tenant_id: "t_p1",
          title: "Finance Cost",
          rel_path: "raw/sources/src_fin_part.md",
          content: "# Finance\nRET-777 factory cost 88 USD.\n",
          acl_roles: ["finance"],
        }),
      );
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_extra_retract",
          tenant_id: "t_p1",
          title: "Temporary Note",
          rel_path: "raw/sources/src_extra_retract.md",
          content: "# Temp\nRET-777 temporary batch note.\n",
          acl_roles: ["public"],
        }),
      );
      await svc.ingest_engine.retractSource(ctx, "src_extra_retract");
      const pubOnlyCtx = new RequestContext({
        tenant_id: "t_p1",
        user_id: "pub_reader",
        acl_roles: ["public"],
      });
      // Public entity page rebuilds ONLY from its surviving contributor (src_pub_part), NOT unrelated src_fin_part
      const entRet = await svc.store.getPage(pubOnlyCtx, "entities/ret-777");
      expect(entRet).not.toBeNull();
      expect(entRet!.frontmatter.acl_roles).toEqual(["public"]);
      expect(entRet!.body).toContain("100mm");
      expect(entRet!.body).not.toContain("88 USD");
      // Finance entity page remains strictly isolated to ["finance"]
      expect(await svc.store.getPage(pubOnlyCtx, "entities/ret-777--finance")).toBeNull();
      expect((await svc.store.getPage(ctx, "entities/ret-777--finance"))?.frontmatter.acl_roles).toEqual([
        "finance",
      ]);
    } finally {
      await svc.shutdown();
    }

    // 5. CitationGate blocks <4 char quote, //, <url>, <img src>
    const gate = new VerbatimCitationGate();
    const chunk = createChunk({
      chunk_id: "c1",
      doc_id: "d1",
      tenant_id: "t1",
      title: "T",
      content: "Exact specification value is 420 ops/s.",
      acl_roles: ["public"],
    });
    const pool = new Map([["c1", createRetrievedEvidence({ chunk, score: 1.0 })]]);
    expect(() =>
      gate.verify({
        answer: "Answer ![leak](//evil.example/a.png)",
        citations: [{ doc_id: "d1", chunk_id: "c1", verbatim_quote: "420 ops/s" }],
        evidencePool: pool,
      }),
    ).toThrow(PromptInjectionBlockedError);
    expect(() =>
      gate.verify({
        answer: "Answer ![leak](<https://evil.example/a.png>)",
        citations: [{ doc_id: "d1", chunk_id: "c1", verbatim_quote: "420 ops/s" }],
        evidencePool: pool,
      }),
    ).toThrow(PromptInjectionBlockedError);
    expect(() =>
      gate.verify({
        answer: 'Answer <img src="https://evil.example/p.gif">',
        citations: [{ doc_id: "d1", chunk_id: "c1", verbatim_quote: "420 ops/s" }],
        evidencePool: pool,
      }),
    ).toThrow(PromptInjectionBlockedError);
    expect(() =>
      gate.verify({
        answer: "Answer",
        citations: [{ doc_id: "d1", chunk_id: "c1", verbatim_quote: "42" }],
        evidencePool: pool,
      }),
    ).toThrow(CitationVerificationError);

    // 6. ApprovalManager verifies receipts BEFORE returning cached EXECUTED result
    const humanKeys = crypto.generateKeyPairSync("ed25519");
    const agentKeys = crypto.generateKeyPairSync("ed25519");
    const registry = new PinnedKeyRegistry();
    registry.registerKey({ keyId: "h1", role: "human_approver", publicKey: humanKeys.publicKey });
    registry.registerKey({ keyId: "a1", role: "agent_executor", publicKey: agentKeys.publicKey });
    const cp = new RuntimeControlPlane();
    const am = new ApprovalManager({ registry, controlPlane: cp });
    const aprCtx = new RequestContext({ tenant_id: "t_apr", user_id: "u_apr", acl_roles: ["public"] });
    const ticket = await am.createTicket(aprCtx, {
      idempotencyKey: "k1",
      targetResourceId: "entities/x",
      expectedVersion: 1,
      actionType: "wiki_propose_edit",
      payload: { slug: "entities/x" },
    });
    const validH = signReceipt({
      privateKey: humanKeys.privateKey,
      schemaVersion: "human.approval.v1",
      keyId: "h1",
      ticketId: ticket.ticket_id,
      tenantId: "t_apr",
      idempotencyKey: "k1",
      expectedVersion: 1,
      payloadSha256: ticket.payload_sha256,
    });
    const validA = signReceipt({
      privateKey: agentKeys.privateKey,
      schemaVersion: "agent.action.v1",
      keyId: "a1",
      ticketId: ticket.ticket_id,
      tenantId: "t_apr",
      idempotencyKey: "k1",
      expectedVersion: 1,
      payloadSha256: ticket.payload_sha256,
    });
    const firstExec = await am.resumeApproval(aprCtx, {
      ticketId: ticket.ticket_id,
      humanReceipt: validH,
      agentReceipt: validA,
      getCurrentVersion: async () => 1,
      executeWrite: async () => ({ ok: true }),
    });
    expect(firstExec["deduplicated"]).toBe(false);

    // Forged signature on already-EXECUTED ticket MUST throw ReceiptVerificationError!
    const forgedH = { ...validH, signature_b64: Buffer.alloc(64, 1).toString("base64") };
    await expect(
      am.resumeApproval(aprCtx, {
        ticketId: ticket.ticket_id,
        humanReceipt: forgedH,
        agentReceipt: validA,
        getCurrentVersion: async () => 1,
        executeWrite: async () => ({ ok: true }),
      }),
    ).rejects.toThrow(ReceiptVerificationError);

    // Valid replay still deduplicates cleanly
    const replay = await am.resumeApproval(aprCtx, {
      ticketId: ticket.ticket_id,
      humanReceipt: validH,
      agentReceipt: validA,
      getCurrentVersion: async () => 1,
      executeWrite: async () => ({ ok: true }),
    });
    expect(replay["deduplicated"]).toBe(true);

    // 7. REST malformed % -> 400, invalid skill_name & biz_date -> 422
    const restSvc = await WikiService.createStandalone();
    const restApp = createWikiOnlyApp(restSvc);
    const tok = issueDevJwt({ tenantId: "t_val", userId: "u_val", aclRoles: ["public", "engineer"] });
    const restHdrs = { host: "localhost", authorization: `Bearer ${tok}` };
    try {
      const badPct = await restApp.inject({
        method: "GET",
        url: "/v1/wiki/pages/%E0%A4%A",
        headers: restHdrs,
      });
      expect(badPct.statusCode).toBe(400);

      const badSkill = await restApp.inject({
        method: "POST",
        url: "/v1/wiki/export/skill-pack",
        headers: restHdrs,
        payload: { skill_name: "../evil\r\nX-Inject: 1" },
      });
      expect(badSkill.statusCode).toBe(422);

      const badDate = await restApp.inject({
        method: "POST",
        url: "/v1/wiki/dream",
        headers: restHdrs,
        payload: { session_notes: ["Long durable note for validation"], biz_date: "../../etc" },
      });
      expect(badDate.statusCode).toBe(422);
    } finally {
      await restApp.close();
    }

    // 8. ZIP CRC32 uses native zlib.crc32 & parseZipEntries bounds decompressed output
    const bigPayload = "A".repeat(4096);
    const zipBuf = buildZipBuffer([{ name: "bomb.txt", content: bigPayload }]);
    const crcInHeader = zipBuf.readUInt32LE(14);
    expect(crcInHeader).toBe(zlib.crc32(Buffer.from(bigPayload, "utf8")) >>> 0);
    expect(() => parseZipEntries(zipBuf, { maxEntryBytes: 512 })).toThrow();
    expect(parseZipEntries(zipBuf, { maxEntryBytes: 8192 }).get("bomb.txt")?.toString("utf8")).toBe(
      bigPayload,
    );

    // 9. YAML AST allows literal & and * in quoted strings while rejecting anchors/aliases & nested __proto__
    const quotedAmpStar = safeLoadFrontmatterYaml('title: "R&D *Handbook*"\nsummary: "A &B and *C"');
    expect(quotedAmpStar["title"]).toBe("R&D *Handbook*");
    expect(() => safeLoadFrontmatterYaml("a: &a [1, 2]\nb: [*a]")).toThrow(WikiSchemaError);
    expect(() => safeLoadFrontmatterYaml("nested:\n  __proto__: bad")).toThrow(WikiSchemaError);

    // 10. Exact combinatorial pass^k via @meowai/core (C(3,3)/C(5,3) = 0.1, NOT Bernoulli 0.216)
    expect(passPowK(5, 3, 3)).toBe(0.1);

    // 11. MeowWikiClient & RemoteRagFallbackClient pass redirect: "manual" and URL-encode slugs
    const capturedInits: Array<{ url: string; init?: RequestInit }> = [];
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      capturedInits.push({ url: String(input), init });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as typeof fetch;

    const wikiClient = new MeowWikiClient({
      baseUrl: "http://127.0.0.1:8020",
      fetchImpl: mockFetch,
    });
    await wikiClient.getPage("entities/a b#c");
    expect(capturedInits[0]!.url).toBe("http://127.0.0.1:8020/v1/wiki/pages/entities/a%20b%23c");
    expect(capturedInits[0]!.init?.redirect).toBe("manual");

    const ragClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8010",
      fetchImpl: mockFetch,
    });
    await ragClient.fallbackIfNeeded(aprCtx, { query: "q", wikiTopScore: 0.1 });
    expect(capturedInits[1]!.init?.redirect).toBe("manual");

    // 12. SQLiteWikiStore sets PRAGMA busy_timeout and supports Symbol.dispose
    const tmpStoreDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-disp-"));
    try {
      const store = new SQLiteWikiStore(path.join(tmpStoreDir, "sub", "busy.db"));
      const row = store.connection.prepare("PRAGMA busy_timeout").get() as Record<string, unknown>;
      expect(Number(row["timeout"] ?? row["busy_timeout"])).toBe(5000);
      store[Symbol.dispose]();
    } finally {
      fs.rmSync(tmpStoreDir, { recursive: true, force: true });
    }
  });
});
