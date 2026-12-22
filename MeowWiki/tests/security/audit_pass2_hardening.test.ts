/**
 * Second-Pass Audit Regression Suite for MeowWiki:
 * Real non-bypassing security, RBAC, storage, RLS, ReDoS, linter & approval invariants.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { runCli } from "../../src/cli.js";
import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  OptimisticLockConflictError,
  TenantAccessDeniedError,
} from "../../src/domain/errors.js";
import {
  DEFAULT_MEOWRAG_AUDIENCE,
  RemoteRagFallbackClient,
} from "../../src/integrations/rag-fallback.js";
import { UnsafeRegexError, validateSafeRegex } from "../../src/retrieval/explorer.js";
import {
  ApprovalManager,
  PinnedKeyRegistry,
  ReceiptVerificationError,
  signReceipt,
} from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import {
  BearerAuthVerifier,
  issueDevJwt,
  resolveJwtSecret,
  resolveRuntimeEnvironment,
} from "../../src/transports/auth.js";
import { buildStandaloneWikiMcpServer } from "../../src/transports/mcp/wiki-server.js";
import { buildAclSlugSuffix } from "../../src/wiki/ingest.js";
import {
  HumanLockedBlockViolationError,
  createRawSource,
  createWikiFrontmatter,
  createWikiPageRecord,
  createWikiReviewItem,
} from "../../src/wiki/models.js";
import {
  PostgresWikiStore,
  loadPgWikiSchemaSql,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/wiki/postgres-store.js";
import { WikiService } from "../../src/wiki/service.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";

function verifyHs256Jwt(
  authHeader: string,
  secret: string,
): Record<string, unknown> {
  expect(authHeader.startsWith("Bearer ")).toBe(true);
  const token = authHeader.slice(7).trim();
  const [h, p, s] = token.split(".");
  expect(h && p && s).toBeTruthy();
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${h}.${p}`, "utf8")
    .digest("base64url");
  expect(s).toBe(expectedSig);
  return JSON.parse(Buffer.from(p!, "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("MeowWiki Second-Pass Audit Hardening", () => {
  it("1. Enforces WIKI_WRITE_FORBIDDEN (403) on ALL mutating REST routes & MCP tools and admin-only rollbackPage human override", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { allowWikiWrite: true });

    const pubTok = issueDevJwt({
      tenantId: "t_rbac",
      userId: "reader_only",
      aclRoles: ["public"],
    });
    const engTok = issueDevJwt({
      tenantId: "t_rbac",
      userId: "eng_writer",
      aclRoles: ["public", "engineer"],
    });
    const pubHdrs = { host: "localhost", authorization: `Bearer ${pubTok}` };
    const engHdrs = { host: "localhost", authorization: `Bearer ${engTok}` };

    const mcp = buildStandaloneWikiMcpServer(svc, { allowWikiWrite: true });
    const [clientTx, serverTx] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-rbac-mcp", version: "1.0.0" });
    await mcp.connect(serverTx);
    await client.connect(clientTx);

    try {
      // Seed 1 source with authorized writer
      const seed = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: engHdrs,
        payload: {
          source_id: "src_rbac_1",
          title: "RBAC Test Spec",
          content: "# Spec\nRBAC-100 baseline spec.\n",
          acl_roles: ["public"],
        },
      });
      expect(seed.statusCode).toBe(201);

      // Every single mutating REST route MUST reject ["public"]-only caller with 403 WIKI_WRITE_FORBIDDEN
      const mutatingRequests: Array<{
        method: "POST" | "DELETE";
        url: string;
        payload?: Record<string, unknown>;
      }> = [
        {
          method: "POST",
          url: "/v1/wiki/sources",
          payload: { source_id: "s_pub", title: "X", content: "Y" },
        },
        { method: "DELETE", url: "/v1/wiki/sources/src_rbac_1" },
        { method: "POST", url: "/v1/wiki/compile/src_rbac_1" },
        {
          method: "POST",
          url: "/v1/wiki/rollback/entities/rbac-100",
          payload: { target_version: 1 },
        },
        {
          method: "POST",
          url: "/v1/wiki/revisions/1/rollback",
          payload: { slug: "entities/rbac-100" },
        },
        {
          method: "POST",
          url: "/v1/wiki/file-back",
          payload: { title: "T", question: "Q", answer: "A", source_slugs: [] },
        },
        {
          method: "POST",
          url: "/v1/wiki/propose-edit",
          payload: {
            slug: "entities/rbac-100",
            expected_version: 1,
            patch_body: "# New",
            reason: "test",
            idempotency_key: "k1",
          },
        },
        { method: "POST", url: "/v1/wiki/lint/autofix", payload: {} },
        {
          method: "POST",
          url: "/v1/wiki/dream",
          payload: { session_notes: ["Durable policy note"], dry_run: true },
        },
        {
          method: "POST",
          url: "/v1/wiki/raw/sessions",
          payload: {
            session_id: "sess_1",
            content: "Clean trace",
            verifier_passed: true,
          },
        },
      ];

      for (const req of mutatingRequests) {
        const res = await app.inject({
          method: req.method,
          url: req.url,
          headers: pubHdrs,
          payload: req.payload,
        });
        expect(res.statusCode, `${req.method} ${req.url} must return 403`).toBe(403);
        expect(res.json()["error"]).toBe("WIKI_WRITE_FORBIDDEN");
      }

      // All 3 mutating MCP tools MUST reject ["public"]-only caller with WIKI_WRITE_FORBIDDEN
      const pubCtx = new RequestContext({
        tenant_id: "t_rbac",
        user_id: "reader_only",
        acl_roles: ["public"],
      });
      const mcpWriteCalls: Array<{ name: string; arguments: Record<string, unknown> }> = [
        {
          name: "wiki_ingest_source",
          arguments: { source_id: "m1", title: "T", content: "Body" },
        },
        {
          name: "wiki_file_back",
          arguments: { title: "T", question: "Q", answer: "A", source_slugs: [] },
        },
        {
          name: "wiki_propose_edit",
          arguments: {
            slug: "entities/rbac-100",
            expected_version: 1,
            patch_body: "# X",
            reason: "test",
            idempotency_key: "mcp_k1",
          },
        },
      ];

      for (const call of mcpWriteCalls) {
        const res = (await runWithRequestContext(pubCtx, async () =>
          client.callTool(call),
        )) as Record<string, unknown>;
        expect(res["isError"], `MCP ${call.name} must reject public-only caller`).toBe(true);
        expect(JSON.stringify(res["content"])).toContain("WIKI_WRITE_FORBIDDEN");
      }

      // rollbackPage human-lock guard: default false, non-admin cannot override even with flag, only admin+flag succeeds
      const engCtx = new RequestContext({
        tenant_id: "t_rbac",
        user_id: "eng_1",
        acl_roles: ["public", "engineer"],
      });
      const adminCtx = new RequestContext({
        tenant_id: "t_rbac",
        user_id: "admin_1",
        acl_roles: ["public", "admin"],
      });

      const v1 = await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "concepts/locked-rollback",
            title: "Locked Rollback Test",
            type: "concept",
            tenant_id: "t_rbac",
            acl_roles: ["public"],
          }),
          body: "# Original unlocked body\n",
        }),
      );
      expect(v1.frontmatter.version).toBe(1);

      const v2 = await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: { ...v1.frontmatter, locked_by_human: true },
          body:
            "# Updated with human lock\n" +
            "<!-- human-locked: start -->\nLegal clause v2\n<!-- human-locked: end -->\n",
        }),
        { expectedVersion: 1, allowHumanOverride: true },
      );
      expect(v2.frontmatter.version).toBe(2);

      // Default rollback fails closed for both engineer and admin
      await expect(
        svc.store.rollbackPage(engCtx, "concepts/locked-rollback", { targetVersion: 1 }),
      ).rejects.toThrow(OptimisticLockConflictError);
      await expect(
        svc.store.rollbackPage(adminCtx, "concepts/locked-rollback", { targetVersion: 1 }),
      ).rejects.toThrow(OptimisticLockConflictError);

      // Non-admin with allowHumanOverride=true STILL fails closed!
      await expect(
        svc.store.rollbackPage(engCtx, "concepts/locked-rollback", {
          targetVersion: 1,
          allowHumanOverride: true,
        }),
      ).rejects.toThrow(OptimisticLockConflictError);

      // Admin with allowHumanOverride=true succeeds!
      const v3 = await svc.store.rollbackPage(adminCtx, "concepts/locked-rollback", {
        targetVersion: 1,
        allowHumanOverride: true,
      });
      expect(v3.frontmatter.version).toBe(3);
      expect(v3.body).toContain("Original unlocked body");
    } finally {
      await client.close();
      await mcp.close();
      await app.close();
    }
  });

  it("2. Prevents Saga rollback and stale page.markdown from wiping <!-- human-locked --> blocks", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc);
    const engTok = issueDevJwt({
      tenantId: "t_saga",
      userId: "eng_saga",
      aclRoles: ["public", "engineer"],
    });
    const engHdrs = { host: "localhost", authorization: `Bearer ${engTok}` };

    try {
      const v1 = await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "entities/saga-lock",
            title: "Saga Lock",
            type: "entity",
            tenant_id: "t_saga",
            acl_roles: ["public"],
          }),
          body: "# Saga Lock v1\nUnlocked baseline.\n",
        }),
      );
      const v2 = await svc.store.savePage(
        createWikiPageRecord({
          frontmatter: v1.frontmatter,
          body:
            "# Saga Lock v2\n" +
            "<!-- human-locked: start -->\nMandatory compliance clause\n<!-- human-locked: end -->\n",
        }),
        { expectedVersion: 1 },
      );
      expect(v2.frontmatter.version).toBe(2);

      // Saga rollback to v1 (which lacks the human-locked block) MUST be blocked!
      const sagaRb = await app.inject({
        method: "POST",
        url: "/v1/wiki/revisions/1/rollback",
        headers: engHdrs,
        payload: { slug: "entities/saga-lock" },
      });
      expect(sagaRb.statusCode).toBe(400);
      expect(sagaRb.json()["error"]).toBe("WIKI_HUMAN_LOCKED_VIOLATION");

      // Direct store.savePage bypass attempt with stale page.markdown while mutating page.body MUST fail!
      const staleBypass = {
        ...v2,
        body: "# Wiped body without locked block\n",
        // page.markdown intentionally kept stale from v2!
      };
      await expect(
        svc.store.savePage(staleBypass, { expectedVersion: 2 }),
      ).rejects.toThrow(HumanLockedBlockViolationError);
    } finally {
      await app.close();
    }
  });

  it("3. Enforces strict prod env precedence (NODE_ENV=production beats MEOW_ENV=dev), /metrics prod auth, K8s probes & /readyz 503 on GLOBAL_KILL", async () => {
    expect(
      resolveRuntimeEnvironment({
        NODE_ENV: "production",
        MEOW_ENV: "dev",
        MEOWWIKI_ENV: "dev",
      }),
    ).toBe("production");
    expect(() =>
      resolveJwtSecret(undefined, {
        NODE_ENV: "production",
        MEOW_ENV: "dev",
      }),
    ).toThrow(/Fail-Closed/i);

    const svc = await WikiService.createStandalone();
    const metricsSecret = "M9x!pR4vL7nK2wT8zB5yC3dF6gH1jQ0s";
    const prodJwtSecret = "J7k#mN2pQ5rS8tV1wX4yZ6bC9dF0gH3j";
    const app = createWikiOnlyApp(svc, {
      environment: "production",
      metricsBearerToken: metricsSecret,
      authVerifier: new BearerAuthVerifier({
        secret: prodJwtSecret,
        environment: "production",
      }),
    });
    const adminTok = issueDevJwt({
      tenantId: "t_ops",
      userId: "ops_admin",
      aclRoles: ["public", "admin"],
      secret: prodJwtSecret,
    });

    try {
      // /metrics protected in production
      const mAnon = await app.inject({ method: "GET", url: "/metrics", headers: { host: "localhost" } });
      expect(mAnon.statusCode).toBe(401);
      const mBad = await app.inject({
        method: "GET",
        url: "/metrics",
        headers: { host: "localhost", authorization: "Bearer wrong-token" },
      });
      expect(mBad.statusCode).toBe(403);
      const mOk = await app.inject({
        method: "GET",
        url: "/metrics",
        headers: { host: "localhost", authorization: `Bearer ${metricsSecret}` },
      });
      expect(mOk.statusCode).toBe(200);

      // K8s kubelet Pod-IP probes succeed on GET /healthz & GET /readyz, blocked on API routes
      expect(
        (await app.inject({ method: "GET", url: "/healthz", headers: { host: "10.244.3.21:8020" } }))
          .statusCode,
      ).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/readyz", headers: { host: "10.244.3.21:8020" } }))
          .statusCode,
      ).toBe(200);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/wiki/index",
            headers: { host: "10.244.3.21:8020", authorization: `Bearer ${adminTok}` },
          })
        ).statusCode,
      ).toBe(403);

      // GLOBAL_KILL turns /readyz into 503 while DEGRADED_READ_ONLY keeps /readyz 200
      const roRes = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "degraded_read_only", reason: "maintenance" },
      });
      expect(roRes.statusCode).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/readyz", headers: { host: "10.244.3.21:8020" } }))
          .statusCode,
      ).toBe(200);

      const killRes = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "global_kill", reason: "incident" },
      });
      expect(killRes.statusCode).toBe(200);
      const rzKilled = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.3.21:8020" },
      });
      expect(rzKilled.statusCode).toBe(503);
      expect(rzKilled.json()["ready"]).toBe(false);
      expect(rzKilled.json()["kill_switch"]).toBe("global_kill");
    } finally {
      await app.close();
    }
  });

  it("4. RemoteRagFallbackClient mints per-request multi-tenant ctx JWTs and fails closed on static multi-tenant token", async () => {
    const secret = "R9k!mP3qV7xL2nW5zT8yB4cD1fG6hJ0s";
    const capturedAuthHeaders: string[] = [];
    const mockFetch = (async (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const hdrs = new Headers(init?.headers);
      capturedAuthHeaders.push(hdrs.get("authorization") ?? "");
      return new Response(JSON.stringify({ hits: [] }), { status: 200 });
    }) as typeof fetch;

    // Even when serviceToken is also provided, ragJwtSecret takes precedence and mints per-request ctx JWTs
    const client = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8010",
      ragJwtSecret: secret,
      serviceToken: "static-should-not-be-used",
      fetchImpl: mockFetch,
    });

    const ctxA = new RequestContext({
      tenant_id: "tenant_alpha",
      user_id: "alice",
      acl_roles: ["public", "finance"],
    });
    const ctxB = new RequestContext({
      tenant_id: "tenant_beta",
      user_id: "bob",
      acl_roles: ["public"],
    });

    await client.fallbackIfNeeded(ctxA, { query: "margin", wikiTopScore: 0.2 });
    await client.fallbackIfNeeded(ctxB, { query: "spec", wikiTopScore: 0.2 });

    expect(capturedAuthHeaders).toHaveLength(2);
    const claimsA = verifyHs256Jwt(capturedAuthHeaders[0]!, secret);
    const claimsB = verifyHs256Jwt(capturedAuthHeaders[1]!, secret);

    expect(claimsA["sub"]).toBe("alice");
    expect(claimsA["tenant_id"]).toBe("tenant_alpha");
    expect(claimsA["acl_roles"]).toEqual(["finance", "public"]);
    expect(claimsA["aud"]).toBe(DEFAULT_MEOWRAG_AUDIENCE);
    expect(Number(claimsA["exp"]) - Number(claimsA["iat"])).toBeLessThanOrEqual(60);

    expect(claimsB["sub"]).toBe("bob");
    expect(claimsB["tenant_id"]).toBe("tenant_beta");
    expect(claimsB["acl_roles"]).toEqual(["public"]);
    expect(claimsB["aud"]).toBe(DEFAULT_MEOWRAG_AUDIENCE);

    // Static serviceToken without ragJwtSecret and without explicit single-tenant opt-in MUST fail closed
    const unsafeStaticClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8010",
      ragJwtSecret: null,
      serviceToken: "static-shared-token",
      fetchImpl: mockFetch,
    });
    await expect(
      unsafeStaticClient.fallbackIfNeeded(ctxA, { query: "q", wikiTopScore: 0.1 }),
    ).rejects.toThrow(TenantAccessDeniedError);

    // Explicit single-tenant opt-in with pinnedTenantId allows only pinned tenant
    const pinnedClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8010",
      ragJwtSecret: null,
      serviceToken: "single-tenant-token",
      allowStaticSingleTenantToken: true,
      pinnedTenantId: "tenant_alpha",
      fetchImpl: mockFetch,
    });
    await expect(
      pinnedClient.fallbackIfNeeded(ctxA, { query: "q", wikiTopScore: 0.1 }),
    ).resolves.toMatchObject({ triggered: true });
    await expect(
      pinnedClient.fallbackIfNeeded(ctxB, { query: "q", wikiTopScore: 0.1 }),
    ).rejects.toThrow(TenantAccessDeniedError);
  });

  it("5. Verifies PG16 NULLIF + CHECK (tenant_id <> '') + admin RLS inspection + CLI SQLite multi-worker guard", async () => {
    const schemaSql = await loadPgWikiSchemaSql();
    expect(schemaSql).toContain("NULLIF(current_setting('app.tenant_id', true), '')");
    expect((schemaSql.match(/CHECK \(tenant_id <> ''\)/g) ?? []).length).toBeGreaterThanOrEqual(7);
    expect(schemaSql).toContain(
      "'admin' = ANY(string_to_array(coalesce(current_setting('app.acl_roles', true), ''), ','))",
    );

    // Realistic PG16 FORCE RLS mock verifies: (a) version conflict returns OptimisticLockConflictError,
    // (b) authorized write re-binds caller roles before INSERT!
    const rows = [
      { tenant_id: "t1", slug: "entities/x", version: 4, acl_roles: ["finance"] },
    ];
    let curTenant = "";
    let curRoles: string[] = [];
    let insertRolesAtDml: string[] = [];

    const client: PgClientLike = {
      async query(sql: string, params?: readonly unknown[]) {
        if (sql.includes("set_config('app.tenant_id'")) {
          curTenant = String(params?.[0] ?? "");
          return { rows: [] };
        }
        if (sql.includes("set_config('app.acl_roles'")) {
          curRoles = String(params?.[0] ?? "").split(",").filter(Boolean);
          return { rows: [] };
        }
        if (sql.includes("FOR UPDATE")) {
          const hit = rows.filter(
            (r) =>
              curTenant !== "" &&
              r.tenant_id === curTenant &&
              r.tenant_id === params?.[0] &&
              r.slug === params?.[1] &&
              (r.acl_roles.includes("public") ||
                curRoles.includes("admin") ||
                r.acl_roles.some((role) => curRoles.includes(role))),
          );
          return { rows: hit.map((h) => ({ version: h.version, acl_roles: h.acl_roles })) };
        }
        if (sql.includes("INSERT INTO wiki_pages")) {
          insertRolesAtDml = [...curRoles];
          return { rows: [] };
        }
        return { rows: [] };
      },
      release() {},
    };
    const pool: PgPoolLike = { async connect() { return client; } };
    const pgStore = new PostgresWikiStore("postgresql://fake", { pool });
    const finCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "fin_writer",
      acl_roles: ["finance"],
    });
    const page = createWikiPageRecord({
      frontmatter: createWikiFrontmatter({
        slug: "entities/x",
        title: "Finance X",
        type: "entity",
        tenant_id: "t1",
        acl_roles: ["finance"],
      }),
      body: "Updated finance body",
    });

    await expect(
      pgStore.upsertPage(page, { expectedVersion: 2, callerCtx: finCtx }),
    ).rejects.toThrow(OptimisticLockConflictError);

    await pgStore.upsertPage(page, { expectedVersion: 4, callerCtx: finCtx });
    expect(insertRolesAtDml).toEqual(["finance"]);

    // CLI serve MUST enforce single-worker SQLite guard even when DATABASE_URL is set!
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-cli-guard-"));
    try {
      await expect(
        runCli(["serve", "--sqlite-path", path.join(tmpDir, "multi.db")], {
          DATABASE_URL: "postgres://user:pass@localhost:5432/meowwiki",
          WEB_CONCURRENCY: "4",
        }),
      ).rejects.toThrow(/FAIL_CLOSED_SQLITE_MULTI_WORKER/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("6. Hardens SQLite malformed JSON ACLs, 3-role ACL slug hash, locked retract + sweepReviews, ReDoS & scoped approval idempotency", async () => {
    const store = new SQLiteWikiStore(":memory:");
    const svc = new WikiService({ store });
    const ctx = new RequestContext({
      tenant_id: "t_six",
      user_id: "eng_1",
      acl_roles: ["public", "engineer", "alpha", "beta", "gamma", "delta"],
    });
    const pubCtx = new RequestContext({
      tenant_id: "t_six",
      user_id: "pub_1",
      acl_roles: ["public"],
    });

    try {
      // 6a. Malformed/non-array JSON acl_roles in SQLite NEVER bypass ACL or crash tenant queries
      await store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "entities/healthy-item",
            title: "Healthy Item",
            type: "entity",
            tenant_id: "t_six",
            acl_roles: ["public"],
          }),
          body: "# Healthy Item\nSafe searchable content needle_ok.\n",
        }),
      );
      // Insert corrupted rows directly into SQLite (object {}, null, malformed non-JSON)
      const nowIso = new Date().toISOString();
      for (const [idx, badAcl] of ["{}", "null", "not-valid-json"].entries()) {
        const slug = `entities/corrupt-${idx}`;
        store.connection
          .prepare(
            `INSERT INTO wiki_pages (
              tenant_id, slug, page_id, title, page_type, summary, aliases, tags,
              status, confidence, sources, acl_roles, locked_by_human, valid_from,
              valid_to, git_commit_sha, version, body, markdown, human_locked_hashes,
              source_sha256, line_count, created_at, updated_at, last_verified
            ) VALUES (?, ?, ?, ?, 'entity', '', '[]', ?, 'active', 'high', '[]', ?, 0, ?, NULL, NULL, 1, ?, ?, '[]', 'abc', 1, ?, ?, ?)`,
          )
          .run(
            "t_six",
            slug,
            `id_${idx}`,
            `Corrupt ${idx}`,
            badAcl,
            badAcl,
            nowIso,
            "needle_ok secret_corrupt_payload",
            "needle_ok secret_corrupt_payload",
            nowIso,
            nowIso,
            nowIso,
          );
        store.connection
          .prepare(
            "INSERT INTO wiki_pages_fts (tenant_id, slug, title_tokens, alias_tokens, body_tokens) VALUES (?, ?, ?, ?, ?)",
          )
          .run("t_six", slug, "corrupt", "", "needle_ok secret_corrupt_payload");
        store.connection
          .prepare(
            "INSERT INTO wiki_log_entries (tenant_id, entry_id, operation, summary, affected_slugs, acl_roles, created_at) VALUES (?, ?, 'ingest', 'corrupt log', '[]', ?, ?)",
          )
          .run("t_six", `log_bad_${idx}`, badAcl, nowIso);
        store.connection
          .prepare(
            "INSERT INTO wiki_review_queue (tenant_id, review_id, kind, slug, severity, summary, diff_preview, status, acl_roles, created_at) VALUES (?, ?, 'stale', ?, 'LOW', 'corrupt rev', '', 'open', ?, ?)",
          )
          .run("t_six", `rev_bad_${idx}`, slug, badAcl, nowIso);
        store.connection
          .prepare(
            "INSERT INTO wiki_raw_sources (tenant_id, source_id, title, rel_path, category, content, acl_roles, content_hash, taint_level, metadata, created_at) VALUES (?, ?, 'Corrupt', ?, 'spec', 'secret', ?, 'hash', 'TRUSTED', '{}', ?)",
          )
          .run("t_six", `raw_bad_${idx}`, `raw/sources/bad_${idx}.md`, badAcl, nowIso);
      }

      const ftsHits = await store.ftsSearch(pubCtx, "needle_ok");
      expect(ftsHits.map(([p]) => p.frontmatter.slug)).toEqual(["entities/healthy-item"]);
      const tagHits = await store.ftsSearch(pubCtx, "needle_ok", { tag: "nonexistent" });
      expect(tagHits).toEqual([]);
      expect((await store.listPages(pubCtx)).map((p) => p.frontmatter.slug)).toEqual([
        "entities/healthy-item",
      ]);
      expect(await store.getPage(pubCtx, "entities/corrupt-0")).toBeNull();
      expect(await store.listLogs(pubCtx)).toEqual([]);
      expect(await store.listReviews(pubCtx)).toEqual([]);
      expect(await store.listRawSources(pubCtx)).toEqual([]);

      // 6b. 3-role ACL slug suffix hashes full sorted roles so ["alpha","beta","gamma"] vs ["alpha","beta","delta"] never collide
      const suf1 = buildAclSlugSuffix(new Set(["alpha", "beta", "gamma"]));
      const suf2 = buildAclSlugSuffix(new Set(["alpha", "beta", "delta"]));
      expect(suf1).not.toBe(suf2);
      expect(suf1).toMatch(/^--alpha_beta-[0-9a-f]{6}$/);
      expect(suf2).toMatch(/^--alpha_beta-[0-9a-f]{6}$/);

      const ing1 = await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_3role_1",
          tenant_id: "t_six",
          title: "Role Set 1",
          rel_path: "raw/sources/src_3role_1.md",
          content: "# Role Set 1\nTRI-900 spec gamma.\n",
          acl_roles: ["alpha", "beta", "gamma"],
        }),
      );
      const ing2 = await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_3role_2",
          tenant_id: "t_six",
          title: "Role Set 2",
          rel_path: "raw/sources/src_3role_2.md",
          content: "# Role Set 2\nTRI-900 spec delta.\n",
          acl_roles: ["alpha", "beta", "delta"],
        }),
      );
      const entSlug1 = (ing1["affected_slugs"] as string[]).find((s) => s.startsWith("entities/"));
      const entSlug2 = (ing2["affected_slugs"] as string[]).find((s) => s.startsWith("entities/"));
      expect(entSlug1).toBeDefined();
      expect(entSlug2).toBeDefined();
      expect(entSlug1).not.toBe(entSlug2);

      // 6c. retractSource on human-locked page records manual_recompile review & sweepReviews MUST NOT auto-close it
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_lock_a",
          tenant_id: "t_six",
          title: "Lock A",
          rel_path: "raw/sources/src_lock_a.md",
          content: "# Lock A\nLCK-500 baseline spec.\n",
          acl_roles: ["public"],
        }),
      );
      await svc.ingest_engine.ingestSource(
        ctx,
        createRawSource({
          source_id: "src_lock_b",
          tenant_id: "t_six",
          title: "Lock B",
          rel_path: "raw/sources/src_lock_b.md",
          content: "# Lock B\nLCK-500 supplemental note.\n",
          acl_roles: ["public"],
        }),
      );
      const lckPage = await store.getPage(ctx, "entities/lck-500");
      expect(lckPage).not.toBeNull();
      await store.savePage(
        createWikiPageRecord({
          frontmatter: { ...lckPage!.frontmatter, locked_by_human: true },
          body: `${lckPage!.body}\n<!-- human-locked: start -->\nLocked human note\n<!-- human-locked: end -->\n`,
        }),
        { expectedVersion: lckPage!.frontmatter.version, allowHumanOverride: true },
      );

      const retRes = await svc.ingest_engine.retractSource(ctx, "src_lock_b");
      expect(retRes["retracted"]).toBe(true);
      expect(retRes["rebuilt_pages"]).not.toContain("entities/lck-500");
      expect(retRes["manual_recompile_pages"]).toContain("entities/lck-500");

      const openBeforeSweep = await store.listReviews(ctx, { status: "open" });
      const retractReview = openBeforeSweep.find(
        (r) => r.kind === "stale" && r.slug === "entities/lck-500",
      );
      expect(retractReview).toBeDefined();

      // 6d. CROSS_PAGE_CONTRADICTION tracks ALL affected slugs so sweepReviews NEVER closes review on non-first slug
      await store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "entities/aaa-conflict",
            title: "AAA Conflict",
            type: "entity",
            tenant_id: "t_six",
            acl_roles: ["public"],
          }),
          body: "# AAA\nCON-700 提供 3 年质保。\n",
        }),
      );
      await store.savePage(
        createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: "entities/zzz-conflict",
            title: "ZZZ Conflict",
            type: "entity",
            tenant_id: "t_six",
            acl_roles: ["public"],
          }),
          body: "# ZZZ\nCON-700 提供 7 年质保。\n",
        }),
      );
      const secondSlugReview = await store.createReview(
        createWikiReviewItem({
          tenant_id: "t_six",
          kind: "contradiction",
          slug: "entities/zzz-conflict",
          severity: "HIGH",
          summary: "Contradiction on non-first slug zzz-conflict",
          acl_roles: ["public"],
        }),
      );

      const lintRep = await svc.linter.runLint(ctx);
      const contraIssue = lintRep.issues.find((i) => i.code === "CROSS_PAGE_CONTRADICTION");
      expect(contraIssue?.affected_slugs).toEqual([
        "entities/aaa-conflict",
        "entities/zzz-conflict",
      ]);

      await svc.linter.sweepReviews(ctx);
      const stillOpenIds = (await store.listReviews(ctx, { status: "open" })).map(
        (r) => r.review_id,
      );
      expect(stillOpenIds).toContain(retractReview!.review_id);
      expect(stillOpenIds).toContain(secondSlugReview.review_id);

      // 6e. validateSafeRegex ReDoS hardening
      for (const dangerous of [
        "((a)+)+b",
        "(a|aa)+",
        "(a{1,5})+",
        "(a+){1,5}",
        "((a)b)+",
        "(a?)+",
        "(?:a|ab)*",
        "([a-z]+)+",
        "(?=lookahead)foo",
        "(?<=lookbehind)foo",
        "(\\w+)\\1",
        "(?<x>a)\\k<x>",
      ]) {
        expect(() => validateSafeRegex(dangerous), `Should reject: ${dangerous}`).toThrow(
          UnsafeRegexError,
        );
      }
      for (const safe of ["ERR-[A-Z0-9-]+", "(ITEM-100|CTL-02)", "(?:foo|bar)\\s+\\d+", "\\(a+\\)+"]) {
        expect(() => validateSafeRegex(safe), `Should allow: ${safe}`).not.toThrow();
      }

      // 6f. approval.ts scoped idempotency, NaN expires_at fail-closed, and no duplicate reviews on proposeEdit retry
      const userA = new RequestContext({
        tenant_id: "t_six",
        user_id: "user_a",
        acl_roles: ["public", "engineer"],
      });
      const userB = new RequestContext({
        tenant_id: "t_six",
        user_id: "user_b",
        acl_roles: ["public", "engineer"],
      });
      const tA = await svc.approval_manager.createTicket(userA, {
        idempotencyKey: "shared_idem",
        targetResourceId: "entities/healthy-item",
        expectedVersion: 1,
        actionType: "wiki_propose_edit",
        payload: { patch: "A" },
      });
      const tB = await svc.approval_manager.createTicket(userB, {
        idempotencyKey: "shared_idem",
        targetResourceId: "entities/healthy-item",
        expectedVersion: 1,
        actionType: "wiki_propose_edit",
        payload: { patch: "A" },
      });
      expect(tA.ticket_id).not.toBe(tB.ticket_id);

      // NaN expires_at fails closed in resumeApproval
      const hk = crypto.generateKeyPairSync("ed25519");
      const ak = crypto.generateKeyPairSync("ed25519");
      const reg = new PinnedKeyRegistry();
      reg.registerKey({ keyId: "h_nan", role: "human_approver", publicKey: hk.publicKey });
      reg.registerKey({ keyId: "a_nan", role: "agent_executor", publicKey: ak.publicKey });
      const am = new ApprovalManager({ registry: reg, controlPlane: new RuntimeControlPlane() });
      const nanTicket = await am.createTicket(userA, {
        idempotencyKey: "nan_k",
        targetResourceId: "entities/healthy-item",
        expectedVersion: 1,
        actionType: "wiki_propose_edit",
        payload: { patch: "X" },
      });
      nanTicket.expires_at = new Date("not-a-valid-date");
      const hRec = signReceipt({
        privateKey: hk.privateKey,
        schemaVersion: "human.approval.v1",
        keyId: "h_nan",
        ticketId: nanTicket.ticket_id,
        tenantId: "t_six",
        idempotencyKey: "nan_k",
        expectedVersion: 1,
        payloadSha256: nanTicket.payload_sha256,
      });
      const aRec = signReceipt({
        privateKey: ak.privateKey,
        schemaVersion: "agent.action.v1",
        keyId: "a_nan",
        ticketId: nanTicket.ticket_id,
        tenantId: "t_six",
        idempotencyKey: "nan_k",
        expectedVersion: 1,
        payloadSha256: nanTicket.payload_sha256,
      });
      await expect(
        am.resumeApproval(userA, {
          ticketId: nanTicket.ticket_id,
          humanReceipt: hRec,
          agentReceipt: aRec,
          getCurrentVersion: async () => 1,
          executeWrite: async () => ({ ok: true }),
        }),
      ).rejects.toThrow(ReceiptVerificationError);

      // proposeEdit idempotent retry must NOT insert duplicate review rows
      const p1 = await svc.proposeEdit(userA, {
        slug: "entities/healthy-item",
        expectedVersion: 1,
        patchBody: "# Healthy Item\nUpdated once.\n",
        reason: "Idempotent test",
        idempotencyKey: "idem_prop_dedup",
      });
      const p2 = await svc.proposeEdit(userA, {
        slug: "entities/healthy-item",
        expectedVersion: 1,
        patchBody: "# Healthy Item\nUpdated once.\n",
        reason: "Idempotent test",
        idempotencyKey: "idem_prop_dedup",
      });
      expect(p1["ticket_id"]).toBe(p2["ticket_id"]);
      expect(p1["review_id"]).toBe(p2["review_id"]);
      const matchingReviews = (await store.listReviews(userA, { status: null })).filter(
        (r) => r.kind === "edit_proposal" && r.summary.includes(`(${String(p1["ticket_id"])})`),
      );
      expect(matchingReviews).toHaveLength(1);
    } finally {
      await svc.shutdown();
    }
  });
});
