/**
 * Regression test suite for MeowWiki Wave 1 (Cross-Repo Alignment),
 * Wave 2 (Infrastructure), and Wave 3 (4x Internal P0 Security Fixes).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { SsrfBlockedError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import {
  OptimisticLockConflictError,
  TenantAccessDeniedError,
  WikiWriteForbiddenError,
} from "../../src/domain/errors.js";
import { RemoteRagFallbackClient } from "../../src/integrations/rag-fallback.js";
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
  DEFAULT_RESOURCE_AUD,
  issueDevJwt,
  requireWikiWriter,
  resolveJwtSecret,
} from "../../src/transports/auth.js";
import {
  HumanLockedBlockViolationError,
  createWikiFrontmatter,
  createWikiPageRecord,
} from "../../src/wiki/models.js";
import { PostgresWikiStore } from "../../src/wiki/postgres-store.js";
import { WikiService } from "../../src/wiki/service.js";
import { SQLiteWikiStore } from "../../src/wiki/store.js";
import { ObsidianVaultSync } from "../../src/wiki/vault.js";

function mintCustomJwt(payload: Record<string, unknown>, secret: string): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }), "utf8").toString(
    "base64url",
  );
  const body = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = `${header}.${body}`;
  const sig = crypto.createHmac("sha256", secret).update(signingInput, "utf8").digest("base64url");
  return `${signingInput}.${sig}`;
}

describe("MeowWiki Wave 1 + Wave 2 + Wave 3 P0 & Cross-Repo Regressions", () => {
  it("Wave 1: REST /search includes tenant_id/acl_roles/version, /probe returns full fields, kill-switch supports shed_tools & shed_lanes", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc);
    const adminTok = issueDevJwt({
      tenantId: "tenant_w1",
      userId: "admin_w1",
      aclRoles: ["public", "admin"],
    });
    const writerTok = issueDevJwt({
      tenantId: "tenant_w1",
      userId: "writer_w1",
      aclRoles: ["public", "wiki:write"],
    });

    try {
      // Empty /probe still returns hit_slug, hit_title, digest_snippet, lexical_coverage
      const emptyProbe = await app.inject({
        method: "POST",
        url: "/v1/wiki/probe",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: { query: "nonexistent topic" },
      });
      expect(emptyProbe.statusCode).toBe(200);
      const emptyBody = emptyProbe.json();
      expect(emptyBody).toHaveProperty("hit_slug", null);
      expect(emptyBody).toHaveProperty("hit_title", null);
      expect(emptyBody).toHaveProperty("digest_snippet", "");
      expect(emptyBody).toHaveProperty("lexical_coverage", 0);

      // Ingest a source with wiki:write role (verifying unified write scope)
      const ingestRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: {
          source_id: "src_alpha",
          title: "Alpha Module Spec",
          content: "# Alpha Module Spec\nALPHA-900 throughput is 500 ops/sec.\n",
          acl_roles: ["public", "wiki:write"],
          auto_compile: true,
        },
      });
      expect(ingestRes.statusCode).toBe(201);

      // POST /v1/wiki/search includes tenant_id, acl_roles, version
      const searchRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: { query: "ALPHA-900" },
      });
      expect(searchRes.statusCode).toBe(200);
      const hits = searchRes.json()["hits"] as Array<Record<string, unknown>>;
      expect(hits.length).toBeGreaterThanOrEqual(1);
      expect(hits[0]!["tenant_id"]).toBe("tenant_w1");
      expect(Array.isArray(hits[0]!["acl_roles"])).toBe(true);
      expect(typeof hits[0]!["version"]).toBe("number");

      // POST /v1/wiki/probe with hits returns hit_slug, hit_title, digest_snippet, lexical_coverage
      const hitProbe = await app.inject({
        method: "POST",
        url: "/v1/wiki/probe",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: { query: "ALPHA-900 throughput" },
      });
      expect(hitProbe.statusCode).toBe(200);
      const probeJson = hitProbe.json();
      expect(typeof probeJson["hit_slug"]).toBe("string");
      expect(typeof probeJson["hit_title"]).toBe("string");
      expect(typeof probeJson["digest_snippet"]).toBe("string");
      expect(typeof probeJson["lexical_coverage"]).toBe("number");

      // POST /v1/admin/kill-switch supports shed_tools and shed_lanes
      const ksShed = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: {
          level: "tool_shedding",
          reason: "shed_search_drill",
          shed_tools: ["wiki_search"],
          shed_lanes: ["wiki_query"],
        },
      });
      expect(ksShed.statusCode).toBe(200);
      expect(ksShed.json()["shedded_tools"]).toContain("wiki_search");
      expect(ksShed.json()["shedded_tools"]).toContain("wiki_query");

      // Shedded tool returns 503 on REST /v1/wiki/search
      const blockedSearch = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: { query: "ALPHA-900" },
      });
      expect(blockedSearch.statusCode).toBe(503);

      // Reset to normal clears level-shed tools
      const ksNorm = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "normal", reason: "recovered" },
      });
      expect(ksNorm.statusCode).toBe(200);
      const restoredSearch = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers: { host: "localhost", authorization: `Bearer ${writerTok}` },
        payload: { query: "ALPHA-900" },
      });
      expect(restoredSearch.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it("Wave 1: Auth aligns wiki:write scope with RFC 9728, returns 403 on wrong aud, supports MEOW_HMAC_SECRET fallback, and app enforces CORS + streaming body limit", async () => {
    const sharedSecret = "shared-meow-hmac-secret-for-wiki-tests-32bytes!";
    expect(resolveJwtSecret(undefined, { MEOW_HMAC_SECRET: sharedSecret, NODE_ENV: "production" })).toBe(
      sharedSecret,
    );

    const svc = await WikiService.createStandalone();
    const verifier = new BearerAuthVerifier({
      secret: sharedSecret,
      expectedAudience: DEFAULT_RESOURCE_AUD,
    });
    const app = createWikiOnlyApp(svc, { authVerifier: verifier, maxBodyBytes: 2048 });

    try {
      // RFC 9728 metadata advertises wiki:read, wiki:write, wiki:admin
      const metaRes = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: { host: "localhost" },
      });
      expect(metaRes.statusCode).toBe(200);
      expect(metaRes.json()["scopes_supported"]).toEqual(["wiki:read", "wiki:write", "wiki:admin"]);

      // OAuth scope: "wiki:write" grants writer permission
      const nowSec = Math.floor(Date.now() / 1000);
      const scopeTok = mintCustomJwt(
        {
          sub: "u_scope",
          tenant_id: "t_scope",
          acl_roles: ["public"],
          scope: "wiki:read wiki:write",
          aud: DEFAULT_RESOURCE_AUD,
          iat: nowSec,
          exp: nowSec + 300,
        },
        sharedSecret,
      );
      const scopeCtx = verifier.verifyAuthorizationHeader(`Bearer ${scopeTok}`);
      expect(() => requireWikiWriter(scopeCtx)).not.toThrow();

      // Wrong audience returns 403 (not 401!) on both REST and /mcp
      const wrongAudTok = issueDevJwt({
        tenantId: "t_aud",
        userId: "u_aud",
        aclRoles: ["public"],
        audience: "https://meowrag.local/api",
        secret: sharedSecret,
      });
      const restWrongAud = await app.inject({
        method: "GET",
        url: "/v1/wiki/index",
        headers: { host: "localhost", authorization: `Bearer ${wrongAudTok}` },
      });
      expect(restWrongAud.statusCode).toBe(403);

      const mcpWrongAud = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost", authorization: `Bearer ${wrongAudTok}` },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(mcpWrongAud.statusCode).toBe(403);

      // CORS preflight allows http://meowconsole:3000 with traceparent and X-Audience
      const corsPreflight = await app.inject({
        method: "OPTIONS",
        url: "/v1/wiki/search",
        headers: {
          host: "localhost",
          origin: "http://meowconsole:3000",
          "access-control-request-method": "POST",
          "access-control-request-headers": "authorization,content-type,traceparent,x-audience",
        },
      });
      expect(corsPreflight.statusCode).toBe(204);
      expect(corsPreflight.headers["access-control-allow-origin"]).toBe("http://meowconsole:3000");
      expect(String(corsPreflight.headers["access-control-allow-headers"])).toContain("traceparent");
      expect(String(corsPreflight.headers["access-control-allow-headers"])).toContain("X-Audience");

      // Streaming body limit returns 413 on oversized body
      const oversizedRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/search",
        headers: { host: "localhost", authorization: `Bearer ${scopeTok}` },
        payload: { query: "x".repeat(4000) },
      });
      expect(oversizedRes.statusCode).toBe(413);
    } finally {
      await app.close();
    }
  });

  it("Wave 1: RemoteRagFallbackClient enforces SSRF/redirect guard, circuit breaker, response normalization & static-token tenant pinning", async () => {
    const ctx = new RequestContext({
      tenant_id: "t_rag",
      user_id: "u_rag",
      acl_roles: ["public"],
    });

    // 1. SSRF blocks metadata IPv4 & IMDSv6
    const ssrfClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://169.254.169.254",
      ragJwtSecret: "rag-secret-32-bytes-minimum-test!!",
      fetchImpl: async () => new Response("{}", { status: 200 }),
    });
    await expect(
      ssrfClient.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 }),
    ).rejects.toThrow(SsrfBlockedError);

    const imdsV6Client = new RemoteRagFallbackClient({
      ragBaseUrl: "http://[fd00:ec2::254]",
      ragJwtSecret: "rag-secret-32-bytes-minimum-test!!",
      fetchImpl: async () => new Response("{}", { status: 200 }),
    });
    await expect(
      imdsV6Client.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 }),
    ).rejects.toThrow(SsrfBlockedError);

    // 2. Controlled internal Docker MeowRAG host allowed + response normalization
    const internalClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://meowrag:8000",
      ragJwtSecret: "rag-secret-32-bytes-minimum-test!!",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            citations: [{ chunk_id: "c1", text: "Normalized citation evidence" }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    const okRes = await internalClient.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 });
    expect(okRes["triggered"]).toBe(true);
    expect(okRes["rag_evidence"]).toEqual([{ chunk_id: "c1", text: "Normalized citation evidence" }]);

    // 3. Circuit breaker trips after threshold failures and short-circuits gracefully
    let calls = 0;
    const failingClient = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8000",
      ragJwtSecret: "rag-secret-32-bytes-minimum-test!!",
      circuitFailureThreshold: 2,
      circuitCooldownSeconds: 60,
      fetchImpl: async () => {
        calls += 1;
        return new Response("upstream error", { status: 502 });
      },
    });
    await expect(failingClient.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 })).rejects.toThrow();
    await expect(failingClient.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 })).rejects.toThrow();
    const openRes = await failingClient.fallbackIfNeeded(ctx, { query: "q", wikiTopScore: 0.1 });
    expect(openRes["triggered"]).toBe(false);
    expect(openRes["reason"]).toBe("rag_circuit_open");
    expect(calls).toBe(2);

    // 4. Static single-tenant token requires explicit pinnedTenantId
    const unpinnedStatic = new RemoteRagFallbackClient({
      ragBaseUrl: "http://127.0.0.1:8000",
      ragJwtSecret: null,
      serviceToken: "static-tok",
      allowStaticSingleTenantToken: true,
    });
    expect(() => unpinnedStatic.buildAuthHeaders(ctx)).toThrow(TenantAccessDeniedError);
  });

  it("Wave 2: nginx.conf enforces client_max_body_size 10m & forwarding headers, Dockerfile copies .agents", () => {
    const repoRoot = path.resolve(import.meta.dirname, "..", "..");
    const nginxConf = fs.readFileSync(path.join(repoRoot, "deploy", "nginx.conf"), "utf8");
    expect(nginxConf).toContain("client_max_body_size 10m;");
    expect(nginxConf).toContain("X-Forwarded-For");
    expect(nginxConf).toContain("X-Real-IP");
    expect(nginxConf).toContain("tracestate");

    const dockerfile = fs.readFileSync(path.join(repoRoot, "Dockerfile"), "utf8");
    expect(dockerfile).toContain("COPY MeowWiki/.agents");
  });

  it("Wave 3 P0 #1: validateSafeRegex blocks JS empty character class ReDoS bypasses & overlapping wildcards", () => {
    const maliciousPatterns = [
      "[]|(a+)+$",
      "[^]|(a+)+$",
      "[\\s\\S]+[\\s\\S]+[\\s\\S]+X",
      "(?:.)+(?:.)+(?:.)+X",
      ".*[^a]+",
      "[^a]+[^b]+",
      "[unclosed",
      "(unclosed",
      "unmatched)",
      "a{1,200}",
      "a?a?a?a?a?a?a?a?a?",
    ];
    for (const pat of maliciousPatterns) {
      expect(() => validateSafeRegex(pat)).toThrow(UnsafeRegexError);
    }

    // Valid linear patterns continue to pass
    expect(() => validateSafeRegex("ITEM-[0-9]{1,4}")).not.toThrow();
    expect(() => validateSafeRegex("foo|bar|baz")).not.toThrow();
  });

  it("Wave 3 P0 #2: ApprovalManager blocks REJECTED tickets, verifies signature before EXECUTED dedup, enforces SoD & issued_at", async () => {
    const humanKeys = crypto.generateKeyPairSync("ed25519");
    const agentKeys = crypto.generateKeyPairSync("ed25519");
    const registry = new PinnedKeyRegistry();

    registry.registerKey({
      keyId: "human-k1",
      role: "human_approver",
      publicKey: humanKeys.publicKey,
    });
    // SoD: reusing the same public key as agent_executor must fail closed
    expect(() =>
      registry.registerKey({
        keyId: "agent-sod-dup",
        role: "agent_executor",
        publicKey: humanKeys.publicKey,
      }),
    ).toThrow(ReceiptVerificationError);

    registry.registerKey({
      keyId: "agent-k1",
      role: "agent_executor",
      publicKey: agentKeys.publicKey,
    });

    const control = new RuntimeControlPlane();
    const mgr = new ApprovalManager({ registry, controlPlane: control });
    const ctx = new RequestContext({
      tenant_id: "t_apr",
      user_id: "u_apr",
      acl_roles: ["public", "editor"],
    });

    // 1. REJECTED ticket must NEVER execute even with valid dual receipts
    const rejectedTicket = await mgr.createTicket(ctx, {
      idempotencyKey: "idem-rej-1",
      targetResourceId: "entities/item-1",
      expectedVersion: 1,
      actionType: "wiki_propose_edit",
      payload: { body: "change" },
    });
    await mgr.rejectTicket(ctx, rejectedTicket.ticket_id);

    const hRej = signReceipt({
      privateKey: humanKeys.privateKey,
      schemaVersion: "human.approval.v1",
      keyId: "human-k1",
      ticketId: rejectedTicket.ticket_id,
      tenantId: rejectedTicket.tenant_id,
      idempotencyKey: rejectedTicket.idempotency_key,
      expectedVersion: rejectedTicket.expected_version,
      payloadSha256: rejectedTicket.payload_sha256,
    });
    const aRej = signReceipt({
      privateKey: agentKeys.privateKey,
      schemaVersion: "agent.action.v1",
      keyId: "agent-k1",
      ticketId: rejectedTicket.ticket_id,
      tenantId: rejectedTicket.tenant_id,
      idempotencyKey: rejectedTicket.idempotency_key,
      expectedVersion: rejectedTicket.expected_version,
      payloadSha256: rejectedTicket.payload_sha256,
    });
    let executed = false;
    await expect(
      mgr.resumeApproval(ctx, {
        ticketId: rejectedTicket.ticket_id,
        humanReceipt: hRej,
        agentReceipt: aRej,
        getCurrentVersion: async () => 1,
        executeWrite: async () => {
          executed = true;
          return { applied: true };
        },
      }),
    ).rejects.toThrow(ReceiptVerificationError);
    expect(executed).toBe(false);

    // 2. Signature verification runs BEFORE returning deduplicated EXECUTED result
    const okTicket = await mgr.createTicket(ctx, {
      idempotencyKey: "idem-ok-1",
      targetResourceId: "entities/item-2",
      expectedVersion: 1,
      actionType: "wiki_propose_edit",
      payload: { body: "valid" },
    });
    const hOk = signReceipt({
      privateKey: humanKeys.privateKey,
      schemaVersion: "human.approval.v1",
      keyId: "human-k1",
      ticketId: okTicket.ticket_id,
      tenantId: okTicket.tenant_id,
      idempotencyKey: okTicket.idempotency_key,
      expectedVersion: okTicket.expected_version,
      payloadSha256: okTicket.payload_sha256,
    });
    const aOk = signReceipt({
      privateKey: agentKeys.privateKey,
      schemaVersion: "agent.action.v1",
      keyId: "agent-k1",
      ticketId: okTicket.ticket_id,
      tenantId: okTicket.tenant_id,
      idempotencyKey: okTicket.idempotency_key,
      expectedVersion: okTicket.expected_version,
      payloadSha256: okTicket.payload_sha256,
    });
    const first = await mgr.resumeApproval(ctx, {
      ticketId: okTicket.ticket_id,
      humanReceipt: hOk,
      agentReceipt: aOk,
      getCurrentVersion: async () => 1,
      executeWrite: async () => ({ applied: true }),
    });
    expect(first["deduplicated"]).toBe(false);

    // Forged signature on already-EXECUTED ticket must throw (not leak cached result)
    const forgedH = { ...hOk, signature_b64: Buffer.alloc(64, 1).toString("base64") };
    await expect(
      mgr.resumeApproval(ctx, {
        ticketId: okTicket.ticket_id,
        humanReceipt: forgedH,
        agentReceipt: aOk,
        getCurrentVersion: async () => 2,
        executeWrite: async () => ({ applied: true }),
      }),
    ).rejects.toThrow(ReceiptVerificationError);
  });

  it("Wave 3 P0 #3: acl_roles rejects commas and control characters across RequestContext, BearerAuthVerifier, and PostgresWikiStore", async () => {
    expect(
      () =>
        new RequestContext({
          tenant_id: "t1",
          user_id: "u1",
          acl_roles: ["public,admin"],
        }),
    ).toThrow(TenantAccessDeniedError);

    expect(
      () =>
        new RequestContext({
          tenant_id: "t1",
          user_id: "u1",
          acl_roles: ["public\nadmin"],
        }),
    ).toThrow(TenantAccessDeniedError);

    const secret = "test-jwt-secret-32-bytes-minimum!!";
    const verifier = new BearerAuthVerifier({ secret });
    const nowSec = Math.floor(Date.now() / 1000);
    const commaJwt = mintCustomJwt(
      {
        sub: "u_bad",
        tenant_id: "t1",
        acl_roles: ["public,admin"],
        aud: DEFAULT_RESOURCE_AUD,
        iat: nowSec,
        exp: nowSec + 300,
      },
      secret,
    );
    expect(() => verifier.verifyAuthorizationHeader(`Bearer ${commaJwt}`)).toThrow();

    const pgStore = new PostgresWikiStore("postgres://localhost/test", {
      pool: {
        connect: async () => ({
          query: async () => ({ rows: [] }),
          release: () => undefined,
        }),
      },
    });
    const badPage = createWikiPageRecord({
      frontmatter: createWikiFrontmatter({
        slug: "concepts/bad-acl",
        title: "Bad ACL",
        tenant_id: "t1",
        acl_roles: ["public,admin"],
      }),
      body: "Body",
    });
    await expect(pgStore.upsertPage(badPage)).rejects.toThrow(TenantAccessDeniedError);
  });

  it("Wave 3 P0 #4: importHumanEdits enforces write RBAC, blocks non-admin human-locked override and ACL downgrade", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-vault-p0-"));
    const store = new SQLiteWikiStore(path.join(tmpDir, "vault_p0.db"));
    const vaultDir = path.join(tmpDir, "vault");

    try {
      const adminCtx = new RequestContext({
        tenant_id: "t_v",
        user_id: "admin_1",
        acl_roles: ["public", "engineer", "admin"],
      });
      const engCtx = new RequestContext({
        tenant_id: "t_v",
        user_id: "eng_1",
        acl_roles: ["public", "engineer"],
      });
      const readOnlyCtx = new RequestContext({
        tenant_id: "t_v",
        user_id: "reader_1",
        acl_roles: ["public"],
      });

      const lockedPage = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "entities/locked-spec",
          title: "Locked Spec",
          tenant_id: "t_v",
          acl_roles: ["engineer"],
          locked_by_human: true,
        }),
        body:
          "# Locked Spec\n\n" +
          "<!-- human-locked: start -->\n" +
          "Immutable compliance clause\n" +
          "<!-- human-locked: end -->\n",
      });
      await store.savePage(lockedPage);

      const sync = new ObsidianVaultSync(store);
      await sync.exportVault(adminCtx, vaultDir);

      const mdPath = path.join(vaultDir, "wiki", "entities", "locked-spec.md");
      const origMd = fs.readFileSync(mdPath, "utf8");

      // 1. Read-only caller rejected with WikiWriteForbiddenError
      await expect(sync.importHumanEdits(readOnlyCtx, vaultDir)).rejects.toThrow(
        WikiWriteForbiddenError,
      );

      // 2. Non-admin writer cannot unlock locked_by_human: true -> false
      fs.writeFileSync(mdPath, origMd.replace("locked_by_human: true", "locked_by_human: false"), "utf8");
      await expect(sync.importHumanEdits(engCtx, vaultDir)).rejects.toThrow(
        OptimisticLockConflictError,
      );

      // 3. Non-admin writer cannot downgrade restricted ACL ["engineer"] to ["public"]
      fs.writeFileSync(mdPath, origMd.replace("- engineer", "- public"), "utf8");
      await expect(sync.importHumanEdits(engCtx, vaultDir)).rejects.toThrow(
        TenantAccessDeniedError,
      );

      // 4. Non-admin writer cannot modify <!-- human-locked --> block even on unlocked page
      const unlockedWithBlock = createWikiPageRecord({
        frontmatter: createWikiFrontmatter({
          slug: "entities/block-only",
          title: "Block Only",
          tenant_id: "t_v",
          acl_roles: ["engineer"],
          locked_by_human: false,
        }),
        body:
          "# Block Only\n\n" +
          "<!-- human-locked: start -->\n" +
          "Original locked block\n" +
          "<!-- human-locked: end -->\n",
      });
      await store.savePage(unlockedWithBlock);
      await sync.exportVault(adminCtx, vaultDir);
      fs.writeFileSync(mdPath, origMd, "utf8"); // restore locked-spec unchanged
      const blockPath = path.join(vaultDir, "wiki", "entities", "block-only.md");
      const origBlock = fs.readFileSync(blockPath, "utf8");
      fs.writeFileSync(
        blockPath,
        origBlock.replace("Original locked block", "Tampered locked block"),
        "utf8",
      );
      await expect(sync.importHumanEdits(engCtx, vaultDir)).rejects.toThrow(
        HumanLockedBlockViolationError,
      );

      // 5. Admin CAN import human edits to locked blocks
      const adminRes = await sync.importHumanEdits(adminCtx, vaultDir);
      expect(adminRes.imported_slugs).toContain("entities/block-only");
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
