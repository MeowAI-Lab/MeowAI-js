/**
 * Waves 4, 5 & 6 Verification Suite:
 * - Wave 4 (P1 Hardening): DATABASE_URL recognition & SQLite single-worker guard, promptSession
 *   awaiting_approval/disabled/rate-limit/no-resurrection, A2A approver RBAC & SoD & DRF cleanup,
 *   HubSettings env loading for trusted_proxies & managed_locks, SQLite/PG dispose & idempotent close,
 *   and K8s SSRF proxy CIDR completeness.
 * - Wave 5 (Ontology Sibling): meowontologyUrl / meowontologyJwtSecret & aud="https://meowontology.local/api".
 * - Wave 6 (Unified CLI + ESM Subpath Lazy-Loading SDK): mcp-stdio + info CLI, package.json exports,
 *   loadServer/loadMcpServer lazy factories, and zero eager import of fastify/@modelcontextprotocol/sdk/cli.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  issueSignedBearerToken,
  signApprovalHmacArray,
  verifySignedBearerToken,
} from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";

import { main as cliMain, parseCliArgs } from "../src/cli.js";
import {
  AuthzDeniedError,
  EnterpriseMcpKnowledgeGateway,
  HarnessKind,
  HubSettings,
  issueMeowOntologyToken,
  loadMcpServer,
  loadServer,
  MEOWONTOLOGY_JWT_AUDIENCE,
  MeowHubRuntime,
  PostgresHubStore,
  SqliteHubStore,
} from "../src/index.js";
import { createControlApp } from "../src/server-entry.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

function collectStaticImportSpecifiers(entryFile: string): Set<string> {
  const visited = new Set<string>();
  const externalImports = new Set<string>();
  const staticImportRe =
    /(?:^|\n)\s*(?:import|export)\s+(?!type\b)(?:[^'"]*?\s+from\s+)?["']([^"']+)["']/g;

  const visit = (filePath: string) => {
    const resolved = path.resolve(filePath);
    if (visited.has(resolved) || !fs.existsSync(resolved)) return;
    visited.add(resolved);
    const content = fs.readFileSync(resolved, "utf8");
    let match: RegExpExecArray | null;
    while ((match = staticImportRe.exec(content)) !== null) {
      const spec = match[1]!;
      if (spec.startsWith(".")) {
        const baseDir = path.dirname(resolved);
        const candidates = [
          path.resolve(baseDir, spec),
          path.resolve(baseDir, spec.replace(/\.js$/, ".ts")),
          path.resolve(baseDir, spec, "index.ts"),
          path.resolve(baseDir, spec, "index.js"),
        ];
        const target = candidates.find((c) => fs.existsSync(c) && fs.statSync(c).isFile());
        if (target) visit(target);
      } else {
        externalImports.add(spec);
      }
    }
  };

  visit(entryFile);
  return externalImports;
}

describe("Wave 4: P1 Hardening (runtime, a2a-router, config, storage, K8s SSRF)", () => {
  const savedEnv: Record<string, string | undefined> = {};
  const envKeys = [
    "MEOWHUB_DATABASE_URL",
    "DATABASE_URL",
    "MEOWHUB_SQLITE_PATH",
    "WEB_CONCURRENCY",
    "MEOWHUB_TRUSTED_PROXIES",
    "MEOWHUB_MANAGED_LOCKS_JSON",
    "MEOWHUB_DISABLE_AUTO_MODE",
    "MEOWHUB_MANAGED_LOCKS_FILE",
    "MEOWHUB_MEOWONTOLOGY_URL",
    "MEOWHUB_MEOWONTOLOGY_JWT_SECRET",
  ];

  const snapshotEnv = () => {
    for (const k of envKeys) {
      if (!(k in savedEnv)) savedEnv[k] = process.env[k];
    }
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    for (const k of Object.keys(savedEnv)) delete savedEnv[k];
  });

  it("recognizes MEOWHUB_DATABASE_URL (sqlite:// & fail-closed postgres://) and enforces SQLite single-worker guard", () => {
    snapshotEnv();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-dburl-"));
    const dbPath = path.join(tmpDir, "hub.sqlite");
    try {
      // 1. sqlite:/// URL opens SqliteHubStore instead of falling back to InMemoryHubStore
      process.env["MEOWHUB_DATABASE_URL"] = `sqlite:///${dbPath}`;
      delete process.env["WEB_CONCURRENCY"];
      const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
      try {
        expect(rt.state_store.backendName).toBe("sqlite_wal");
      } finally {
        rt.close();
      }

      // 2. SQLite URL with WEB_CONCURRENCY=2 fails closed with single-worker guard
      process.env["WEB_CONCURRENCY"] = "2";
      expect(() => new HubSettings()).toThrow(/FAIL_CLOSED_SQLITE_MULTI_WORKER/);

      // 3. PostgreSQL DATABASE_URL refuses silent downgrade to InMemoryHubStore
      delete process.env["WEB_CONCURRENCY"];
      process.env["MEOWHUB_DATABASE_URL"] = "postgresql://hub:secret@127.0.0.1:5432/meowhub";
      const pgSettings = new HubSettings();
      expect(() => new MeowHubRuntime(pgSettings, { sync_external_proxy: false })).toThrow(
        /POSTGRES_DATABASE_URL_REQUIRES_EXPLICIT_STATE_STORE/,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("promptSession blocks awaiting_approval, SCIM-disabled principals, rate limits, and terminal session resurrection", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const admHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const rec = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
      const first = await rt.promptSession(rec.session_id, {
        prompt: "trigger prod release",
        trigger_prod_release_approval: true,
      });
      expect(first["pending_approval"]).not.toBeNull();
      expect(rec.status).toBe("awaiting_approval");

      // Prompting while awaiting_approval must fail closed
      await expect(
        rt.promptSession(rec.session_id, { prompt: "bypass approval" }),
      ).rejects.toThrow(/SESSION_NOT_ACTIVE:awaiting_approval/);

      // Closing session prevents resurrection via suspendSession or HTTP /suspend
      rt.closeSession(rec.session_id);
      expect(() => rt.suspendSession(rec.session_id)).toThrow(/SESSION_NOT_ACTIVE:closed/);
      const suspendResp = await app.inject({
        method: "POST",
        url: `/v1/sessions/${rec.session_id}/suspend`,
        headers: admHdr,
      });
      expect(suspendResp.statusCode).toBe(409);

      // SCIM-disabled principal cannot prompt active session
      const rec2 = await rt.createHostedSession({
        principal_id: "usr_ops_eng",
        team_id: "cloud-ops-team",
        harness_kind: HarnessKind.SCRIPTED,
      });
      rt.identity.scimOffboardUserInstantKill("usr_ops_eng");
      await expect(
        rt.promptSession(rec2.session_id, { prompt: "after offboard" }),
      ).rejects.toThrow(AuthzDeniedError);

      // Rate-limiter enforcement on promptSession
      const rec3 = await rt.createHostedSession({
        principal_id: "usr_lead_eng",
        harness_kind: HarnessKind.SCRIPTED,
      });
      for (let i = 0; i < 120; i += 1) {
        rt.rate_limiter.checkAndConsume("org-default:usr_lead_eng");
      }
      await expect(
        rt.promptSession(rec3.session_id, { prompt: "rate limited turn" }),
      ).rejects.toThrow(/RATE_LIMITED/);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("A2A HITL enforces approver RBAC, strict SoD anti-self-approval, and releases DRF quota on completion/error", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const [reqVk] = rt.identity.issueVirtualKey({ principal_id: "usr_lead_eng" });
    const reqHdr = { authorization: `Bearer ${reqVk}` };
    const nonApproverHdr = {
      authorization: `Bearer ${issueSignedBearerToken({
        tenantId: "org-default",
        userId: "usr_ops_eng",
        roles: ["engineer"],
        secret: rt.settings.hmac_signing_secret,
        audience: "meowhub",
      })}`,
    };
    const adminSelfHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    const distinctApproverHdr = {
      authorization: `Bearer ${issueSignedBearerToken({
        tenantId: "org-default",
        userId: "usr_ops_eng",
        roles: ["approver"],
        secret: rt.settings.hmac_signing_secret,
        audience: "meowhub",
      })}`,
    };
    try {
      // 1. Simple completed task releases DRF quota immediately
      const quick = await app.inject({
        method: "POST",
        url: "/a2a/tasks",
        headers: reqHdr,
        payload: { input: "hello", harness_kind: "scripted" },
      });
      expect(quick.statusCode).toBe(200);
      expect(rt.drf.dominantShare("org-default/platform-team")).toBe(0);

      // 2. Approval task holds DRF until settled, rejects non-approver & self-approval, then releases DRF
      const pendingResp = await app.inject({
        method: "POST",
        url: "/a2a/tasks",
        headers: reqHdr,
        payload: {
          input: "deploy prod",
          harness_kind: "scripted",
          trigger_prod_release_approval: true,
        },
      });
      expect(pendingResp.statusCode).toBe(200);
      const task = pendingResp.json() as Record<string, unknown>;
      const taskId = String(task["id"]);
      const ticket = task["pending_approval"] as Record<string, unknown>;
      const sig = signApprovalHmacArray({
        hmacSecret: rt.settings.hitl_hmac_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      const payload = {
        ticket_id: String(ticket["ticket_id"]),
        decision: "approved",
        hmac_signature: sig,
        presented_args: ticket["args"],
      };

      // Non-approver rejected with 403 APPROVER_ROLE_REQUIRED
      const noRole = await app.inject({
        method: "POST",
        url: `/a2a/tasks/${taskId}/input`,
        headers: nonApproverHdr,
        payload,
      });
      expect(noRole.statusCode).toBe(403);
      expect(String((noRole.json() as Record<string, unknown>)["detail"])).toBe(
        "APPROVER_ROLE_REQUIRED",
      );

      // Same principal (even with admin bearer token) rejected with 403 SOD_SELF_APPROVAL_DENIED
      const selfApprove = await app.inject({
        method: "POST",
        url: `/a2a/tasks/${taskId}/input`,
        headers: adminSelfHdr,
        payload,
      });
      expect(selfApprove.statusCode).toBe(403);
      expect(String((selfApprove.json() as Record<string, unknown>)["detail"])).toBe(
        "SOD_SELF_APPROVAL_DENIED",
      );

      // Distinct approver succeeds and releases session + DRF quota
      const settled = await app.inject({
        method: "POST",
        url: `/a2a/tasks/${taskId}/input`,
        headers: distinctApproverHdr,
        payload,
      });
      expect(settled.statusCode).toBe(200);
      expect(rt.drf.dominantShare("org-default/platform-team")).toBe(0);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("HubSettings loads trusted_proxies and managed_locks from environment variables", () => {
    snapshotEnv();
    process.env["MEOWHUB_TRUSTED_PROXIES"] = "10.0.0.1, 10.0.0.2";
    process.env["MEOWHUB_MANAGED_LOCKS_JSON"] = JSON.stringify({
      allow_managed_hooks_only: true,
      disable_auto_mode: true,
    });
    const s = new HubSettings();
    expect(s.trusted_proxies).toEqual(["10.0.0.1", "10.0.0.2"]);
    expect(s.managed_locks.disable_auto_mode).toBe(true);
    expect(s.managed_locks.allow_managed_hooks_only).toBe(true);
  });

  it("SqliteHubStore & PostgresHubStore support idempotent close, Symbol.dispose/asyncDispose, and constructor cleanup", async () => {
    const store = new SqliteHubStore(":memory:");
    store.close();
    expect(() => store.close()).not.toThrow();
    expect(() => store[Symbol.dispose]()).not.toThrow();
    await expect(store[Symbol.asyncDispose]()).resolves.toBeUndefined();

    // Constructor exception cleans up handle cleanly on future schema version mismatch
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-ctor-"));
    const badDbPath = path.join(tmpDir, "future.sqlite");
    try {
      const seedDb = new DatabaseSync(badDbPath);
      seedDb.exec(`
        CREATE TABLE meow_schema_versions (
          component TEXT PRIMARY KEY,
          version INTEGER NOT NULL,
          description TEXT NOT NULL DEFAULT '',
          applied_at TEXT NOT NULL DEFAULT ''
        );
        INSERT INTO meow_schema_versions (component, version, description, applied_at)
        VALUES ('meowhub_state', 999, 'future', '2026-01-01T00:00:00Z');
      `);
      seedDb.close();
      expect(() => new SqliteHubStore(badDbPath)).toThrow();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    const pgStore = new PostgresHubStore("postgresql://user:pass@127.0.0.1:5432/db");
    await pgStore.close();
    await expect(pgStore.close()).resolves.toBeUndefined();
    await expect(pgStore[Symbol.asyncDispose]()).resolves.toBeUndefined();
  });

  it("K8s SSRF proxy YAML blocks loopback, unspecified, IPv6 link-local/ULA & IPv4-mapped IPv6 CIDRs", () => {
    const yamlPath = path.join(REPO_ROOT, "deploy/k8s/mcp-egress-and-ssrf-proxy.yaml");
    const text = fs.readFileSync(yamlPath, "utf8");
    for (const cidr of [
      "127.0.0.0/8",
      "0.0.0.0/8",
      "::1/128",
      "::/128",
      "fe80::/10",
      "fc00::/7",
      "::ffff:0:0/96",
    ]) {
      expect(text).toContain(cidr);
    }
  });
});

describe("Wave 5: MeowOntology Sibling Integration", () => {
  it("configures meowontologyUrl/meowontologyJwtSecret and issues aud=https://meowontology.local/api tokens", () => {
    const secret = "meowontology-dedicated-jwt-signing-secret-32b";
    const settings = new HubSettings({
      meowontologyUrl: "http://meowontology.internal:8080",
      meowontologyJwtSecret: secret,
    });
    expect(settings.meowontologyUrl).toBe("http://meowontology.internal:8080");
    expect(settings.meowontologyJwtSecret).toBe(secret);

    const gw = new EnterpriseMcpKnowledgeGateway(settings);
    expect(gw.siblingUrls()["meowontology"]).toBe("http://meowontology.internal:8080");

    const token = gw.issueOntologyBearerToken({
      tenantId: "org-default",
      userId: "usr_lead_eng",
      roles: ["service"],
      scopes: ["ontology:read", "ontology:query"],
    });
    const verified = verifySignedBearerToken(`Bearer ${token}`, {
      secret,
      expectedAudience: MEOWONTOLOGY_JWT_AUDIENCE,
    });
    expect(verified.audience).toBe("https://meowontology.local/api");
    expect(verified.tenant_id).toBe("org-default");
    expect(verified.scopes).toEqual(["ontology:read", "ontology:query"]);

    // Audience mismatch fails verification
    expect(() =>
      verifySignedBearerToken(`Bearer ${token}`, { secret, expectedAudience: "meowhub" }),
    ).toThrow();

    // Missing secret fails closed
    const noSecretSettings = new HubSettings({ meowontologyJwtSecret: null });
    expect(() =>
      issueMeowOntologyToken(noSecretSettings, { tenantId: "org-default", userId: "u1" }),
    ).toThrow(/MEOWONTOLOGY_JWT_SECRET_REQUIRED/);
  });
});

describe("Wave 6: Unified CLI (mcp-stdio & info) + ESM Subpath Lazy-Loading SDK", () => {
  it("supports mcp-stdio primary command, mcp alias, and standardized info JSON output", async () => {
    expect(parseCliArgs(["mcp-stdio"]).command).toBe("mcp-stdio");
    expect(parseCliArgs(["mcp"]).command).toBe("mcp");

    let stdoutBuf = "";
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      stdoutBuf += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
      return true;
    }) as typeof process.stdout.write;
    try {
      expect(await cliMain(["--help"])).toBe(0);
      expect(stdoutBuf).toContain("mcp-stdio");

      stdoutBuf = "";
      expect(await cliMain(["info"])).toBe(0);
      const info = JSON.parse(stdoutBuf) as Record<string, unknown>;
      expect(info["service"]).toBe("meowhub");
      expect(info["managed_hard_locks"]).toBeDefined();
      expect((info["siblings"] as Record<string, unknown>)["meowontology"]).toBeDefined();
    } finally {
      process.stdout.write = origWrite;
    }
  });

  it("splits package.json exports and eliminates eager fastify/@modelcontextprotocol/sdk/cli imports from index & sdk", async () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"),
    ) as { exports: Record<string, unknown> };
    expect(Object.keys(pkg.exports)).toEqual(
      expect.arrayContaining([".", "./sdk", "./server", "./mcp"]),
    );

    // 1. Static dependency graph of src/index.ts & src/sdk.ts must NOT include fastify, MCP SDK, or cli
    for (const entry of [
      path.join(REPO_ROOT, "src/index.ts"),
      path.join(REPO_ROOT, "src/sdk.ts"),
    ]) {
      const externals = collectStaticImportSpecifiers(entry);
      for (const spec of externals) {
        expect(spec).not.toMatch(/^fastify(?:\/|$)/);
        expect(spec).not.toMatch(/^@modelcontextprotocol\/sdk(?:\/|$)/);
      }
      const rawNoComments = fs
        .readFileSync(entry, "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/.*$/gm, "");
      expect(rawNoComments).not.toMatch(/["']\.\/cli\.js["']/);
      expect(rawNoComments).not.toContain("fastify");
      expect(rawNoComments).not.toContain("@modelcontextprotocol/sdk");
    }

    // 2. Lazy loaders load server and MCP modules on demand
    const serverMod = await loadServer();
    expect(typeof serverMod.createControlApp).toBe("function");
    expect(typeof serverMod.createEgressProxyApp).toBe("function");

    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.buildMcpServer).toBe("function");

    // 3. When dist/ is built, verify dist/index.js & dist/sdk.js static graph & clean Node ESM load
    const distIndex = path.join(REPO_ROOT, "dist/index.js");
    const distSdk = path.join(REPO_ROOT, "dist/sdk.js");
    if (fs.existsSync(distIndex) && fs.existsSync(distSdk)) {
      for (const distEntry of [distIndex, distSdk]) {
        const distExternals = collectStaticImportSpecifiers(distEntry);
        for (const spec of distExternals) {
          expect(spec).not.toMatch(/^fastify(?:\/|$)/);
          expect(spec).not.toMatch(/^@modelcontextprotocol\/sdk(?:\/|$)/);
        }
      }
      const probeOut = execFileSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `const idx = await import(${JSON.stringify(distIndex)}); const sdk = await import(${JSON.stringify(distSdk)}); console.log(JSON.stringify({ hasRuntime: typeof idx.MeowHubRuntime === "function", hasLoadServer: typeof idx.loadServer === "function", hasSdkRuntime: typeof sdk.MeowHubRuntime === "function" }));`,
        ],
        { encoding: "utf8" },
      );
      expect(JSON.parse(probeOut.trim())).toEqual({
        hasRuntime: true,
        hasLoadServer: true,
        hasSdkRuntime: true,
      });
    }
  });
});
