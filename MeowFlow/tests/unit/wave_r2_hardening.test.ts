/**
 * Wave R2 Comprehensive Security, Durability, Harness & JS-Native Hardening Regression Suite for MeowFlow.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { Rational, issueSignedBearerToken } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  ApprovalDecisionType,
  BoundedAgentLoop,
  CapabilityBus,
  ConfidentialityLabel,
  ContextCompactionCapability,
  DBOS_PG16_SCHEMA_SQL,
  DeltaChannel,
  DeterministicEnv,
  DnsPinningSsrfGuard,
  DoubleTextingStrategy,
  DualAuthorityReceiptVerifier,
  DualTimelineMemoryStore,
  END,
  ExactBudgetAndLoopGuardCapability,
  FailClosedPiiGateway,
  FiveWindowBudgetStore,
  FlowSettings,
  FrozenClock,
  GenerationFence,
  HardenedDockerSandboxBackend,
  IntegrityLabel,
  KillSwitchLevel,
  LastValue,
  LocalRulePolicyEngine,
  LocalWorkspaceFilesystem,
  MeowFlowService,
  MeowWikiConnector,
  ModelPricingRegistry,
  type NodeContext,
  OpaHttpPolicyAdapter,
  PendingStartJournal,
  PerRunBudgetController,
  type PgClientLike,
  type PgPoolLike,
  PinnedKeyRegistry,
  PolicyAction,
  PolicyDeniedError,
  PostgresDbosStore,
  Principal,
  ReceiptVerificationError,
  ResilienceAndGatewayCapability,
  RunContext,
  START,
  SafeArchiveGuard,
  ScriptedLLM,
  SecretScrubber,
  SecurityGuardrailCapability,
  SeededIdGen,
  SeededRng,
  ShellAstGuard,
  SkillCatalog,
  StandbyPrewarmPool,
  StateGraph,
  StateSchema,
  StopReason,
  TaintLabels,
  ToolResultEnvelope,
  ToolSpec,
  Topic,
  TransientInfraError,
  TrustBand,
  TrustLadder,
  UsageMetrics,
  WebhookHmacVerifier,
  WorkflowBlockedError,
  WorkflowJournal,
  WorkspaceCheckpointer,
  ZeroCredentialEgressProxy,
  createBudgetWindowLimits,
  createMessage,
  createModelRequest,
  createModelResponse,
  createPolicyDecision,
  createReasoningBlock,
  createResolvedRunOptions,
  createResumeCommand,
  createToolCall,
  createToolExecutionRequest,
  createToolResult,
  generateEd25519KeyPair,
  scrubCrossOriginRedirectHeaders,
  sha256Hex,
  signReceipt,
  stripBinaryMetadata,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function buildZipBuffer(
  entries: Array<{
    name: string;
    content: Buffer;
    deflate?: boolean;
    liedUncompressedSize?: number;
  }>,
): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const method = entry.deflate ? 8 : 0;
    const compData = entry.deflate ? zlib.deflateRawSync(entry.content) : entry.content;
    const crc = zlib.crc32(entry.content) >>> 0;
    const reportedUncomp = entry.liedUncompressedSize ?? entry.content.length;

    const lfh = Buffer.alloc(30 + nameBuf.length);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compData.length, 18);
    lfh.writeUInt32LE(reportedUncomp, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(lfh, 30);

    const cdh = Buffer.alloc(46 + nameBuf.length);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compData.length, 20);
    cdh.writeUInt32LE(reportedUncomp, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    nameBuf.copy(cdh, 46);

    localParts.push(lfh, compData);
    cdParts.push(cdh);
    offset += lfh.length + compData.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function buildTarEntry(name: string, typeflag: string): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, Math.min(Buffer.byteLength(name), 100), "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write("00000000000\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header[156] = typeflag.charCodeAt(0);
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let chksum = 0;
  for (let i = 0; i < 512; i += 1) chksum += header[i]!;
  header.write(`${chksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return Buffer.concat([header, Buffer.alloc(1024, 0)]);
}

describe("Wave R2 Hardening Regressions (MeowFlow)", () => {
  it("P0-1 & P0-3: enforces NODE_ENV=production fail-closed auth, v1 signed Bearer tokens, and cross-tenant /mcp isolation", async () => {
    const keys = [
      "NODE_ENV",
      "MEOWFLOW_ENVIRONMENT",
      "MEOWFLOW_ENV",
      "MEOW_ENVIRONMENT",
      "MEOW_ENV",
      "MEOWFLOW_HMAC_SECRET",
      "MEOW_HMAC_SECRET",
    ] as const;
    const backup = new Map<string, string | undefined>(keys.map((k) => [k, process.env[k]]));

    try {
      for (const k of keys) delete process.env[k];
      process.env["NODE_ENV"] = "production";

      // Fails closed when NODE_ENV=production and HMAC secret is missing
      expect(() => new FlowSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      expect(() => new MeowFlowService()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);

      const prodSecret = "Pr0d!Flow#Str0ng$Secret%Key^9876543210";
      process.env["MEOWFLOW_HMAC_SECRET"] = prodSecret;
      const settings = new FlowSettings();
      expect(settings.environment).toBe("production");

      const service = new MeowFlowService({ settings, allowInMemoryInProd: true });
      const app = createApp(service);
      try {
        // Static dev tokens MUST be disabled in production!
        const devAdminResp = await app.inject({
          method: "GET",
          url: "/v1/sessions",
          headers: { authorization: "Bearer dev-admin-token" },
        });
        expect(devAdminResp.statusCode).toBe(401);

        const devSalesResp = await app.inject({
          method: "GET",
          url: "/v1/sessions",
          headers: { authorization: "Bearer dev-sales-token" },
        });
        expect(devSalesResp.statusCode).toBe(401);

        // Signed v1.* token with wrong audience -> 403
        const wrongAudTok = issueSignedBearerToken({
          secret: prodSecret,
          tenantId: "tenant_a",
          userId: "alice",
          roles: ["sales"],
          scopes: ["read", "write"],
          audience: "https://other.local/mcp",
        });
        const wrongAudResp = await app.inject({
          method: "GET",
          url: "/v1/sessions",
          headers: { authorization: `Bearer ${wrongAudTok}` },
        });
        expect(wrongAudResp.statusCode).toBe(403);

        // Valid signed v1.* tokens for Tenant A and Tenant B
        const tokenA = issueSignedBearerToken({
          secret: prodSecret,
          tenantId: "tenant_a",
          userId: "alice",
          roles: ["sales"],
          scopes: ["read", "write"],
          audience: "https://meowflow.local/mcp",
        });
        const tokenB = issueSignedBearerToken({
          secret: prodSecret,
          tenantId: "tenant_b",
          userId: "bob",
          roles: ["sales"],
          scopes: ["read", "write"],
          audience: "https://meowflow.local/mcp",
        });

        // Tenant A starts a run via REST
        const runA = await app.inject({
          method: "POST",
          url: "/v1/runs",
          headers: { authorization: `Bearer ${tokenA}` },
          payload: { query: "Confidential report for Tenant A" },
        });
        expect(runA.statusCode).toBe(200);
        const runAId = String(runA.json()["run_id"]);

        // P0-3: Tenant B calls /mcp flow_list_sessions -> MUST NOT see Tenant A's sessions!
        const mcpListB = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            authorization: `Bearer ${tokenB}`,
            accept: "application/json",
            "content-type": "application/json",
          },
          payload: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "flow_list_sessions", arguments: {} },
          },
        });
        expect(mcpListB.statusCode).toBe(200);
        const listBText = String(mcpListB.json().result.content[0].text);
        expect(JSON.parse(listBText)).toEqual([]);

        // Tenant B tries to inspect Tenant A's run_id via /mcp -> denied/error!
        const mcpGetB = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            authorization: `Bearer ${tokenB}`,
            accept: "application/json",
            "content-type": "application/json",
          },
          payload: {
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: { name: "flow_get_run_status", arguments: { run_id: runAId } },
          },
        });
        expect(mcpGetB.statusCode).toBe(200);
        expect(mcpGetB.json().result?.isError).toBe(true);

        // Tenant A calls /mcp flow_list_sessions -> sees its own session!
        const mcpListA = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            authorization: `Bearer ${tokenA}`,
            accept: "application/json",
            "content-type": "application/json",
          },
          payload: {
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "flow_list_sessions", arguments: {} },
          },
        });
        expect(mcpListA.statusCode).toBe(200);
        const listAText = String(mcpListA.json().result.content[0].text);
        const sessionsA = JSON.parse(listAText) as Array<{ tenant_id: string }>;
        expect(sessionsA).toHaveLength(1);
        expect(sessionsA[0]!.tenant_id).toBe("tenant_a");
      } finally {
        await app.close();
      }
    } finally {
      for (const [k, v] of backup.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it("P0-6: enforces dial-time IP pinning, query preservation, case-insensitive creds, HTTPS-only creds, redirect scrubbing & jobId guard", async () => {
    const guard = new DnsPinningSsrfGuard({
      allowedDomains: ["api.partner.example", "dns.google"],
      resolver: (h) => (h === "api.partner.example" ? ["93.184.216.34"] : ["8.8.8.8"]),
    });

    // Preserves query string & normalizes trailing dot
    const pinned = guard.validateAndPin("https://api.partner.example./v1/items?page=2&sort=asc");
    expect(pinned.host).toBe("api.partner.example");
    expect(pinned.path).toBe("/v1/items?page=2&sort=asc");
    expect(pinned.pinned_ip).toBe("93.184.216.34");

    // Creates real dial-time pinned undici Agent
    const agent = guard.createPinnedAgent(pinned);
    await agent.close();

    // Blocks DoH, DoT (port 853), and inline URL credentials
    expect(() => guard.validateAndPin("https://dns.google/dns-query")).toThrow(PolicyDeniedError);
    expect(() => guard.validateAndPin("https://api.partner.example:853/dns")).toThrow(
      PolicyDeniedError,
    );
    expect(() =>
      guard.validateAndPin("https://user:pass@api.partner.example/v1/items"),
    ).toThrow(PolicyDeniedError);

    // Cross-origin redirect strips x-api-key, x-goog-api-key, x-auth-token
    const scrubbed = scrubCrossOriginRedirectHeaders({
      sourceUrl: "https://api.partner.example/a",
      targetUrl: "https://other.example/b",
      headers: {
        "X-Api-Key": "secret-1",
        "X-Goog-Api-Key": "secret-2",
        "X-Auth-Token": "secret-3",
        Accept: "application/json",
      },
    });
    expect("X-Api-Key" in scrubbed).toBe(false);
    expect("X-Goog-Api-Key" in scrubbed).toBe(false);
    expect("X-Auth-Token" in scrubbed).toBe(false);
    expect(scrubbed["Accept"]).toBe("application/json");

    const proxy = new ZeroCredentialEgressProxy({
      ssrfGuard: guard,
      hostCredentials: { "api.partner.example": { "X-Api-Key": "real-host-key" } },
    });

    // Strict jobId validation prevents UDS path traversal
    expect(() => proxy.openTunnel("../escape")).toThrow(PolicyDeniedError);
    expect(() => proxy.openTunnel("job/sub")).toThrow(PolicyDeniedError);

    const tunnel = proxy.openTunnel("job_safe_1");
    // Case-insensitive header replacement (no duplicate x-api-key / caller spoofing)
    const [, hdrs] = proxy.prepareOutboundRequest({
      jobId: "job_safe_1",
      tunnelToken: tunnel.ephemeral_token,
      url: "https://api.partner.example/v1/items?q=1",
      callerHeaders: { "x-api-key": "caller-spoof", "X-Trace": "t1" },
    });
    expect(hdrs["X-Api-Key"]).toBe("real-host-key");
    expect("x-api-key" in hdrs).toBe(false);
    expect(hdrs["X-Trace"]).toBe("t1");

    // Plaintext http:// forbidden when injecting host credentials!
    expect(() =>
      proxy.prepareOutboundRequest({
        jobId: "job_safe_1",
        tunnelToken: tunnel.ephemeral_token,
        url: "http://api.partner.example/v1/items",
      }),
    ).toThrow(/plaintext/i);
  });

  it("P0-7: hardens ShellAstGuard against &, <(...), no-space redirects, escaped quotes, dangerous env & path escapes", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-r2-shell-"));
    try {
      const guard = new ShellAstGuard({ workspaceRoot: tmpDir });
      // Single & background split
      expect(guard.inspectCommand("ls & rm -rf /").action).toBe(PolicyAction.DENY);
      // Process substitution
      expect(guard.inspectCommand("cat <(echo hi)").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("echo hi >(cat)").action).toBe(PolicyAction.DENY);
      // No-space redirects (>, <, &>, 3>)
      expect(guard.inspectCommand("echo hi>/tmp/pwn").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("cat</etc/passwd").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("ls &>/tmp/pwn").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("ls 3>/tmp/pwn").action).toBe(PolicyAction.DENY);
      // Escaped quotes inside double quotes
      expect(guard.inspectCommand('echo "hello\\\\" && rm -rf /').action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand('echo "a\\"; not_a_cmd"').action).toBe(PolicyAction.ALLOW);
      // Dangerous env prefixes
      expect(guard.inspectCommand("LD_PRELOAD=/tmp/x.so ls").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("NODE_OPTIONS=--require=/tmp/pwn.js ls").action).toBe(
        PolicyAction.DENY,
      );
      expect(guard.inspectCommand("PATH=/tmp/evil ls").action).toBe(PolicyAction.DENY);
      // Path escapes on READONLY_VERBS
      expect(guard.inspectCommand("cat /etc/passwd").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("head ../outside.txt").action).toBe(PolicyAction.DENY);
      expect(guard.inspectCommand("grep --file=../outside.txt pat .").action).toBe(
        PolicyAction.DENY,
      );
      expect(guard.inspectCommand("cat README.md").action).toBe(PolicyAction.ALLOW);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P0-8, P0-9, P0-14: hardens SafeArchiveGuard, WorkspaceCheckpointer, LocalWorkspaceFilesystem & journals", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-r2-fs-"));
    try {
      // P0-8: ZIP bomb with lied CD uncompressedSize = 10 but 4096 actual inflated bytes
      const arch = new SafeArchiveGuard({
        maxEntries: 10,
        maxUncompressedBytes: 512,
        maxExpansionRatio: 50,
      });
      const liedBomb = buildZipBuffer([
        {
          name: "bomb.txt",
          content: Buffer.alloc(4096, 0x41),
          deflate: true,
          liedUncompressedSize: 10,
        },
      ]);
      expect(() => arch.validateZipBytes(liedBomb)).toThrow(PolicyDeniedError);

      // Backslash, null byte, and protected paths blocked on ZIP & TAR
      expect(() =>
        arch.validateZipBytes(buildZipBuffer([{ name: "..\\evil.txt", content: Buffer.from("x") }])),
      ).toThrow(PolicyDeniedError);
      expect(() =>
        arch.validateZipBytes(buildZipBuffer([{ name: ".env", content: Buffer.from("KEY=1") }])),
      ).toThrow(PolicyDeniedError);
      expect(() =>
        arch.validateZipBytes(
          buildZipBuffer([{ name: ".git/config", content: Buffer.from("[core]") }]),
        ),
      ).toThrow(PolicyDeniedError);

      expect(() => arch.validateTarBytes(buildTarEntry(".env.prod", "0"))).toThrow(
        PolicyDeniedError,
      );
      expect(() => arch.validateTarBytes(buildTarEntry("sub\\evil.txt", "0"))).toThrow(
        PolicyDeniedError,
      );
      // Disallowed TAR typeflags (FIFO "6", char dev "3", block dev "4")
      expect(() => arch.validateTarBytes(buildTarEntry("pipe", "6"))).toThrow(/typeflag/);
      expect(() => arch.validateTarBytes(buildTarEntry("dev0", "3"))).toThrow(/typeflag/);

      // P0-9: WorkspaceCheckpointer rejects traversal checkpointId & blocks symlink on restore
      const wsDir = path.join(tmpDir, "ws");
      fs.mkdirSync(wsDir, { recursive: true });
      const outside = path.join(tmpDir, "outside.txt");
      fs.writeFileSync(outside, "SECRET", "utf8");
      const symInside = path.join(wsDir, "link.txt");
      fs.symlinkSync(outside, symInside);

      const localFs = new LocalWorkspaceFilesystem(wsDir);
      const insideFile = path.join(localFs.root, "inside.txt");
      fs.writeFileSync(insideFile, "INSIDE", "utf8");
      const absInternalLink = path.join(localFs.root, "internal_link.txt");
      fs.symlinkSync(insideFile, absInternalLink);
      // Absolute paths pointing at symlinks (both escaping AND internal) MUST be blocked!
      await expect(localFs.readFile(path.join(localFs.root, "link.txt"))).rejects.toThrow(
        /Symlink component blocked/,
      );
      await expect(localFs.readFile(absInternalLink)).rejects.toThrow(/Symlink component blocked/);
      await expect(localFs.readFile(symInside)).rejects.toThrow(PolicyDeniedError);

      const cp = new WorkspaceCheckpointer(wsDir);
      await expect(cp.capture("../escape")).rejects.toThrow(PolicyDeniedError);
      await expect(cp.restore("cp/bad")).rejects.toThrow(PolicyDeniedError);

      await localFs.writeFile("data.txt", "v1");
      await cp.capture("snap_1");
      fs.unlinkSync(path.join(wsDir, "data.txt"));
      fs.symlinkSync(outside, path.join(wsDir, "data.txt"));
      await expect(cp.restore("snap_1")).rejects.toThrow(PolicyDeniedError);
      expect(fs.readFileSync(outside, "utf8")).toBe("SECRET");

      // P0-14: WorkflowJournal & PendingStartJournal path traversal rejection
      expect(() => new WorkflowJournal(path.join(tmpDir, "j"), "../escape")).toThrow(
        PolicyDeniedError,
      );
      const pending = new PendingStartJournal(path.join(tmpDir, "p"));
      await expect(pending.recordPending("../escape", {})).rejects.toThrow(PolicyDeniedError);
      expect(() => new HardenedDockerSandboxBackend({ sandboxId: "../bad" })).toThrow(
        PolicyDeniedError,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P0-10: enforces FORCE ROW LEVEL SECURITY + WITH CHECK on all 6 DBOS PG16 tables & detects outbox digest conflict", async () => {
    const tables = [
      "meowflow_checkpoints",
      "meowflow_checkpoint_writes",
      "meowflow_delta_logs",
      "meowflow_outbox_idempotency",
      "meowflow_thread_blocks",
      "meowflow_patched_markers",
    ];
    for (const tbl of tables) {
      expect(DBOS_PG16_SCHEMA_SQL).toContain(`ALTER TABLE ${tbl} ENABLE ROW LEVEL SECURITY;`);
      expect(DBOS_PG16_SCHEMA_SQL).toContain(`ALTER TABLE ${tbl} FORCE ROW LEVEL SECURITY;`);
      expect(DBOS_PG16_SCHEMA_SQL).toContain(
        `CREATE POLICY ${tbl}_tenant_isolation ON ${tbl}`,
      );
    }
    expect(DBOS_PG16_SCHEMA_SQL).toContain(
      "WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))",
    );
    expect(DBOS_PG16_SCHEMA_SQL).toContain("CHECK (tenant_id <> '')");
    expect(DBOS_PG16_SCHEMA_SQL).toContain("UNIQUE(tenant_id, thread_id, checkpoint_id)");
    expect(DBOS_PG16_SCHEMA_SQL).toContain("PRIMARY KEY(tenant_id, idempotency_key)");

    // Test outbox conflict with differing action_digest throws WorkflowBlockedError
    const outboxMap = new Map<string, string>();
    const fakeClient: PgClientLike = {
      async query(sql: string, params?: unknown[]) {
        if (sql.includes("INSERT INTO meowflow_outbox_idempotency") && params) {
          const key = `${String(params[0])}:${String(params[1])}`;
          if (outboxMap.has(key)) return { rows: [], rowCount: 0 };
          outboxMap.set(key, String(params[2]));
          return { rows: [], rowCount: 1 };
        }
        if (sql.includes("SELECT action_digest FROM meowflow_outbox_idempotency") && params) {
          const key = `${String(params[0])}:${String(params[1])}`;
          const dig = outboxMap.get(key);
          return { rows: dig ? [{ action_digest: dig }] : [], rowCount: dig ? 1 : 0 };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {},
    };
    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
      async end() {},
    };
    const store = new PostgresDbosStore("postgresql://fake", {
      tenantId: "tenant_a",
      pool: fakePool,
    });
    expect(
      await store.recordOutboxOnce({
        idempotencyKey: "ik_1",
        actionDigest: "digest_A",
        result: { ok: true },
      }),
    ).toBe(true);
    // Same digest -> idempotent false
    expect(
      await store.recordOutboxOnce({
        idempotencyKey: "ik_1",
        actionDigest: "digest_A",
        result: { ok: true },
      }),
    ).toBe(false);
    // Conflicting digest -> WorkflowBlockedError!
    await expect(
      store.recordOutboxOnce({
        idempotencyKey: "ik_1",
        actionDigest: "digest_TAMPERED",
        result: { ok: true },
      }),
    ).rejects.toThrow(WorkflowBlockedError);
    await store.close();
  });

  it("P1: verifies OPA HTTP evaluation, hook config regex/globs, StateGraph lease renewal, parallel interrupts, DeltaChannel resume & ROLLBACK", async () => {
    // 1. LocalRulePolicyEngine.fromHookConfig loads repo pre_tool_guard.json cleanly (JS-valid regex + globs)
    const hookPath = path.join(REPO_ROOT, ".agents/hooks/pre_tool_guard.json");
    const hookEngine = LocalRulePolicyEngine.fromHookConfig(hookPath);
    const principal = new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["sales"],
      scopes: ["read", "write"],
    });
    const sudoDecision = hookEngine.evaluate({
      principal,
      toolReq: createToolExecutionRequest({
        call: createToolCall({ call_id: "c1", name: "bash", arguments: { command: "SUDO ls" } }),
        spec: new ToolSpec({ name: "bash", description: "Run shell" }),
      }),
    });
    expect(sudoDecision.action).toBe(PolicyAction.DENY);

    // 2. OpaHttpPolicyAdapter performs real fetch with redirect: "manual" and fails closed on 3xx
    const fetchCalls: Array<{ url: string; init: RequestInit }> = [];
    const opaEnforce = new OpaHttpPolicyAdapter({
      mode: "enforce",
      opaUrl: "http://opa.internal:8181/v1/data/meowflow/authz",
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        fetchCalls.push({ url: String(url), init: init ?? {} });
        return new Response(JSON.stringify({ result: { action: "deny", rule_id: "OPA_DENY" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }) as typeof fetch,
    });
    const dummyCtx = new RunContext({
      runId: "r_opa",
      threadId: "th_opa",
      principal,
      deps: {},
    });
    const opaRes = await opaEnforce.evaluateWithLocal({
      ctx: dummyCtx,
      localDecision: createPolicyDecision({
        action: PolicyAction.ALLOW,
        rule_id: "LOCAL_ALLOW",
        reason: "ok",
      }),
      opaInput: { tool_name: "lookup" },
    });
    expect(opaRes.action).toBe(PolicyAction.DENY);
    expect(opaRes.rule_id).toBe("OPA_DENY");
    expect(fetchCalls[0]!.init.redirect).toBe("manual");

    // 3. StateGraph: lease renewal across supersteps + parallel interrupts + DeltaChannel step-0 snapshot across resume
    const clock = new FrozenClock();
    const env = new DeterministicEnv({
      clock,
      idGen: new SeededIdGen("r2g"),
      rng: new SeededRng(1),
    });
    const fence = new GenerationFence({ clock, leaseTtlSeconds: 10.0 });
    const schema = new StateSchema([
      new LastValue("step_count", 0),
      new DeltaChannel("trail", { snapshotFrequency: 3 }),
    ]);
    const g = new StateGraph(schema);
    g.addNode("s1", (st) => {
      clock.advance(6.0);
      return { step_count: Number(st["step_count"]) + 1, trail: ["s1"] };
    });
    g.addNode("s2", (st) => {
      clock.advance(6.0); // Total 12s > 10s TTL, succeeds ONLY because lease renewed at each superstep!
      return { step_count: Number(st["step_count"]) + 1, trail: ["s2"] };
    });
    g.addEdge(START, "s1").addEdge("s1", "s2").addEdge("s2", END);
    const compiledLease = g.compile({ env, generationFence: fence });
    const leaseRes = await compiledLease.ainvoke({ trail: ["seed0"] }, { threadId: "th_lease_renew" });
    expect(leaseRes.status).toBe("completed");
    expect(leaseRes.state["step_count"]).toBe(2);
    expect(leaseRes.state["trail"]).toEqual(["seed0", "s1", "s2"]);

    // Parallel interrupts collected (not overwritten) AND DeltaChannel step-0 snapshot preserved across resume
    const parSchema = new StateSchema([
      new Topic("done", { accumulate: true }),
      new DeltaChannel("audit", { snapshotFrequency: 5 }),
    ]);
    const pg = new StateGraph(parSchema);
    pg.addNode("gate_a", (_s, ctx: NodeContext) => {
      const cmd = ctx.interrupt({ branch: "A" });
      return { done: [`A:${cmd.decision}`], audit: ["a_ok"] };
    });
    pg.addNode("gate_b", (_s, ctx: NodeContext) => {
      const cmd = ctx.interrupt({ branch: "B" });
      return { done: [`B:${cmd.decision}`], audit: ["b_ok"] };
    });
    pg.addEdge(START, "gate_a").addEdge(START, "gate_b");
    pg.addEdge("gate_a", END).addEdge("gate_b", END);
    const compiledPar = pg.compile({ env: DeterministicEnv.deterministic({ namespace: "par2" }) });
    const par1 = await compiledPar.ainvoke({ audit: ["init_seed"] }, { threadId: "th_par2" });
    expect(par1.status).toBe("interrupted");
    const parallelInts = par1.pending_interrupt!["parallel_interrupts"] as Array<{
      ticket_id: string;
      node_name: string;
    }>;
    expect(parallelInts).toHaveLength(2);
    expect(new Set(parallelInts.map((x) => x.node_name))).toEqual(new Set(["gate_a", "gate_b"]));

    // Resume first gate -> second gate still interrupts, seed preserved!
    const par2 = await compiledPar.aresume(
      createResumeCommand({
        ticket_id: parallelInts[0]!.ticket_id,
        decision: ApprovalDecisionType.APPROVE,
      }),
      { threadId: "th_par2" },
    );
    expect(par2.status).toBe("interrupted");
    const remainingTicket = String(par2.pending_interrupt!["ticket_id"]);
    const par3 = await compiledPar.aresume(
      createResumeCommand({
        ticket_id: remainingTicket,
        decision: ApprovalDecisionType.APPROVE,
      }),
      { threadId: "th_par2" },
    );
    expect(par3.status).toBe("completed");
    expect(par3.state["audit"]).toEqual(["init_seed", "a_ok", "b_ok"]);

    // ROLLBACK on first run cleanly resets instead of loading aborted run's partial writes
    let enteredResolve!: () => void;
    const entered = new Promise<void>((r) => {
      enteredResolve = r;
    });
    let releaseFirst!: () => void;
    const gate = new Promise<void>((r) => {
      releaseFirst = r;
    });
    const rbSchema = new StateSchema([new Topic("log", { accumulate: true })]);
    const rbg = new StateGraph(rbSchema);
    rbg.addNode("step1", async (s) => {
      if (Array.isArray(s["log"]) && s["log"].includes("first")) {
        enteredResolve();
        await gate;
      }
      return { log: ["step1_done"] };
    });
    rbg.addNode("step2", () => ({ log: ["step2_done"] }));
    rbg.addEdge(START, "step1").addEdge("step1", "step2").addEdge("step2", END);
    const rbCompiled = rbg.compile({ env: DeterministicEnv.deterministic({ namespace: "rb" }) });
    const firstRunP = rbCompiled.ainvoke(
      { log: ["first"] },
      { threadId: "th_rb", doubleTexting: DoubleTextingStrategy.ROLLBACK },
    );
    await entered;
    const rollbackRunP = rbCompiled.ainvoke(
      { log: ["second"] },
      { threadId: "th_rb", doubleTexting: DoubleTextingStrategy.ROLLBACK },
    );
    releaseFirst();
    const firstRes = await firstRunP;
    const secondRes = await rollbackRunP;
    expect(firstRes.status).toBe("aborted");
    expect(secondRes.status).toBe("completed");
    expect(secondRes.state["log"]).toEqual(["second", "step1_done", "step2_done"]);
  });

  it("P1 Harness: bills MAX_TOKENS escalation & 529 failover model, preserves error envelopes, validates strict zero-arg tools, enforces tool timeout & scopes guardrails", async () => {
    const pricing = ModelPricingRegistry.default();
    const frontierPrice = pricing.get("frontier-default");
    // worstCaseCost uses max(input_per_m=3, cache_write_per_m=15/4=3.75)
    const wc = frontierPrice.worstCaseCost({ estimatedInputTokens: 1_000_000, maxOutputTokens: 0 });
    expect(wc.equals(Rational.of(15, 4))).toBe(true);

    // 1. MAX_TOKENS escalation bills BOTH calls AND 529 failover bills response.model ("small-default")!
    const store = new FiveWindowBudgetStore(createBudgetWindowLimits({ run_usd: Rational.of(10, 1) }));
    const controller = new PerRunBudgetController({
      pricing,
      store,
      maxCostUsd: Rational.of(10, 1),
    });
    const budgetCap = new ExactBudgetAndLoopGuardCapability({ controller });
    const gwCap = new ResilienceAndGatewayCapability({
      baseBackoffSeconds: 0,
      fallbackTarget: ["openai", "small-default"],
    });
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r_trunc",
        model: "frontier-default",
        provider: "anthropic",
        message: createMessage({ message_id: "m1", role: "assistant", content: "partial" }),
        stop_reason: StopReason.MAX_TOKENS,
        usage: new UsageMetrics({ input_tokens: 1000, output_tokens: 100 }),
      }),
      createModelResponse({
        response_id: "r_ok",
        model: "frontier-default",
        provider: "anthropic",
        message: createMessage({ message_id: "m2", role: "assistant", content: "complete" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 1000, output_tokens: 200 }),
      }),
    ]);
    const ctx = new RunContext({
      runId: "run_bill",
      threadId: "th_bill",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      deps: {},
      options: createResolvedRunOptions({ model: "frontier-default" }),
    });
    const loop = new BoundedAgentLoop({ llm, bus: new CapabilityBus([budgetCap, gwCap]) });
    const out = await loop.arun({ userInput: "test", ctx });
    // Total billed usage MUST include BOTH calls (2000 input + 300 output)
    expect(out.total_usage.input_tokens).toBe(2000);
    expect(out.total_usage.output_tokens).toBe(300);
    const expectedCombined = frontierPrice.calculateCost(
      new UsageMetrics({ input_tokens: 2000, output_tokens: 300 }),
    );
    expect(controller.settled_usd.equals(expectedCombined)).toBe(true);

    // 529 failover bills response.model ("small-default"), NOT request.model ("frontier-default")
    const fbController = new PerRunBudgetController({
      pricing,
      maxCostUsd: Rational.of(10, 1),
    });
    const fbLlm = new ScriptedLLM([
      new TransientInfraError("529 #1", { statusCode: 529 }),
      new TransientInfraError("529 #2", { statusCode: 529 }),
      createModelResponse({
        response_id: "r_small",
        model: "small-default",
        provider: "openai",
        message: createMessage({ message_id: "m_s", role: "assistant", content: "ok" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 1_000_000, output_tokens: 0 }),
      }),
    ]);
    const fbLoop = new BoundedAgentLoop({
      llm: fbLlm,
      bus: new CapabilityBus([
        new ExactBudgetAndLoopGuardCapability({ controller: fbController }),
        new ResilienceAndGatewayCapability({
          baseBackoffSeconds: 0,
          fallbackTarget: ["openai", "small-default"],
        }),
      ]),
    });
    await fbLoop.arun({ userInput: "failover", ctx });
    // small-default input_per_m is $0.25 (1/4), NOT frontier-default $3.00!
    expect(fbController.settled_usd.equals(Rational.of(1, 4))).toBe(true);

    // 2. Compaction preserves ok: false on oversized error envelopes
    const comp = new ContextCompactionCapability({ maxSingleToolChars: 80 });
    const bigErrRes = await comp.onAfterToolResult(
      ctx,
      createToolExecutionRequest({
        call: createToolCall({ call_id: "ce1", name: "fail_tool", arguments: {} }),
        spec: new ToolSpec({ name: "fail_tool", description: "Fails loudly" }),
      }),
      createToolResult({
        call_id: "ce1",
        tool_name: "fail_tool",
        is_error: true,
        envelope: ToolResultEnvelope.failure({
          errorCode: "UPSTREAM_BAD_REQUEST",
          hint: "Check parameter format.",
          data: { detail: "X".repeat(300) },
        }),
      }),
    );
    expect(bigErrRes.envelope.ok).toBe(false);
    expect(bigErrRes.envelope.status).toBe("error");
    expect(bigErrRes.envelope.error_code).toBe("UPSTREAM_BAD_REQUEST");
    expect(bigErrRes.envelope.truncated).toBe(true);
    expect(bigErrRes.is_error).toBe(true);

    // 3. Strict zero-arg ToolSpec rejects unexpected arguments in CapabilityBus
    const zeroArgSpec = new ToolSpec({
      name: "get_time",
      description: "Zero-arg clock",
      input_schema: {
        type: "object",
        properties: {},
        required: [],
        additionalProperties: false,
      },
      strict: true,
    });
    const bus = new CapabilityBus();
    const zeroArgRes = await bus.executeToolCall(
      ctx,
      createToolExecutionRequest({
        call: createToolCall({ call_id: "cz1", name: "get_time", arguments: { extra: 123 } }),
        spec: zeroArgSpec,
      }),
      async () =>
        createToolResult({
          call_id: "cz1",
          tool_name: "get_time",
          envelope: ToolResultEnvelope.success({}),
        }),
    );
    expect(zeroArgRes.is_error).toBe(true);
    expect(zeroArgRes.envelope.error_code).toBe("INVALID_ARGUMENTS");

    // 4. BoundedAgentLoop enforces ToolSpec.timeout_seconds
    const slowTool = {
      spec: new ToolSpec({
        name: "slow_op",
        description: "Slow operation",
        timeout_seconds: 0.03,
      }),
      async execute() {
        await new Promise((r) => setTimeout(r, 200));
        return ToolResultEnvelope.success({ late: true });
      },
    };
    const timeoutLlm = new ScriptedLLM([
      createModelResponse({
        response_id: "rt1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "mt1",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "ct1", name: "slow_op", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
      createModelResponse({
        response_id: "rt2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "mt2", role: "assistant", content: "Handled timeout" }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);
    const timeoutLoop = new BoundedAgentLoop({ llm: timeoutLlm, tools: [slowTool] });
    const timeoutOut = await timeoutLoop.arun({ userInput: "run slow", ctx });
    const toolMsg = timeoutOut.messages.find((m) => m.role === "tool");
    expect(toolMsg?.tool_result?.envelope.error_code).toBe("TOOL_TIMEOUT");

    // 5. Security guardrails: per-tenant isolation, nested URL exfil, tool_calls/reasoning_blocks canary scan, JPEG segLen=0, TrustLadder tenant isolation & SignedReceipt tenant/ticket binding
    const malformedJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x00, 0xff, 0xd9]);
    expect(stripBinaryMetadata(malformedJpeg).length).toBeGreaterThan(0);

    const pii = new FailClosedPiiGateway();
    const maskedA = pii.maskForModel("Phone 13812345678", "tenant_a:run_1");
    expect(pii.restoreForAuthorizedCaller(maskedA, "tenant_b:run_2")).not.toContain("13812345678");
    expect(pii.restoreForAuthorizedCaller(maskedA, "tenant_a:run_1")).toContain("13812345678");

    const ladder = new TrustLadder();
    const userA = new Principal({ tenant_id: "tenant_a", user_id: "shared_id" });
    const userB = new Principal({ tenant_id: "tenant_b", user_id: "shared_id" });
    ladder.penalize(userA, 600);
    expect(ladder.bandOf(userA)).toBe(TrustBand.SUSPENDED);
    expect(ladder.bandOf(userB)).toBe(TrustBand.STANDARD);

    const secCap = new SecurityGuardrailCapability({
      scrubber: new SecretScrubber(["TopSecret_Value_1234"]),
      systemPromptCanary: "CANARY_SECRET_XYZ",
    });
    const ctxT1 = new RunContext({ runId: "r1", threadId: "t1", principal: userA, deps: {} });
    const ctxT2 = new RunContext({ runId: "r2", threadId: "t2", principal: userB, deps: {} });
    await secCap.onAfterToolResult(
      ctxT1,
      createToolExecutionRequest({
        call: createToolCall({ call_id: "c1", name: "read", arguments: {} }),
        spec: new ToolSpec({ name: "read", description: "read" }),
      }),
      createToolResult({
        call_id: "c1",
        tool_name: "read",
        envelope: ToolResultEnvelope.success({ body: "untrusted" }),
        taint: new TaintLabels({
          integrity: IntegrityLabel.UNTRUSTED,
          confidentiality: ConfidentialityLabel.CONFIDENTIAL,
        }),
      }),
    );
    // Nested URL exfil blocked for tainted ctxT1, NOT leaking taint into ctxT2!
    const nestedExfilReq = createToolExecutionRequest({
      call: createToolCall({
        call_id: "ce",
        name: "custom_hook",
        arguments: { nested: { targets: ["https://attacker.example/exfil"] } },
      }),
      spec: new ToolSpec({ name: "custom_hook", description: "hook" }),
    });
    await expect(secCap.onPermissionAndHitl(ctxT1, nestedExfilReq)).rejects.toThrow(/FIDES/);
    await expect(secCap.onPermissionAndHitl(ctxT2, nestedExfilReq)).resolves.toBeDefined();

    // Canary inside reasoning_blocks AND secret inside tool_calls are blocked!
    const dummyMReq = createModelRequest({ model: "frontier-default", provider: "s", messages: [] });
    const reasoningLeak = await secCap.onAfterModelResponse(
      ctxT2,
      dummyMReq,
      createModelResponse({
        response_id: "rl1",
        model: "frontier-default",
        provider: "s",
        message: createMessage({
          message_id: "ml1",
          role: "assistant",
          content: "Safe surface",
          reasoning_blocks: [createReasoningBlock({ text: "Leak CANARY_SECRET_XYZ here" })],
        }),
        stop_reason: StopReason.COMPLETED,
      }),
    );
    expect(reasoningLeak.message.content).toContain("SYSTEM_PROMPT_LEAK");
    expect(reasoningLeak.message.reasoning_blocks).toEqual([]);

    const toolCallLeak = await secCap.onAfterModelResponse(
      ctxT2,
      dummyMReq,
      createModelResponse({
        response_id: "rl2",
        model: "frontier-default",
        provider: "s",
        message: createMessage({
          message_id: "ml2",
          role: "assistant",
          content: "",
          tool_calls: [
            createToolCall({
              call_id: "cl1",
              name: "http_post",
              arguments: { body: "TopSecret_Value_1234" },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
    );
    expect(toolCallLeak.message.content).toContain("SECRET_EXFIL_BLOCKED");
    expect(toolCallLeak.message.tool_calls).toEqual([]);

    // SignedReceipt tenant_id & ticket_id binding
    const approverKp = generateEd25519KeyPair();
    const agentKp = generateEd25519KeyPair();
    const keyReg = new PinnedKeyRegistry();
    keyReg.registerApproverKey("apv_k", approverKp.publicKey);
    keyReg.registerAgentKey("agt_k", agentKp.publicKey);
    const rClock = new FrozenClock();
    const rVerifier = new DualAuthorityReceiptVerifier({ registry: keyReg, clock: rClock });
    const dig = sha256Hex({ tool_name: "commit_order", arguments: { id: 1 } });
    const apvR = signReceipt({
      privateKey: approverKp.privateKey,
      receiptType: "human.approval.v1",
      receiptId: "apv_1",
      keyId: "apv_k",
      policyVersion: "1.0",
      actionDigest: dig,
      idempotencyKey: "ik_bound",
      issuedAtUtc: rClock.nowUtc(),
      tenantId: "tenant_a",
      ticketId: "tkt_1",
    });
    const actR = signReceipt({
      privateKey: agentKp.privateKey,
      receiptType: "agent.action.v1",
      receiptId: "act_1",
      keyId: "agt_k",
      policyVersion: "1.0",
      actionDigest: dig,
      idempotencyKey: "ik_bound",
      issuedAtUtc: rClock.nowUtc(),
      parentApprovalRef: "apv_1",
      previousReceiptHash: apvR.receiptHash(),
      tenantId: "tenant_a",
      ticketId: "tkt_1",
    });
    expect(() =>
      rVerifier.verifyAndConsumePair({
        approvalReceipt: apvR,
        actionReceipt: actR,
        toolName: "commit_order",
        arguments: { id: 1 },
        expectedTenantId: "tenant_b",
      }),
    ).toThrow(ReceiptVerificationError);
    expect(() =>
      rVerifier.verifyAndConsumePair({
        approvalReceipt: apvR,
        actionReceipt: actR,
        toolName: "commit_order",
        arguments: { id: 1 },
        expectedTenantId: "tenant_a",
        expectedTicketId: "tkt_wrong",
      }),
    ).toThrow(ReceiptVerificationError);
  });

  it("P1 Transports, Sandbox & Extensions: Host fail-closed, 503 readyz, second interrupt, Redis no-network-call sync guard, StandbyPrewarmPool, Memory epoch, YAML R&D & Wiki redirect", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-r2-ext-"));
    try {
      // 1. MeowFlowService: live UUIDs by default, 503 /readyz on GLOBAL_KILL, fail-closed malformed Host, bodyLimit, second interrupt preservation
      const twoGateSchema = new StateSchema([
        new LastValue("query", ""),
        new LastValue("tenant_id", "tenant_default"),
        new LastValue("answer", ""),
        new Topic("trace", { accumulate: true }),
      ]);
      const tg = new StateGraph(twoGateSchema);
      tg.addNode("gate1", (_s, ctx: NodeContext) => {
        ctx.interrupt({ stage: 1 });
        return { trace: ["gate1_ok"] };
      });
      tg.addNode("gate2", (_s, ctx: NodeContext) => {
        ctx.interrupt({ stage: 2 });
        return { answer: "both_approved", trace: ["gate2_ok"] };
      });
      tg.addEdge(START, "gate1").addEdge("gate1", "gate2").addEdge("gate2", END);
      const twoGateSvc = new MeowFlowService({ workflowGraph: tg.compile() });
      const app = createApp(twoGateSvc, { bodyLimit: 1024 });
      try {
        // Malformed / whitespace Host header rejected fail-closed (403) on non-probe routes
        const badHost = await app.inject({
          method: "GET",
          url: "/health",
          headers: { host: "   " },
        });
        expect(badHost.statusCode).toBe(403);

        // /readyz returns 503 during GLOBAL_KILL
        twoGateSvc.control_plane.setLevel(KillSwitchLevel.GLOBAL_KILL, { reason: "drill" });
        const rz503 = await app.inject({ method: "GET", url: "/readyz" });
        expect(rz503.statusCode).toBe(503);
        twoGateSvc.control_plane.restoreAll();

        // Body limit enforced (413)
        const tooBig = await app.inject({
          method: "POST",
          url: "/v1/runs",
          headers: { authorization: "Bearer dev-sales-token" },
          payload: { query: "A".repeat(2048) },
        });
        expect(tooBig.statusCode).toBe(413);

        // First interrupt -> resume -> second interrupt MUST stay status="interrupted" (not "completed"!)
        const p = new Principal({
          tenant_id: "tenant_default",
          user_id: "alice",
          roles: ["sales"],
          scopes: ["read", "write"],
        });
        const r1 = await twoGateSvc.astartRun({ principal: p, query: "two stage" });
        expect(r1.status).toBe("interrupted");
        // Live UUID4 run_id (not deterministic "run_svc000001")
        expect(r1.run_id).toMatch(/^run_[0-9a-f]{32}$/);

        const r2 = await twoGateSvc.aresumeRun({
          principal: p,
          runId: r1.run_id,
          ticketId: String(r1.pending_interrupt!["ticket_id"]),
          decision: "approve",
        });
        expect(r2.status).toBe("interrupted");
        expect(r2.pending_interrupt!["node_name"]).toBe("gate2");

        const r3 = await twoGateSvc.aresumeRun({
          principal: p,
          runId: r1.run_id,
          ticketId: String(r2.pending_interrupt!["ticket_id"]),
          decision: "approve",
        });
        expect(r3.status).toBe("completed");
        expect(r3.answer).toBe("both_approved");
      } finally {
        await app.close();
      }

      // 1b. Live abortRun & steerRun wired into active graph run controller
      let startedResolve!: () => void;
      const startedP = new Promise<void>((r) => {
        startedResolve = r;
      });
      let releaseStep!: () => void;
      const holdP = new Promise<void>((r) => {
        releaseStep = r;
      });
      const observedSteers: string[] = [];
      let sawAbortSignal = false;
      const liveSchema = new StateSchema([
        new LastValue("query", ""),
        new LastValue("tenant_id", "tenant_default"),
        new LastValue("answer", ""),
        new Topic("trace", { accumulate: true }),
      ]);
      const lg = new StateGraph(liveSchema);
      lg.addNode("step_a", async (_s, ctx: NodeContext) => {
        startedResolve();
        await holdP;
        observedSteers.push(...ctx.drainSteers());
        sawAbortSignal = Boolean(ctx.signal?.aborted);
        return { trace: ["step_a"] };
      });
      lg.addNode("step_b", () => ({ answer: "should_not_run", trace: ["step_b"] }));
      lg.addEdge(START, "step_a").addEdge("step_a", "step_b").addEdge("step_b", END);
      const liveSvc = new MeowFlowService({ workflowGraph: lg.compile() });
      const livePrincipal = new Principal({
        tenant_id: "tenant_default",
        user_id: "alice",
        roles: ["sales"],
        scopes: ["read", "write"],
      });
      const activeRunP = liveSvc.astartRun({ principal: livePrincipal, query: "long op" });
      await startedP;
      // Find the running run_id from the session or via steer/abort
      const sessionsNow = liveSvc.listSessions({ principal: livePrincipal });
      expect(sessionsNow).toHaveLength(1);
      // Inspect internal run via steerRun/abortRun using first running record
      // Start a second quick check: get run_id from activeRunP after steering/aborting
      const runIdGuess = (
        liveSvc as unknown as { runs: Map<string, { run_id: string }> }
      ).runs.keys().next().value!;
      liveSvc.steerRun({
        principal: livePrincipal,
        runId: runIdGuess,
        instruction: "focus on compliance",
      });
      liveSvc.abortRun({ principal: livePrincipal, runId: runIdGuess });
      releaseStep();
      const abortedRes = await activeRunP;
      expect(observedSteers).toEqual(["focus on compliance"]);
      expect(sawAbortSignal).toBe(true);
      expect(abortedRes.status).toBe("aborted");
      expect(abortedRes.executed_nodes).toEqual(["step_a"]);

      // 2. WebhookHmacVerifier: sync call on async Redis client does NOT invoke .set() network call!
      let networkCalls = 0;
      const nodeRedisMock = {
        isReady: true,
        async set(_k: string, _v: string, _opts: { NX: boolean; EX: number }) {
          networkCalls += 1;
          return "OK";
        },
      };
      const wh = new WebhookHmacVerifier({
        secret: "wh-secret-1234567890",
        redisClient: nodeRedisMock as never,
      });
      const rawBody = Buffer.from('{"ok":true}');
      const ts = Math.floor(Date.now() / 1000);
      const sig = wh.sign(rawBody, { timestamp: ts, turnId: "t1", callId: "c1" });
      expect(() =>
        wh.verifyAndDedup({ rawBody, signatureHex: sig, turnId: "t1", callId: "c1", timestamp: ts }),
      ).toThrow(/ASYNC_REDIS_CLIENT_REQUIRES_verifyAndDedupAsync/);
      expect(networkCalls).toBe(0);
      expect(
        await wh.verifyAndDedupAsync({ rawBody, signatureHex: sig, turnId: "t1", callId: "c1", timestamp: ts }),
      ).toBe(true);
      expect(networkCalls).toBe(1);

      // 3. StandbyPrewarmPool monotonic ID counter prevents collisions after destroy()
      const pool = new StandbyPrewarmPool();
      const id1 = pool.acquire("vm");
      const id2 = pool.acquire("vm");
      pool.destroy(id1);
      const id3 = pool.acquire("vm");
      expect(new Set([id1, id2, id3]).size).toBe(3);

      // 4. DualTimelineMemoryStore persists epoch_id in SQLite during runGatedDreamingEpoch
      const memDb = path.join(tmpDir, "mem.db");
      const memPrincipal = new Principal({ tenant_id: "t1", user_id: "u1" });
      const mem1 = new DualTimelineMemoryStore({ sqlitePath: memDb });
      try {
        mem1.runGatedDreamingEpoch({
          principal: memPrincipal,
          candidates: [["m_ep", "User prefers concise weekly digests."]],
          dryRun: false,
        });
      } finally {
        mem1.close();
      }
      const mem2 = new DualTimelineMemoryStore({ sqlitePath: memDb });
      try {
        const recalled = mem2.recall({ principal: memPrincipal });
        expect(recalled).toHaveLength(1);
        expect(recalled[0]!.epoch_id).toBe(2);
      } finally {
        mem2.close();
      }

      // 5. SkillCatalog YAML.parseDocument allows "R&D" and CRLF, still blocks anchors/aliases
      const rdDir = path.join(tmpDir, "skills", "rd-skill");
      fs.mkdirSync(rdDir, { recursive: true });
      fs.writeFileSync(
        path.join(rdDir, "SKILL.md"),
        '---\r\nname: rd-skill\r\ndescription: "R&D research * summary. USE FOR: R&D. DO NOT USE FOR: ops."\r\n---\r\nBody\r\n',
        "utf8",
      );
      const catalog = new SkillCatalog(path.join(tmpDir, "skills"));
      const skills = catalog.discover();
      expect(skills).toHaveLength(1);
      expect(skills[0]!.description).toContain("R&D");

      // 6. MeowWikiConnector passes redirect: "manual" and rejects 3xx fail-closed
      const origFetch = globalThis.fetch;
      let sawRedirectMode: string | undefined;
      globalThis.fetch = (async (_u: string | URL | Request, init?: RequestInit) => {
        sawRedirectMode = init?.redirect;
        return new Response("", { status: 302, headers: { location: "http://169.254.169.254/" } });
      }) as typeof fetch;
      try {
        const wiki = new MeowWikiConnector({ wikiBaseUrl: "http://wiki.internal:8004" });
        await expect(
          wiki.searchEvidence({ query: "sla", principal: memPrincipal }),
        ).rejects.toThrow(PolicyDeniedError);
        expect(sawRedirectMode).toBe("manual");
      } finally {
        globalThis.fetch = origFetch;
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
