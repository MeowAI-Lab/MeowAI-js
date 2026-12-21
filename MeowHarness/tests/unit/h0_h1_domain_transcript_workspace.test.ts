/**
 * H0 & H1 tests: zero-framework domain, event-sourced transcript, WorkspaceFS, RepoMap, Git Stash & PTC.
 */

import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import zlib from "node:zlib";

const execFileAsync = promisify(execFile);

import { describe, expect, it } from "vitest";

import {
  DeterministicEnv,
  DnsPinningSsrfGuard,
  EventSourcedTranscriptStore,
  GovernancePolicyEngine,
  HardenedDockerSandboxBackend,
  InProcessPTCSandbox,
  LocalOSSandboxBackend,
  LocalWorkspaceFS,
  MANDATORY_DOCKER_HARDENING_FLAGS,
  ModelAwareEditRouter,
  PendingStartJournal,
  PermissionMode,
  PermissionTier,
  PlanModeController,
  PolicyDeniedError,
  Principal,
  PureHarnessLoop,
  RepoMapBuilder,
  SafeArchiveGuard,
  ScriptedLLM,
  ScriptedTool,
  StopReason,
  TerminalBusinessError,
  ToolSpec,
  UsageMetrics,
  WorkspaceCheckpointer,
  ZeroCredentialEgressProxy,
  assertPathContained,
  createMessage,
  createModelResponse,
  createToolCall,
  hasToolUse,
  repairOrphanedToolCalls,
  scrubExceptionChain,
} from "../../src/index.js";
import { buildTarBuffer, buildZipBuffer } from "../archive-helpers.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const DOMAIN_DIR = path.resolve(THIS_DIR, "../../src/domain");
const FORBIDDEN = new Set([
  "fastify",
  "@modelcontextprotocol/sdk",
  "openai",
  "@anthropic-ai/sdk",
  "undici",
  "@temporalio/client",
]);

describe("H0 & H1 domain invariants, event-sourced transcript & workspace vehicles", () => {
  it("keeps domain/ free of external framework imports and enforces model/error invariants", () => {
    const tsFiles = fs
      .readdirSync(DOMAIN_DIR)
      .filter((f) => f.endsWith(".ts"))
      .sort();
    expect(tsFiles.length).toBeGreaterThanOrEqual(4);

    for (const file of tsFiles) {
      const text = fs.readFileSync(path.join(DOMAIN_DIR, file), "utf8");
      const importRe = /(?:from|import)\s+["']([^"']+)["']/g;
      let m: RegExpExecArray | null;
      while ((m = importRe.exec(text)) !== null) {
        const pkg = m[1]!;
        for (const bad of FORBIDDEN) {
          expect(pkg === bad || pkg.startsWith(`${bad}/`)).toBe(false);
        }
      }
    }

    // UsageMetrics blocks bool-as-int and reasoning > output
    expect(() => new UsageMetrics({ input_tokens: true, output_tokens: 10 })).toThrow();
    expect(
      () => new UsageMetrics({ input_tokens: 10, output_tokens: 10, reasoning_tokens: 20 }),
    ).toThrow();

    // hasToolUse ignores bare stop_reason == TOOL_USE when tool_calls is empty
    const emptyResp = createModelResponse({
      response_id: "r1",
      model: "m",
      provider: "p",
      message: createMessage({ message_id: "m1", role: "assistant", content: "" }),
      stop_reason: StopReason.TOOL_USE,
    });
    expect(hasToolUse(emptyResp)).toBe(false);

    // scrubExceptionChain clears cause chain and redacts embedded credentials
    const inner = new Error("secret sk-live-secret-1234567890abcd");
    const outer = new Error(
      "outer bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
      { cause: inner },
    );
    expect(outer.cause).toBe(inner);
    const cleaned = scrubExceptionChain(outer);
    expect((cleaned as Error & { cause?: unknown }).cause).toBeUndefined();
    expect(cleaned.message).toContain("[REDACTED]");
    expect(cleaned.message).not.toContain("eyJhbGciOiJIUzI1NiJ9");
  });

  it("supports event-sourced transcript JSONL, SQLite FTS5, lossless fork, rewind, tombstone & orphan repair", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-tr-"));
    const store = new EventSourcedTranscriptStore(path.join(tmpDir, "tr"), {
      env: DeterministicEnv.deterministic(),
    });
    try {
      const m1 = createMessage({
        message_id: "u1",
        role: "user",
        content: "Investigate PROTO-2 quota 100 limit",
      });
      const m2 = createMessage({
        message_id: "a1",
        role: "assistant",
        content: "Calling read_file",
        tool_calls: [
          createToolCall({ call_id: "orphan_c1", name: "read_file", arguments: { path: "a.ts" } }),
        ],
      });
      const e1 = store.append({ sessionId: "s1", tenantId: "t1", message: m1 });
      store.append({
        sessionId: "s1",
        tenantId: "t1",
        kind: "progress",
        parentUuid: e1.entry_id,
        metadata: { pct: 50 },
      });
      store.append({
        sessionId: "s1",
        tenantId: "t1",
        message: m2,
        parentUuid: e1.entry_id,
      });

      // deriveMessages skips progress and repairs orphan tool call automatically
      const derived = store.deriveMessages("s1");
      expect(derived).toHaveLength(3);
      expect(derived[2]!.role).toBe("tool");
      expect(derived[2]!.tool_result?.call_id).toBe("orphan_c1");

      // SQLite FTS5 search pre-filters tenant_id and respects tombstones
      expect(store.searchFts({ tenantId: "t1", query: "PROTO-2" })).toHaveLength(1);
      expect(store.searchFts({ tenantId: "t_other", query: "PROTO-2" })).toEqual([]);

      // Lossless fork skips progress nodes and mints new message IDs
      const forked = store.forkSession({
        sourceSessionId: "s1",
        targetSessionId: "s1_fork",
        tenantId: "t1",
        upToMessageId: "u1",
      });
      expect(forked).toHaveLength(1);
      expect(forked[0]!.message).not.toBeNull();
      expect(forked[0]!.message!.message_id).not.toBe("u1");

      // Rewind truncates derived view cleanly with honest warning
      const rw = store.rewindSession({
        sessionId: "s1",
        tenantId: "t1",
        upToMessageId: "u1",
      });
      expect(String(rw["warning"])).toContain("require Git Stash");
      expect(store.deriveMessages("s1")).toHaveLength(1);

      store.tombstoneDeleteSession({ tenantId: "t1", sessionId: "s1" });
      const remaining = store.searchFts({ tenantId: "t1", query: "PROTO-2" });
      expect(remaining.every((r) => r["session_id"] !== "s1")).toBe(true);
      expect(remaining.some((r) => r["session_id"] === "s1_fork")).toBe(true);

      store.tombstoneDeleteSession({ tenantId: "t1", sessionId: "s1_fork" });
      expect(store.searchFts({ tenantId: "t1", query: "PROTO-2" })).toEqual([]);
      expect(repairOrphanedToolCalls([m2])).toHaveLength(2);
    } finally {
      store.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces WorkspaceFS, RepoMap, Checkpointer, Sandboxes, SSRF, ArchiveGuard & Bus-Gated PTC", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-ws-"));
    try {
      const ws = path.join(tmpDir, "ws");
      fs.mkdirSync(ws);
      const outside = path.join(tmpDir, "secret.txt");
      fs.writeFileSync(outside, "SECRET", "utf8");
      fs.symlinkSync(outside, path.join(ws, "sym.txt"));
      const outsideDir = path.join(tmpDir, "outside_dir");
      fs.mkdirSync(outsideDir);
      fs.symlinkSync(outsideDir, path.join(ws, "sym_dir"));

      const localFs = new LocalWorkspaceFS(ws);
      await expect(localFs.readFile("sym.txt")).rejects.toThrow(/Symlink/);
      // Absolute-path symlink escapes (file and directory) MUST be blocked!
      await expect(localFs.readFile(path.join(ws, "sym.txt"))).rejects.toThrow(/Symlink/);
      await expect(
        localFs.writeFile(path.join(ws, "sym_dir", "escape.txt"), "pwned"),
      ).rejects.toThrow(PolicyDeniedError);
      expect(() =>
        assertPathContained(ws, path.join(ws, "sym_dir", "nonexistent_escape.txt")),
      ).toThrow(PolicyDeniedError);
      expect(fs.existsSync(path.join(outsideDir, "escape.txt"))).toBe(false);

      // Valid '..foo' filename inside workspace MUST be allowed while '..' traversal is blocked
      expect(assertPathContained(ws, "..foo")).toBe(path.join(fs.realpathSync(ws), "..foo"));
      await localFs.writeFile("..foo", "dotdot_prefix_ok\n");
      expect(await localFs.readFile("..foo")).toContain("1: dotdot_prefix_ok");
      expect(await localFs.readFile(path.join(ws, "..foo"))).toContain("1: dotdot_prefix_ok");

      // Empty file MUST report 0 lines
      await localFs.writeFile("empty.txt", "");
      expect(await localFs.readFile("empty.txt")).toContain("@@ lines 1-0 of 0 |");

      await expect(localFs.writeFile(".env", "K=1")).rejects.toThrow(/Protected/);

      await localFs.writeFile(
        "core.py",
        "def clamp_arc_power(x: int) -> int:\n    return min(255, x)\n",
      );
      await localFs.writeFile(
        "app.py",
        "from core import clamp_arc_power\ndef run() -> int:\n    return clamp_arc_power(300)\n",
      );

      // PageRank RepoMap ranks core.py and fits token budget
      const rmap = new RepoMapBuilder(ws, { maxMapTokens: 200 }).buildMap({
        chatFiles: ["app.py"],
        mentionedIdentifiers: ["clamp_arc_power"],
      });
      expect(rmap).toContain("core.py:");
      expect(rmap).toContain("clamp_arc_power");

      // Checkpoint -> edit -> restore (non-git snapshot path)
      const cp = new WorkspaceCheckpointer(ws);
      await cp.capture("cp1");
      await localFs.editFile("core.py", "return min(255, x)", "return min(254, x)");
      expect(await localFs.readFile("core.py")).toContain("254");
      await cp.restore("cp1");
      expect(await localFs.readFile("core.py")).toContain("255");

      // Async git WorkspaceCheckpointer path (promisify(execFile): git add/write-tree/read-tree)
      const gitWs = path.join(tmpDir, "git_ws");
      fs.mkdirSync(gitWs);
      await execFileAsync("git", ["init"], { cwd: gitWs });
      fs.writeFileSync(path.join(gitWs, "tracked.txt"), "v1\n", "utf8");
      const gitCp = new WorkspaceCheckpointer(gitWs);
      const treeHash = await gitCp.capture("git_cp1");
      expect(treeHash).toMatch(/^[0-9a-f]{40}$/);
      fs.writeFileSync(path.join(gitWs, "tracked.txt"), "v2_mutated\n", "utf8");
      await gitCp.restore("git_cp1");
      expect(fs.readFileSync(path.join(gitWs, "tracked.txt"), "utf8")).toBe("v1\n");

      // ReDoS blocked & ModelAwareEditRouter mutual exclusion
      await expect(localFs.grep("(a+)+$")).rejects.toThrow(/ReDoS/);
      expect(ModelAwareEditRouter.selectEditTool("gpt-5-codex")).toBe("apply_patch");
      expect(ModelAwareEditRouter.selectEditTool("claude-4")).toBe("edit_file");
      expect(() =>
        ModelAwareEditRouter.assertMutuallyExclusive(new Set(["apply_patch", "edit_file"])),
      ).toThrow(/Never expose both/);

      // Read-before-Write check on fresh tracker
      await expect(
        new LocalWorkspaceFS(ws).editFile("core.py", "255", "254"),
      ).rejects.toThrow(TerminalBusinessError);

      // LocalOS Fail-Closed probe + wrapped execution
      await expect(
        new LocalOSSandboxBackend({ workspaceRoot: ws, probeFn: () => false }).reset(),
      ).rejects.toThrow(/fail-open/);

      const recordedExec: Array<readonly string[]> = [];
      const localSb = new LocalOSSandboxBackend({
        workspaceRoot: ws,
        probeFn: () => true,
        runner: async (argv) => {
          recordedExec.push(argv);
          return { exit_code: 0, stdout: "ok\n", stderr: "" };
        },
      });
      await localSb.execShell(["/bin/echo", "hi"]);
      expect(recordedExec).toHaveLength(1);
      expect(["sandbox-exec", "bwrap"]).toContain(recordedExec[0]![0]);
      expect(recordedExec[0]!.slice(-2)).toEqual(["/bin/echo", "hi"]);

      // Docker fail-closed unbacked runner & 6 mandatory flags
      const journal = new PendingStartJournal(path.join(tmpDir, "pending"));
      const docUnbacked = new HardenedDockerSandboxBackend({
        sandboxId: "d_unbacked",
        journal,
      });
      await docUnbacked.reset();
      try {
        await expect(docUnbacked.execShell(["node", "app.js"])).rejects.toThrow(
          /refusing simulated exit_code=0/,
        );
      } finally {
        await docUnbacked.close();
      }
      expect(await journal.listOrphans()).toEqual([]);

      const doc = new HardenedDockerSandboxBackend({
        sandboxId: "d1",
        journal,
        runner: async (argv) => ({
          exit_code: 0,
          stdout: "",
          stderr: "",
          docker_argv: [...argv],
        }),
      });
      await doc.reset();
      try {
        expect(await journal.listOrphans()).toHaveLength(1);
        const out = await doc.execShell(["node", "app.js"]);
        const argv = out["docker_argv"] as string[];
        for (const flag of MANDATORY_DOCKER_HARDENING_FLAGS) {
          expect(argv).toContain(flag);
        }
      } finally {
        await doc.close();
      }
      expect(await journal.listOrphans()).toEqual([]);

      // SSRF + Zero-Credential Proxy + SafeArchiveGuard
      const ssrf = new DnsPinningSsrfGuard({
        allowedDomains: new Set(["api.tenant.example", "rebind.evil"]),
        resolver: (h) =>
          h === "api.tenant.example" ? ["93.184.216.34"] : ["::ffff:169.254.169.254"],
      });
      const proxy = new ZeroCredentialEgressProxy({
        ssrfGuard: ssrf,
        hostCredentials: { "api.tenant.example": { "X-Key": "host-only" } },
      });
      const tok = proxy.openTunnel("j1");
      const [ip, hdrs] = proxy.prepareRequest({
        jobId: "j1",
        tunnelToken: tok,
        url: "https://api.tenant.example/v1",
      });
      expect(ip).toBe("93.184.216.34");
      expect(hdrs["X-Key"]).toBe("host-only");
      expect(() => ssrf.validateAndPin("https://rebind.evil/meta")).toThrow(/internal\/IMDS/);
      const [asyncIp, asyncHdrs] = await proxy.prepareRequestAsync({
        jobId: "j1",
        tunnelToken: tok,
        url: "https://api.tenant.example/v1",
      });
      expect(asyncIp).toBe("93.184.216.34");
      expect(asyncHdrs["X-Key"]).toBe("host-only");

      // Without injected sync resolver: IP literals succeed, sync live hostnames fail closed, async uses native dns.promises.lookup
      const liveSsrf = new DnsPinningSsrfGuard();
      expect(liveSsrf.validateAndPin("https://93.184.216.34/ok")).toEqual([
        "93.184.216.34",
        "93.184.216.34",
        443,
      ]);
      expect(() => liveSsrf.validateAndPin("https://example.com/")).toThrow(PolicyDeniedError);
      await expect(liveSsrf.validateAndPinAsync("http://localhost/")).rejects.toThrow(
        PolicyDeniedError,
      );
      const asyncResolverSsrf = new DnsPinningSsrfGuard({
        allowedDomains: ["api.async.example"],
        asyncResolver: async () => ["93.184.216.34"],
      });
      expect(await asyncResolverSsrf.validateAndPinAsync("https://api.async.example/ping")).toEqual([
        "api.async.example",
        "93.184.216.34",
        443,
      ]);

      const arch = new SafeArchiveGuard();
      const slipZip = buildZipBuffer([{ name: "../escape.txt", content: "bad" }]);
      expect(() => arch.validateZipBytes(slipZip)).toThrow(/Zip-Slip/);

      const linkTar = buildTarBuffer([
        { name: "lnk", typeflag: "1", linkname: "/etc/passwd" },
      ]);
      expect(() => arch.validateTarBytes(linkTar)).toThrow(/link smuggling/);

      // Malformed TAR octal size (even with recomputed valid checksum) MUST fail-closed with PolicyDeniedError
      const badOctalTar = buildTarBuffer([{ name: "ok.txt", content: Buffer.from("hi") }]);
      badOctalTar.write("999notoctal\0", 124, 12, "ascii");
      badOctalTar.fill(0x20, 148, 156);
      let badSum = 0;
      for (let i = 0; i < 512; i += 1) badSum += badOctalTar[i]!;
      badOctalTar.write(`${badSum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
      expect(() => arch.validateTarBytes(badOctalTar)).toThrow(PolicyDeniedError);

      // Unknown compression magic (bzip2) MUST fail-closed with PolicyDeniedError
      expect(() => arch.validateTarBytes(Buffer.from("BZh91AY&SY", "ascii"))).toThrow(
        PolicyDeniedError,
      );

      // Gzip bomb exceeding max_uncompressed_bytes + 1 MiB cap MUST fail-closed
      const smallGuard = new SafeArchiveGuard({ maxUncompressedBytes: 1024 });
      const bigZeroTar = Buffer.alloc(1024 * 1024 + 8192, 0);
      const gzBomb = zlib.gzipSync(bigZeroTar);
      expect(() => smallGuard.validateTarBytes(gzBomb)).toThrow(PolicyDeniedError);

      // PAX extended header with multi-byte UTF-8 filename parsed by exact UTF-8 byte length
      const makePaxRecord = (key: string, value: string): Buffer => {
        const tail = Buffer.from(` ${key}=${value}\n`, "utf8");
        let total = tail.length + 1;
        while (Buffer.byteLength(String(total), "ascii") + tail.length !== total) {
          total = Buffer.byteLength(String(total), "ascii") + tail.length;
        }
        return Buffer.concat([Buffer.from(String(total), "ascii"), tail]);
      };
      const paxPayload = Buffer.concat([
        makePaxRecord("comment", "中文测试多字节注释"),
        makePaxRecord("path", "中文/../escape.txt"),
      ]);
      const paxTar = buildTarBuffer([
        { name: "PaxHeader", typeflag: "x", content: paxPayload },
        { name: "harmless.txt", typeflag: "0", content: Buffer.from("x") },
      ]);
      expect(() => arch.validateTarBytes(paxTar)).toThrow(/TAR traversal blocked/);

      // L4 PTC re-enters PureHarnessLoop.executeGovernedTool (cannot bypass L3/PlanMode!)
      const l0 = new ScriptedTool(
        new ToolSpec({
          name: "read_x",
          description: "Read",
          permission_tier: PermissionTier.L0_READ,
        }),
      );
      const l3 = new ScriptedTool(
        new ToolSpec({
          name: "drop_db",
          description: "L3",
          permission_tier: PermissionTier.L3_FORBIDDEN,
        }),
      );
      const loop = new PureHarnessLoop({
        llm: new ScriptedLLM([]),
        tools: [l0, l3],
        planMode: new PlanModeController({ mode: PermissionMode.DEFAULT }),
        policy: new GovernancePolicyEngine(),
      });
      const ptc = new InProcessPTCSandbox({
        tools: [l0, l3],
        governedExecutor: (c, t, p, s, k) => loop.executeGovernedTool(c, t, p, s, k),
      });
      const principal = new Principal({ tenant_id: "t1", user_id: "u1" });
      const okBatch = await ptc.runBatch({
        principal,
        steps: [["read_x", {}]],
        reducer: (rs) => ({ n: rs.length }),
      });
      expect(okBatch["response_inclusion"]).toBe("excluded");
      expect(okBatch["reduced_output"]).toEqual({ n: 1 });
      await expect(
        ptc.runBatch({
          principal,
          steps: [["drop_db", {}]],
          reducer: (rs) => ({ n: rs.length }),
        }),
      ).rejects.toThrow(PolicyDeniedError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
