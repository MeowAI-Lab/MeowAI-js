/**
 * Phase 4 unit & security tests: WorkspaceFilesystem, SSRF/Egress Proxy, Archives, 5-Tier Sandboxes & Bus-Gated PTC.
 */

import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import zlib from "node:zlib";

import { describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);

import {
  ApprovalRequiredError,
  CapabilityBus,
  DeterministicEnv,
  DnsPinningSsrfGuard,
  HardenedDockerSandboxBackend,
  InProcessPTCSandbox,
  LocalOSSandboxBackend,
  LocalRulePolicyEngine,
  LocalWorkspaceFilesystem,
  MANDATORY_DOCKER_HARDENING_FLAGS,
  MicroVMSandboxBackend,
  ModelAwareEditRouter,
  PendingStartJournal,
  PermissionTier,
  PolicyAuthzCapability,
  PolicyDeniedError,
  Principal,
  RunContext,
  SafeArchiveGuard,
  ScriptedTool,
  TerminalBusinessError,
  ThreadStateFileReadTracker,
  ToolResultEnvelope,
  ToolSpec,
  VirtualStateFilesystem,
  WorkspaceCheckpointer,
  ZeroCredentialEgressProxy,
  buildSandboxFromEnv,
  createResolvedRunOptions,
  isIpBlocked,
  scrubCrossOriginRedirectHeaders,
  whichSync,
} from "../../src/index.js";

function buildSingleEntryZip(filename: string, content: string): Buffer {
  const nameBuf = Buffer.from(filename, "utf8");
  const dataBuf = Buffer.from(content, "utf8");

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt32LE(dataBuf.length, 18);
  localHeader.writeUInt32LE(dataBuf.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  nameBuf.copy(localHeader, 30);

  const cdOffset = localHeader.length + dataBuf.length;
  const cdHeader = Buffer.alloc(46 + nameBuf.length);
  cdHeader.writeUInt32LE(0x02014b50, 0);
  cdHeader.writeUInt16LE(20, 4);
  cdHeader.writeUInt16LE(20, 6);
  cdHeader.writeUInt32LE(dataBuf.length, 20);
  cdHeader.writeUInt32LE(dataBuf.length, 24);
  cdHeader.writeUInt16LE(nameBuf.length, 28);
  cdHeader.writeUInt32LE(0, 42);
  nameBuf.copy(cdHeader, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cdHeader.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  return Buffer.concat([localHeader, dataBuf, cdHeader, eocd]);
}

function buildTarHeader(options: {
  name: string;
  sizeOct?: string;
  typeflag?: string;
  linkname?: string;
  corruptChecksum?: boolean;
}): Buffer {
  const header = Buffer.alloc(512, 0);
  header.write(options.name, 0, Math.min(Buffer.byteLength(options.name), 100), "utf8");
  header.write("0000644\0", 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii");
  header.write("0000000\0", 116, 8, "ascii");
  header.write(options.sizeOct ?? "00000000000\0", 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii");
  header.fill(0x20, 148, 156);
  header[156] = (options.typeflag ?? "0").charCodeAt(0);
  if (options.linkname) {
    header.write(options.linkname, 157, Math.min(options.linkname.length, 100), "utf8");
  }
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  let chksum = 0;
  for (let i = 0; i < 512; i += 1) chksum += header[i]!;
  if (options.corruptChecksum) chksum += 7;
  header.write(`${chksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

function buildPaxRecord(key: string, val: string): Buffer {
  const body = Buffer.from(` ${key}=${val}\n`, "utf8");
  let len = body.length + 1;
  while (Buffer.byteLength(String(len), "ascii") + body.length !== len) {
    len = Buffer.byteLength(String(len), "ascii") + body.length;
  }
  return Buffer.concat([Buffer.from(String(len), "ascii"), body]);
}

function buildHardlinkTar(name: string, linkname: string): Buffer {
  const header = buildTarHeader({ name, typeflag: "1", linkname });
  return Buffer.concat([header, Buffer.alloc(1024, 0)]);
}

describe("Phase 4 workspace, proxy, archives & 5-tier sandboxes", () => {
  it("enforces workspace FS containment, Read-before-Write, optimistic lock & checkpoints", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-p4-fs-"));
    try {
      const wsRoot = path.join(tmpDir, "workspace");
      fs.mkdirSync(wsRoot, { recursive: true });
      const outside = path.join(tmpDir, "secret_outside.txt");
      fs.writeFileSync(outside, "TOP_SECRET", "utf8");
      fs.symlinkSync(outside, path.join(wsRoot, "escape_link.txt"));

      const localFs = new LocalWorkspaceFilesystem(wsRoot);
      const virtualFs = new VirtualStateFilesystem();
      expect(await virtualFs.ls()).toEqual([]);

      await expect(localFs.readFile("escape_link.txt")).rejects.toThrow(
        /Symlink component blocked/,
      );
      await expect(localFs.readFile("../secret_outside.txt")).rejects.toThrow(/Parent traversal/);
      await expect(localFs.writeFile(".env.local", "API_KEY=123")).rejects.toThrow(
        /Protected workspace path/,
      );

      await localFs.writeFile("docs/spec.md", "Line A\nITEM-100\nLine C\n");
      const exportedTracker = localFs.read_tracker.exportState();

      const freshFs = new LocalWorkspaceFilesystem(wsRoot, {
        readTracker: new ThreadStateFileReadTracker(),
      });
      await expect(freshFs.editFile("docs/spec.md", "ITEM-100", "ITEM-140")).rejects.toThrow(
        TerminalBusinessError,
      );

      const restoredFs = new LocalWorkspaceFilesystem(wsRoot, {
        readTracker: ThreadStateFileReadTracker.fromState(exportedTracker),
      });
      await expect(
        restoredFs.editFile("docs/spec.md", "ITEM-100", "ITEM-140", { expectedMtimeMs: 1 }),
      ).rejects.toThrow(/Optimistic lock conflict/);

      const cp = new WorkspaceCheckpointer(wsRoot);
      await cp.capture("before_edit");
      await restoredFs.editFile("docs/spec.md", "ITEM-100", "ITEM-140");
      expect(await restoredFs.readFile("docs/spec.md")).toContain("ITEM-140");

      await cp.restore("before_edit");
      expect(await restoredFs.readFile("docs/spec.md")).toContain("ITEM-100");

      await expect(restoredFs.grep("(a+)+$")).rejects.toThrow(/ReDoS/);
      expect(ModelAwareEditRouter.selectEditTool("gpt-5-codex")).toBe("apply_patch");
      expect(ModelAwareEditRouter.selectEditTool("claude-4-sonnet")).toBe("editor");
      expect(() =>
        ModelAwareEditRouter.assertNotBothExposed(new Set(["apply_patch", "editor"])),
      ).toThrow(/Never expose both/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces DNS-pinning SSRF guard, zero-credential proxy & safe archive guard", () => {
    const mockDns = (host: string): string[] => {
      const mapping: Record<string, string[]> = {
        "api.tenant.example": ["93.184.216.34"],
        "rebind.evil.example": ["127.0.0.1"],
        "ipv6mapped.evil.example": ["::ffff:169.254.169.254"],
      };
      return mapping[host] ?? [];
    };

    const guard = new DnsPinningSsrfGuard({
      allowedDomains: ["api.tenant.example", "rebind.evil.example", "ipv6mapped.evil.example"],
      resolver: mockDns,
    });
    const pinned = guard.validateAndPin("https://api.tenant.example/v1/skus");
    expect(pinned.pinned_ip).toBe("93.184.216.34");

    expect(() => guard.validateAndPin("https://rebind.evil.example/admin")).toThrow(
      /blocked internal\/IMDS/,
    );
    expect(() =>
      guard.validateAndPin("https://ipv6mapped.evil.example/latest/meta-data/"),
    ).toThrow(/blocked internal\/IMDS/);
    expect(() => guard.validateAndPin("https://unlisted.example/steal")).toThrow(
      /outside egress domain allowlist/,
    );

    const hdrs = {
      Authorization: "Bearer secret",
      Cookie: "sid=1",
      Accept: "application/json",
    };
    const scrubbed = scrubCrossOriginRedirectHeaders({
      sourceUrl: "https://api.tenant.example/a",
      targetUrl: "https://other.example/b",
      headers: hdrs,
    });
    expect("Authorization" in scrubbed).toBe(false);
    expect("Cookie" in scrubbed).toBe(false);
    expect(scrubbed["Accept"]).toBe("application/json");

    const proxy = new ZeroCredentialEgressProxy({
      ssrfGuard: guard,
      hostCredentials: { "api.tenant.example": { "X-Api-Key": "host-only-secret-key" } },
    });
    const tunnel = proxy.openTunnel("job_1");
    const [ep, outHeaders] = proxy.prepareOutboundRequest({
      jobId: "job_1",
      tunnelToken: tunnel.ephemeral_token,
      url: "https://api.tenant.example/v1/skus",
    });
    expect(ep.pinned_ip).toBe("93.184.216.34");
    expect(outHeaders["X-Api-Key"]).toBe("host-only-secret-key");
    expect(() =>
      proxy.prepareOutboundRequest({
        jobId: "job_1",
        tunnelToken: "wrong_token",
        url: "https://api.tenant.example/v1/skus",
      }),
    ).toThrow(/Invalid or expired/);

    const arch = new SafeArchiveGuard({
      maxEntries: 10,
      maxUncompressedBytes: 1024,
      maxExpansionRatio: 20.0,
    });
    expect(() => arch.validateZipBytes(buildSingleEntryZip("../evil.txt", "pwned"))).toThrow(
      /Zip-Slip/,
    );
    expect(() => arch.validateTarBytes(buildHardlinkTar("stolen_key", "/etc/passwd"))).toThrow(
      /hardlink/,
    );
  });

  it("enforces 5-tier sandbox probe, Docker 6 flags, orphan journal & bus-gated PTC", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-p4-sbx-"));
    try {
      // 1. LocalOS Fail-Closed probe + wrapped argv
      const brokenLocal = new LocalOSSandboxBackend({
        workspaceRoot: tmpDir,
        probeFn: () => false,
      });
      await expect(brokenLocal.reset()).rejects.toThrow(/refusing fail-open fallback/);
      expect(
        brokenLocal.buildWrappedArgv(["echo", "hi"], { targetOs: "linux" }),
      ).toContain("--unshare-net");
      expect(brokenLocal.buildSeatbeltProfile()).toContain("(deny network*)");

      const recordedExec: Array<readonly string[]> = [];
      const localSb = new LocalOSSandboxBackend({
        workspaceRoot: tmpDir,
        probeFn: () => true,
        runner: async (argv) => {
          recordedExec.push(argv);
          return { exit_code: 0, stdout: "sandboxed_ok\n", stderr: "" };
        },
      });
      const res = await localSb.execShell(["/bin/echo", "hi"]);
      expect(res["exit_code"]).toBe(0);
      expect(recordedExec).toHaveLength(1);
      expect(["sandbox-exec", "bwrap"]).toContain(recordedExec[0]![0]);
      expect(recordedExec[0]!.slice(-2)).toEqual(["/bin/echo", "hi"]);

      // 2. HardenedDockerSandbox fails closed without runner; passes 6 flags + UID 10001 with runner
      const journal = new PendingStartJournal(path.join(tmpDir, "pending"));
      const unbackedDocker = new HardenedDockerSandboxBackend({
        sandboxId: "doc_no_runner",
        journal,
      });
      await unbackedDocker.reset();
      try {
        await expect(unbackedDocker.execShell(["node", "roi.js"])).rejects.toThrow(
          /refusing simulated exit_code=0/,
        );
      } finally {
        await unbackedDocker.close();
      }
      expect(await journal.listOrphans()).toEqual([]);

      const dockerSb = new HardenedDockerSandboxBackend({
        sandboxId: "doc_1",
        journal,
        runner: async (argv) => ({
          exit_code: 0,
          stdout: "ok",
          stderr: "",
          docker_argv: [...argv],
        }),
      });
      await dockerSb.reset();
      try {
        expect(await journal.listOrphans()).toHaveLength(1);
        const out = await dockerSb.execShell(["node", "roi.js"]);
        const argv = out["docker_argv"] as string[];
        for (const flag of MANDATORY_DOCKER_HARDENING_FLAGS) {
          expect(argv).toContain(flag);
        }
        expect(argv).toContain("10001:10001");
      } finally {
        await dockerSb.close();
      }
      expect(await journal.listOrphans()).toEqual([]);

      // 3. MicroVM StandbyPrewarmPool + K8s NetworkPolicy + Fail-Closed without runner
      const vm = new MicroVMSandboxBackend({ provider: "k8s_pod", journal });
      await vm.reset();
      expect(vm.leased_vm_id).toBe("warm_vm_1");
      await expect(vm.execShell(["echo", "hi"])).rejects.toThrow(
        /refusing simulated exit_code=0/,
      );
      const netpol = vm.buildK8sNetworkPolicy() as Record<string, unknown>;
      expect(netpol["kind"]).toBe("NetworkPolicy");
      const netSpec = netpol["spec"] as { egress: Array<{ ports: Array<{ port: number }> }> };
      expect(netSpec.egress[0]!.ports[0]!.port).toBe(53);
      await vm.close();
      expect(vm.pool.leased_ids.has("warm_vm_1")).toBe(false);

      // 4. InProcessPTCSandbox CANNOT bypass CapabilityBus OPA/L2/L3 security gates!
      const l0Tool = new ScriptedTool(
        new ToolSpec({
          name: "fetch_sku",
          description: "Read SKU",
          permission_tier: PermissionTier.L0_READ,
        }),
        [],
        { handler: (args) => ToolResultEnvelope.success({ sku: args["sku"], w: 36 }) },
      );
      const l2Tool = new ScriptedTool(
        new ToolSpec({
          name: "commit_project_order",
          description: "L2 commit",
          permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
        }),
      );
      const l3Tool = new ScriptedTool(
        new ToolSpec({
          name: "drop_table",
          description: "L3 forbidden",
          permission_tier: PermissionTier.L3_FORBIDDEN,
        }),
      );
      const policyCap = new PolicyAuthzCapability({
        localEngine: new LocalRulePolicyEngine({ interactive: true }),
      });
      const bus = new CapabilityBus([policyCap]);
      const ptc = new InProcessPTCSandbox({ bus, tools: [l0Tool, l2Tool, l3Tool] });
      const ctx = new RunContext({
        runId: "run_ptc",
        threadId: "th_ptc",
        principal: new Principal({
          tenant_id: "t1",
          user_id: "u1",
          roles: ["sales"],
          scopes: ["read", "write"],
        }),
        deps: {},
        options: createResolvedRunOptions(),
        env: DeterministicEnv.deterministic({ namespace: "ptc" }),
      });

      const batchRes = await ptc.runBatchProgram({
        ctx,
        steps: [
          ["fetch_sku", { sku: "ITEM-1" }],
          ["fetch_sku", { sku: "ITEM-2" }],
        ],
        reducer: (rs) => ({
          count: rs.length,
          items: rs.map((r) => (r.envelope.data as Record<string, unknown>)["sku"]),
        }),
      });
      expect(batchRes["response_inclusion"]).toBe("excluded");
      expect(batchRes["reduced_output"]).toEqual({ count: 2, items: ["ITEM-1", "ITEM-2"] });

      await expect(
        ptc.invokeHostTool({
          ctx,
          toolName: "commit_project_order",
          arguments: { qty: 10 },
        }),
      ).rejects.toThrow(ApprovalRequiredError);

      await expect(
        ptc.invokeHostTool({ ctx, toolName: "drop_table", arguments: {} }),
      ).rejects.toThrow(PolicyDeniedError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces TAR malformed octal/checksum/magic/PAX, Core SSRF, literal editFile & glob semantics", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-p4-reg-"));
    try {
      // 1. SSRF delegates to @meowai/core isForbiddenIp (covers TEST-NET, benchmarking, non-global IPv6)
      expect(isIpBlocked("192.0.2.1")).toBe(true);
      expect(isIpBlocked("198.18.0.1")).toBe(true);
      expect(isIpBlocked("::127.0.0.1")).toBe(true);
      expect(isIpBlocked("2001:db8::1")).toBe(true);
      expect(isIpBlocked("93.184.216.34")).toBe(false);
      expect(isIpBlocked("2606:2800:220:1:248:1893:25c8:1946")).toBe(false);

      // 2. TAR malformed octal size, bad checksum, unknown compression magic, gzip bomb & PAX UTF-8/global
      const arch = new SafeArchiveGuard({ maxEntries: 10, maxUncompressedBytes: 2048 });
      const malformedOctalTar = Buffer.concat([
        buildTarHeader({ name: "ok.txt", sizeOct: "00000008888\0" }),
        Buffer.alloc(1024, 0),
      ]);
      expect(() => arch.validateTarBytes(malformedOctalTar)).toThrow(PolicyDeniedError);

      const badChksumTar = Buffer.concat([
        buildTarHeader({ name: "ok.txt", corruptChecksum: true }),
        Buffer.alloc(1024, 0),
      ]);
      expect(() => arch.validateTarBytes(badChksumTar)).toThrow(PolicyDeniedError);

      expect(() => arch.validateTarBytes(Buffer.from("BZh91AY&SY"))).toThrow(PolicyDeniedError);
      expect(() =>
        arch.validateTarBytes(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x01])),
      ).toThrow(PolicyDeniedError);

      // Gzip bomb exceeding maxOutputLength (max_uncompressed_bytes + 1 MiB) -> PolicyDeniedError
      const tinyGuard = new SafeArchiveGuard({ maxEntries: 10, maxUncompressedBytes: 512 });
      const bigZeroGz = zlib.gzipSync(Buffer.alloc(1024 * 1024 + 4096, 0));
      expect(() => tinyGuard.validateTarBytes(bigZeroGz)).toThrow(PolicyDeniedError);

      // PAX UTF-8 byte offsets with multi-byte CJK before malicious path + global `g` header persistence
      const paxPayload = Buffer.concat([
        buildPaxRecord("comment", "中文注释说明"),
        buildPaxRecord("path", "../escape_via_pax.txt"),
      ]);
      const paxPadded = Buffer.alloc(Math.ceil(paxPayload.length / 512) * 512, 0);
      paxPayload.copy(paxPadded);
      const paxTar = Buffer.concat([
        buildTarHeader({
          name: "PaxHeader",
          typeflag: "x",
          sizeOct: `${paxPayload.length.toString(8).padStart(11, "0")}\0`,
        }),
        paxPadded,
        buildTarHeader({ name: "innocent.txt", typeflag: "0" }),
        Buffer.alloc(1024, 0),
      ]);
      expect(() => arch.validateTarBytes(paxTar)).toThrow(/TAR path traversal/);

      const globalPaxPayload = buildPaxRecord("path", "safe_global.txt");
      const globalPaxPadded = Buffer.alloc(512, 0);
      globalPaxPayload.copy(globalPaxPadded);
      const globalTar = Buffer.concat([
        buildTarHeader({
          name: "GlobalPax",
          typeflag: "g",
          sizeOct: `${globalPaxPayload.length.toString(8).padStart(11, "0")}\0`,
        }),
        globalPaxPadded,
        buildTarHeader({ name: "first.txt", typeflag: "0" }),
        buildTarHeader({ name: "second.txt", typeflag: "0" }),
        Buffer.alloc(1024, 0),
      ]);
      expect(arch.validateTarBytes(globalTar)).toEqual(["safe_global.txt", "safe_global.txt"]);

      // 3. Literal editFile ($& / $$), glob("*.py") vs glob("**/*.py"), splitLines (no ghost line)
      const localFs = new LocalWorkspaceFilesystem(tmpDir);
      await localFs.writeFile("top.py", "price = TARGET\n");
      await localFs.writeFile("sub/nested.py", "print('nested')\n");
      await localFs.writeFile("empty.txt", "");

      await localFs.editFile("top.py", "TARGET", "$$100 and $&");
      const readTop = await localFs.readFile("top.py");
      expect(readTop).toContain("of 1 |");
      expect(readTop).toContain("1: price = $$100 and $&");
      expect(await localFs.readFile("empty.txt")).toContain("of 0 |");

      expect(await localFs.glob("*.py")).toEqual(["top.py"]);
      expect(await localFs.glob("**/*.py")).toEqual(["sub/nested.py", "top.py"]);

      const vfs = new VirtualStateFilesystem();
      await vfs.writeFile("top.py", "x = OLD\n");
      await vfs.writeFile("sub/nested.py", "y = 1\n");
      await vfs.editFile("top.py", "OLD", "$$literal$&");
      expect(await vfs.readFile("top.py")).toBe("1: x = $$literal$&");
      expect(await vfs.glob("*.py")).toEqual(["top.py"]);
      expect(await vfs.glob("**/*.py")).toEqual(["sub/nested.py", "top.py"]);

      // 4. whichSync rejects directories & buildSandboxFromEnv falls back on empty strings
      expect(whichSync(tmpDir)).toBeNull();
      expect(
        buildSandboxFromEnv({ workspaceRoot: tmpDir, mode: "", dockerImage: "" }).backend_name,
      ).toBe("no_sandbox");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces async DNS pinning, sync live-DNS guard, native fs.globSync filters & async git checkpoints", async () => {
    // 1. Native async DNS pinning + sync literal IP & live-DNS fail-closed guidance
    const defaultGuard = new DnsPinningSsrfGuard();
    expect(defaultGuard.validateAndPin("https://93.184.216.34/v1/health").pinned_ip).toBe(
      "93.184.216.34",
    );
    expect(() => defaultGuard.validateAndPin("http://127.0.0.1/admin")).toThrow(PolicyDeniedError);
    expect(() => defaultGuard.validateAndPin("https://api.tenant.example/v1")).toThrow(
      /validateAndPinAsync/,
    );
    await expect(defaultGuard.validateAndPinAsync("http://localhost/admin")).rejects.toThrow(
      PolicyDeniedError,
    );

    const asyncGuard = new DnsPinningSsrfGuard({
      allowedDomains: ["api.tenant.example", "imds.evil.example"],
      asyncResolver: async (host) =>
        host === "api.tenant.example" ? ["93.184.216.34"] : ["169.254.169.254"],
    });
    const asyncPinned = await asyncGuard.validateAndPinAsync("https://api.tenant.example/v1/items");
    expect(asyncPinned.pinned_ip).toBe("93.184.216.34");
    await expect(asyncGuard.validateAndPinAsync("https://imds.evil.example/meta")).rejects.toThrow(
      /blocked internal\/IMDS/,
    );

    const asyncProxy = new ZeroCredentialEgressProxy({
      ssrfGuard: asyncGuard,
      hostCredentials: { "api.tenant.example": { "X-Api-Key": "async-host-secret" } },
    });
    const tunnel = asyncProxy.openTunnel("job_async");
    const [ep, hdrs] = await asyncProxy.prepareOutboundRequestAsync({
      jobId: "job_async",
      tunnelToken: tunnel.ephemeral_token,
      url: "https://api.tenant.example/v1/items",
    });
    expect(ep.pinned_ip).toBe("93.184.216.34");
    expect(hdrs["X-Api-Key"]).toBe("async-host-secret");

    // 2. Native fs.globSync symlink/protected/file-only filtering & deterministic sort
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-n2-"));
    try {
      const wsDir = path.join(tmpDir, "ws");
      fs.mkdirSync(path.join(wsDir, "sub"), { recursive: true });
      fs.mkdirSync(path.join(wsDir, ".git"), { recursive: true });
      fs.writeFileSync(path.join(wsDir, "b.py"), "b\n", "utf8");
      fs.writeFileSync(path.join(wsDir, "A.py"), "A\n", "utf8");
      fs.writeFileSync(path.join(wsDir, "sub", "c.py"), "c\n", "utf8");
      fs.writeFileSync(path.join(wsDir, ".env"), "SECRET=1\n", "utf8");
      fs.writeFileSync(path.join(wsDir, "server.pem"), "KEY\n", "utf8");
      fs.writeFileSync(path.join(wsDir, ".git", "config"), "[core]\n", "utf8");
      fs.symlinkSync(path.join(wsDir, "b.py"), path.join(wsDir, "link.py"));
      fs.symlinkSync(path.join(wsDir, "sub"), path.join(wsDir, "sub_link"));

      const localFs = new LocalWorkspaceFilesystem(wsDir);
      expect(await localFs.glob("**/*.py")).toEqual(["A.py", "b.py", "sub/c.py"]);
      expect(await localFs.glob("sub_link/*.py")).toEqual([]);
      expect(await localFs.glob("*")).toEqual(["A.py", "b.py"]);
      expect(await localFs.glob(".env*")).toEqual([]);
      await expect(localFs.glob("/etc/hosts")).rejects.toThrow(PolicyDeniedError);

      // 3. Async git WorkspaceCheckpointer in a real git repo
      const gitDir = path.join(tmpDir, "git_ws");
      fs.mkdirSync(gitDir, { recursive: true });
      await execFileAsync("git", ["init"], { cwd: gitDir });
      fs.writeFileSync(path.join(gitDir, "app.ts"), "export const v = 1;\n", "utf8");

      const gitCp = new WorkspaceCheckpointer(gitDir);
      const treeHash = await gitCp.capture("cp_v1");
      expect(treeHash).toMatch(/^[0-9a-f]{40}$/);

      fs.writeFileSync(path.join(gitDir, "app.ts"), "export const v = 999;\n", "utf8");
      await gitCp.restore("cp_v1");
      expect(fs.readFileSync(path.join(gitDir, "app.ts"), "utf8")).toBe("export const v = 1;\n");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
