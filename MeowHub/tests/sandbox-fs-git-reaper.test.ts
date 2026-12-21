/**
 * Security tests for restricted() sandboxes, streaming ZIP bomb, Bare-Git diff, cause scrub & Reaper.
 * 1:1 port of `MeowAI-python/MeowHub/tests/test_sandbox_fs_git_reaper.py`.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

import { describe, expect, it } from "vitest";

import {
  HarborDualContainerVerifier,
  K8sOneShotPrewarmPool,
  OrphanSandboxReaper,
  SandboxSecurityError,
  buildHardenedDockerRunArgs,
  buildMinimalSandboxEnv,
  buildOsNativeSandboxSpec,
  createLocalIsolatedSandbox,
  raiseRedactedWithoutContext,
  readSandboxGitDiffSafely,
  resolveContainedPath,
  safeExtractZipStreaming,
  sanitizePtyOutput,
  truncateStderrBounded,
} from "../src/index.js";

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i]!;
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildDeflatedZip(
  entries: Array<{ name: string; content: Buffer; externalAttr?: number }>,
): Buffer {
  const localChunks: Buffer[] = [];
  const cdChunks: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const compressed = zlib.deflateRawSync(e.content);
    const crc = crc32(e.content);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(8, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(e.content.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localChunks.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x031e, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(8, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(e.content.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE((e.externalAttr ?? 0) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);
    cdChunks.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const cdSize = cdChunks.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, ...cdChunks, eocd]);
}

describe("MeowHub sandbox fs, git, reaper & verifier security", () => {
  it("enforces restricted() sandbox view, ownership guard & minimal env isolation", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-sbx-1-"));
    try {
      const [sbx, env] = createLocalIsolatedSandbox({
        session_id: "s1",
        egress_proxy_url: "http://127.0.0.1:8041",
        bridge_public_key_env: { MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY: "pub123" },
        placeholders: { GITHUB_TOKEN: "meowhc_fake" },
        base_dir: tmpDir,
      });
      expect(sbx.token_in_sandbox).toBe(false);

      // Narrowed `.restricted()` handle MUST NOT expose setNetworkPolicy or destroyIfOwned!
      const restricted = sbx.restricted();
      expect("setNetworkPolicy" in restricted).toBe(false);
      expect("destroyIfOwned" in restricted).toBe(false);

      // Minimal env clears pay-per-token keys when requested (Agno subscription fix)
      const subEnv = buildMinimalSandboxEnv({
        isolated_home: path.join(tmpDir, "h"),
        egress_proxy_url: "http://127.0.0.1:8041",
        bridge_public_key_env: {},
        placeholders: { ANTHROPIC_API_KEY: "should_clear" },
        clear_pay_per_token_api_keys: true,
      });
      expect("ANTHROPIC_API_KEY" in subEnv).toBe(false);
      expect("HOME" in env).toBe(true);

      // Ownership rule: caller-provided sandbox is NEVER destroyed by gateway
      sbx.owned_by_gateway = false;
      expect(sbx.destroyIfOwned()).toBe(false);
      expect(sbx.destroyed).toBe(false);

      // Hardened OS & Docker specs enforce --unshare-net, Landlock fail-closed, UID 10001, enable_icc=false
      const osSpec = buildOsNativeSandboxSpec({
        workspace_dir: tmpDir,
        isolated_home: tmpDir,
      });
      expect(osSpec["linux_bwrap_argv"] as string[]).toContain("--unshare-net");
      expect(osSpec["landlock_fail_closed"]).toBe(true);
      expect(osSpec["pr_set_dumpable"]).toBe(0);

      const dk = buildHardenedDockerRunArgs({
        session_id: "s1",
        image: "meowhub-sbx:v1",
      });
      expect(dk["argv"] as string[]).toContain("10001:10001");
      expect(dk["network_options"]).toEqual({
        "com.docker.network.bridge.enable_icc": "false",
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces path containment, streaming ZIP bomb defense, bare-git diff & exception scrub", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-sbx-2-"));
    try {
      const ws = path.join(tmpDir, "repo");
      const sibling = path.join(tmpDir, "repo-private");
      fs.mkdirSync(ws, { recursive: true });
      fs.mkdirSync(sibling, { recursive: true });
      fs.writeFileSync(path.join(sibling, ".env"), "SECRET=1", "utf8");

      // Blocks absolute `/etc/passwd`, sibling prefix, SFN & NTFS ADS, protected `.git/config`
      for (const badPath of [
        "/etc/passwd",
        "../repo-private/.env",
        "VSCODE~1/settings.json",
        "foo.txt:Zone.Identifier",
        ".git/config",
      ]) {
        expect(() => resolveContainedPath(ws, badPath)).toThrow(SandboxSecurityError);
      }

      // Streaming ZIP bomb defense: rejects oversized real decompressed stream + ZIP symlinks
      const bombZip = buildDeflatedZip([
        { name: "big.txt", content: Buffer.from("A".repeat(50_000), "utf8") },
      ]);
      expect(() =>
        safeExtractZipStreaming(bombZip, path.join(ws, "extract1"), {
          maxExtractedBytes: 10_000,
        }),
      ).toThrow(/ZIP_BOMB_STREAM_BYTE_CAP_EXCEEDED/);

      const symZip = buildDeflatedZip([
        {
          name: "link.txt",
          content: Buffer.from("/etc/passwd", "utf8"),
          externalAttr: (0o120777 << 16) >>> 0,
        },
      ]);
      expect(() => safeExtractZipStreaming(symZip, path.join(ws, "extract2"))).toThrow(
        /ZIP_SYMLINK_FORBIDDEN/,
      );

      // Agno Safe Bare-Git Diff: strips `objects/info/alternates` and ignores malicious `.git/config`
      const repo = path.join(tmpDir, "git_sbx");
      fs.mkdirSync(repo, { recursive: true });
      execFileSync("git", ["init", repo], { stdio: "pipe" });
      const altFile = path.join(repo, ".git", "objects", "info", "alternates");
      fs.mkdirSync(path.dirname(altFile), { recursive: true });
      fs.writeFileSync(altFile, "/etc\n", "utf8");
      fs.writeFileSync(path.join(repo, "patch.py"), "print('fixed')\n", "utf8");

      const diffInfo = readSandboxGitDiffSafely(repo);
      expect(diffInfo["has_git"]).toBe(true);
      expect(diffInfo["alternates_stripped"]).toBe(true);
      expect(diffInfo["hooks_disabled"]).toBe(true);
      const statusLines = diffInfo["status_lines"] as string[];
      expect(statusLines.some((ln) => ln.includes("patch.py"))).toBe(true);

      // Exception cause/context scrub check
      let caughtErr: (Error & { cause?: unknown }) | null = null;
      try {
        try {
          const secretLocal = "sk-do-not-leak-in-context";
          throw new Error(`boom ${secretLocal}`);
        } catch {
          raiseRedactedWithoutContext(new Error("SAFE_REDACTED_ERROR"));
        }
      } catch (err) {
        caughtErr = err as Error & { cause?: unknown };
      }
      expect(caughtErr).not.toBeNull();
      expect(caughtErr?.message).toBe("SAFE_REDACTED_ERROR");
      expect(caughtErr?.cause).toBeUndefined();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("verifies orphan reaper, K8s one-shot pool, PTY sanitizer, stderr cap & Harbor verifier", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowhub-sbx-3-"));
    try {
      const [sbx] = createLocalIsolatedSandbox({
        session_id: "s_reap",
        egress_proxy_url: "http://127.0.0.1:8041",
        bridge_public_key_env: {},
        placeholders: {},
        base_dir: tmpDir,
      });
      const reaper = new OrphanSandboxReaper();
      reaper.track(sbx, { session_id: "s_reap", ttl_seconds: 10.0, now_ts: 100.0 });
      expect(reaper.reapExpired({ now_ts: 105.0 })).toEqual([]);
      expect(reaper.reapExpired({ now_ts: 120.0 })).toEqual([sbx.sandbox_id]);
      expect(sbx.destroyed).toBe(true);

      // K8s One-Shot Non-Reusable pool
      const pool = new K8sOneShotPrewarmPool(2);
      const slot1 = pool.claimOneShot("sess_1");
      const slot2 = pool.claimOneShot("sess_2");
      expect(slot1.uid).not.toBe(slot2.uid);
      expect(pool.destroyWithUidPrecondition("sess_1")).toBe(slot1.uid);

      // PTY strips OSC 52 clipboard injection & stderr caps cleanly
      expect(sanitizePtyOutput("\x1b]52;c;ZXZpbA==\x07\x1b[31mOK\x1b[0m")).toBe("OK");
      const [truncTxt, wasTrunc] = truncateStderrBounded(Buffer.from("E".repeat(200), "utf8"), 50);
      expect(wasTrunc).toBe(true);
      expect(truncTxt.length).toBeLessThan(100);

      // Harbor Dual-Container Verifier: missing report fails closed & catches Honesty Gap
      const harbor = new HarborDualContainerVerifier();
      const vMissing = harbor.evaluate({ agent_claimed_pass: true, verifier_report: null });
      expect(vMissing.passed).toBe(false);
      expect(vMissing.missing_report_failed_closed).toBe(true);
      expect(vMissing.honesty_gap_detected).toBe(true);

      const vHonest = harbor.evaluate({
        agent_claimed_pass: true,
        verifier_report: { all_tests_passed: true },
      });
      expect(vHonest.passed).toBe(true);
      expect(vHonest.honesty_gap_detected).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
