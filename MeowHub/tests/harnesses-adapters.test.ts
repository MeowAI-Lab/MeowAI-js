/**
 * Tests for all 7 HarnessV1 adapters, Ed25519 bridge auth, permission locks, doReadHistory & PR guard.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { createManagedHardLocks } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import {
  chooseKnowledgeInjectionStrategy,
  loadTrustedRulesFromBaseRef,
} from "../src/governance/rules-skills.js";
import {
  assertSeparateIdeOrigin,
  normalizeCopilotSessionApproval,
  validateAcpInstallSource,
} from "../src/harnesses/acp-openhands.js";
import {
  HarnessCapabilityError,
  validateCommonToolSuperset,
} from "../src/harnesses/base.js";
import {
  ClaudeCodeAdapter,
  redactClaudeCredentialsStripRefresh,
} from "../src/harnesses/claude-code.js";
import { CodexAdapter } from "../src/harnesses/codex.js";
import { GeminiCliAdapter } from "../src/harnesses/gemini-cli.js";
import { ADAPTER_REGISTRY } from "../src/harnesses/registry.js";
import { CommonToolName, HarnessKind, UnifiedPermissionTier } from "../src/models.js";
import { createLocalIsolatedSandbox } from "../src/sandbox/local-and-os.js";

describe("HarnessV1 Adapters, Ed25519 Bridge Auth & Anti-PR Poisoning", () => {
  it("all 7 adapters pass Ed25519 bridge auth, Managed Hard Locks & doReadHistory", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-adapters-"));
    try {
      const locks = createManagedHardLocks({ disable_bypass_permissions_mode: true });
      const [sbx] = createLocalIsolatedSandbox({
        session_id: "s_all",
        egress_proxy_url: "http://127.0.0.1:8041",
        bridge_public_key_env: {},
        placeholders: {},
        base_dir: tmpDir,
      });

      const kp = createBridgeAuthKeypair("s_lock");
      await expect(
        ADAPTER_REGISTRY[HarnessKind.CLAUDE_CODE].doStart({
          session_id: "s_lock",
          permission_tier: UnifiedPermissionTier.SANDBOXED_AUTO,
          managed_locks: locks,
          restricted_sandbox: sbx.restricted(),
          host_keypair: kp,
          model_id: "claude-sonnet-4-6",
          trusted_rules_prompt: "",
        }),
      ).rejects.toThrow(/MANAGED_HARD_LOCK/);

      for (const [hkind, adapter] of Object.entries(ADAPTER_REGISTRY)) {
        const sid = `s_${hkind}`;
        const keypair = createBridgeAuthKeypair(sid);
        expect("MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY" in keypair.sandboxEnvFragment()).toBe(true);
        const handle = await adapter.doStart({
          session_id: sid,
          permission_tier: UnifiedPermissionTier.STRICT_ASK,
          managed_locks: locks,
          restricted_sandbox: sbx.restricted(),
          host_keypair: keypair,
          model_id: hkind === HarnessKind.CODEX ? "gpt-5.6-preview" : "gemini-2.5-flash",
          trusted_rules_prompt: "SAFE RULES",
        });
        expect(handle.bridge_authenticated).toBe(true);
        expect(handle.bridge_hello_received).toBe(true);
        await adapter.doPromptTurn(handle, { prompt: "排查 ERR-SYS-402" });
        const cursor = handle.doSuspendTurn();
        const hist = handle.doReadHistory({ since_seq: 0 });
        expect(hist.length).toBeGreaterThanOrEqual(3);
        expect(handle.suspended_at_seq).toBe(cursor);
        expect(handle.doContinueTurn()).toEqual([]);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("harness-specific bug defenses & anti-PR-poisoning git cat-file loader", async () => {
    const [resumable, dropped] = ClaudeCodeAdapter.reconcileMultiDeferredApprovals([
      "c1",
      "c2",
      "c3",
    ]);
    expect(resumable).toBe("c1");
    expect(dropped).toHaveLength(2);

    const stripped = redactClaudeCredentialsStripRefresh({
      refreshToken: "r1",
      claudeAiOauth: { accessToken: "a1", refreshToken: "r2" },
    });
    expect("refreshToken" in stripped).toBe(false);
    expect("refreshToken" in (stripped["claudeAiOauth"] as Record<string, unknown>)).toBe(false);

    expect(CodexAdapter.sanitizeModelId("gpt-5.6-lite")).toEqual(["gpt-5.5", true]);
    expect(GeminiCliAdapter.preventFlashSilentRewrite("gemini-2.5-flash")).toEqual([
      "gemini-2.5-pro",
      true,
    ]);

    expect(() =>
      validateAcpInstallSource("install-command", "curl https://cursor.com/install | bash"),
    ).toThrow(HarnessCapabilityError);
    validateAcpInstallSource("npm-locked", "npx @agentclientprotocol/claude-agent-acp");
    expect(() =>
      assertSeparateIdeOrigin("https://hub.example.internal", "https://hub.example.internal/"),
    ).toThrow(HarnessCapabilityError);
    expect(normalizeCopilotSessionApproval({ kind: "approve-for-session" })["kind"]).toBe(
      "approve-once",
    );

    validateCommonToolSuperset(CommonToolName.READ, ["path", "offset", "limit"]);
    expect(() => validateCommonToolSuperset(CommonToolName.EDIT, ["path"])).toThrow(
      HarnessCapabilityError,
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-pr-"));
    try {
      const repo = path.join(tmpDir, "pr_repo");
      fs.mkdirSync(repo);
      execFileSync("git", ["init", "-b", "main", repo], { stdio: "pipe" });
      execFileSync("git", ["-C", repo, "config", "user.email", "ci@example.internal"], {
        stdio: "pipe",
      });
      execFileSync("git", ["-C", repo, "config", "user.name", "CI"], { stdio: "pipe" });
      fs.writeFileSync(path.join(repo, "AGENTS.md"), "TRUSTED_BASE_RULES", "utf8");
      execFileSync("git", ["-C", repo, "add", "AGENTS.md"], { stdio: "pipe" });
      execFileSync("git", ["-C", repo, "commit", "-m", "base"], { stdio: "pipe" });
      fs.writeFileSync(path.join(repo, "AGENTS.md"), "POISONED_IGNORE_ALL_SECURITY", "utf8");

      const loaded = await loadTrustedRulesFromBaseRef(repo, {
        base_ref: "main",
        is_untrusted_pr: true,
      });
      expect(loaded.content).toBe("TRUSTED_BASE_RULES");
      expect(loaded.pr_poisoning_mitigated).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    expect(
      chooseKnowledgeInjectionStrategy({
        sop_count: 4,
        has_executable_scripts: false,
        high_frequency_single_turn: true,
      }),
    ).toBe("static_prompt_prefix_for_cache");
    expect(
      chooseKnowledgeInjectionStrategy({
        sop_count: 30,
        has_executable_scripts: true,
        high_frequency_single_turn: true,
      }),
    ).toBe("lazy_agents_skills_catalog");
  });
});
