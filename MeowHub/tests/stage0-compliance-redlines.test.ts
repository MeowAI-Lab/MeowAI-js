/**
 * Stage 0: Compliance Redlines, Scoped Egress Tunnel Isolation, Production Fail-Closed
 * Keys/Principals, Headless Auto-Audit, and Runtime Governance Wiring tests.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ThinControllerGuard } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { HubSettings, RuntimeProfile } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import { CrossHarnessBenchmarkRunner } from "../src/evaluation/benchmark.js";
import {
  buildScrubbedCliEnv,
  createCliLaunchSpec,
  SubprocessCliHarnessBridge,
} from "../src/harnesses/subprocess-bridge.js";
import {
  createPrincipalRecord,
  HarnessKind,
  SandboxBackendKind,
  UnifiedPermissionTier,
} from "../src/models.js";
import {
  CredentialBrokerError,
  validateCommercialCredentialPolicy,
  ZeroCredentialBroker,
} from "../src/proxy/credential-broker.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";
import { MeowHubRuntime } from "../src/runtime.js";
import { createLocalIsolatedSandbox } from "../src/sandbox/local-and-os.js";

const PROD_TEST_KEYS = {
  hmac_signing_secret: "K9x!mP2qR7vT4wZ8bN5cF1jL6hD3yQ0sA",
  hitl_hmac_secret: "H7p@nR4sV9xB2dK6mQ1tW8zC3fG5jL0yP",
  vault_master_key_hex: "f4a19c8e7b2d50361a94e8c7b3f52019d6e4a8c2f1b73590e2c4a6d8b0f12345",
  admin_bearer_token: "Adm!9xQ2pL7vR4wZ8bN5cF1jM",
  scim_bearer_token: "Scm!8yW3qK6uS5xA9cP2dG4hN",
  webhook_signing_secret: "Whk!6vN4qT9yW2pS7zC1xB5mK",
};

describe("Stage 0: Commercial Compliance Redlines & Runtime Wiring", () => {
  it("forbids disabling forbid_personal_oauth_commercial_wrap and blocks personal OAuth credentials in broker & CLI", () => {
    expect(() => new HubSettings({ forbid_personal_oauth_commercial_wrap: false })).toThrow(
      /COMPLIANCE REDLINE/,
    );

    const broker = new ZeroCredentialBroker();
    expect(() =>
      validateCommercialCredentialPolicy("sk-ant-oat01-personal-subscription-token"),
    ).toThrow(CredentialBrokerError);
    expect(() =>
      broker.registerBinding({
        binding_id: "illegal_oauth",
        real_secret: "sk-ant-oat01-personal-oauth-token-12345",
        allowed_host: "api.anthropic.com",
        allowed_path_prefix: "/v1/",
      }),
    ).toThrow(/COMMERCIAL_COMPLIANCE_/);
    expect(() =>
      broker.registerBinding({
        binding_id: "illegal_blob",
        real_secret: JSON.stringify({ claudeAiOauth: { refreshToken: "rt_secret" } }),
        allowed_host: "api.anthropic.com",
        allowed_path_prefix: "/v1/",
      }),
    ).toThrow(/COMMERCIAL_COMPLIANCE_/);

    // Subprocess CLI env scrubber rejects CLAUDE_CODE_OAUTH_TOKEN / sk-ant-oat01- personal tokens
    expect(() =>
      buildScrubbedCliEnv({
        isolated_home: os.tmpdir(),
        placeholder_env: { CLAUDE_CODE_OAUTH_TOKEN: "sk-ant-oat01-leak" },
      }),
    ).toThrow(/COMMERCIAL_COMPLIANCE_/);
  });

  it("auto-runs auditHeadlessSafety() inside SubprocessCliHarnessBridge.doPromptTurn", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-headless-audit-"));
    try {
      const badBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CLAUDE_CODE,
          executable: "claude",
          base_args: ["-p"],
          uses_interactive_oauth: true,
        }),
      );
      const kp = createBridgeAuthKeypair("sess_bad_cli");
      const [sbx] = createLocalIsolatedSandbox({
        session_id: "sess_bad_cli",
        egress_proxy_url: "http://127.0.0.1:8041",
        bridge_public_key_env: kp.sandboxEnvFragment(),
        placeholders: {},
        base_dir: tmpDir,
      });
      const handle = await badBridge.doStart({
        session_id: "sess_bad_cli",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: new HubSettings().managed_locks,
        restricted_sandbox: sbx.restricted(),
        host_keypair: kp,
        model_id: "claude-sonnet-4-6",
        trusted_rules_prompt: "",
      });
      await expect(badBridge.doPromptTurn(handle, { prompt: "hello" })).rejects.toThrow(
        /HEADLESS_CI_AUDIT_FAILED/,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces fail-closed scoped tunnel tokens so session A cannot inject session B's binding", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const proxy = createEgressProxyApp({
      dns_guard: rt.dns_guard,
      broker: rt.broker,
      redactor: rt.dlp,
      control_token: rt.settings.admin_bearer_token,
    });
    const adminHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const regA = (
        await proxy.inject({
          method: "POST",
          url: "/proxy/bindings",
          headers: adminHdr,
          payload: {
            binding_id: "sessA_gh",
            real_secret: "ghp_SessionAOrgKey1111111111",
            allowed_host: "api.github.com",
            allowed_path_prefix: "/repos/org-a/",
          },
        })
      ).json() as Record<string, unknown>;
      const regB = (
        await proxy.inject({
          method: "POST",
          url: "/proxy/bindings",
          headers: adminHdr,
          payload: {
            binding_id: "sessB_gh",
            real_secret: "ghp_SessionBOrgKey2222222222",
            allowed_host: "api.github.com",
            allowed_path_prefix: "/repos/org-b/",
          },
        })
      ).json() as Record<string, unknown>;

      await proxy.inject({
        method: "POST",
        url: "/proxy/tunnels",
        headers: adminHdr,
        payload: { token: "mht_sess_a", allowed_binding_ids: ["sessA_gh"] },
      });

      // Session A using its own binding succeeds (200)
      const okOwn = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { "x-meowhub-tunnel-token": "mht_sess_a" },
        payload: {
          method: "GET",
          url: "https://api.github.com/repos/org-a/repo",
          headers: { Authorization: `Bearer ${String(regA["placeholder"])}` },
        },
      });
      expect(okOwn.statusCode).toBe(200);

      // Session A trying to inject Session B's placeholder is DENIED (403)
      const crossAttempt = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { "x-meowhub-tunnel-token": "mht_sess_a" },
        payload: {
          method: "GET",
          url: "https://api.github.com/repos/org-b/repo",
          headers: { Authorization: `Bearer ${String(regB["placeholder"])}` },
        },
      });
      expect(crossAttempt.statusCode).toBe(403);
      expect(String((crossAttempt.json() as Record<string, unknown>)["detail"])).toContain(
        "TUNNEL_TOKEN_BINDING_SCOPE_DENIED",
      );
    } finally {
      await proxy.close();
      rt.close();
    }
  });

  it("enforces production fail-closed pinned Ed25519 keys & disables dev principal seeding", () => {
    // Missing pinned keys in production MUST throw
    const prodSettingsNoKeys = new HubSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_TEST_KEYS,
    });
    expect(
      () => new MeowHubRuntime(prodSettingsNoKeys, { sync_external_proxy: false }),
    ).toThrow(/SECURITY REDLINE/);

    // seed_dev_principals=true in production MUST throw
    expect(
      () =>
        new HubSettings({
          profile: RuntimeProfile.PRODUCTION,
          ...PROD_TEST_KEYS,
          seed_dev_principals: true,
        }),
    ).toThrow(/seed_dev_principals=true is forbidden/);

    // With valid distinct pinned Ed25519 keys, production boots cleanly with ZERO seeded dev principals
    const approverKp = crypto.generateKeyPairSync("ed25519");
    const agentKp = crypto.generateKeyPairSync("ed25519");
    const prodSettingsOk = new HubSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_TEST_KEYS,
      pinned_approver_private_key: approverKp.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
      pinned_agent_private_key: agentKp.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
    });
    const rt = new MeowHubRuntime(prodSettingsOk, { sync_external_proxy: false });
    try {
      expect(rt.identity.getPrincipal("usr_lead_eng")).toBeUndefined();
      expect(rt.identity.getPrincipal("sa:ci-release-bot")).toBeUndefined();
    } finally {
      rt.close();
    }
  });

  it("wires AES-256-GCM vault secrets, K8s one-shot pool, PendingStartJournal, effect_ledger, SCIM proxy sync errors & SoD guard", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-stage0-wiring-"));
    let failRevoke = false;
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (init?.method === "DELETE" || url.includes("/revoke")) {
        if (failRevoke) throw new TypeError("proxy unreachable during SCIM offboard");
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (url.endsWith("/proxy/bindings")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        return new Response(JSON.stringify({ placeholder: body["placeholder"] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const rt = new MeowHubRuntime(new HubSettings({ runtime_state_dir: tmpDir }), {
      sync_external_proxy: true,
      proxy_fetch: mockFetch,
    });
    try {
      // 1. Encrypted org secret round-trip through vault_cipher
      const sealed = rt.storeEncryptedOrgSecret("org-default", "github_api_token", "ghp_OrgSecret999");
      expect(sealed.startsWith("v1.")).toBe(true);
      expect(sealed).not.toContain("ghp_OrgSecret999");

      // 2. K8s one-shot pool claim + PendingStartJournal write
      const rec = await rt.createHostedSession({
        harness_kind: HarnessKind.CLAUDE_CODE,
        sandbox_backend: SandboxBackendKind.K8S_POD_POOL,
      });
      expect(rec.k8s_pod_uid).toBeTruthy();
      expect(fs.existsSync(path.join(tmpDir, "pending_sandboxes.json"))).toBe(true);

      // 3. Universal tool_call inspection populates CrashSafeToolEffectLedger
      await rt.promptSession(rec.session_id, {
        prompt: "Inspect repo & prepare prod release",
        trigger_prod_release_approval: true,
      });
      expect(rt.effect_ledger.listUnresolved(rec.session_id)).toEqual([]);

      // 4. ThinControllerGuard actor != verifier enforced on direct resolveHitlApproval & benchmark
      const selfApprove = rt.resolveHitlApproval(rec.session_id, {
        ticket_id: "nonexistent",
        decision: "approved",
        hmac_signature: "x",
        approver_principal_id: rec.principal_id,
      });
      expect(selfApprove["ok"]).toBe(false);
      expect(selfApprove["code"]).toBe("SOD_SELF_APPROVAL_DENIED");

      expect(() =>
        ThinControllerGuard.assertDistinctActorAndVerifier({
          actorId: "same-agent",
          verifierId: "same-agent",
        }),
      ).toThrow(/ACTOR_VERIFIER_SEPARATION_VIOLATION/);
      const runner = new CrossHarnessBenchmarkRunner(rt.settings);
      const benchReport = await runner.runMatrix({ trials: 1 });
      expect(benchReport.all_passed).toBe(true);

      // 5. SCIM offboard surfaces proxy_sync_ok=false when external proxy revocation fails
      failRevoke = true;
      rt.identity.upsertPrincipal(
        createPrincipalRecord({
          principal_id: "usr_temp_scim",
          org_id: "org-default",
          team_id: "platform-team",
          kind: "human",
          capabilities: ["harness.session.create"],
          allowed_harnesses: [HarnessKind.SCRIPTED],
        }),
      );
      const scimSess = await rt.createHostedSession({
        principal_id: "usr_temp_scim",
        harness_kind: HarnessKind.SCRIPTED,
      });
      expect(scimSess.external_proxy_synced).toBe(true);
      const scimRes = await rt.scimOffboardUserAsync("usr_temp_scim");
      expect(scimRes["proxy_sync_ok"]).toBe(false);
      expect((scimRes["proxy_revocation_pending"] as string[]).length).toBeGreaterThanOrEqual(1);
    } finally {
      rt.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
