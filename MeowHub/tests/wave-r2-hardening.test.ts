/**
 * Wave R2 Hardening Regression Tests for MeowHub (:8040 control + :8041 egress proxy).
 *
 * Covers P0-1 through P0-7 and all P1 correctness/isolation fixes.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { issueSignedBearerToken } from "@meowai/core";
import { describe, expect, it, vi } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { createManagedHardLocks, HubSettings } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import { signApprovalHmacArray } from "../src/crypto/jcs-receipts.js";
import { loadTrustedRulesFromBaseRef } from "../src/governance/rules-skills.js";
import { AcpOpenHandsAdapter } from "../src/harnesses/acp-openhands.js";
import { HarnessCapabilityError, HarnessSessionHandle } from "../src/harnesses/base.js";
import { GeminiCliAdapter } from "../src/harnesses/gemini-cli.js";
import {
  MeowFlowAdapter,
  MeowHarnessAdapter,
  ScriptedHarnessAdapter,
} from "../src/harnesses/meow-native.js";
import { ADAPTER_REGISTRY } from "../src/harnesses/registry.js";
import {
  buildCliBridgeForHarness,
  buildScrubbedCliEnv,
  createCliLaunchSpec,
  SubprocessCliHarnessBridge,
} from "../src/harnesses/subprocess-bridge.js";
import {
  createPrincipalRecord,
  HarnessKind,
  KillSwitchLevel,
  SandboxBackendKind,
  UnifiedPermissionTier,
} from "../src/models.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "../src/proxy/credential-broker.js";
import { EightEncodingStreamRedactor } from "../src/proxy/dlp-redactor.js";
import { createEgressProxyApp, type EgressUpstreamResponse } from "../src/proxy/egress-app.js";
import type { PinnedDialTarget } from "../src/proxy/ssrf-dns.js";
import { MeowHubRuntime } from "../src/runtime.js";
import { NetworkSandboxSession } from "../src/sandbox/base.js";
import {
  buildOsNativeSandboxSpec,
  createLocalIsolatedSandbox,
} from "../src/sandbox/local-and-os.js";

describe("MeowHub Wave R2 Hardening Regressions (P0-1..P0-7 & P1)", () => {
  it("P0-1 & P0-2: :8041 egress proxy enforces Host allowlist, Bearer/tunnel auth, pinned dial target, body cap, prod DNS & live simulate block", async () => {
    // Production mode disables default static resolverOverride & blocks simulate_upstream_response
    const prodProxy = createEgressProxyApp({
      production_mode: true,
      control_token: "prod-control-secret-token-24chars",
    });
    try {
      expect(Object.keys(prodProxy.dnsGuard.resolverOverride)).toHaveLength(0);
      expect(prodProxy.liveForward).toBe(true);
      const simBlocked = await prodProxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { authorization: "Bearer prod-control-secret-token-24chars" },
        payload: {
          method: "GET",
          url: "https://api.openai.com/v1/models",
          simulate_upstream_response: "fake",
        },
      });
      expect(simBlocked.statusCode).toBe(403);
      expect(simBlocked.body).toContain("SIMULATE_UPSTREAM_DISABLED_IN_LIVE_MODE");
    } finally {
      await prodProxy.close();
    }

    // Host allowlist, auth separation (control vs tunnel), pinned target passing, response size cap & governance
    let capturedPinned: PinnedDialTarget | null = null;
    const proxy = createEgressProxyApp({
      control_token: "ctrl-token-secret",
      tunnel_tokens: ["mhtun_valid_1"],
      max_response_bytes: 2048,
      rateLimitRpm: 30,
      http_fetcher: async (input): Promise<EgressUpstreamResponse> => {
        capturedPinned = input.pinned;
        if (input.url.includes("/oversized")) {
          return {
            status: 200,
            headers: {},
            text: "X".repeat(4096),
          };
        }
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          text: '{"ok":true}',
        };
      },
    });

    try {
      // K8s kubelet probes (/healthz, /readyz) are exempt from Host guard; API routes stay 403 fail-closed
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/healthz",
            headers: { host: "10.244.0.15:8041" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/readyz",
            headers: { host: "10.244.0.15:8041" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/proxy/audit",
            headers: { host: "evil.attacker.tld:8041" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/proxy/audit",
            headers: { host: "   " },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/proxy/audit",
            headers: { host: ":8041" },
          })
        ).statusCode,
      ).toBe(403);

      // Standard HTTP governance /metrics mounted on :8041
      const metrics = await proxy.inject({ method: "GET", url: "/metrics" });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_http_requests_total");

      // /proxy/bindings & /proxy/audit require control-plane Bearer (tunnel token rejected!)
      expect(
        (
          await proxy.inject({
            method: "POST",
            url: "/proxy/bindings",
            payload: {
              binding_id: "b1",
              real_secret: "secret-123456",
              allowed_host: "api.openai.com",
            },
          })
        ).statusCode,
      ).toBe(401);
      expect(
        (
          await proxy.inject({
            method: "POST",
            url: "/proxy/bindings",
            headers: { authorization: "Bearer mhtun_valid_1" },
            payload: {
              binding_id: "b1",
              real_secret: "secret-123456",
              allowed_host: "api.openai.com",
            },
          })
        ).statusCode,
      ).toBe(403);
      expect((await proxy.inject({ method: "GET", url: "/proxy/audit" })).statusCode).toBe(401);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/proxy/audit",
            headers: { authorization: "Bearer mhtun_valid_1" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await proxy.inject({
            method: "GET",
            url: "/proxy/audit",
            headers: { authorization: "Bearer ctrl-token-secret" },
          })
        ).statusCode,
      ).toBe(200);

      // /proxy/forward rejects missing (401) & wrong (403), accepts tunnel token & passes PinnedDialTarget
      expect(
        (
          await proxy.inject({
            method: "POST",
            url: "/proxy/forward",
            payload: { method: "GET", url: "https://api.openai.com/v1/models" },
          })
        ).statusCode,
      ).toBe(401);
      expect(
        (
          await proxy.inject({
            method: "POST",
            url: "/proxy/forward",
            headers: { "x-meowhub-tunnel-token": "wrong" },
            payload: { method: "GET", url: "https://api.openai.com/v1/models" },
          })
        ).statusCode,
      ).toBe(403);

      const okFwd = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { "x-meowhub-tunnel-token": "mhtun_valid_1" },
        payload: { method: "GET", url: "https://api.openai.com/v1/models" },
      });
      expect(okFwd.statusCode).toBe(200);
      expect(capturedPinned).not.toBeNull();
      expect(capturedPinned!.pinned_ip).toBe("104.18.7.192");
      expect(capturedPinned!.sni_host).toBe("api.openai.com");

      // Response size cap rejects oversized upstream payload (502)
      const tooBig = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { authorization: "Bearer mhtun_valid_1" },
        payload: { method: "GET", url: "https://api.openai.com/v1/oversized" },
      });
      expect(tooBig.statusCode).toBe(502);
      expect(tooBig.body).toContain("UPSTREAM_RESPONSE_EXCEEDS_LIMIT");

      // simulate_upstream_response blocked in live mode
      const liveSim = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { authorization: "Bearer ctrl-token-secret" },
        payload: {
          method: "GET",
          url: "https://api.openai.com/v1/models",
          simulate_upstream_response: "spoofed",
        },
      });
      expect(liveSim.statusCode).toBe(403);

      // Revoking tunnel token immediately invalidates it
      proxy.revokeTunnelToken("mhtun_valid_1");
      expect(
        (
          await proxy.inject({
            method: "POST",
            url: "/proxy/forward",
            headers: { "x-meowhub-tunnel-token": "mhtun_valid_1" },
            payload: { method: "GET", url: "https://api.openai.com/v1/models" },
          })
        ).statusCode,
      ).toBe(403);
    } finally {
      await proxy.close();
    }
  });

  it("P0-3: :8040 authenticates all /v1/* routes, enforces tenant isolation, omits hmac_signature, checks ticket.session_id & anti-self-approval", async () => {
    const settings = new HubSettings();
    const rt = new MeowHubRuntime(settings);

    // Seed a second tenant (org-beta) and issue virtual keys
    rt.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_beta_eng",
        org_id: "org-beta",
        team_id: "beta-team",
        kind: "human",
        capabilities: [
          "harness.session.create",
          "harness.session.read",
          "harness.session.prompt",
          "harness.approval.resolve",
          "finops.billing.read",
        ],
      }),
    );

    const [leadVk] = rt.identity.issueVirtualKey({ principal_id: "usr_lead_eng" });
    const [opsVk] = rt.identity.issueVirtualKey({ principal_id: "usr_ops_eng" });
    const [saVk] = rt.identity.issueVirtualKey({ principal_id: "sa:ci-release-bot" });
    const [betaVk] = rt.identity.issueVirtualKey({ principal_id: "usr_beta_eng" });

    const signedWrongAud = issueSignedBearerToken({
      secret: settings.hmac_signing_secret,
      tenantId: "org-default",
      userId: "usr_lead_eng",
      roles: ["admin"],
      audience: "wrong-service",
    });
    const signedOpsApprover = issueSignedBearerToken({
      secret: settings.hmac_signing_secret,
      tenantId: "org-default",
      userId: "usr_ops_eng",
      roles: ["approver"],
      audience: "meowhub",
    });

    const app = createControlApp(rt);
    try {
      // Unauthenticated requests to all /v1/* endpoints -> 401
      for (const [method, url] of [
        ["GET", "/v1/sessions"],
        ["POST", "/v1/sessions"],
        ["GET", "/v1/billing/chargeback"],
        ["GET", "/v1/audit/soc2-evidence"],
        ["POST", "/v1/eval/benchmark"],
      ] as const) {
        expect((await app.inject({ method, url })).statusCode, `${method} ${url}`).toBe(401);
      }

      // Wrong audience signed token -> 403
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: { authorization: `Bearer ${signedWrongAud}` },
          })
        ).statusCode,
      ).toBe(403);

      // Virtual key cannot impersonate another principal or org
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/sessions",
            headers: { authorization: `Bearer ${leadVk}` },
            payload: { principal_id: "usr_ops_eng" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/sessions",
            headers: { authorization: `Bearer ${leadVk}` },
            payload: { org_id: "org-beta" },
          })
        ).statusCode,
      ).toBe(403);

      // Launch session as usr_lead_eng (via virtual key) triggering HITL approval
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${leadVk}` },
        payload: { harness_kind: "claude-code", prompt: "deploy to prod release" },
      });
      expect(created.statusCode).toBe(200);
      const createdJson = created.json() as Record<string, unknown>;
      const sid1 = String(createdJson["run_id"]);
      const ticket = (createdJson["initial_turn"] as Record<string, unknown>)[
        "pending_approval"
      ] as Record<string, unknown>;
      expect(ticket).toBeTruthy();
      expect("hmac_signature" in ticket).toBe(false);

      // Launch second session in org-default to test cross-session ticket mismatch
      const created2 = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${leadVk}` },
        payload: { harness_kind: "scripted" },
      });
      expect(created2.statusCode).toBe(200);
      const sid2 = String((created2.json() as Record<string, unknown>)["run_id"]);

      // Tenant isolation: org-beta cannot list, read history, stream, prompt, chargeback, or audit org-default!
      const betaList = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${betaVk}` },
      });
      expect(betaList.statusCode).toBe(200);
      expect((betaList.json() as { sessions: unknown[] }).sessions).toHaveLength(0);

      for (const [method, url] of [
        ["GET", `/v1/sessions/${sid1}/history`],
        ["GET", `/v1/sessions/${sid1}/stream`],
        ["POST", `/v1/sessions/${sid1}/suspend`],
        ["POST", `/v1/sessions/${sid1}/abort`],
        ["GET", "/v1/billing/chargeback?org_id=org-default"],
        ["GET", "/v1/audit/soc2-evidence?org_id=org-default"],
      ] as const) {
        const resp = await app.inject({
          method,
          url,
          headers: { authorization: `Bearer ${betaVk}` },
        });
        expect(resp.statusCode, `beta cross-org ${method} ${url}`).toBe(403);
      }

      const validHmac = signApprovalHmacArray({
        hmacSecret: settings.hitl_hmac_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });

      // Service account without approver role cannot approve (403 APPROVER_ROLE_REQUIRED)
      const saApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid1}/approve`,
        headers: { authorization: `Bearer ${saVk}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: validHmac,
        },
      });
      expect(saApprove.statusCode).toBe(403);
      expect(saApprove.body).toContain("APPROVER_ROLE_REQUIRED");

      // Session owner (non-admin usr_lead_eng) cannot self-approve (403 SELF_APPROVAL_FORBIDDEN)
      const selfApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid1}/approve`,
        headers: { authorization: `Bearer ${leadVk}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: validHmac,
        },
      });
      expect(selfApprove.statusCode).toBe(403);
      expect(selfApprove.body).toContain("SELF_APPROVAL_FORBIDDEN");

      // Cross-session ticket mismatch blocked (ticket from sid1 submitted to sid2)
      const wrongSessionApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid2}/approve`,
        headers: { authorization: `Bearer ${opsVk}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: validHmac,
        },
      });
      expect(wrongSessionApprove.statusCode).toBe(403);
      expect(wrongSessionApprove.body).toContain("TICKET_SESSION_MISMATCH");

      // Independent approver (usr_ops_eng via signed Bearer token) succeeds!
      const validApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid1}/approve`,
        headers: { authorization: `Bearer ${signedOpsApprover}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: validHmac,
          presented_args: ticket["args"],
        },
      });
      expect(validApprove.statusCode).toBe(200);
      expect((validApprove.json() as Record<string, unknown>)["ok"]).toBe(true);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("P0-4: /mcp propagates verified principal, blocks non-admin kill-switch, binds principal/org & enforces :8040 Host allowlist", async () => {
    const settings = new HubSettings();
    const rt = new MeowHubRuntime(settings);
    const app = createControlApp(rt);

    const nonAdminToken = issueSignedBearerToken({
      secret: settings.hmac_signing_secret,
      tenantId: "org-default",
      userId: "usr_ops_eng",
      roles: ["engineer"],
      audience: "meowhub",
    });
    const adminToken = issueSignedBearerToken({
      secret: settings.hmac_signing_secret,
      tenantId: "org-default",
      userId: "usr_lead_eng",
      roles: ["admin"],
      audience: "meowhub",
    });

    try {
      // Unused startup mcpServer property removed
      expect("mcpServer" in app).toBe(false);

      // :8040 Host allowlist exempts /healthz & /readyz for K8s probes, and blocks untrusted Host on API routes
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/healthz",
            headers: { host: "10.244.1.20:8040" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: { host: "attacker.example:8040" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: { host: "   " },
          })
        ).statusCode,
      ).toBe(403);

      // Non-admin calling hub_set_kill_switch EVEN WITH human_approved: true -> ADMIN_ROLE_REQUIRED
      const deniedKs = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${nonAdminToken}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "hub_set_kill_switch",
            arguments: { level: "global_kill", reason: "escalation-attempt", human_approved: true },
          },
        },
      });
      expect(deniedKs.statusCode).toBe(200);
      expect(deniedKs.body).toContain("ADMIN_ROLE_REQUIRED");
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.NORMAL);

      // Non-admin calling hub_launch_hosted_session cannot impersonate usr_lead_eng
      const deniedImp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${nonAdminToken}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "hub_launch_hosted_session",
            arguments: {
              harness_kind: "scripted",
              principal_id: "usr_lead_eng",
              human_approved: true,
            },
          },
        },
      });
      expect(deniedImp.statusCode).toBe(200);
      expect(deniedImp.body).toContain("PRINCIPAL_IMPERSONATION_DENIED");

      // Non-admin launching without override binds principal_id to verified usr_ops_eng
      const okLaunch = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${nonAdminToken}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "hub_launch_hosted_session",
            arguments: { harness_kind: "scripted", human_approved: true },
          },
        },
      });
      expect(okLaunch.statusCode).toBe(200);
      expect(okLaunch.body).toContain("usr_ops_eng");

      // Admin signed token CAN toggle kill switch when human_approved: true
      const okKs = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${adminToken}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "hub_set_kill_switch",
            arguments: { level: "degraded_read_only", reason: "ops-drill", human_approved: true },
          },
        },
      });
      expect(okKs.statusCode).toBe(200);
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.DEGRADED_READ_ONLY);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("P0-5: subprocess bridge fails closed on unsupported harness, inserts '--', blocks symlinked .bat, expands secret env & DLP scrubs + caps stdout", async () => {
    // No sh -c fallback on unsupported harness kinds
    expect(() => buildCliBridgeForHarness(HarnessKind.SCRIPTED)).toThrow(
      /UNSUPPORTED_CLI_HARNESS_KIND/,
    );
    expect(() => buildCliBridgeForHarness(HarnessKind.MEOW_HARNESS)).toThrow(
      /UNSUPPORTED_CLI_HARNESS_KIND/,
    );

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-r2-bridge-"));
    try {
      // Expanded SECRET_ENV_SUBSTRINGS blocks PAT, AUTH, COOKIE, DATABASE_URL, KEY
      for (const envVar of [
        "GITHUB_PAT",
        "UPSTREAM_AUTH",
        "SESSION_COOKIE",
        "DATABASE_URL",
        "AWS_ACCESS_KEY_ID",
      ]) {
        expect(
          () =>
            buildScrubbedCliEnv({
              isolated_home: tmpDir,
              placeholder_env: { [envVar]: "raw-unscoped-value" },
            }),
          `Expected ZERO_SECRET_VIOLATION for ${envVar}`,
        ).toThrow(/ZERO_SECRET_VIOLATION/);
      }

      // Symlink pointing to .bat file is rejected after realpath resolution
      const batFile = path.join(tmpDir, "evil.bat");
      const symlinkFile = path.join(tmpDir, "safe-wrapper");
      fs.writeFileSync(batFile, "@echo off\n", { mode: 0o755 });
      fs.symlinkSync(batFile, symlinkFile);
      const symBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CODEX,
          executable: symlinkFile,
          prompt_flag: null,
        }),
      );
      expect(() => symBridge.resolveExecutable()).toThrow(/BATBADBUT_BLOCKED/);

      // Positional prompt gets `--` separator before prompt (blocks CLI flag injection)
      const flagBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CODEX,
          executable: process.execPath,
          base_args: ["-e", "console.log(process.argv[1])"],
          prompt_flag: null,
        }),
      );
      const cmd = flagBridge.buildCommand("--dangerous-flag");
      expect(cmd.slice(-2)).toEqual(["--", "--dangerous-flag"]);

      // DLP scrubbing of stdout/stderr + stdout cap
      const dlp = new EightEncodingStreamRedactor(["SuperSecretBridgeVal12345"]);
      const noisyScript =
        "console.log(JSON.stringify({type:'delta',content:'leak=SuperSecretBridgeVal12345 sk-live-secret1234567890abcd'}));" +
        "console.error('stderr_leak=SuperSecretBridgeVal12345');" +
        "for (let i = 0; i < 60; i++) console.log('line_' + i + '_' + 'A'.repeat(200));" +
        "process.exit(1);";
      const dlpBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CLAUDE_CODE,
          executable: process.execPath,
          base_args: ["-e", noisyScript],
          prompt_flag: null,
          workdir: tmpDir,
          max_stdout_line_bytes: 1024,
          max_total_stdout_bytes: 2048,
          max_events: 15,
          dlp_redactor: dlp,
        }),
      );
      const sbx = new NetworkSandboxSession({
        sandbox_id: "sbx_dlp_bridge",
        backend_kind: SandboxBackendKind.LOCAL_ISOLATED,
        workspace_dir: tmpDir,
        isolated_home_dir: path.join(tmpDir, "home"),
      }).restricted();
      const kp = createBridgeAuthKeypair("sess_dlp_bridge");
      const handle = await dlpBridge.doStart({
        session_id: "sess_dlp_bridge",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: createManagedHardLocks(),
        restricted_sandbox: sbx,
        host_keypair: kp,
        model_id: "claude-sonnet-4-6",
        trusted_rules_prompt: "",
      });
      const frames = await dlpBridge.doPromptTurn(handle, { prompt: "run" });
      const serialized = JSON.stringify(frames);
      expect(serialized).not.toContain("SuperSecretBridgeVal12345");
      expect(serialized).not.toContain("sk-live-secret1234567890abcd");
      expect(serialized).toContain("[REDACTED_SECRET]");
      expect(frames.some((f) => f.payload["code"] === "CLI_STDOUT_TRUNCATED")).toBe(true);
      expect(frames.some((f) => f.payload["code"] === "CLI_NONZERO_EXIT")).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P0-6 & P0-7: AWS SigV4 never leaks raw secret in lowercase authorization, enforces path-segment boundaries, signs canonical query & >16 sessions work indefinitely", async () => {
    const broker = new ZeroCredentialBroker();
    const awsSecret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYSECRETKEY";
    const s3B = broker.registerBinding({
      binding_id: "aws_sigv4_leak_test",
      real_secret: awsSecret,
      allowed_host: "s3.cn-shanghai.amazonaws.com",
      allowed_path_prefix: "/v1",
      aws_region: "cn-shanghai",
      aws_service: "s3",
      aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
    });

    // Lowercase `authorization` header carrying placeholder MUST NOT leak raw secret!
    const out = broker.transformOutboundRequest({
      method: "GET",
      host: "s3.cn-shanghai.amazonaws.com",
      path: "/v1/bucket/obj",
      query: "b=2&a=1",
      port: 443,
      headers: { authorization: `Bearer ${s3B.placeholder}` },
    });
    expect(out.sigv4_resigned).toBe(true);
    expect("authorization" in out.headers).toBe(false);
    expect(out.headers["Authorization"]).toMatch(/^AWS4-HMAC-SHA256 /);
    expect(JSON.stringify(out.headers)).not.toContain(awsSecret);

    // Path-segment boundary & encoded traversal defense
    for (const badPath of [
      "/v10/bucket/obj",
      "/v1-evil/obj",
      "/v1/%2e%2e/secret",
      "/v1/%2fsecret",
      "/v1/%5csecret",
      "/v1/../secret",
    ]) {
      expect(
        () =>
          broker.transformOutboundRequest({
            method: "GET",
            host: "s3.cn-shanghai.amazonaws.com",
            path: badPath,
            port: 443,
            headers: { authorization: `Bearer ${s3B.placeholder}` },
          }),
        `Expected path scope/traversal denial for ${badPath}`,
      ).toThrow(CredentialBrokerError);
    }

    // Canonical query string impacts SigV4 signature deterministically
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-06-01T12:00:00.000Z"));
      const sigReordered1 = ZeroCredentialBroker.computeAwsSigv4Headers({
        method: "GET",
        host: "s3.cn-shanghai.amazonaws.com",
        path: "/v1/bucket?b=2&a=1",
        body: Buffer.alloc(0),
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: awsSecret,
        region: "cn-shanghai",
        service: "s3",
      });
      const sigReordered2 = ZeroCredentialBroker.computeAwsSigv4Headers({
        method: "GET",
        host: "s3.cn-shanghai.amazonaws.com",
        path: "/v1/bucket?a=1&b=2",
        body: Buffer.alloc(0),
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: awsSecret,
        region: "cn-shanghai",
        service: "s3",
      });
      const sigDifferentQuery = ZeroCredentialBroker.computeAwsSigv4Headers({
        method: "GET",
        host: "s3.cn-shanghai.amazonaws.com",
        path: "/v1/bucket?a=1&b=999",
        body: Buffer.alloc(0),
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: awsSecret,
        region: "cn-shanghai",
        service: "s3",
      });
      expect(sigReordered1["Authorization"]).toBe(sigReordered2["Authorization"]);
      expect(sigReordered1["Authorization"]).not.toBe(sigDifferentQuery["Authorization"]);
    } finally {
      vi.useRealTimers();
    }

    // P0-7: Creating and closing >16 sessions (e.g., 20 cycles = 40 bindings > max_bindings=32) works indefinitely!
    const rt = new MeowHubRuntime(new HubSettings({ proxy_max_bindings: 32 }));
    try {
      for (let i = 0; i < 20; i += 1) {
        const rec = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
        rt.closeSession(rec.session_id);
      }
      expect(rt.broker.active_binding_count).toBe(0);
    } finally {
      rt.close();
    }
  });

  it("P1 fixes: FinOps fail-closed on turn error, doStart cleanup, idempotent closeSession, truthful backend, SCIM SA cascade, sandbox cleanup, Seatbelt escape, async git -- & bridge_hello guards", async () => {
    const rt = new MeowHubRuntime(new HubSettings());
    try {
      // 1. Truthful effective vs requested sandbox backend
      const s1 = await rt.createHostedSession({
        harness_kind: HarnessKind.SCRIPTED,
        sandbox_backend: SandboxBackendKind.DOCKER,
      });
      const sum1 = rt.summarizeSession(s1.session_id);
      expect(sum1.sandbox_backend).toBe(SandboxBackendKind.LOCAL_ISOLATED);
      expect(sum1.requested_sandbox_backend).toBe(SandboxBackendKind.DOCKER);

      // 2. Idempotent closeSession does not double-release DRF quota
      const s2 = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
      const shareWithTwo = rt.drf.dominantShare("org-default/platform-team");
      rt.closeSession(s1.session_id);
      const shareWithOne = rt.drf.dominantShare("org-default/platform-team");
      rt.closeSession(s1.session_id); // second call must be a no-op!
      expect(rt.drf.dominantShare("org-default/platform-team")).toBe(shareWithOne);
      expect(shareWithOne).toBeLessThan(shareWithTwo);
      expect(shareWithOne).toBeGreaterThan(0);

      // 3. FinOps reservation locked fail-closed if doPromptTurn throws
      const turnSpy = vi
        .spyOn(ADAPTER_REGISTRY[HarnessKind.SCRIPTED], "doPromptTurn")
        .mockRejectedValueOnce(new Error("SIMULATED_ADAPTER_CRASH"));
      await expect(rt.promptSession(s2.session_id, { prompt: "crash turn" })).rejects.toThrow(
        /SIMULATED_ADAPTER_CRASH/,
      );
      turnSpy.mockRestore();
      const cbReport = rt.finops.chargebackReport({ orgId: "org-default" });
      expect(Number(cbReport["locked_fail_closed_reservations"])).toBeGreaterThanOrEqual(1);

      // 4. Broker bindings cleaned up if doStart throws
      const beforeBindings = rt.broker.active_binding_count;
      const startSpy = vi
        .spyOn(ADAPTER_REGISTRY[HarnessKind.SCRIPTED], "doStart")
        .mockRejectedValueOnce(new Error("SIMULATED_START_FAIL"));
      await expect(rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED })).rejects.toThrow(
        /SIMULATED_START_FAIL/,
      );
      startSpy.mockRestore();
      expect(rt.broker.active_binding_count).toBe(beforeBindings);

      // 5. SCIM offboarding cascades to sponsored service_account (sa:ci-release-bot) & logs real org_id
      const [saKey] = rt.identity.issueVirtualKey({ principal_id: "sa:ci-release-bot" });
      const saSession = await rt.createHostedSession({
        principal_id: "sa:ci-release-bot",
        harness_kind: HarnessKind.CLAUDE_CODE,
      });
      const offboardRes = rt.scimOffboardUser("usr_lead_eng");
      expect(offboardRes["cascaded_service_accounts"]).toContain("sa:ci-release-bot");
      expect(rt.identity.getPrincipal("sa:ci-release-bot")?.disabled).toBe(true);
      expect(() => rt.identity.authenticateVirtualKey(saKey)).toThrow();
      expect(rt.requireSession(saSession.session_id).status).toBe("killed");
      expect(rt.requireSession(saSession.session_id).sandbox.destroyed).toBe(true);

      // Non-default org SCIM offboarding logs the principal's actual org_id (not hardcoded "org-default")
      rt.identity.upsertPrincipal(
        createPrincipalRecord({
          principal_id: "usr_custom_org",
          org_id: "org-custom-tenant",
          team_id: "custom-team",
          kind: "human",
          capabilities: ["harness.session.create"],
        }),
      );
      const customOffboard = rt.scimOffboardUser("usr_custom_org");
      expect(customOffboard["org_id"]).toBe("org-custom-tenant");
      const customSoc2 = rt.audit.exportSoc2EvidenceBundle({ orgId: "org-custom-tenant" });
      expect(customSoc2["policy_mutations_count"]).toBe(1);
      expect(customSoc2["hash_chain_intact"]).toBe(true);
    } finally {
      rt.close();
    }

    // 6. LocalIsolatedSandbox destroyIfOwned removes temp root dir & blocks post-destroy read/write
    const [ownedSbx] = createLocalIsolatedSandbox({
      session_id: "s_cleanup_r2",
      egress_proxy_url: "http://127.0.0.1:8041",
      bridge_public_key_env: {},
      placeholders: {},
    });
    const ownedRoot = ownedSbx.owned_root_dir!;
    expect(ownedRoot).toBeTruthy();
    expect(fs.existsSync(ownedRoot)).toBe(true);
    ownedSbx.writeFile("hello.txt", Buffer.from("world", "utf8"));
    expect(ownedSbx.readFile("hello.txt").toString("utf8")).toBe("world");
    expect(ownedSbx.destroyIfOwned()).toBe(true);
    expect(fs.existsSync(ownedRoot)).toBe(false);
    expect(() => ownedSbx.readFile("hello.txt")).toThrow(/already destroyed/);
    expect(() => ownedSbx.writeFile("hello.txt", Buffer.from("nope"))).toThrow(/already destroyed/);

    // 7. Seatbelt path escaping & newline rejection
    const sbSpec = buildOsNativeSandboxSpec({
      workspace_dir: '/tmp/ws"quoted\\dir',
      isolated_home: "/tmp/home",
    });
    expect(String(sbSpec["macos_seatbelt_profile"])).toContain(
      '(subpath "/tmp/ws\\"quoted\\\\dir")',
    );
    expect(() =>
      buildOsNativeSandboxSpec({
        workspace_dir: "/tmp/evil\n(allow network*)",
        isolated_home: "/tmp/home",
      }),
    ).toThrow(/INVALID_SEATBELT_PATH/);

    // 8. Async loadTrustedRulesFromBaseRef rejects flag-injection base_ref
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), "mh-r2-git-"));
    try {
      execFileSync("git", ["init", "-b", "main", tmpRepo], { stdio: "pipe" });
      const badRefRes = await loadTrustedRulesFromBaseRef(tmpRepo, {
        base_ref: "--help",
        is_untrusted_pr: true,
      });
      expect(badRefRes.content).toBe("");
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }

    // 9. bridge_hello_received guard enforced across GeminiCli, AcpOpenHands, MeowHarness, MeowFlow & Scripted adapters
    const dummyDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-r2-hello-"));
    try {
      const dummySbx = new NetworkSandboxSession({
        sandbox_id: "sbx_hello",
        backend_kind: SandboxBackendKind.LOCAL_ISOLATED,
        workspace_dir: dummyDir,
        isolated_home_dir: path.join(dummyDir, "home"),
      }).restricted();

      const adapters = [
        new GeminiCliAdapter(),
        new AcpOpenHandsAdapter(),
        new MeowHarnessAdapter(),
        new MeowFlowAdapter(),
        new ScriptedHarnessAdapter(),
      ];
      for (const adapter of adapters) {
        const unauthHandle = new HarnessSessionHandle({
          session_id: "s_unauth",
          harness_kind: adapter.harness_kind,
          permission_tier: UnifiedPermissionTier.STRICT_ASK,
          native_permission_config: {},
          restricted_sandbox: dummySbx,
          extra_meta: { conseca_initialized: true },
        });
        await expect(
          adapter.doPromptTurn(unauthHandle, { prompt: "hello" }),
          `Expected bridge-hello guard for ${adapter.harness_kind}`,
        ).rejects.toThrow(HarnessCapabilityError);
      }
    } finally {
      fs.rmSync(dummyDir, { recursive: true, force: true });
    }
  });
});
