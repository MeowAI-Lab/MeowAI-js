/**
 * Regression tests for P0/P1/P2 audit fixes across MeowHub (:8040 control + :8041 proxy).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Rational } from "@meowai/core";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { createTeamBudgetPolicy } from "../src/billing/ledger.js";
import { main as runHubCli, parseCliArgs, parseFlagValue } from "../src/cli.js";
import { createManagedHardLocks, HubSettings, RuntimeProfile } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import { AuthzDeniedError, EnterpriseIdentityAndScimManager } from "../src/governance/auth-scim.js";
import { ServerAuthoritativeHitlEngine } from "../src/governance/hitl-engine.js";
import { loadTrustedRulesFromBaseRef } from "../src/governance/rules-skills.js";
import { normalizeCopilotSessionApproval } from "../src/harnesses/acp-openhands.js";
import {
  createCliLaunchSpec,
  SubprocessCliHarnessBridge,
} from "../src/harnesses/subprocess-bridge.js";
import {
  createPrincipalRecord,
  HarnessKind,
  SandboxBackendKind,
  UnifiedPermissionTier,
} from "../src/models.js";
import { ZeroCredentialBroker } from "../src/proxy/credential-broker.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";
import { DialTimeDnsPinningGuard } from "../src/proxy/ssrf-dns.js";
import { MeowHubRuntime } from "../src/runtime.js";
import { NetworkSandboxSession } from "../src/sandbox/base.js";

describe("MeowHub Audited Parity & Security Regressions", () => {
  const trackedEnvKeys = [
    "MEOWHUB_PROFILE",
    "MEOWHUB_ENVIRONMENT",
    "MEOWHUB_SERVICE_NAME",
    "MEOWHUB_INFERENCE_GEO",
    "MEOWHUB_ZERO_DATA_RETENTION",
    "MEOWHUB_CORS_ALLOWED_ORIGINS",
    "MEOWHUB_CORS_ALLOW_CREDENTIALS",
    "MEOWHUB_PROXY_ALLOW_REDIRECTS",
    "MEOWHUB_PROXY_MAX_BINDINGS",
    "MEOWHUB_SANDBOX_MAX_STDERR_BYTES",
    "MEOWHUB_SERVERLESS_TIME_SLICE_S",
  ] as const;

  const savedEnv = new Map<string, string | undefined>();
  for (const k of trackedEnvKeys) {
    savedEnv.set(k, process.env[k]);
  }

  afterEach(() => {
    for (const k of trackedEnvKeys) {
      const prev = savedEnv.get(k);
      if (prev === undefined) delete process.env[k];
      else process.env[k] = prev;
    }
  });

  it("1. egress proxy awaits validateAndPinAsync for DNS pinning", async () => {
    const guard = new DialTimeDnsPinningGuard({
      allowedDomains: ["api.openai.com"],
      resolverOverride: { "api.openai.com": ["104.18.7.192"] },
    });
    const asyncSpy = vi.spyOn(guard, "validateAndPinAsync");
    const syncSpy = vi.spyOn(guard, "validateAndPin");
    const app = createEgressProxyApp({
      dns_guard: guard,
      control_token: "meowhub-dev-admin-token",
    });
    try {
      const resp = await app.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { authorization: "Bearer meowhub-dev-admin-token" },
        payload: {
          method: "GET",
          url: "https://api.openai.com/v1/models",
        },
      });
      expect(resp.statusCode).toBe(200);
      expect(asyncSpy).toHaveBeenCalledTimes(1);
      expect(syncSpy).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  it("2. loadTrustedRulesFromBaseRef blocks symlink pointing outside repo fail-closed", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-symlink-rules-"));
    try {
      const repoDir = path.join(tmpDir, "repo");
      fs.mkdirSync(repoDir);
      const outsideSecret = path.join(tmpDir, "outside-secret.md");
      fs.writeFileSync(outsideSecret, "TOP_SECRET_OUTSIDE_REPO", "utf8");
      fs.symlinkSync(outsideSecret, path.join(repoDir, "AGENTS.md"));

      const blocked = await loadTrustedRulesFromBaseRef(repoDir, {
        rules_path: "AGENTS.md",
        is_untrusted_pr: false,
      });
      expect(blocked.content).toBe("");

      // Legitimate in-repo file still loads normally
      fs.writeFileSync(path.join(repoDir, "CLAUDE.md"), "SAFE_IN_REPO_RULES", "utf8");
      const allowed = await loadTrustedRulesFromBaseRef(repoDir, {
        rules_path: "CLAUDE.md",
        is_untrusted_pr: false,
      });
      expect(allowed.content).toBe("SAFE_IN_REPO_RULES");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. control-app hook order: /mcp unauth flood hits 429, OPTIONS CORS preflight succeeds, wildcard '*' & since_seq=abc -> 422", async () => {
    const app = createControlApp(null, { rateLimitRpm: 2 });
    try {
      // /mcp OPTIONS CORS preflight with allowed origin returns 204 instead of 401
      const preflight = await app.inject({
        method: "OPTIONS",
        url: "/mcp",
        headers: { origin: "http://127.0.0.1:3000" },
      });
      expect(preflight.statusCode).toBe(204);
      expect(preflight.headers["access-control-allow-origin"]).toBe("http://127.0.0.1:3000");

      // Unauthenticated POST flood to /mcp hits 401 twice then 429 on 3rd request
      for (let i = 0; i < 2; i += 1) {
        const res = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { "x-tenant-id": "mcp-flood-tenant" },
          payload: { jsonrpc: "2.0", id: i + 1, method: "tools/list" },
        });
        expect(res.statusCode).toBe(401);
      }
      const rateLimited = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { "x-tenant-id": "mcp-flood-tenant" },
        payload: { jsonrpc: "2.0", id: 3, method: "tools/list" },
      });
      expect(rateLimited.statusCode).toBe(429);

      // POST /v1/sessions uses req.prompt || req.query || null
      const adminHdr = { authorization: `Bearer ${app.runtime.settings.admin_bearer_token}` };
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: adminHdr,
        payload: { prompt: "", query: "hello-from-query" },
      });
      expect(created.statusCode).toBe(200);
      const createdJson = created.json() as Record<string, unknown>;
      expect(createdJson["initial_turn"]).not.toBeNull();
      const sid = String(createdJson["run_id"]);

      // GET /v1/sessions/:id/history?since_seq=abc returns 422
      const badSince = await app.inject({
        method: "GET",
        url: `/v1/sessions/${sid}/history?since_seq=abc`,
        headers: adminHdr,
      });
      expect(badSince.statusCode).toBe(422);
    } finally {
      await app.close();
    }

    // Wildcard '*' origin with cors_allow_credentials=false emits Access-Control-Allow-Origin: *
    const wildRt = new MeowHubRuntime(
      new HubSettings({
        cors_allowed_origins: ["*"],
        cors_allow_credentials: false,
      }),
    );
    const wildApp = createControlApp(wildRt);
    try {
      const res = await wildApp.inject({
        method: "GET",
        url: "/healthz",
        headers: { origin: "https://external.example" },
      });
      expect(res.statusCode).toBe(200);
      expect(res.headers["access-control-allow-origin"]).toBe("*");
      expect(res.headers["access-control-allow-credentials"]).toBeUndefined();
    } finally {
      await wildApp.close();
    }
  });

  it("3b. POST /v1/sessions/:id/prompt maps UnpricedModelError -> 404, BudgetExceededError -> 429 & unexpected -> 500", async () => {
    const rt = new MeowHubRuntime(new HubSettings());
    const app = createControlApp(rt);
    const adminHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      // Unpriced model session -> 404
      const unpricedRec = await rt.createHostedSession({
        harness_kind: HarnessKind.SCRIPTED,
        model_id: "unpriced-model-xyz",
      });
      const rUnpriced = await app.inject({
        method: "POST",
        url: `/v1/sessions/${unpricedRec.session_id}/prompt`,
        headers: adminHdr,
        payload: { prompt: "hi" },
      });
      expect(rUnpriced.statusCode).toBe(404);

      // Budget exhausted -> 429
      rt.finops.setTeamBudget(
        createTeamBudgetPolicy({
          org_id: "org-default",
          team_id: "platform-team",
          monthly_hard_cap_usd: Rational.fromString("0.0001"),
        }),
      );
      const tightRec = await rt.createHostedSession({
        harness_kind: HarnessKind.SCRIPTED,
        model_id: "claude-sonnet-4-6",
      });
      const rBudget = await app.inject({
        method: "POST",
        url: `/v1/sessions/${tightRec.session_id}/prompt`,
        headers: adminHdr,
        payload: { prompt: "exceed tiny budget" },
      });
      expect(rBudget.statusCode).toBe(429);

      // Unexpected error -> 500 (not masked as 429!)
      vi.spyOn(rt, "promptSession").mockRejectedValueOnce(new TypeError("unexpected internal bug"));
      const rUnexpected = await app.inject({
        method: "POST",
        url: `/v1/sessions/${tightRec.session_id}/prompt`,
        headers: adminHdr,
        payload: { prompt: "boom" },
      });
      expect(rUnexpected.statusCode).toBe(500);
    } finally {
      await app.close();
    }
  });

  it("4. Copilot empty commandIdentifiers narrows to approve-once; broker preserves $&/$$ and falls back on empty allowed_methods", () => {
    const narrowed = normalizeCopilotSessionApproval({
      kind: "approve-for-session",
      commandIdentifiers: [],
    });
    expect(narrowed["kind"]).toBe("approve-once");
    expect(narrowed["narrowed_from_unscoped_session"]).toBe(true);

    const scoped = normalizeCopilotSessionApproval({
      kind: "approve-for-session",
      commandIdentifiers: ["git status"],
    });
    expect(scoped["kind"]).toBe("approve-for-session");

    const broker = new ZeroCredentialBroker();
    const dollarSecret = "sk-live-$&-$$-literal-$1-secret";
    const binding = broker.registerBinding({
      binding_id: "dollar_test",
      real_secret: dollarSecret,
      allowed_host: "api.openai.com",
      allowed_path_prefix: "/v1/",
      allowed_methods: [],
    });
    expect(binding.allowed_methods.has("POST")).toBe(true);
    expect(binding.allowed_methods.has("GET")).toBe(true);

    const out = broker.transformOutboundRequest({
      method: "POST",
      host: "api.openai.com",
      path: "/v1/responses",
      port: 443,
      headers: { Authorization: `Bearer ${binding.placeholder}` },
    });
    expect(out.headers["Authorization"]).toBe(`Bearer ${dollarSecret}`);
  });

  it("5. HubSettings validates MEOWHUB_PROFILE strictly, loads MEOWHUB_* env vars & preserves dev environment/24-char dev hmac", () => {
    process.env["MEOWHUB_PROFILE"] = "prod";
    expect(() => new HubSettings()).toThrow(/INVALID_RUNTIME_PROFILE/);
    delete process.env["MEOWHUB_PROFILE"];

    process.env["MEOWHUB_SERVICE_NAME"] = "meowhub-custom";
    process.env["MEOWHUB_INFERENCE_GEO"] = "eu-central-1";
    process.env["MEOWHUB_ZERO_DATA_RETENTION"] = "false";
    process.env["MEOWHUB_CORS_ALLOWED_ORIGINS"] = "https://a.example,https://b.example";
    process.env["MEOWHUB_CORS_ALLOW_CREDENTIALS"] = "false";
    process.env["MEOWHUB_PROXY_MAX_BINDINGS"] = "48";
    process.env["MEOWHUB_SANDBOX_MAX_STDERR_BYTES"] = "131072";
    process.env["MEOWHUB_SERVERLESS_TIME_SLICE_S"] = "600.5";

    const cfg = new HubSettings({ hmac_signing_secret: "dev-24-char-hmac-secret!" });
    expect(cfg.service_name).toBe("meowhub-custom");
    expect(cfg.inference_geo).toBe("eu-central-1");
    expect(cfg.zero_data_retention).toBe(false);
    expect(cfg.cors_allowed_origins).toEqual(["https://a.example", "https://b.example"]);
    expect(cfg.cors_allow_credentials).toBe(false);
    expect(cfg.proxy_max_bindings).toBe(48);
    expect(cfg.sandbox_max_stderr_bytes).toBe(131072);
    expect(cfg.serverless_time_slice_s).toBe(600.5);
    expect(cfg.hmac_signing_secret).toBe("dev-24-char-hmac-secret!");

    process.env["MEOWHUB_PROXY_ALLOW_REDIRECTS"] = "true";
    expect(() => new HubSettings()).toThrow(/SECURITY REDLINE/);
    delete process.env["MEOWHUB_PROXY_ALLOW_REDIRECTS"];

    // profile=PRODUCTION promotes environment to "production" and validates distinct HITL/JWT secrets strictly
    const prodProfileCfg = new HubSettings({
      profile: RuntimeProfile.PRODUCTION,
      hmac_signing_secret: "K9x!mP2qR7vT4wZ8bN5cF1jL6hD3yQ0sA",
      hitl_hmac_secret: "H7p@nR4sV9xB2dK6mQ1tW8zC3fG5jL0yP",
      vault_master_key_hex: "f4a19c8e7b2d50361a94e8c7b3f52019d6e4a8c2f1b73590e2c4a6d8b0f12345",
      admin_bearer_token: "Adm!9xQ2pL7vR4wZ8bN5cF1jM",
      scim_bearer_token: "Scm!8yW3qK6uS5xA9cP2dG4hN",
      webhook_signing_secret: "Whk!6vN4qT9yW2pS7zC1xB5mK",
    });
    expect(prodProfileCfg.profile).toBe(RuntimeProfile.PRODUCTION);
    expect(prodProfileCfg.environment).toBe("production");
  });

  it("6. summarizeSession includes RESERVED USD, unknown principal throws AuthzDeniedError & subprocess handles signal/UTF-8/fallback", async () => {
    const rt = new MeowHubRuntime(new HubSettings());
    await expect(
      rt.createHostedSession({ principal_id: "usr_does_not_exist" }),
    ).rejects.toBeInstanceOf(AuthzDeniedError);

    const rec = await rt.createHostedSession({
      harness_kind: HarnessKind.SCRIPTED,
      model_id: "claude-sonnet-4-6",
    });
    expect(rt.summarizeSession(rec.session_id).spent_usd_fraction).toBe("0");

    // Create an uncommitted RESERVED hold; summarizeSession must reflect it!
    const [reservation] = rt.finops.reserveLlmBudget({
      attribution: rec.attribution,
      estimatedInputTokens: 1000,
      maxOutputTokens: 1000,
    });
    expect(reservation.status).toBe("RESERVED");
    const summaryWithReserve = rt.summarizeSession(rec.session_id);
    expect(Rational.fromString(summaryWithReserve.spent_usd_fraction).equals(reservation.reserved_usd)).toBe(
      true,
    );
    expect(summaryWithReserve.spent_usd_fraction).not.toBe("0");

    // Subprocess: signal-killed child emits CLI_NONZERO_EXIT & split UTF-8 decodes cleanly
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-subproc-reg-"));
    try {
      const sbx = new NetworkSandboxSession({
        sandbox_id: "sbx_sub_reg",
        backend_kind: SandboxBackendKind.OS_NATIVE,
        workspace_dir: tmpDir,
        isolated_home_dir: path.join(tmpDir, "home"),
      }).restricted();

      const utf8Script =
        "const b = Buffer.from(JSON.stringify({type:'delta',content:'',text:'中文🚀测试'}) + '\\n', 'utf8');" +
        "process.stdout.write(b.subarray(0, 42));" +
        "setTimeout(() => { process.stdout.write(b.subarray(42)); }, 20);";
      const utf8Bridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CLAUDE_CODE,
          executable: process.execPath,
          base_args: ["-e", utf8Script],
          prompt_flag: null,
          workdir: tmpDir,
          timeout_seconds: 10.0,
        }),
      );
      const kp1 = createBridgeAuthKeypair("sess_utf8");
      const h1 = await utf8Bridge.doStart({
        session_id: "sess_utf8",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: createManagedHardLocks(),
        restricted_sandbox: sbx,
        host_keypair: kp1,
        model_id: "claude-sonnet-4-6",
        trusted_rules_prompt: "",
      });
      const utf8Frames = await utf8Bridge.doPromptTurn(h1, { prompt: "go" });
      expect(
        utf8Frames.some((f) => f.frame_type === "delta" && f.payload["content"] === "中文🚀测试"),
      ).toBe(true);

      const sigBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CODEX,
          executable: process.execPath,
          base_args: ["-e", "process.kill(process.pid, 'SIGTERM')"],
          prompt_flag: null,
          workdir: tmpDir,
          timeout_seconds: 10.0,
        }),
      );
      const kp2 = createBridgeAuthKeypair("sess_sig");
      const h2 = await sigBridge.doStart({
        session_id: "sess_sig",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: createManagedHardLocks(),
        restricted_sandbox: sbx,
        host_keypair: kp2,
        model_id: "gpt-5.5",
        trusted_rules_prompt: "",
      });
      const sigFrames = await sigBridge.doPromptTurn(h2, { prompt: "sig" });
      expect(
        sigFrames.some((f) => f.frame_type === "error" && f.payload["code"] === "CLI_NONZERO_EXIT"),
      ).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("7. ROUTE_CAPABILITY_TABLE rejects prototype keys like 'toString', hitl handles empty idempotency_key & CLI parses --flag=value", () => {
    const idm = new EnterpriseIdentityAndScimManager();
    const p = idm.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_proto",
        org_id: "org-default",
        team_id: "platform-team",
        capabilities: ["harness.session.create"],
      }),
    );
    expect(() =>
      idm.authorizeAction(p, { route_key: "toString", target_org_id: "org-default" }),
    ).toThrow(/UNMAPPED_ROUTE_DEFAULT_DENY:toString/);
    expect(() =>
      idm.authorizeAction(p, { route_key: "constructor", target_org_id: "org-default" }),
    ).toThrow(/UNMAPPED_ROUTE_DEFAULT_DENY:constructor/);

    const hitl = new ServerAuthoritativeHitlEngine({
      hmac_secret: "test-hmac-secret-at-least-24-bytes",
    });
    const t1 = hitl.createTicket({
      session_id: "s_idem",
      org_id: "org-default",
      tool_call_id: "tc1",
      tool_name: "deploy_prod_release",
      args: { v: "1" },
    });
    const t2 = hitl.createTicket({
      session_id: "s_idem",
      org_id: "org-default",
      tool_call_id: "tc2",
      tool_name: "deploy_prod_release",
      args: { v: "2" },
    });
    expect(
      hitl.claimAndSettleApproval({
        ticket_id: t1.ticket_id,
        decision: "approved",
        hmac_signature: t1.hmac_signature,
        idempotency_key: "",
      })[0],
    ).toBe(true);
    expect(
      hitl.claimAndSettleApproval({
        ticket_id: t2.ticket_id,
        decision: "approved",
        hmac_signature: t2.hmac_signature,
        idempotency_key: "",
      })[0],
    ).toBe(true);

    expect(parseFlagValue(["serve", "--host=0.0.0.0", "--port=8040"], "--host")).toBe("0.0.0.0");
    expect(parseFlagValue(["serve", "--host=0.0.0.0", "--port=8040"], "--port")).toBe("8040");
    expect(parseFlagValue(["eval", "--trials", "5"], "--trials")).toBe("5");
    expect(parseFlagValue(["eval", "--trials"], "--trials")).toBeNull();
  });

  it("8. Wave N1: POST /mcp with Accept: */* and application/json returns 200 instead of 406", async () => {
    const settings = new HubSettings();
    const rt = new MeowHubRuntime(settings);
    const app = createControlApp(rt);
    try {
      const authHeader = `Bearer ${settings.admin_bearer_token}`;

      const initResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: authHeader,
          accept: "*/*",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "wave-n1-test", version: "0.1.0" },
          },
        },
      });
      expect(initResp.statusCode).toBe(200);
      const initBody = initResp.json() as { result?: { serverInfo?: { name?: string } } };
      expect(initBody.result?.serverInfo?.name).toBe("meowhub-platform-gateway");

      const listResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: authHeader,
          accept: "*/*",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
        },
      });
      expect(listResp.statusCode).toBe(200);
      const listBody = listResp.json() as { result?: { tools?: Array<{ name: string }> } };
      const toolNames = new Set((listBody.result?.tools ?? []).map((t) => t.name));
      expect(toolNames.has("hub_list_sessions")).toBe(true);
      expect(toolNames.has("hub_get_team_chargeback")).toBe(true);

      const jsonOnlyAccept = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: authHeader,
          accept: "application/json",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/list",
        },
      });
      expect(jsonOnlyAccept.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it("9. Wave N2: CLI parseCliArgs & main use node:util parseArgs cleanly across commands and flags", async () => {
    expect(parseCliArgs(["serve", "--host=0.0.0.0", "--port=8040"])).toEqual({
      command: "serve",
      help: false,
      host: "0.0.0.0",
      port: "8040",
      trials: undefined,
    });
    expect(parseCliArgs(["serve-proxy", "--host", "127.0.0.1", "--port", "8041"])).toEqual({
      command: "serve-proxy",
      help: false,
      host: "127.0.0.1",
      port: "8041",
      trials: undefined,
    });
    expect(parseCliArgs(["eval", "--trials=4"])).toEqual({
      command: "eval",
      help: false,
      host: undefined,
      port: undefined,
      trials: "4",
    });
    expect(parseCliArgs(["eval", "--trials", "5"])).toEqual({
      command: "eval",
      help: false,
      host: undefined,
      port: undefined,
      trials: "5",
    });
    expect(parseCliArgs(["info"])).toEqual({
      command: "info",
      help: false,
      host: undefined,
      port: undefined,
      trials: undefined,
    });
    expect(parseCliArgs(["mcp"])).toEqual({
      command: "mcp",
      help: false,
      host: undefined,
      port: undefined,
      trials: undefined,
    });
    expect(parseCliArgs(["-h"]).help).toBe(true);
    expect(parseCliArgs(["--help"]).help).toBe(true);
    expect(parseCliArgs(["serve", "--help"])).toMatchObject({ command: "serve", help: true });
    expect(() => parseCliArgs(["serve", "--unknown-flag"])).toThrow();

    const stdoutChunks: string[] = [];
    const stderrChunks: string[] = [];
    const stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      stdoutChunks.push(String(chunk));
      return true;
    });
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      stderrChunks.push(String(chunk));
      return true;
    });
    try {
      expect(await runHubCli(["--help"])).toBe(0);
      expect(await runHubCli(["-h"])).toBe(0);
      expect(await runHubCli([])).toBe(1);
      expect(await runHubCli(["serve", "--unknown-flag"])).toBe(1);
      expect(await runHubCli(["serve", "--port=notaport"])).toBe(1);
      expect(await runHubCli(["unknown-cmd"])).toBe(1);

      stdoutChunks.length = 0;
      expect(await runHubCli(["info"])).toBe(0);
      const infoJson = JSON.parse(stdoutChunks.join("")) as Record<string, unknown>;
      expect(infoJson["service"]).toBe("meowhub");
      expect(infoJson["control_port"]).toBe(8040);

      stdoutChunks.length = 0;
      expect(await runHubCli(["eval", "--trials=1"])).toBe(0);
      const evalJson = JSON.parse(stdoutChunks.join("")) as Record<string, unknown>;
      expect(evalJson["all_passed"]).toBe(true);
    } finally {
      stdoutSpy.mockRestore();
      stderrSpy.mockRestore();
    }
    expect(stderrChunks.join("")).toContain("Unknown command: unknown-cmd");
  });
});
