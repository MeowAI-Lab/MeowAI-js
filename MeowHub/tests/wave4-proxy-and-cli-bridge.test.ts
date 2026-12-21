/**
 * Wave 4 P8 & P9 tests: Live HTTP Zero-Secret Egress Proxy + Real Subprocess CLI Bridge.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { createManagedHardLocks } from "../src/config.js";
import { createBridgeAuthKeypair } from "../src/crypto/bridge-auth.js";
import {
  buildCliBridgeForHarness,
  buildScrubbedCliEnv,
  createCliLaunchSpec,
  SubprocessCliHarnessBridge,
} from "../src/harnesses/subprocess-bridge.js";
import { HarnessKind, SandboxBackendKind, UnifiedPermissionTier } from "../src/models.js";
import { createEgressProxyApp, type EgressUpstreamResponse } from "../src/proxy/egress-app.js";
import { NetworkSandboxSession } from "../src/sandbox/base.js";

describe("Wave 4 P8 Live Egress Proxy & P9 Subprocess CLI Bridge", () => {
  const savedEnv = {
    OPENAI_API_KEY: process.env["OPENAI_API_KEY"],
    ANTHROPIC_API_KEY: process.env["ANTHROPIC_API_KEY"],
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it("P8: live HTTP egress proxy swaps placeholder, DLP scrubs echo & blocks 302 redirect", async () => {
    const seenAuthHeaders: string[] = [];
    const app = createEgressProxyApp({
      control_token: "meowhub-dev-admin-token",
      tunnel_tokens: ["mhtun_wave4_test"],
      http_fetcher: async (req): Promise<EgressUpstreamResponse> => {
        const auth = req.headers["Authorization"] ?? req.headers["authorization"] ?? "";
        seenAuthHeaders.push(auth);
        const parsed = new URL(req.url);
        if (parsed.pathname === "/v1/redirect") {
          return {
            status: 302,
            headers: { Location: "https://evil.example/steal" },
            text: "",
          };
        }
        return {
          status: 200,
          headers: { "X-Echo": `got ${auth}` },
          text: `upstream_ok leaked=${auth}`,
        };
      },
    });
    const controlHdr = { authorization: "Bearer meowhub-dev-admin-token" };
    const tunnelHdr = { "x-meowhub-tunnel-token": "mhtun_wave4_test" };

    try {
      const reg = await app.inject({
        method: "POST",
        url: "/proxy/bindings",
        headers: controlHdr,
        payload: {
          binding_id: "openai_live",
          real_secret: "sk-live-super-secret-998877",
          allowed_host: "api.openai.com",
          allowed_path_prefix: "/v1/",
          allowed_methods: ["POST"],
        },
      });
      expect(reg.statusCode).toBe(200);
      const placeholder = String((reg.json() as Record<string, unknown>)["placeholder"]);
      expect(placeholder.startsWith("meowhc_")).toBe(true);
      expect(reg.body).not.toContain("sk-live-super-secret-998877");

      const fwd = await app.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: tunnelHdr,
        payload: {
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          headers: { Authorization: `Bearer ${placeholder}` },
          body_text: '{"model":"gpt-4o-mini"}',
        },
      });
      expect(fwd.statusCode).toBe(200);
      const data = fwd.json() as Record<string, unknown>;
      expect(data["upstream_forwarded"]).toBe(true);
      expect(data["status_code"]).toBe(200);
      expect(seenAuthHeaders).toEqual(["Bearer sk-live-super-secret-998877"]);
      expect(String(data["response_body"])).not.toContain("sk-live-super-secret-998877");
      expect(JSON.stringify(data["response_headers"])).not.toContain(
        "sk-live-super-secret-998877",
      );
      expect(Number(data["dlp_redactions"])).toBeGreaterThanOrEqual(1);

      const redir = await app.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: tunnelHdr,
        payload: {
          method: "POST",
          url: "https://api.openai.com/v1/redirect",
          headers: { Authorization: `Bearer ${placeholder}` },
        },
      });
      expect(redir.statusCode).toBe(403);
      expect(redir.body).toContain("UPSTREAM_REDIRECT_BLOCKED");
    } finally {
      await app.close();
    }
  });

  it("P9: subprocess CLI bridge scrubs env, streams NDJSON & enforces process-group timeout kill", async () => {
    process.env["OPENAI_API_KEY"] = "sk-host-secret-never-pass";
    process.env["ANTHROPIC_API_KEY"] = "sk-ant-host-secret";

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-cli-bridge-"));
    try {
      expect(() =>
        buildScrubbedCliEnv({
          isolated_home: tmpDir,
          placeholder_env: { OPENAI_API_KEY: "sk-raw-secret" },
        }),
      ).toThrow(/ZERO_SECRET_VIOLATION/);

      const childScript =
        "console.log(JSON.stringify({type:'tool_call',name:'Read',args:{path:'README.md'}}));" +
        "console.log(JSON.stringify({type:'delta',content:'HOME_ISOLATED=' + String(process.env.OPENAI_API_KEY) " +
        "+ '|HOST_ANT=' + String(process.env.ANTHROPIC_API_KEY ?? 'None') " +
        "+ '|PROMPT=' + process.argv[process.argv.length - 1]}));";

      const bridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CLAUDE_CODE,
          executable: process.execPath,
          base_args: ["-e", childScript],
          prompt_flag: null,
          workdir: tmpDir,
          egress_proxy_url: "http://127.0.0.1:8041",
          placeholder_env: { OPENAI_API_KEY: "meowhc_safe_placeholder_only" },
          timeout_seconds: 10.0,
        }),
      );
      const kp = createBridgeAuthKeypair("sess_cli_1");
      const sbx = new NetworkSandboxSession({
        sandbox_id: "sbx_cli_1",
        backend_kind: SandboxBackendKind.OS_NATIVE,
        workspace_dir: tmpDir,
        isolated_home_dir: path.join(tmpDir, "home"),
      }).restricted();

      const handle = await bridge.doStart({
        session_id: "sess_cli_1",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: createManagedHardLocks(),
        restricted_sandbox: sbx,
        host_keypair: kp,
        model_id: "claude-sonnet-4-6",
        trusted_rules_prompt: "Be safe.",
      });
      const frames = await bridge.doPromptTurn(handle, { prompt: "audit_repo" });
      expect(
        frames.some((f) => f.frame_type === "tool_call" && f.payload["tool_name"] === "Read"),
      ).toBe(true);
      const joined = frames
        .filter((f) => f.frame_type === "delta")
        .map((f) => String(f.payload["content"] ?? ""))
        .join("\n");
      expect(joined).toContain("meowhc_safe_placeholder_only");
      expect(joined).toContain("HOST_ANT=None");
      expect(joined).not.toContain("sk-host-secret-never-pass");
      expect(joined).toContain("PROMPT=audit_repo");

      // Timeout kill test
      const hangBridge = new SubprocessCliHarnessBridge(
        createCliLaunchSpec({
          harness_kind: HarnessKind.CODEX,
          executable: process.execPath,
          base_args: ["-e", "setTimeout(() => {}, 30000)"],
          prompt_flag: null,
          timeout_seconds: 0.3,
        }),
      );
      const kp2 = createBridgeAuthKeypair("sess_cli_timeout");
      const h2 = await hangBridge.doStart({
        session_id: "sess_cli_timeout",
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        managed_locks: createManagedHardLocks(),
        restricted_sandbox: sbx,
        host_keypair: kp2,
        model_id: "gpt-5.5",
        trusted_rules_prompt: "",
      });
      const tFrames = await hangBridge.doPromptTurn(h2, { prompt: "hang" });
      expect(
        tFrames.some((f) => f.frame_type === "error" && f.payload["code"] === "CLI_TURN_TIMEOUT"),
      ).toBe(true);

      const factoryBridge = buildCliBridgeForHarness(HarnessKind.GEMINI_CLI, { workdir: tmpDir });
      expect(factoryBridge.spec.executable).toBe("gemini");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
