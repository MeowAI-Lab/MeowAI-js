/**
 * Verified P0/P1/P2 audit regression tests for MeowHub (:8040 Control Plane + :8041 Egress Proxy).
 */

import crypto from "node:crypto";
import type { AddressInfo } from "node:net";
import { issueSignedBearerToken, signApprovalHmacArray } from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { HubSettings, RuntimeProfile } from "../src/config.js";
import { createPrincipalRecord, HarnessKind } from "../src/models.js";
import { CredentialBrokerError, ZeroCredentialBroker } from "../src/proxy/credential-broker.js";
import { EightEncodingStreamRedactor } from "../src/proxy/dlp-redactor.js";
import { createEgressProxyApp, type EgressUpstreamResponse } from "../src/proxy/egress-app.js";
import { MeowHubRuntime } from "../src/runtime.js";

const PROD_TEST_KEYS = {
  hmac_signing_secret: "K9x!mP2qR7vT4wZ8bN5cF1jL6hD3yQ0sA",
  hitl_hmac_secret: "H7p@nR4sV9xB2dK6mQ1tW8zC3fG5jL0yP",
  vault_master_key_hex: "f4a19c8e7b2d50361a94e8c7b3f52019d6e4a8c2f1b73590e2c4a6d8b0f12345",
  admin_bearer_token: "Adm!9xQ2pL7vR4wZ8bN5cF1jM",
  scim_bearer_token: "Scm!8yW3qK6uS5xA9cP2dG4hN",
  webhook_signing_secret: "Whk!6vN4qT9yW2pS7zC1xB5mK",
};

describe("MeowHub P0/P1/P2 Audit Regression Suite", () => {
  const savedEnv: Record<string, string | undefined> = {};
  const trackedKeys = [
    "NODE_ENV",
    "MEOW_ENV",
    "MEOW_ENVIRONMENT",
    "MEOWHUB_ENV",
    "MEOWHUB_ENVIRONMENT",
    "MEOWHUB_PROFILE",
    "MEOWHUB_PROXY_CONTROL_TOKEN",
    "MEOWHUB_METRICS_BEARER_TOKEN",
    "MEOWHUB_UPSTREAM_LLM_KEY",
    "MEOWHUB_APPROVER_PRIVATE_KEY_PEM",
    "MEOWHUB_APPROVER_PUBLIC_KEY_PEM",
    "MEOWHUB_AGENT_PRIVATE_KEY_PEM",
    "MEOWHUB_AGENT_PUBLIC_KEY_PEM",
  ];

  const snapshotEnv = () => {
    for (const k of trackedKeys) {
      savedEnv[k] = process.env[k];
    }
  };

  afterEach(() => {
    for (const k of trackedKeys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
  });

  it("P0-1: :8040 syncs bindings & tunnel tokens to real listening :8041 proxy and revokes on close", async () => {
    snapshotEnv();
    const proxyControlToken = "proxy-dedicated-ctrl-token-99887766";
    const upstreamSeenAuth: string[] = [];

    const proxyApp = createEgressProxyApp({
      control_token: proxyControlToken,
      live_forward: true,
      http_fetcher: async (req): Promise<EgressUpstreamResponse> => {
        upstreamSeenAuth.push(req.headers["Authorization"] ?? req.headers["authorization"] ?? "");
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          text: JSON.stringify({
            ok: true,
            echo_secret: req.headers["Authorization"] ?? "",
          }),
        };
      },
    });

    await proxyApp.listen({ host: "127.0.0.1", port: 0 });
    const proxyPort = (proxyApp.server.address() as AddressInfo).port;

    const settings = new HubSettings({
      egress_proxy_host: "127.0.0.1",
      egress_proxy_port: proxyPort,
    });
    const rt = new MeowHubRuntime(settings, {
      sync_external_proxy: true,
      proxy_control_token: proxyControlToken,
    });
    const ctrlApp = createControlApp(rt);

    try {
      const created = await ctrlApp.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
        payload: { harness_kind: HarnessKind.SCRIPTED },
      });
      expect(created.statusCode).toBe(200);
      const sessionId = String((created.json() as Record<string, unknown>)["run_id"]);
      const rec = rt.requireSession(sessionId);

      // Sandbox env exports JSON REST gateway URL + tunnel token, NOT fake HTTP_PROXY
      expect(rec.sandbox_env["MEOWHUB_EGRESS_PROXY_URL"]).toBe(`http://127.0.0.1:${proxyPort}`);
      expect(rec.sandbox_env["MEOWHUB_TUNNEL_TOKEN"]).toBe(rec.tunnel_token);
      expect(rec.tunnel_token.startsWith("mht_")).toBe(true);
      expect(rec.sandbox_env["HTTP_PROXY"]).toBeUndefined();
      expect(rec.sandbox_env["HTTPS_PROXY"]).toBeUndefined();
      expect(rec.external_proxy_synced).toBe(true);
      expect(proxyApp.broker.active_binding_count).toBe(2);

      // Sandbox calls the REAL listening :8041 over HTTP using its synced tunnel token + placeholder
      const llmPlaceholder = rec.sandbox_env["ANTHROPIC_API_KEY"]!;
      expect(llmPlaceholder.startsWith("meowhc_")).toBe(true);

      const fwdResp = await fetch(`http://127.0.0.1:${proxyPort}/proxy/forward`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-meowhub-tunnel-token": rec.tunnel_token,
        },
        body: JSON.stringify({
          method: "POST",
          url: "https://api.anthropic.com/v1/messages",
          headers: { Authorization: `Bearer ${llmPlaceholder}` },
          body_text: '{"model":"claude-sonnet-4-6"}',
        }),
      });
      expect(fwdResp.status).toBe(200);
      const fwdJson = (await fwdResp.json()) as Record<string, unknown>;
      expect(fwdJson["upstream_forwarded"]).toBe(true);
      expect(upstreamSeenAuth).toEqual([`Bearer meowhub-dev-upstream-llm-${sessionId}`]);
      expect(String(fwdJson["response_body"])).not.toContain(`meowhub-dev-upstream-llm-${sessionId}`);
      expect(Number(fwdJson["dlp_redactions"])).toBeGreaterThanOrEqual(1);

      // Aborting session on :8040 revokes BOTH tunnel token and bindings on :8041
      const abortResp = await ctrlApp.inject({
        method: "POST",
        url: `/v1/sessions/${sessionId}/abort`,
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
      });
      expect(abortResp.statusCode).toBe(200);
      expect(proxyApp.broker.active_binding_count).toBe(0);
      expect(proxyApp.dlp.trackedSecretCount).toBe(0);

      // Old tunnel token is now rejected with 403
      const postAbortFwd = await fetch(`http://127.0.0.1:${proxyPort}/proxy/forward`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-meowhub-tunnel-token": rec.tunnel_token,
        },
        body: JSON.stringify({
          method: "POST",
          url: "https://api.anthropic.com/v1/messages",
          headers: { Authorization: `Bearer ${llmPlaceholder}` },
        }),
      });
      expect(postAbortFwd.status).toBe(403);
    } finally {
      await ctrlApp.close();
      rt.close();
      await rt.flushPendingProxyRevocations();
      await proxyApp.close();
    }
  });

  it("P0-1 fail-closed in PRODUCTION vs fail-soft in LOCAL_ZERO_DOCKER when :8041 is unreachable", async () => {
    snapshotEnv();
    const failingFetch: typeof fetch = async () => {
      throw new TypeError("fetch failed: ECONNREFUSED");
    };

    const devRt = new MeowHubRuntime(new HubSettings(), {
      sync_external_proxy: true,
      proxy_fetch: failingFetch,
    });
    const devSession = await devRt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
    expect(devSession.external_proxy_synced).toBe(false);
    devRt.close();

    const approverKp = crypto.generateKeyPairSync("ed25519");
    const agentKp = crypto.generateKeyPairSync("ed25519");
    const prodSettings = new HubSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_TEST_KEYS,
      pinned_approver_private_key: approverKp.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
      pinned_agent_private_key: agentKp.privateKey
        .export({ type: "pkcs8", format: "pem" })
        .toString(),
    });
    const prodRt = new MeowHubRuntime(prodSettings, {
      sync_external_proxy: true,
      proxy_fetch: failingFetch,
    });
    prodRt.identity.upsertPrincipal(
      createPrincipalRecord({
        principal_id: "usr_lead_eng",
        org_id: "org-default",
        team_id: "platform-team",
        kind: "human",
        capabilities: ["harness.session.create", "harness.session.read", "harness.session.prompt"],
        allowed_harnesses: Object.values(HarnessKind),
      }),
    );
    await expect(
      prodRt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED }),
    ).rejects.toThrow(/EGRESS_PROXY_SYNC_FAILED/);
    expect(prodRt.broker.active_binding_count).toBe(0);
    expect(prodRt.dlp.trackedSecretCount).toBe(0);
    prodRt.close();
  });

  it("P0-7: split JWT/HITL secrets, strict env promotion, /metrics prod guard, /readyz 503 during GLOBAL_KILL, Ed25519 PEMs & eng_lin/dir_chen JIT + SoD", async () => {
    snapshotEnv();

    // 1. Default dev secrets match locked cross-service contract
    const devSettings = new HubSettings();
    expect(devSettings.hmac_signing_secret).toBe("meowhub-dev-hmac-signing-secret-must-be-32bytes");
    expect(devSettings.hitl_hmac_secret).toBe("meowhub-dev-hitl-hmac-secret-must-be-32bytes!");
    expect(devSettings.hmac_signing_secret).not.toBe(devSettings.hitl_hmac_secret);

    // 2. Production forbids reusing hmac_signing_secret as hitl_hmac_secret, and NODE_ENV=production beats MEOW_ENV=dev
    process.env["NODE_ENV"] = "production";
    process.env["MEOW_ENV"] = "dev";
    expect(
      () =>
        new HubSettings({
          ...PROD_TEST_KEYS,
          hitl_hmac_secret: PROD_TEST_KEYS.hmac_signing_secret,
        }),
    ).toThrow(/MUST NOT equal hmac_signing_secret/);

    const prodSettings = new HubSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_TEST_KEYS,
    });
    expect(prodSettings.environment).toBe("production");

    // 3. Configure persistent Ed25519 keys via env
    const approverKp = crypto.generateKeyPairSync("ed25519");
    const agentKp = crypto.generateKeyPairSync("ed25519");
    process.env["MEOWHUB_APPROVER_PRIVATE_KEY_PEM"] = approverKp.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();
    process.env["MEOWHUB_AGENT_PRIVATE_KEY_PEM"] = agentKp.privateKey
      .export({ type: "pkcs8", format: "pem" })
      .toString();

    const prodRt = new MeowHubRuntime(prodSettings, { sync_external_proxy: false });
    const prodApp = createControlApp(prodRt);
    try {
      // Loaded Ed25519 public key matches configured env key
      const loadedApproverPub = prodRt.key_registry.getVerifiedPublicKey(
        "approver-ed25519-k1",
        "human_approver",
      );
      expect(loadedApproverPub?.export({ type: "spki", format: "pem" })).toEqual(
        approverKp.publicKey.export({ type: "spki", format: "pem" }),
      );

      // /metrics is protected in production profile (401 when MEOWHUB_METRICS_BEARER_TOKEN unset)
      delete process.env["MEOWHUB_METRICS_BEARER_TOKEN"];
      const metricsRes = await prodApp.inject({ method: "GET", url: "/metrics" });
      expect(metricsRes.statusCode).toBe(503);

      // K8s probes /healthz and /readyz accept Pod-IP Host header; /readyz returns 503 during GLOBAL_KILL
      expect(
        (
          await prodApp.inject({
            method: "GET",
            url: "/readyz",
            headers: { host: "10.244.9.12:8040" },
          })
        ).statusCode,
      ).toBe(200);

      const ksOn = await prodApp.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${prodSettings.admin_bearer_token}` },
        payload: { level: "global_kill", reason: "incident_test" },
      });
      expect(ksOn.statusCode).toBe(200);

      const readyKilled = await prodApp.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.9.12:8040" },
      });
      expect(readyKilled.statusCode).toBe(503);
      expect((readyKilled.json() as Record<string, unknown>)["ready"]).toBe(false);

      await prodApp.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${prodSettings.admin_bearer_token}` },
        payload: { level: "normal", reason: "recovered" },
      });
      expect((await prodApp.inject({ method: "GET", url: "/readyz" })).statusCode).toBe(200);

      // MeowConsole signed v1.* flow: eng_lin (engineer) creates session -> dir_chen (approver) approves via hitl_hmac_secret
      const engToken = issueSignedBearerToken({
        secret: prodSettings.hmac_signing_secret,
        tenantId: "tenant_default",
        userId: "eng_lin",
        roles: ["engineer"],
        audience: "meowhub",
      });
      const dirToken = issueSignedBearerToken({
        secret: prodSettings.hmac_signing_secret,
        tenantId: "tenant_default",
        userId: "dir_chen",
        roles: ["approver"],
        audience: "meowhub",
      });

      const engCreate = await prodApp.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${engToken}` },
        payload: {
          harness_kind: HarnessKind.SCRIPTED,
          prompt: "发布生产变更 prod release",
        },
      });
      expect(engCreate.statusCode).toBe(200);
      const createBody = engCreate.json() as Record<string, unknown>;
      const sid = String(createBody["run_id"]);
      const initTurn = createBody["initial_turn"] as Record<string, unknown>;
      const ticket = initTurn["pending_approval"] as Record<string, unknown>;
      expect(ticket).toBeTruthy();

      // JIT-provisioned engineer must NOT receive superadmin kill-switch capability
      const engPrincipal = prodRt.identity.getPrincipal("eng_lin");
      expect(engPrincipal?.org_id).toBe("tenant_default");
      expect(engPrincipal?.capabilities).not.toContain("ops.kill_switch.write");

      // Wrong secret (hmac_signing_secret instead of hitl_hmac_secret) MUST be rejected!
      const wrongSecretHmac = signApprovalHmacArray({
        hmacSecret: prodSettings.hmac_signing_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      const badHmacResp = await prodApp.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${dirToken}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: wrongSecretHmac,
        },
      });
      expect(badHmacResp.statusCode).toBe(403);
      expect(badHmacResp.body).toContain("HMAC_SIGNATURE_TAMPERED");

      // Proper hitl_hmac_secret succeeds for dir_chen and returns locked MeowConsole fields
      const validHitlHmac = signApprovalHmacArray({
        hmacSecret: prodSettings.hitl_hmac_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      const okApprove = await prodApp.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${dirToken}` },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: validHitlHmac,
          presented_args: ticket["args"],
        },
      });
      expect(okApprove.statusCode).toBe(200);
      const okJson = okApprove.json() as Record<string, unknown>;
      expect(okJson["status"]).toBe("SETTLED");
      expect(okJson["ticket_id"]).toBe(ticket["ticket_id"]);
      expect(okJson["session_id"]).toBe(sid);
      expect(okJson["executed"]).toBe(true);
      expect(typeof okJson["response_text"]).toBe("string");

      // Approver creating their own session CANNOT self-approve (SoD!)
      const dirCreate = await prodApp.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${dirToken}` },
        payload: { harness_kind: HarnessKind.SCRIPTED, prompt: "prod deploy" },
      });
      expect(dirCreate.statusCode).toBe(200);
      const dirSid = String((dirCreate.json() as Record<string, unknown>)["run_id"]);
      const dirTicket = ((dirCreate.json() as Record<string, unknown>)["initial_turn"] as Record<
        string,
        unknown
      >)["pending_approval"] as Record<string, unknown>;
      const dirSelfHmac = signApprovalHmacArray({
        hmacSecret: prodSettings.hitl_hmac_secret,
        approvalId: String(dirTicket["ticket_id"]),
        toolCallId: String(dirTicket["tool_call_id"]),
        toolName: String(dirTicket["tool_name"]),
        inputDigest: String(dirTicket["input_digest"]),
        planHash: String(dirTicket["plan_hash"]),
      });
      const selfRes = await prodApp.inject({
        method: "POST",
        url: `/v1/sessions/${dirSid}/approve`,
        headers: { authorization: `Bearer ${dirToken}` },
        payload: {
          ticket_id: String(dirTicket["ticket_id"]),
          decision: "approved",
          hmac_signature: dirSelfHmac,
        },
      });
      expect(selfRes.statusCode).toBe(403);
      expect(selfRes.body).toContain("SELF_APPROVAL_FORBIDDEN");

      // SCIM offboarding eng_lin blocks resurrection via signed Bearer JIT!
      const offboardRes = await prodApp.inject({
        method: "POST",
        url: "/v1/scim/users/eng_lin/offboard",
        headers: { authorization: `Bearer ${prodSettings.scim_bearer_token}` },
      });
      expect(offboardRes.statusCode).toBe(200);
      const zombieCreate = await prodApp.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${engToken}` },
        payload: { harness_kind: HarnessKind.SCRIPTED },
      });
      expect(zombieCreate.statusCode).toBe(401);
      expect(zombieCreate.body).toContain("PRINCIPAL_DISABLED_TOMBSTONE");
    } finally {
      await prodApp.close();
      prodRt.close();
    }
  });

  it("P1-13 & P2-18: AWS SigV4 rejects body substitution, signs x-amz-content-sha256 + sorted x-amz-*, and DLP reclaims secrets on close", async () => {
    snapshotEnv();
    const broker = new ZeroCredentialBroker();

    // 1. AWS SigV4 binding MUST reject allow_body_substitution: true
    expect(() =>
      broker.registerBinding({
        binding_id: "aws_bad",
        real_secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        allowed_host: "s3.cn-shanghai.amazonaws.com",
        allowed_path_prefix: "/bucket/",
        allow_body_substitution: true,
        aws_region: "cn-shanghai",
        aws_service: "s3",
        aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
      }),
    ).toThrow(CredentialBrokerError);

    // 2. AWS SigV4 signs host, x-amz-content-sha256, x-amz-date, AND sorted caller x-amz-* headers
    const secretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const awsBinding = broker.registerBinding({
      binding_id: "aws_s3",
      real_secret: secretKey,
      allowed_host: "s3.cn-shanghai.amazonaws.com",
      allowed_path_prefix: "/bucket/",
      aws_region: "cn-shanghai",
      aws_service: "s3",
      aws_access_key_id: "AKIAIOSFODNN7EXAMPLE",
    });
    const body = Buffer.from("hello-sigv4-payload", "utf8");
    const out = broker.transformOutboundRequest({
      method: "PUT",
      host: "s3.cn-shanghai.amazonaws.com",
      path: "/bucket/object.txt",
      port: 443,
      headers: {
        Authorization: `Bearer ${awsBinding.placeholder}`,
        "X-Amz-Security-Token": "session-tok-123",
        "X-Amz-Acl": "private",
      },
      body,
    });
    expect(out.sigv4_resigned).toBe(true);
    const authHdr = out.headers["Authorization"] ?? "";
    expect(authHdr).toContain(
      "SignedHeaders=host;x-amz-acl;x-amz-content-sha256;x-amz-date;x-amz-security-token",
    );

    // Cryptographically verify the generated AWS SigV4 signature matches AWS specification!
    const amzDate = out.headers["x-amz-date"]!;
    const payloadHash = out.headers["x-amz-content-sha256"]!;
    expect(payloadHash).toBe(crypto.createHash("sha256").update(body).digest("hex"));
    const dateStamp = amzDate.slice(0, 8);
    const canonicalHeaders =
      `host:s3.cn-shanghai.amazonaws.com\n` +
      `x-amz-acl:private\n` +
      `x-amz-content-sha256:${payloadHash}\n` +
      `x-amz-date:${amzDate}\n` +
      `x-amz-security-token:session-tok-123\n`;
    const signedHeaders = "host;x-amz-acl;x-amz-content-sha256;x-amz-date;x-amz-security-token";
    const canonicalRequest = `PUT\n/bucket/object.txt\n\n${canonicalHeaders}\n${signedHeaders}\n${payloadHash}`;
    const scope = `${dateStamp}/cn-shanghai/s3/aws4_request`;
    const stringToSign =
      `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n` +
      crypto.createHash("sha256").update(canonicalRequest, "utf8").digest("hex");
    const hmac = (k: Buffer | string, d: string) =>
      crypto.createHmac("sha256", k).update(d, "utf8").digest();
    const kSigning = hmac(
      hmac(hmac(hmac(Buffer.from(`AWS4${secretKey}`, "utf8"), dateStamp), "cn-shanghai"), "s3"),
      "aws4_request",
    );
    const expectedSig = crypto
      .createHmac("sha256", kSigning)
      .update(stringToSign, "utf8")
      .digest("hex");
    expect(authHdr).toContain(`Signature=${expectedSig}`);

    // 3. DLP ref-counted secret cleanup on closeSession() prevents unbounded memory growth
    const dlp = new EightEncodingStreamRedactor();
    dlp.registerSecret("secret-alpha-123456");
    dlp.registerSecret("secret-alpha-123456"); // shared by 2 sessions
    expect(dlp.trackedSecretCount).toBe(1);
    dlp.unregisterSecret("secret-alpha-123456"); // 1 session closes
    expect(dlp.trackedSecretCount).toBe(1);
    expect(dlp.redactText("leak secret-alpha-123456")[1]).toBe(1);
    dlp.unregisterSecret("secret-alpha-123456"); // last session closes
    expect(dlp.trackedSecretCount).toBe(0);
    expect(dlp.redactText("leak secret-alpha-123456")[1]).toBe(0);

    // Runtime-level verification: closing sessions reclaims all per-session secrets in rt.dlp
    process.env["MEOWHUB_UPSTREAM_LLM_KEY"] = "shared-upstream-llm-key-999999";
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const s1 = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
    const s2 = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
    expect(rt.dlp.trackedSecretCount).toBe(3); // 2 unique gh secrets + 1 shared llm secret
    rt.closeSession(s1.session_id);
    expect(rt.dlp.trackedSecretCount).toBe(2); // s2's gh secret + shared llm secret still guarded
    expect(rt.dlp.redactText("shared-upstream-llm-key-999999")[1]).toBe(1);
    rt.closeSession(s2.session_id);
    expect(rt.dlp.trackedSecretCount).toBe(0);
  });
});
