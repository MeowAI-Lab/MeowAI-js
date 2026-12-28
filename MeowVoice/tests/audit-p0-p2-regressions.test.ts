/**
 * Verified P0/P1/P2 audit regression tests for MeowVoice (:8030).
 */

import crypto from "node:crypto";
import { issueHmacUiChallenge, verifySignedBearerToken } from "@meowai/core";
import { afterEach, describe, expect, it, vi } from "vitest";

import { createApp } from "../src/api/app.js";
import { main as cliMain } from "../src/cli.js";
import { RuntimeProfile, VoiceSettings } from "../src/config.js";
import { SixSiblingClientHub } from "../src/integrations/siblings.js";
import { AudioCodec, AudioFormat, KillSwitchLevel } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import {
  type AsyncRedisClientLike,
  RedisVoiceSessionStore,
} from "../src/transport/realtime-bridges.js";
import { verifyTwilioSignature } from "../src/transport/telephony.js";
import { WsConnectionGovernor } from "../src/transport/ws-gateway.js";

const PROD_VOICE_SECRETS = {
  hmac_secret: "K9$mP2vQ8xR4nT7wL3jF6bY1cZ5hN0qD",
  hitl_hmac_secret: "L8$nQ3wR9yS5pU2xM4kG7cZ1dA6jB0eF",
  auth_bearer_token: "A7#xL9mQ2vR4nT8wP3jF6bY1cZ",
  admin_bearer_token: "B8$yM1nR3wS5pU9xQ4kG7cZ2dA",
  twilio_auth_token: "T4@pW9mK2xR7vN3qL",
  plivo_auth_token: "P5#qX8nL3yS6wM4rK",
};

function createInMemoryRedisClient(): AsyncRedisClientLike {
  const store = new Map<string, string>();
  return {
    async set(key: string, value: string): Promise<string> {
      store.set(key, value);
      return "OK";
    },
    async get(key: string): Promise<string | null> {
      return store.get(key) ?? null;
    },
    async del(key: string): Promise<number> {
      return store.delete(key) ? 1 : 0;
    },
    async quit(): Promise<string> {
      return "OK";
    },
  };
}

describe("MeowVoice P0/P1/P2 Audit Regression Suite", () => {
  const trackedKeys = [
    "NODE_ENV",
    "MEOW_ENV",
    "MEOW_ENVIRONMENT",
    "MEOW_HMAC_SECRET",
    "MEOWVOICE_ENV",
    "MEOWVOICE_ENVIRONMENT",
    "MEOWVOICE_PROFILE",
    "MEOWVOICE_BEARER_TOKEN",
    "MEOWVOICE_AUTH_BEARER_TOKEN",
    "MEOWVOICE_HITL_HMAC_SECRET",
    "MEOWVOICE_METRICS_BEARER_TOKEN",
    "MEOWVOICE_REQUIRE_ALL_SIBLINGS",
    "MEOWFLOW_HMAC_SECRET",
    "MEOWFLOW_BEARER_TOKEN",
    "MEOWFLOW_DEV_TOKEN",
    "MEOWWIKI_JWT_SECRET",
    "MEOWRAG_JWT_SECRET",
    "MEOWGATE_HMAC_SECRET",
  ];
  const savedEnv: Record<string, string | undefined> = {};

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

  it("P0-2: aligned dev secrets, MEOWVOICE_BEARER_TOKEN alias, kill-switch allows reject & failed SOP keeps ticket indeterminate/retryable", async () => {
    snapshotEnv();
    delete process.env["MEOWVOICE_AUTH_BEARER_TOKEN"];
    delete process.env["MEOWVOICE_HITL_HMAC_SECRET"];
    process.env["MEOWVOICE_BEARER_TOKEN"] = "alias-bearer-token-value";

    const settings = new VoiceSettings();
    expect(settings.hitl_hmac_secret).toBe("meowvoice-dev-hitl-hmac-secret-32bytes!!");
    expect(settings.auth_bearer_token).toBe("alias-bearer-token-value");

    // Configure runtime with a real live MeowFlow fetch that fails first (503) and succeeds on retry (200)
    let flowAttempts = 0;
    const rt = new MeowVoiceRuntime(settings, { allow_live_siblings: false });
    const liveHub = new SixSiblingClientHub(settings, {
      allow_live_http: true,
      fetch_impl: async (input) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (url.includes("/v1/runs")) {
          flowAttempts += 1;
          if (flowAttempts === 1) {
            return new Response(JSON.stringify({ detail: "temporary_503" }), { status: 503 });
          }
          return new Response(
            JSON.stringify({ run_id: "mf_123", summary: "MeowFlow SOP succeeded on retry." }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    (rt as unknown as { siblings: SixSiblingClientHub }).siblings = liveHub;
    const app = createApp(rt);

    try {
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${settings.auth_bearer_token}` },
        payload: { prompt: "请执行高危发运审批" },
      });
      expect(created.statusCode).toBe(200);
      const body = created.json() as Record<string, unknown>;
      const sid = String(body["run_id"]);
      const initTurn = body["initial_turn"] as Record<string, unknown>;
      const pending = initTurn["pending_approval"] as Record<string, unknown>;
      expect(pending["ticket_id"]).toBeTruthy();
      expect(pending["tool_name"]).toBe("submit_l2_action");
      expect(pending["args"]).toBeTruthy();
      expect(pending["action_digest"]).toBeTruthy();
      expect("hmac_challenge" in pending).toBe(false);

      // SSE event also includes ticket_id/tool_name/args/action_digest and NEVER hmac_challenge
      const sseResp = await app.inject({
        method: "GET",
        url: `/v1/sessions/${sid}/stream?once=true`,
        headers: { authorization: `Bearer ${settings.auth_bearer_token}` },
      });
      expect(sseResp.statusCode).toBe(200);
      expect(sseResp.body).toContain("event: approval_required");
      expect(sseResp.body).toContain(String(pending["action_digest"]));
      expect(sseResp.body).not.toContain("hmac_challenge");

      const makeChallenge = () =>
        issueHmacUiChallenge(
          {
            ticketId: String(pending["ticket_id"]),
            tenantId: String(pending["tenant_id"]),
            actionDigest: String(pending["action_digest"]),
            expectedVersion: Number(pending["expected_version"]),
            policyVersion: String(pending["policy_version"]),
            expiresAt: String(pending["expires_at"]),
          },
          settings.hitl_hmac_secret,
        );

      // 1st attempt: MeowFlow returns 503 -> ticket MUST NOT be permanently committed as "approved"!
      const failApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
        payload: {
          ticket_id: String(pending["ticket_id"]),
          decision: "approved",
          hmac_challenge: makeChallenge(),
        },
      });
      expect(failApprove.statusCode).toBe(502);
      const failJson = failApprove.json() as Record<string, unknown>;
      expect(failJson["status"]).toBe("indeterminate");
      expect(failJson["executed"]).toBe(false);
      expect(rt.approval_bridge.getTicket(String(pending["ticket_id"]))?.status).toBe(
        "indeterminate",
      );

      // 2nd attempt (retry after MeowFlow recovers): succeeds cleanly and commits "approved"!
      const retryApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
        payload: {
          ticket_id: String(pending["ticket_id"]),
          decision: "approved",
          hmac_challenge: makeChallenge(),
        },
      });
      expect(retryApprove.statusCode).toBe(200);
      const okJson = retryApprove.json() as Record<string, unknown>;
      expect(okJson["status"]).toBe("approved");
      expect(okJson["ticket_id"]).toBe(pending["ticket_id"]);
      expect(okJson["session_id"]).toBe(sid);
      expect(okJson["executed"]).toBe(true);
      expect(okJson["response_text"]).toBe("MeowFlow SOP succeeded on retry.");
      expect((okJson["sop_result"] as Record<string, unknown>)["run_id"]).toBe("mf_123");
      expect(rt.approval_bridge.getTicket(String(pending["ticket_id"]))?.status).toBe("approved");

      // Trigger a second ticket and verify "rejected" is STILL allowed during Kill Switch!
      const turn2 = await rt.processUserTurn(sid, {
        utterance: "再次请求高危发运审批",
        use_scripted: true,
        front_brain_delegated: true,
      });
      const pending2 = turn2["pending_approval"] as Record<string, unknown>;
      rt.kill_switch.setLevel(KillSwitchLevel.GLOBAL_KILL, "emergency");

      const challenge2 = issueHmacUiChallenge(
        {
          ticketId: String(pending2["ticket_id"]),
          tenantId: String(pending2["tenant_id"]),
          actionDigest: String(pending2["action_digest"]),
          expectedVersion: Number(pending2["expected_version"]),
          policyVersion: String(pending2["policy_version"]),
          expiresAt: String(pending2["expires_at"]),
        },
        settings.hitl_hmac_secret,
      );
      const rejDuringKill = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
        payload: {
          ticket_id: String(pending2["ticket_id"]),
          decision: "rejected",
          hmac_challenge: challenge2,
        },
      });
      expect(rejDuringKill.statusCode).toBe(200);
      const rejJson = rejDuringKill.json() as Record<string, unknown>;
      expect(rejJson["status"]).toBe("rejected");
      expect(rejJson["executed"]).toBe(false);
    } finally {
      await app.close();
    }
  });

  it("P0-3: executeMeowflowSop sends strict {query, session_id} + signed v1.* Bearer token, and standalone prod container boots cleanly", async () => {
    snapshotEnv();
    delete process.env["MEOWWIKI_JWT_SECRET"];
    delete process.env["MEOWRAG_JWT_SECRET"];
    delete process.env["MEOWGATE_HMAC_SECRET"];
    delete process.env["MEOWFLOW_BEARER_TOKEN"];
    delete process.env["MEOWFLOW_DEV_TOKEN"];
    delete process.env["MEOWFLOW_HMAC_SECRET"];
    delete process.env["MEOW_HMAC_SECRET"];
    delete process.env["MEOWVOICE_REQUIRE_ALL_SIBLINGS"];

    const prodSettings = new VoiceSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_VOICE_SECRETS,
    });
    // Standalone production runtime boots cleanly without all 4 optional siblings!
    const standaloneRt = new MeowVoiceRuntime(prodSettings, { use_worker_thread: false });
    expect(standaloneRt.settings.environment).toBe("production");
    await standaloneRt.close();

    // When MEOWVOICE_REQUIRE_ALL_SIBLINGS=true, startup fails fast on missing sibling secrets
    process.env["MEOWVOICE_REQUIRE_ALL_SIBLINGS"] = "true";
    expect(() => new SixSiblingClientHub(prodSettings)).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
    delete process.env["MEOWVOICE_REQUIRE_ALL_SIBLINGS"];

    // Configure MEOWFLOW_HMAC_SECRET and verify wire payload + signed v1.* token!
    const flowHmac = "M7@pR9xK3vT5nW2qL8jF4bY6cZ1hN0dE";
    process.env["MEOWFLOW_HMAC_SECRET"] = flowHmac;

    let capturedBody: Record<string, unknown> | null = null;
    let capturedAuth = "";
    const hub = new SixSiblingClientHub(prodSettings, {
      fetch_impl: async (_input, init) => {
        capturedBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        capturedAuth = ((init?.headers ?? {}) as Record<string, string>)["authorization"] ?? "";
        return new Response(JSON.stringify({ run_id: "mf_strict_ok", summary: "ok" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    const res = await hub.executeMeowflowSop({
      session_id: "vs_strict_1",
      tenant_id: "tenant_alpha",
      action: "submit_l2_action",
      args: { item: "pump" },
      approved: true,
    });
    expect(res.ok).toBe(true);
    // Strict MeowFlow schema: ONLY query + session_id (NO extra tenant_id in body!)
    expect(Object.keys(capturedBody ?? {}).sort()).toEqual(["query", "session_id"]);
    expect("tenant_id" in (capturedBody ?? {})).toBe(false);

    // Authorization header is a valid v1.* signed Bearer token with aud = https://meowflow.local/mcp
    expect(capturedAuth.startsWith("Bearer v1.")).toBe(true);
    const claims = verifySignedBearerToken(capturedAuth, {
      secret: flowHmac,
      expectedAudience: "https://meowflow.local/mcp",
    });
    expect(claims.tenant_id).toBe("tenant_alpha");
    expect(claims.roles).toContain("engineer");
  });

  it("P1-8, P1-9, P1-10, P1-15, P2-18: media_worker wired in runtime, Twilio >5min calls survive, global Host guard + /readyz 503 + /metrics prod guard, Redis hydration, IPv6 Twilio & strict CLI", async () => {
    snapshotEnv();

    // 1. Real ESM worker_threads wired into runtime audio ingestion
    const workerRt = new MeowVoiceRuntime(new VoiceSettings(), { use_worker_thread: true });
    try {
      const s = await workerRt.createSession({
        direction: "inbound",
        audio_format: new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 }),
      });
      const ulawFrame = Buffer.alloc(160, 0x7f);
      const ingested = await workerRt.ingestAudioFrame(s.session_id, ulawFrame, {
        src_format: new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 }),
        dst_format: new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 8000 }),
      });
      expect(ingested.data.byteLength).toBe(320); // 160 u-law bytes -> 160 PCM16 samples = 320 bytes
      expect(workerRt.media_worker.stats["worker_spawn_count"]).toBeGreaterThanOrEqual(1);
    } finally {
      await workerRt.close();
    }

    // 2. Twilio >5min call survival: checkLiveSession keeps live carrier stream alive past 300s,
    //    while STILL disconnecting on revocation, session close, or 1h hard cap!
    const gov = new WsConnectionGovernor({
      expected_bearer_token: "master-tok",
      stream_token_secret: "stream-secret-32bytes-minimum-test!!",
      reauth_interval_seconds: 60,
      hard_session_max_seconds: 3600,
    });
    const issuedAt = 1_700_000_000;
    const carrierTok = gov.issueEphemeralStreamToken({
      session_id: "vs_longcall",
      ttl_seconds: 300,
      now_ts: issuedAt,
    });
    const st = gov.beginHandshake("10.0.0.1", 0);
    // Authenticate right away (t=0) while token is valid
    const origNow = Date.now;
    Date.now = () => issuedAt * 1000;
    try {
      gov.authenticate(st, carrierTok, { now_mono: 0, session_id: "vs_longcall" });
    } finally {
      Date.now = origNow;
    }
    // At t=400s (>5min TTL), live carrier stream STILL survives reauth while active!
    expect(() =>
      gov.checkLiveSession(st, carrierTok, {
        now_mono: 400,
        now_ts: issuedAt + 400,
        session_id: "vs_longcall",
        allow_live_carrier_stream: true,
        is_session_active: () => true,
      }),
    ).not.toThrow();
    // If session closes or Kill Switch fires, checkLiveSession immediately rejects with code WS_SESSION_INACTIVE_OR_KILLED!
    let inactiveErr: unknown = null;
    try {
      gov.checkLiveSession(st, carrierTok, {
        now_mono: 410,
        now_ts: issuedAt + 410,
        session_id: "vs_longcall",
        allow_live_carrier_stream: true,
        is_session_active: () => false,
      });
    } catch (e) {
      inactiveErr = e;
    }
    expect(inactiveErr).toMatchObject({
      code: "WS_SESSION_INACTIVE_OR_KILLED",
      ws_close_code: 4401,
    });
    // If token is explicitly revoked, reauth rejects with 4401 WS_REAUTH_FAILED!
    gov.revokeToken(carrierTok);
    let revokedErr: unknown = null;
    try {
      gov.checkLiveSession(st, carrierTok, {
        now_mono: 500,
        now_ts: issuedAt + 500,
        session_id: "vs_longcall",
        allow_live_carrier_stream: true,
        is_session_active: () => true,
      });
    } catch (e) {
      revokedErr = e;
    }
    expect(revokedErr).toMatchObject({
      code: "WS_REAUTH_FAILED",
      ws_close_code: 4401,
    });
    // Hard 1-hour session cap STILL terminates even an active carrier call with 4408!
    let capErr: unknown = null;
    try {
      gov.checkLiveSession(st, carrierTok, {
        now_mono: 3600,
        now_ts: issuedAt + 3600,
        session_id: "vs_longcall",
        allow_live_carrier_stream: true,
        is_session_active: () => true,
      });
    } catch (e) {
      capErr = e;
    }
    expect(capErr).toMatchObject({
      code: "WS_HARD_SESSION_CAP_REACHED",
      ws_close_code: 4408,
    });

    // 3. Production env promotion (NODE_ENV=production beats MEOW_ENV=dev), /metrics 401, global Host guard, K8s probes & /readyz 503
    process.env["NODE_ENV"] = "production";
    process.env["MEOW_ENV"] = "dev";
    delete process.env["MEOWVOICE_METRICS_BEARER_TOKEN"];
    const prodSettings = new VoiceSettings({
      profile: RuntimeProfile.PRODUCTION,
      ...PROD_VOICE_SECRETS,
    });
    expect(prodSettings.environment).toBe("production");
    const prodRt = new MeowVoiceRuntime(prodSettings, { use_worker_thread: false });
    const prodApp = createApp(prodRt);
    try {
      // /metrics protected in prod (returns 503 when MEOW_METRICS_BEARER_TOKEN is unset)
      expect((await prodApp.inject({ method: "GET", url: "/metrics" })).statusCode).toBe(503);

      // Untrusted Host blocked globally with 403 on API routes
      expect(
        (
          await prodApp.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: {
              host: "evil.attacker.tld:8030",
              authorization: `Bearer ${prodSettings.auth_bearer_token}`,
            },
          })
        ).statusCode,
      ).toBe(403);

      // K8s kubelet Pod-IP probes exempt from Host guard on /healthz and /readyz
      expect(
        (
          await prodApp.inject({
            method: "GET",
            url: "/healthz",
            headers: { host: "10.244.0.15:8030" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await prodApp.inject({
            method: "GET",
            url: "/readyz",
            headers: { host: "10.244.0.15:8030" },
          })
        ).statusCode,
      ).toBe(200);

      // /readyz returns 503 during GLOBAL_KILL
      prodRt.kill_switch.setLevel(KillSwitchLevel.GLOBAL_KILL, "drill");
      const ready503 = await prodApp.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.0.15:8030" },
      });
      expect(ready503.statusCode).toBe(503);
      expect((ready503.json() as Record<string, unknown>)["ready"]).toBe(false);
    } finally {
      await prodApp.close();
    }

    // 4. Cross-replica RedisVoiceSessionStore.loadSession() hydration
    delete process.env["NODE_ENV"];
    delete process.env["MEOW_ENV"];
    const sharedRedis = createInMemoryRedisClient();
    const storeA = new RedisVoiceSessionStore(sharedRedis);
    const storeB = new RedisVoiceSessionStore(sharedRedis);
    const devSettings = new VoiceSettings();
    const replicaA = new MeowVoiceRuntime(devSettings, { redis_session_store: storeA });
    const replicaB = new MeowVoiceRuntime(devSettings, { redis_session_store: storeB });
    const appB = createApp(replicaB);
    try {
      const sessA = await replicaA.createSession({ tenant_id: "tenant_redis_x" });
      await replicaA.processUserTurn(sessA.session_id, {
        utterance: "Replica A turn",
        use_scripted: true,
      });
      // Replica B does NOT have sessA in memory yet, but resolves & hydrates it from Redis!
      expect(() => replicaB.getSession(sessA.session_id)).toThrow();
      const turnOnB = await appB.inject({
        method: "POST",
        url: `/v1/sessions/${sessA.session_id}/turn`,
        headers: {
          authorization: `Bearer ${devSettings.auth_bearer_token}`,
          "x-tenant-id": "tenant_redis_x",
        },
        payload: { utterance: "Replica B takeover turn", use_scripted: true },
      });
      expect(turnOnB.statusCode).toBe(200);
      expect(Number((turnOnB.json() as Record<string, unknown>)["revision"])).toBe(2);
    } finally {
      await appB.close();
      await replicaA.close();
    }

    // 5. IPv6 Twilio urlPortVariants does NOT corrupt https://[::1]/...
    const twilioToken = "twilio-ipv6-test-token";
    const ipv6UrlNoPort = "https://[::1]/v1/telephony/twilio/webhook";
    const ipv6UrlWithPort = "https://[::1]:443/v1/telephony/twilio/webhook";
    const sigWith443 = crypto
      .createHmac("sha1", Buffer.from(twilioToken, "utf8"))
      .update(`${ipv6UrlWithPort}CallSidCA123`, "utf8")
      .digest("base64");
    expect(
      verifyTwilioSignature({
        auth_token: twilioToken,
        url: ipv6UrlNoPort,
        params: { CallSid: "CA123" },
        signature_header: sigWith443,
      }),
    ).toBe(true);
    const sigNoPort = crypto
      .createHmac("sha1", Buffer.from(twilioToken, "utf8"))
      .update(`${ipv6UrlNoPort}CallSidCA123`, "utf8")
      .digest("base64");
    expect(
      verifyTwilioSignature({
        auth_token: twilioToken,
        url: ipv6UrlWithPort,
        params: { CallSid: "CA123" },
        signature_header: sigNoPort,
      }),
    ).toBe(true);

    // 6. Strict CLI rejects unknown flags cleanly with exit code 1
    const stderrSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      expect(await cliMain(["info", "--bogus-unknown-flag"])).toBe(1);
    } finally {
      stderrSpy.mockRestore();
    }
  });
});
