/**
 * Wave R2 Hardening Regression Suite covering P0-7 through P0-12, P1 & P2 fixes in MeowVoice.
 */

import crypto from "node:crypto";
import net from "node:net";
import { issueHmacUiChallenge, issueSignedBearerToken } from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";
import WebSocket, { WebSocketServer } from "ws";

import { createApp } from "../src/api/app.js";
import { signMcpWriteApproval } from "../src/api/mcp-server.js";
import { EngineMode, RuntimeProfile, VoiceSettings } from "../src/config.js";
import { ExternalDstStore } from "../src/context/dst-store.js";
import { VoiceDomainConfig } from "../src/domain-config.js";
import { CryptoApprovalBridge } from "../src/governance/hitl-voice.js";
import { VoiceSlaGovernor } from "../src/governance/kill-switch.js";
import { stripReasoningTagsStrict } from "../src/governance/security.js";
import { ConcurrentToolSlotPool } from "../src/governance/tool-slots.js";
import { SixSiblingClientHub } from "../src/integrations/siblings.js";
import { IsolatedMediaWorker } from "../src/media-worker/worker.js";
import {
  AudioCodec,
  AudioFormat,
  KillSwitchLevel,
  RiskTier,
  ToolPriority,
} from "../src/models.js";
import { VoiceTelemetryCollector } from "../src/observability/telemetry.js";
import { PlaybackTracker } from "../src/playback/tracker.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import {
  type AsyncRedisClientLike,
  OpenAIRealtimeWebSocketBridge,
  RedisVoiceSessionStore,
  WebRtcPeerBridge,
} from "../src/transport/realtime-bridges.js";
import {
  buildTwimlStreamResponse,
  ReplayProtectedTelnyxVerifier,
  TelephonySecurityError,
  validateHostHeader,
} from "../src/transport/telephony.js";
import { WsConnectionGovernor } from "../src/transport/ws-gateway.js";

function openWs(url: string, headers: Record<string, string> = {}): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}

function nextWsJson(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once("message", (data) => {
      resolve(JSON.parse(data.toString()) as Record<string, unknown>);
    });
    ws.once("close", (code, reason) => {
      reject(new Error(`WS_CLOSED:${code}:${reason.toString()}`));
    });
  });
}

function waitWsClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1000, reason: "" });
      return;
    }
    ws.once("close", (code, reason) => resolve({ code, reason: reason.toString() }));
  });
}

describe("Wave R2 Hardening — P0 Security, P1 Reliability/Leaks & P2 Native Idioms", () => {
  const savedSiblingEnv: Record<string, string | undefined> = {
    MEOWWIKI_JWT_SECRET: process.env["MEOWWIKI_JWT_SECRET"],
    MEOWRAG_JWT_SECRET: process.env["MEOWRAG_JWT_SECRET"],
    MEOWGATE_HMAC_SECRET: process.env["MEOWGATE_HMAC_SECRET"],
    MEOWFLOW_BEARER_TOKEN: process.env["MEOWFLOW_BEARER_TOKEN"],
    MEOWFLOW_DEV_TOKEN: process.env["MEOWFLOW_DEV_TOKEN"],
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedSiblingEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it("P0-7: enforces Bearer auth, signed v1.* tenant isolation, no hmac_challenge emission, approver RBAC, cross-session & kill-switch guards, and PCI redaction", async () => {
    const hmacSecret = "V9$kQ2mR7xP4nL8wB3jF6cZ1yH5tN0sD";
    const hitlSecret = "H7#mW3pK9vR2nT6xL4jG8cY1bZ5qN0fE";
    const settings = new VoiceSettings({
      hmac_secret: hmacSecret,
      hitl_hmac_secret: hitlSecret,
      auth_bearer_token: "voice-svc-token-r2",
      admin_bearer_token: "voice-adm-token-r2",
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);

    try {
      // Unused app.mcpServer must be removed; runtime decorated cleanly
      expect("mcpServer" in app).toBe(false);
      expect(app.runtime).toBe(rt);

      // 1. All control-plane routes reject anonymous requests with 401
      const anonEndpoints: Array<{ method: "GET" | "POST"; url: string; payload?: object }> = [
        { method: "POST", url: "/v1/sessions", payload: { direction: "webrtc" } },
        { method: "GET", url: "/v1/sessions" },
        { method: "GET", url: "/v1/sessions/vs_missing/stream?once=true" },
        { method: "POST", url: "/v1/sessions/vs_missing/turn", payload: { utterance: "hi" } },
        { method: "POST", url: "/v1/sessions/vs_missing/steer", payload: { action: "mute" } },
        {
          method: "POST",
          url: "/v1/sessions/vs_missing/approve",
          payload: { ticket_id: "apr_1", decision: "approved", hmac_challenge: "a.b" },
        },
        { method: "POST", url: "/v1/sessions/vs_missing/abort" },
        { method: "POST", url: "/v1/voice/webrtc/offer", payload: { session_id: "vs_1", sdp: "v=0" } },
        { method: "POST", url: "/v1/eval/run", payload: { runs_per_case: 1 } },
      ];
      for (const ep of anonEndpoints) {
        const res = await app.inject(ep);
        expect(res.statusCode, `${ep.method} ${ep.url} must require Bearer auth`).toBe(401);
      }

      // 2. Signed v1.* Bearer tokens enforce tenant ownership
      const tokenTenantA = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant-alpha",
        userId: "user-a",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const tokenTenantB = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant-beta",
        userId: "user-b",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const approverTenantA = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant-alpha",
        userId: "sup-a",
        roles: ["approver"],
        audience: "meowvoice",
      });
      const approverTenantB = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant-beta",
        userId: "sup-b",
        roles: ["approver"],
        audience: "meowvoice",
      });
      const wrongAudToken = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant-alpha",
        userId: "user-a",
        roles: ["engineer"],
        audience: "meowgate",
      });

      // Wrong audience rejected with 403
      const badAudRes = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${wrongAudToken}` },
      });
      expect(badAudRes.statusCode).toBe(403);

      // Tenant A cannot create session under Tenant B
      const crossCreate = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${tokenTenantA}` },
        payload: { tenant_id: "tenant-beta", direction: "webrtc" },
      });
      expect(crossCreate.statusCode).toBe(403);

      // Tenant A creates session with PCI + PII + L2 approval trigger
      const createA = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${tokenTenantA}` },
        payload: {
          direction: "webrtc",
          prompt: "我的银行卡 6222021234567890123 和手机 13812345678 验证码 8429，请提交高危审批工单",
        },
      });
      expect(createA.statusCode).toBe(200);
      const bodyA = createA.json() as Record<string, unknown>;
      const sidA = String(bodyA["run_id"]);
      const sessionA = bodyA["session"] as Record<string, unknown>;
      expect(sessionA["tenant_id"]).toBe("tenant-alpha");
      // Single revision bump verified (turn revision === session revision === 1)
      const turnA = bodyA["initial_turn"] as Record<string, unknown>;
      expect(turnA["revision"]).toBe(1);
      expect(sessionA["revision"]).toBe(1);

      const pendingA = turnA["pending_approval"] as Record<string, unknown>;
      expect(pendingA).toBeTruthy();
      expect("hmac_challenge" in pendingA).toBe(false);
      // PCI & PII MUST be redacted inside args.utterance!
      const ticketArgs = pendingA["args"] as Record<string, unknown>;
      const argUtterance = String(ticketArgs["utterance"] ?? "");
      expect(argUtterance).not.toContain("6222021234567890123");
      expect(argUtterance).not.toContain("13812345678");
      expect(argUtterance).not.toContain("8429");
      expect(argUtterance).toContain("[REDACTED_BANK_CARD]");
      expect(argUtterance).toContain("[REDACTED_PHONE]");

      // SSE stream must NEVER contain hmac_challenge
      const sseA = await app.inject({
        method: "GET",
        url: `/v1/sessions/${sidA}/stream?once=true`,
        headers: { authorization: `Bearer ${tokenTenantA}` },
      });
      expect(sseA.statusCode).toBe(200);
      expect(sseA.body).toContain("event: approval_required");
      expect(sseA.body).not.toContain("hmac_challenge");

      // Tenant B creates its own session
      const createB = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${tokenTenantB}` },
        payload: { direction: "webrtc" },
      });
      expect(createB.statusCode).toBe(200);
      const sidB = String((createB.json() as Record<string, unknown>)["run_id"]);

      // Tenant B list only sees Tenant B
      const listB = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${tokenTenantB}` },
      });
      const sessionsB = (listB.json() as { sessions: Array<{ session_id: string }> }).sessions;
      expect(sessionsB.map((s) => s.session_id)).toEqual([sidB]);

      // Tenant B cannot access Tenant A's stream, turn, steer, webrtc offer, or abort
      for (const req of [
        { method: "GET" as const, url: `/v1/sessions/${sidA}/stream?once=true` },
        { method: "POST" as const, url: `/v1/sessions/${sidA}/turn`, payload: { utterance: "steal" } },
        { method: "POST" as const, url: `/v1/sessions/${sidA}/steer`, payload: { action: "mute" } },
        {
          method: "POST" as const,
          url: "/v1/voice/webrtc/offer",
          payload: { session_id: sidA, sdp: "v=0\r\nm=audio 9 RTP/SAVPF 111\r\n" },
        },
        { method: "POST" as const, url: `/v1/sessions/${sidA}/abort` },
      ]) {
        const res = await app.inject({
          ...req,
          headers: { authorization: `Bearer ${tokenTenantB}` },
        });
        expect(res.statusCode, `Cross-tenant ${req.url} must return 403`).toBe(403);
      }

      // Admin sees BOTH tenants' sessions
      const listAdmin = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
      });
      const adminSessions = (listAdmin.json() as { sessions: Array<{ session_id: string }> }).sessions;
      expect(adminSessions.map((s) => s.session_id).sort()).toEqual([sidA, sidB].sort());

      // Compute supervisor challenge independently (MeowConsole pattern)
      const validChallenge = issueHmacUiChallenge(
        {
          ticketId: String(pendingA["ticket_id"]),
          tenantId: "tenant-alpha",
          actionDigest: String(pendingA["action_digest"]),
          expectedVersion: Number(pendingA["expected_version"] ?? 1),
          policyVersion: String(pendingA["policy_version"] ?? "v1"),
          expiresAt: String(pendingA["expires_at"]),
          nonce: crypto.randomBytes(8).toString("hex"),
        },
        hitlSecret,
      );

      // Non-approver engineer token cannot self-approve (403)
      const selfApproveRes = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sidA}/approve`,
        headers: { authorization: `Bearer ${tokenTenantA}` },
        payload: {
          ticket_id: String(pendingA["ticket_id"]),
          decision: "approved",
          hmac_challenge: validChallenge,
        },
      });
      expect(selfApproveRes.statusCode).toBe(403);

      // Tenant B approver cannot approve Tenant A's session (403)
      const crossTenantApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sidA}/approve`,
        headers: { authorization: `Bearer ${approverTenantB}` },
        payload: {
          ticket_id: String(pendingA["ticket_id"]),
          decision: "approved",
          hmac_challenge: validChallenge,
        },
      });
      expect(crossTenantApprove.statusCode).toBe(403);

      // Cross-session ticket replay (even by admin) MUST fail (403 APPROVAL_SESSION_MISMATCH)
      const crossSessionApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sidB}/approve`,
        headers: { authorization: `Bearer ${settings.admin_bearer_token}` },
        payload: {
          ticket_id: String(pendingA["ticket_id"]),
          decision: "approved",
          hmac_challenge: validChallenge,
        },
      });
      expect(crossSessionApprove.statusCode).toBe(403);
      expect((crossSessionApprove.json() as Record<string, unknown>)["detail"]).toBe(
        "APPROVAL_SESSION_MISMATCH",
      );

      // Kill switch READ_ONLY_INBOUND blocks resolveApproval() (503) without consuming the ticket!
      rt.kill_switch.setLevel(KillSwitchLevel.READ_ONLY_INBOUND, "incident");
      const ksBlockedApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sidA}/approve`,
        headers: { authorization: `Bearer ${approverTenantA}` },
        payload: {
          ticket_id: String(pendingA["ticket_id"]),
          decision: "approved",
          hmac_challenge: validChallenge,
        },
      });
      expect(ksBlockedApprove.statusCode).toBe(503);
      expect((ksBlockedApprove.json() as Record<string, unknown>)["detail"]).toBe(
        "KILL_SWITCH_L2_WRITES_BLOCKED",
      );

      // Restore kill switch -> Tenant A approver succeeds (200)
      rt.kill_switch.setLevel(KillSwitchLevel.NORMAL, "restored");
      const okApprove = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sidA}/approve`,
        headers: { authorization: `Bearer ${approverTenantA}` },
        payload: {
          ticket_id: String(pendingA["ticket_id"]),
          decision: "approved",
          hmac_challenge: validChallenge,
          expected_plan_hash: String(pendingA["plan_hash"]),
        },
      });
      expect(okApprove.statusCode).toBe(200);
      expect((okApprove.json() as Record<string, unknown>)["ok"]).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("P0-8: /mcp enforces admin RBAC on voice_set_kill_switch even with human_approved=true", async () => {
    const hmacSecret = "M8$pL3xK9wR2nT6vQ4jF7cZ1yH5dN0eA";
    const settings = new VoiceSettings({
      hmac_secret: hmacSecret,
      auth_bearer_token: "mcp-non-admin-token",
      admin_bearer_token: "mcp-static-admin-token",
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);

    const callMcpKillSwitch = async (
      token: string,
      humanApproved: boolean,
      cryptoApproval?: { approval_hmac: string; approval_expires_at: string },
    ) => {
      const resp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 42,
          method: "tools/call",
          params: {
            name: "voice_set_kill_switch",
            arguments: {
              level: "global_kill",
              reason: "test_rbac",
              human_approved: humanApproved,
              ...(cryptoApproval ?? {}),
            },
          },
        },
      });
      expect(resp.statusCode).toBe(200);
      return resp.json() as {
        result?: { isError?: boolean; content?: Array<{ text?: string }> };
      };
    };

    try {
      // 1. Static non-admin bearer token rejected even with human_approved=true
      const svcAttempt = await callMcpKillSwitch("mcp-non-admin-token", true);
      expect(svcAttempt.result?.isError).toBe(true);
      expect(svcAttempt.result?.content?.[0]?.text).toContain("ADMIN_ROLE_REQUIRED");
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.NORMAL);

      // 2. Signed non-admin v1.* token rejected even with human_approved=true
      const engToken = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "t1",
        userId: "eng1",
        roles: ["engineer"],
        audience: "meowvoice",
      });
      const engAttempt = await callMcpKillSwitch(engToken, true);
      expect(engAttempt.result?.isError).toBe(true);
      expect(engAttempt.result?.content?.[0]?.text).toContain("ADMIN_ROLE_REQUIRED");
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.NORMAL);

      // 3. Signed admin with bare self-reported human_approved=true (no cryptographic HMAC) is rejected fail-closed
      const adminSigned = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "t1",
        userId: "adm1",
        roles: ["admin"],
        audience: "meowvoice",
      });
      const unapprovedAdmin = await callMcpKillSwitch(adminSigned, true);
      expect(unapprovedAdmin.result?.isError).toBe(true);
      const unapprovedText = unapprovedAdmin.result?.content?.[0]?.text ?? "";
      expect(unapprovedText).toContain("CRYPTO_APPROVAL_REQUIRED");
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.NORMAL);

      // 4. Signed admin with valid cryptographic approval_hmac succeeds
      const signedApproval = signMcpWriteApproval(settings.hitl_hmac_secret, {
        tool_name: "voice_set_kill_switch",
        tenant_id: "t1",
        canonical_fields: ["global_kill", "test_rbac"],
      });
      const okAdmin = await callMcpKillSwitch(adminSigned, true, {
        approval_hmac: signedApproval.approval_hmac,
        approval_expires_at: signedApproval.approval_expires_at,
      });
      expect(okAdmin.result?.isError).toBeFalsy();
      expect(rt.kill_switch.state.level).toBe(KillSwitchLevel.GLOBAL_KILL);
    } finally {
      await app.close();
    }
  });

  it("P0-9: isolates per-session cascade/s2s engines across tenants, dispatches barge-in to active engine, and ignores [cough] when idle", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings(), {
      domain_config: new VoiceDomainConfig({ default_tenant_id: "tenant_custom_default" }),
    });
    try {
      const ctxDefault = await rt.createSession({ engine_mode: EngineMode.S2S_NATIVE });
      expect(ctxDefault.tenant_id).toBe("tenant_custom_default");

      const ctxCascadeA = await rt.createSession({
        tenant_id: "tenant-a",
        engine_mode: EngineMode.STREAMING_CASCADE,
      });
      const ctxCascadeB = await rt.createSession({
        tenant_id: "tenant-b",
        engine_mode: EngineMode.STREAMING_CASCADE,
      });
      const ctxS2S = await rt.createSession({
        tenant_id: "tenant-c",
        engine_mode: EngineMode.S2S_NATIVE,
      });

      expect(ctxCascadeA.cascade_engine).not.toBe(ctxCascadeB.cascade_engine);
      expect(ctxCascadeA.s2s_engine).not.toBe(ctxS2S.s2s_engine);

      // Turn on Tenant A must NOT leak into Tenant B's engine history
      await rt.processUserTurn(ctxCascadeA.session_id, { utterance: "机密信息 ALPHA-999" });
      await rt.processUserTurn(ctxCascadeB.session_id, { utterance: "普通咨询 BETA-111" });
      expect(ctxCascadeA.cascade_engine.messages.some((m) => m.content.includes("ALPHA-999"))).toBe(
        true,
      );
      expect(ctxCascadeA.cascade_engine.messages.some((m) => m.content.includes("BETA-111"))).toBe(
        false,
      );
      expect(ctxCascadeB.cascade_engine.messages.some((m) => m.content.includes("ALPHA-999"))).toBe(
        false,
      );

      // Barge-in on STREAMING_CASCADE dispatches to ctxCascadeA.cascade_engine (not s2s_engine!)
      const casBarge = await rt.handleBargeIn(ctxCascadeA.session_id, {
        provisional_transcript: "停一下我要换问题",
        played_ms: 80,
      });
      expect(casBarge["action"]).toBe("commit_barge_in");
      const casCancel = casBarge["engine_cancel_event"] as Record<string, unknown>;
      expect(casCancel["type"]).toBe("cascade.tts.cancelled");
      expect(ctxCascadeA.s2s_engine.cancelled_items).toHaveLength(0);

      // Now assistant is NOT playing -> [cough] MUST be ignored without bumping revision!
      const revBeforeIdleCough = await rt.dst_store.currentRevision(ctxCascadeA.session_id);
      const idleCough = await rt.handleBargeIn(ctxCascadeA.session_id, {
        provisional_transcript: "[cough]",
      });
      expect(idleCough["action"]).toBe("none");
      expect(idleCough["ignored_noise_while_idle"]).toBe(true);
      expect(await rt.dst_store.currentRevision(ctxCascadeA.session_id)).toBe(revBeforeIdleCough);

      // Barge-in on S2S_NATIVE dispatches to ctxS2S.s2s_engine
      await rt.processUserTurn(ctxS2S.session_id, { utterance: "查一下故障 402" });
      const s2sBarge = await rt.handleBargeIn(ctxS2S.session_id, {
        provisional_transcript: "先停一下",
        played_ms: 120,
      });
      expect(s2sBarge["action"]).toBe("commit_barge_in");
      expect(ctxS2S.s2s_engine.cancelled_items).toHaveLength(1);
    } finally {
      await rt.close();
    }
  });

  it("P0-10: Telnyx canonical Base64 anti-replay + LRU cap, strict RFC 3986 Host/IPv6 + TwiML XML escaping & reverse-proxy HMAC", async () => {
    // 1. Strict Host header validation (IPv6, XML injection, invalid ports)
    expect(validateHostHeader("[::1]:8030", ["::1"])).toBe("[::1]:8030");
    expect(validateHostHeader("[::1]", ["::1"])).toBe("[::1]");
    expect(() => validateHostHeader('127.0.0.1:"><script>x</script>', ["127.0.0.1"])).toThrow(
      TelephonySecurityError,
    );
    expect(() => validateHostHeader("127.0.0.1:0", ["127.0.0.1"])).toThrow(TelephonySecurityError);
    expect(() => validateHostHeader("127.0.0.1:65536", ["127.0.0.1"])).toThrow(
      TelephonySecurityError,
    );
    expect(() => validateHostHeader("127.0.0.1:080", ["127.0.0.1"])).toThrow(
      TelephonySecurityError,
    );

    // 2. TwiML XML attribute escaping
    const escapedTwiml = buildTwimlStreamResponse({
      wss_url: 'wss://voice.local/ws?a=1&b="x"',
      session_id: 'vs_<1>"',
      stream_token: "tok&'<>",
    });
    expect(escapedTwiml).toContain("&amp;");
    expect(escapedTwiml).toContain("&quot;");
    expect(escapedTwiml).toContain("&lt;");
    expect(escapedTwiml).toContain("&gt;");
    expect(escapedTwiml).toContain("&apos;");

    // 3. Telnyx canonical Base64 anti-replay & LRU max-size cap
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubSpki = publicKey.export({ format: "der", type: "spki" });
    const pubRaw32 = pubSpki.subarray(pubSpki.length - 32);
    const verifier = new ReplayProtectedTelnyxVerifier(300, 16);
    const nowTs = Math.floor(Date.now() / 1000);
    const body = Buffer.from('{"event":"call.answered"}', "utf8");
    const sigBuf = crypto.sign(
      null,
      Buffer.concat([Buffer.from(`${nowTs}|`, "utf8"), body]),
      privateKey,
    );
    const sigB64 = sigBuf.toString("base64");

    // Non-canonical variants MUST fail
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: ` ${sigB64} `,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: sigB64.replace(/=+$/, ""),
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: Buffer.alloc(32, 1).toString("base64"),
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);

    // Valid first verification succeeds, then canonical replay / leading-zero ts fails
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: sigB64,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(true);
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: sigB64,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);

    // LRU cap bounded at max_cache_entries=16
    for (let i = 1; i <= 25; i += 1) {
      const b = Buffer.from(`{"seq":${i}}`, "utf8");
      const s = crypto
        .sign(null, Buffer.concat([Buffer.from(`${nowTs}|`, "utf8"), b]), privateKey)
        .toString("base64");
      expect(
        verifier.verify({
          public_key_bytes: pubRaw32,
          timestamp_header: String(nowTs),
          signature_b64: s,
          raw_body: b,
          now_ts: nowTs,
        }),
      ).toBe(true);
    }
    expect(verifier.cache_size).toBeLessThanOrEqual(16);

    // 4. Reverse-proxy X-Forwarded-Host used consistently for Twilio HMAC verification
    const settings = new VoiceSettings({
      allowed_hosts: ["edge.voice.example", "127.0.0.1"],
      twilio_auth_token: "proxy-twilio-secret",
    });
    const app = createApp(new MeowVoiceRuntime(settings));
    try {
      const formBody = "CallSid=CA_PROXY_1";
      const sig = crypto
        .createHmac("sha1", "proxy-twilio-secret")
        .update("https://edge.voice.example/v1/telephony/twilio/webhookCallSidCA_PROXY_1", "utf8")
        .digest("base64");
      const resp = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          host: "127.0.0.1:8030",
          "x-forwarded-host": "edge.voice.example",
          "x-forwarded-proto": "https",
          "content-type": "application/x-www-form-urlencoded",
          "x-twilio-signature": sig,
        },
        payload: formBody,
      });
      expect(resp.statusCode).toBe(200);
      expect(resp.body).toContain("wss://edge.voice.example/v1/voice/ws/");
    } finally {
      await app.close();
    }
  });

  it("P0-11: WS enforces maxPayload, Twilio <Stream> pre-auth start handshake, finite played_ms guard & deletes zero-count _pending_by_ip", async () => {
    const settings = new VoiceSettings({
      auth_bearer_token: "ws-r2-token",
      ws_preauth_max_payload_bytes: 1024,
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const wsBase = address.replace(/^http/, "ws");
      const ctx = await rt.createSession({ direction: "inbound" });
      const streamToken = rt.ws_governor.issueEphemeralStreamToken({
        session_id: ctx.session_id,
        ttl_seconds: 300,
      });

      // 1. Oversized frame rejected by ws server maxPayload (1009)
      const wsBig = await openWs(`${wsBase}/v1/voice/ws/${ctx.session_id}`, {
        Authorization: "Bearer ws-r2-token",
      });
      const bigClose = waitWsClose(wsBig);
      wsBig.send("x".repeat(4096));
      expect((await bigClose).code).toBe(1009);

      // 2. Twilio Media Streams pre-auth `start` handshake without Authorization header
      const wsTwilio = await openWs(`${wsBase}/v1/voice/ws/${ctx.session_id}`);
      const authMarkPromise = nextWsJson(wsTwilio);
      wsTwilio.send(JSON.stringify({ event: "connected", protocol: "Call", version: "1.0.0" }));
      wsTwilio.send(
        JSON.stringify({
          event: "start",
          streamSid: "MZ_R2_01",
          start: {
            streamSid: "MZ_R2_01",
            callSid: "CA_R2_01",
            customParameters: {
              session_id: ctx.session_id,
              stream_token: streamToken,
            },
          },
        }),
      );
      const authMark = await authMarkPromise;
      expect(authMark["event"]).toBe("mark");
      expect((authMark["mark"] as Record<string, unknown>)["name"]).toBe("session_authenticated");

      // Send valid Twilio media & stop frames
      wsTwilio.send(
        JSON.stringify({
          event: "media",
          streamSid: "MZ_R2_01",
          media: { payload: Buffer.alloc(160, 0x7f).toString("base64") },
        }),
      );
      const stopClose = waitWsClose(wsTwilio);
      wsTwilio.send(JSON.stringify({ event: "stop", streamSid: "MZ_R2_01" }));
      expect((await stopClose).code).toBe(1000);

      // 3. Invalid pre-auth Twilio stream_token rejected (4401)
      const wsBadTwilio = await openWs(`${wsBase}/v1/voice/ws/${ctx.session_id}`);
      const badTwilioClose = waitWsClose(wsBadTwilio);
      wsBadTwilio.send(
        JSON.stringify({
          event: "start",
          streamSid: "MZ_BAD",
          start: {
            streamSid: "MZ_BAD",
            customParameters: { stream_token: "vst1.forged.sig" },
          },
        }),
      );
      expect((await badTwilioClose).code).toBe(4401);

      // 4. Invalid played_ms (`NaN`) on client.interrupt rejected (1008) & never poisons PlaybackTracker
      const wsNan = await openWs(`${wsBase}/v1/voice/ws/${ctx.session_id}`, {
        Authorization: "Bearer ws-r2-token",
      });
      const nanClose = waitWsClose(wsNan);
      wsNan.send(JSON.stringify({ type: "client.interrupt", transcript: "stop", played_ms: "not-a-number" }));
      expect((await nanClose).code).toBe(1008);

      const tracker = new PlaybackTracker();
      tracker.registerSentAudio({
        itemId: "it1",
        contentIndex: 0,
        audioBytes: Buffer.alloc(960, 1),
        audioFormat: new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 24000 }),
        transcriptDelta: "测试音频",
      });
      expect(
        tracker.reportBrowserWorkletCursor({
          itemId: "it1",
          renderedSamples: Number.NaN,
          sampleRateHz: 24000,
        }),
      ).toBe(0.0);

      // 5. _pending_by_ip deletes zero-count keys cleanly
      expect(rt.ws_governor.tracked_pending_ip_count).toBe(0);
    } finally {
      await app.close();
    }
  });

  it("P0-12: production defaults allow_live_siblings=true, fails closed on weak sibling secrets, propagates tenant_id & never fakes status=committed on live write failure", async () => {
    const prodSettings = new VoiceSettings({
      profile: RuntimeProfile.PRODUCTION,
      environment: "production",
      hmac_secret: "K9$mP2vQ8xR4nT7wL3jF6bY1cZ5hN0qD",
      hitl_hmac_secret: "L8$nQ3wR9yS5pU2xM4kG7cZ1dA6jB0eF",
      auth_bearer_token: "A7#xL9mQ2vR4nT8wP3jF6bY1cZ",
      admin_bearer_token: "B8$yM1nR3wS5pU9xQ4kG7cZ2dA",
      twilio_auth_token: "T4@pW9mK2xR7vN3qL",
      plivo_auth_token: "P5#qX8nL3yS6wM4rK",
    });

    // Standalone production container boots cleanly without all 4 optional siblings,
    // while failing closed eagerly when MEOWVOICE_REQUIRE_ALL_SIBLINGS=true OR lazily on live calls.
    delete process.env["MEOWWIKI_JWT_SECRET"];
    delete process.env["MEOWRAG_JWT_SECRET"];
    delete process.env["MEOWGATE_HMAC_SECRET"];
    delete process.env["MEOWFLOW_HMAC_SECRET"];
    delete process.env["MEOW_HMAC_SECRET"];
    delete process.env["MEOWFLOW_BEARER_TOKEN"];
    delete process.env["MEOWFLOW_DEV_TOKEN"];
    const standaloneHub = new SixSiblingClientHub(prodSettings);
    await expect(standaloneHub.queryMeowwikiHotBrain("runbook")).rejects.toThrow(
      /FAIL_CLOSED_SECRET_VIOLATION/,
    );
    expect(
      () => new SixSiblingClientHub(prodSettings, { require_all_siblings: true }),
    ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);

    // Configure strong production sibling secrets
    process.env["MEOWWIKI_JWT_SECRET"] = "W7$kP9mR2xQ4nT8vL3jF6cZ1yH5bN0dE";
    process.env["MEOWRAG_JWT_SECRET"] = "R6#jN8lQ3wP5mS9uK2hE7bY1xG4aM0cF";
    process.env["MEOWGATE_HMAC_SECRET"] = "G5@hM7kP2vN4lR8tJ9gD6aX1wF3zL0bQ";
    process.env["MEOWFLOW_HMAC_SECRET"] = "F4!gL6jN9uM3kQ7sH8fC5zW1vE2yK0aP";

    const calls: Array<{ url: string; headers: Record<string, string>; redirect?: string }> = [];
    const failingWriteFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      calls.push({
        url,
        headers: (init?.headers ?? {}) as Record<string, string>,
        redirect: init?.redirect,
      });
      if (url.includes("/v1/runs")) {
        return new Response(JSON.stringify({ error: "downstream_unavailable" }), { status: 503 });
      }
      // Return 201 Created to confirm `resp.ok` (not `=== 200`)
      return new Response(JSON.stringify({ ok: true, summary: "created-201" }), { status: 201 });
    };

    const hub = new SixSiblingClientHub(prodSettings, { fetch_impl: failingWriteFetch });
    expect(hub.allow_live_http).toBe(true);

    const wikiRes = await hub.queryMeowwikiHotBrain("runbook", { tenant_id: "tenant-prod-99" });
    expect(wikiRes.ok).toBe(true);
    expect(wikiRes.mode).toBe("live_http");
    expect(wikiRes.latency_ms).toBeGreaterThan(0);
    expect(calls[0]?.redirect).toBe("manual");
    expect(calls[0]?.headers["x-tenant-id"]).toBe("tenant-prod-99");
    const wikiJwtPayload = JSON.parse(
      Buffer.from(calls[0]!.headers["authorization"]!.slice(7).split(".")[1]!, "base64url").toString(
        "utf8",
      ),
    ) as Record<string, unknown>;
    expect(wikiJwtPayload["tenant_id"]).toBe("tenant-prod-99");

    // Live MeowFlow HTTP 503 MUST propagate ok=false and NEVER fake status="committed"
    const flowRes = await hub.executeMeowflowSop({
      session_id: "vs_prod1",
      tenant_id: "tenant-prod-99",
      action: "submit_l2_action",
      args: { item: "X" },
      approved: true,
    });
    expect(flowRes.ok).toBe(false);
    expect(flowRes.mode).toBe("live_http");
    expect(flowRes.data["status"]).toBe("live_http_error");
    expect(flowRes.data["status"]).not.toBe("committed");
    expect(hub.spare_shipments_db.size).toBe(0);
  });

  it("P1: ESM worker timeout/auto-recycle/post-close guard, Redis backplane, tool-slots unhandledRejection & permit leak, paired THINK_BLOCK_RE, DST prototype guard & session cleanup", async () => {
    // 1. Real ESM worker: auto recycleIfIdle when rssRestartMb is tiny + closed guard prevents respawn
    const worker = new IsolatedMediaWorker({
      useWorkerThread: true,
      rssRestartMb: 1, // Force recycling_recommended=true -> auto recycleIfIdle()
      jobTimeoutMs: 5_000,
    });
    const pcmFmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 8000 });
    const ulawFmt = new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 });
    const res = await worker.transcode(Buffer.alloc(320, 0x10), pcmFmt, ulawFmt);
    expect(res.recycling_recommended).toBe(true);
    expect(worker.stats["recycled_count"]).toBe(1);
    expect(worker.worker_thread_id).toBeNull();
    worker[Symbol.dispose]();
    expect(worker.is_closed).toBe(true);
    await expect(worker.transcode(Buffer.alloc(160, 0), pcmFmt, ulawFmt)).rejects.toThrow(
      /closed/i,
    );

    // 1b. Per-job timeout terminates hung worker cleanly
    const hangingWorkerUrl = new URL(
      "data:text/javascript,import { parentPort } from 'node:worker_threads'; parentPort.on('message', () => {});",
    );
    const timeoutWorker = new IsolatedMediaWorker({
      useWorkerThread: true,
      jobTimeoutMs: 60,
      workerUrlOverride: hangingWorkerUrl,
    });
    try {
      await expect(timeoutWorker.transcode(Buffer.alloc(160, 0), pcmFmt, ulawFmt)).rejects.toThrow(
        /timed out/i,
      );
      expect(timeoutWorker.worker_thread_id).toBeNull();
    } finally {
      timeoutWorker.close();
    }

    // 2. RedisVoiceSessionStore attaches error handler, wires into MeowVoiceRuntime & supports AsyncDisposable
    const redisData = new Map<string, string>();
    let errorListenerAttached = false;
    let quitCalled = false;
    const fakeRedis: AsyncRedisClientLike = {
      on(event) {
        if (event === "error") errorListenerAttached = true;
      },
      async set(k, v) {
        redisData.set(k, v);
      },
      async get(k) {
        return redisData.get(k) ?? null;
      },
      async del(k) {
        redisData.delete(k);
      },
      async quit() {
        quitCalled = true;
      },
    };
    const redisStore = new RedisVoiceSessionStore(fakeRedis);
    expect(errorListenerAttached).toBe(true);

    const rt = new MeowVoiceRuntime(new VoiceSettings(), { redis_session_store: redisStore });
    const ctx = await rt.createSession({ tenant_id: "tenant-redis" });
    expect(await redisStore.loadSession(ctx.session_id)).toBeTruthy();

    // Multi-turn playback item completion keeps tracked_item_count <= 1
    await rt.processUserTurn(ctx.session_id, { utterance: "第一轮" });
    await rt.processUserTurn(ctx.session_id, { utterance: "第二轮" });
    await rt.processUserTurn(ctx.session_id, { utterance: "第三轮" });
    expect(ctx.playback.tracked_item_count).toBeLessThanOrEqual(1);

    // closeSession cleans up _sessions, dst_store, control_bus, playback & Redis!
    const closedSummary = await rt.closeSession(ctx.session_id);
    expect(closedSummary.status).toBe("closed");
    expect(rt.active_session_count).toBe(0);
    expect(rt.dst_store.session_count).toBe(0);
    expect(rt.control_bus.tracked_session_count).toBe(0);
    expect(ctx.playback.tracked_item_count).toBe(0);
    expect(await redisStore.loadSession(ctx.session_id)).toBeNull();
    await rt.close();
    await redisStore[Symbol.asyncDispose]();
    expect(quitCalled).toBe(true);

    // 3. tool-slots: no UnhandledPromiseRejection when taskFn rejects during on_filler + no duplicate acquire permit leak
    const pool = new ConcurrentToolSlotPool({ max_concurrency: 1, filler_delay_ms: 15 });
    await pool.acquire("dup_id");
    await pool.acquire("dup_id"); // Must NOT consume a second permit or deadlock!
    pool.release("dup_id");
    expect(pool.active_count).toBe(0);

    let unhandledCount = 0;
    const onUnhandled = (): void => {
      unhandledCount += 1;
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      await expect(
        pool.runWithFiller({
          tool_call_id: "tc_reject",
          tool_name: "flaky",
          priority: ToolPriority.NORMAL,
          taskFn: async () => {
            await new Promise((r) => setTimeout(r, 30));
            throw new Error("TOOL_BOOM");
          },
          on_filler: async () => {
            await new Promise((r) => setTimeout(r, 60));
          },
        }),
      ).rejects.toThrow("TOOL_BOOM");
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandledCount).toBe(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // 4. Paired THINK_BLOCK_RE handles nested tags & mismatched closing tags fail-closed
    const [nestedOut, nestedStripped] = stripReasoningTagsStrict(
      "<think>secret <analysis>inner</analysis> still hidden</think>公开播报内容",
    );
    expect(nestedStripped).toBe(true);
    expect(nestedOut).toBe("公开播报内容");
    const [mismatchedOut] = stripReasoningTagsStrict("<think>secret</analysis>must not leak");
    expect(mismatchedOut).toBe("");

    // 5. ExternalDstStore prototype pollution defense
    const dst = new ExternalDstStore();
    const evilSlots = JSON.parse('{"__proto__":{"polluted":true},"safeKey":"ok"}') as Record<
      string,
      unknown
    >;
    const updated = await dst.updateSlots("vs_proto", { slots: evilSlots });
    expect(updated.verified_slots["safeKey"]).toBe("ok");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();

    // 6. Bounded buffers (_waterfalls, _spans, _tickets, call_history)
    const sla = new VoiceSlaGovernor({ max_waterfalls: 5 });
    for (let i = 0; i < 12; i += 1) {
      sla.recordTurnWaterfall({
        turn_id: `t_${i}`,
        vad_endpointing_ms: 100,
        stt_ms: 50,
        rag_wiki_tool_ms: 20,
        llm_ttft_ms: 100,
        tts_ttfa_ms: 50,
        transport_jitter_ms: 10,
      });
    }
    expect(sla.waterfalls).toHaveLength(5);

    const tel = new VoiceTelemetryCollector("metadata_only", { maxSpans: 5 });
    for (let i = 0; i < 12; i += 1) {
      tel.recordSpan({ name: `s_${i}`, trace_id: "tr" });
    }
    expect(tel.spans).toHaveLength(5);

    const bridge = new CryptoApprovalBridge("s", { maxTickets: 16 });
    for (let i = 0; i < 30; i += 1) {
      bridge.createApprovalTicket({
        session_id: "vs_1",
        tenant_id: "t1",
        tool_call_id: `tc_${i}`,
        tool_name: "op",
        risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
        args: { i },
        voice_prompt: "ok",
      });
    }
    expect(bridge.ticket_count).toBeLessThanOrEqual(16);

    const gov = new WsConnectionGovernor({ expected_bearer_token: "t" });
    const st = gov.beginHandshake("10.1.2.3");
    expect(gov.tracked_pending_ip_count).toBe(1);
    gov.releasePending(st);
    expect(gov.tracked_pending_ip_count).toBe(0);
  });

  it("P2: WebRtcPeerBridge cleans up _peers on failure; OpenAI bridge URL-encodes model, bounds inbox & enforces connect timeout", async () => {
    // 1. WebRtcPeerBridge does not leak _peers on failure
    let closedOnError = false;
    const peerBridge = new WebRtcPeerBridge({
      module_loader: async () => ({
        RTCPeerConnection: class {
          public localDescription = { type: "answer", sdp: "" };
          public async setRemoteDescription(): Promise<void> {
            throw new Error("SDP_PARSE_ERROR");
          }
          public async createAnswer(): Promise<unknown> {
            return {};
          }
          public async setLocalDescription(): Promise<void> {
            return;
          }
          public async close(): Promise<void> {
            closedOnError = true;
          }
        },
        RTCSessionDescription: class {
          public constructor(public readonly init: { sdp: string; type: string }) {}
        },
      }),
    });
    await expect(
      peerBridge.negotiateOffer({ call_id: "rtc_fail", offer_sdp: "v=0\r\nm=audio 9\r\n" }),
    ).rejects.toThrow("SDP_PARSE_ERROR");
    expect(peerBridge.active_peer_count).toBe(0);
    expect(closedOnError).toBe(true);

    // 2. OpenAIRealtimeWebSocketBridge encodes model query param
    let capturedUrl = "";
    const oaiEncoded = new OpenAIRealtimeWebSocketBridge({
      api_key: "sk-enc",
      model: "gpt-4o realtime&evil=1",
      connector: async (url) => {
        capturedUrl = url;
        return {
          async send() {},
          async recv() {
            return JSON.stringify({ type: "response.done" });
          },
          async close() {},
        };
      },
    });
    await oaiEncoded.connect();
    expect(capturedUrl).toContain("model=gpt-4o%20realtime%26evil%3D1");
    await oaiEncoded[Symbol.asyncDispose]();

    // 3. Bounded defaultWsConnect inbox
    const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    try {
      await new Promise<void>((resolve, reject) => {
        wss.once("listening", () => resolve());
        wss.once("error", reject);
      });
      const addr = wss.address();
      if (!addr || typeof addr === "string") throw new Error("Expected numeric port");
      wss.on("connection", (sock) => {
        for (let i = 1; i <= 10; i += 1) {
          sock.send(JSON.stringify({ type: "response.text.delta", delta: `m${i}` }));
        }
      });
      const oaiBounded = new OpenAIRealtimeWebSocketBridge({
        api_key: "sk-box",
        base_wss_url: `ws://127.0.0.1:${addr.port}`,
        max_inbox_size: 3,
      });
      await oaiBounded.connect();
      await new Promise((r) => setTimeout(r, 40));
      // Only latest 3 frames retained (m8, m9, m10)
      expect((await oaiBounded.receiveEvent()).text_delta).toBe("m8");
      expect((await oaiBounded.receiveEvent()).text_delta).toBe("m9");
      expect((await oaiBounded.receiveEvent()).text_delta).toBe("m10");
      await oaiBounded.close();
    } finally {
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }

    // 4. Connect timeout against stalled TCP listener that never completes WS upgrade
    const stalledSockets = new Set<net.Socket>();
    const stalledServer = net.createServer((sock) => {
      stalledSockets.add(sock);
      sock.once("close", () => stalledSockets.delete(sock));
      // Intentionally accept TCP socket and never send HTTP 101 upgrade response
    });
    try {
      await new Promise<void>((resolve) => stalledServer.listen(0, "127.0.0.1", () => resolve()));
      const addr = stalledServer.address();
      if (!addr || typeof addr === "string") throw new Error("Expected numeric port");
      const oaiTimeout = new OpenAIRealtimeWebSocketBridge({
        api_key: "sk-to",
        base_wss_url: `ws://127.0.0.1:${addr.port}`,
        connect_timeout_ms: 80,
      });
      await expect(oaiTimeout.connect()).rejects.toThrow(/timed out|timeout/i);
    } finally {
      for (const sock of stalledSockets) {
        sock.destroy();
      }
      await new Promise<void>((resolve) => stalledServer.close(() => resolve()));
    }
  });
});
