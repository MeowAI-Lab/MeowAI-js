/**
 * Security & transport boundary tests: config redlines, Twilio/Telnyx/Plivo, WebRTC, WS, Cross-Replica & AG-UI.
 */

import crypto from "node:crypto";
import { verifySignedBearerToken } from "@meowai/core";
import { afterEach, describe, expect, it, vi } from "vitest";

import { main, parseFlagValue } from "../src/cli.js";
import { EngineMode, RuntimeProfile, VoiceSettings } from "../src/config.js";
import { OutboundHybridFunnel } from "../src/engines/outbound-funnel.js";
import { ConcurrentToolSlotPool } from "../src/governance/tool-slots.js";
import { SixSiblingClientHub } from "../src/integrations/siblings.js";
import { AudioCodec, ToolPriority } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import { AudioStrippedControlBus } from "../src/transport/agui-bridge.js";
import { CrossReplicaSessionRegistry } from "../src/transport/session-registry.js";
import {
  buildSipInitialSessionPayload,
  buildTwimlStreamResponse,
  DtmfBuffer,
  ReplayProtectedTelnyxVerifier,
  TelephonySecurityError,
  validateHostHeader,
  verifyPlivoV3Signature,
  verifyTwilioSignature,
} from "../src/transport/telephony.js";
import {
  parseCallIdFromLocation,
  WebRtcSidebandGateway,
  WebRtcSignalingError,
} from "../src/transport/webrtc.js";
import {
  CallProtocolAllowlist,
  sanitizeWsCloseReason,
  WsConnectionGovernor,
  WsSecurityError,
} from "../src/transport/ws-gateway.js";

describe("Transport & Security Boundaries", () => {
  it("config enforces privacy, retry & FPS redlines", () => {
    expect(() => new VoiceSettings({ allow_silent_local_to_cloud_stt_fallback: true })).toThrow();
    expect(() => new VoiceSettings({ llm_max_retries: 2 })).toThrow();
    expect(() => new VoiceSettings({ video_target_fps: 30.0 })).toThrow();
    expect(() => new VoiceSettings({ telemetry_privacy_mode: "raw_audio" })).toThrow();
  });

  it("telephony signatures, replay window, host header, SIP codec & DTMF", () => {
    expect(validateHostHeader("127.0.0.1:8030", ["127.0.0.1"])).toBe("127.0.0.1:8030");
    expect(() => validateHostHeader("evil.com@127.0.0.1", ["127.0.0.1"])).toThrow(
      TelephonySecurityError,
    );

    const token = "twilio-secret";
    const urlNoPort = "https://voice.org-default.cn/v1/telephony/twilio/webhook";
    const urlWithPort = "https://voice.org-default.cn:443/v1/telephony/twilio/webhook";
    const params: Record<string, string> = { CallSid: "CA123", From: "+8613800138000" };
    const data =
      urlWithPort +
      Object.keys(params)
        .sort()
        .map((k) => `${k}${params[k]}`)
        .join("");
    const sig = crypto.createHmac("sha1", token).update(data, "utf8").digest("base64");
    expect(
      verifyTwilioSignature({
        auth_token: token,
        url: urlNoPort,
        params,
        signature_header: sig,
      }),
    ).toBe(true);
    expect(
      verifyTwilioSignature({
        auth_token: token,
        url: urlNoPort,
        params,
        signature_header: "bad",
      }),
    ).toBe(false);

    const twiml = buildTwimlStreamResponse({
      wss_url: "wss://voice.org-default.cn/v1/voice/ws/vs_1",
      session_id: "vs_1",
      stream_token: "tok123",
    });
    expect(twiml).toContain('<Parameter name="stream_token" value="tok123" />');

    // Telnyx Ed25519 + 5m anti-replay window
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubSpki = publicKey.export({ format: "der", type: "spki" });
    const pubRaw32 = pubSpki.subarray(pubSpki.length - 32);
    const nowTs = Math.floor(Date.now() / 1000);
    const body = Buffer.from('{"event_type":"call.initiated"}', "utf8");
    const signedPayload = Buffer.concat([Buffer.from(`${nowTs}|`, "utf8"), body]);
    const telnyxSig = crypto.sign(null, signedPayload, privateKey).toString("base64");
    const verifier = new ReplayProtectedTelnyxVerifier(300);

    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: telnyxSig,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(true);
    // Exact replay MUST fail
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs),
        signature_b64: telnyxSig,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);
    // Expired (>5m) MUST fail
    expect(
      verifier.verify({
        public_key_bytes: pubRaw32,
        timestamp_header: String(nowTs - 400),
        signature_b64: telnyxSig,
        raw_body: body,
        now_ts: nowTs,
      }),
    ).toBe(false);

    // Plivo HMAC-SHA256 V3
    const plivoTok = "plivo-secret";
    const nonce = "n999";
    const pUrl = "https://voice.org-default.cn/v1/telephony/plivo/webhook";
    const pPayload = `POST${pUrl}CallUUIDabc.${nonce}`;
    const pSig = crypto.createHmac("sha256", plivoTok).update(pPayload, "utf8").digest("base64");
    expect(
      verifyPlivoV3Signature({
        auth_token: plivoTok,
        method: "POST",
        url: pUrl,
        nonce,
        signature_header: pSig,
        params: { CallUUID: "abc" },
      }),
    ).toBe(true);

    const sipPayload = buildSipInitialSessionPayload({
      call_id: "sip_1",
      carrier_codec: AudioCodec.G711_ULAW,
      sample_rate_hz: 8000,
    });
    expect(sipPayload["input_audio_format"]).toBe("g711_ulaw");
    expect(sipPayload["output_audio_format"]).toBe("g711_ulaw");

    const dtmf = new DtmfBuffer({ idle_flush_ms: 1500.0 });
    expect(dtmf.push("4", 100.0)).toBeNull();
    expect(dtmf.push("0", 200.0)).toBeNull();
    expect(dtmf.push("2", 300.0)).toBeNull();
    const evHash = dtmf.push("#", 400.0);
    expect(evHash?.digits).toBe("402");
    expect(evHash?.terminated_by_hash).toBe(true);
    dtmf.push("8", 1000.0);
    expect(dtmf.pollIdleFlush(2000.0)).toBeNull();
    const evIdle = dtmf.pollIdleFlush(2600.0);
    expect(evIdle?.digits).toBe("8");
    expect(evIdle?.terminated_by_hash).toBe(false);
  });

  it("WebRTC sideband, WS hardening, cross-replica handoff & audio-stripped SSE bus", async () => {
    expect(() =>
      parseCallIdFromLocation(302, "https://attacker.tld/calls/fake_call"),
    ).toThrow(WebRtcSignalingError);
    expect(
      parseCallIdFromLocation(201, "https://api.openai.com/v1/realtime/calls/rtc_9988"),
    ).toBe("rtc_9988");

    const rtc = new WebRtcSidebandGateway();
    const offer = rtc.acceptOffer({
      session_id: "vs_rtc",
      offer_sdp: "v=0\r\nm=audio 9 RTP/SAVPF 111\r\n",
    });
    expect(offer.sideband_isolated).toBe(true);
    rtc.validateDatachannelEvent("client.mute");
    expect(() => rtc.validateDatachannelEvent("session.update")).toThrow(WebRtcSignalingError);

    const gov = new WsConnectionGovernor({
      expected_bearer_token: "tok",
      preauth_max_payload_bytes: 64,
      max_pending_per_ip: 1,
      reauth_interval_seconds: 60,
      hard_session_max_seconds: 3600,
    });
    const st = gov.beginHandshake("10.0.0.1", 0.0);
    expect(() => gov.beginHandshake("10.0.0.1", 0.0)).toThrow(WsSecurityError);
    expect(() => gov.bufferPreauthFrame(st, Buffer.alloc(100, 0x78))).toThrow(WsSecurityError);
    gov.bufferPreauthFrame(st, Buffer.from("ok"));
    const flushed = gov.authenticate(st, "tok", { now_mono: 1.0 });
    expect(flushed).toEqual([Buffer.from("ok")]);

    gov.revokeToken("tok");
    expect(() => gov.checkLiveSession(st, "tok", { now_mono: 65.0 })).toThrow(WsSecurityError);

    const st2 = gov.beginHandshake("10.0.0.2", 0.0);
    gov.clearRevokedTokens();
    gov.authenticate(st2, "tok", { now_mono: 1.0 });
    expect(() => gov.checkLiveSession(st2, "tok", { now_mono: 3601.0 })).toThrow(WsSecurityError);

    CallProtocolAllowlist.validate("audio.append");
    expect(() => CallProtocolAllowlist.validate("session.update")).toThrow(WsSecurityError);

    const reason = sanitizeWsCloseReason("ERR_VOICE", "中文详细错误说明".repeat(20), 120);
    expect(Buffer.byteLength(reason, "utf8")).toBeLessThanOrEqual(120);

    const reg = new CrossReplicaSessionRegistry("pod-a");
    const evictedEpochs: number[] = [];
    const l1 = await reg.claimSession("vs_shared", {
      replica_id: "pod-a",
      on_evicted: async (_sid, epoch) => {
        evictedEpochs.push(epoch);
      },
    });
    const l2 = await reg.claimSession("vs_shared", { replica_id: "pod-b" });
    expect(l1.lease_epoch).toBe(1);
    expect(l2.lease_epoch).toBe(2);
    expect(evictedEpochs).toEqual([2]);

    const bus = new AudioStrippedControlBus();
    const ev = bus.publish("vs_shared", "text_delta", {
      delta: "你好",
      audio_pcm: Buffer.alloc(200, 1),
      audio_b64: "AAAA",
    });
    expect("audio_pcm" in ev.payload).toBe(false);
    expect("audio_b64" in ev.payload).toBe(false);
    expect(ev.payload["audio_pcm_stripped"]).toBe(true);

    // Stage 1: initial `: ping\n\n` flushes immediately, then AbortSignal cleans up without waiting 60s heartbeat
    const ac = new AbortController();
    const gen = bus.subscribeSse("vs_shared", {
      last_event_id: ev.seq,
      heartbeat_seconds: 60,
      signal: ac.signal,
    });
    const initialPing = await gen.next();
    expect(initialPing.done).toBe(false);
    expect(initialPing.value).toBe(": ping\n\n");
    const nextPromise = gen.next();
    const startedAt = Date.now();
    ac.abort();
    const ended = await nextPromise;
    expect(ended.done).toBe(true);
    expect(Date.now() - startedAt).toBeLessThan(1000);
  });

  describe("VoiceSettings env parsing, dev short secret, CLI flags, falsy fallbacks & sibling live auth", () => {
    const trackedEnvKeys = [
      "MEOWVOICE_ALLOWED_HOSTS",
      "MEOW_ALLOWED_HOSTS",
      "MEOWVOICE_INFERENCE_GEO",
      "MEOWVOICE_WEBHOOK_REPLAY_WINDOW_SECONDS",
      "MEOWVOICE_WS_MAX_PENDING_PER_IP",
      "MEOWVOICE_WS_HARD_SESSION_MAX_SECONDS",
      "MEOWVOICE_VIDEO_TARGET_FPS",
      "MEOWVOICE_VIDEO_MAX_FRAMES_PER_SESSION",
      "MEOWVOICE_ALLOW_SILENT_LOCAL_TO_CLOUD_STT_FALLBACK",
      "MEOWVOICE_PROFILE",
      "MEOWVOICE_DEFAULT_ENGINE_MODE",
      "MEOWVOICE_PORT",
      "MEOWVOICE_ENVIRONMENT",
      "MEOW_ENVIRONMENT",
      "MEOWRAG_JWT_SECRET",
      "MEOWWIKI_JWT_SECRET",
      "MEOWGATE_HMAC_SECRET",
      "MEOWFLOW_DEV_TOKEN",
    ] as const;

    const saved = new Map<string, string | undefined>();
    for (const k of trackedEnvKeys) {
      saved.set(k, process.env[k]);
    }

    afterEach(() => {
      for (const k of trackedEnvKeys) {
        const prev = saved.get(k);
        if (prev === undefined) delete process.env[k];
        else process.env[k] = prev;
      }
    });

    it("parses MEOWVOICE_ALLOWED_HOSTS, MEOWVOICE_* env vars & rejects invalid enum/int", () => {
      process.env["MEOWVOICE_ALLOWED_HOSTS"] = "voice.prod.internal, api.voice.local";
      process.env["MEOWVOICE_INFERENCE_GEO"] = "eu-central-1";
      process.env["MEOWVOICE_WEBHOOK_REPLAY_WINDOW_SECONDS"] = "120";
      process.env["MEOWVOICE_WS_MAX_PENDING_PER_IP"] = "16";
      process.env["MEOWVOICE_WS_HARD_SESSION_MAX_SECONDS"] = "1800";
      process.env["MEOWVOICE_VIDEO_TARGET_FPS"] = "1.5";
      process.env["MEOWVOICE_VIDEO_MAX_FRAMES_PER_SESSION"] = "120";
      process.env["MEOWVOICE_PORT"] = "8035";
      process.env["MEOWVOICE_DEFAULT_ENGINE_MODE"] = EngineMode.STREAMING_CASCADE;

      const s = new VoiceSettings();
      expect(s.allowed_hosts).toEqual(["voice.prod.internal", "api.voice.local"]);
      expect(s.inference_geo).toBe("eu-central-1");
      expect(s.webhook_replay_window_seconds).toBe(120);
      expect(s.ws_max_pending_per_ip).toBe(16);
      expect(s.ws_hard_session_max_seconds).toBe(1800);
      expect(s.video_target_fps).toBe(1.5);
      expect(s.video_max_frames_per_session).toBe(120);
      expect(s.port).toBe(8035);
      expect(s.default_engine_mode).toBe(EngineMode.STREAMING_CASCADE);

      // Fallback to MEOW_ALLOWED_HOSTS when MEOWVOICE_ALLOWED_HOSTS is absent
      delete process.env["MEOWVOICE_ALLOWED_HOSTS"];
      process.env["MEOW_ALLOWED_HOSTS"] = '["fallback-a.local","fallback-b.local"]';
      expect(new VoiceSettings().allowed_hosts).toEqual(["fallback-a.local", "fallback-b.local"]);

      // Privacy redline via env var
      process.env["MEOWVOICE_ALLOW_SILENT_LOCAL_TO_CLOUD_STT_FALLBACK"] = "true";
      expect(() => new VoiceSettings()).toThrow(/PRIVACY REDLINE/);
      delete process.env["MEOWVOICE_ALLOW_SILENT_LOCAL_TO_CLOUD_STT_FALLBACK"];

      // Strict enum & port validation
      process.env["MEOWVOICE_PROFILE"] = "bogus_profile";
      expect(() => new VoiceSettings()).toThrow(/INVALID_ENV_ENUM/);
      delete process.env["MEOWVOICE_PROFILE"];

      process.env["MEOWVOICE_DEFAULT_ENGINE_MODE"] = "bogus_engine";
      expect(() => new VoiceSettings()).toThrow(/INVALID_ENV_ENUM/);
      delete process.env["MEOWVOICE_DEFAULT_ENGINE_MODE"];

      process.env["MEOWVOICE_PORT"] = "8030abc";
      expect(() => new VoiceSettings()).toThrow(/INVALID_ENV_INT/);
      process.env["MEOWVOICE_PORT"] = "70000";
      expect(() => new VoiceSettings()).toThrow(/INVALID_ENV_PORT/);
    });

    it("VoiceSettings({ hitl_hmac_secret: 'short-dev' }) succeeds in dev and fails in production", () => {
      const devCfg = new VoiceSettings({ hitl_hmac_secret: "short-dev" });
      expect(devCfg.hitl_hmac_secret).toBe("short-dev");
      expect(devCfg.environment).toBe("dev");

      expect(
        () => new VoiceSettings({ environment: "production", hitl_hmac_secret: "short-dev" }),
      ).toThrow();
      expect(
        () =>
          new VoiceSettings({
            profile: RuntimeProfile.PRODUCTION,
            hitl_hmac_secret: "short-dev",
          }),
      ).toThrow();

      // profile === PRODUCTION promotes environment to 'production' so /metrics & governance stay fail-closed
      const prodProfileCfg = new VoiceSettings({
        profile: RuntimeProfile.PRODUCTION,
        hmac_secret: "M1$qR5tW8zB3vN7xK2mP6jF4cY9hL0eD",
        hitl_hmac_secret: "K9$mP2vQ8xR4nT7wL3jF6bY1cZ5hN0qD",
        auth_bearer_token: "A7#xL9mQ2vR4nT8wP3jF6bY1cZ",
        admin_bearer_token: "B8$yM1nR3wS5pU9xQ4kG7cZ2dA",
        twilio_auth_token: "T4@pW9mK2xR7vN3qL",
        plivo_auth_token: "P5#qX8nL3yS6wM4rK",
      });
      expect(prodProfileCfg.profile).toBe(RuntimeProfile.PRODUCTION);
      expect(prodProfileCfg.environment).toBe("production");
    });

    it("CLI parseFlagValue handles --flag=value and empty string/Buffer fallbacks work", async () => {
      expect(parseFlagValue(["serve", "--host=0.0.0.0", "--port=8039"], "--host")).toBe("0.0.0.0");
      expect(parseFlagValue(["serve", "--host=0.0.0.0", "--port=8039"], "--port")).toBe("8039");
      expect(parseFlagValue(["serve", "--port", "8040"], "--port")).toBe("8040");
      expect(parseFlagValue(["eval", "--runs=2"], "--runs")).toBe("2");
      expect(parseFlagValue(["serve"], "--port")).toBeNull();
      const stdoutChunks: string[] = [];
      const stdoutSpy = vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
        stdoutChunks.push(String(chunk));
        return true;
      });
      try {
        expect(await main(["-h"])).toBe(0);
        expect(await main(["--help"])).toBe(0);
        expect(await main([])).toBe(1);
        expect(stdoutChunks.join("")).toContain("Usage: meowvoice");
      } finally {
        stdoutSpy.mockRestore();
      }

      // Empty session_id & empty Buffer user_audio fallbacks
      const rt = new MeowVoiceRuntime(new VoiceSettings());
      const ctx = await rt.createSession({ session_id: "" });
      expect(ctx.session_id.startsWith("vs_")).toBe(true);
      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "测试空音频缓冲",
        user_audio: Buffer.alloc(0),
        use_scripted: true,
      });
      expect(Number(turn["revision"])).toBeGreaterThanOrEqual(1);

      // Empty llmCandidateReply falls back to default copy
      const funnel = new OutboundHybridFunnel();
      const step = funnel.step("能否再给些折扣优惠", { llmCandidateReply: "" });
      expect(step.spoken_text.length).toBeGreaterThan(0);

      // Empty summary falls back to answer / default
      const pool = new ConcurrentToolSlotPool({ max_concurrency: 1, filler_delay_ms: 100 });
      const [, delivered] = await pool.runWithFiller({
        tool_call_id: "tc_empty_sum",
        tool_name: "lookup",
        priority: ToolPriority.NORMAL,
        taskFn: async () => ({ summary: "", answer: "非空答案" }),
      });
      expect(delivered.spoken_summary).toBe("非空答案");

      // Empty stream_token_secret falls back to derived HMAC secret
      const gov = new WsConnectionGovernor({
        expected_bearer_token: "master-tok",
        stream_token_secret: "",
      });
      const ephem = gov.issueEphemeralStreamToken({ session_id: "vs_ephem" });
      expect(gov.checkTokenValid(ephem, { session_id: "vs_ephem" })).toBe(true);
    });

    it("SixSiblingClientHub attaches per-target Bearer auth headers when allow_live_http=true", async () => {
      process.env["MEOWWIKI_JWT_SECRET"] = "wiki-secret-for-test-32bytes-minimum!!";
      process.env["MEOWRAG_JWT_SECRET"] = "rag-secret-for-test-32bytes-minimum!!";
      process.env["MEOWGATE_HMAC_SECRET"] = "gate-secret-for-test-32bytes-minimum!";
      process.env["MEOWFLOW_HMAC_SECRET"] = "flow-secret-for-test-32bytes-minimum!";

      const seen: Array<{ url: string; headers: Record<string, string> }> = [];
      const fakeFetch: typeof fetch = async (input, init) => {
        const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        const headers = (init?.headers ?? {}) as Record<string, string>;
        seen.push({ url, headers });
        return new Response(JSON.stringify({ ok: true, summary: "live-ok" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };

      const hub = new SixSiblingClientHub(new VoiceSettings(), {
        allow_live_http: true,
        fetch_impl: fakeFetch,
      });

      const wikiRes = await hub.queryMeowwikiHotBrain("check runbook");
      expect(wikiRes.mode).toBe("live_http");
      const ragRes = await hub.queryMeowragDeep("check policy");
      expect(ragRes.mode).toBe("live_http");
      const gateRes = await hub.screenWithMeowgate("route text");
      expect(gateRes.mode).toBe("live_http");
      const flowRes = await hub.executeMeowflowSop({
        session_id: "vs_flow01",
        action: "create_work_order",
        args: { priority: "high" },
        approved: true,
      });
      expect(flowRes.mode).toBe("live_http");

      expect(seen).toHaveLength(4);
      // 1. MeowWiki HS256 JWT
      const wikiAuth = seen[0]!.headers["authorization"]!;
      expect(wikiAuth.startsWith("Bearer ")).toBe(true);
      const wikiJwtParts = wikiAuth.slice(7).split(".");
      expect(wikiJwtParts).toHaveLength(3);
      const wikiPayload = JSON.parse(
        Buffer.from(wikiJwtParts[1]!, "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      expect(wikiPayload["aud"]).toBe("https://meowwiki.local/api");

      // 2. MeowRAG HS256 JWT
      const ragAuth = seen[1]!.headers["authorization"]!;
      expect(ragAuth.startsWith("Bearer ")).toBe(true);
      const ragJwtParts = ragAuth.slice(7).split(".");
      expect(ragJwtParts).toHaveLength(3);
      const ragPayload = JSON.parse(
        Buffer.from(ragJwtParts[1]!, "base64url").toString("utf8"),
      ) as Record<string, unknown>;
      expect(ragPayload["aud"]).toBe("https://meowrag.local/api");

      // 3. MeowGate signed bearer token
      const gateAuth = seen[2]!.headers["authorization"]!;
      expect(seen[2]!.headers["x-audience"]).toBe("meowgate");
      const gateClaims = verifySignedBearerToken(gateAuth, {
        secret: "gate-secret-for-test-32bytes-minimum!",
        expectedAudience: "meowgate",
      });
      expect(gateClaims.audience).toBe("meowgate");

      // 4. MeowFlow signed v1.* bearer token (no static token fallback)
      const flowAuth = seen[3]!.headers["authorization"]!;
      const flowClaims = verifySignedBearerToken(flowAuth, {
        secret: "flow-secret-for-test-32bytes-minimum!",
        expectedAudience: "https://meowflow.local/mcp",
      });
      expect(flowClaims.audience).toBe("https://meowflow.local/mcp");
    });
  });
});
