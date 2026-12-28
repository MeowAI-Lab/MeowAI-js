/**
 * Stage 1 Realtime Media Transport & AV Ingestion Tests (WP1-WP4).
 */

import { describe, expect, it } from "vitest";
import WebSocket from "ws";

import { createApp } from "../src/api/app.js";
import { VideoFrameSampler } from "../src/codecs/video.js";
import { EngineMode, VoiceSettings } from "../src/config.js";
import { CrossModalTimelineAligner } from "../src/context/timeline-aligner.js";
import { CascadeProsodySplitError, StreamingTtsSession } from "../src/engines/cascade-pipeline.js";
import { AvatarDegradationController } from "../src/media-worker/avatar.js";
import { AudioFormat, AvatarRenderMode, VisualAssetOrigin } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import {
  type AsyncWebSocketProtocol,
  WebSocketStreamingTtsBridge,
} from "../src/transport/realtime-bridges.js";
import { evaluateTransportRoute, WebRtcSidebandGateway } from "../src/transport/webrtc.js";

class FakeTtsWs implements AsyncWebSocketProtocol {
  public readonly sent: string[] = [];
  private readonly _inbound: string[];
  public closed = false;

  public constructor(inbound: string[]) {
    this._inbound = [...inbound];
  }

  public async send(data: string): Promise<void> {
    this.sent.push(data);
  }

  public async recv(): Promise<string> {
    const next = this._inbound.shift();
    if (next === undefined) {
      throw new Error("EMPTY_INBOUND");
    }
    return next;
  }

  public async close(): Promise<void> {
    this.closed = true;
  }
}

function openWs(url: string, headers: Record<string, string>): Promise<WebSocket> {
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

describe("Stage 1: Realtime Media Transport & AV Frontend Integration", () => {
  it("enforces WebRTC vs WS transport policy, STUN/TURN ICE assembly, scene-change keyframes & evidence isolation", () => {
    // 1. WebRTC vs WebSocket redline
    const browserRtc = evaluateTransportRoute({ client_type: "browser", supports_webrtc: true });
    expect(browserRtc.protocol).toBe("webrtc");
    expect(browserRtc.builtin_aec_enabled).toBe(true);
    expect(browserRtc.tcp_hol_blocking_risk).toBe(false);

    const mobileFallback = evaluateTransportRoute({
      client_type: "mobile",
      supports_webrtc: false,
    });
    expect(mobileFallback.protocol).toBe("websocket");
    expect(mobileFallback.tcp_hol_blocking_risk).toBe(true);

    const sipWs = evaluateTransportRoute({ client_type: "sip_pstn", supports_webrtc: false });
    expect(sipWs.protocol).toBe("websocket");
    expect(sipWs.tcp_hol_blocking_risk).toBe(false);

    // 2. STUN + TURN ICE server assembly
    const settings = new VoiceSettings({
      webrtc_stun_urls: ["stun:stun.example.com:3478"],
      webrtc_turn_urls: ["turns:turn.example.com:5349"],
      webrtc_turn_username: "turn_user",
      webrtc_turn_credential: "turn_secret",
    });
    const ice = settings.buildWebRtcIceServers();
    expect(ice).toHaveLength(2);
    expect(ice[1]!["urls"]).toBe("turns:turn.example.com:5349");
    expect(ice[1]!["username"]).toBe("turn_user");
    const gw = new WebRtcSidebandGateway({ ice_servers: ice });
    const offer = gw.acceptOffer({
      session_id: "vs_ice",
      offer_sdp: "v=0\r\nm=audio 9 RTP/SAVPF 111\r\n",
    });
    expect(offer.ice_servers).toHaveLength(2);
    expect(offer.allowed_client_events).toContain("client.transport_stats");
    expect(offer.allowed_client_events).toContain("client.avatar_degraded");

    // 3. Auto scene-change detection bypasses FPS throttle + AI diagram revision cache isolation
    const sampler = new VideoFrameSampler("vs_scene", {
      targetFps: 1.0,
      phashDedupThreshold: 0.98,
      sceneChangeThreshold: 0.7,
      enableAutoSceneChange: true,
    });
    const lumaA = [...Array<number>(32).fill(0), ...Array<number>(32).fill(255)];
    const lumaB = [...Array<number>(32).fill(255), ...Array<number>(32).fill(0)];
    const f1 = sampler.ingestFrame({
      frameBytes: Buffer.from("frame_a_bytes"),
      width: 640,
      height: 480,
      timestampMs: 1000.0,
      lumaPixels: lumaA,
      businessKey: "CLAIM-900",
      revision: 1,
    });
    expect(f1).not.toBeNull();
    expect(f1!.captured_ts_ms).toBe(1000.0);
    expect(f1!.business_key).toBe("CLAIM-900");

    // Only 200ms later (<1000ms FPS interval), abrupt scene change auto-accepted!
    const f2 = sampler.ingestFrame({
      frameBytes: Buffer.from("frame_b_bytes"),
      width: 640,
      height: 480,
      timestampMs: 1200.0,
      lumaPixels: lumaB,
      businessKey: "CLAIM-900",
      revision: 1,
    });
    expect(f2).not.toBeNull();
    expect(f2!.scene_changed).toBe(true);

    // AI diagram cached per revision & physically isolated from real evidence
    const [d1, hit1] = sampler.getOrCacheAiDiagram({
      revision: 1,
      frameBytes: Buffer.from("diagram_v1"),
      width: 512,
      height: 512,
      timestampMs: 1500.0,
      businessKey: "CLAIM-900",
      caption: "accident sketch rev 1",
    });
    const [d2, hit2] = sampler.getOrCacheAiDiagram({
      revision: 1,
      frameBytes: Buffer.from("diagram_v1_dup"),
      width: 512,
      height: 512,
      timestampMs: 1600.0,
      businessKey: "CLAIM-900",
    });
    expect(hit1).toBe(false);
    expect(hit2).toBe(true);
    expect(d1.frame_id).toBe(d2.frame_id);
    expect(sampler.evidence_snapshots).toHaveLength(2);
    expect(sampler.ai_diagrams).toHaveLength(1);
    expect(
      sampler.evidence_snapshots.every((a) => a.origin === VisualAssetOrigin.EVIDENCE_SNAPSHOT),
    ).toBe(true);
  });

  it("enforces single-connection WS Streaming TTS & CascadeProsodySplitError guard", async () => {
    const audioB64 = Buffer.from(new Uint8Array(80).fill(1)).toString("base64");
    const fakeWs = new FakeTtsWs([JSON.stringify({ audio_b64: audioB64 })]);

    const bridge = new WebSocketStreamingTtsBridge({
      wss_url: "wss://tts.example.com/v1/stream",
      api_key: "tts-key",
      connector: async () => fakeWs,
    });
    await bridge.connect();
    await bridge.sendTextChunk("您好，");
    await bridge.sendTextChunk("我来为您连续播报完整方案。");
    await bridge.flush();
    const chunk = await bridge.receiveAudioChunk();
    expect(chunk.byteLength).toBe(80);
    expect(bridge.first_audio_ms).not.toBeNull();
    expect(bridge.first_audio_ms!).toBeGreaterThanOrEqual(0);
    expect(bridge.single_connection_verified).toBe(true);

    await expect(bridge.sendTextChunk("拆句重发")).rejects.toThrow("PROSODY REDLINE");
    await bridge.cancel();
    expect(fakeWs.closed).toBe(true);

    const sess = new StreamingTtsSession(new AudioFormat(), "cas_1");
    async function* gen(): AsyncGenerator<string> {
      yield "第一块";
      yield "第二块";
    }
    const chunks = await sess.pipeTokenStream(gen());
    expect(chunks).toHaveLength(2);
    expect(sess.first_audio_ms).not.toBeNull();
    await expect(sess.pipeTokenStream(gen())).rejects.toBeInstanceOf(CascadeProsodySplitError);
  });

  it("manages avatar H.264/AAC MSE degradation with hysteresis and cross-modal clock-drift alignment", () => {
    const avatar = new AvatarDegradationController({
      max_packet_loss_pct: 5.0,
      max_jitter_ms: 80.0,
      recovery_hysteresis_polls: 2,
    });
    expect(avatar.allowVideoTrack()).toBe(true);

    const tLoss = avatar.evaluateNetworkStats({ packet_loss_pct: 8.5, jitter_ms: 40.0 });
    expect(tLoss.changed).toBe(true);
    expect(tLoss.current_mode).toBe(AvatarRenderMode.AUDIO_ONLY_FALLBACK);
    expect(tLoss.audio_track_preserved).toBe(true);
    expect(avatar.allowVideoTrack()).toBe(false);

    // Needs 2 consecutive healthy polls to recover
    expect(avatar.evaluateNetworkStats({ packet_loss_pct: 0.5, jitter_ms: 15.0 }).changed).toBe(
      false,
    );
    const tRec = avatar.evaluateNetworkStats({ packet_loss_pct: 0.5, jitter_ms: 15.0 });
    expect(tRec.changed).toBe(true);
    expect(tRec.current_mode).toBe(AvatarRenderMode.AVATAR_H264_MSE);

    // MSE decode error locks avatar off until browser resets MSE buffer
    const tDec = avatar.reportMseDecodeError("h264_codec_unsupported");
    expect(tDec.current_mode).toBe(AvatarRenderMode.AUDIO_ONLY_FALLBACK);
    expect(avatar.evaluateNetworkStats({ packet_loss_pct: 0.0, jitter_ms: 5.0 }).changed).toBe(
      false,
    );
    expect(avatar.resetDecodeErrorLock().current_mode).toBe(AvatarRenderMode.AVATAR_H264_MSE);

    // Cross-modal timeline alignment with +8000ms camera drift
    const aligner = new CrossModalTimelineAligner({ window_ms: 3000 });
    aligner.registerClockOffset("edge_cam_01", 8000.0);
    for (let idx = 0; idx < 5; idx += 1) {
      const baseTs = 100_000.0 + idx * 20_000.0;
      aligner.recordEvent({
        business_key: "CLAIM-100",
        modality: "audio_turn",
        source_id: "voice_audio",
        raw_ts_ms: baseTs,
        revision: idx + 1,
      });
      aligner.recordEvent({
        business_key: "CLAIM-100",
        modality: "video_evidence",
        source_id: "edge_cam_01",
        raw_ts_ms: baseTs + 8500.0,
        revision: idx + 1,
        payload: { frame_id: `frm_${idx}` },
      });
    }
    const rawRate = aligner.computeMatchRate({
      business_key: "CLAIM-100",
      use_calibrated_timestamps: false,
    });
    const calRate = aligner.computeMatchRate({
      business_key: "CLAIM-100",
      use_calibrated_timestamps: true,
    });
    expect(rawRate).toBe(0.0);
    expect(calRate).toBe(1.0);
    const bundle = aligner.queryAlignedBundle({
      business_key: "CLAIM-100",
      center_ts_ms: 100_000.0,
    });
    expect(bundle.audio_turns).toHaveLength(1);
    expect(bundle.evidence_snapshots).toHaveLength(1);
    expect(bundle.ai_diagrams).toHaveLength(0);
  });

  it("integrates REST video/evidence/hangup and live WS media dispatch, stats jitter & avatar shedding", async () => {
    const settings = new VoiceSettings({
      allowed_hosts: ["testserver", "127.0.0.1", "localhost"],
      auth_bearer_token: "stage1-tok",
      webrtc_turn_urls: ["turns:turn.example.com:5349"],
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);
    const hdr = { authorization: "Bearer stage1-tok" };

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const wsBase = address.replace(/^http/, "ws");

      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: hdr,
        payload: { direction: "webrtc", engine_mode: EngineMode.MULTIMODAL_LIVE_TEAM },
      });
      expect(created.statusCode).toBe(200);
      const sid = String((created.json() as Record<string, unknown>)["run_id"]);

      // WebRTC offer includes TURN ICE server & hangup releases active call
      const offer = await app.inject({
        method: "POST",
        url: "/v1/voice/webrtc/offer",
        headers: hdr,
        payload: { session_id: sid, sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" },
      });
      expect(offer.statusCode).toBe(200);
      const offerBody = offer.json() as Record<string, unknown>;
      expect(offerBody["ice_servers"]).toHaveLength(2);
      const callId = String(offerBody["call_id"]);

      const hangup = await app.inject({
        method: "POST",
        url: "/v1/voice/webrtc/hangup",
        headers: hdr,
        payload: { session_id: sid, call_id: callId },
      });
      expect(hangup.statusCode).toBe(200);
      expect((hangup.json() as Record<string, unknown>)["hung_up"]).toBe(true);

      // REST video frame ingestion + evidence physical segregation
      const rawA = Buffer.from(Array.from({ length: 256 }, (_, i) => i % 128));
      const rawB = Buffer.from(Array.from({ length: 256 }, (_, i) => 127 - (i % 128)));
      const fb64A = rawA.toString("base64");
      const fb64B = rawB.toString("base64");

      const v1 = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/video/frame`,
        headers: hdr,
        payload: {
          frame_b64: fb64A,
          width: 640,
          height: 480,
          timestamp_ms: 1000.0,
          origin: "evidence_snapshot",
          caption: "damaged bumper photo",
        },
      });
      expect(v1.statusCode).toBe(200);
      expect((v1.json() as Record<string, unknown>)["accepted"]).toBe(true);

      const v2 = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/video/frame`,
        headers: hdr,
        payload: {
          frame_b64: fb64B,
          width: 512,
          height: 512,
          timestamp_ms: 2500.0,
          origin: "ai_diagram",
          caption: "ai schematic",
        },
      });
      expect(v2.statusCode).toBe(200);
      expect((v2.json() as Record<string, unknown>)["accepted"]).toBe(true);

      const ev = await app.inject({
        method: "GET",
        url: `/v1/sessions/${sid}/evidence?center_ts_ms=1500&window_ms=3000`,
        headers: hdr,
      });
      expect(ev.statusCode).toBe(200);
      const evBody = ev.json() as Record<string, unknown>;
      expect(evBody["evidence_snapshots"]).toHaveLength(1);
      expect(evBody["ai_diagrams"]).toHaveLength(1);
      const aligned = evBody["aligned_bundle"] as Record<string, unknown>;
      expect(aligned["evidence_snapshots"]).toHaveLength(1);
      expect(aligned["ai_diagrams"]).toHaveLength(1);

      // WS real dispatch: DTMF, transport_stats (jitter + avatar degradation), video shedding & real jitter in waterfall
      const ws = await openWs(`${wsBase}/v1/voice/ws/${sid}`, hdr);
      try {
        ws.send(JSON.stringify({ type: "client.dtmf", digit: "4", now_ms: 100.0 }));
        const dtmf1 = await nextWsJson(ws);
        expect(dtmf1["flushed"]).toBe(false);

        ws.send(JSON.stringify({ type: "client.dtmf", digit: "#", now_ms: 200.0 }));
        const dtmf2 = await nextWsJson(ws);
        expect(dtmf2["flushed"]).toBe(true);
        expect(dtmf2["digits"]).toBe("4");

        ws.send(
          JSON.stringify({
            type: "client.transport_stats",
            jitter_ms: 95.0,
            packet_loss_pct: 7.2,
            rtt_ms: 180.0,
          }),
        );
        const statsRes = await nextWsJson(ws);
        const statsData = statsRes["data"] as Record<string, unknown>;
        const avatarState = statsData["avatar_state"] as Record<string, unknown>;
        expect(avatarState["mode"]).toBe("audio_only_fallback");

        // Subsequent camera frame is gracefully shed while audio call stays live
        ws.send(
          JSON.stringify({
            type: "client.video_frame",
            frame_b64: fb64A,
            width: 640,
            height: 480,
            timestamp_ms: 4000.0,
          }),
        );
        const shedRes = await nextWsJson(ws);
        const shedData = shedRes["data"] as Record<string, unknown>;
        expect(shedData["accepted"]).toBe(false);
        expect(shedData["audio_track_preserved"]).toBe(true);

        // Turn waterfall picks up real measured transport jitter (95.0ms)!
        ws.send(JSON.stringify({ type: "client.text", text: "继续语音沟通" }));
        const turnRes = await nextWsJson(ws);
        const turnData = turnRes["data"] as Record<string, unknown>;
        const wf = turnData["waterfall"] as Record<string, unknown>;
        expect(wf["transport_jitter_ms"]).toBe(95.0);
      } finally {
        ws.close();
      }
    } finally {
      await app.close();
      await rt.close();
    }
  });
});
