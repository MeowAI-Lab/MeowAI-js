/**
 * Stage 2 Semantic VAD & <200ms Atomic Barge-in Engine Tests (WP1-WP3).
 */

import { describe, expect, it } from "vitest";
import WebSocket from "ws";

import { createApp } from "../src/api/app.js";
import { synthesizeSinePcm16 } from "../src/codecs/audio.js";
import { EngineMode, VoiceSettings } from "../src/config.js";
import { NativeS2SEngine } from "../src/engines/s2s-adapter.js";
import { ProvisionalVadEngine, SemanticTurnDetector } from "../src/media-worker/vad.js";
import { AudioFormat } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import { buildSipInitialSessionPayload } from "../src/transport/telephony.js";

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

describe("Stage 2: Semantic VAD & <200ms Atomic Barge-in Engine", () => {
  it("holds incomplete mid-thought pauses, drops idle silence & recovers provisional timeout", () => {
    const detector = new SemanticTurnDetector({
      silenceEndpointMs: 260,
      incompleteTurnHoldMs: 650,
    });

    const hold = detector.evaluateEndpoint("嗯……我想查一下", { silenceMs: 300.0 });
    expect(hold.should_commit).toBe(false);
    expect(hold.semantic_incomplete).toBe(true);
    expect(hold.required_silence_ms).toBe(650);

    const commitAfterHold = detector.evaluateEndpoint("嗯……我想查一下", { silenceMs: 680.0 });
    expect(commitAfterHold.should_commit).toBe(true);

    const quick = detector.evaluateEndpoint("停一下", { silenceMs: 270.0 });
    expect(quick.should_commit).toBe(true);
    expect(quick.semantic_incomplete).toBe(false);

    const vad = new ProvisionalVadEngine({ audioFormat: new AudioFormat(), confirmMs: 320 });
    const silent = Buffer.alloc(960);
    const dSil = vad.pushAudioFrame(silent, {
      provisionalItemId: "p_sil",
      assistantIsPlaying: true,
      nowMs: 1000.0,
    });
    expect(dSil.silence_dropped).toBe(true);
    expect(vad.metrics["silence_frames_dropped"]).toBe(1);
    expect(vad.metrics["silence_bytes_saved"]).toBe(silent.byteLength);

    const loud = synthesizeSinePcm16(80.0, { sampleRateHz: 24000, amplitude: 0.4 });
    const dPause = vad.pushAudioFrame(loud, {
      provisionalItemId: "p_1",
      assistantIsPlaying: true,
      nowMs: 1100.0,
    });
    expect(dPause.action).toBe("provisional_pause");
    expect(vad.pollProvisionalTimeout({ nowMs: 1300.0 })).toBeNull();
    const dTimeout = vad.pollProvisionalTimeout({ nowMs: 1500.0 });
    expect(dTimeout).not.toBeNull();
    expect(dTimeout!.action).toBe("resume_playback_and_delete_item");
    expect(dTimeout!.false_alarm_recovered).toBe(true);

    const s2sCfg = new NativeS2SEngine().buildSessionConfigPayload({
      audioFormat: new AudioFormat(),
      systemInstructions: "test",
    });
    const td = s2sCfg["turn_detection"] as Record<string, unknown>;
    expect(td["type"]).toBe("semantic_vad");
    expect(td["interrupt_response"]).toBe(false);
    const sipCfg = buildSipInitialSessionPayload({ call_id: "sip_s2" });
    expect((sipCfg["turn_detection"] as Record<string, unknown>)["type"]).toBe("semantic_vad");
  });

  it("executes 4-action barge-in under 200ms, truncates ctx.turns & engages AEC echo guard", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings({ barge_in_sla_ms: 200 }));
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.S2S_NATIVE,
      });
      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "请帮我详细核查故障告警 402 的处理流程",
      });
      const fullText = String(turn["spoken_text"]);
      const itemId = String(turn["item_id"]);

      const res = await rt.handleBargeIn(ctx.session_id, {
        provisional_transcript: "停一下直接帮我转审批",
        played_ms: 240.0,
      });
      expect(res["action"]).toBe("commit_barge_in");
      expect(res["within_200ms_sla"]).toBe(true);
      expect(Number(res["barge_in_latency_ms"])).toBeLessThan(200.0);
      expect(res["history_truncated"]).toBe(true);
      expect((res["client_flush_command"] as Record<string, unknown>)["type"]).toBe(
        "client.audio.flush",
      );
      expect(rt.sla_governor.bargeInP90Ms()).toBeLessThan(200.0);

      const assistantTurn = ctx.turns.find((t) => t.turn_id === itemId)!;
      expect(assistantTurn.text).toBe((res["truncation"] as Record<string, unknown>)["heard_text"]);
      expect(assistantTurn.text.length).toBeLessThan(fullText.length);

      const baseThr = ctx.vad.rms_threshold;
      await rt.setClientAecStatus(ctx.session_id, { enabled: false });
      let lastRes: Record<string, unknown> = {};
      for (let idx = 0; idx < 3; idx += 1) {
        await rt.processUserTurn(ctx.session_id, { utterance: `第 ${idx} 轮对话` });
        lastRes = await rt.handleBargeIn(ctx.session_id, {
          provisional_transcript: "停一下",
          played_ms: 100.0,
        });
      }
      expect(lastRes["echo_guard_engaged"]).toBe(true);
      expect(ctx.vad.rms_threshold).toBeGreaterThan(baseThr);
    } finally {
      await rt.close();
    }
  });

  it("handles WS provisional pause, CaptureBoundary, AEC status & Bluetooth device switch", async () => {
    const settings = new VoiceSettings({
      allowed_hosts: ["testserver", "127.0.0.1", "localhost"],
      auth_bearer_token: "stage2-tok",
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);
    const hdr = { authorization: "Bearer stage2-tok" };

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const wsBase = address.replace(/^http/, "ws");
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: hdr,
        payload: { direction: "webrtc" },
      });
      const sid = String((created.json() as Record<string, unknown>)["run_id"]);

      const ws = await openWs(`${wsBase}/v1/voice/ws/${sid}`, hdr);
      try {
        ws.send(JSON.stringify({ type: "client.text", text: "故障告警 402 怎么处理？" }));
        expect((await nextWsJson(ws))["type"]).toBe("server.turn");

        const silB64 = Buffer.alloc(960).toString("base64");
        ws.send(JSON.stringify({ type: "audio.append", seq: 1, audio_b64: silB64 }));
        const silAck = await nextWsJson(ws);
        expect(silAck["type"]).toBe("server.audio_ack");
        expect(silAck["silence_dropped"]).toBe(true);

        const loudB64 = synthesizeSinePcm16(80.0, { amplitude: 0.45 }).toString("base64");
        ws.send(JSON.stringify({ type: "audio.append", seq: 2, audio_b64: loudB64 }));
        const pauseEv = await nextWsJson(ws);
        expect(pauseEv["type"]).toBe("server.provisional_pause");

        ws.send(
          JSON.stringify({
            type: "client.vad_provisional_transcript",
            transcript: "停一下",
            played_ms: 200.0,
          }),
        );
        const bargeEv = await nextWsJson(ws);
        expect(bargeEv["type"]).toBe("server.barge_in");
        const bData = bargeEv["data"] as Record<string, unknown>;
        expect(bData["action"]).toBe("commit_barge_in");
        expect(bData["history_truncated"]).toBe(true);

        ws.send(JSON.stringify({ type: "client.audio_device_changed", sample_rate_hz: 16000 }));
        const devEv = await nextWsJson(ws);
        expect(devEv["type"]).toBe("server.audio_device_changed");
        expect((devEv["data"] as Record<string, unknown>)["output_sample_rate_hz"]).toBe(16000);

        ws.send(JSON.stringify({ type: "client.aec_status", enabled: false }));
        const aecEv = await nextWsJson(ws);
        expect((aecEv["data"] as Record<string, unknown>)["client_aec_enabled"]).toBe(false);
      } finally {
        ws.close();
      }
    } finally {
      await app.close();
      await rt.close();
    }
  });
});
