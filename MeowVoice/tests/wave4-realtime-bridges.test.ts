/**
 * Wave 4 P10 unit tests: OpenAI Realtime WS, Gemini Live WS, Twilio Media Streams, WebRTC peer & Redis store.
 */

import { describe, expect, it } from "vitest";
import { WebSocketServer } from "ws";

import { pcm16ToUlaw, synthesizeSinePcm16 } from "../src/codecs/audio.js";
import {
  AiortcWebRtcPeerBridge,
  type AsyncRedisClientLike,
  type AsyncWebSocketProtocol,
  GeminiLiveWebSocketBridge,
  OpenAIRealtimeWebSocketBridge,
  RedisVoiceSessionStore,
  TwilioMediaStreamBridge,
} from "../src/transport/realtime-bridges.js";

class FakeWebSocket implements AsyncWebSocketProtocol {
  public readonly sent: string[] = [];
  private readonly inbound: string[];
  public closed = false;

  public constructor(inbound: string[]) {
    this.inbound = [...inbound];
  }

  public async send(data: string): Promise<void> {
    this.sent.push(data);
  }

  public async recv(): Promise<string> {
    const next = this.inbound.shift();
    if (next === undefined) throw new Error("No more inbound frames");
    return next;
  }

  public async close(): Promise<void> {
    this.closed = true;
  }
}

describe("Wave 4 P10 Production Realtime Bridges", () => {
  it("OpenAI Realtime WS and Gemini Live WS wire-protocol adapters", async () => {
    const pcm = synthesizeSinePcm16(20.0, { sampleRateHz: 24000 });
    const oaiWs = new FakeWebSocket([
      JSON.stringify({ type: "input_audio_buffer.speech_started" }),
      JSON.stringify({ type: "response.audio.delta", delta: pcm.toString("base64") }),
      JSON.stringify({
        type: "response.function_call_arguments.done",
        call_id: "fc_1",
        name: "lookup_order",
        arguments: '{"id":"ord_9"}',
      }),
    ]);

    const oai = new OpenAIRealtimeWebSocketBridge({
      api_key: "sk-rt",
      connector: async (url, headers) => {
        expect(url).toContain("gpt-4o-realtime");
        expect(headers["Authorization"]).toBe("Bearer sk-rt");
        return oaiWs;
      },
    });
    await oai.connect();
    await oai.sendSessionUpdate({ instructions: "Be concise" });
    await oai.appendAudioPcm16(pcm);
    await oai.cancelResponse();
    await oai.truncateItem({ item_id: "item_1", audio_end_ms: 320 });
    await oai.sendToolOutput({ call_id: "fc_1", output: '{"status":"shipped"}' });

    const ev1 = await oai.receiveEvent();
    expect(ev1.barge_in_triggered).toBe(true);
    const ev2 = await oai.receiveEvent();
    expect(ev2.audio_pcm16).toEqual(pcm);
    const ev3 = await oai.receiveEvent();
    expect(ev3.tool_calls[0]?.["name"]).toBe("lookup_order");
    await oai.close();
    expect(oaiWs.closed).toBe(true);
    expect(oaiWs.sent.some((s) => s.includes('"response.cancel"'))).toBe(true);

    const gemWs = new FakeWebSocket([
      JSON.stringify({
        serverContent: {
          interrupted: true,
          turnComplete: false,
          modelTurn: {
            parts: [
              { text: "Hello" },
              {
                inlineData: {
                  mimeType: "audio/pcm;rate=24000",
                  data: pcm.toString("base64"),
                },
              },
            ],
          },
        },
      }),
    ]);

    const gem = new GeminiLiveWebSocketBridge({
      api_key: "gem-rt",
      connector: async (url, headers) => {
        expect(url).toContain("BidiGenerateContent");
        expect(headers["x-goog-api-key"]).toBe("gem-rt");
        return gemWs;
      },
    });
    await gem.connect();
    await gem.sendSetup({ system_instruction: "Help caller" });
    await gem.sendAudioPcm16(pcm, { sample_rate_hz: 16000 });
    const gev = await gem.receiveEvent();
    expect(gev.barge_in_triggered).toBe(true);
    expect(gev.text_delta).toBe("Hello");
    expect(gev.audio_pcm16).toEqual(pcm);
    await gem.close();
  });

  it("Twilio Media Streams bridge, WebRTC peer fail-closed & RedisVoiceSessionStore", async () => {
    const bridge = new TwilioMediaStreamBridge({ target_pcm_rate_hz: 24000 });
    const startEv = bridge.handleInboundJson(
      JSON.stringify({
        event: "start",
        start: {
          streamSid: "MZ123",
          callSid: "CA456",
          customParameters: { stream_token: "tok_secure" },
        },
      }),
    );
    expect(startEv.stream_sid).toBe("MZ123");
    expect(startEv.custom_parameters["stream_token"]).toBe("tok_secure");

    const pcm8k = synthesizeSinePcm16(20.0, { sampleRateHz: 8000 });
    const ulaw = pcm16ToUlaw(pcm8k);
    const mediaEv = bridge.handleInboundJson(
      JSON.stringify({
        event: "media",
        streamSid: "MZ123",
        media: { payload: ulaw.toString("base64") },
      }),
    );
    expect(mediaEv.pcm16_audio.byteLength).toBeGreaterThan(pcm8k.byteLength);

    const outMedia = JSON.parse(bridge.buildOutboundMediaJson(mediaEv.pcm16_audio)) as Record<
      string,
      unknown
    >;
    expect(outMedia["event"]).toBe("media");
    expect(outMedia["streamSid"]).toBe("MZ123");
    expect(JSON.parse(bridge.buildClearJson())).toEqual({ event: "clear", streamSid: "MZ123" });

    const backing = new Map<string, string>();
    const setCalls: Array<{ key: string; value: string; mode: string; ttl: number }> = [];
    const fakeRedis: AsyncRedisClientLike = {
      async set(k, v, mode, ttl) {
        setCalls.push({ key: k, value: v, mode, ttl });
        backing.set(k, v);
      },
      async get(k) {
        return backing.get(k) ?? null;
      },
      async delete(k) {
        backing.delete(k);
      },
      async aclose() {
        return;
      },
    };
    const store = new RedisVoiceSessionStore(fakeRedis);
    await store.saveSession("vs_1", { turn: 3, muted: false });
    expect(setCalls[0]).toEqual({
      key: "meowvoice:session:vs_1",
      value: JSON.stringify({ turn: 3, muted: false }),
      mode: "EX",
      ttl: 3600,
    });
    await store.saveSession("vs_2", { turn: 4 }, { ttl_seconds: 900 });
    expect(setCalls[1]?.mode).toBe("EX");
    expect(setCalls[1]?.ttl).toBe(900);
    expect(await store.loadSession("vs_1")).toEqual({ turn: 3, muted: false });
    await store.deleteSession("vs_1");
    expect(await store.loadSession("vs_1")).toBeNull();
    await store.close();

    // Optional WebRTC peer engine fails closed with actionable guidance when absent
    await expect(AiortcWebRtcPeerBridge.defaultImportWebRtc()).rejects.toThrow(/WebRTC/i);
  });

  it("defaultWsConnect rejects pending and subsequent recv() cleanly when remote WS closes", async () => {
    const wss = new WebSocketServer({ host: "127.0.0.1", port: 0 });
    try {
      await new Promise<void>((resolve, reject) => {
        wss.once("listening", () => resolve());
        wss.once("error", reject);
      });
      const addr = wss.address();
      if (!addr || typeof addr === "string") {
        throw new Error("Expected numeric WebSocketServer port");
      }
      wss.on("connection", (sock) => {
        sock.send(JSON.stringify({ type: "response.done" }));
        setTimeout(() => sock.close(1000, "bye"), 20);
      });

      const bridge = new OpenAIRealtimeWebSocketBridge({
        api_key: "sk-close-test",
        base_wss_url: `ws://127.0.0.1:${addr.port}`,
      });
      await bridge.connect();
      const ev = await bridge.receiveEvent();
      expect(ev.turn_complete).toBe(true);
      await expect(bridge.receiveEvent()).rejects.toThrow(/WebSocket closed/);
      await expect(bridge.receiveEvent()).rejects.toThrow(/WebSocket closed/);
      await bridge.close();
    } finally {
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    }
  });
});
