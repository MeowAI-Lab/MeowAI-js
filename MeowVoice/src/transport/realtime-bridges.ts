/**
 * Wave 4 P10: Production Realtime Voice Transport Bridges.
 *
 * Reusable plug-and-play production adapters for any voice/telephony project:
 * 1. `OpenAIRealtimeWebSocketBridge`: OpenAI Realtime API WS wire protocol + barge-in `response.cancel`.
 * 2. `GeminiLiveWebSocketBridge`: Gemini Multimodal Live BidiGenerateContent WS wire protocol.
 * 3. `TwilioMediaStreamBridge`: Twilio `<Stream>` WS μ-law 8kHz <-> PCM16 bidirectional bridge + `clear`/`mark`.
 * 4. `WebRtcPeerBridge`: Lazy-imported WebRTC RTCPeerConnection SDP negotiation bridge.
 * 5. `RedisVoiceSessionStore`: Async Redis cross-replica voice session store.
 */

import WebSocket from "ws";

import { pcm16ToUlaw, resamplePcm16, ulawToPcm16 } from "../codecs/audio.js";
import { MAX_SDP_BYTES, WebRtcSignalingError } from "./webrtc.js";

export interface AsyncWebSocketProtocol {
  send(data: string): Promise<void>;
  recv(): Promise<string | Buffer>;
  close(): Promise<void>;
}

export interface WsConnectOptions {
  connect_timeout_ms?: number;
  max_inbox_size?: number;
}

export type WsConnector = (
  url: string,
  headers: Record<string, string>,
  options?: WsConnectOptions,
) => Promise<AsyncWebSocketProtocol>;

const DEFAULT_WS_CONNECT_TIMEOUT_MS = 10_000;
const DEFAULT_WS_MAX_INBOX_SIZE = 1_024;

async function defaultWsConnect(
  url: string,
  headers: Record<string, string>,
  options: WsConnectOptions = {},
): Promise<AsyncWebSocketProtocol> {
  const connectTimeoutMs = Math.max(50, options.connect_timeout_ms ?? DEFAULT_WS_CONNECT_TIMEOUT_MS);
  const maxInboxSize = Math.max(1, options.max_inbox_size ?? DEFAULT_WS_MAX_INBOX_SIZE);

  return new Promise<AsyncWebSocketProtocol>((resolve, reject) => {
    const ws = new WebSocket(url, { headers, handshakeTimeout: connectTimeoutMs });
    const inbox: Array<string | Buffer> = [];
    const waiters: Array<{
      resolve: (msg: string | Buffer) => void;
      reject: (err: Error) => void;
    }> = [];
    let opened = false;
    let settled = false;
    let terminalError: Error | null = null;

    const clearTimer = (): void => {
      clearTimeout(connectTimer);
    };

    const failPending = (err: Error): void => {
      if (!terminalError) {
        terminalError = err;
      }
      while (waiters.length > 0) {
        const w = waiters.shift()!;
        w.reject(terminalError);
      }
    };

    const connectTimer = setTimeout(() => {
      if (!opened && !settled) {
        settled = true;
        const timeoutErr = new Error(`WebSocket connect timed out after ${connectTimeoutMs}ms`);
        failPending(timeoutErr);
        try {
          ws.terminate();
        } catch {
          // Ignore terminate errors on half-open sockets
        }
        reject(timeoutErr);
      }
    }, connectTimeoutMs);
    connectTimer.unref?.();

    ws.on("message", (raw: WebSocket.RawData, isBinary: boolean) => {
      const buf = Buffer.isBuffer(raw)
        ? raw
        : Array.isArray(raw)
          ? Buffer.concat(raw)
          : Buffer.from(raw);
      const payload: string | Buffer = isBinary ? buf : buf.toString("utf8");
      const w = waiters.shift();
      if (w) {
        w.resolve(payload);
      } else {
        if (inbox.length >= maxInboxSize) {
          inbox.shift();
        }
        inbox.push(payload);
      }
    });

    ws.on("error", (err: Error) => {
      clearTimer();
      const normalized = err instanceof Error ? err : new Error(String(err));
      if (!opened && !settled) {
        settled = true;
        reject(normalized);
      }
      failPending(normalized);
    });

    ws.on("close", (code: number, reasonBuf: Buffer) => {
      clearTimer();
      const reason = reasonBuf.toString("utf8");
      const closeErr = new Error(
        `WebSocket closed (code=${code}${reason ? `, reason=${reason}` : ""})`,
      );
      if (!opened && !settled) {
        settled = true;
        reject(closeErr);
      }
      failPending(closeErr);
    });

    ws.once("open", () => {
      clearTimer();
      if (settled) {
        try {
          ws.close();
        } catch {
          // Ignore close after timeout
        }
        return;
      }
      opened = true;
      settled = true;
      resolve({
        async send(data: string): Promise<void> {
          if (terminalError) {
            throw terminalError;
          }
          await new Promise<void>((res, rej) => {
            ws.send(data, (err) => (err ? rej(err) : res()));
          });
        },
        async recv(): Promise<string | Buffer> {
          if (inbox.length > 0) {
            return inbox.shift()!;
          }
          if (terminalError) {
            throw terminalError;
          }
          return new Promise<string | Buffer>((res, rej) => {
            waiters.push({ resolve: res, reject: rej });
          });
        },
        async close(): Promise<void> {
          inbox.length = 0;
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
            ws.close();
          }
        },
      });
    });
  });
}

export interface ParsedRealtimeEvent {
  readonly provider: string;
  readonly event_type: string;
  readonly audio_pcm16: Buffer;
  readonly text_delta: string;
  readonly barge_in_triggered: boolean;
  readonly turn_complete: boolean;
  readonly tool_calls: ReadonlyArray<Record<string, unknown>>;
  readonly raw: Record<string, unknown>;
}

function createParsedRealtimeEvent(
  input: Partial<ParsedRealtimeEvent> & Pick<ParsedRealtimeEvent, "provider" | "event_type">,
): ParsedRealtimeEvent {
  return Object.freeze({
    provider: input.provider,
    event_type: input.event_type,
    audio_pcm16: input.audio_pcm16 ?? Buffer.alloc(0),
    text_delta: input.text_delta ?? "",
    barge_in_triggered: input.barge_in_triggered ?? false,
    turn_complete: input.turn_complete ?? false,
    tool_calls: input.tool_calls ?? [],
    raw: input.raw ?? {},
  });
}

/**
 * Real OpenAI Realtime WebSocket wire-protocol adapter (`wss://api.openai.com/v1/realtime`).
 */
export class OpenAIRealtimeWebSocketBridge {
  public readonly api_key: string;
  public readonly model: string;
  public readonly base_wss_url: string;
  public readonly connect_timeout_ms: number;
  private readonly _max_inbox_size: number;
  private readonly _connector: WsConnector;
  private _ws: AsyncWebSocketProtocol | null = null;

  public constructor(input: {
    api_key: string;
    model?: string;
    base_wss_url?: string;
    connect_timeout_ms?: number;
    max_inbox_size?: number;
    connector?: WsConnector | null;
  }) {
    this.api_key = input.api_key;
    this.model = input.model ?? "gpt-4o-realtime-preview";
    this.base_wss_url = input.base_wss_url ?? "wss://api.openai.com/v1/realtime";
    this.connect_timeout_ms = Math.max(50, input.connect_timeout_ms ?? DEFAULT_WS_CONNECT_TIMEOUT_MS);
    this._max_inbox_size = Math.max(1, input.max_inbox_size ?? DEFAULT_WS_MAX_INBOX_SIZE);
    this._connector = input.connector ?? defaultWsConnect;
  }

  public async connect(): Promise<void> {
    const url = `${this.base_wss_url}?model=${encodeURIComponent(this.model)}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.api_key}`,
      "OpenAI-Beta": "realtime=v1",
    };
    this._ws = await this._connector(url, headers, {
      connect_timeout_ms: this.connect_timeout_ms,
      max_inbox_size: this._max_inbox_size,
    });
  }

  private requireWs(): AsyncWebSocketProtocol {
    if (!this._ws) {
      throw new Error("OpenAIRealtimeWebSocketBridge is not connected.");
    }
    return this._ws;
  }

  public async sendSessionUpdate(input: {
    instructions: string;
    voice?: string;
    input_audio_format?: string;
    output_audio_format?: string;
    tools?: Array<Record<string, unknown>> | null;
    truncation_retention_ratio?: number;
  }): Promise<void> {
    const ratio = Math.max(0.3, Math.min(0.9, input.truncation_retention_ratio ?? 0.7));
    const payload = {
      type: "session.update",
      session: {
        instructions: input.instructions,
        voice: input.voice ?? "alloy",
        input_audio_format: input.input_audio_format ?? "pcm16",
        output_audio_format: input.output_audio_format ?? "pcm16",
        modalities: ["audio", "text"],
        truncation: {
          type: "retention_ratio",
          retention_ratio: ratio,
        },
        tools: input.tools ?? [],
      },
    };
    await this.requireWs().send(JSON.stringify(payload));
  }

  public async appendAudioPcm16(pcmBytes: Uint8Array | Buffer): Promise<void> {
    const payload = {
      type: "input_audio_buffer.append",
      audio: Buffer.from(pcmBytes).toString("base64"),
    };
    await this.requireWs().send(JSON.stringify(payload));
  }

  /** Emit immediate server-side `response.cancel` on user barge-in. */
  public async cancelResponse(): Promise<void> {
    await this.requireWs().send(JSON.stringify({ type: "response.cancel" }));
  }

  /** Align server conversation history to actual client heard milliseconds. */
  public async truncateItem(input: { item_id: string; audio_end_ms: number }): Promise<void> {
    const payload = {
      type: "conversation.item.truncate",
      item_id: input.item_id,
      content_index: 0,
      audio_end_ms: Math.max(0, Math.trunc(input.audio_end_ms)),
    };
    await this.requireWs().send(JSON.stringify(payload));
  }

  public async sendToolOutput(input: { call_id: string; output: string }): Promise<void> {
    await this.requireWs().send(
      JSON.stringify({
        type: "conversation.item.create",
        item: {
          type: "function_call_output",
          call_id: input.call_id,
          output: input.output,
        },
      }),
    );
    await this.requireWs().send(JSON.stringify({ type: "response.create" }));
  }

  public static parseServerEvent(rawFrame: string | Uint8Array | Buffer): ParsedRealtimeEvent {
    const text =
      typeof rawFrame === "string" ? rawFrame : Buffer.from(rawFrame).toString("utf8");
    const obj = JSON.parse(text) as Record<string, unknown>;
    const evType = String(obj["type"] ?? "unknown");

    if (evType === "response.audio.delta") {
      const deltaStr = typeof obj["delta"] === "string" ? obj["delta"] : "";
      const audio = deltaStr ? Buffer.from(deltaStr, "base64") : Buffer.alloc(0);
      return createParsedRealtimeEvent({
        provider: "openai",
        event_type: evType,
        audio_pcm16: audio,
        raw: obj,
      });
    }
    if (evType === "response.audio_transcript.delta" || evType === "response.text.delta") {
      return createParsedRealtimeEvent({
        provider: "openai",
        event_type: evType,
        text_delta: String(obj["delta"] ?? ""),
        raw: obj,
      });
    }
    if (evType === "input_audio_buffer.speech_started") {
      return createParsedRealtimeEvent({
        provider: "openai",
        event_type: evType,
        barge_in_triggered: true,
        raw: obj,
      });
    }
    if (evType === "response.function_call_arguments.done") {
      const call: Record<string, unknown> = {
        call_id: String(obj["call_id"] ?? ""),
        name: String(obj["name"] ?? ""),
        arguments: String(obj["arguments"] ?? "{}"),
      };
      return createParsedRealtimeEvent({
        provider: "openai",
        event_type: evType,
        tool_calls: [call],
        raw: obj,
      });
    }
    if (evType === "response.done") {
      return createParsedRealtimeEvent({
        provider: "openai",
        event_type: evType,
        turn_complete: true,
        raw: obj,
      });
    }
    return createParsedRealtimeEvent({ provider: "openai", event_type: evType, raw: obj });
  }

  public async receiveEvent(): Promise<ParsedRealtimeEvent> {
    const frame = await this.requireWs().recv();
    return OpenAIRealtimeWebSocketBridge.parseServerEvent(frame);
  }

  public async close(): Promise<void> {
    if (this._ws) {
      await this._ws.close();
      this._ws = null;
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

/**
 * Real Gemini Multimodal Live API (`BidiGenerateContent`) WebSocket wire-protocol adapter.
 */
export class GeminiLiveWebSocketBridge {
  public static readonly DEFAULT_WSS_URL =
    "wss://generativelanguage.googleapis.com/ws/" +
    "google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

  public readonly api_key: string;
  public readonly model: string;
  public readonly wss_url: string;
  public readonly connect_timeout_ms: number;
  private readonly _max_inbox_size: number;
  private readonly _connector: WsConnector;
  private _ws: AsyncWebSocketProtocol | null = null;

  public constructor(input: {
    api_key: string;
    model?: string;
    wss_url?: string;
    connect_timeout_ms?: number;
    max_inbox_size?: number;
    connector?: WsConnector | null;
  }) {
    this.api_key = input.api_key;
    this.model = input.model ?? "models/gemini-2.5-flash-native-audio-preview";
    this.wss_url = input.wss_url ?? GeminiLiveWebSocketBridge.DEFAULT_WSS_URL;
    this.connect_timeout_ms = Math.max(50, input.connect_timeout_ms ?? DEFAULT_WS_CONNECT_TIMEOUT_MS);
    this._max_inbox_size = Math.max(1, input.max_inbox_size ?? DEFAULT_WS_MAX_INBOX_SIZE);
    this._connector = input.connector ?? defaultWsConnect;
  }

  public async connect(): Promise<void> {
    const headers: Record<string, string> = this.api_key ? { "x-goog-api-key": this.api_key } : {};
    this._ws = await this._connector(this.wss_url, headers, {
      connect_timeout_ms: this.connect_timeout_ms,
      max_inbox_size: this._max_inbox_size,
    });
  }

  private requireWs(): AsyncWebSocketProtocol {
    if (!this._ws) {
      throw new Error("GeminiLiveWebSocketBridge is not connected.");
    }
    return this._ws;
  }

  public async sendSetup(input: {
    system_instruction: string;
    tools?: Array<Record<string, unknown>> | null;
  }): Promise<void> {
    const setupObj: Record<string, unknown> = {
      model: this.model,
      generationConfig: { responseModalities: ["AUDIO"] },
      systemInstruction: { parts: [{ text: input.system_instruction }] },
    };
    if (input.tools && input.tools.length > 0) {
      setupObj["tools"] = input.tools;
    }
    await this.requireWs().send(JSON.stringify({ setup: setupObj }));
  }

  public async sendAudioPcm16(
    pcmBytes: Uint8Array | Buffer,
    options: { sample_rate_hz?: number } = {},
  ): Promise<void> {
    const rate = options.sample_rate_hz ?? 16000;
    const payload = {
      realtimeInput: {
        mediaChunks: [
          {
            mimeType: `audio/pcm;rate=${rate}`,
            data: Buffer.from(pcmBytes).toString("base64"),
          },
        ],
      },
    };
    await this.requireWs().send(JSON.stringify(payload));
  }

  public async sendToolResponse(input: {
    function_responses: Array<Record<string, unknown>>;
  }): Promise<void> {
    await this.requireWs().send(
      JSON.stringify({ toolResponse: { functionResponses: input.function_responses } }),
    );
  }

  public static parseServerEvent(rawFrame: string | Uint8Array | Buffer): ParsedRealtimeEvent {
    const text =
      typeof rawFrame === "string" ? rawFrame : Buffer.from(rawFrame).toString("utf8");
    const obj = JSON.parse(text) as Record<string, unknown>;
    const serverContent = (obj["serverContent"] as Record<string, unknown> | undefined) ?? null;
    const toolCall = (obj["toolCall"] as Record<string, unknown> | undefined) ?? null;

    if (toolCall && Object.keys(toolCall).length > 0) {
      const rawFcs = Array.isArray(toolCall["functionCalls"]) ? toolCall["functionCalls"] : [];
      const fcs = rawFcs
        .filter((fc): fc is Record<string, unknown> => fc !== null && typeof fc === "object")
        .map((fc) => ({ ...fc }));
      return createParsedRealtimeEvent({
        provider: "gemini",
        event_type: "toolCall",
        tool_calls: fcs,
        raw: obj,
      });
    }

    if (serverContent && Object.keys(serverContent).length > 0) {
      const interrupted = Boolean(serverContent["interrupted"]);
      const turnComplete = Boolean(serverContent["turnComplete"]);
      const audioChunks: Buffer[] = [];
      const textChunks: string[] = [];
      const modelTurn = (serverContent["modelTurn"] as Record<string, unknown> | undefined) ?? {};
      const parts = Array.isArray(modelTurn["parts"]) ? modelTurn["parts"] : [];
      for (const part of parts) {
        if (part === null || typeof part !== "object") continue;
        const p = part as Record<string, unknown>;
        if ("text" in p && p["text"] != null) {
          textChunks.push(String(p["text"]));
        }
        const inline = (p["inlineData"] as Record<string, unknown> | undefined) ?? null;
        if (
          inline &&
          typeof inline["data"] === "string" &&
          String(inline["mimeType"] ?? "").startsWith("audio/")
        ) {
          audioChunks.push(Buffer.from(inline["data"], "base64"));
        }
      }
      return createParsedRealtimeEvent({
        provider: "gemini",
        event_type: "serverContent",
        audio_pcm16: Buffer.concat(audioChunks),
        text_delta: textChunks.join(""),
        barge_in_triggered: interrupted,
        turn_complete: turnComplete,
        raw: obj,
      });
    }

    return createParsedRealtimeEvent({ provider: "gemini", event_type: "control", raw: obj });
  }

  public async receiveEvent(): Promise<ParsedRealtimeEvent> {
    const frame = await this.requireWs().recv();
    return GeminiLiveWebSocketBridge.parseServerEvent(frame);
  }

  public async close(): Promise<void> {
    if (this._ws) {
      await this._ws.close();
      this._ws = null;
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export interface TwilioMediaStreamEvent {
  readonly event_type: string;
  readonly stream_sid: string;
  readonly call_sid: string;
  readonly custom_parameters: Record<string, string>;
  readonly pcm16_audio: Buffer;
  readonly mark_name: string;
}

/**
 * Bidirectional Twilio `<Stream>` WebSocket codec & barge-in `clear` bridge (8kHz u-law <-> PCM16).
 */
export class TwilioMediaStreamBridge {
  public readonly target_pcm_rate_hz: number;
  public stream_sid = "";
  public call_sid = "";
  public custom_parameters: Record<string, string> = {};

  public constructor(options: { target_pcm_rate_hz?: number } = {}) {
    this.target_pcm_rate_hz = options.target_pcm_rate_hz ?? 24000;
  }

  public handleInboundJson(rawJson: string): TwilioMediaStreamEvent {
    const obj = JSON.parse(rawJson) as Record<string, unknown>;
    const ev = String(obj["event"] ?? "unknown");
    if (ev === "start") {
      const start = (obj["start"] as Record<string, unknown> | undefined) ?? {};
      this.stream_sid = String(start["streamSid"] ?? obj["streamSid"] ?? "");
      this.call_sid = String(start["callSid"] ?? "");
      const rawParams = (start["customParameters"] as Record<string, unknown> | undefined) ?? {};
      this.custom_parameters = Object.fromEntries(
        Object.entries(rawParams).map(([k, v]) => [String(k), String(v)]),
      );
      return {
        event_type: "start",
        stream_sid: this.stream_sid,
        call_sid: this.call_sid,
        custom_parameters: { ...this.custom_parameters },
        pcm16_audio: Buffer.alloc(0),
        mark_name: "",
      };
    }
    if (ev === "media") {
      const media = (obj["media"] as Record<string, unknown> | undefined) ?? {};
      const payloadB64 = String(media["payload"] ?? "");
      const ulaw = payloadB64 ? Buffer.from(payloadB64, "base64") : Buffer.alloc(0);
      const pcm8k = ulawToPcm16(ulaw);
      const pcmOut =
        this.target_pcm_rate_hz !== 8000
          ? resamplePcm16(pcm8k, 8000, this.target_pcm_rate_hz)
          : pcm8k;
      return {
        event_type: "media",
        stream_sid: String(obj["streamSid"] ?? this.stream_sid),
        call_sid: "",
        custom_parameters: {},
        pcm16_audio: pcmOut,
        mark_name: "",
      };
    }
    if (ev === "mark") {
      const mark = (obj["mark"] as Record<string, unknown> | undefined) ?? {};
      return {
        event_type: "mark",
        stream_sid: String(obj["streamSid"] ?? this.stream_sid),
        call_sid: "",
        custom_parameters: {},
        pcm16_audio: Buffer.alloc(0),
        mark_name: String(mark["name"] ?? ""),
      };
    }
    return {
      event_type: ev,
      stream_sid: String(obj["streamSid"] ?? this.stream_sid),
      call_sid: "",
      custom_parameters: {},
      pcm16_audio: Buffer.alloc(0),
      mark_name: "",
    };
  }

  public buildOutboundMediaJson(
    pcm16Bytes: Uint8Array | Buffer,
    options: { src_rate_hz?: number | null } = {},
  ): string {
    const rate = options.src_rate_hz ?? this.target_pcm_rate_hz;
    const pcm8k = rate !== 8000 ? resamplePcm16(pcm16Bytes, rate, 8000) : Buffer.from(pcm16Bytes);
    const ulaw = pcm16ToUlaw(pcm8k);
    return JSON.stringify({
      event: "media",
      streamSid: this.stream_sid,
      media: { payload: ulaw.toString("base64") },
    });
  }

  /** Emit Twilio `<Stream>` `clear` frame to instantly drop buffered speaker audio on barge-in. */
  public buildClearJson(): string {
    return JSON.stringify({ event: "clear", streamSid: this.stream_sid });
  }

  public buildMarkJson(markName: string): string {
    return JSON.stringify({
      event: "mark",
      streamSid: this.stream_sid,
      mark: { name: markName },
    });
  }
}

export interface WebRtcPeerConnectionLike {
  localDescription: { type: string; sdp: string };
  setRemoteDescription(desc: unknown): Promise<void>;
  createAnswer(): Promise<unknown>;
  setLocalDescription(desc: unknown): Promise<void>;
  close(): Promise<void>;
}

export interface WebRtcPeerModuleLike {
  RTCPeerConnection: new (config?: {
    iceServers?: Array<Record<string, string>>;
  }) => WebRtcPeerConnectionLike;
  RTCSessionDescription: new (init: { sdp: string; type: string }) => unknown;
}

/**
 * Lazy-imported WebRTC PeerConnection bridge (supports optional `werift` / injected peer engine).
 */
export class WebRtcPeerBridge {
  private readonly _peers = new Map<string, WebRtcPeerConnectionLike>();
  private readonly _module_loader: () => Promise<WebRtcPeerModuleLike>;

  public constructor(options: { module_loader?: () => Promise<WebRtcPeerModuleLike> } = {}) {
    this._module_loader = options.module_loader ?? WebRtcPeerBridge.defaultImportWebRtc;
  }

  public get active_peer_count(): number {
    return this._peers.size;
  }

  public static async defaultImportWebRtc(): Promise<WebRtcPeerModuleLike> {
    try {
      const modName = "werift";
      const mod = (await import(modName)) as unknown as WebRtcPeerModuleLike;
      return mod;
    } catch (err) {
      throw new Error(
        "A WebRTC peer engine (e.g. `werift`) is required for real WebRTC media peers. " +
          "Install an optional WebRTC engine in MeowVoice.",
        { cause: err },
      );
    }
  }

  public async negotiateOffer(input: {
    call_id: string;
    offer_sdp: string;
    offer_type?: string;
    ice_servers?: ReadonlyArray<Record<string, string>> | null;
  }): Promise<Record<string, string>> {
    if (Buffer.byteLength(input.offer_sdp, "utf8") > MAX_SDP_BYTES) {
      throw new WebRtcSignalingError("SDP offer exceeds 1 MiB cap");
    }
    const rtc = await this._module_loader();
    const pc =
      input.ice_servers && input.ice_servers.length > 0
        ? new rtc.RTCPeerConnection({
            iceServers: input.ice_servers.map((entry) => ({ ...entry })),
          })
        : new rtc.RTCPeerConnection();
    try {
      await pc.setRemoteDescription(
        new rtc.RTCSessionDescription({ sdp: input.offer_sdp, type: input.offer_type ?? "offer" }),
      );
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      this._peers.set(input.call_id, pc);
      return {
        call_id: input.call_id,
        type: String(pc.localDescription.type),
        sdp: String(pc.localDescription.sdp),
      };
    } catch (err) {
      this._peers.delete(input.call_id);
      await pc.close().catch(() => undefined);
      throw err;
    }
  }

  public async closeCall(callId: string): Promise<void> {
    const pc = this._peers.get(callId);
    if (pc) {
      this._peers.delete(callId);
      await pc.close();
    }
  }

  public async closeAll(): Promise<void> {
    for (const cid of Array.from(this._peers.keys())) {
      await this.closeCall(cid);
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.closeAll();
  }
}

/**
 * Production Single-Connection WebSocket Streaming TTS Bridge (Ch13 Prosody Guard).
 *
 * Streams LLM token deltas straight over ONE persistent WebSocket per turn so TTS
 * preserves cross-sentence prosody instead of re-initializing per sentence.
 */
export class WebSocketStreamingTtsBridge {
  public readonly wss_url: string;
  public readonly api_key: string;
  public readonly voice_id: string;
  public readonly output_format: string;
  public readonly connect_timeout_ms: number;
  private readonly _max_inbox_size: number;
  private readonly _connector: WsConnector;
  private _ws: AsyncWebSocketProtocol | null = null;
  private _connect_count = 0;
  private _chunks_sent = 0;
  private _flushed = false;
  private _cancelled = false;
  private _first_send_ts: number | null = null;
  private _first_audio_ms: number | null = null;

  public constructor(input: {
    wss_url: string;
    api_key?: string;
    voice_id?: string;
    output_format?: string;
    connect_timeout_ms?: number;
    max_inbox_size?: number;
    connector?: WsConnector | null;
  }) {
    this.wss_url = input.wss_url;
    this.api_key = input.api_key ?? "";
    this.voice_id = input.voice_id ?? "default";
    this.output_format = input.output_format ?? "pcm_24000";
    this.connect_timeout_ms = Math.max(50, input.connect_timeout_ms ?? DEFAULT_WS_CONNECT_TIMEOUT_MS);
    this._max_inbox_size = Math.max(1, input.max_inbox_size ?? DEFAULT_WS_MAX_INBOX_SIZE);
    this._connector = input.connector ?? defaultWsConnect;
  }

  public async connect(): Promise<void> {
    const headers: Record<string, string> = this.api_key
      ? { Authorization: `Bearer ${this.api_key}` }
      : {};
    this._ws = await this._connector(this.wss_url, headers, {
      connect_timeout_ms: this.connect_timeout_ms,
      max_inbox_size: this._max_inbox_size,
    });
    this._connect_count += 1;
    this._flushed = false;
    this._cancelled = false;
    await this._ws.send(
      JSON.stringify({
        type: "tts.init",
        voice_id: this.voice_id,
        output_format: this.output_format,
      }),
    );
  }

  private requireWs(): AsyncWebSocketProtocol {
    if (!this._ws) {
      throw new Error("WebSocketStreamingTtsBridge is not connected.");
    }
    return this._ws;
  }

  public async sendTextChunk(textDelta: string): Promise<void> {
    if (this._flushed) {
      throw new Error(
        "PROSODY REDLINE: Cannot push more text chunks after flush() on a single-turn streaming TTS WS",
      );
    }
    if (this._cancelled || !textDelta) {
      return;
    }
    if (this._first_send_ts === null) {
      this._first_send_ts = performance.now();
    }
    this._chunks_sent += 1;
    await this.requireWs().send(JSON.stringify({ type: "tts.text_delta", text: textDelta }));
  }

  public async flush(): Promise<void> {
    if (this._flushed) return;
    this._flushed = true;
    await this.requireWs().send(JSON.stringify({ type: "tts.flush" }));
  }

  public async receiveAudioChunk(): Promise<Buffer> {
    const raw = await this.requireWs().recv();
    let audio: Buffer;
    if (Buffer.isBuffer(raw)) {
      audio = raw;
    } else {
      const obj = JSON.parse(raw) as Record<string, unknown>;
      const b64 = String(obj["audio_b64"] ?? obj["audio"] ?? "");
      audio = b64 ? Buffer.from(b64, "base64") : Buffer.alloc(0);
    }
    if (audio.byteLength > 0 && this._first_audio_ms === null && this._first_send_ts !== null) {
      this._first_audio_ms = Math.round((performance.now() - this._first_send_ts) * 100) / 100;
    }
    return audio;
  }

  public async cancel(): Promise<void> {
    this._cancelled = true;
    if (this._ws) {
      await this._ws.send(JSON.stringify({ type: "tts.cancel" }));
      await this.close();
    }
  }

  public async close(): Promise<void> {
    if (this._ws) {
      await this._ws.close();
      this._ws = null;
    }
  }

  public get first_audio_ms(): number | null {
    return this._first_audio_ms;
  }

  public get chunks_sent(): number {
    return this._chunks_sent;
  }

  public get single_connection_verified(): boolean {
    return this._connect_count === 1 && this._chunks_sent > 0;
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export interface AsyncRedisClientLike {
  set(key: string, value: string, mode: "EX", ttlSeconds: number): Promise<unknown>;
  get(key: string): Promise<string | Buffer | null>;
  del?(key: string): Promise<unknown>;
  delete?(key: string): Promise<unknown>;
  quit?(): Promise<unknown>;
  disconnect?(): void;
  close?(): Promise<unknown> | void;
  on?(event: string, listener: (...args: unknown[]) => void): unknown;
}

/**
 * Async Redis-backed cross-replica voice session state store.
 */
export class RedisVoiceSessionStore {
  private readonly _redis: AsyncRedisClientLike;
  private readonly _prefix: string;

  public constructor(
    redisClient: AsyncRedisClientLike,
    options: { key_prefix?: string } = {},
  ) {
    this._redis = redisClient;
    this._redis.on?.("error", () => undefined);
    this._prefix = options.key_prefix ?? "meowvoice:session:";
  }

  public static async fromUrl(
    redisUrl: string,
    options: { key_prefix?: string } = {},
  ): Promise<RedisVoiceSessionStore> {
    try {
      const modName = "ioredis";
      const mod = (await import(modName)) as {
        default?: new (url: string, opts?: Record<string, unknown>) => AsyncRedisClientLike;
        Redis?: new (url: string, opts?: Record<string, unknown>) => AsyncRedisClientLike;
      };
      const RedisCtor = mod.default ?? mod.Redis;
      if (!RedisCtor) {
        throw new Error("ioredis constructor not found");
      }
      const client = new RedisCtor(redisUrl, {
        lazyConnect: true,
        maxRetriesPerRequest: 1,
      });
      // Prevent unhandled EventEmitter errors during transient Redis outages
      client.on?.("error", () => undefined);
      return new RedisVoiceSessionStore(client, options);
    } catch (err) {
      throw new Error(
        "ioredis is required for RedisVoiceSessionStore.fromUrl(). " +
          "Install `ioredis` in MeowVoice for production Redis session storage.",
        { cause: err },
      );
    }
  }

  public async saveSession(
    sessionId: string,
    state: Record<string, unknown>,
    options: { ttl_seconds?: number } = {},
  ): Promise<void> {
    const ttl = options.ttl_seconds ?? 3600;
    await this._redis.set(
      `${this._prefix}${sessionId}`,
      JSON.stringify(state),
      "EX",
      ttl,
    );
  }

  public async loadSession(sessionId: string): Promise<Record<string, unknown> | null> {
    const raw = await this._redis.get(`${this._prefix}${sessionId}`);
    if (raw === null || raw === undefined) {
      return null;
    }
    const text = Buffer.isBuffer(raw) ? raw.toString("utf8") : String(raw);
    const parsed = JSON.parse(text) as unknown;
    return parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  }

  public async deleteSession(sessionId: string): Promise<void> {
    const key = `${this._prefix}${sessionId}`;
    if (typeof this._redis.del === "function") {
      await this._redis.del(key);
    } else if (typeof this._redis.delete === "function") {
      await this._redis.delete(key);
    }
  }

  public async close(): Promise<void> {
    try {
      if (typeof this._redis.quit === "function") {
        await this._redis.quit();
      } else if (typeof this._redis.close === "function") {
        await this._redis.close();
      } else if (typeof this._redis.disconnect === "function") {
        this._redis.disconnect();
      }
    } catch {
      this._redis.disconnect?.();
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
