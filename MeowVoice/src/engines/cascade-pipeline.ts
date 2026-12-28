/**
 * Mode 2: Full Streaming Cascade Pipeline (Streaming STT -> LLM Token Stream -> WebSocket Streaming TTS).
 */

import crypto from "node:crypto";

import { convertAudioBytes, synthesizeSinePcm16 } from "../codecs/audio.js";
import { buildKvCacheEffortMessage } from "../governance/sla.js";
import {
  type AudioChunk,
  AudioCodec,
  AudioFormat,
  createAudioChunk,
} from "../models.js";
import type { EffortLevel, EngineTurnOutput, RealtimeVoiceEngine } from "./base.js";

export interface CascadeConversationMessage {
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly content: string;
  readonly tool_call_id: string | null;
  readonly is_function_call: boolean;
}

export class CascadeProsodySplitError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CascadeProsodySplitError";
  }
}

export class StreamingTtsSession {
  public readonly audio_format: AudioFormat;
  public readonly item_id: string;
  private readonly queue: Array<AudioChunk | null> = [];
  private cancelled = false;
  private closed = false;
  private seq = 0;
  public continuous_stream_calls = 0;
  public chunk_count = 0;
  public first_audio_ms: number | null = null;

  public constructor(audioFormat: AudioFormat, itemId: string) {
    this.audio_format = audioFormat;
    this.item_id = itemId;
  }

  public async pipeTokenStream(tokens: AsyncIterable<string>): Promise<AudioChunk[]> {
    if (this.continuous_stream_calls >= 1) {
      throw new CascadeProsodySplitError(
        "PROSODY REDLINE: pipeTokenStream() must be invoked ONCE per turn over a continuous " +
          "LLM->TTS stream; do NOT split sentences into separate TTS calls.",
      );
    }
    this.continuous_stream_calls += 1;
    const t0 = performance.now();
    const emitted: AudioChunk[] = [];
    const pcmFmt = new AudioFormat({
      codec: AudioCodec.PCM16,
      sample_rate_hz: this.audio_format.sample_rate_hz,
    });
    try {
      for await (const token of tokens) {
        if (this.cancelled) break;
        if (!token) continue;
        this.seq += 1;
        this.chunk_count += 1;
        const pcm = synthesizeSinePcm16(80.0, {
          sampleRateHz: this.audio_format.sample_rate_hz,
          freqHz: 380.0,
          amplitude: 0.2,
        });
        const chunk = createAudioChunk({
          seq: this.seq,
          data: convertAudioBytes(pcm, pcmFmt, this.audio_format),
          audio_format: this.audio_format,
          item_id: this.item_id,
          content_index: 0,
          timestamp_ms: this.seq * 80,
        });
        if (this.first_audio_ms === null) {
          this.first_audio_ms = Math.round((performance.now() - t0) * 100) / 100;
        }
        emitted.push(chunk);
        this.queue.push(chunk);
      }
    } finally {
      // Deadlock fix: ALWAYS push sentinel even on early cancellation!
      this.closed = true;
      this.queue.push(null);
    }
    return emitted;
  }

  public cancel(): void {
    this.cancelled = true;
    if (!this.closed) {
      this.closed = true;
      this.queue.push(null);
    }
  }

  public get is_closed(): boolean {
    return this.closed;
  }
}

export class StreamingCascadeEngine implements RealtimeVoiceEngine {
  public readonly fast_mode: boolean;
  public readonly max_output_tokens: number;
  public readonly messages: CascadeConversationMessage[] = [];
  private readonly maxMessages = 2_000;
  private toolInFlightCallId: string | null = null;
  private readonly pendingMidToolUtterances: string[] = [];
  public last_tts_session: StreamingTtsSession | null = null;

  public constructor(options: { fastMode?: boolean; maxOutputTokens?: number } = {}) {
    this.fast_mode = options.fastMode ?? true;
    this.max_output_tokens = Math.max(32, options.maxOutputTokens ?? 256);
  }

  private pushMessage(msg: CascadeConversationMessage): void {
    this.messages.push(msg);
    if (this.messages.length > this.maxMessages) {
      this.messages.splice(0, this.messages.length - this.maxMessages);
    }
  }

  public beginToolCall(options: {
    callId: string;
    toolName: string;
    argsJson: string;
  }): void {
    this.toolInFlightCallId = options.callId;
    this.pushMessage({
      role: "assistant",
      content: `CALL:${options.toolName}(${options.argsJson})`,
      tool_call_id: options.callId,
      is_function_call: true,
    });
  }

  public ingestUserUtterance(text: string): boolean {
    if (this.toolInFlightCallId !== null) {
      this.pendingMidToolUtterances.push(text);
      return false;
    }
    this.pushMessage({
      role: "user",
      content: text,
      tool_call_id: null,
      is_function_call: false,
    });
    return true;
  }

  public completeToolCall(options: { callId: string; resultText: string }): string[] {
    this.pushMessage({
      role: "tool",
      content: options.resultText,
      tool_call_id: options.callId,
      is_function_call: false,
    });
    if (this.toolInFlightCallId === options.callId) {
      this.toolInFlightCallId = null;
    }
    const flushed = [...this.pendingMidToolUtterances];
    this.pendingMidToolUtterances.length = 0;
    if (flushed.length > 0) {
      this.pushMessage({
        role: "user",
        content: flushed.join(" "),
        tool_call_id: null,
        is_function_call: false,
      });
    }
    return flushed;
  }

  public assertValidToolPairing(): boolean {
    for (let idx = 0; idx < this.messages.length; idx += 1) {
      const msg = this.messages[idx]!;
      if (msg.is_function_call) {
        if (idx + 1 >= this.messages.length) return false;
        const nxt = this.messages[idx + 1]!;
        if (nxt.role !== "tool" || nxt.tool_call_id !== msg.tool_call_id) {
          return false;
        }
      }
    }
    return true;
  }

  public async processTurn(options: {
    sessionId: string;
    userText: string;
    userAudio: Uint8Array;
    audioFormat: AudioFormat;
    effortLevel?: EffortLevel;
    revision?: number;
  }): Promise<EngineTurnOutput> {
    const acceptedImmediately = this.ingestUserUtterance(options.userText);
    const itemId = `cas_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const reply = acceptedImmediately
      ? `已通过全流式级联管线收到您的消息：${options.userText.slice(0, 40)}。` +
        "我正保持单连接流式合成，确保跨句韵律自然流畅。"
      : "正在处理前序工具调用，已暂存您的补充说明，完成后立即为您答复。";
    // Preserve strict function_call -> tool message pairing invariant while a tool call is in flight
    if (this.toolInFlightCallId === null) {
      this.pushMessage({
        role: "assistant",
        content: reply,
        tool_call_id: null,
        is_function_call: false,
      });
    }

    async function* tokenStream(): AsyncGenerator<string> {
      const step = Math.max(1, Math.floor(reply.length / 4));
      for (let i = 0; i < reply.length; i += step) {
        yield reply.slice(i, i + step);
        await Promise.resolve();
      }
    }

    const tts = new StreamingTtsSession(options.audioFormat, itemId);
    this.last_tts_session = tts;
    const chunks = await tts.pipeTokenStream(tokenStream());
    const effort = options.effortLevel ?? "low";
    const estInTokens = Math.max(16, options.userText.length * 2);
    const estReasoning = effort === "low" ? 12 : effort === "medium" ? 28 : 56;
    const estOutTokens = Math.min(
      this.max_output_tokens,
      Math.max(estReasoning + 8, reply.length * 2 + estReasoning),
    );
    const baseTtft = effort === "low" ? 220.0 : effort === "medium" ? 260.0 : 295.0;
    const ttftMs = this.fast_mode ? baseTtft : Math.round(baseTtft * 145) / 100;
    return {
      item_id: itemId,
      content_index: 0,
      text: reply,
      audio_chunks: chunks,
      audit_user_transcript: options.userText,
      audit_assistant_transcript: reply,
      tool_calls: [],
      effort_level: effort,
      engine_kind: "streaming_cascade",
      llm_ttft_ms: ttftMs,
      tts_ttfa_ms: 115.0,
      stt_ms: 110.0,
      fast_mode: this.fast_mode,
      thinking_directive: buildKvCacheEffortMessage(effort, { fast_mode: this.fast_mode }),
      input_tokens: estInTokens,
      output_tokens: estOutTokens,
      reasoning_tokens: Math.min(estReasoning, estOutTokens),
    };
  }

  public async cancelAndTruncate(options: {
    itemId: string;
    contentIndex: number;
    audioEndMs: number;
  }): Promise<Record<string, unknown>> {
    if (this.last_tts_session !== null) {
      this.last_tts_session.cancel();
    }
    return {
      type: "cascade.tts.cancelled",
      item_id: options.itemId,
      content_index: options.contentIndex,
      audio_end_ms: Math.round(options.audioEndMs),
      stream_closed_cleanly: this.last_tts_session ? this.last_tts_session.is_closed : true,
    };
  }
}
