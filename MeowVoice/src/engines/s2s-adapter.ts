/**
 * Mode 1: Native Speech-to-Speech (S2S) Engine Adapter with Parallel Audit Transcription.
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
import {
  type EffortLevel,
  type EngineTurnOutput,
  RealtimeEngineError,
  type RealtimeVoiceEngine,
  ResponseCreateSequencer,
  validateRealtimeToolChoice,
} from "./base.js";

export type S2SProviderKind =
  | "openai_realtime"
  | "gemini_live"
  | "azure_voice_live"
  | "offline_s2s";

export interface S2SProviderProfile {
  readonly provider: S2SProviderKind;
  readonly model: string;
  readonly supports_transparent_audio: boolean;
  readonly supports_video_frames: boolean;
  readonly supports_word_timestamps: boolean;
}

export const PROVIDER_PROFILES: Readonly<Record<S2SProviderKind, S2SProviderProfile>> = Object.freeze({
  openai_realtime: Object.freeze({
    provider: "openai_realtime",
    model: "gpt-realtime-2.1",
    supports_transparent_audio: false,
    supports_video_frames: false,
    supports_word_timestamps: false,
  }),
  gemini_live: Object.freeze({
    provider: "gemini_live",
    model: "gemini-3.5-flash-live",
    supports_transparent_audio: false,
    supports_video_frames: true,
    supports_word_timestamps: false,
  }),
  azure_voice_live: Object.freeze({
    provider: "azure_voice_live",
    model: "gpt-realtime-azure",
    supports_transparent_audio: false,
    supports_video_frames: false,
    supports_word_timestamps: true,
  }),
  offline_s2s: Object.freeze({
    provider: "offline_s2s",
    model: "meowvoice-offline-s2s-v1",
    supports_transparent_audio: false,
    supports_video_frames: true,
    supports_word_timestamps: true,
  }),
});

export class ParallelAuditLog {
  public readonly entries: Array<Record<string, unknown>> = [];
  private readonly maxEntries = 2_000;

  public record(options: {
    itemId: string;
    role: string;
    transcript: string;
    revision: number;
  }): void {
    this.entries.push({
      item_id: options.itemId,
      role: options.role,
      transcript: options.transcript,
      revision: options.revision,
    });
    if (this.entries.length > this.maxEntries) {
      this.entries.splice(0, this.entries.length - this.maxEntries);
    }
  }
}

export class NativeS2SEngine implements RealtimeVoiceEngine {
  public readonly profile: S2SProviderProfile;
  public readonly tool_choice: string;
  public readonly require_parallel_audit: boolean;
  public readonly fast_mode: boolean;
  public readonly max_output_tokens: number;
  public readonly vad_mode: "semantic_vad" | "server_vad";
  public readonly semantic_vad_eagerness: "low" | "auto" | "high";
  public readonly compaction_retention_ratio: number;
  public readonly sequencer = new ResponseCreateSequencer();
  public readonly audit_log = new ParallelAuditLog();
  private readonly transcriptionsByItemId = new Map<string, string>();
  private readonly cancelledItemsList: Array<Record<string, unknown>> = [];

  public constructor(
    options: {
      provider?: S2SProviderKind;
      toolChoice?: string;
      requireParallelAudit?: boolean;
      fastMode?: boolean;
      maxOutputTokens?: number;
      vadMode?: "semantic_vad" | "server_vad";
      semanticVadEagerness?: "low" | "auto" | "high";
      compactionRetentionRatio?: number;
    } = {},
  ) {
    const toolChoice = options.toolChoice ?? "auto";
    validateRealtimeToolChoice(toolChoice);
    this.profile = PROVIDER_PROFILES[options.provider ?? "offline_s2s"];
    this.tool_choice = toolChoice;
    this.require_parallel_audit = options.requireParallelAudit ?? true;
    this.fast_mode = options.fastMode ?? true;
    this.max_output_tokens = Math.max(32, options.maxOutputTokens ?? 256);
    this.vad_mode = options.vadMode ?? "semantic_vad";
    this.semantic_vad_eagerness = options.semanticVadEagerness ?? "auto";
    this.compaction_retention_ratio = Math.max(
      0.3,
      Math.min(0.9, options.compactionRetentionRatio ?? 0.7),
    );
  }

  public buildSessionConfigPayload(options: {
    audioFormat: AudioFormat;
    systemInstructions: string;
    enableParallelTranscription?: boolean;
    vadMode?: "semantic_vad" | "server_vad";
    eagerness?: "low" | "auto" | "high";
  }): Record<string, unknown> {
    const parallelEnabled = options.enableParallelTranscription ?? true;
    if (this.require_parallel_audit && !parallelEnabled) {
      throw new RealtimeEngineError(
        "AUDIT REDLINE: Native S2S requires parallel audit transcription to remain enabled",
      );
    }
    const effectiveVad = options.vadMode ?? this.vad_mode;
    const turnDetection: Record<string, unknown> = {
      type: effectiveVad,
      interrupt_response: false,
      create_response: false,
    };
    if (effectiveVad === "semantic_vad") {
      turnDetection["eagerness"] = options.eagerness ?? this.semantic_vad_eagerness;
    }
    const payload: Record<string, unknown> = {
      provider: this.profile.provider,
      model: this.profile.model,
      instructions: options.systemInstructions,
      tool_choice: this.tool_choice,
      fast_mode: this.fast_mode,
      max_response_output_tokens: this.max_output_tokens,
      input_audio_format: options.audioFormat.codec,
      output_audio_format: options.audioFormat.codec,
      sample_rate_hz: options.audioFormat.sample_rate_hz,
      turn_detection: turnDetection,
      truncation: {
        type: "retention_ratio",
        retention_ratio: this.compaction_retention_ratio,
      },
      input_audio_transcription: { enabled: parallelEnabled },
      video_mime_passthrough: this.profile.supports_video_frames,
    };
    if (this.profile.supports_transparent_audio) {
      payload["transparent"] = true;
    }
    return payload;
  }

  public buildEffortControlMessage(options: {
    effortLevel: EffortLevel;
    fastMode?: boolean;
  }): Record<string, unknown> {
    return buildKvCacheEffortMessage(options.effortLevel, {
      fast_mode: options.fastMode ?? this.fast_mode,
    });
  }

  public buildTurnMessagePayload(options: {
    text: string;
    effortLevel: EffortLevel;
    mediaMime?: string | null;
  }): Record<string, unknown> {
    const msg: Record<string, unknown> = {
      role: "user",
      content: options.text,
      output_config: { effort: options.effortLevel, fast_mode: this.fast_mode },
    };
    if (options.mediaMime && this.profile.supports_video_frames) {
      msg["media_mime"] = options.mediaMime;
    }
    return msg;
  }

  public handleUserTranscriptionCompleted(options: {
    itemId: string;
    transcript: string;
    revision: number;
  }): string {
    if (this.transcriptionsByItemId.size >= 2_000) {
      const oldestKey = this.transcriptionsByItemId.keys().next().value;
      if (oldestKey !== undefined) this.transcriptionsByItemId.delete(oldestKey);
    }
    this.transcriptionsByItemId.set(options.itemId, options.transcript);
    this.audit_log.record({
      itemId: options.itemId,
      role: "user",
      transcript: options.transcript,
      revision: options.revision,
    });
    return options.itemId;
  }

  public async processTurn(options: {
    sessionId: string;
    userText: string;
    userAudio: Uint8Array;
    audioFormat: AudioFormat;
    effortLevel?: EffortLevel;
    revision?: number;
  }): Promise<EngineTurnOutput> {
    const effortLevel = options.effortLevel ?? "low";
    const revision = options.revision ?? 1;
    const userItemId = `usr_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`;
    this.handleUserTranscriptionCompleted({
      itemId: userItemId,
      transcript: options.userText,
      revision,
    });

    const [dispatched] = await this.sequencer.requestResponse(`rev:${revision}`);
    if (!dispatched) {
      await this.sequencer.completeOrCancelActive();
    }

    const assistantItemId = `s2s_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const replyText = NativeS2SEngine.synthesizeDomainReply(options.userText, effortLevel);
    this.audit_log.record({
      itemId: assistantItemId,
      role: "assistant",
      transcript: replyText,
      revision,
    });

    const pcmFmt = new AudioFormat({
      codec: AudioCodec.PCM16,
      sample_rate_hz: options.audioFormat.sample_rate_hz,
    });
    const chunks: AudioChunk[] = [];
    for (let idx = 0; idx < 4; idx += 1) {
      const pcmBytes = synthesizeSinePcm16(160.0, {
        sampleRateHz: options.audioFormat.sample_rate_hz,
        freqHz: 330.0 + idx * 40.0,
        amplitude: 0.22,
      });
      const encoded = convertAudioBytes(pcmBytes, pcmFmt, options.audioFormat);
      chunks.push(
        createAudioChunk({
          seq: idx + 1,
          data: encoded,
          audio_format: options.audioFormat,
          item_id: assistantItemId,
          content_index: 0,
          timestamp_ms: (idx + 1) * 160,
        }),
      );
    }

    await this.sequencer.completeOrCancelActive();
    const baseTtft =
      effortLevel === "low" ? 190.0 : effortLevel === "medium" ? 245.0 : 285.0;
    const ttftMs = this.fast_mode ? baseTtft : Math.round(baseTtft * 145) / 100;
    return {
      item_id: assistantItemId,
      content_index: 0,
      text: replyText,
      audio_chunks: chunks,
      audit_user_transcript: options.userText,
      audit_assistant_transcript: replyText,
      tool_calls: [],
      effort_level: effortLevel,
      engine_kind: `s2s_native:${this.profile.provider}`,
      llm_ttft_ms: ttftMs,
      tts_ttfa_ms: 85.0,
      stt_ms: 0.0,
      fast_mode: this.fast_mode,
      thinking_directive: this.buildEffortControlMessage({ effortLevel }),
    };
  }

  public async cancelAndTruncate(options: {
    itemId: string;
    contentIndex: number;
    audioEndMs: number;
  }): Promise<Record<string, unknown>> {
    await this.sequencer.completeOrCancelActive();
    const event: Record<string, unknown> = {
      type: "conversation.item.truncate",
      cancelled_active_response: true,
      item_id: options.itemId,
      content_index: options.contentIndex,
      audio_end_ms: Math.round(options.audioEndMs),
    };
    this.cancelledItemsList.push(event);
    if (this.cancelledItemsList.length > 500) {
      this.cancelledItemsList.splice(0, this.cancelledItemsList.length - 500);
    }
    return event;
  }

  private static synthesizeDomainReply(userText: string, effortLevel: string): string {
    const lower = userText.toLowerCase();
    if (lower.includes("402") || userText.includes("故障") || lower.includes("error")) {
      return "收到，已识别到您的故障排查请求。我已同步调取知识库与排查手册，正在为您整理核查步骤。";
    }
    if (userText.includes("审批") || userText.includes("工单") || userText.includes("赔偿")) {
      return "明白您的高危工单请求。我将先为您复述关键参数，确认无误后推送值班主管审批放行。";
    }
    return `您好，我是 MeowVoice 实时语音助手（思考档位 ${effortLevel}），已收到您的需求，正在为您处理。`;
  }

  public get cancelled_items(): Array<Record<string, unknown>> {
    return [...this.cancelledItemsList];
  }
}
