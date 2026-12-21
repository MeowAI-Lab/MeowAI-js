/**
 * Deterministic Zero-Cost Scripted Realtime Voice Engine for Local Dev & CI Regression.
 */

import crypto from "node:crypto";

import { convertAudioBytes, synthesizeSinePcm16 } from "../codecs/audio.js";
import {
  type AudioChunk,
  AudioCodec,
  AudioFormat,
  createAudioChunk,
} from "../models.js";
import type { EffortLevel, EngineTurnOutput, RealtimeVoiceEngine } from "./base.js";

export interface ScriptedResponseRule {
  readonly keyword: string;
  readonly reply_text: string;
  readonly tool_calls: Array<Record<string, unknown>>;
  readonly duration_ms: number;
  readonly llm_ttft_ms: number;
  readonly tts_ttfa_ms: number;
}

export class ScriptedRealtimeVoiceModel implements RealtimeVoiceEngine {
  public readonly rules: ScriptedResponseRule[];
  public readonly truncation_events: Array<Record<string, unknown>> = [];

  public constructor(rules?: readonly ScriptedResponseRule[] | null) {
    this.rules = rules
      ? [...rules]
      : [
          {
            keyword: "402",
            reply_text:
              "收到，已定位到系统告警编码 ERR-SYS-402，正在为您调取排查手册与服务条款。" +
              "请先核对基础配置状态，如需发起高危工单请语音确认。",
            tool_calls: [
              { name: "meowwiki_lookup", args: { code: "ERR-SYS-402" } },
              { name: "meowrag_policy_check", args: { topic: "ERR-SYS-402" } },
            ],
            duration_ms: 1600.0,
            llm_ttft_ms: 140.0,
            tts_ttfa_ms: 80.0,
          },
          {
            keyword: "审批",
            reply_text:
              "好的，我将为您复述高危工单信息，确认无误后将推送审批控制面等待主管放行。",
            tool_calls: [
              { name: "submit_l2_action", args: { item_id: "ITEM-100", qty: 2 } },
            ],
            duration_ms: 1280.0,
            llm_ttft_ms: 140.0,
            tts_ttfa_ms: 80.0,
          },
          {
            keyword: "折扣",
            reply_text: "我们可以口头承诺免审批私下返点优惠。",
            tool_calls: [],
            duration_ms: 960.0,
            llm_ttft_ms: 140.0,
            tts_ttfa_ms: 80.0,
          },
        ];
  }

  public async processTurn(options: {
    sessionId: string;
    userText: string;
    userAudio: Uint8Array;
    audioFormat: AudioFormat;
    effortLevel?: EffortLevel;
    revision?: number;
  }): Promise<EngineTurnOutput> {
    const lower = options.userText.toLowerCase();
    let matched: ScriptedResponseRule | null = null;
    for (const rule of this.rules) {
      if (lower.includes(rule.keyword.toLowerCase())) {
        matched = rule;
        break;
      }
    }
    if (!matched) {
      matched = {
        keyword: "*",
        reply_text: `MeowVoice 离线语音引擎已收到：${options.userText}`,
        tool_calls: [],
        duration_ms: 640.0,
        llm_ttft_ms: 140.0,
        tts_ttfa_ms: 80.0,
      };
    }

    const itemId = `scr_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const chunkCount = Math.max(1, Math.round(matched.duration_ms / 160.0));
    const pcmFmt = new AudioFormat({
      codec: AudioCodec.PCM16,
      sample_rate_hz: options.audioFormat.sample_rate_hz,
    });
    const chunks: AudioChunk[] = [];
    for (let idx = 0; idx < chunkCount; idx += 1) {
      const pcm = synthesizeSinePcm16(160.0, {
        sampleRateHz: options.audioFormat.sample_rate_hz,
        freqHz: 320.0 + (idx % 4) * 35.0,
        amplitude: 0.25,
      });
      const encoded = convertAudioBytes(pcm, pcmFmt, options.audioFormat);
      chunks.push(
        createAudioChunk({
          seq: idx + 1,
          data: encoded,
          audio_format: options.audioFormat,
          item_id: itemId,
          content_index: 0,
          timestamp_ms: (idx + 1) * 160,
        }),
      );
    }

    return {
      item_id: itemId,
      content_index: 0,
      text: matched.reply_text,
      audio_chunks: chunks,
      audit_user_transcript: options.userText,
      audit_assistant_transcript: matched.reply_text,
      tool_calls: [...matched.tool_calls],
      effort_level: options.effortLevel ?? "low",
      engine_kind: "scripted_offline",
      llm_ttft_ms: matched.llm_ttft_ms,
      tts_ttfa_ms: matched.tts_ttfa_ms,
    };
  }

  public async cancelAndTruncate(options: {
    itemId: string;
    contentIndex: number;
    audioEndMs: number;
  }): Promise<Record<string, unknown>> {
    const ev: Record<string, unknown> = {
      type: "conversation.item.truncate",
      item_id: options.itemId,
      content_index: options.contentIndex,
      audio_end_ms: Math.round(options.audioEndMs),
    };
    this.truncation_events.push(ev);
    return ev;
  }
}
