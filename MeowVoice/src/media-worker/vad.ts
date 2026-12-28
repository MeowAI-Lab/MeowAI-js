/**
 * Provisional Server VAD & Pre-Roll Onset Ring Buffer.
 */

import { pcm16RmsLevel } from "../codecs/audio.js";
import { AudioFormat, VadProvisionalState } from "../models.js";

export type VadActionType =
  | "none"
  | "provisional_pause"
  | "resume_playback_and_delete_item"
  | "commit_barge_in";

export interface TurnEndpointDecision {
  readonly should_commit: boolean;
  readonly reason: string;
  readonly required_silence_ms: number;
  readonly semantic_incomplete: boolean;
}

/**
 * Semantic turn-completion endpointing (prevents cutting off mid-thought pauses like '嗯……我想查一下……').
 */
export class SemanticTurnDetector {
  public static readonly INCOMPLETE_TAIL_MARKERS: readonly string[] = [
    "嗯",
    "呃",
    "那个",
    "就是",
    "我想查一下",
    "我想问一下",
    "帮我看一下",
    "帮我查一下",
    "而且",
    "如果",
    "但是",
    "不过",
    "因为",
    "然后",
    "所以",
    "或者",
    "比如",
    "...",
    "……",
    "，",
    ",",
    "、",
    "uh",
    "um",
    "well",
    "let me",
    "i want to",
    "and",
    "but",
    "because",
    "if",
  ];

  public static readonly COMPLETE_END_PUNCT = new Set(["。", "！", "？", ".", "!", "?"]);
  public static readonly COMPLETE_SHORT_COMMANDS = new Set([
    "停",
    "停一下",
    "好的",
    "可以",
    "确认",
    "同意",
    "取消",
    "算了",
    "挂断",
    "转人工",
    "stop",
    "yes",
    "no",
    "cancel",
  ]);

  public readonly silence_endpoint_ms: number;
  public readonly incomplete_turn_hold_ms: number;

  public constructor(
    options: { silenceEndpointMs?: number; incompleteTurnHoldMs?: number } = {},
  ) {
    this.silence_endpoint_ms = Math.max(50, options.silenceEndpointMs ?? 260);
    this.incomplete_turn_hold_ms = Math.max(
      this.silence_endpoint_ms,
      options.incompleteTurnHoldMs ?? 650,
    );
  }

  public isSemanticallyIncomplete(partialTranscript: string): boolean {
    const text = partialTranscript.trim();
    if (!text) return true;
    const lastCh = text[text.length - 1]!;
    if (SemanticTurnDetector.COMPLETE_END_PUNCT.has(lastCh)) return false;
    const lower = text.toLowerCase();
    if (SemanticTurnDetector.COMPLETE_SHORT_COMMANDS.has(lower)) return false;
    for (const marker of SemanticTurnDetector.INCOMPLETE_TAIL_MARKERS) {
      if (
        lower.endsWith(marker) ||
        ((marker === "……" || marker === "...") && lower.includes(marker) && lower.length <= 16)
      ) {
        return true;
      }
    }
    return false;
  }

  public evaluateEndpoint(
    partialTranscript: string,
    options: { silenceMs: number },
  ): TurnEndpointDecision {
    const incomplete = this.isSemanticallyIncomplete(partialTranscript);
    const required = incomplete ? this.incomplete_turn_hold_ms : this.silence_endpoint_ms;
    if (options.silenceMs >= required) {
      return Object.freeze({
        should_commit: true,
        reason: incomplete ? "incomplete_hold_timeout_commit" : "semantic_turn_complete",
        required_silence_ms: required,
        semantic_incomplete: incomplete,
      });
    }
    return Object.freeze({
      should_commit: false,
      reason: incomplete ? "hold_for_incomplete_thought" : "awaiting_endpoint_silence",
      required_silence_ms: required,
      semantic_incomplete: incomplete,
    });
  }
}

export interface VadDecision {
  readonly action: VadActionType;
  readonly state: VadProvisionalState;
  readonly provisional_item_id: string | null;
  readonly onset_padded_audio: Buffer;
  readonly confirmed_transcript: string;
  readonly false_alarm_recovered: boolean;
  readonly silence_dropped: boolean;
}

interface BufferedFrame {
  readonly data: Buffer;
  readonly durationMs: number;
}

export class ProvisionalVadEngine {
  public static readonly NOISE_ONLY_TOKENS = new Set([
    "",
    ".",
    "...",
    "uh",
    "um",
    "嗯",
    "咳",
    "咳咳",
    "[noise]",
    "[cough]",
    "[silence]",
  ]);

  public readonly audio_format: AudioFormat;
  public readonly onset_padding_ms: number;
  public rms_threshold: number;
  public readonly confirm_ms: number;

  private readonly ring: BufferedFrame[] = [];
  private ringMs = 0.0;
  private currentState: VadProvisionalState = VadProvisionalState.IDLE;
  private provisionalItemId: string | null = null;
  private provisionalStartedMs: number | null = null;
  private totalTriggers = 0;
  private falseBargeIns = 0;
  private confirmedBargeIns = 0;
  private silenceFramesDropped = 0;
  private silenceBytesSaved = 0;
  private capturedSpeechChunks: Buffer[] = [];

  public constructor(
    options: {
      audioFormat?: AudioFormat | null;
      onsetPaddingSeconds?: number;
      rmsThreshold?: number;
      confirmMs?: number;
    } = {},
  ) {
    this.audio_format = options.audioFormat ?? new AudioFormat();
    this.onset_padding_ms = (options.onsetPaddingSeconds ?? 0.25) * 1000.0;
    this.rms_threshold = options.rmsThreshold ?? 0.035;
    this.confirm_ms = Math.max(50, options.confirmMs ?? 320);
  }

  public pushAudioFrame(
    pcm16Frame: Uint8Array,
    options: { provisionalItemId: string; assistantIsPlaying: boolean; nowMs?: number },
  ): VadDecision {
    const buf = Buffer.from(pcm16Frame);
    const frameMs = this.audio_format.msForBytes(buf.length);
    const rms = pcm16RmsLevel(buf);

    if (this.currentState === VadProvisionalState.IDLE) {
      this.appendRing(buf, frameMs);
      if (rms >= this.rms_threshold) {
        this.totalTriggers += 1;
        this.provisionalItemId = options.provisionalItemId;
        const padded = Buffer.concat(this.ring.map((f) => f.data));
        this.capturedSpeechChunks = [padded];
        if (options.assistantIsPlaying) {
          this.currentState = VadProvisionalState.PROVISIONAL_PAUSED;
          this.provisionalStartedMs = options.nowMs ?? performance.now();
          return Object.freeze({
            action: "provisional_pause",
            state: this.currentState,
            provisional_item_id: options.provisionalItemId,
            onset_padded_audio: padded,
            confirmed_transcript: "",
            false_alarm_recovered: false,
            silence_dropped: false,
          });
        }
        this.currentState = VadProvisionalState.CONFIRMED_SPEECH;
        return Object.freeze({
          action: "none",
          state: this.currentState,
          provisional_item_id: options.provisionalItemId,
          onset_padded_audio: padded,
          confirmed_transcript: "",
          false_alarm_recovered: false,
          silence_dropped: false,
        });
      }
      this.silenceFramesDropped += 1;
      this.silenceBytesSaved += buf.byteLength;
      return Object.freeze({
        action: "none",
        state: this.currentState,
        provisional_item_id: null,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: "",
        false_alarm_recovered: false,
        silence_dropped: true,
      });
    }

    this.capturedSpeechChunks.push(buf);
    return Object.freeze({
      action: "none",
      state: this.currentState,
      provisional_item_id: this.provisionalItemId,
      onset_padded_audio: Buffer.alloc(0),
      confirmed_transcript: "",
      false_alarm_recovered: false,
      silence_dropped: false,
    });
  }

  public pollProvisionalTimeout(options: { nowMs?: number } = {}): VadDecision | null {
    if (
      this.currentState !== VadProvisionalState.PROVISIONAL_PAUSED ||
      this.provisionalStartedMs === null
    ) {
      return null;
    }
    const nowMs = options.nowMs ?? performance.now();
    if (nowMs - this.provisionalStartedMs < this.confirm_ms) {
      return null;
    }
    const itemId = this.provisionalItemId;
    this.falseBargeIns += 1;
    this.currentState = VadProvisionalState.IDLE;
    this.provisionalItemId = null;
    this.provisionalStartedMs = null;
    this.capturedSpeechChunks = [];
    return Object.freeze({
      action: "resume_playback_and_delete_item",
      state: this.currentState,
      provisional_item_id: itemId,
      onset_padded_audio: Buffer.alloc(0),
      confirmed_transcript: "",
      false_alarm_recovered: true,
      silence_dropped: false,
    });
  }

  public raiseEchoGuardThreshold(options: { step?: number; maxThreshold?: number } = {}): number {
    const step = options.step ?? 0.04;
    const maxThreshold = options.maxThreshold ?? 0.25;
    this.rms_threshold = Math.round(Math.min(maxThreshold, this.rms_threshold + step) * 10000) / 10000;
    return this.rms_threshold;
  }

  public resolveProvisionalTranscript(transcript: string): VadDecision {
    const cleaned = transcript.trim().toLowerCase();
    const itemId = this.provisionalItemId;

    if (this.currentState !== VadProvisionalState.PROVISIONAL_PAUSED) {
      this.currentState = VadProvisionalState.IDLE;
      this.provisionalItemId = null;
      this.provisionalStartedMs = null;
      return Object.freeze({
        action: "none",
        state: this.currentState,
        provisional_item_id: itemId,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: transcript.trim(),
        false_alarm_recovered: false,
        silence_dropped: false,
      });
    }

    if (ProvisionalVadEngine.NOISE_ONLY_TOKENS.has(cleaned) || cleaned.length === 0) {
      this.falseBargeIns += 1;
      this.currentState = VadProvisionalState.IDLE;
      this.provisionalItemId = null;
      this.provisionalStartedMs = null;
      this.capturedSpeechChunks = [];
      return Object.freeze({
        action: "resume_playback_and_delete_item",
        state: this.currentState,
        provisional_item_id: itemId,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: "",
        false_alarm_recovered: true,
        silence_dropped: false,
      });
    }

    this.confirmedBargeIns += 1;
    this.currentState = VadProvisionalState.CONFIRMED_SPEECH;
    this.provisionalStartedMs = null;
    const padded = Buffer.concat(this.capturedSpeechChunks);
    return Object.freeze({
      action: "commit_barge_in",
      state: this.currentState,
      provisional_item_id: itemId,
      onset_padded_audio: padded,
      confirmed_transcript: transcript.trim(),
      false_alarm_recovered: false,
      silence_dropped: false,
    });
  }

  public resetTurn(): void {
    this.currentState = VadProvisionalState.IDLE;
    this.provisionalItemId = null;
    this.provisionalStartedMs = null;
    this.capturedSpeechChunks = [];
  }

  private appendRing(data: Buffer, durationMs: number): void {
    this.ring.push({ data, durationMs });
    this.ringMs += durationMs;
    while (this.ring.length > 1 && this.ringMs - this.ring[0]!.durationMs >= this.onset_padding_ms) {
      const dropped = this.ring.shift()!;
      this.ringMs = Math.max(0.0, this.ringMs - dropped.durationMs);
    }
  }

  public get state(): VadProvisionalState {
    return this.currentState;
  }

  public get false_barge_in_rate(): number {
    if (this.totalTriggers === 0) return 0.0;
    return Number((this.falseBargeIns / this.totalTriggers).toFixed(4));
  }

  public get metrics(): Record<string, number> {
    return {
      total_triggers: this.totalTriggers,
      false_barge_ins_recovered: this.falseBargeIns,
      confirmed_barge_ins: this.confirmedBargeIns,
      false_barge_in_rate: this.false_barge_in_rate,
      silence_frames_dropped: this.silenceFramesDropped,
      silence_bytes_saved: this.silenceBytesSaved,
      rms_threshold: this.rms_threshold,
    };
  }
}
