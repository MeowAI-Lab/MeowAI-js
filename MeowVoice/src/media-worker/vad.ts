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

export interface VadDecision {
  readonly action: VadActionType;
  readonly state: VadProvisionalState;
  readonly provisional_item_id: string | null;
  readonly onset_padded_audio: Buffer;
  readonly confirmed_transcript: string;
  readonly false_alarm_recovered: boolean;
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
  public readonly rms_threshold: number;

  private readonly ring: BufferedFrame[] = [];
  private ringMs = 0.0;
  private currentState: VadProvisionalState = VadProvisionalState.IDLE;
  private provisionalItemId: string | null = null;
  private totalTriggers = 0;
  private falseBargeIns = 0;
  private confirmedBargeIns = 0;
  private capturedSpeechChunks: Buffer[] = [];

  public constructor(
    options: {
      audioFormat?: AudioFormat | null;
      onsetPaddingSeconds?: number;
      rmsThreshold?: number;
    } = {},
  ) {
    this.audio_format = options.audioFormat ?? new AudioFormat();
    this.onset_padding_ms = (options.onsetPaddingSeconds ?? 0.25) * 1000.0;
    this.rms_threshold = options.rmsThreshold ?? 0.035;
  }

  public pushAudioFrame(
    pcm16Frame: Uint8Array,
    options: { provisionalItemId: string; assistantIsPlaying: boolean },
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
          return Object.freeze({
            action: "provisional_pause",
            state: this.currentState,
            provisional_item_id: options.provisionalItemId,
            onset_padded_audio: padded,
            confirmed_transcript: "",
            false_alarm_recovered: false,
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
        });
      }
      return Object.freeze({
        action: "none",
        state: this.currentState,
        provisional_item_id: null,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: "",
        false_alarm_recovered: false,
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
    });
  }

  public resolveProvisionalTranscript(transcript: string): VadDecision {
    const cleaned = transcript.trim().toLowerCase();
    const itemId = this.provisionalItemId;

    if (this.currentState !== VadProvisionalState.PROVISIONAL_PAUSED) {
      this.currentState = VadProvisionalState.IDLE;
      this.provisionalItemId = null;
      return Object.freeze({
        action: "none",
        state: this.currentState,
        provisional_item_id: itemId,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: transcript.trim(),
        false_alarm_recovered: false,
      });
    }

    if (ProvisionalVadEngine.NOISE_ONLY_TOKENS.has(cleaned) || cleaned.length === 0) {
      this.falseBargeIns += 1;
      this.currentState = VadProvisionalState.IDLE;
      this.provisionalItemId = null;
      this.capturedSpeechChunks = [];
      return Object.freeze({
        action: "resume_playback_and_delete_item",
        state: this.currentState,
        provisional_item_id: itemId,
        onset_padded_audio: Buffer.alloc(0),
        confirmed_transcript: "",
        false_alarm_recovered: true,
      });
    }

    this.confirmedBargeIns += 1;
    this.currentState = VadProvisionalState.CONFIRMED_SPEECH;
    const padded = Buffer.concat(this.capturedSpeechChunks);
    return Object.freeze({
      action: "commit_barge_in",
      state: this.currentState,
      provisional_item_id: itemId,
      onset_padded_audio: padded,
      confirmed_transcript: transcript.trim(),
      false_alarm_recovered: false,
    });
  }

  public resetTurn(): void {
    this.currentState = VadProvisionalState.IDLE;
    this.provisionalItemId = null;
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
    };
  }
}
