/**
 * Dual-Mode Exact Playback Accounting & Barge-In Truncation Tracker.
 */

import { applyLinearFadeOutPcm16 } from "../codecs/audio.js";
import { AudioCodec, type AudioFormat, type PlaybackTruncationRecord } from "../models.js";
import { type WordTimestamp, truncateTranscriptCjkSafe } from "./truncation.js";

interface ItemPlaybackState {
  readonly item_id: string;
  content_index: number;
  audio_format: AudioFormat;
  server_sent_bytes: number;
  server_sent_ms: number;
  client_played_ms: number;
  full_text: string;
  word_timestamps: WordTimestamp[];
  marks_sent: Map<string, number>;
  last_mark_at_ms: number;
  mark_counter: number;
  last_pcm_tail: Buffer;
}

export class PlaybackTracker {
  public readonly carrier_mark_interval_ms: number;
  public readonly fade_out_ms: number;
  private readonly maxTrackedItems: number;
  private readonly maxTruncationHistory: number;
  private readonly items = new Map<string, ItemPlaybackState>();
  private activeItemId: string | null = null;
  private playing = false;
  private provisionallyPaused = false;
  private readonly truncationHistoryList: PlaybackTruncationRecord[] = [];

  public constructor(
    options: {
      carrierMarkIntervalMs?: number;
      fadeOutMs?: number;
      maxTrackedItems?: number;
      maxTruncationHistory?: number;
    } = {},
  ) {
    this.carrier_mark_interval_ms = options.carrierMarkIntervalMs ?? 160;
    this.fade_out_ms = options.fadeOutMs ?? 30;
    this.maxTrackedItems = Math.max(1, options.maxTrackedItems ?? 16);
    this.maxTruncationHistory = Math.max(1, options.maxTruncationHistory ?? 500);
  }

  public registerSentAudio(options: {
    itemId: string;
    contentIndex: number;
    audioBytes: Uint8Array;
    audioFormat: AudioFormat;
    transcriptDelta?: string;
    wordTimestamps?: readonly WordTimestamp[] | null;
  }): string[] {
    const buf = Buffer.from(options.audioBytes);
    let state = this.items.get(options.itemId);
    if (!state) {
      state = {
        item_id: options.itemId,
        content_index: options.contentIndex,
        audio_format: options.audioFormat,
        server_sent_bytes: 0,
        server_sent_ms: 0.0,
        client_played_ms: 0.0,
        full_text: "",
        word_timestamps: [],
        marks_sent: new Map(),
        last_mark_at_ms: 0.0,
        mark_counter: 0,
        last_pcm_tail: Buffer.alloc(0),
      };
      while (this.items.size >= this.maxTrackedItems) {
        const oldestId = this.items.keys().next().value;
        if (oldestId === undefined) break;
        this.items.delete(oldestId);
      }
      this.items.set(options.itemId, state);
    } else {
      state.content_index = options.contentIndex;
      state.audio_format = options.audioFormat;
    }

    state.server_sent_bytes += buf.length;
    state.server_sent_ms = state.audio_format.msForBytes(state.server_sent_bytes);
    if (options.transcriptDelta) {
      state.full_text += options.transcriptDelta;
    }
    if (options.wordTimestamps && options.wordTimestamps.length > 0) {
      state.word_timestamps.push(...options.wordTimestamps);
    }
    if (options.audioFormat.codec === AudioCodec.PCM16 && buf.length > 0) {
      const fadeBytes = options.audioFormat.bytesForMs(this.fade_out_ms);
      const combined = Buffer.concat([state.last_pcm_tail, buf]);
      state.last_pcm_tail =
        combined.length > fadeBytes
          ? Buffer.from(combined.subarray(combined.length - fadeBytes))
          : combined;
    }

    this.activeItemId = options.itemId;
    this.playing = true;
    this.provisionallyPaused = false;

    const emittedMarks: string[] = [];
    while (state.server_sent_ms - state.last_mark_at_ms >= this.carrier_mark_interval_ms) {
      state.last_mark_at_ms += this.carrier_mark_interval_ms;
      state.mark_counter += 1;
      const markId = `${options.itemId}:m${state.mark_counter}`;
      state.marks_sent.set(markId, Math.min(state.server_sent_ms, state.last_mark_at_ms));
      emittedMarks.push(markId);
    }
    return emittedMarks;
  }

  public reportBrowserWorkletCursor(options: {
    itemId: string;
    renderedSamples: number;
    sampleRateHz: number;
    baseLatencyS?: number;
    outputLatencyS?: number;
  }): number {
    const state = this.items.get(options.itemId);
    if (!state) return 0.0;
    if (
      !Number.isFinite(options.renderedSamples) ||
      !Number.isFinite(options.sampleRateHz) ||
      options.sampleRateHz <= 0
    ) {
      return state.client_played_ms;
    }
    const baseLat =
      options.baseLatencyS !== undefined && Number.isFinite(options.baseLatencyS)
        ? options.baseLatencyS
        : 0.0;
    const outputLat =
      options.outputLatencyS !== undefined && Number.isFinite(options.outputLatencyS)
        ? options.outputLatencyS
        : 0.0;
    const renderedMs = (options.renderedSamples / Math.max(1, options.sampleRateHz)) * 1000.0;
    const hardwareLatencyMs = Math.max(0.0, (baseLat + outputLat) * 1000.0);
    const calibrated = Math.max(0.0, Math.min(state.server_sent_ms, renderedMs - hardwareLatencyMs));
    state.client_played_ms = Number(calibrated.toFixed(3));
    return state.client_played_ms;
  }

  public acknowledgeCarrierMark(markId: string): number {
    const colonIdx = markId.indexOf(":");
    const itemId = colonIdx === -1 ? markId : markId.slice(0, colonIdx);
    const state = this.items.get(itemId);
    if (!state) return 0.0;
    const markMs = state.marks_sent.get(markId);
    if (markMs === undefined) return state.client_played_ms;
    state.client_played_ms = Number(
      Math.max(state.client_played_ms, Math.min(state.server_sent_ms, markMs)).toFixed(3),
    );
    return state.client_played_ms;
  }

  public provisionalPause(): void {
    if (this.playing) {
      this.provisionallyPaused = true;
    }
  }

  public resumeFromProvisionalPause(): void {
    this.provisionallyPaused = false;
  }

  public completeItem(itemId: string): void {
    this.items.delete(itemId);
    if (this.activeItemId === itemId) {
      this.activeItemId = null;
      this.playing = false;
      this.provisionallyPaused = false;
    }
  }

  public commitBargeInTruncation(options: {
    revision: number;
    itemId?: string | null;
  }): readonly [PlaybackTruncationRecord | null, Buffer] {
    const targetId = options.itemId ?? this.activeItemId;
    if (!targetId || !this.items.has(targetId)) {
      this.stopPlayback();
      return [null, Buffer.alloc(0)];
    }

    const state = this.items.get(targetId)!;
    const audioEndMs = Number(
      Math.max(0.0, Math.min(state.server_sent_ms, state.client_played_ms)).toFixed(3),
    );
    const [heardText, tail] = truncateTranscriptCjkSafe(state.full_text, {
      audioEndMs,
      totalAudioMs: state.server_sent_ms,
      wordTimestamps: state.word_timestamps.length > 0 ? state.word_timestamps : null,
    });
    const fadeTail =
      state.last_pcm_tail.length > 0
        ? applyLinearFadeOutPcm16(
            state.last_pcm_tail,
            state.audio_format.sample_rate_hz,
            this.fade_out_ms,
          )
        : Buffer.alloc(0);

    const record: PlaybackTruncationRecord = Object.freeze({
      item_id: state.item_id,
      content_index: state.content_index,
      server_sent_ms: Number(state.server_sent_ms.toFixed(3)),
      audio_end_ms: audioEndMs,
      full_text: state.full_text,
      heard_text: heardText,
      truncated_tail: tail,
      revision: options.revision,
    });
    this.truncationHistoryList.push(record);
    if (this.truncationHistoryList.length > this.maxTruncationHistory) {
      this.truncationHistoryList.splice(
        0,
        this.truncationHistoryList.length - this.maxTruncationHistory,
      );
    }
    this.items.delete(targetId);
    this.stopPlayback();
    return [record, fadeTail];
  }

  public stopPlayback(): void {
    this.activeItemId = null;
    this.playing = false;
    this.provisionallyPaused = false;
  }

  public clearAll(): void {
    this.items.clear();
    this.stopPlayback();
  }

  public get is_playing(): boolean {
    return this.playing && !this.provisionallyPaused;
  }

  public get active_item_id(): string | null {
    return this.activeItemId;
  }

  public get tracked_item_count(): number {
    return this.items.size;
  }

  public get truncation_history(): PlaybackTruncationRecord[] {
    return [...this.truncationHistoryList];
  }
}
