/**
 * Per-Session Digital Avatar H.264/AAC MSE Graceful Degradation Controller (Ch13 §13.2).
 *
 * Ensures live H.264/AAC MSE avatar playback automatically degrades to audio-only without
 * dropping the active voice call when encountering:
 * 1. Browser MSE decode / MediaSource errors (`reportMseDecodeError`).
 * 2. Lossy network telemetry (`packet_loss_pct > max_packet_loss_pct` or `jitter_ms > max_jitter_ms`).
 * 3. Excessive consecutive dropped video frames.
 * 4. Global Ops Kill Switch Level 1+ (`kill_switch_allows_video === false`).
 */

import { AvatarRenderMode } from "../models.js";

export interface AvatarTransition {
  readonly previous_mode: AvatarRenderMode;
  readonly current_mode: AvatarRenderMode;
  readonly changed: boolean;
  readonly reason: string;
  readonly audio_track_preserved: boolean;
  toDict(): Record<string, unknown>;
}

function makeTransition(input: {
  previous_mode: AvatarRenderMode;
  current_mode: AvatarRenderMode;
  changed: boolean;
  reason: string;
  audio_track_preserved?: boolean;
}): AvatarTransition {
  const audioPreserved = input.audio_track_preserved ?? true;
  return Object.freeze({
    previous_mode: input.previous_mode,
    current_mode: input.current_mode,
    changed: input.changed,
    reason: input.reason,
    audio_track_preserved: audioPreserved,
    toDict(): Record<string, unknown> {
      return {
        previous_mode: input.previous_mode,
        current_mode: input.current_mode,
        changed: input.changed,
        reason: input.reason,
        audio_track_preserved: audioPreserved,
      };
    },
  });
}

/**
 * Manages smooth avatar H.264/AAC MSE <-> audio-only fallback with recovery hysteresis.
 */
export class AvatarDegradationController {
  public readonly max_packet_loss_pct: number;
  public readonly max_jitter_ms: number;
  public readonly max_dropped_frames: number;
  public readonly recovery_hysteresis_polls: number;

  private _mode: AvatarRenderMode = AvatarRenderMode.AVATAR_H264_MSE;
  private _reason = "healthy_h264_aac_mse";
  private _degradation_count = 0;
  private _decode_error_locked = false;
  private _consecutive_healthy_polls = 0;

  public constructor(
    options: {
      max_packet_loss_pct?: number;
      max_jitter_ms?: number;
      max_dropped_frames?: number;
      recovery_hysteresis_polls?: number;
    } = {},
  ) {
    this.max_packet_loss_pct = options.max_packet_loss_pct ?? 5.0;
    this.max_jitter_ms = options.max_jitter_ms ?? 80.0;
    this.max_dropped_frames = Math.max(1, options.max_dropped_frames ?? 5);
    this.recovery_hysteresis_polls = Math.max(1, options.recovery_hysteresis_polls ?? 3);
  }

  public allowVideoTrack(options: { kill_switch_allows_video?: boolean } = {}): boolean {
    const killAllows = options.kill_switch_allows_video ?? true;
    return killAllows && this._mode === AvatarRenderMode.AVATAR_H264_MSE;
  }

  /** Immediately degrade to audio-only while preserving the voice track. */
  public reportMseDecodeError(reason = "mse_h264_decode_error"): AvatarTransition {
    const prev = this._mode;
    this._decode_error_locked = true;
    this._consecutive_healthy_polls = 0;
    this._mode = AvatarRenderMode.AUDIO_ONLY_FALLBACK;
    this._reason = reason;
    const changed = prev !== this._mode;
    if (changed) {
      this._degradation_count += 1;
    }
    return makeTransition({
      previous_mode: prev,
      current_mode: this._mode,
      changed,
      reason,
      audio_track_preserved: true,
    });
  }

  /** Allow avatar recovery after browser recreates a clean MSE SourceBuffer. */
  public resetDecodeErrorLock(): AvatarTransition {
    const prev = this._mode;
    this._decode_error_locked = false;
    this._consecutive_healthy_polls = 0;
    this._mode = AvatarRenderMode.AVATAR_H264_MSE;
    this._reason = "mse_buffer_reinitialized";
    return makeTransition({
      previous_mode: prev,
      current_mode: this._mode,
      changed: prev !== this._mode,
      reason: this._reason,
      audio_track_preserved: true,
    });
  }

  /** Evaluate WebRTC/MSE network telemetry and smoothly shed or restore avatar video. */
  public evaluateNetworkStats(input: {
    packet_loss_pct: number;
    jitter_ms: number;
    dropped_frames?: number;
    kill_switch_allows_video?: boolean;
  }): AvatarTransition {
    const prev = this._mode;
    const droppedFrames = input.dropped_frames ?? 0;
    const killAllows = input.kill_switch_allows_video ?? true;
    const degradeReasons: string[] = [];

    if (!killAllows) {
      degradeReasons.push("kill_switch_audio_only");
    }
    if (input.packet_loss_pct > this.max_packet_loss_pct) {
      degradeReasons.push(
        `packet_loss=${input.packet_loss_pct.toFixed(2)}%>${this.max_packet_loss_pct.toFixed(1)}%`,
      );
    }
    if (input.jitter_ms > this.max_jitter_ms) {
      degradeReasons.push(
        `jitter=${input.jitter_ms.toFixed(1)}ms>${this.max_jitter_ms.toFixed(1)}ms`,
      );
    }
    if (droppedFrames > this.max_dropped_frames) {
      degradeReasons.push(`dropped_frames=${droppedFrames}>${this.max_dropped_frames}`);
    }

    if (degradeReasons.length > 0) {
      this._consecutive_healthy_polls = 0;
      this._mode = AvatarRenderMode.AUDIO_ONLY_FALLBACK;
      this._reason = degradeReasons.join(";");
      const changed = prev !== this._mode;
      if (changed) {
        this._degradation_count += 1;
      }
      return makeTransition({
        previous_mode: prev,
        current_mode: this._mode,
        changed,
        reason: this._reason,
        audio_track_preserved: true,
      });
    }

    if (this._mode === AvatarRenderMode.AUDIO_ONLY_FALLBACK && !this._decode_error_locked) {
      this._consecutive_healthy_polls += 1;
      if (this._consecutive_healthy_polls >= this.recovery_hysteresis_polls) {
        this._mode = AvatarRenderMode.AVATAR_H264_MSE;
        this._reason = "network_recovered_h264_mse";
        return makeTransition({
          previous_mode: prev,
          current_mode: this._mode,
          changed: true,
          reason: this._reason,
          audio_track_preserved: true,
        });
      }
    }

    return makeTransition({
      previous_mode: prev,
      current_mode: this._mode,
      changed: false,
      reason: this._reason,
      audio_track_preserved: true,
    });
  }

  public get mode(): AvatarRenderMode {
    return this._mode;
  }

  public get degradation_count(): number {
    return this._degradation_count;
  }

  public snapshot(): Record<string, unknown> {
    return {
      mode: this._mode,
      reason: this._reason,
      degradation_count: this._degradation_count,
      decode_error_locked: this._decode_error_locked,
      consecutive_healthy_polls: this._consecutive_healthy_polls,
      audio_track_preserved: true,
    };
  }
}
