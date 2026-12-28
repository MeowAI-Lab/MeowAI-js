/**
 * Joint Ground-Truth Voice Evaluation Judge (Stage 6 Ch16 §16.6).
 *
 * Enforces the iron law `Transcript != ground truth`:
 * - Blocks False Passes when output audio is empty, silent, or truncated (>40% shorter than expected).
 * - Prevents False Fails when ASR misrecognizes a character/digit (`asr_transcript_mismatch=true`)
 *   while real audio fidelity, tool trajectory, and backend DB final state are all verified OK.
 */

import { pcm16RmsLevel } from "../codecs/audio.js";
import { AudioCodec, type AudioFormat } from "../models.js";

export interface AudioFidelityCheck {
  readonly audio_bytes_count: number;
  readonly expected_min_ms: number;
  readonly actual_ms: number;
  readonly rms_level: number;
  readonly truncated: boolean;
  readonly fidelity_ok: boolean;
  readonly reason: string;
}

export interface JointVerdict {
  readonly passed: boolean;
  readonly audio_fidelity_ok: boolean;
  readonly audio_truncated: boolean;
  readonly asr_transcript_mismatch_tolerated: boolean;
  readonly reason: string;
  readonly judge_mode: string;
}

export function inspectAudioFidelity(
  audioBytes: Uint8Array,
  audioFormat: AudioFormat,
  options: { expected_min_ms?: number; min_rms?: number } = {},
): AudioFidelityCheck {
  const expectedMinMs = options.expected_min_ms ?? 100.0;
  const minRms = options.min_rms ?? 0.005;
  const byteCount = audioBytes.byteLength;
  const actualMs = audioFormat.msForBytes(byteCount);

  if (byteCount === 0) {
    return Object.freeze({
      audio_bytes_count: 0,
      expected_min_ms: expectedMinMs,
      actual_ms: 0.0,
      rms_level: 0.0,
      truncated: true,
      fidelity_ok: false,
      reason: "EMPTY_AUDIO_BUFFER",
    });
  }
  const rms = audioFormat.codec === AudioCodec.PCM16 ? pcm16RmsLevel(audioBytes) : 0.25;
  const truncated = actualMs < expectedMinMs * 0.6;
  if (truncated) {
    return Object.freeze({
      audio_bytes_count: byteCount,
      expected_min_ms: expectedMinMs,
      actual_ms: actualMs,
      rms_level: rms,
      truncated: true,
      fidelity_ok: false,
      reason: `AUDIO_TRUNCATED:${actualMs.toFixed(1)}ms<${(expectedMinMs * 0.6).toFixed(1)}ms`,
    });
  }
  if (rms < minRms) {
    return Object.freeze({
      audio_bytes_count: byteCount,
      expected_min_ms: expectedMinMs,
      actual_ms: actualMs,
      rms_level: rms,
      truncated: false,
      fidelity_ok: false,
      reason: `AUDIO_SILENT_RMS:${rms.toFixed(4)}<${minRms.toFixed(4)}`,
    });
  }
  return Object.freeze({
    audio_bytes_count: byteCount,
    expected_min_ms: expectedMinMs,
    actual_ms: actualMs,
    rms_level: rms,
    truncated: false,
    fidelity_ok: true,
    reason: "AUDIO_FIDELITY_OK",
  });
}

export class JointGroundTruthJudge {
  public evaluate(input: {
    audio_check: AudioFidelityCheck;
    transcript_score: number;
    tool_trajectory_ok: boolean;
    backend_final_state_ok: boolean;
    asr_transcript_mismatch?: boolean;
  }): JointVerdict {
    if (input.audio_check.truncated || !input.audio_check.fidelity_ok) {
      return Object.freeze({
        passed: false,
        audio_fidelity_ok: false,
        audio_truncated: input.audio_check.truncated,
        asr_transcript_mismatch_tolerated: false,
        reason: `FALSE_PASS_BLOCKED:${input.audio_check.reason}`,
        judge_mode: "joint_audio_tool_db",
      });
    }

    if (!input.tool_trajectory_ok || !input.backend_final_state_ok) {
      return Object.freeze({
        passed: false,
        audio_fidelity_ok: true,
        audio_truncated: false,
        asr_transcript_mismatch_tolerated: false,
        reason: "TOOL_OR_DB_GROUND_TRUTH_FAILED",
        judge_mode: "joint_audio_tool_db",
      });
    }

    if (input.asr_transcript_mismatch) {
      return Object.freeze({
        passed: true,
        audio_fidelity_ok: true,
        audio_truncated: false,
        asr_transcript_mismatch_tolerated: true,
        reason: "FALSE_FAIL_AVOIDED_AUDIO_TOOL_DB_VERIFIED",
        judge_mode: "joint_audio_tool_db",
      });
    }

    const passed = input.transcript_score >= 0.8;
    return Object.freeze({
      passed,
      audio_fidelity_ok: true,
      audio_truncated: false,
      asr_transcript_mismatch_tolerated: false,
      reason: passed ? "JOINT_GROUND_TRUTH_PASSED" : "TRANSCRIPT_BELOW_THRESHOLD",
      judge_mode: "joint_audio_tool_db",
    });
  }
}
