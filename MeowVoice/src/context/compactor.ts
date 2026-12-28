/**
 * Anti-Mute Audio Context Compactor (SYSTEM-role anti-mute invariant + Sawtooth compaction).
 */

import crypto from "node:crypto";

import { type CompactionTurn, createCompactionTurn } from "../models.js";

export const AUDIO_TOKENS_PER_SECOND_ESTIMATE = 25.0;

export interface CompactionResult {
  readonly compacted: boolean;
  readonly compacted_turns_count: number;
  readonly summary_role: string;
  readonly retired_reasoning_items: number;
  readonly audio_bytes_freed: number;
  readonly active_turns: CompactionTurn[];
  readonly estimated_tokens_before: number;
  readonly estimated_tokens_after: number;
  readonly truncation_config: Record<string, unknown>;
}

export class AntiMuteAudioCompactor {
  public readonly retain_raw_audio_turns: number;
  public readonly retention_ratio: number;
  public readonly max_turns_before_compact: number;
  public readonly max_context_tokens: number;
  public readonly trigger_token_ratio: number;
  public readonly sample_rate_hz: number;

  public constructor(
    options: {
      retainRawAudioTurns?: number;
      retentionRatio?: number;
      maxTurnsBeforeCompact?: number;
      maxContextTokens?: number;
      triggerTokenRatio?: number;
      sampleRateHz?: number;
    } = {},
  ) {
    this.retain_raw_audio_turns = Math.max(1, options.retainRawAudioTurns ?? 2);
    this.retention_ratio = Math.max(0.3, Math.min(0.9, options.retentionRatio ?? 0.7));
    this.max_turns_before_compact = Math.max(4, options.maxTurnsBeforeCompact ?? 10);
    this.max_context_tokens = Math.max(1024, options.maxContextTokens ?? 32000);
    this.trigger_token_ratio = Math.max(0.3, Math.min(0.95, options.triggerTokenRatio ?? 0.75));
    this.sample_rate_hz = Math.max(8000, options.sampleRateHz ?? 24000);
  }

  public buildTruncationConfig(): Record<string, unknown> {
    return { type: "retention_ratio", retention_ratio: this.retention_ratio };
  }

  public estimateContextTokens(
    turns: readonly CompactionTurn[],
    options: { sampleRateHz?: number } = {},
  ): number {
    const sr = Math.max(8000, options.sampleRateHz ?? this.sample_rate_hz);
    let total = 0;
    for (const t of turns) {
      if (t.text) {
        total += Math.max(1, Math.ceil(t.text.length / 2));
      }
      if (t.has_raw_audio && t.audio_bytes > 0) {
        const audioSec = t.audio_bytes / (sr * 2);
        total += Math.round(audioSec * AUDIO_TOKENS_PER_SECOND_ESTIMATE);
      }
    }
    return total;
  }

  public stripOldRawAudio(turns: CompactionTurn[]): number {
    const audioIndices: number[] = [];
    for (let i = 0; i < turns.length; i += 1) {
      if (turns[i]!.has_raw_audio) audioIndices.push(i);
    }
    if (audioIndices.length <= this.retain_raw_audio_turns) {
      return 0;
    }
    const toStrip = audioIndices.slice(0, audioIndices.length - this.retain_raw_audio_turns);
    let freed = 0;
    for (const idx of toStrip) {
      const t = turns[idx]!;
      freed += t.audio_bytes;
      turns[idx] = createCompactionTurn({
        ...t,
        has_raw_audio: false,
        audio_bytes: 0,
      });
    }
    return freed;
  }

  public compactIfNeeded(
    turns: readonly CompactionTurn[],
    options: { force?: boolean } = {},
  ): CompactionResult {
    const working = [...turns];
    const estBefore = this.estimateContextTokens(working);
    let freed = this.stripOldRawAudio(working);
    const estAfterStrip = this.estimateContextTokens(working);
    const tokenLimit = Math.floor(this.max_context_tokens * this.trigger_token_ratio);
    const overTokenBudget = estAfterStrip >= tokenLimit;

    if (
      !options.force &&
      working.length <= this.max_turns_before_compact &&
      !overTokenBudget
    ) {
      return Object.freeze({
        compacted: freed > 0,
        compacted_turns_count: 0,
        summary_role: "system",
        retired_reasoning_items: 0,
        audio_bytes_freed: freed,
        active_turns: working,
        estimated_tokens_before: estBefore,
        estimated_tokens_after: estAfterStrip,
        truncation_config: this.buildTruncationConfig(),
      });
    }

    const keepCount = Math.max(
      this.retain_raw_audio_turns,
      Math.floor(working.length * this.retention_ratio),
    );
    const splitAt = Math.max(1, working.length - keepCount);
    const older = working.slice(0, splitAt);
    const recent = working.slice(splitAt);

    let retiredReasoning = 0;
    const sanitizedRecent: CompactionTurn[] = recent.map((t) => {
      if (t.reasoning_summary !== null) {
        retiredReasoning += 1;
        return createCompactionTurn({ ...t, reasoning_summary: null });
      }
      return t;
    });

    // Anti-recursive & anti-mute invariant: carry forward prior facts without nesting summary headers
    const summaryLines: string[] = [];
    for (const t of older) {
      const txt = t.text.trim();
      if (!txt) continue;
      if (txt.startsWith("[VOICE_COMPACTED_CONTEXT]")) {
        for (const ln of txt.split(/\r?\n/).slice(1)) {
          const cleaned = ln.trim();
          if (cleaned && !summaryLines.includes(cleaned)) {
            summaryLines.push(cleaned);
          }
        }
        continue;
      }
      const entry = `- [${t.role}] ${txt.slice(0, 140)}`;
      if (!summaryLines.includes(entry)) {
        summaryLines.push(entry);
      }
    }

    const summaryBody =
      "[VOICE_COMPACTED_CONTEXT] Earlier call facts (speak naturally in audio; " +
      "do NOT switch to text-only):\n" +
      summaryLines.slice(-8).join("\n");

    for (const t of older) freed += t.audio_bytes;

    const summaryTurn = createCompactionTurn({
      turn_id: `sys_cmp_${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`,
      role: "system", // HARD INVARIANT: NEVER "assistant"!
      text: summaryBody,
      has_raw_audio: false,
      audio_bytes: 0,
    });

    if (summaryTurn.role !== "system") {
      throw new Error("ANTI-MUTE INVARIANT VIOLATION: summary must be system role");
    }

    const active = [summaryTurn, ...sanitizedRecent];
    return Object.freeze({
      compacted: true,
      compacted_turns_count: older.length,
      summary_role: "system",
      retired_reasoning_items: retiredReasoning,
      audio_bytes_freed: freed,
      active_turns: active,
      estimated_tokens_before: estBefore,
      estimated_tokens_after: this.estimateContextTokens(active),
      truncation_config: this.buildTruncationConfig(),
    });
  }
}
