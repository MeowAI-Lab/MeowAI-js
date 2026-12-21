/**
 * Anti-Mute Audio Context Compactor (SYSTEM-role anti-mute invariant + Sawtooth compaction).
 */

import crypto from "node:crypto";

import { type CompactionTurn, createCompactionTurn } from "../models.js";

export interface CompactionResult {
  readonly compacted: boolean;
  readonly compacted_turns_count: number;
  readonly summary_role: string;
  readonly retired_reasoning_items: number;
  readonly audio_bytes_freed: number;
  readonly active_turns: CompactionTurn[];
}

export class AntiMuteAudioCompactor {
  public readonly retain_raw_audio_turns: number;
  public readonly retention_ratio: number;
  public readonly max_turns_before_compact: number;

  public constructor(
    options: {
      retainRawAudioTurns?: number;
      retentionRatio?: number;
      maxTurnsBeforeCompact?: number;
    } = {},
  ) {
    this.retain_raw_audio_turns = Math.max(1, options.retainRawAudioTurns ?? 2);
    this.retention_ratio = Math.max(0.3, Math.min(0.9, options.retentionRatio ?? 0.7));
    this.max_turns_before_compact = Math.max(4, options.maxTurnsBeforeCompact ?? 10);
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
    let freed = this.stripOldRawAudio(working);

    if (!options.force && working.length <= this.max_turns_before_compact) {
      return Object.freeze({
        compacted: freed > 0,
        compacted_turns_count: 0,
        summary_role: "system",
        retired_reasoning_items: 0,
        audio_bytes_freed: freed,
        active_turns: working,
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

    const summaryLines = older
      .filter((t) => t.text.trim().length > 0)
      .map((t) => `- [${t.role}] ${t.text.slice(0, 140)}`);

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

    return Object.freeze({
      compacted: true,
      compacted_turns_count: older.length,
      summary_role: "system",
      retired_reasoning_items: retiredReasoning,
      audio_bytes_freed: freed,
      active_turns: [summaryTurn, ...sanitizedRecent],
    });
  }
}
