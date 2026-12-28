/**
 * Stage 4 tests for MeowVoice evicted video frame text degradation, luma pHash
 * and anti-recursive SYSTEM-role voice compaction.
 */

import { describe, expect, it } from "vitest";

import { VideoFrameSampler, computePerceptualHash } from "../src/codecs/video.js";
import { AntiMuteAudioCompactor } from "../src/context/compactor.js";
import { createCompactionTurn } from "../src/models.js";

describe("Stage 4 MeowVoice Multimodal Anti-Explosion & Anti-Recursive Compaction", () => {
  it("degrades evicted video frames to text summaries and computes pixel luma pHash", () => {
    const sameBytes = new TextEncoder().encode("same_header");
    const h1 = computePerceptualHash(sameBytes, 64, {
      lumaPixels: Array.from({ length: 64 }, (_, i) => i),
    });
    const h2 = computePerceptualHash(sameBytes, 64, {
      lumaPixels: Array.from({ length: 64 }, (_, i) => 63 - i),
    });
    expect(h1).not.toBe(h2);

    const sampler = new VideoFrameSampler("sess_v4", {
      targetFps: 2.0,
      slidingWindowFrames: 2,
    });
    const f1 = sampler.ingestFrame({
      frameBytes: Uint8Array.from({ length: 128 }, (_, i) => i),
      lumaPixels: Array.from({ length: 64 }, (_, i) => i),
      width: 320,
      height: 240,
      timestampMs: 1000.0,
      caption: "panel front view",
    });
    const f2 = sampler.ingestFrame({
      frameBytes: Uint8Array.from({ length: 128 }, (_, i) => 127 - i),
      lumaPixels: Array.from({ length: 64 }, (_, i) => 63 - i),
      width: 320,
      height: 240,
      timestampMs: 2000.0,
      caption: "error indicator LED",
    });
    const f3 = sampler.ingestFrame({
      frameBytes: Uint8Array.from({ length: 128 }, (_, i) => (i * 13) % 256),
      lumaPixels: Array.from({ length: 64 }, (_, i) => (i * 17) % 64),
      width: 320,
      height: 240,
      timestampMs: 3000.0,
      caption: "rear cable check",
    });
    expect(f1).not.toBeNull();
    expect(f2).not.toBeNull();
    expect(f3).not.toBeNull();
    expect(sampler.active_window.length).toBe(2);
    expect(sampler.evicted_frame_summaries.length).toBe(1);
    expect(sampler.evicted_frame_summaries[0]).toContain("panel front view");
  });

  it("avoids recursive [VOICE_COMPACTED_CONTEXT] header nesting while preserving SYSTEM role", () => {
    const comp = new AntiMuteAudioCompactor({
      retainRawAudioTurns: 2,
      retentionRatio: 0.5,
      maxTurnsBeforeCompact: 4,
    });
    const turns = Array.from({ length: 6 }, (_, i) =>
      createCompactionTurn({
        turn_id: `t${i}`,
        role: i % 2 === 0 ? "user" : "assistant",
        text: `Fact number ${i}`,
        has_raw_audio: true,
        audio_bytes: 1024,
      }),
    );
    const r1 = comp.compactIfNeeded(turns);
    expect(r1.compacted).toBe(true);
    expect(r1.active_turns[0]!.role).toBe("system");
    expect(r1.active_turns[0]!.text.split("[VOICE_COMPACTED_CONTEXT]").length - 1).toBe(1);

    const more = [
      ...r1.active_turns,
      createCompactionTurn({ turn_id: "t6", role: "user", text: "Follow-up detail 6" }),
      createCompactionTurn({ turn_id: "t7", role: "assistant", text: "Ack detail 7" }),
      createCompactionTurn({ turn_id: "t8", role: "user", text: "Final question 8" }),
    ];
    const r2 = comp.compactIfNeeded(more);
    expect(r2.compacted).toBe(true);
    expect(r2.active_turns[0]!.role).toBe("system");
    expect(r2.active_turns[0]!.text.split("[VOICE_COMPACTED_CONTEXT]").length - 1).toBe(1);
    expect(r2.active_turns[0]!.text).toContain("Fact number 0");
  });
});
