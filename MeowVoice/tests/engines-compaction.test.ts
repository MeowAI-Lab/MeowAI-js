/**
 * Tests for S2S, Cascade, ReconnectPolicy, Dual-Brain Delegation, Outbound Legal Funnel & Anti-Mute Compaction.
 */

import { describe, expect, it } from "vitest";

import { AntiMuteAudioCompactor } from "../src/context/compactor.js";
import { ExternalDstStore } from "../src/context/dst-store.js";
import { HandoffStateError, TwoPhaseVoiceTextHandoff } from "../src/context/handoff.js";
import { RetainedAudioBudget } from "../src/context/retained-audio.js";
import {
  RealtimeEngineError,
  ReconnectExhaustedError,
  ReconnectPolicy,
  ResponseCreateSequencer,
  SeenEventDeduplicator,
  validateRealtimeToolChoice,
} from "../src/engines/base.js";
import { StreamingCascadeEngine } from "../src/engines/cascade-pipeline.js";
import { DualBrainDelegator } from "../src/engines/dual-brain.js";
import {
  LegalComplianceSpeechStore,
  OutboundHybridFunnel,
} from "../src/engines/outbound-funnel.js";
import { NativeS2SEngine } from "../src/engines/s2s-adapter.js";
import {
  AudioFormat,
  createCompactionTurn,
  DelegationFallbackLevel,
} from "../src/models.js";

describe("Engines, ReconnectPolicy, Dual-Brain, Outbound Funnel & Anti-Mute Compaction", () => {
  it("reconnect stability window, response sequencer & S2S profiles", async () => {
    const pol = new ReconnectPolicy({
      maxAttempts: 2,
      maxReconnects: 5,
      baseDelayS: 0.5,
      stableResetMs: 30_000,
      jitter: false,
    });
    pol.markConnected(0.0);
    expect(pol.nextBackoffSeconds(5_000.0)).toBe(0.5);
    pol.markConnected(6_000.0);
    expect(pol.nextBackoffSeconds(10_000.0)).toBe(1.0);
    pol.markConnected(12_000.0);
    expect(() => pol.nextBackoffSeconds(15_000.0)).toThrow(ReconnectExhaustedError);

    const pol2 = new ReconnectPolicy({
      maxAttempts: 2,
      maxReconnects: 10,
      baseDelayS: 0.5,
      stableResetMs: 30_000,
      jitter: false,
    });
    pol2.markConnected(0.0);
    expect(pol2.nextBackoffSeconds(1_000.0)).toBe(0.5);
    pol2.markConnected(2_000.0);
    expect(pol2.nextBackoffSeconds(40_000.0)).toBe(0.5);
    expect(pol2.handleGoAway(null)).toBe("local_rebuild");
    expect(pol2.handleGoAway("h_resume_123")).toBe("resume");

    const seq = new ResponseCreateSequencer();
    const [ok1] = await seq.requestResponse("turn1");
    const [ok2, qstatus] = await seq.requestResponse("turn2");
    expect(ok1).toBe(true);
    expect(ok2).toBe(false);
    expect(qstatus).toBe("queued:1");
    const [nextId, nextReason] = await seq.completeOrCancelActive();
    expect(nextId).not.toBeNull();
    expect(nextReason).toBe("turn2");

    expect(() => validateRealtimeToolChoice("required")).toThrow(RealtimeEngineError);

    const dedup = new SeenEventDeduplicator(2);
    expect(dedup.markAndIsNew("e1")).toBe(true);
    expect(dedup.markAndIsNew("e1")).toBe(false);

    const gem = new NativeS2SEngine({ provider: "gemini_live" });
    const cfg = gem.buildSessionConfigPayload({
      audioFormat: new AudioFormat(),
      systemInstructions: "test",
    });
    expect("transparent" in cfg).toBe(false);
    expect(cfg["video_mime_passthrough"]).toBe(true);
    const msg = gem.buildTurnMessagePayload({
      text: "看红灯",
      effortLevel: "medium",
      mediaMime: "image/jpeg",
    });
    expect((msg["output_config"] as Record<string, unknown>)["effort"]).toBe("medium");
    expect(msg["media_mime"]).toBe("image/jpeg");
  });

  it("cascade mid-tool pairing and deadlock-free cancellation", async () => {
    const cascade = new StreamingCascadeEngine();
    cascade.beginToolCall({
      callId: "c1",
      toolName: "meowwiki_lookup",
      argsJson: '{"code":"402"}',
    });
    const appendedNow = cascade.ingestUserUtterance("顺便帮我看下服务条款");
    expect(appendedNow).toBe(false);
    const flushed = cascade.completeToolCall({
      callId: "c1",
      resultText: "ERR-SYS-402 排查手册",
    });
    expect(flushed).toEqual(["顺便帮我看下服务条款"]);
    expect(cascade.assertValidToolPairing()).toBe(true);

    const out = await cascade.processTurn({
      sessionId: "vs_cas",
      userText: "你好",
      userAudio: Buffer.alloc(0),
      audioFormat: new AudioFormat(),
    });
    expect(out.audio_chunks.length).toBeGreaterThanOrEqual(1);
    const cancelRes = await cascade.cancelAndTruncate({
      itemId: out.item_id,
      contentIndex: 0,
      audioEndMs: 80.0,
    });
    expect(cancelRes["stream_closed_cleanly"]).toBe(true);
  });

  it("dual-brain 3-level fallback, revision guard & outbound legal compliance store", async () => {
    const dst = new ExternalDstStore({ rotationMinutes: 30 });
    const deleg = new DualBrainDelegator(dst, { unclassifiedSilenceSettleMs: 1800 });

    expect(
      deleg.determineFallbackLevel({
        frontBrainDelegated: true,
        transcript: "你好",
        silenceElapsedMs: 0,
      }),
    ).toBe(DelegationFallbackLevel.NATIVE_DELEGATION);
    expect(
      deleg.determineFallbackLevel({
        frontBrainDelegated: false,
        transcript: "查下故障工单 ERR-SYS-402",
        silenceElapsedMs: 200,
      }),
    ).toBe(DelegationFallbackLevel.TRANSCRIPT_RECOVERY);
    expect(
      deleg.determineFallbackLevel({
        frontBrainDelegated: false,
        transcript: "嗯好的明白",
        silenceElapsedMs: 1900,
      }),
    ).toBe(DelegationFallbackLevel.SETTLED_UNCLASSIFIED);

    const outcome = await deleg.delegateWithRevisionGuard({
      sessionId: "vs_db",
      transcript: "查一下故障402",
      frontBrainDelegated: true,
      silenceElapsedMs: 0.0,
      backendFn: async (sid) => {
        await dst.persistRevisionBump(sid);
        await new Promise((r) => setImmediate(r));
        return { answer: "stale" };
      },
    });
    expect(outcome.stale_discarded).toBe(true);
    expect(outcome.backend_result).toBeNull();

    const store = new LegalComplianceSpeechStore();
    const chk = store.enforceCompliance("没问题，我口头承诺免审批私下返点给您优惠！");
    expect(chk.replaced).toBe(true);
    expect(chk.matched_script_id).toBe("LEGAL-POLICY-001");
    expect(chk.final_text).not.toContain("私下返点");

    const funnel = new OutboundHybridFunnel();
    const opening = funnel.openingPrompt();
    expect(opening.spoken_text).toContain("AI");
    const dnc = funnel.step("不需要，别打了");
    expect(dnc.state).toBe("closed_dnc");
  });

  it("anti-mute SYSTEM compaction, retained audio budget, DST rotation & two-phase handoff", async () => {
    const compactor = new AntiMuteAudioCompactor({
      retainRawAudioTurns: 2,
      retentionRatio: 0.7,
      maxTurnsBeforeCompact: 4,
    });
    const turns = Array.from({ length: 6 }, (_, i) =>
      createCompactionTurn({
        turn_id: `t${i}`,
        role: i % 2 === 0 ? "user" : "assistant",
        text: `第 ${i} 轮通话内容`,
        has_raw_audio: true,
        audio_bytes: 16000,
        reasoning_summary: i === 5 ? "internal thought" : null,
      }),
    );
    const res = compactor.compactIfNeeded(turns);
    expect(res.compacted).toBe(true);
    expect(res.summary_role).toBe("system");
    expect(res.active_turns[0]?.role).toBe("system");
    expect(res.retired_reasoning_items).toBe(1);
    expect(res.audio_bytes_freed).toBeGreaterThan(0);

    const budget = new RetainedAudioBudget({
      maxBytes: 2000,
      maxSeconds: 10,
      inputSampleRateHz: 8000,
      outputSampleRateHz: 24000,
    });
    budget.append({
      itemId: "i1",
      direction: "input",
      audioBytes: Buffer.alloc(1500, 0),
      sampleRateHz: 8000,
      transcript: "第一句",
    });
    budget.append({
      itemId: "i2",
      direction: "output",
      audioBytes: Buffer.alloc(1500, 0),
      sampleRateHz: 24000,
      transcript: "第二句",
    });
    expect(budget.current_bytes).toBeLessThanOrEqual(2000);
    expect(budget.evicted_audio_count).toBe(1);
    expect(budget.all_transcripts).toEqual(["第一句", "第二句"]);

    const dst = new ExternalDstStore({ rotationMinutes: 30 });
    await dst.getOrCreate("vs_long");
    const rot = await dst.maybeRotateSessionOnTurnGap("vs_long", { elapsedOverrideS: 1900.0 });
    expect(rot.rotated).toBe(true);
    expect(rot.new_rotation_count).toBe(1);

    const ho = new TwoPhaseVoiceTextHandoff("vs_ho");
    expect(ho.appendSegment({ offsetMs: 100, speaker: "user", text: "请帮我建单" })).not.toBeNull();
    expect(ho.appendSegment({ offsetMs: 50, speaker: "user", text: "乱序旧片段" })).toBeNull();
    const t1 = ho.prepare();
    ho.reserve(t1.handoff_id);
    expect(() => {
      const tDup = ho.prepare();
      ho.reserve(tDup.handoff_id);
    }).toThrow(HandoffStateError);
    ho.bindToTurn(t1.handoff_id, "turn_9");
    const committed = ho.commit(t1.handoff_id);
    expect(committed.phase).toBe("committed");
    expect(ho.committed_watermark_ms).toBe(100);
    expect(committed.userOnly()[0]).toHaveProperty("segment_id");
    expect(committed.agentOnly()["bound_turn_id"]).toBe("turn_9");
  });
});
