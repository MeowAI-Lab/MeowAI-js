/**
 * Stage 0 Architecture Route Selection & 800ms Golden Latency Budget SLA Tests (WP1-WP5).
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { EngineMode, ThinkingMode, VoiceSettings } from "../src/config.js";
import { VoiceDomainConfig } from "../src/domain-config.js";
import { RealtimeEngineError } from "../src/engines/base.js";
import { NativeS2SEngine } from "../src/engines/s2s-adapter.js";
import { VoiceEvalHarness } from "../src/evaluation/runner.js";
import { OpsKillSwitchController } from "../src/governance/kill-switch.js";
import {
  buildKvCacheEffortMessage,
  getRouteProfile,
  recommendEngineMode,
  ROUTE_PROFILES,
  validateRouteInvariants,
  VoiceSlaGovernor,
} from "../src/governance/sla.js";
import { AudioFormat, KillSwitchLevel } from "../src/models.js";
import { SessionBudgetLedger } from "../src/observability/budget.js";
import { MeowVoiceRuntime } from "../src/runtime.js";

describe("Stage 0 Architecture Route Selection & 800ms Golden Latency Budget (WP1-WP5)", () => {
  it("validates route profiles, recommender, and fail-closed redlines", () => {
    expect(Object.keys(ROUTE_PROFILES)).toHaveLength(Object.values(EngineMode).length);
    expect(recommendEngineMode({ emotion_priority: true })).toBe(EngineMode.S2S_NATIVE);
    expect(recommendEngineMode({ strict_plaintext_compliance: true })).toBe(
      EngineMode.STREAMING_CASCADE,
    );
    expect(recommendEngineMode({ complex_sop: true })).toBe(EngineMode.DUAL_BRAIN_DELEGATION);
    expect(recommendEngineMode({ live_camera_video: true })).toBe(EngineMode.MULTIMODAL_LIVE_TEAM);
    expect(recommendEngineMode({ outbound_high_volume: true })).toBe(
      EngineMode.OUTBOUND_HYBRID_FUNNEL,
    );

    const s2sProf = getRouteProfile(EngineMode.S2S_NATIVE);
    const casProf = getRouteProfile(EngineMode.STREAMING_CASCADE);
    const dbProf = getRouteProfile(EngineMode.DUAL_BRAIN_DELEGATION);
    expect(s2sProf.typical_first_audio_ms).toEqual([300, 600]);
    expect(s2sProf.requires_parallel_audit_transcript).toBe(true);
    expect(casProf.plaintext_inline_audit).toBe(true);
    expect(casProf.stage_budget.e2e_target_ms).toBe(800.0);
    expect(dbProf.supports_async_reasoning_backend).toBe(true);
    expect(dbProf.requires_tool_free_consent_verifier).toBe(true);

    // Redline 1: enable_first_turn_heavy_prefetch fails closed without override
    expect(() => new VoiceSettings({ enable_first_turn_heavy_prefetch: true })).toThrow(
      /SLA REDLINE/,
    );
    const okExp = new VoiceSettings({
      enable_first_turn_heavy_prefetch: true,
      allow_experimental_first_turn_prefetch_override: true,
    });
    expect(okExp.enable_first_turn_heavy_prefetch).toBe(true);

    // Redline 2: thinking_mode=disabled fails closed without eval verification
    expect(() => new VoiceSettings({ thinking_mode: ThinkingMode.DISABLED })).toThrow(
      /SLA REDLINE/,
    );
    const okVerified = new VoiceSettings({
      thinking_mode: ThinkingMode.DISABLED,
      thinking_disabled_eval_verified: true,
    });
    expect(okVerified.thinking_mode).toBe(ThinkingMode.DISABLED);

    // S2S parallel audit redline
    expect(() =>
      validateRouteInvariants({
        engine_mode: EngineMode.S2S_NATIVE,
        enable_parallel_transcription: false,
      }),
    ).toThrow(/AUDIT REDLINE/);

    const s2s = new NativeS2SEngine({ provider: "offline_s2s", requireParallelAudit: true });
    expect(() =>
      s2s.buildSessionConfigPayload({
        audioFormat: new AudioFormat(),
        systemInstructions: "sys",
        enableParallelTranscription: false,
      }),
    ).toThrow(RealtimeEngineError);
  });

  it("tracks p90 TTFT, stage breaches, bounded window, KV-cache system directives & auto-shedding", () => {
    const ks = new OpsKillSwitchController();
    const sla = new VoiceSlaGovernor({
      target_e2e_ms: 800,
      window_size: 4,
      complex_troubleshoot_hints: ["自定义故障码", "退款"],
      kill_switch: ks,
      enable_auto_shedding: true,
      auto_shed_min_samples: 3,
    });

    const dLow = sla.chooseThinkingDirective("你好");
    const dMed = sla.chooseThinkingDirective("帮我查一下自定义故障码");
    const dHigh = sla.chooseThinkingDirective("客户要求仲裁并全面核查多单");
    expect(dLow.effort).toBe("low");
    expect(dLow.fast_mode).toBe(true);
    expect(dLow.thinking_enabled).toBe(true);
    expect(dLow.control_message).toEqual(buildKvCacheEffortMessage("low", { fast_mode: true }));
    expect(dLow.control_message["role"]).toBe("system");
    expect(dLow.control_message["content"]).toEqual([]);
    expect(dMed.effort).toBe("medium");
    expect(dHigh.effort).toBe("high");

    // Conservative nearest-rank p90 on 2 samples returns the higher value
    const slaSmall = new VoiceSlaGovernor({ target_e2e_ms: 800, enable_auto_shedding: false });
    slaSmall.recordTurnWaterfall({
      turn_id: "t1",
      vad_endpointing_ms: 200.0,
      stt_ms: 100.0,
      rag_wiki_tool_ms: 0.0,
      llm_ttft_ms: 180.0,
      tts_ttfa_ms: 100.0,
      transport_jitter_ms: 20.0,
      engine_mode: EngineMode.STREAMING_CASCADE,
    });
    const wf2 = slaSmall.recordTurnWaterfall({
      turn_id: "t2",
      vad_endpointing_ms: 350.0,
      stt_ms: 180.0,
      rag_wiki_tool_ms: 120.0,
      llm_ttft_ms: 340.0,
      tts_ttfa_ms: 170.0,
      transport_jitter_ms: 60.0,
      engine_mode: EngineMode.STREAMING_CASCADE,
    });
    expect(slaSmall.p90E2eMs()).toBe(wf2.e2e_turn_latency_ms);
    expect(slaSmall.p90TtftMs()).toBe(340.0);
    for (const stage of [
      "vad_endpointing",
      "stt",
      "sync_tool",
      "llm_ttft",
      "tts_ttfa",
      "transport_jitter",
      "e2e_total",
    ]) {
      expect(wf2.breached_stages).toContain(stage);
    }

    // Bounded window & auto-shedding triggers Level 1 DEGRADED_AUDIO_ONLY
    for (let i = 0; i < 5; i += 1) {
      sla.recordTurnWaterfall({
        turn_id: `slow_${i}`,
        vad_endpointing_ms: 240.0,
        stt_ms: 0.0,
        rag_wiki_tool_ms: 100.0,
        llm_ttft_ms: 520.0,
        tts_ttfa_ms: 110.0,
        transport_jitter_ms: 20.0,
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
    }
    expect(sla.waterfalls).toHaveLength(4);
    expect(ks.state.level).toBe(KillSwitchLevel.DEGRADED_AUDIO_ONLY);
    expect(sla.auto_shedding_triggers).toBe(1);
  });

  it("meters cascade turns and blocks reasoning > output double-billing", () => {
    const ledger = new SessionBudgetLedger({
      session_id: "vs_cas",
      hard_cap_usd: Rational.fromString("1.00"),
    });
    expect(
      ledger
        .chargeCascadeTurn({
          stt_seconds: 10.0,
          llm_input_tokens: 1000,
          llm_output_tokens: 500,
          reasoning_tokens: 200,
          tts_chars: 400,
          span_kind: "CLIENT",
        })
        .equals(Rational.ZERO),
    ).toBe(true);

    expect(() =>
      ledger.chargeCascadeTurn({
        llm_input_tokens: 100,
        llm_output_tokens: 50,
        reasoning_tokens: 80,
        span_kind: "SERVER",
      }),
    ).toThrow(/BILLING REDLINE/);

    const spent = ledger.chargeCascadeTurn({
      stt_seconds: 6.0,
      llm_input_tokens: 500,
      llm_output_tokens: 200,
      reasoning_tokens: 60,
      tts_chars: 120,
      telephony_seconds: 12.0,
      span_kind: "SERVER",
    });
    expect(spent.gt(Rational.ZERO)).toBe(true);
    const snap = ledger.snapshot();
    expect(snap["stt_seconds"]).toBe(6.0);
    expect(snap["tts_chars"]).toBe(120);
    expect(snap["reasoning_tokens"]).toBe(60);
  });

  it("runs async dual-brain delegation with parallel siblings, fillers, single revision & outbound waterfall", async () => {
    const domain = new VoiceDomainConfig({ complex_troubleshoot_hints: ["专属故障"] });
    const settings = new VoiceSettings({ tool_filler_delay_ms: 15, turn_time_limit_ms: 2000 });
    const rt = new MeowVoiceRuntime(settings, {
      domain_config: domain,
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      expect(ctx.vad.confirm_ms).toBe(settings.provisional_vad_confirm_ms);

      const origRag = rt.siblings.queryMeowragDeep.bind(rt.siblings);
      rt.siblings.queryMeowragDeep = async (question, opts) => {
        await new Promise((r) => setTimeout(r, 30));
        return origRag(question, opts);
      };

      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "专属故障导致高危审批发运 ITEM-100 两件到深圳仓",
        front_brain_delegated: true,
        async_delegate: true,
      });
      const wf = turn["waterfall"] as Record<string, unknown>;
      expect(turn["effort_level"]).toBe("medium");
      expect(turn["async_delegation_scheduled"]).toBe(true);
      expect(wf["rag_wiki_tool_ms"]).toBe(0.0);
      expect(wf["within_sla"]).toBe(true);
      expect(turn["revision"]).toBe(1);
      expect(await rt.dst_store.currentRevision(ctx.session_id)).toBe(1);

      const flushed = await rt.flushBackgroundTasks(ctx.session_id);
      expect(flushed).toBe(1);
      expect(await rt.dst_store.currentRevision(ctx.session_id)).toBe(1);

      const evTypes = rt.control_bus.listEvents(ctx.session_id, 0).map((ev) => ev.event_type);
      expect(evTypes).toContain("echo_brief");
      expect(evTypes).toContain("approval_required");
      expect(ctx.tool_pool.emitted_fillers.length).toBeGreaterThanOrEqual(1);

      // Outbound Hybrid Funnel records waterfall, OTel span & cascade billing
      const ctxOut = await rt.createSession({
        direction: "outbound",
        engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
      });
      const outTurn = await rt.processUserTurn(ctxOut.session_id, {
        utterance: "可以录音，继续说",
      });
      const outWf = outTurn["waterfall"] as Record<string, unknown>;
      const outBudget = outTurn["budget"] as Record<string, unknown>;
      expect(outWf["engine_mode"]).toBe(EngineMode.OUTBOUND_HYBRID_FUNNEL);
      expect(outWf["within_sla"]).toBe(true);
      expect(Number(outBudget["tts_chars"] ?? 0)).toBeGreaterThan(0);
    } finally {
      await rt.close();
    }
  });

  it("passes Stage 0 Architecture & SLA Evaluation Gate inside runFullSuite", async () => {
    const report = await new VoiceEvalHarness().runFullSuite(1);
    expect(report.all_passed).toBe(true);
    expect(report.pass_hat_k).toEqual({ crawl: 1.0, walk: 1.0, run: 1.0 });
    expect(report.stage0_route_matrix?.all_passed).toBe(true);
    expect(Object.keys(report.stage0_route_matrix?.checks ?? {}).sort()).toEqual([
      "dual_brain_delegation",
      "redline_no_blind_thinking_disable_and_route_matrix",
      "redline_no_first_turn_heavy_prefetch",
      "s2s_native",
      "streaming_cascade",
    ]);
  });
});
