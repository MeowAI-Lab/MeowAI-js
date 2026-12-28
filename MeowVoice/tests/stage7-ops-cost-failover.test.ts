/**
 * Stage 7 tests: 6 Voice Ops KPIs, SFU/Backend Cost/Min, Bounded OTel Spans,
 * S2S->Cascade Circuit Breaker Failover, Human Agent Handoff Card, Outbound System-1 & Batch QA.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  EngineMode,
  FastOutboundIntentClassifier,
  KillSwitchLevel,
  MeowVoiceRuntime,
  OutboundHybridFunnel,
  SessionBudgetLedger,
  VoiceSettings,
  VoiceTelemetryCollector,
} from "../src/index.js";
import { createApp } from "../src/server-entry.js";

describe("Stage 7: Voice Ops 6 KPIs, FinOps Cost/Min, 3-Tier Failover & Batch QA", () => {
  it("bounds telemetry collector spans and computes SFU/backend cost_per_minute_usd", () => {
    const collector = new VoiceTelemetryCollector("metadata_only", { maxSpans: 2000 });
    for (let idx = 0; idx < 5000; idx += 1) {
      collector.recordSpan({
        name: `meowvoice.span.${idx}`,
        trace_id: "tr_mem_cap",
        kind: "SERVER",
        status: "UNSET",
      });
    }
    expect(collector.spans.length).toBe(2000);

    const ledger = new SessionBudgetLedger({
      session_id: "vs_cost",
      hard_cap_usd: Rational.of(5, 1),
    });
    ledger.chargeAudioSeconds({ input_seconds: 30.0, output_seconds: 30.0, span_kind: "SERVER" });
    ledger.chargeSfuBandwidth({ seconds: 60.0, span_kind: "SERVER" });
    ledger.chargeBackendReasoning({
      input_tokens: 500,
      output_tokens: 200,
      reasoning_tokens: 80,
      span_kind: "SERVER",
    });
    const snap = ledger.snapshot();
    expect(snap["sfu_seconds"]).toBe(60.0);
    expect(snap["backend_reasoning_input_tokens"]).toBe(500);
    expect(Number(snap["cost_per_minute_usd"])).toBeGreaterThan(0.0);

    expect(() =>
      ledger.chargeBackendReasoning({
        input_tokens: 100,
        output_tokens: 50,
        reasoning_tokens: 60,
      }),
    ).toThrow("BILLING REDLINE");
  });

  it("handles S2S failover, Tier-3 human handoff, 6-KPI dashboard, outbound System-1 & Batch QA", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings(), {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    const app = createApp(rt);
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.S2S_NATIVE,
      });
      await rt.dst_store.updateSlots(ctx.session_id, {
        currentIntent: "billing_dispute",
        entityId: "CASE-707",
        slots: { priority: "high" },
        consentRecord: "echo_ok",
      });

      // 1. Simulate S2S upstream 429 overload -> automatic Tier-2 failover to STREAMING_CASCADE
      ctx.s2s_engine.processTurn = async () => {
        throw new Error("HTTP 429 upstream S2S overloaded");
      };
      const t1 = await rt.processUserTurn(ctx.session_id, { utterance: "请查询账单明细" });
      expect(t1["engine_failed_over"]).toBe(true);
      expect(String(t1["failover_reason"])).toContain("429");
      expect(Boolean(t1["spoken_text"])).toBe(true);
      expect(Number(rt.failover_breaker.stats["total_failovers"])).toBeGreaterThanOrEqual(1);

      const t2 = await rt.processUserTurn(ctx.session_id, { utterance: "再核对一下上月费用" });
      expect(t2["engine_failed_over"]).toBe(true);
      expect(rt.failover_breaker.stats["s2s_circuit_open"]).toBe(true);

      await rt.recordTransportStats(ctx.session_id, {
        jitter_ms: 34.0,
        packet_loss_pct: 1.5,
        rtt_ms: 90.0,
      });
      await rt.handleBargeIn(ctx.session_id, {
        provisional_transcript: "停一下转人工",
        played_ms: 200.0,
      });

      // 2. Tier-3 escalation REST + 6-KPI Ops Dashboard
      const escResp = await app.inject({
        method: "POST",
        url: `/v1/sessions/${ctx.session_id}/escalate`,
        headers: { Authorization: `Bearer ${rt.settings.auth_bearer_token}` },
        payload: { reason: "complex_dispute" },
      });
      expect(escResp.statusCode).toBe(200);
      const card = escResp.json() as Record<string, unknown>;
      expect(card["entity_id"]).toBe("CASE-707");
      expect(card["current_intent"]).toBe("billing_dispute");
      expect((card["verified_slots"] as Record<string, unknown>)["priority"]).toBe("high");
      expect(
        rt.control_bus.listEvents(ctx.session_id).some((e) => e.event_type === "human_handoff_ready"),
      ).toBe(true);

      const dashResp = await app.inject({
        method: "GET",
        url: "/v1/ops/voice-dashboard",
        headers: { Authorization: `Bearer ${rt.settings.admin_bearer_token}` },
      });
      expect(dashResp.statusCode).toBe(200);
      const dash = dashResp.json() as Record<string, unknown>;
      const kpis = dash["kpis"] as Record<string, unknown>;
      for (const key of [
        "p90_ttft_ms",
        "p99_ttft_ms",
        "barge_in_p90_ms",
        "mute_glitch_rate",
        "p90_packet_loss_pct",
        "p90_jitter_ms",
        "stale_discard_rate",
        "avg_cost_per_minute_usd",
      ]) {
        expect(kpis).toHaveProperty(key);
      }
      expect(kpis["p90_jitter_ms"]).toBe(34.0);
      expect(Number(kpis["avg_cost_per_minute_usd"])).toBeGreaterThan(0.0);

      // GLOBAL_KILL automatically emits handoff card
      rt.kill_switch.setLevel(KillSwitchLevel.GLOBAL_KILL, "ops_emergency");
      const gk = await rt.processUserTurn(ctx.session_id, { utterance: "还在吗？" });
      expect(gk["blocked"]).toBe(true);
      expect((gk["human_handoff"] as Record<string, unknown>)["entity_id"]).toBe("CASE-707");
      rt.kill_switch.setLevel(KillSwitchLevel.NORMAL, "recovered");

      // 3. Close session -> off-hot-path AsyncBatchQaExporter enqueues 50%-discount JSONL task
      await rt.closeSession(ctx.session_id);
      expect(rt.batch_qa.stats["queued_tasks"]).toBe(1);
      expect(rt.batch_qa.stats["batch_discount_ratio"]).toBe(0.5);
      const lines = rt.batch_qa
        .exportJsonl()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(lines.length).toBe(1);
      expect(lines[0]!["url"]).toBe("/v1/qa/batch");

      // 4. Outbound System-1 pluggable classifier + fast-path hit ratio + legal verbatim replacement
      const customCls = new FastOutboundIntentClassifier({
        externalClassifier: (text) => ({
          intent: text.includes("返点") ? "complex_objection" : "consent_yes",
          confidence: 0.95,
          latency_ms: 42.0,
        }),
      });
      const funnel = new OutboundHybridFunnel({ classifier: customCls });
      funnel.openingPrompt();
      const s1 = funnel.step("同意录音");
      expect(s1.handled_by).toBe("fsm_fast_path");
      const s2 = funnel.step("可以返点吗", {
        llmCandidateReply: "我口头承诺私下返点给您",
      });
      expect(s2.handled_by).toBe("llm_objection_handoff");
      expect(s2.compliance_replaced).toBe(true);
      expect(funnel.fast_path_hit_ratio).toBe(0.5);
    } finally {
      await app.close();
      await rt.close();
    }
  });
});
