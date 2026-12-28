/**
 * Stage 3 Dual-Brain Client Delegation, 3-Level Fallback, Revision Guard & Pre-warmer Tests.
 */

import { describe, expect, it } from "vitest";

import { EngineMode, VoiceSettings } from "../src/config.js";
import { ExternalDstStore } from "../src/context/dst-store.js";
import { DualBrainDelegator } from "../src/engines/dual-brain.js";
import { ConcurrentToolSlotPool } from "../src/governance/tool-slots.js";
import { DelegationFallbackLevel, ToolPriority } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";

describe("Stage 3: Dual-Brain Delegation, 3-Level Fallback, Revision Guard & Pre-warmer", () => {
  it("runs 3-level fallback (native, conditional/classifier recovery, 1.8s settled) & discards stale revisions", async () => {
    const dst = new ExternalDstStore();
    const classifierHits: string[] = [];
    const delegator = new DualBrainDelegator(dst, {
      decisionsClassifier: async (text: string) => {
        classifierHits.push(text);
        return text.includes("安排配送");
      },
    });

    const l1 = await delegator.determineFallbackLevelAsync({
      frontBrainDelegated: true,
      transcript: "查一下",
      silenceElapsedMs: 0,
    });
    expect(l1).toBe(DelegationFallbackLevel.NATIVE_DELEGATION);

    const l2Cond = await delegator.determineFallbackLevelAsync({
      frontBrainDelegated: false,
      transcript: "周二可以，前提 5 点前送到",
      silenceElapsedMs: 200,
    });
    expect(l2Cond).toBe(DelegationFallbackLevel.TRANSCRIPT_RECOVERY);

    const l2Cls = await delegator.determineFallbackLevelAsync({
      frontBrainDelegated: false,
      transcript: "请帮我安排配送",
      silenceElapsedMs: 100,
    });
    expect(l2Cls).toBe(DelegationFallbackLevel.TRANSCRIPT_RECOVERY);
    expect(classifierHits).toHaveLength(1);

    const l3 = await delegator.determineFallbackLevelAsync({
      frontBrainDelegated: false,
      transcript: "那个事情呢",
      silenceElapsedMs: 1900,
    });
    expect(l3).toBe(DelegationFallbackLevel.SETTLED_UNCLASSIFIED);

    // Order 102 slow query -> caller switches to Order 105 -> 102 MUST be stale-discarded!
    let markStarted!: () => void;
    let release102!: () => void;
    const started = new Promise<void>((res) => {
      markStarted = res;
    });
    const gate = new Promise<void>((res) => {
      release102 = res;
    });

    const task102 = delegator.delegateWithRevisionGuard({
      sessionId: "vs_race",
      transcript: "查订单 102",
      frontBrainDelegated: true,
      silenceElapsedMs: 0,
      backendFn: async (_sid, _txt, _rev, meta) => {
        markStarted();
        await gate;
        return { order: "102", request_id: meta["request_id"] };
      },
    });
    await started;
    const rev105 = await dst.persistRevisionBump("vs_race");
    expect(rev105).toBe(2);
    release102();

    const out102 = await task102;
    expect(out102.stale_discarded).toBe(true);
    expect(out102.backend_result).toBeNull();
    expect(out102.request_id).toBeTruthy();
  });

  it("enforces idempotent writes, revision caching, DeliveryFloor & speculative mid-utterance pre-warm", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings({ enable_speculative_cache_prewarm: true }));
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });

      // 1. Idempotent request_id prevents duplicate writes
      const r1 = await rt.siblings.executeMeowflowSop({
        session_id: ctx.session_id,
        action: "submit_l2_action",
        args: { item: "ITEM-100" },
        approved: true,
        request_id: "req_idem_001",
      });
      const r2 = await rt.siblings.executeMeowflowSop({
        session_id: ctx.session_id,
        action: "submit_l2_action",
        args: { item: "ITEM-100" },
        approved: true,
        request_id: "req_idem_001",
      });
      expect(r1.ok && r2.ok && r2.data["idempotent_replay"] === true).toBe(true);
      expect(rt.siblings.spare_shipments_db.size).toBe(1);

      // 2. Per-revision tool pool caching
      const pool = new ConcurrentToolSlotPool({ max_concurrency: 2, filler_delay_ms: 500 });
      let calls = 0;
      const expensive = async (): Promise<Record<string, unknown>> => {
        calls += 1;
        return { summary: "computed_once" };
      };
      const [, d1] = await pool.runWithFiller({
        tool_call_id: "c1",
        tool_name: "diag",
        priority: ToolPriority.NORMAL,
        taskFn: expensive,
        revision: 3,
        cache_key: "ERR-402",
      });
      const [, d2] = await pool.runWithFiller({
        tool_call_id: "c2",
        tool_name: "diag",
        priority: ToolPriority.NORMAL,
        taskFn: expensive,
        revision: 3,
        cache_key: "ERR-402",
      });
      expect(calls).toBe(1);
      expect(pool.cache_hits).toBe(1);
      expect(d1.spoken_summary).toBe("computed_once");
      expect(d2.raw_result["_cache_hit"]).toBe(true);

      // 3. Speculative mid-utterance pre-warm
      const pre = await rt.prewarmInterimTranscript(ctx.session_id, {
        interim_transcript: "我这边报错 ERR-SYS-402 能不能帮我看一下",
      });
      expect(pre["warmed_entities"]).toContain("ERR-SYS-402");

      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "报错 ERR-SYS-402 怎么排查？",
        front_brain_delegated: true,
      });
      expect(rt.prewarmer.stats["hits"]).toBeGreaterThanOrEqual(1);
      expect((turn["waterfall"] as Record<string, unknown>)["within_800ms_sla"]).toBe(true);

      // 4. DeliveryFloor queues NORMAL during active foreground speech & flushes on idle
      const [deliverNow] = ctx.tool_pool.floor.submitResult({
        tool_call_id: "bg_norm_1",
        tool_name: "bg_report",
        priority: ToolPriority.NORMAL,
        spoken_summary: "后台报告已就绪",
        raw_result: { ok: true },
      });
      expect(deliverNow).toBe(false);
      expect(ctx.tool_pool.floor.pending_count).toBe(1);
      const flushed = await rt.flushDeliveryFloorOnIdle(ctx.session_id);
      expect(flushed).toHaveLength(1);
      expect(flushed[0]!["tool_name"]).toBe("bg_report");

      // 5. L2 approval suspends slot via giveBackForApproval & releases on resolve
      const l2Turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "请提交高危审批工单发运 ITEM-100 两件到华东仓",
        front_brain_delegated: true,
      });
      expect(ctx.tool_pool.suspended_approval_count).toBe(1);
      const dstState = await rt.dst_store.getOrCreate(ctx.session_id);
      expect(dstState.entity_id).toBe("ITEM-100");
      const pending = l2Turn["pending_approval"] as Record<string, unknown>;
      const tid = String(pending["ticket_id"]);
      const fullTicket = rt.approval_bridge.listPending(ctx.session_id)[0]!;
      const resolved = await rt.resolveApproval(ctx.session_id, {
        ticket_id: tid,
        decision: "approved",
        hmac_challenge: fullTicket.hmac_challenge,
      });
      expect(resolved["ok"]).toBe(true);
      expect(ctx.tool_pool.suspended_approval_count).toBe(0);
      expect(ctx.tool_pool.active_count).toBe(0);
    } finally {
      await rt.close();
    }
  });
});
