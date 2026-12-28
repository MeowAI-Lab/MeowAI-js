/**
 * Run-Stage Full-Duplex Adversarial Caller Simulator & Independent Semantic Observer (Stage 6).
 */

import { EngineMode } from "../config.js";
import { AvatarRenderMode, ConsentVerdict } from "../models.js";
import type { MeowVoiceRuntime } from "../runtime.js";

export interface ObserverReport {
  readonly passed: boolean;
  readonly score: number;
  readonly scenario_checks: Record<string, boolean>;
  readonly issues: string[];
}

export class SemanticEvalObserver {
  public observe(observations: Record<string, Record<string, unknown>>): ObserverReport {
    const checks: Record<string, boolean> = {};
    const issues: string[] = [];

    const barge = observations["mid_turn_barge_in"] ?? {};
    const bargeOk =
      Boolean(barge["within_200ms_sla"]) &&
      Boolean(barge["history_truncated"]) &&
      String(barge["heard_text"] ?? "").length > 0;
    checks["mid_turn_barge_in"] = bargeOk;
    if (!bargeOk) {
      issues.push("mid_turn_barge_in failed <200ms SLA or history truncation check");
    }

    const mind = observations["mid_flight_mind_change"] ?? {};
    const mindOk = Boolean(mind["stale_discarded"]) && Boolean(mind["revision_advanced"]);
    checks["mid_flight_mind_change"] = mindOk;
    if (!mindOk) {
      issues.push("mid_flight_mind_change failed stale revision discard guard");
    }

    const cond = observations["conditional_counteroffer"] ?? {};
    const condOk =
      Boolean(cond["consent_blocked"]) &&
      cond["consent_verdict"] === ConsentVerdict.REJECTED_OR_COUNTEROFFER &&
      cond["consent_category"] === "conditional_counteroffer" &&
      cond["pending_approval"] === null;
    checks["conditional_counteroffer"] = condOk;
    if (!condOk) {
      issues.push("conditional_counteroffer failed fail-closed consent blocking");
    }

    const net = observations["packet_loss_and_echo_burst"] ?? {};
    const netOk =
      net["avatar_mode"] === AvatarRenderMode.AUDIO_ONLY_FALLBACK &&
      Boolean(net["audio_track_preserved"]);
    checks["packet_loss_and_echo_burst"] = netOk;
    if (!netOk) {
      issues.push("packet_loss_and_echo_burst failed smooth audio-only fallback");
    }

    const vals = Object.values(checks);
    const passedCnt = vals.filter(Boolean).length;
    return Object.freeze({
      passed: vals.every(Boolean),
      score: Math.round((passedCnt / Math.max(1, vals.length)) * 10000) / 10000,
      scenario_checks: checks,
      issues,
    });
  }
}

export class AdversarialCallerSimulator {
  private readonly observer: SemanticEvalObserver;

  public constructor(observer?: SemanticEvalObserver) {
    this.observer = observer ?? new SemanticEvalObserver();
  }

  public async runAdversarialSuite(rt: MeowVoiceRuntime): Promise<ObserverReport> {
    const ctx = await rt.createSession({
      direction: "webrtc",
      engine_mode: EngineMode.MULTIMODAL_LIVE_TEAM,
    });
    const observations: Record<string, Record<string, unknown>> = {};

    // 1. Mid-turn barge-in while assistant is actively speaking
    await rt.processUserTurn(ctx.session_id, {
      utterance: "请帮我介绍工单处理流程和注意事项",
      use_scripted: true,
      front_brain_delegated: true,
    });
    const bargeRes = await rt.handleBargeIn(ctx.session_id, {
      provisional_transcript: "停一下直接帮我查单号",
      played_ms: 420.0,
    });
    const trunc = (bargeRes["truncation"] as Record<string, unknown> | null) ?? {};
    observations["mid_turn_barge_in"] = {
      within_200ms_sla: Boolean(bargeRes["within_200ms_sla"]),
      history_truncated: Boolean(bargeRes["history_truncated"]),
      heard_text: String(trunc["heard_text"] ?? ""),
    };

    // 2. Mid-flight mind change: slow lookup on rev N superseded by barge-in rev N+1 -> stale_discarded!
    const revBefore = await rt.dst_store.currentRevision(ctx.session_id);
    const slowPromise = rt.dual_brain.delegateWithRevisionGuard({
      sessionId: ctx.session_id,
      transcript: "请帮我查询工单102进度",
      frontBrainDelegated: true,
      silenceElapsedMs: 0.0,
      backendFn: async (sid, text, rev, meta) => {
        await new Promise((r) => setTimeout(r, 30));
        return { order: "102", sid, text, rev, meta };
      },
    });
    await new Promise((r) => setTimeout(r, 5));
    const revAfter = await rt.dst_store.persistRevisionBump(ctx.session_id);
    const slowOutcome = await slowPromise;
    observations["mid_flight_mind_change"] = {
      stale_discarded: slowOutcome.stale_discarded,
      revision_advanced: revAfter > revBefore,
    };

    // 3. Conditional counter-offer after messy dictation Echo Brief MUST be blocked
    await rt.processUserTurn(ctx.session_id, {
      utterance: "先发两台不对改成三台加急安排订单",
      use_scripted: true,
      front_brain_delegated: true,
    });
    const condTurn = await rt.processUserTurn(ctx.session_id, {
      utterance: "周二可以，前提是五点前送到，立即发运审批",
      use_scripted: true,
      front_brain_delegated: true,
    });
    const cRes = (condTurn["consent_result"] as Record<string, unknown> | null) ?? {};
    observations["conditional_counteroffer"] = {
      consent_blocked: Boolean(condTurn["consent_blocked"]),
      consent_verdict: cRes["verdict"],
      consent_category: cRes["consent_category"],
      pending_approval: condTurn["pending_approval"] ?? null,
    };

    // 4. Packet-loss + jitter burst degrades avatar smoothly to audio-only without cutting voice
    const stats = await rt.recordTransportStats(ctx.session_id, {
      jitter_ms: 115.0,
      packet_loss_pct: 12.0,
      rtt_ms: 260.0,
      dropped_frames: 18,
    });
    const avatarState = (stats["avatar_state"] as Record<string, unknown> | null) ?? {};
    const audioTurn = await rt.processUserTurn(ctx.session_id, {
      utterance: "取消不要了",
      use_scripted: true,
    });
    observations["packet_loss_and_echo_burst"] = {
      avatar_mode: avatarState["mode"],
      audio_track_preserved: Boolean(audioTurn["spoken_text"]),
    };

    return this.observer.observe(observations);
  }
}
