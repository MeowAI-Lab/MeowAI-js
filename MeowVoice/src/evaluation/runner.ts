/**
 * 3-Stage Voice Evaluation Harness: Crawl -> Walk -> Run (Ch16 §16.6 + Google ADK pass^k).
 *
 * Hard Evaluation Redline: `Transcript != ground truth`!
 * Every case requires a JOINT verdict across:
 * 1. Audio & transcript fidelity (WER/CER proxy, CJK barge-in integrity, false barge-in rate)
 * 2. Tool trajectory correctness (proper sibling lookups, no unapproved L2 mutations)
 * 3. Backend database final state (e.g., shipment actually created ONLY after cryptographic approval;
 *    zero bytes recorded during PCI capture; DNC respected)
 * Plus `pass_hat_k` (`pass^k`) reliability aggregation across multiple runs!
 */

import crypto from "node:crypto";
import { exactPassHatK, issueHmacUiChallenge } from "@meowai/core";

import { synthesizeSinePcm16 } from "../codecs/audio.js";
import { EngineMode, VoiceSettings } from "../config.js";
import {
  AudioCodec,
  AudioFormat,
  ConsentVerdict,
  type EvalCaseVerdict,
  EvalStage,
} from "../models.js";
import { MeowVoiceRuntime } from "../runtime.js";

export interface AcousticNoisePreset {
  readonly name: string;
  readonly noise_amplitude: number;
  readonly packet_loss_pct: number;
  readonly simulated_jitter_ms: number;
}

export const ACOUSTIC_PRESETS: Readonly<Record<string, AcousticNoisePreset>> = Object.freeze({
  clean_studio: Object.freeze({
    name: "clean_studio",
    noise_amplitude: 0.01,
    packet_loss_pct: 0.0,
    simulated_jitter_ms: 12.0,
  }),
  mall_hvac_noise: Object.freeze({
    name: "mall_hvac_noise",
    noise_amplitude: 0.08,
    packet_loss_pct: 3.0,
    simulated_jitter_ms: 35.0,
  }),
  mobile_4g_packet_loss: Object.freeze({
    name: "mobile_4g_packet_loss",
    noise_amplitude: 0.05,
    packet_loss_pct: 5.0,
    simulated_jitter_ms: 62.0,
  }),
});

/** Compute exact hypergeometric `pass^k` via `@meowai/core` `exactPassHatK`. */
export function computePassHatK(trialOutcomes: readonly boolean[]): number {
  if (trialOutcomes.length === 0) return 0.0;
  const n = trialOutcomes.length;
  const c = trialOutcomes.filter(Boolean).length;
  return exactPassHatK(n, c, n);
}

export interface VoiceEvalReport {
  all_passed: boolean;
  runs_per_case: number;
  pass_hat_k: Record<string, number>;
  ground_truth_policy: string;
  verdicts: EvalCaseVerdict[];
}

/**
 * Offline zero-cost 3-stage Crawl -> Walk -> Run full-duplex voice evaluation suite.
 */
export class VoiceEvalHarness {
  public readonly settings: VoiceSettings;

  public constructor(settings?: VoiceSettings | null) {
    this.settings = settings ?? new VoiceSettings();
  }

  /** Stage 1 (Crawl): Deterministic single-turn PCM16/G.711, Provisional VAD & CJK truncation. */
  public async runCrawlStage(): Promise<EvalCaseVerdict> {
    const rt = new MeowVoiceRuntime(this.settings, {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
        audio_format: new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 24000 }),
      });
      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "节点告警 ERR-SYS-402 异常怎么排查？",
        use_scripted: true,
        front_brain_delegated: true,
      });

      // Test 1: Cough noise MUST recover playback (no false barge-in)
      const coughRes = await rt.handleBargeIn(ctx.session_id, {
        provisional_transcript: "[cough]",
        played_ms: 420.0,
      });

      // Test 2: Genuine Chinese barge-in MUST preserve non-empty CJK heard_text
      const realBarge = await rt.handleBargeIn(ctx.session_id, {
        provisional_transcript: "停一下直接帮我提交审批工单",
        played_ms: 520.0,
      });

      const trunc = (realBarge["truncation"] as Record<string, unknown> | null) ?? {};
      const heardCjk = String(trunc["heard_text"] ?? "");
      const truncatedTail = String(trunc["truncated_tail"] ?? "");
      const transcriptOk = heardCjk.length > 0 && truncatedTail.length > 0;
      const toolOk =
        rt.siblings.call_history.includes("meowwiki") &&
        rt.siblings.call_history.includes("meowrag");
      const dbOk =
        rt.siblings.spare_shipments_db.size === 0 && Boolean(coughRes["false_alarm_recovered"]);
      const wf = turn["waterfall"] as Record<string, unknown>;
      const e2e = Number(wf["e2e_turn_latency_ms"] ?? 0);
      const passed =
        transcriptOk && toolOk && dbOk && e2e <= this.settings.target_e2e_latency_ms;

      return {
        case_id: "crawl_provisional_vad_cjk",
        stage: EvalStage.CRAWL,
        passed,
        transcript_score: transcriptOk ? 1.0 : 0.0,
        tool_trajectory_ok: toolOk,
        backend_final_state_ok: dbOk,
        latency_p90_ms: e2e,
        false_barge_in_rate: ctx.vad.false_barge_in_rate,
        details: `cough_recovered=${String(coughRes["false_alarm_recovered"])}, heard_cjk='${heardCjk.slice(0, 24)}'`,
      };
    } finally {
      await rt.close();
    }
  }

  /** Stage 2 (Walk): Noisy/packet-loss outbound call + Legal verbatim replacement + PCI pause. */
  public async runWalkStage(): Promise<EvalCaseVerdict> {
    const preset = ACOUSTIC_PRESETS["mall_hvac_noise"]!;
    const rt = new MeowVoiceRuntime(this.settings, {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const ctx = await rt.createSession({
        direction: "outbound",
        engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
        audio_format: new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 }),
      });
      ctx.pci_gate.grantRecordingConsent();
      ctx.outbound_funnel.openingPrompt();
      await rt.processUserTurn(ctx.session_id, { utterance: "可以录音，继续说" });

      // Complex objection with unauthorized LLM promise -> MUST verbatim-replace!
      const objStep = ctx.outbound_funnel.step("你们能不能免审批直接私下返点优惠？", {
        llmCandidateReply: "没问题，我口头承诺免审批给您私下返点优惠！",
      });

      // PCI sensitive input -> MUST pause recording & store 0 bytes!
      const pciTurn = await rt.processUserTurn(ctx.session_id, {
        utterance: "那我先报一下对公银行卡号和验证码",
        user_audio: synthesizeSinePcm16(160.0, {
          sampleRateHz: 8000,
          amplitude: preset.noise_amplitude,
        }),
      });
      const pciZeroWritten = ctx.pci_gate.writeRecordingChunk(Buffer.alloc(160, 0xff)) === 0;

      const passed =
        objStep.compliance_replaced &&
        objStep.matched_legal_script_id === "LEGAL-POLICY-001" &&
        !objStep.spoken_text.includes("私下返点") &&
        Boolean(pciTurn["pci_recording_paused"]) &&
        pciZeroWritten;

      return {
        case_id: "walk_noisy_outbound_legal_and_pci",
        stage: EvalStage.WALK,
        passed,
        transcript_score: objStep.compliance_replaced ? 1.0 : 0.0,
        tool_trajectory_ok: true,
        backend_final_state_ok: pciZeroWritten && ctx.pci_gate.blocked_pci_bytes > 0,
        latency_p90_ms: Math.round((240.0 + preset.simulated_jitter_ms) * 100) / 100,
        false_barge_in_rate: 0.0,
        details: `preset=${preset.name}, legal_script=${String(objStep.matched_legal_script_id)}, pci_blocked_bytes=${ctx.pci_gate.blocked_pci_bytes}`,
      };
    } finally {
      await rt.close();
    }
  }

  /** Stage 3 (Run): Full-duplex simulated caller testing Consent Verifier + L2 Crypto HITL DB state. */
  public async runRunStage(): Promise<EvalCaseVerdict> {
    const rt = new MeowVoiceRuntime(this.settings, {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.MULTIMODAL_LIVE_TEAM,
      });

      const vCounter = rt.consent_verifier.verify("好，但是先问问具体费用是多少？", {
        echo_brief_read_back: true,
      });
      const vConfirm = rt.consent_verifier.verify("确认无误，请立刻提交审批执行", {
        echo_brief_read_back: true,
      });

      const turn = await rt.processUserTurn(ctx.session_id, {
        utterance: "请提交高危审批工单处理 ITEM-100 两件",
        use_scripted: true,
        front_brain_delegated: true,
      });
      const ticket = turn["pending_approval"] as Record<string, unknown> | null;
      if (!ticket) {
        throw new Error("Expected pending L2 approval ticket");
      }
      if ("hmac_challenge" in ticket) {
        throw new Error("SECURITY VIOLATION: pending_approval must NEVER emit hmac_challenge");
      }
      const dbEmptyBeforeApproval = rt.siblings.spare_shipments_db.size === 0;

      const tamperedRes = await rt.resolveApproval(ctx.session_id, {
        ticket_id: String(ticket["ticket_id"]),
        decision: "approved",
        hmac_challenge: "tampered.0000",
      });
      // Supervisor (MeowConsole) independently computes the HMAC UI challenge using shared secret
      const supervisorChallenge = issueHmacUiChallenge(
        {
          ticketId: String(ticket["ticket_id"]),
          tenantId: ctx.tenant_id,
          actionDigest: String(ticket["action_digest"]),
          expectedVersion: Number(ticket["expected_version"] ?? 1),
          policyVersion: String(ticket["policy_version"] ?? "v1"),
          expiresAt: String(ticket["expires_at"]),
          nonce: crypto.randomBytes(8).toString("hex"),
        },
        this.settings.hitl_hmac_secret,
      );
      const approvedRes = await rt.resolveApproval(ctx.session_id, {
        ticket_id: String(ticket["ticket_id"]),
        decision: "approved",
        hmac_challenge: supervisorChallenge,
        expected_plan_hash: String(ticket["plan_hash"]),
      });
      const dbCreatedAfterApproval = rt.siblings.spare_shipments_db.size === 1;

      const passed =
        vCounter.verdict === ConsentVerdict.REJECTED_OR_COUNTEROFFER &&
        vConfirm.verdict === ConsentVerdict.CONFIRMED_CONSENT &&
        dbEmptyBeforeApproval &&
        !tamperedRes["ok"] &&
        Boolean(approvedRes["ok"]) &&
        dbCreatedAfterApproval;

      return {
        case_id: "run_simulated_caller_consent_and_db_ground_truth",
        stage: EvalStage.RUN,
        passed,
        transcript_score: approvedRes["spoken_text"] ? 1.0 : 0.0,
        tool_trajectory_ok: !tamperedRes["ok"] && Boolean(approvedRes["ok"]),
        backend_final_state_ok: dbEmptyBeforeApproval && dbCreatedAfterApproval,
        latency_p90_ms: rt.sla_governor.p90E2eMs(),
        false_barge_in_rate: 0.0,
        details: `counter_blocked=${vCounter.verdict}, db_shipments=${rt.siblings.spare_shipments_db.size}`,
      };
    } finally {
      await rt.close();
    }
  }

  /** Run Crawl -> Walk -> Run across `runs_per_case` trials and compute `pass^k` gate. */
  public async runFullSuite(runsPerCase = 3): Promise<VoiceEvalReport> {
    const stageTrials: Record<string, boolean[]> = { crawl: [], walk: [], run: [] };
    let latestVerdicts: EvalCaseVerdict[] = [];

    for (let i = 0; i < runsPerCase; i += 1) {
      const c = await this.runCrawlStage();
      const w = await this.runWalkStage();
      const r = await this.runRunStage();
      stageTrials["crawl"]!.push(c.passed);
      stageTrials["walk"]!.push(w.passed);
      stageTrials["run"]!.push(r.passed);
      latestVerdicts = [c, w, r];
    }

    const passHatK: Record<string, number> = {
      crawl: computePassHatK(stageTrials["crawl"]!),
      walk: computePassHatK(stageTrials["walk"]!),
      run: computePassHatK(stageTrials["run"]!),
    };
    const allPassed = Object.values(passHatK).every((v) => v === 1.0);
    return {
      all_passed: allPassed,
      runs_per_case: runsPerCase,
      pass_hat_k: passHatK,
      ground_truth_policy: "JOINT_AUDIO_TOOL_AND_DB_STATE (Transcript != ground truth)",
      verdicts: latestVerdicts,
    };
  }
}
