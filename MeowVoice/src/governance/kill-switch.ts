/**
 * 3-Level Ops Kill Switch & Counter-Intuitive Voice SLA Governor (Ch17 §17.1-17.2 + Ch20 §20.2).
 */

import { KillSwitchLevel, type LatencyWaterfall } from "../models.js";

export class KillSwitchState {
  public readonly level: KillSwitchLevel;
  public readonly reason: string;
  public readonly updated_by: string;

  public constructor(input: {
    level?: KillSwitchLevel;
    reason?: string;
    updated_by?: string;
  } = {}) {
    this.level = input.level ?? KillSwitchLevel.NORMAL;
    this.reason = input.reason ?? "normal_operation";
    this.updated_by = input.updated_by ?? "system";
  }

  public allowVideoOrAvatar(): boolean {
    return this.level === KillSwitchLevel.NORMAL;
  }

  public allowOutboundOrL2Writes(): boolean {
    return (
      this.level === KillSwitchLevel.NORMAL ||
      this.level === KillSwitchLevel.DEGRADED_AUDIO_ONLY
    );
  }

  public allowInboundAiVoice(): boolean {
    return this.level !== KillSwitchLevel.GLOBAL_KILL;
  }
}

/**
 * Manages 3-level runtime capability shedding synchronized with MeowConsole Ops Panel.
 */
export class OpsKillSwitchController {
  private _state: KillSwitchState = new KillSwitchState();

  public setLevel(
    level: KillSwitchLevel,
    reason: string,
    updatedBy = "ops",
  ): KillSwitchState {
    this._state = new KillSwitchState({ level, reason, updated_by: updatedBy });
    return this._state;
  }

  public get state(): KillSwitchState {
    return this._state;
  }
}

export type MessageEffort = "low" | "medium" | "high";

/**
 * Enforces Ch17 §17.1-17.2 counter-intuitive Phone Voice SLA:
 * - Optimizes `p90 TTFT` WITHOUT first-turn heavy Prefetch (avoids 0.65s -> 0.92s degradation!)
 * - Preserves reasoning accuracy (never disables Thinking -> avoids -24pp collapse);
 *   dynamically switches message-level `output_config.effort` to preserve KV Cache!
 * - Evaluates every turn against the 800ms conversational threshold.
 */
export class VoiceSlaGovernor {
  public static readonly COMPLEX_TROUBLESHOOT_HINTS: readonly string[] = [
    "err-sys",
    "402",
    "故障",
    "异常",
    "审批",
    "政策",
    "赔偿",
    "合同",
    "方案",
    "预算",
  ];

  public readonly target_e2e_ms: number;
  public readonly enable_first_turn_prefetch: boolean;
  public readonly max_waterfalls: number;
  private readonly _complex_hints: readonly string[];
  private readonly _waterfalls: LatencyWaterfall[] = [];

  public constructor(options: {
    target_e2e_ms?: number;
    enable_first_turn_prefetch?: boolean;
    max_waterfalls?: number;
    complex_troubleshoot_hints?: readonly string[];
  } = {}) {
    this.target_e2e_ms = options.target_e2e_ms ?? 800;
    this.enable_first_turn_prefetch = options.enable_first_turn_prefetch ?? false;
    this.max_waterfalls = Math.max(1, options.max_waterfalls ?? 5_000);
    this._complex_hints =
      options.complex_troubleshoot_hints ?? VoiceSlaGovernor.COMPLEX_TROUBLESHOOT_HINTS;
  }

  /** Choose per-message effort while keeping top-level prompt cache immutable. */
  public chooseMessageEffort(utterance: string): MessageEffort {
    const lower = utterance.toLowerCase();
    if (this._complex_hints.some((h) => lower.includes(h.toLowerCase()))) {
      return "medium";
    }
    return "low";
  }

  /** MUST stay false for realtime voice calls (Ch17 §17.1 p90 TTFT empirical rule). */
  public shouldRunFirstTurnHeavyPrefetch(): boolean {
    return this.enable_first_turn_prefetch;
  }

  public recordTurnWaterfall(input: {
    turn_id: string;
    vad_endpointing_ms: number;
    stt_ms: number;
    rag_wiki_tool_ms: number;
    llm_ttft_ms: number;
    tts_ttfa_ms: number;
    transport_jitter_ms: number;
  }): LatencyWaterfall {
    const round2 = (v: number): number => Math.round(v * 100) / 100;
    const e2e = round2(
      input.vad_endpointing_ms +
        input.stt_ms +
        input.rag_wiki_tool_ms +
        input.llm_ttft_ms +
        input.tts_ttfa_ms +
        input.transport_jitter_ms,
    );
    const wf: LatencyWaterfall = {
      turn_id: input.turn_id,
      vad_endpointing_ms: round2(input.vad_endpointing_ms),
      stt_ms: round2(input.stt_ms),
      rag_wiki_tool_ms: round2(input.rag_wiki_tool_ms),
      llm_ttft_ms: round2(input.llm_ttft_ms),
      tts_ttfa_ms: round2(input.tts_ttfa_ms),
      transport_jitter_ms: round2(input.transport_jitter_ms),
      e2e_turn_latency_ms: e2e,
      within_800ms_sla: e2e <= this.target_e2e_ms,
    };
    this._waterfalls.push(wf);
    if (this._waterfalls.length > this.max_waterfalls) {
      this._waterfalls.splice(0, this._waterfalls.length - this.max_waterfalls);
    }
    return wf;
  }

  public p90E2eMs(): number {
    if (this._waterfalls.length === 0) return 0.0;
    const ordered = this._waterfalls
      .map((w) => w.e2e_turn_latency_ms)
      .sort((a, b) => a - b);
    const idx = Math.min(ordered.length - 1, Math.floor(0.9 * (ordered.length - 1)));
    return ordered[idx] ?? 0.0;
  }

  public get waterfalls(): LatencyWaterfall[] {
    return [...this._waterfalls];
  }
}
