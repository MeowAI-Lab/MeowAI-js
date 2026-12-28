/**
 * Stage 0 Architecture Route Selection Contracts & 800ms Golden Latency Budget SLA Governor.
 *
 * Implements Ch13 §13.2 + Ch17 §17.1-17.2:
 * 1. Explicit Architecture Route Profiles (`S2S_NATIVE`, `STREAMING_CASCADE`,
 *    `DUAL_BRAIN_DELEGATION`, `MULTIMODAL_LIVE_TEAM`, `OUTBOUND_HYBRID_FUNNEL`) with per-route
 *    first-audio SLA, 6-stage latency budget caps, transport preference, and compliance posture.
 * 2. Counter-intuitive Phone Voice SLA Governor:
 *    - Tracks `p90 TTFT` (opening silence) alongside `p50`/`p90`/`p99` E2E using conservative
 *      nearest-rank percentiles over a bounded sliding window.
 *    - Forbids first-turn heavy Prefetch unless explicitly overridden for controlled A/B tests.
 *    - Forbids blind `thinking: disabled` without eval verification; emits KV-cache-preserving
 *      empty-content `system` directives (`{"role": "system", "content": [], "output_config": ...}`)
 *      with `Low + Fast Mode` default and dynamic elevation on complex troubleshooting turns.
 *    - Performs per-stage latency breach attribution & optional closed-loop Level-1 auto-shedding
 *      via `OpsKillSwitchController`.
 */

import { EngineMode, ThinkingMode } from "../config.js";
import { KillSwitchLevel, type LatencyWaterfall } from "../models.js";
import type { OpsKillSwitchController } from "./kill-switch.js";

export type MessageEffort = "low" | "medium" | "high";

export interface StageLatencyBudget {
  readonly vad_max_ms: number;
  readonly stt_max_ms: number;
  readonly llm_ttft_max_ms: number;
  readonly tts_ttfa_max_ms: number;
  readonly sync_tool_max_ms: number;
  readonly jitter_max_ms: number;
  readonly e2e_target_ms: number;
  readonly p90_ttft_target_ms: number;
}

export interface VoiceArchitectureProfile {
  readonly engine_mode: EngineMode;
  readonly display_name: string;
  readonly typical_first_audio_ms: readonly [number, number];
  readonly preferred_transport: "webrtc" | "websocket";
  readonly plaintext_inline_audit: boolean;
  readonly requires_parallel_audit_transcript: boolean;
  readonly supports_async_reasoning_backend: boolean;
  readonly requires_tool_free_consent_verifier: boolean;
  readonly cost_tier: "high" | "medium" | "optimal" | "low";
  readonly stage_budget: StageLatencyBudget;
  readonly recommended_for: string;
}

export const ROUTE_PROFILES: Readonly<Record<EngineMode, VoiceArchitectureProfile>> = Object.freeze({
  [EngineMode.S2S_NATIVE]: Object.freeze({
    engine_mode: EngineMode.S2S_NATIVE,
    display_name: "Native Speech-to-Speech (S2S)",
    typical_first_audio_ms: [300, 600] as const,
    preferred_transport: "webrtc" as const,
    plaintext_inline_audit: false,
    requires_parallel_audit_transcript: true,
    supports_async_reasoning_backend: false,
    requires_tool_free_consent_verifier: false,
    cost_tier: "high" as const,
    stage_budget: Object.freeze({
      vad_max_ms: 250.0,
      stt_max_ms: 0.0,
      llm_ttft_max_ms: 250.0,
      tts_ttfa_max_ms: 120.0,
      sync_tool_max_ms: 80.0,
      jitter_max_ms: 50.0,
      e2e_target_ms: 600.0,
      p90_ttft_target_ms: 450.0,
    }),
    recommended_for: "Sub-second emotive companionship, live shopping, and simultaneous translation",
  }),
  [EngineMode.STREAMING_CASCADE]: Object.freeze({
    engine_mode: EngineMode.STREAMING_CASCADE,
    display_name: "Streaming Cascade (STT -> LLM -> WS TTS)",
    typical_first_audio_ms: [800, 1200] as const,
    preferred_transport: "websocket" as const,
    plaintext_inline_audit: true,
    requires_parallel_audit_transcript: false,
    supports_async_reasoning_backend: false,
    requires_tool_free_consent_verifier: false,
    cost_tier: "medium" as const,
    stage_budget: Object.freeze({
      vad_max_ms: 300.0,
      stt_max_ms: 150.0,
      llm_ttft_max_ms: 300.0,
      tts_ttfa_max_ms: 150.0,
      sync_tool_max_ms: 80.0,
      jitter_max_ms: 50.0,
      e2e_target_ms: 800.0,
      p90_ttft_target_ms: 650.0,
    }),
    recommended_for:
      "Regulated finance/government hotlines requiring inline plaintext RAG & guardrails",
  }),
  [EngineMode.DUAL_BRAIN_DELEGATION]: Object.freeze({
    engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
    display_name: "Dual-Brain Decoupled (Fast S2S Frontend + Strong Reasoning Backend)",
    typical_first_audio_ms: [300, 600] as const,
    preferred_transport: "webrtc" as const,
    plaintext_inline_audit: false,
    requires_parallel_audit_transcript: true,
    supports_async_reasoning_backend: true,
    requires_tool_free_consent_verifier: true,
    cost_tier: "optimal" as const,
    stage_budget: Object.freeze({
      vad_max_ms: 250.0,
      stt_max_ms: 0.0,
      llm_ttft_max_ms: 250.0,
      tts_ttfa_max_ms: 120.0,
      sync_tool_max_ms: 80.0,
      jitter_max_ms: 50.0,
      e2e_target_ms: 600.0,
      p90_ttft_target_ms: 450.0,
    }),
    recommended_for:
      "Enterprise complex refunds, claims, troubleshooting, and L2 approval hotlines",
  }),
  [EngineMode.MULTIMODAL_LIVE_TEAM]: Object.freeze({
    engine_mode: EngineMode.MULTIMODAL_LIVE_TEAM,
    display_name: "Low-FPS Multimodal Live Agent Team",
    typical_first_audio_ms: [300, 650] as const,
    preferred_transport: "webrtc" as const,
    plaintext_inline_audit: false,
    requires_parallel_audit_transcript: true,
    supports_async_reasoning_backend: true,
    requires_tool_free_consent_verifier: true,
    cost_tier: "optimal" as const,
    stage_budget: Object.freeze({
      vad_max_ms: 250.0,
      stt_max_ms: 0.0,
      llm_ttft_max_ms: 280.0,
      tts_ttfa_max_ms: 120.0,
      sync_tool_max_ms: 80.0,
      jitter_max_ms: 60.0,
      e2e_target_ms: 650.0,
      p90_ttft_target_ms: 500.0,
    }),
    recommended_for:
      "Live camera field inspection, claims evidence capture, and real-time AV assistance",
  }),
  [EngineMode.OUTBOUND_HYBRID_FUNNEL]: Object.freeze({
    engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
    display_name: "Outbound Hybrid Funnel (Fast Classifier + FSM + Legal Store)",
    typical_first_audio_ms: [120, 350] as const,
    preferred_transport: "websocket" as const,
    plaintext_inline_audit: true,
    requires_parallel_audit_transcript: false,
    supports_async_reasoning_backend: false,
    requires_tool_free_consent_verifier: false,
    cost_tier: "low" as const,
    stage_budget: Object.freeze({
      vad_max_ms: 200.0,
      stt_max_ms: 100.0,
      llm_ttft_max_ms: 150.0,
      tts_ttfa_max_ms: 100.0,
      sync_tool_max_ms: 50.0,
      jitter_max_ms: 40.0,
      e2e_target_ms: 400.0,
      p90_ttft_target_ms: 250.0,
    }),
    recommended_for:
      "High-throughput regulated outbound calling with verbatim legal speech replacement",
  }),
});

export function getRouteProfile(engineMode: EngineMode | string): VoiceArchitectureProfile {
  const mode = engineMode as EngineMode;
  const profile = ROUTE_PROFILES[mode];
  if (!profile) {
    throw new Error(`Unknown EngineMode: ${String(engineMode)}`);
  }
  return profile;
}

export function routeProfileToDict(profile: VoiceArchitectureProfile): Record<string, unknown> {
  return {
    engine_mode: profile.engine_mode,
    display_name: profile.display_name,
    typical_first_audio_ms: [...profile.typical_first_audio_ms],
    preferred_transport: profile.preferred_transport,
    plaintext_inline_audit: profile.plaintext_inline_audit,
    requires_parallel_audit_transcript: profile.requires_parallel_audit_transcript,
    supports_async_reasoning_backend: profile.supports_async_reasoning_backend,
    requires_tool_free_consent_verifier: profile.requires_tool_free_consent_verifier,
    cost_tier: profile.cost_tier,
    stage_budget: { ...profile.stage_budget },
    recommended_for: profile.recommended_for,
  };
}

export function recommendEngineMode(options: {
  strict_plaintext_compliance?: boolean;
  complex_sop?: boolean;
  emotion_priority?: boolean;
  outbound_high_volume?: boolean;
  live_camera_video?: boolean;
} = {}): EngineMode {
  if (options.outbound_high_volume) return EngineMode.OUTBOUND_HYBRID_FUNNEL;
  if (options.live_camera_video) return EngineMode.MULTIMODAL_LIVE_TEAM;
  if (options.complex_sop) return EngineMode.DUAL_BRAIN_DELEGATION;
  if (options.strict_plaintext_compliance) return EngineMode.STREAMING_CASCADE;
  if (options.emotion_priority) return EngineMode.S2S_NATIVE;
  return EngineMode.DUAL_BRAIN_DELEGATION;
}

export function validateRouteInvariants(options: {
  engine_mode: EngineMode;
  enable_parallel_transcription?: boolean;
  thinking_mode?: ThinkingMode;
  thinking_disabled_eval_verified?: boolean;
  enable_first_turn_heavy_prefetch?: boolean;
  allow_prefetch_override?: boolean;
}): VoiceArchitectureProfile {
  const profile = getRouteProfile(options.engine_mode);
  const parallel = options.enable_parallel_transcription ?? true;
  const thinkingMode = options.thinking_mode ?? ThinkingMode.ADAPTIVE_EFFORT;
  if (profile.requires_parallel_audit_transcript && !parallel) {
    throw new Error(
      `AUDIT REDLINE: engine_mode='${options.engine_mode}' has no inline plaintext; ` +
        "parallel audit transcription MUST remain enabled",
    );
  }
  if (options.enable_first_turn_heavy_prefetch && !options.allow_prefetch_override) {
    throw new Error(
      "SLA REDLINE: first-turn heavy prefetch is forbidden in realtime voice " +
        "(p90 TTFT degradation trap)",
    );
  }
  if (thinkingMode === ThinkingMode.DISABLED && !options.thinking_disabled_eval_verified) {
    throw new Error(
      "SLA REDLINE: thinking_mode='disabled' requires eval verification before deployment",
    );
  }
  return profile;
}

export interface ThinkingDirective {
  readonly effort: MessageEffort;
  readonly fast_mode: boolean;
  readonly thinking_enabled: boolean;
  readonly control_message: Record<string, unknown>;
}

/**
 * Emit empty-content `system` message switching effort mid-call without busting Prompt Cache.
 */
export function buildKvCacheEffortMessage(
  effort: MessageEffort,
  options: { fast_mode?: boolean } = {},
): Record<string, unknown> {
  return {
    role: "system",
    content: [],
    output_config: {
      effort,
      fast_mode: options.fast_mode ?? true,
    },
  };
}

function nearestRankPercentile(values: readonly number[], percentile: number): number {
  if (values.length === 0) return 0.0;
  const ordered = [...values].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil(percentile * ordered.length));
  const idx = Math.min(ordered.length - 1, rank - 1);
  return ordered[idx] ?? 0.0;
}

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

  public static readonly HIGH_SEVERITY_HINTS: readonly string[] = [
    "仲裁",
    "诉讼",
    "多单",
    "全面核查",
    "根因分析",
    "root cause",
    "escalation",
  ];

  public readonly target_e2e_ms: number;
  public readonly barge_in_sla_ms: number;
  public readonly enable_first_turn_prefetch: boolean;
  public readonly max_waterfalls: number;
  public readonly thinking_mode: ThinkingMode;
  public readonly enable_fast_mode: boolean;
  public readonly enable_auto_shedding: boolean;
  public readonly auto_shed_min_samples: number;
  private readonly _kill_switch: OpsKillSwitchController | null;
  private readonly _complex_hints: readonly string[];
  private readonly _waterfalls: LatencyWaterfall[] = [];
  private readonly _barge_in_latencies_ms: number[] = [];
  private _barge_in_sla_breaches = 0;
  private _delegation_total = 0;
  private _stale_discard_count = 0;
  private _audio_turns_total = 0;
  private _mute_glitch_count = 0;
  private readonly _webrtc_loss_samples: number[] = [];
  private readonly _webrtc_jitter_samples: number[] = [];
  private _auto_shedding_triggers = 0;

  public constructor(
    options: {
      target_e2e_ms?: number;
      enable_first_turn_prefetch?: boolean;
      max_waterfalls?: number;
      window_size?: number;
      complex_troubleshoot_hints?: readonly string[];
      thinking_mode?: ThinkingMode;
      enable_fast_mode?: boolean;
      kill_switch?: OpsKillSwitchController | null;
      enable_auto_shedding?: boolean;
      auto_shed_min_samples?: number;
      barge_in_sla_ms?: number;
    } = {},
  ) {
    this.target_e2e_ms = options.target_e2e_ms ?? 800;
    this.barge_in_sla_ms = Math.max(50, options.barge_in_sla_ms ?? 200);
    this.enable_first_turn_prefetch = options.enable_first_turn_prefetch ?? false;
    this.max_waterfalls = Math.max(1, options.window_size ?? options.max_waterfalls ?? 500);
    this.thinking_mode = options.thinking_mode ?? ThinkingMode.ADAPTIVE_EFFORT;
    this.enable_fast_mode = options.enable_fast_mode ?? true;
    this._kill_switch = options.kill_switch ?? null;
    this.enable_auto_shedding = options.enable_auto_shedding ?? true;
    this.auto_shed_min_samples = Math.max(1, options.auto_shed_min_samples ?? 3);
    this._complex_hints = (
      options.complex_troubleshoot_hints ?? VoiceSlaGovernor.COMPLEX_TROUBLESHOOT_HINTS
    ).map((h) => h.toLowerCase());
  }

  public chooseMessageEffort(utterance: string, options: { turn_count?: number } = {}): MessageEffort {
    const lower = utterance.toLowerCase();
    const turnCount = options.turn_count ?? 1;
    const hasComplex = this._complex_hints.some((h) => lower.includes(h));
    const hasHighSeverity = VoiceSlaGovernor.HIGH_SEVERITY_HINTS.some((h) => lower.includes(h));
    if (hasHighSeverity || (hasComplex && turnCount >= 6)) {
      return "high";
    }
    if (hasComplex) {
      return "medium";
    }
    return "low";
  }

  public chooseThinkingDirective(
    utterance: string,
    options: { turn_count?: number } = {},
  ): ThinkingDirective {
    const effort = this.chooseMessageEffort(utterance, options);
    const thinkingEnabled = this.thinking_mode !== ThinkingMode.DISABLED;
    return Object.freeze({
      effort,
      fast_mode: this.enable_fast_mode,
      thinking_enabled: thinkingEnabled,
      control_message: buildKvCacheEffortMessage(effort, { fast_mode: this.enable_fast_mode }),
    });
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
    engine_mode?: EngineMode | string;
    async_backend_ms?: number;
  }): LatencyWaterfall {
    const round2 = (v: number): number => Math.round(v * 100) / 100;
    const profile = getRouteProfile(input.engine_mode ?? EngineMode.DUAL_BRAIN_DELEGATION);
    const budget = profile.stage_budget;
    const routeTarget = Math.min(this.target_e2e_ms, budget.e2e_target_ms);

    const e2e = round2(
      input.vad_endpointing_ms +
        input.stt_ms +
        input.rag_wiki_tool_ms +
        input.llm_ttft_ms +
        input.tts_ttfa_ms +
        input.transport_jitter_ms,
    );

    const breached: string[] = [];
    if (input.vad_endpointing_ms > budget.vad_max_ms) breached.push("vad_endpointing");
    if (input.stt_ms > budget.stt_max_ms) breached.push("stt");
    if (input.rag_wiki_tool_ms > budget.sync_tool_max_ms) breached.push("sync_tool");
    if (input.llm_ttft_ms > budget.llm_ttft_max_ms) breached.push("llm_ttft");
    if (input.tts_ttfa_ms > budget.tts_ttfa_max_ms) breached.push("tts_ttfa");
    if (input.transport_jitter_ms > budget.jitter_max_ms) breached.push("transport_jitter");
    if (e2e > routeTarget) breached.push("e2e_total");

    const wf: LatencyWaterfall = {
      turn_id: input.turn_id,
      engine_mode: profile.engine_mode,
      vad_endpointing_ms: round2(input.vad_endpointing_ms),
      stt_ms: round2(input.stt_ms),
      rag_wiki_tool_ms: round2(input.rag_wiki_tool_ms),
      llm_ttft_ms: round2(input.llm_ttft_ms),
      tts_ttfa_ms: round2(input.tts_ttfa_ms),
      transport_jitter_ms: round2(input.transport_jitter_ms),
      e2e_turn_latency_ms: e2e,
      target_e2e_ms: round2(routeTarget),
      within_800ms_sla: e2e <= this.target_e2e_ms,
      within_sla: e2e <= routeTarget && breached.length === 0,
      breached_stages: Object.freeze(breached),
      async_backend_ms: round2(Math.max(0.0, input.async_backend_ms ?? 0.0)),
    };
    this._waterfalls.push(wf);
    if (this._waterfalls.length > this.max_waterfalls) {
      this._waterfalls.splice(0, this._waterfalls.length - this.max_waterfalls);
    }
    this.maybeAutoShed(profile);
    return wf;
  }

  private maybeAutoShed(profile: VoiceArchitectureProfile): void {
    if (
      !this.enable_auto_shedding ||
      this._kill_switch === null ||
      this._kill_switch.state.level !== KillSwitchLevel.NORMAL
    ) {
      return;
    }
    const samples = this.filterWaterfalls(profile.engine_mode);
    if (samples.length < this.auto_shed_min_samples) return;
    const p90E2e = nearestRankPercentile(
      samples.map((w) => w.e2e_turn_latency_ms),
      0.9,
    );
    const p90Ttft = nearestRankPercentile(
      samples.map((w) => w.llm_ttft_ms),
      0.9,
    );
    if (p90E2e > this.target_e2e_ms || p90Ttft > profile.stage_budget.p90_ttft_target_ms) {
      this._auto_shedding_triggers += 1;
      this._kill_switch.setLevel(
        KillSwitchLevel.DEGRADED_AUDIO_ONLY,
        `sla_auto_shedding:${profile.engine_mode}:p90_e2e=${p90E2e.toFixed(1)}ms,p90_ttft=${p90Ttft.toFixed(1)}ms`,
        "sla_governor",
      );
    }
  }

  private filterWaterfalls(engineMode?: EngineMode | string | null): LatencyWaterfall[] {
    if (engineMode == null) return [...this._waterfalls];
    return this._waterfalls.filter((w) => w.engine_mode === String(engineMode));
  }

  public p50E2eMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.e2e_turn_latency_ms),
      0.5,
    );
  }

  public p90E2eMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.e2e_turn_latency_ms),
      0.9,
    );
  }

  public p99E2eMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.e2e_turn_latency_ms),
      0.99,
    );
  }

  public p90TtftMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.llm_ttft_ms),
      0.9,
    );
  }

  public p99TtftMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.llm_ttft_ms),
      0.99,
    );
  }

  public recordWebRtcNetworkSample(input: {
    packet_loss_pct: number;
    jitter_ms: number;
  }): void {
    this._webrtc_loss_samples.push(Math.round(Math.max(0.0, input.packet_loss_pct) * 1000) / 1000);
    this._webrtc_jitter_samples.push(Math.round(Math.max(0.0, input.jitter_ms) * 100) / 100);
    if (this._webrtc_loss_samples.length > this.max_waterfalls) {
      this._webrtc_loss_samples.splice(0, this._webrtc_loss_samples.length - this.max_waterfalls);
    }
    if (this._webrtc_jitter_samples.length > this.max_waterfalls) {
      this._webrtc_jitter_samples.splice(
        0,
        this._webrtc_jitter_samples.length - this.max_waterfalls,
      );
    }
  }

  public p90PacketLossPct(): number {
    return nearestRankPercentile(this._webrtc_loss_samples, 0.9);
  }

  public p90JitterMs(): number {
    return nearestRankPercentile(this._webrtc_jitter_samples, 0.9);
  }

  public recordBargeInLatency(latencyMs: number): boolean {
    const val = Math.round(Math.max(0.0, latencyMs) * 100) / 100;
    this._barge_in_latencies_ms.push(val);
    if (this._barge_in_latencies_ms.length > this.max_waterfalls) {
      this._barge_in_latencies_ms.splice(
        0,
        this._barge_in_latencies_ms.length - this.max_waterfalls,
      );
    }
    const withinSla = val <= this.barge_in_sla_ms;
    if (!withinSla) {
      this._barge_in_sla_breaches += 1;
    }
    return withinSla;
  }

  public bargeInP90Ms(): number {
    return nearestRankPercentile(this._barge_in_latencies_ms, 0.9);
  }

  public recordStaleDiscard(discarded: boolean): void {
    this._delegation_total += 1;
    if (discarded) {
      this._stale_discard_count += 1;
    }
  }

  public staleDiscardRate(): number {
    if (this._delegation_total === 0) return 0.0;
    return Math.round((this._stale_discard_count / this._delegation_total) * 10000) / 10000;
  }

  public recordTurnAudioHealth(hadAudio: boolean): void {
    this._audio_turns_total += 1;
    if (!hadAudio) {
      this._mute_glitch_count += 1;
    }
  }

  public muteGlitchRate(): number {
    if (this._audio_turns_total === 0) return 0.0;
    return Math.round((this._mute_glitch_count / this._audio_turns_total) * 10000) / 10000;
  }

  public p90TtfaMs(engineMode?: EngineMode | string | null): number {
    return nearestRankPercentile(
      this.filterWaterfalls(engineMode).map((w) => w.tts_ttfa_ms),
      0.9,
    );
  }

  public stageBreachSummary(engineMode?: EngineMode | string | null): Record<string, number> {
    const counts: Record<string, number> = {};
    for (const wf of this.filterWaterfalls(engineMode)) {
      for (const stage of wf.breached_stages) {
        counts[stage] = (counts[stage] ?? 0) + 1;
      }
    }
    return counts;
  }

  public snapshot(engineMode?: EngineMode | string | null): Record<string, unknown> {
    const items = this.filterWaterfalls(engineMode);
    return {
      sample_count: items.length,
      window_size: this.max_waterfalls,
      target_e2e_ms: this.target_e2e_ms,
      p50_e2e_ms: this.p50E2eMs(engineMode),
      p90_e2e_ms: this.p90E2eMs(engineMode),
      p99_e2e_ms: this.p99E2eMs(engineMode),
      p90_ttft_ms: this.p90TtftMs(engineMode),
      p99_ttft_ms: this.p99TtftMs(engineMode),
      p90_ttfa_ms: this.p90TtfaMs(engineMode),
      barge_in_p90_ms: this.bargeInP90Ms(),
      barge_in_sla_ms: this.barge_in_sla_ms,
      barge_in_sla_breaches: this._barge_in_sla_breaches,
      stale_discard_count: this._stale_discard_count,
      stale_discard_rate: this.staleDiscardRate(),
      mute_glitch_count: this._mute_glitch_count,
      mute_glitch_rate: this.muteGlitchRate(),
      p90_packet_loss_pct: this.p90PacketLossPct(),
      p90_jitter_ms: this.p90JitterMs(),
      first_turn_heavy_prefetch: this.enable_first_turn_prefetch,
      thinking_mode: this.thinking_mode,
      enable_fast_mode: this.enable_fast_mode,
      stage_breaches: this.stageBreachSummary(engineMode),
      auto_shedding_triggers: this._auto_shedding_triggers,
    };
  }

  public get auto_shedding_triggers(): number {
    return this._auto_shedding_triggers;
  }

  public get waterfalls(): LatencyWaterfall[] {
    return [...this._waterfalls];
  }
}
