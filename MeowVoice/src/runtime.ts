/**
 * Unified MeowVoice Runtime Coordinator tying together all 10 subsystems and 6 sibling templates.
 */

import crypto from "node:crypto";
import { isDevEnvironment, Rational } from "@meowai/core";

import { convertAudioBytes, pcm16RmsLevel, synthesizeSinePcm16 } from "./codecs/audio.js";
import { VideoFrameSampler } from "./codecs/video.js";
import { EngineMode, RuntimeProfile, VoiceSettings } from "./config.js";
import { AntiMuteAudioCompactor } from "./context/compactor.js";
import { ExternalDstStore } from "./context/dst-store.js";
import { TwoPhaseVoiceTextHandoff } from "./context/handoff.js";
import { SpeculativeIntentPrewarmer } from "./context/prewarmer.js";
import { RetainedAudioBudget } from "./context/retained-audio.js";
import { CrossModalTimelineAligner } from "./context/timeline-aligner.js";
import { buildVoiceSystemPrompt, sanitizeSpokenText } from "./context/voice-prompt.js";
import { VoiceDomainConfig } from "./domain-config.js";
import { type EngineTurnOutput, ReconnectPolicy } from "./engines/base.js";
import { StreamingCascadeEngine, StreamingTtsSession } from "./engines/cascade-pipeline.js";
import { DualBrainDelegator } from "./engines/dual-brain.js";
import { OutboundHybridFunnel } from "./engines/outbound-funnel.js";
import { NativeS2SEngine } from "./engines/s2s-adapter.js";
import { ScriptedRealtimeVoiceModel } from "./engines/scripted.js";
import { AsrHomophoneNormalizer } from "./governance/asr-normalizer.js";
import {
  buildAiTransparencyMetadata,
  FailClosedPiiRedactor,
  PciPauseRecordingGate,
  TwoStepVoiceCloneConsentManager,
  VoiceprintIsolationGuard,
} from "./governance/compliance.js";
import {
  DualTrackAuditLedger,
  EphemeralSpeakerDiarizer,
} from "./governance/diarization-audit.js";
import {
  buildHumanHandoffCard,
  EngineFailoverCircuitBreaker,
} from "./governance/failover.js";
import {
  CryptoApprovalBridge,
  toPublicApprovalSummary,
  VoiceConsentVerifier,
} from "./governance/hitl-voice.js";
import { OpsKillSwitchController } from "./governance/kill-switch.js";
import {
  getRouteProfile,
  routeProfileToDict,
  validateRouteInvariants,
  VoiceSlaGovernor,
} from "./governance/sla.js";
import {
  ExactSpeechProtocol,
  GuardianAudioInspector,
  stripReasoningTagsStrict,
} from "./governance/security.js";
import { ConcurrentToolSlotPool } from "./governance/tool-slots.js";
import { SixSiblingClientHub } from "./integrations/siblings.js";
import { AvatarDegradationController } from "./media-worker/avatar.js";
import { MutePrivacyController } from "./media-worker/mute-privacy.js";
import { ProvisionalVadEngine, SemanticTurnDetector } from "./media-worker/vad.js";
import { IsolatedMediaWorker, type TranscodeResult } from "./media-worker/worker.js";
import {
  AudioCodec,
  AudioFormat,
  type CallSessionSummary,
  type CompactionTurn,
  ConsentVerdict,
  createCompactionTurn,
  type EchoBrief,
  type PendingApprovalRequest,
  RiskTier,
  ToolPriority,
  utcNowIso,
  VisualAssetOrigin,
} from "./models.js";
import { AsyncBatchQaExporter } from "./observability/batch-qa.js";
import { SessionBudgetLedger } from "./observability/budget.js";
import { VoiceTelemetryCollector } from "./observability/telemetry.js";
import { PlaybackTracker } from "./playback/tracker.js";
import { AudioStrippedControlBus } from "./transport/agui-bridge.js";
import { RedisVoiceSessionStore } from "./transport/realtime-bridges.js";
import { CrossReplicaSessionRegistry } from "./transport/session-registry.js";
import { DtmfBuffer, ReplayProtectedTelnyxVerifier } from "./transport/telephony.js";
import { WebRtcSidebandGateway } from "./transport/webrtc.js";
import { WsConnectionGovernor } from "./transport/ws-gateway.js";

export type VoiceDirection = "inbound" | "outbound" | "webrtc";
export type VoiceSessionStatus = "active" | "awaiting_approval" | "rotated" | "closed";

export interface VoiceSessionContext {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly direction: VoiceDirection;
  readonly engine_mode: EngineMode;
  readonly audio_format: AudioFormat;
  readonly trace_id: string;
  readonly created_at: string;
  status: VoiceSessionStatus;
  readonly vad: ProvisionalVadEngine;
  readonly semantic_turn: SemanticTurnDetector;
  readonly mute: MutePrivacyController;
  readonly playback: PlaybackTracker;
  readonly video: VideoFrameSampler;
  readonly avatar: AvatarDegradationController;
  readonly timeline_aligner: CrossModalTimelineAligner;
  readonly compactor: AntiMuteAudioCompactor;
  readonly audio_budget: RetainedAudioBudget;
  readonly handoff: TwoPhaseVoiceTextHandoff;
  readonly reconnect: ReconnectPolicy;
  readonly dtmf: DtmfBuffer;
  readonly pci_gate: PciPauseRecordingGate;
  readonly diarizer: EphemeralSpeakerDiarizer;
  readonly audit_ledger: DualTrackAuditLedger;
  pending_echo_brief: EchoBrief | null;
  readonly tool_pool: ConcurrentToolSlotPool;
  readonly outbound_funnel: OutboundHybridFunnel;
  readonly budget: SessionBudgetLedger;
  readonly s2s_engine: NativeS2SEngine;
  readonly cascade_engine: StreamingCascadeEngine;
  readonly scripted_engine: ScriptedRealtimeVoiceModel;
  last_engine_kind: "s2s" | "cascade" | "scripted";
  turns: CompactionTurn[];
  turn_count: number;
  active_webrtc_call_id: string | null;
  business_key: string;
  last_transport_jitter_ms: number | null;
  last_barge_in_latency_ms: number | null;
  client_aec_enabled: boolean;
  echo_guard_engaged: boolean;
  recent_barge_in_ts_ms: number[];
  last_activity_at_ms: number;
  readonly background_tasks: Set<Promise<void>>;
}

export class SessionNotFoundError extends Error {
  public constructor(sessionId: string) {
    super(`Voice session not found: ${sessionId}`);
    this.name = "SessionNotFoundError";
  }
}

/**
 * Single dependency-injected runtime instance (zero global mutable singleton races).
 */
export class MeowVoiceRuntime {
  public readonly settings: VoiceSettings;
  public readonly domain_config: VoiceDomainConfig;
  public readonly media_worker: IsolatedMediaWorker;
  public readonly session_registry: CrossReplicaSessionRegistry;
  public readonly control_bus: AudioStrippedControlBus;
  public readonly webrtc: WebRtcSidebandGateway;
  public readonly telnyx_verifier: ReplayProtectedTelnyxVerifier;
  public readonly ws_governor: WsConnectionGovernor;
  public readonly dst_store: ExternalDstStore;
  public readonly dual_brain: DualBrainDelegator;
  public readonly prewarmer: SpeculativeIntentPrewarmer;

  public readonly consent_verifier: VoiceConsentVerifier;
  public readonly asr_normalizer: AsrHomophoneNormalizer;
  public readonly approval_bridge: CryptoApprovalBridge;
  public readonly guardian: GuardianAudioInspector;
  public readonly exact_speech: ExactSpeechProtocol;
  public readonly voiceprint_guard: VoiceprintIsolationGuard;
  public readonly voice_clone_consent: TwoStepVoiceCloneConsentManager;
  public readonly kill_switch: OpsKillSwitchController;
  public readonly failover_breaker: EngineFailoverCircuitBreaker;
  public readonly batch_qa: AsyncBatchQaExporter;
  public readonly sla_governor: VoiceSlaGovernor;
  public readonly telemetry: VoiceTelemetryCollector;
  public readonly siblings: SixSiblingClientHub;

  private readonly _sessions = new Map<string, VoiceSessionContext>();
  private readonly _hydrating = new Map<string, Promise<VoiceSessionContext>>();
  public readonly max_active_sessions: number;
  public readonly session_idle_ttl_ms: number;
  private _idle_eviction_timer: NodeJS.Timeout | null = null;
  private _redis_store: RedisVoiceSessionStore | null;
  private _redis_store_init: Promise<RedisVoiceSessionStore | null> | null = null;
  private readonly _owns_redis_store: boolean;

  public constructor(
    settings?: VoiceSettings | null,
    options: {
      allow_live_siblings?: boolean;
      domain_config?: VoiceDomainConfig | null;
      use_worker_thread?: boolean;
      redis_session_store?: RedisVoiceSessionStore | null;
      max_active_sessions?: number;
      session_idle_ttl_ms?: number;
    } = {},
  ) {
    this.settings = settings ?? new VoiceSettings();
    this.domain_config = options.domain_config ?? new VoiceDomainConfig();
    this.media_worker = new IsolatedMediaWorker({
      maxInflightPackets: this.settings.media_worker_max_inflight_packets,
      maxInflightBytes: this.settings.media_worker_max_inflight_bytes,
      rssRestartMb: this.settings.media_worker_rss_restart_mb,
      useWorkerThread:
        options.use_worker_thread ?? this.settings.media_worker_use_worker_thread,
      jobTimeoutMs: this.settings.media_worker_job_timeout_ms,
    });
    this.session_registry = new CrossReplicaSessionRegistry(this.settings.replica_id);
    this.control_bus = new AudioStrippedControlBus();
    this.webrtc = new WebRtcSidebandGateway({
      ice_servers: this.settings.buildWebRtcIceServers(),
    });
    this.telnyx_verifier = new ReplayProtectedTelnyxVerifier(
      this.settings.webhook_replay_window_seconds,
    );
    this.ws_governor = new WsConnectionGovernor({
      expected_bearer_token: this.settings.auth_bearer_token,
      admin_bearer_token: this.settings.admin_bearer_token,
      signed_bearer_secret: this.settings.hmac_secret,
      stream_token_secret: this.settings.hitl_hmac_secret,
      preauth_max_payload_bytes: this.settings.ws_preauth_max_payload_bytes,
      max_pending_per_ip: this.settings.ws_max_pending_per_ip,
      reauth_interval_seconds: this.settings.ws_reauth_interval_seconds,
      hard_session_max_seconds: this.settings.ws_hard_session_max_seconds,
    });
    this.dst_store = new ExternalDstStore({
      rotationMinutes: this.settings.session_rotation_minutes,
      redisStore: () => this.resolveRedisStore(),
    });
    this.dual_brain = new DualBrainDelegator(this.dst_store, {
      unclassifiedSilenceSettleMs: this.settings.unclassified_silence_settle_ms,
      extraActionTriggers: this.domain_config.delegation_action_triggers,
    });
    this.prewarmer = new SpeculativeIntentPrewarmer();

    this.consent_verifier = new VoiceConsentVerifier();
    this.asr_normalizer = new AsrHomophoneNormalizer(this.domain_config.asr_alias_map);
    this.approval_bridge = new CryptoApprovalBridge(this.settings.hitl_hmac_secret);
    this.guardian = new GuardianAudioInspector();
    this.exact_speech = new ExactSpeechProtocol(
      this.settings.hitl_hmac_secret,
      this.domain_config.exact_speech_allowlist,
    );
    this.voiceprint_guard = new VoiceprintIsolationGuard();
    this.voice_clone_consent = new TwoStepVoiceCloneConsentManager(this.settings.hitl_hmac_secret);
    this.kill_switch = new OpsKillSwitchController();
    this.failover_breaker = new EngineFailoverCircuitBreaker();
    this.batch_qa = new AsyncBatchQaExporter();
    this.sla_governor = new VoiceSlaGovernor({
      target_e2e_ms: this.settings.target_e2e_latency_ms,
      enable_first_turn_prefetch: this.settings.enable_first_turn_heavy_prefetch,
      complex_troubleshoot_hints: this.domain_config.complex_troubleshoot_hints,
      window_size: this.settings.sla_window_size,
      thinking_mode: this.settings.thinking_mode,
      enable_fast_mode: this.settings.enable_fast_mode,
      kill_switch: this.kill_switch,
      enable_auto_shedding: this.settings.enable_sla_auto_shedding,
      barge_in_sla_ms: this.settings.barge_in_sla_ms,
    });
    this.telemetry = new VoiceTelemetryCollector(this.settings.telemetry_privacy_mode);
    const defaultAllowLiveSiblings =
      this.settings.profile === RuntimeProfile.PRODUCTION ||
      !isDevEnvironment(this.settings.environment);
    this.siblings = new SixSiblingClientHub(this.settings, {
      allow_live_http: options.allow_live_siblings ?? defaultAllowLiveSiblings,
      default_tenant_id: this.domain_config.default_tenant_id,
    });

    this._redis_store = options.redis_session_store ?? null;
    this._redis_disabled = options.redis_session_store === null;
    this._owns_redis_store =
      options.redis_session_store === undefined && Boolean(this.settings.redis_url);
    this.max_active_sessions = Math.max(1, Math.trunc(options.max_active_sessions ?? 2_000));
    this.session_idle_ttl_ms = Math.max(
      1_000,
      Math.trunc(
        options.session_idle_ttl_ms ?? Math.max(this.settings.pii_media_ttl_seconds * 1000, 1_800_000),
      ),
    );
    const sweepIntervalMs = Math.min(60_000, Math.max(5_000, Math.floor(this.session_idle_ttl_ms / 2)));
    this._idle_eviction_timer = setInterval(() => {
      void this.evictIdleSessions().catch(() => undefined);
    }, sweepIntervalMs);
    this._idle_eviction_timer.unref?.();
  }

  private readonly _redis_disabled: boolean;
  private _redis_last_fail_ms = 0;
  private readonly _redis_retry_cooldown_ms = 10_000;

  public get active_session_count(): number {
    return this._sessions.size;
  }

  private async resolveRedisStore(): Promise<RedisVoiceSessionStore | null> {
    if (this._redis_disabled) {
      return null;
    }
    if (this._redis_store !== null) {
      return this._redis_store;
    }
    if (!this.settings.redis_url) {
      return null;
    }
    if (!this._redis_store_init) {
      if (
        this._redis_last_fail_ms > 0 &&
        Date.now() - this._redis_last_fail_ms < this._redis_retry_cooldown_ms
      ) {
        return null;
      }
      this._redis_store_init = RedisVoiceSessionStore.fromUrl(this.settings.redis_url)
        .then((store) => {
          this._redis_store = store;
          this._redis_last_fail_ms = 0;
          return store;
        })
        .catch(() => {
          this._redis_store_init = null;
          this._redis_last_fail_ms = Date.now();
          return null;
        });
    }
    return this._redis_store_init;
  }

  private async syncSessionToRedis(ctx: VoiceSessionContext, revision: number): Promise<void> {
    const store = await this.resolveRedisStore();
    if (!store) return;
    try {
      const pendingApprovals = this.approval_bridge.listPending(ctx.session_id).map((t) => ({
        ...t,
        args: { ...t.args },
      }));
      await store.saveSession(ctx.session_id, {
        session_id: ctx.session_id,
        tenant_id: ctx.tenant_id,
        direction: ctx.direction,
        engine_mode: ctx.engine_mode,
        codec: ctx.audio_format.codec,
        sample_rate_hz: ctx.audio_format.sample_rate_hz,
        replica_id: this.settings.replica_id,
        status: ctx.status,
        revision,
        is_muted: ctx.mute.is_muted,
        mute_generation: ctx.mute.generation,
        pci_recording_paused: ctx.pci_gate.paused_for_pci,
        pci_paused_reason: ctx.pci_gate.paused_reason,
        recording_consented: ctx.pci_gate.recording_consented,
        business_key: ctx.business_key,
        pending_echo_brief: ctx.pending_echo_brief
          ? {
              ...ctx.pending_echo_brief,
              verbatim_quotes: [...ctx.pending_echo_brief.verbatim_quotes],
              extracted_fields: { ...ctx.pending_echo_brief.extracted_fields },
            }
          : null,
        spent_usd_fraction: ctx.budget.spent_usd.toString(),
        pending_approvals: pendingApprovals,
        created_at: ctx.created_at,
        updated_at: utcNowIso(),
      });
    } catch {
      // Transient Redis errors must never crash active voice turns
    }
  }

  private buildSessionContext(input: {
    session_id: string;
    tenant_id: string;
    direction: VoiceDirection;
    engine_mode: EngineMode;
    audio_format: AudioFormat;
    status?: VoiceSessionStatus;
    created_at?: string;
    business_key?: string | null;
  }): VoiceSessionContext {
    const { session_id: sid, tenant_id: tenantId, direction, engine_mode: mode, audio_format: fmt } =
      input;
    return {
      session_id: sid,
      tenant_id: tenantId,
      direction,
      engine_mode: mode,
      audio_format: fmt,
      trace_id: `tr_${crypto.randomBytes(8).toString("hex")}`,
      created_at: input.created_at ?? utcNowIso(),
      status: input.status ?? "active",
      vad: new ProvisionalVadEngine({
        audioFormat: fmt,
        onsetPaddingSeconds: this.settings.vad_onset_padding_seconds,
        confirmMs: this.settings.provisional_vad_confirm_ms,
      }),
      semantic_turn: new SemanticTurnDetector({
        silenceEndpointMs: this.settings.vad_silence_endpoint_ms,
        incompleteTurnHoldMs: this.settings.vad_incomplete_turn_hold_ms,
      }),
      mute: new MutePrivacyController({ outputSampleRateHz: fmt.sample_rate_hz }),
      playback: new PlaybackTracker({
        carrierMarkIntervalMs: this.settings.carrier_mark_interval_ms,
        fadeOutMs: this.settings.barge_in_fade_out_ms,
      }),
      video: new VideoFrameSampler(sid, {
        targetFps: this.settings.video_target_fps,
        phashDedupThreshold: this.settings.video_phash_dedup_threshold,
        sceneChangeThreshold: this.settings.video_scene_change_threshold,
        enableAutoSceneChange: this.settings.video_enable_auto_scene_change,
        slidingWindowFrames: this.settings.video_sliding_window_frames,
        maxFrameBytes: this.settings.video_max_frame_bytes,
        maxFramesPerSession: this.settings.video_max_frames_per_session,
        piiMediaTtlSeconds: this.settings.pii_media_ttl_seconds,
      }),
      avatar: new AvatarDegradationController({
        max_packet_loss_pct: this.settings.avatar_max_packet_loss_pct,
        max_jitter_ms: this.settings.avatar_max_jitter_ms,
      }),
      timeline_aligner: new CrossModalTimelineAligner({
        window_ms: this.settings.cross_modal_align_window_ms,
      }),
      compactor: new AntiMuteAudioCompactor({
        retainRawAudioTurns: this.settings.retain_raw_audio_turns,
        retentionRatio: this.settings.compaction_retention_ratio,
        maxContextTokens: this.settings.voice_context_window_tokens,
        triggerTokenRatio: this.settings.compaction_trigger_token_ratio,
        sampleRateHz: fmt.sample_rate_hz,
      }),
      audio_budget: new RetainedAudioBudget({
        maxBytes: this.settings.retained_audio_max_bytes,
        maxSeconds: this.settings.retained_audio_max_seconds,
        inputSampleRateHz: fmt.sample_rate_hz,
        outputSampleRateHz: fmt.sample_rate_hz,
      }),
      handoff: new TwoPhaseVoiceTextHandoff(sid),
      reconnect: new ReconnectPolicy({
        maxAttempts: this.settings.reconnect_max_attempts,
        maxReconnects: this.settings.reconnect_max_session_reconnects,
        baseDelayS: this.settings.reconnect_base_delay_s,
        maxDelayS: this.settings.reconnect_max_delay_s,
        stableResetMs: this.settings.reconnect_stable_reset_ms,
      }),
      dtmf: new DtmfBuffer(),
      pci_gate: new PciPauseRecordingGate(sid),
      diarizer: new EphemeralSpeakerDiarizer(sid, { voiceprintGuard: this.voiceprint_guard }),
      audit_ledger: new DualTrackAuditLedger(sid, {
        ttlSeconds: this.settings.pii_media_ttl_seconds,
      }),
      pending_echo_brief: null,
      tool_pool: new ConcurrentToolSlotPool({
        filler_delay_ms: this.settings.tool_filler_delay_ms,
      }),
      outbound_funnel: new OutboundHybridFunnel(),
      budget: new SessionBudgetLedger({
        session_id: sid,
        hard_cap_usd: this.settings.session_budget_fraction,
      }),
      // Per-session engine instances guarantee zero cross-tenant history/tool/barge-in contamination
      s2s_engine: new NativeS2SEngine({
        provider: "offline_s2s",
        requireParallelAudit: this.settings.require_s2s_parallel_audit,
        fastMode: this.settings.enable_fast_mode,
        maxOutputTokens: this.settings.voice_max_output_tokens,
        vadMode: this.settings.vad_mode,
        semanticVadEagerness: this.settings.semantic_vad_eagerness,
        compactionRetentionRatio: this.settings.compaction_retention_ratio,
      }),
      cascade_engine: new StreamingCascadeEngine({
        fastMode: this.settings.enable_fast_mode,
        maxOutputTokens: this.settings.voice_max_output_tokens,
      }),
      scripted_engine: new ScriptedRealtimeVoiceModel(),
      last_engine_kind: mode === EngineMode.STREAMING_CASCADE ? "cascade" : "s2s",
      turns: [],
      turn_count: 0,
      active_webrtc_call_id: null,
      business_key: input.business_key ?? sid,
      last_transport_jitter_ms: null,
      last_barge_in_latency_ms: null,
      client_aec_enabled: true,
      echo_guard_engaged: false,
      recent_barge_in_ts_ms: [],
      last_activity_at_ms: Date.now(),
      background_tasks: new Set<Promise<void>>(),
    };
  }

  public async flushBackgroundTasks(sessionId: string): Promise<number> {
    const ctx = await this.resolveSession(sessionId);
    const pending = [...ctx.background_tasks];
    if (pending.length === 0) return 0;
    await Promise.allSettled(pending);
    return pending.length;
  }

  private async withTurnTimeout<T>(promise: Promise<T>): Promise<T> {
    const timeoutMs = this.settings.turn_time_limit_ms;
    let timer: NodeJS.Timeout | undefined;
    try {
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error(`TURN_TIME_LIMIT_EXCEEDED:${timeoutMs}ms`));
        }, timeoutMs);
      });
      return await Promise.race([promise, timeoutPromise]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  private async deleteSessionFromRedis(sessionId: string): Promise<void> {
    const store = await this.resolveRedisStore();
    if (!store) return;
    try {
      await store.deleteSession(sessionId);
    } catch {
      // Ignore transient Redis errors during cleanup
    }
  }

  public async createSession(
    options: {
      tenant_id?: string;
      direction?: VoiceDirection;
      engine_mode?: EngineMode | null;
      audio_format?: AudioFormat | null;
      session_id?: string | null;
      business_key?: string | null;
    } = {},
  ): Promise<VoiceSessionContext> {
    const direction = options.direction ?? "webrtc";
    if (!this.kill_switch.state.allowInboundAiVoice()) {
      throw new Error("KILL_SWITCH_GLOBAL_ACTIVE: transfer caller directly to human agent");
    }
    if (direction === "outbound" && !this.kill_switch.state.allowOutboundOrL2Writes()) {
      throw new Error("KILL_SWITCH_OUTBOUND_PAUSED: outbound calls temporarily halted");
    }
    if (this._sessions.size >= this.max_active_sessions) {
      await this.evictIdleSessions();
      if (this._sessions.size >= this.max_active_sessions) {
        throw new Error(
          `SESSION_CAPACITY_EXCEEDED: active sessions reached cap (${this.max_active_sessions})`,
        );
      }
    }

    const sid = options.session_id || `vs_${crypto.randomBytes(6).toString("hex")}`;
    const tenantId = options.tenant_id || this.domain_config.default_tenant_id;
    const mode = options.engine_mode ?? this.settings.default_engine_mode;
    const routeProfile = validateRouteInvariants({
      engine_mode: mode,
      enable_parallel_transcription: this.settings.require_s2s_parallel_audit,
      thinking_mode: this.settings.thinking_mode,
      thinking_disabled_eval_verified: this.settings.thinking_disabled_eval_verified,
      enable_first_turn_heavy_prefetch: this.settings.enable_first_turn_heavy_prefetch,
      allow_prefetch_override: this.settings.allow_experimental_first_turn_prefetch_override,
    });
    const isTelephony = direction === "inbound" || direction === "outbound";
    const fmt =
      options.audio_format ??
      new AudioFormat({
        codec: isTelephony ? AudioCodec.G711_ULAW : AudioCodec.PCM16,
        sample_rate_hz: isTelephony ? 8000 : 24000,
      });

    const ctx = this.buildSessionContext({
      session_id: sid,
      tenant_id: tenantId,
      direction,
      engine_mode: mode,
      audio_format: fmt,
      business_key: options.business_key ?? sid,
    });

    this._sessions.set(sid, ctx);
    await this.session_registry.claimSession(sid, { replica_id: this.settings.replica_id });
    await this.dst_store.getOrCreate(sid, { tenantId });
    await this.syncSessionToRedis(ctx, 0);

    const transparency = buildAiTransparencyMetadata({
      session_id: sid,
      disclosure_enabled: this.settings.ai_voice_disclosure_enabled,
      watermark_enabled: this.settings.watermark_enabled,
      watermark_label: this.domain_config.watermark_label,
      inference_geo: this.settings.inference_geo,
      zero_data_retention: this.settings.zero_data_retention,
    });
    this.control_bus.publish(
      sid,
      "run_started",
      {
        direction,
        engine_mode: mode,
        route_profile: routeProfileToDict(routeProfile),
        codec: fmt.codec,
        sample_rate_hz: fmt.sample_rate_hz,
        transparency,
      },
      { revision: 0 },
    );
    this.telemetry.recordSpan({
      name: "meowvoice.session.start",
      trace_id: ctx.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: { "session.id": sid, direction, codec: fmt.codec },
    });
    return ctx;
  }

  public getSession(sessionId: string): VoiceSessionContext {
    const ctx = this._sessions.get(sessionId);
    if (!ctx) {
      throw new SessionNotFoundError(sessionId);
    }
    return ctx;
  }

  public hasActiveSession(sessionId: string): boolean {
    const ctx = this._sessions.get(sessionId);
    return ctx !== undefined && ctx.status !== "closed";
  }

  /** Evict in-memory sessions that have been idle longer than `session_idle_ttl_ms`. */
  public async evictIdleSessions(nowMs = Date.now()): Promise<number> {
    const expiredIds: string[] = [];
    for (const [sid, ctx] of this._sessions.entries()) {
      if (nowMs - ctx.last_activity_at_ms >= this.session_idle_ttl_ms) {
        expiredIds.push(sid);
      }
    }
    let evicted = 0;
    for (const sid of expiredIds) {
      try {
        await this.closeSession(sid);
        evicted += 1;
      } catch {
        this._sessions.delete(sid);
      }
    }
    return evicted;
  }

  /**
   * Resolve a session from local memory, falling back to `RedisVoiceSessionStore.loadSession()`
   * to hydrate cross-replica sessions seamlessly when Redis is configured.
   */
  public async resolveSession(sessionId: string): Promise<VoiceSessionContext> {
    const local = this._sessions.get(sessionId);
    if (local) {
      local.last_activity_at_ms = Date.now();
      return local;
    }
    const inflight = this._hydrating.get(sessionId);
    if (inflight) {
      return inflight;
    }
    const hydrationPromise = this.hydrateSessionFromRedis(sessionId).finally(() => {
      this._hydrating.delete(sessionId);
    });
    this._hydrating.set(sessionId, hydrationPromise);
    return hydrationPromise;
  }

  private async hydrateSessionFromRedis(sessionId: string): Promise<VoiceSessionContext> {
    const store = await this.resolveRedisStore();
    if (!store) {
      throw new SessionNotFoundError(sessionId);
    }
    let snap: Record<string, unknown> | null = null;
    try {
      snap = await store.loadSession(sessionId);
    } catch {
      snap = null;
    }
    if (!snap || snap["status"] === "closed") {
      throw new SessionNotFoundError(sessionId);
    }

    const rawDir = String(snap["direction"] ?? "webrtc");
    const direction: VoiceDirection =
      rawDir === "inbound" || rawDir === "outbound" || rawDir === "webrtc" ? rawDir : "webrtc";
    const validModes = new Set<string>(Object.values(EngineMode));
    const rawMode = String(snap["engine_mode"] ?? this.settings.default_engine_mode);
    const engineMode = validModes.has(rawMode)
      ? (rawMode as EngineMode)
      : this.settings.default_engine_mode;
    const validCodecs = new Set<string>(Object.values(AudioCodec));
    const isTelephony = direction === "inbound" || direction === "outbound";
    const rawCodec = String(snap["codec"] ?? (isTelephony ? AudioCodec.G711_ULAW : AudioCodec.PCM16));
    const codec = validCodecs.has(rawCodec)
      ? (rawCodec as AudioCodec)
      : isTelephony
        ? AudioCodec.G711_ULAW
        : AudioCodec.PCM16;
    const rawRate = Number(snap["sample_rate_hz"]);
    const sampleRateHz =
      Number.isInteger(rawRate) && rawRate >= 8000 && rawRate <= 48000
        ? rawRate
        : isTelephony
          ? 8000
          : 24000;
    const rawStatus = String(snap["status"] ?? "active");
    const status: VoiceSessionStatus =
      rawStatus === "active" ||
      rawStatus === "awaiting_approval" ||
      rawStatus === "rotated" ||
      rawStatus === "closed"
        ? rawStatus
        : "active";
    const tenantId =
      typeof snap["tenant_id"] === "string" && snap["tenant_id"].trim()
        ? snap["tenant_id"]
        : this.domain_config.default_tenant_id;
    const createdAt = typeof snap["created_at"] === "string" ? snap["created_at"] : utcNowIso();
    const businessKey =
      typeof snap["business_key"] === "string" && snap["business_key"].trim()
        ? snap["business_key"]
        : sessionId;
    const revision =
      typeof snap["revision"] === "number" && Number.isFinite(snap["revision"])
        ? Math.max(0, Math.trunc(snap["revision"]))
        : 0;

    const hydrated = this.buildSessionContext({
      session_id: sessionId,
      tenant_id: tenantId,
      direction,
      engine_mode: engineMode,
      audio_format: new AudioFormat({ codec, sample_rate_hz: sampleRateHz }),
      status,
      created_at: createdAt,
      business_key: businessKey,
    });
    if (snap["is_muted"] === true) {
      hydrated.mute.setMuted(true, 0);
    }
    if (snap["recording_consented"] === true) {
      hydrated.pci_gate.grantRecordingConsent();
    }
    if (snap["pci_recording_paused"] === true) {
      const reason =
        typeof snap["pci_paused_reason"] === "string" && snap["pci_paused_reason"].trim()
          ? snap["pci_paused_reason"]
          : "pci_sensitive_capture";
      hydrated.pci_gate.pause(reason);
    }
    if (
      snap["pending_echo_brief"] &&
      typeof snap["pending_echo_brief"] === "object" &&
      !Array.isArray(snap["pending_echo_brief"])
    ) {
      const rawBrief = snap["pending_echo_brief"] as Record<string, unknown>;
      if (typeof rawBrief["brief_id"] === "string" && typeof rawBrief["proposed_action"] === "string") {
        hydrated.pending_echo_brief = {
          brief_id: rawBrief["brief_id"],
          verbatim_quotes: Array.isArray(rawBrief["verbatim_quotes"])
            ? rawBrief["verbatim_quotes"].map(String)
            : [],
          extracted_fields:
            rawBrief["extracted_fields"] && typeof rawBrief["extracted_fields"] === "object"
              ? { ...(rawBrief["extracted_fields"] as Record<string, unknown>) }
              : {},
          proposed_action: rawBrief["proposed_action"],
          confirmed: rawBrief["confirmed"] === true,
        };
      }
    }
    if (typeof snap["spent_usd_fraction"] === "string" && snap["spent_usd_fraction"].trim()) {
      try {
        hydrated.budget.spent_usd = Rational.fromString(snap["spent_usd_fraction"].trim());
      } catch {
        // Ignore malformed hydrated spend string
      }
    }
    if (Array.isArray(snap["pending_approvals"])) {
      for (const rawTicket of snap["pending_approvals"]) {
        if (
          rawTicket !== null &&
          typeof rawTicket === "object" &&
          typeof (rawTicket as Record<string, unknown>)["ticket_id"] === "string" &&
          typeof (rawTicket as Record<string, unknown>)["session_id"] === "string"
        ) {
          this.approval_bridge.hydrateTicket(rawTicket as PendingApprovalRequest);
        }
      }
    }
    this._sessions.set(sessionId, hydrated);
    await this.session_registry.claimSession(sessionId, { replica_id: this.settings.replica_id });
    const dst = await this.dst_store.getOrCreate(sessionId, { tenantId, initialRevision: revision });
    if (dst.pci_recording_paused && !hydrated.pci_gate.paused_for_pci) {
      hydrated.pci_gate.pause("pci_sensitive_capture");
    }
    if (dst.recording_consented && !hydrated.pci_gate.recording_consented) {
      hydrated.pci_gate.grantRecordingConsent();
    }
    await this.syncSessionToRedis(hydrated, Math.max(revision, dst.revision));
    return hydrated;
  }

  /**
   * Ingest an inbound audio frame through `IsolatedMediaWorker.transcode()` (enforcing
   * packet/byte backpressure and off-main-loop transcoding) and feed PCI recording gate.
   */
  public async ingestAudioFrame(
    sessionId: string,
    audioBytes: Uint8Array | Buffer,
    options: {
      src_format?: AudioFormat | null;
      dst_format?: AudioFormat | null;
    } = {},
  ): Promise<TranscodeResult> {
    const ctx = await this.resolveSession(sessionId);
    const srcFmt = options.src_format ?? ctx.audio_format;
    const dstFmt =
      options.dst_format ??
      new AudioFormat({
        codec: AudioCodec.PCM16,
        sample_rate_hz: ctx.audio_format.sample_rate_hz,
      });
    // Mute privacy redline: NEVER record or transcode live mic bytes while muted/terminated
    if (ctx.mute.is_muted || ctx.mute.session_terminated) {
      return Object.freeze({
        data: Buffer.alloc(0),
        rms_level: 0.0,
        dst_format: dstFmt,
        worker_rss_mb: 0.0,
        recycling_recommended: false,
      });
    }
    const transcoded = await this.media_worker.transcode(audioBytes, srcFmt, dstFmt);
    ctx.pci_gate.writeRecordingChunk(transcoded.data);
    return transcoded;
  }

  public buildSessionSystemPrompt(extraInstructions = ""): string {
    return buildVoiceSystemPrompt(this.domain_config, { extraInstructions });
  }

  /** Process one full realtime voice turn across security, PCI, engines, tools, compaction & OTel. */
  public async processUserTurn(
    sessionId: string,
    input: {
      utterance: string;
      user_audio?: Uint8Array | Buffer | null;
      user_audio_format?: AudioFormat | null;
      use_scripted?: boolean;
      front_brain_delegated?: boolean;
      silence_elapsed_ms?: number;
      async_delegate?: boolean;
      rotation_elapsed_override_s?: number | null;
      requester_user_id?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    if (!this.kill_switch.state.allowInboundAiVoice()) {
      const handoffCard = await this.escalateToHumanAgent(sessionId, {
        reason: "kill_switch_global_active",
      });
      return {
        blocked: true,
        reason: "KILL_SWITCH_GLOBAL_ACTIVE",
        spoken_text: "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
        human_handoff: handoffCard,
      };
    }
    if (ctx.direction === "outbound" && !this.kill_switch.state.allowOutboundOrL2Writes()) {
      return {
        blocked: true,
        reason: "KILL_SWITCH_OUTBOUND_PAUSED",
        spoken_text: "当前外呼服务已暂停，正在为您结束通话。",
      };
    }

    // 1. Guardian audio prompt injection screen
    const guard = this.guardian.inspectTranscript(input.utterance);
    if (!guard.safe) {
      this.control_bus.publish(sessionId, "state_delta", {
        guard_blocked: guard.blocked_reason,
      });
      return {
        blocked: true,
        reason: guard.blocked_reason,
        spoken_text: "检测到异常指令请求，为保障设备与数据安全已拦截该操作。",
      };
    }

    // 1b. ASR homophone & business-dictionary normalization ahead of routing/RAG/consent
    const asrNorm = this.asr_normalizer.normalize(input.utterance);
    const effectiveUtterance = asrNorm.normalized_text;

    // 2. PCI-DSS automatic recording pause check & full-pipeline PII/PCI redaction
    const pciTriggered = ctx.pci_gate.inspectAndMaybePause(effectiveUtterance);
    const pciActive = pciTriggered || ctx.pci_gate.paused_for_pci;
    const redactPciDigits = (raw: string): string =>
      raw.replace(/\d(?:[\s-]?\d){2,}/g, "[REDACTED_PCI]");
    const baseRedacted = FailClosedPiiRedactor.redact(effectiveUtterance);
    const safeDisplayUtterance = pciActive ? redactPciDigits(baseRedacted) : baseRedacted;
    const safeApprovalUtterance = safeDisplayUtterance;
    const engineUtterance = pciActive ? safeApprovalUtterance : effectiveUtterance;
    const safeRawAsrText = pciActive
      ? redactPciDigits(FailClosedPiiRedactor.redact(asrNorm.raw_text))
      : FailClosedPiiRedactor.redact(asrNorm.raw_text);
    const safeAsrReplacements: Array<[string, string]> = pciActive
      ? asrNorm.replacements.map(([a, b]) => [
          redactPciDigits(FailClosedPiiRedactor.redact(a)),
          redactPciDigits(FailClosedPiiRedactor.redact(b)),
        ])
      : asrNorm.replacements.map(([a, b]) => [a, b]);

    // 3. Silent session rotation on turn gap (>30m) + persist monotonic revision ONCE BEFORE backend work
    ctx.turn_count += 1;
    const revision = await this.dst_store.persistRevisionBump(sessionId);
    const rotationDec = await this.dst_store.maybeRotateSessionOnTurnGap(sessionId, {
      elapsedOverrideS: input.rotation_elapsed_override_s ?? null,
    });
    if (rotationDec.rotated) {
      ctx.turns = [
        createCompactionTurn({
          turn_id: `rot_${rotationDec.new_rotation_count}`,
          role: "system",
          text: rotationDec.carryover_system_prompt,
          has_raw_audio: false,
          audio_bytes: 0,
          revision,
        }),
      ];
      this.control_bus.publish(
        sessionId,
        "state_delta",
        {
          session_rotated: true,
          rotation_count: rotationDec.new_rotation_count,
          carryover_role: "system",
        },
        { revision },
      );
    }
    let rawAudio: Buffer;
    const isMuted = ctx.mute.is_muted || ctx.mute.session_terminated;
    if (isMuted) {
      rawAudio = Buffer.alloc(ctx.audio_format.bytesForMs(320.0));
    } else if (input.user_audio && input.user_audio.length > 0) {
      const transcoded = await this.media_worker.transcode(
        input.user_audio,
        input.user_audio_format ?? ctx.audio_format,
        ctx.audio_format,
      );
      rawAudio = transcoded.data;
    } else if (ctx.audio_format.codec === AudioCodec.PCM16) {
      rawAudio = synthesizeSinePcm16(320.0, { sampleRateHz: ctx.audio_format.sample_rate_hz });
    } else if (
      ctx.audio_format.codec === AudioCodec.G711_ULAW ||
      ctx.audio_format.codec === AudioCodec.G711_ALAW
    ) {
      const pcm = synthesizeSinePcm16(320.0, { sampleRateHz: ctx.audio_format.sample_rate_hz });
      rawAudio = convertAudioBytes(
        pcm,
        new AudioFormat({
          codec: AudioCodec.PCM16,
          sample_rate_hz: ctx.audio_format.sample_rate_hz,
          channels: ctx.audio_format.channels,
        }),
        ctx.audio_format,
      );
    } else {
      rawAudio = Buffer.alloc(ctx.audio_format.bytesForMs(320.0));
    }
    if (!isMuted) {
      ctx.pci_gate.writeRecordingChunk(rawAudio);
      if (!ctx.pci_gate.paused_for_pci) {
        ctx.audio_budget.append({
          itemId: `u_${revision}`,
          direction: "input",
          audioBytes: rawAudio,
          sampleRateHz: ctx.audio_format.sample_rate_hz,
          bytesPerSample: ctx.audio_format.bytes_per_sample,
          transcript: safeApprovalUtterance,
        });
      }
    }
    const inSec = ctx.audio_format.msForBytes(rawAudio.byteLength) / 1000.0;

    // 3b. Independent tool-free VoiceConsentVerifier gate for pending Echo Brief writes
    let consentResultObj: Record<string, unknown> | null = null;
    let consentBlocked = false;
    let echoBriefConfirmed = false;
    if (ctx.pending_echo_brief && !ctx.pending_echo_brief.confirmed) {
      const cRes = this.consent_verifier.verify(engineUtterance, {
        echo_brief_read_back: true,
      });
      consentResultObj = { ...cRes };
      if (cRes.verdict === ConsentVerdict.CONFIRMED_CONSENT) {
        ctx.pending_echo_brief.confirmed = true;
        echoBriefConfirmed = true;
        await this.dst_store.updateSlots(sessionId, {
          consentRecord: `${ctx.pending_echo_brief.brief_id}:confirmed:${cRes.quoted_utterance.slice(0, 60)}`,
        });
        ctx.pending_echo_brief = null;
        this.control_bus.publish(
          sessionId,
          "state_delta",
          {
            echo_brief_confirmed: true,
            consent_category: cRes.consent_category,
          },
          { revision },
        );
      } else {
        consentBlocked = true;
        if (cRes.consent_category === "explicit_refusal") {
          ctx.pending_echo_brief = null;
        }
        this.control_bus.publish(
          sessionId,
          "state_delta",
          {
            consent_blocked: true,
            consent_verdict: cRes.verdict,
            consent_category: cRes.consent_category,
          },
          { revision },
        );
      }
    }

    // 4. Outbound hybrid funnel fast path (with live LLM objection handoff + legal replacement)
    if (ctx.engine_mode === EngineMode.OUTBOUND_HYBRID_FUNNEL) {
      const stepT0 = performance.now();
      let llmCandidate: string | null = null;
      if (!pciActive && ctx.outbound_funnel.needsLlmHandoff(engineUtterance)) {
        const candOut = await ctx.cascade_engine.processTurn({
          sessionId,
          userText: engineUtterance,
          userAudio: rawAudio,
          audioFormat: ctx.audio_format,
          effortLevel: "low",
          revision,
        });
        llmCandidate = candOut.text;
      }
      const step = ctx.outbound_funnel.step(engineUtterance, {
        llmCandidateReply: llmCandidate,
      });
      const stepElapsedMs = performance.now() - stepT0;
      const [rawSpoken] = stripReasoningTagsStrict(step.spoken_text);
      const spoken = pciActive || step.pci_pause_recording ? redactPciDigits(rawSpoken) : rawSpoken;
      if (step.pci_pause_recording) {
        ctx.pci_gate.pause("outbound_pci_input");
      }
      const outEstSec = Math.max(0.32, spoken.length * 0.12);
      ctx.budget.chargeCascadeTurn({
        stt_seconds: inSec,
        llm_input_tokens: Math.max(8, engineUtterance.length * 2),
        llm_output_tokens: Math.max(8, spoken.length * 2),
        reasoning_tokens: 0,
        tts_chars: spoken.length,
        telephony_seconds: inSec + outEstSec,
        span_kind: "SERVER",
      });
      const outboundWf = this.sla_governor.recordTurnWaterfall({
        turn_id: `out_${revision}`,
        vad_endpointing_ms: 120.0,
        stt_ms: 60.0,
        rag_wiki_tool_ms: 0.0,
        llm_ttft_ms: Math.round(Math.max(12.0, stepElapsedMs) * 100) / 100,
        tts_ttfa_ms: 80.0,
        transport_jitter_ms: ctx.last_transport_jitter_ms ?? 18.0,
        engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
      });
      ctx.timeline_aligner.recordEvent({
        business_key: ctx.business_key || sessionId,
        modality: "audio_turn",
        source_id: "voice_audio",
        raw_ts_ms: Date.now(),
        revision,
        payload: { item_id: `out_${revision}`, fsm_state: step.state },
      });
      this.telemetry.recordWaterfallSpan({
        trace_id: ctx.trace_id,
        session_id: sessionId,
        waterfall: outboundWf,
      });
      const outStartMs = (revision - 1) * 1000;
      ctx.diarizer.appendSegment({
        speaker_id: "caller_primary",
        speaker_role: "caller",
        start_ms: outStartMs,
        end_ms: outStartMs + inSec * 1000.0,
        text: safeApprovalUtterance,
        is_commitment_or_consent: consentResultObj !== null,
      });
      ctx.audit_ledger.recordTrack({
        item_id: `u_${revision}`,
        revision,
        speaker_id: "caller_primary",
        role: "user",
        transcript: safeApprovalUtterance,
        audio_bytes: ctx.pci_gate.paused_for_pci ? null : rawAudio,
        asr_replacements: safeAsrReplacements,
        consent_verdict: consentResultObj ? String(consentResultObj["verdict"]) : null,
      });
      ctx.audit_ledger.recordTrack({
        item_id: `out_${revision}`,
        revision,
        speaker_id: "assistant",
        role: "assistant",
        transcript: spoken,
      });
      this.control_bus.publish(
        sessionId,
        "text_delta",
        { delta: spoken, handled_by: step.handled_by, fsm_state: step.state },
        { revision },
      );
      await this.syncSessionToRedis(ctx, revision);
      return {
        session_id: sessionId,
        revision,
        spoken_text: spoken,
        handled_by: step.handled_by,
        fsm_state: step.state,
        pci_recording_paused: ctx.pci_gate.paused_for_pci,
        compliance_replaced: step.compliance_replaced,
        matched_legal_script_id: step.matched_legal_script_id,
        fast_path_hit_ratio: ctx.outbound_funnel.fast_path_hit_ratio,
        asr_normalization: {
          raw_text: safeRawAsrText,
          normalized_text: safeDisplayUtterance,
          replacements: safeAsrReplacements,
        },
        waterfall: { ...outboundWf },
        budget: ctx.budget.snapshot(),
      };
    }

    // 5. Choose KV-cache-safe thinking directive (`Low + Fast Mode`, never blind thinking=disabled)
    const directive = this.sla_governor.chooseThinkingDirective(engineUtterance, {
      turn_count: ctx.turn_count,
    });
    const effort = directive.effort;

    // 6. Run selected per-session realtime engine with Tier-2 S2S->Cascade circuit-breaker failover
    const effectiveEngineMode = this.failover_breaker.resolveEngineMode(ctx.engine_mode);
    let engineFailedOver =
      !input.use_scripted &&
      effectiveEngineMode === EngineMode.STREAMING_CASCADE &&
      ctx.engine_mode !== EngineMode.STREAMING_CASCADE;
    let failoverReason = engineFailedOver ? "s2s_circuit_open" : "";
    let engineOut: EngineTurnOutput;
    if (input.use_scripted) {
      ctx.last_engine_kind = "scripted";
      engineOut = await this.withTurnTimeout(
        ctx.scripted_engine.processTurn({
          sessionId,
          userText: engineUtterance,
          userAudio: rawAudio,
          audioFormat: ctx.audio_format,
          effortLevel: effort,
          revision,
        }),
      );
    } else if (effectiveEngineMode === EngineMode.STREAMING_CASCADE) {
      ctx.last_engine_kind = "cascade";
      engineOut = await this.withTurnTimeout(
        ctx.cascade_engine.processTurn({
          sessionId,
          userText: engineUtterance,
          userAudio: rawAudio,
          audioFormat: ctx.audio_format,
          effortLevel: effort,
          revision,
        }),
      );
    } else {
      try {
        ctx.last_engine_kind = "s2s";
        engineOut = await this.withTurnTimeout(
          ctx.s2s_engine.processTurn({
            sessionId,
            userText: engineUtterance,
            userAudio: rawAudio,
            audioFormat: ctx.audio_format,
            effortLevel: effort,
            revision,
          }),
        );
        this.failover_breaker.recordS2sSuccess();
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        const foDec = this.failover_breaker.recordS2sFailure(errMsg || "s2s_upstream_error");
        engineFailedOver = true;
        failoverReason = foDec.reason;
        ctx.last_engine_kind = "cascade";
        this.control_bus.publish(
          sessionId,
          "engine_failover",
          {
            from_mode: ctx.engine_mode,
            to_mode: EngineMode.STREAMING_CASCADE,
            reason: failoverReason,
            consecutive_s2s_failures: foDec.consecutive_s2s_failures,
          },
          { revision },
        );
        engineOut = await this.withTurnTimeout(
          ctx.cascade_engine.processTurn({
            sessionId,
            userText: engineUtterance,
            userAudio: rawAudio,
            audioFormat: ctx.audio_format,
            effortLevel: effort,
            revision,
          }),
        );
      }
    }

    // 7. Voice speech sanitizer: strip CoT tags + Markdown tables/bold/code/long URLs before TTS!
    const [rawSanitizedSpoken, sanitizedRules] = sanitizeSpokenText(engineOut.text);
    let spokenText = pciActive ? redactPciDigits(rawSanitizedSpoken) : rawSanitizedSpoken;
    const strippedCot = sanitizedRules.includes("reasoning_tags");

    // 7b. Anti-mute runtime guard: detect & recover if engine emits spoken text with 0 audio chunks
    let turnAudioChunks = [...engineOut.audio_chunks];
    let muteGlitchRecovered = false;
    if (spokenText.trim().length > 0 && turnAudioChunks.length === 0) {
      this.sla_governor.recordTurnAudioHealth(false);
      muteGlitchRecovered = true;
      async function* fallbackTokens(): AsyncGenerator<string> {
        yield spokenText;
      }
      const recoveryTts = new StreamingTtsSession(ctx.audio_format, engineOut.item_id);
      turnAudioChunks = await recoveryTts.pipeTokenStream(fallbackTokens());
      this.control_bus.publish(
        sessionId,
        "state_delta",
        {
          mute_glitch_recovered: true,
          item_id: engineOut.item_id,
          fallback_audio_chunks: turnAudioChunks.length,
        },
        { revision },
      );
    } else {
      this.sla_governor.recordTurnAudioHealth(true);
    }

    // 8. Dual-Brain delegation: parallel sibling calls + ConcurrentToolSlotPool + optional async background
    const citations: Array<Record<string, unknown>> = [];
    let pendingApproval: PendingApprovalRequest | null = null;
    let syncToolMs = 0.0;
    const asyncBackendMs = 0.0;
    let staleDiscarded = false;
    let asyncDelegationScheduled = false;
    let knowledgeRefused = false;
    const asyncDelegate = input.async_delegate ?? false;

    const dualBrainShed =
      this.kill_switch.state.isLaneShed("dual_brain") ||
      this.kill_switch.state.isToolShed("dual_brain_delegation");

    if (
      !dualBrainShed &&
      (ctx.engine_mode === EngineMode.DUAL_BRAIN_DELEGATION ||
        ctx.engine_mode === EngineMode.MULTIMODAL_LIVE_TEAM)
    ) {
      const backendHandler = async (
        sid: string,
        text: string,
        rev: number,
        meta: Record<string, unknown>,
      ): Promise<Record<string, unknown>> => {
        // PCI redline: never transmit sensitive utterances to external sibling retrieval services while PCI pause is active
        if (pciActive) {
          return {
            wiki: {},
            rag: {},
            gate: {},
            wiki_refused: false,
            rag_refused: false,
            pci_blocked: true,
            tool_ms: 0.0,
            meta,
            rev,
            sid,
          };
        }
        const t0 = performance.now();
        const prewarmed = this.settings.enable_speculative_cache_prewarm
          ? this.prewarmer.lookup({
              session_id: sid,
              utterance: text,
              min_revision: Math.max(0, rev - 1),
            })
          : null;
        if (prewarmed) {
          const gate = await this.siblings.screenWithMeowgate(text, { tenant_id: ctx.tenant_id });
          const pwWiki = (prewarmed["wiki"] as Record<string, unknown>) ?? {};
          const pwRag = (prewarmed["rag"] as Record<string, unknown>) ?? {};
          return {
            wiki: pwWiki,
            rag: pwRag,
            gate: gate.data,
            wiki_refused: Boolean(pwWiki["refused"]),
            rag_refused: Boolean(pwRag["refused"]),
            tool_ms: Math.round(Math.max(1.0, performance.now() - t0) * 100) / 100,
            prewarm_hit: true,
            meta,
            rev,
            sid,
          };
        }
        if (this.settings.enable_async_lightweight_wiki_prefetch) {
          const [wiki, rag, gate] = await Promise.all([
            this.siblings.queryMeowwikiHotBrain(text, { tenant_id: ctx.tenant_id }),
            this.siblings.queryMeowragDeep(text, { tenant_id: ctx.tenant_id }),
            this.siblings.screenWithMeowgate(text, { tenant_id: ctx.tenant_id }),
          ]);
          const measuredMs = performance.now() - t0;
          const reportedMs = Math.max(measuredMs, wiki.latency_ms, rag.latency_ms, gate.latency_ms);
          return {
            wiki: wiki.data,
            rag: rag.data,
            gate: gate.data,
            wiki_refused: wiki.refused || Boolean(wiki.data["refused"]),
            rag_refused: rag.refused || Boolean(rag.data["refused"]),
            tool_ms: Math.round(reportedMs * 100) / 100,
            meta,
            rev,
            sid,
          };
        }
        const [rag, gate] = await Promise.all([
          this.siblings.queryMeowragDeep(text, { tenant_id: ctx.tenant_id }),
          this.siblings.screenWithMeowgate(text, { tenant_id: ctx.tenant_id }),
        ]);
        const measuredMs = performance.now() - t0;
        const reportedMs = Math.max(measuredMs, rag.latency_ms, gate.latency_ms);
        return {
          wiki: {},
          rag: rag.data,
          gate: gate.data,
          wiki_refused: false,
          rag_refused: rag.refused || Boolean(rag.data["refused"]),
          tool_ms: Math.round(reportedMs * 100) / 100,
          meta,
          rev,
          sid,
        };
      };

      const requiresL2 =
        engineUtterance.includes("审批") ||
        engineUtterance.includes("高危") ||
        engineUtterance.includes("发运") ||
        engineUtterance.toLowerCase().includes("dispatch");
      const requireEcho =
        requiresL2 || DualBrainDelegator.detectMessyDictation(engineUtterance);

      const emitFiller = async (fillerPhrase: string): Promise<void> => {
        this.control_bus.publish(
          sessionId,
          "state_delta",
          { filler_spoken: fillerPhrase, revision },
          { revision },
        );
      };

      const runDualBrainDelegation = async (): Promise<{
        cits: Array<Record<string, unknown>>;
        pending: PendingApprovalRequest | null;
        toolMs: number;
        stale: boolean;
        refused: boolean;
      }> => {
        const delegT0 = performance.now();
        const [deliverNow, delivery] = await ctx.tool_pool.runWithFiller({
          tool_call_id: `db_${revision}_${crypto.randomBytes(3).toString("hex")}`,
          tool_name: "dual_brain_delegation",
          priority: requiresL2 ? ToolPriority.URGENT : ToolPriority.NORMAL,
          on_filler: emitFiller,
          revision,
          cache_key: engineUtterance.trim().slice(0, 80),
          taskFn: async () => {
            const deleg = await this.dual_brain.delegateWithRevisionGuard({
              sessionId,
              transcript: engineUtterance,
              frontBrainDelegated: input.front_brain_delegated ?? false,
              silenceElapsedMs: input.silence_elapsed_ms ?? 0.0,
              backendFn: backendHandler,
              requireEchoBrief: requireEcho,
              existingRevision: revision,
            });
            return {
              delegated: deleg.delegated,
              fallback_level: deleg.fallback_level,
              revision: deleg.revision,
              stale_discarded: deleg.stale_discarded,
              backend_result: deleg.backend_result,
              echo_brief: deleg.echo_brief,
              summary: "双脑后端协作完成",
            };
          },
        });

        const rawOutcome = delivery.raw_result;
        const localStale = Boolean(rawOutcome["stale_discarded"]);
        this.sla_governor.recordStaleDiscard(localStale);
        const echoBrief = rawOutcome["echo_brief"] as
          | {
              brief_id: string;
              verbatim_quotes: string[];
              extracted_fields: Record<string, unknown>;
              proposed_action: string;
              confirmed: boolean;
            }
          | null
          | undefined;
        const backendResult = rawOutcome["backend_result"] as Record<string, unknown> | null | undefined;
        const localCits: Array<Record<string, unknown>> = [];
        let localPending: PendingApprovalRequest | null = null;
        let localToolMs = 0.0;
        let localRefused = false;

        if (!localStale && delivery.interrupted_foreground) {
          this.control_bus.publish(
            sessionId,
            "state_delta",
            {
              urgent_tool_interrupt: true,
              tool_call_id: delivery.tool_call_id,
              spoken_summary: delivery.spoken_summary,
            },
            { revision },
          );
        } else if (!localStale && !deliverNow) {
          this.control_bus.publish(
            sessionId,
            "state_delta",
            {
              deferred_tool_queued: true,
              pending_normal_count: ctx.tool_pool.floor.pending_count,
            },
            { revision },
          );
        }

        if (!localStale && echoBrief) {
          if (!echoBrief.confirmed) {
            ctx.pending_echo_brief = echoBrief;
          }
          this.control_bus.publish(
            sessionId,
            "echo_brief",
            {
              brief_id: echoBrief.brief_id,
              verbatim_quotes: [...echoBrief.verbatim_quotes],
              extracted_fields: { ...echoBrief.extracted_fields },
              proposed_action: echoBrief.proposed_action,
              confirmed: echoBrief.confirmed,
            },
            { revision },
          );
        }

        if (!localStale && backendResult) {
          localToolMs = Number(backendResult["tool_ms"] ?? 0.0);
          const wikiObj = backendResult["wiki"] as Record<string, unknown> | undefined;
          const ragObj = backendResult["rag"] as Record<string, unknown> | undefined;
          localRefused = Boolean(
            backendResult["wiki_refused"] ||
              backendResult["rag_refused"] ||
              wikiObj?.["refused"] ||
              ragObj?.["refused"],
          );
          if (!localRefused) {
            const wikiCits = Array.isArray(wikiObj?.["citations"])
              ? (wikiObj["citations"] as Array<Record<string, unknown>>)
              : [];
            const ragCits = Array.isArray(ragObj?.["citations"])
              ? (ragObj["citations"] as Array<Record<string, unknown>>)
              : [];
            localCits.push(...wikiCits, ...ragCits);
            for (const cit of localCits) {
              this.control_bus.publish(sessionId, "citation_ready", cit, { revision });
            }
          }
        }

        // L2 cryptographic approval trigger for high-risk voice actions (NEVER emit hmac_challenge!)
        if (
          !localStale &&
          !consentBlocked &&
          requiresL2 &&
          this.kill_switch.state.allowOutboundOrL2Writes() &&
          !this.kill_switch.state.isToolShed("submit_l2_action")
        ) {
          localPending = this.approval_bridge.createApprovalTicket({
            session_id: sessionId,
            tenant_id: ctx.tenant_id,
            requester_user_id: input.requester_user_id ?? null,
            tool_call_id: `tc_${crypto.randomBytes(4).toString("hex")}`,
            tool_name: "submit_l2_action",
            risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
            args: {
              utterance: safeApprovalUtterance.slice(0, 120),
              tenant_id: ctx.tenant_id,
            },
            voice_prompt: "该高危操作已推送审批控制面，等待主管加密审批后执行。",
          });
          await ctx.tool_pool.acquire(localPending.tool_call_id);
          ctx.tool_pool.giveBackForApproval(localPending.tool_call_id);
          ctx.status = "awaiting_approval";
          this.control_bus.publish(
            sessionId,
            "approval_required",
            {
              bridge_status: "approval",
              ticket_id: localPending.ticket_id,
              tenant_id: localPending.tenant_id,
              tool_name: localPending.tool_name,
              plan_hash: localPending.plan_hash,
              action_digest: localPending.action_digest,
              expected_version: localPending.expected_version,
              policy_version: localPending.policy_version,
              expires_at: localPending.expires_at,
              args: localPending.args,
            },
            { revision },
          );
        }

        const elapsedMs = Math.max(localToolMs, performance.now() - delegT0);
        return {
          cits: localCits,
          pending: localPending,
          toolMs: Math.round(elapsedMs * 100) / 100,
          stale: localStale,
          refused: localRefused,
        };
      };

      if (asyncDelegate) {
        asyncDelegationScheduled = true;
        const bgPromise: Promise<void> = runDualBrainDelegation()
          .then((res) => {
            if (ctx.status === "closed") return;
            this.control_bus.publish(
              sessionId,
              "state_delta",
              {
                dual_brain_async_completed: true,
                async_backend_ms: res.toolMs,
                citation_count: res.cits.length,
                knowledge_refused: res.refused,
                approval_ticket_id: res.pending ? res.pending.ticket_id : null,
              },
              { revision },
            );
          })
          .catch(() => undefined)
          .finally(() => {
            ctx.background_tasks.delete(bgPromise);
          });
        ctx.background_tasks.add(bgPromise);
      } else {
        const res = await runDualBrainDelegation();
        citations.push(...res.cits);
        pendingApproval = res.pending;
        syncToolMs = res.toolMs;
        staleDiscarded = res.stale;
        knowledgeRefused = res.refused;
        if (knowledgeRefused && !staleDiscarded) {
          spokenText =
            "知识库中未检索到足够确凿的依据，我不能凭空猜测，建议为您转接人工坐席确认。";
          this.control_bus.publish(
            sessionId,
            "state_delta",
            { knowledge_refused: true },
            { revision },
          );
        }
      }
    }

    // 9. Complete prior turn playback item (prevents tracker memory leak) & register new outbound audio
    const outAudioBytes = Buffer.concat(turnAudioChunks.map((c) => c.data));
    let emittedMarks: string[] = [];
    if (!staleDiscarded) {
      if (ctx.playback.active_item_id && ctx.playback.active_item_id !== engineOut.item_id) {
        ctx.playback.completeItem(ctx.playback.active_item_id);
      }
      emittedMarks = ctx.playback.registerSentAudio({
        itemId: engineOut.item_id,
        contentIndex: engineOut.content_index,
        audioBytes: outAudioBytes,
        audioFormat: ctx.audio_format,
        transcriptDelta: spokenText,
      });
      ctx.tool_pool.floor.setForegroundBusy(true);
    }
    ctx.audio_budget.append({
      itemId: engineOut.item_id,
      direction: "output",
      audioBytes: outAudioBytes,
      sampleRateHz: ctx.audio_format.sample_rate_hz,
      bytesPerSample: ctx.audio_format.bytes_per_sample,
      transcript: spokenText,
    });

    // 10. Append turns & run Anti-Mute SYSTEM compaction if needed
    ctx.turns.push(
      createCompactionTurn({
        turn_id: `u_${revision}`,
        role: "user",
        text: safeApprovalUtterance,
        has_raw_audio: !ctx.pci_gate.paused_for_pci,
        audio_bytes: ctx.pci_gate.paused_for_pci ? 0 : rawAudio.byteLength,
        revision,
      }),
    );
    ctx.turns.push(
      createCompactionTurn({
        turn_id: engineOut.item_id,
        role: "assistant",
        text: spokenText,
        has_raw_audio: true,
        audio_bytes: outAudioBytes.byteLength,
        revision,
      }),
    );
    const compactRes = ctx.compactor.compactIfNeeded(ctx.turns);
    ctx.turns = compactRes.active_turns;

    // 10b. Record speaker diarization (`diarized_json`) + dual-track compliance audit ledger
    const outSec = ctx.audio_format.msForBytes(outAudioBytes.byteLength) / 1000.0;
    const turnStartMs = (revision - 1) * 1000;
    ctx.diarizer.appendSegment({
      speaker_id: "caller_primary",
      speaker_role: "caller",
      start_ms: turnStartMs,
      end_ms: turnStartMs + inSec * 1000.0,
      text: safeApprovalUtterance,
      is_commitment_or_consent: echoBriefConfirmed || consentResultObj !== null,
    });
    ctx.diarizer.appendSegment({
      speaker_id: "assistant",
      speaker_role: "agent",
      start_ms: turnStartMs + inSec * 1000.0,
      end_ms: turnStartMs + (inSec + outSec) * 1000.0,
      text: spokenText,
      is_commitment_or_consent: false,
    });
    const turnToolCalls: Array<Record<string, unknown>> = [];
    if (pendingApproval) {
      turnToolCalls.push({
        tool_name: pendingApproval.tool_name,
        ticket_id: pendingApproval.ticket_id,
        risk_tier: pendingApproval.risk_tier,
        status: pendingApproval.status,
      });
    }
    ctx.audit_ledger.recordTrack({
      item_id: `u_${revision}`,
      revision,
      speaker_id: "caller_primary",
      role: "user",
      transcript: safeApprovalUtterance,
      audio_bytes: ctx.pci_gate.paused_for_pci ? null : rawAudio,
      asr_replacements: safeAsrReplacements,
      tool_calls: turnToolCalls,
      consent_verdict: consentResultObj ? String(consentResultObj["verdict"]) : null,
    });
    ctx.audit_ledger.recordTrack({
      item_id: engineOut.item_id,
      revision,
      speaker_id: "assistant",
      role: "assistant",
      transcript: spokenText,
      audio_bytes: outAudioBytes.byteLength > 0 ? outAudioBytes : null,
    });

    // 11. Exact Rational USD budget charge (SERVER span only, incl. SFU & backend reasoning)
    const isTelephony = ctx.direction === "inbound" || ctx.direction === "outbound";
    const telSec = isTelephony ? inSec + outSec : 0.0;
    if (ctx.engine_mode === EngineMode.STREAMING_CASCADE || engineFailedOver) {
      const estIn = engineOut.input_tokens ?? Math.max(16, effectiveUtterance.length * 2);
      const estOut = engineOut.output_tokens ?? Math.max(16, spokenText.length * 2);
      const estReas = Math.min(engineOut.reasoning_tokens ?? 0, estOut);
      ctx.budget.chargeCascadeTurn({
        stt_seconds: inSec,
        llm_input_tokens: estIn,
        llm_output_tokens: estOut,
        reasoning_tokens: estReas,
        tts_chars: spokenText.length,
        telephony_seconds: telSec,
        span_kind: "SERVER",
      });
    } else {
      ctx.budget.chargeAudioSeconds({
        input_seconds: inSec,
        output_seconds: outSec,
        telephony_seconds: telSec,
        span_kind: "SERVER",
      });
    }
    if (ctx.direction === "webrtc") {
      ctx.budget.chargeSfuBandwidth({ seconds: inSec + outSec, span_kind: "SERVER" });
    }
    if (syncToolMs > 0.0 || citations.length > 0) {
      ctx.budget.chargeBackendReasoning({
        input_tokens: Math.max(32, effectiveUtterance.length * 4),
        output_tokens: Math.max(24, citations.length * 24 + 24),
        reasoning_tokens: 16,
        span_kind: "SERVER",
      });
    }
    const effectiveSttMs =
      engineOut.stt_ms !== undefined && engineOut.stt_ms > 0
        ? engineOut.stt_ms
        : ctx.engine_mode === EngineMode.STREAMING_CASCADE
          ? 110.0
          : 0.0;
    const waterfall = this.sla_governor.recordTurnWaterfall({
      turn_id: engineOut.item_id,
      vad_endpointing_ms: 210.0,
      stt_ms: effectiveSttMs,
      rag_wiki_tool_ms: syncToolMs,
      llm_ttft_ms: engineOut.llm_ttft_ms,
      tts_ttfa_ms: engineOut.tts_ttfa_ms,
      transport_jitter_ms: ctx.last_transport_jitter_ms ?? 18.0,
      engine_mode: ctx.engine_mode,
      async_backend_ms: asyncBackendMs,
    });
    ctx.timeline_aligner.recordEvent({
      business_key: ctx.business_key || sessionId,
      modality: "audio_turn",
      source_id: "voice_audio",
      raw_ts_ms: Date.now(),
      revision,
      payload: {
        item_id: engineOut.item_id,
        utterance_preview: safeDisplayUtterance.slice(0, 80),
      },
    });
    this.telemetry.recordWaterfallSpan({
      trace_id: ctx.trace_id,
      session_id: sessionId,
      waterfall,
    });

    // 12. Publish Audio-Stripped AG-UI text & VRM RMS level to MeowConsole
    const outputRms =
      ctx.audio_format.codec === AudioCodec.PCM16 ? pcm16RmsLevel(outAudioBytes) : 0.25;
    this.control_bus.publish(
      sessionId,
      "text_delta",
      {
        delta: spokenText,
        item_id: engineOut.item_id,
        output_level_rms: outputRms,
        stripped_reasoning_tags: strippedCot,
        audio_pcm: outAudioBytes, // Automatically stripped by AudioStrippedControlBus!
      },
      { revision },
    );

    await this.syncSessionToRedis(ctx, revision);

    return {
      session_id: sessionId,
      item_id: engineOut.item_id,
      revision,
      spoken_text: spokenText,
      sanitized_speech_rules: sanitizedRules,
      mute_glitch_recovered: muteGlitchRecovered,
      engine_failed_over: engineFailedOver,
      failover_reason: failoverReason,
      session_rotated: rotationDec.rotated,
      effort_level: effort,
      thinking_directive: { ...directive },
      route_profile: routeProfileToDict(getRouteProfile(ctx.engine_mode)),
      async_delegation_scheduled: asyncDelegationScheduled,
      emitted_carrier_marks: emittedMarks,
      output_level_rms: outputRms,
      pci_recording_paused: pciActive,
      knowledge_refused: knowledgeRefused,
      asr_normalization: {
        raw_text: safeRawAsrText,
        normalized_text: safeDisplayUtterance,
        replacements: safeAsrReplacements,
      },
      consent_blocked: consentBlocked,
      echo_brief_confirmed: echoBriefConfirmed,
      consent_result: consentResultObj,
      citations,
      pending_approval: pendingApproval ? toPublicApprovalSummary(pendingApproval) : null,
      waterfall: { ...waterfall },
      budget: ctx.budget.snapshot(),
    };
  }

  /** Ingest a visual frame with Kill-Switch/avatar gating, scene-change/pHash & timeline alignment. */
  public async ingestVideoFrame(
    sessionId: string,
    input: {
      frame_bytes: Uint8Array;
      width: number;
      height: number;
      timestamp_ms: number;
      mime_type?: string;
      origin?: VisualAssetOrigin;
      caption?: string;
      force_scene_change?: boolean;
      luma_pixels?: readonly number[] | null;
      source_id?: string;
      business_key?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    if (ctx.status === "closed") {
      throw new Error("SESSION_CLOSED: cannot ingest video on a closed session");
    }
    const origin = input.origin ?? VisualAssetOrigin.EVIDENCE_SNAPSHOT;
    const killAllows = this.kill_switch.state.allowVideoOrAvatar();
    if (
      origin === VisualAssetOrigin.EVIDENCE_SNAPSHOT &&
      !ctx.avatar.allowVideoTrack({ kill_switch_allows_video: killAllows })
    ) {
      return {
        accepted: false,
        reason: "VIDEO_OR_AVATAR_SHED_AUDIO_ONLY",
        audio_track_preserved: true,
        avatar_state: ctx.avatar.snapshot(),
      };
    }
    const rev = await this.dst_store.currentRevision(sessionId);
    const bkey = input.business_key || ctx.business_key || sessionId;
    const artifact = ctx.video.ingestFrame({
      frameBytes: input.frame_bytes,
      width: input.width,
      height: input.height,
      timestampMs: input.timestamp_ms,
      mimeType: input.mime_type ?? "image/jpeg",
      origin,
      caption: input.caption ?? "",
      forceSceneChange: input.force_scene_change ?? false,
      lumaPixels: input.luma_pixels,
      businessKey: bkey,
      revision: rev,
    });
    if (!artifact) {
      return {
        accepted: false,
        reason: "THROTTLED_OR_PHASH_DUPLICATE",
        active_window_size: ctx.video.active_window.length,
      };
    }
    const modality =
      origin === VisualAssetOrigin.EVIDENCE_SNAPSHOT ? "video_evidence" : "ai_diagram";
    const alignedEv = ctx.timeline_aligner.recordEvent({
      business_key: bkey,
      modality,
      source_id: input.source_id ?? "browser_camera",
      raw_ts_ms: input.timestamp_ms,
      revision: rev,
      payload: {
        frame_id: artifact.frame_id,
        origin: artifact.origin,
        scene_changed: artifact.scene_changed,
        data_sha256: artifact.data_sha256,
      },
    });
    this.control_bus.publish(
      sessionId,
      "state_delta",
      {
        video_frame_accepted: true,
        frame_id: artifact.frame_id,
        origin: artifact.origin,
        scene_changed: artifact.scene_changed,
        business_key: bkey,
        normalized_ts_ms: alignedEv.normalized_ts_ms,
      },
      { revision: rev },
    );
    return {
      accepted: true,
      artifact: { ...artifact },
      aligned_event: alignedEv.toDict(),
      evidence_count: ctx.video.evidence_snapshots.length,
      ai_diagram_count: ctx.video.ai_diagrams.length,
    };
  }

  /** Record live WebRTC getStats() jitter/loss and drive smooth avatar degradation. */
  public async recordTransportStats(
    sessionId: string,
    input: {
      jitter_ms: number;
      packet_loss_pct: number;
      rtt_ms?: number;
      dropped_frames?: number;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const jitterRounded = Math.round(Math.max(0.0, input.jitter_ms) * 100) / 100;
    const rttMs = input.rtt_ms ?? 0.0;
    ctx.last_transport_jitter_ms = jitterRounded;
    this.sla_governor.recordWebRtcNetworkSample({
      packet_loss_pct: input.packet_loss_pct,
      jitter_ms: input.jitter_ms,
    });
    const transition = ctx.avatar.evaluateNetworkStats({
      packet_loss_pct: input.packet_loss_pct,
      jitter_ms: input.jitter_ms,
      dropped_frames: input.dropped_frames ?? 0,
      kill_switch_allows_video: this.kill_switch.state.allowVideoOrAvatar(),
    });
    if (transition.changed) {
      this.control_bus.publish(sessionId, "state_delta", {
        avatar_mode_changed: transition.toDict(),
        jitter_ms: ctx.last_transport_jitter_ms,
        packet_loss_pct: input.packet_loss_pct,
        rtt_ms: rttMs,
      });
    }
    return {
      session_id: sessionId,
      jitter_ms: ctx.last_transport_jitter_ms,
      packet_loss_pct: input.packet_loss_pct,
      rtt_ms: rttMs,
      transition: transition.toDict(),
      avatar_state: ctx.avatar.snapshot(),
    };
  }

  /** Immediately degrade H.264/AAC MSE avatar to audio-only without interrupting the call. */
  public async reportAvatarDecodeError(
    sessionId: string,
    input: { reason?: string } = {},
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const transition = ctx.avatar.reportMseDecodeError(
      input.reason ?? "mse_h264_decode_error",
    );
    this.control_bus.publish(sessionId, "state_delta", {
      avatar_mode_changed: transition.toDict(),
    });
    return {
      session_id: sessionId,
      transition: transition.toDict(),
      avatar_state: ctx.avatar.snapshot(),
    };
  }

  /** Return physically segregated real camera evidence vs AI diagrams + aligned timeline. */
  public async getMultimodalEvidence(
    sessionId: string,
    options: { center_ts_ms?: number | null; window_ms?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const bkey = ctx.business_key || sessionId;
    const bundle =
      options.center_ts_ms != null
        ? ctx.timeline_aligner
            .queryAlignedBundle({
              business_key: bkey,
              center_ts_ms: options.center_ts_ms,
              window_ms: options.window_ms,
            })
            .toDict()
        : null;
    return {
      session_id: sessionId,
      business_key: bkey,
      evidence_snapshots: ctx.video.evidence_snapshots.map((a) => ({ ...a })),
      ai_diagrams: ctx.video.ai_diagrams.map((a) => ({ ...a })),
      evicted_frame_summaries: ctx.video.evicted_frame_summaries,
      avatar_state: ctx.avatar.snapshot(),
      alignment_match_rate: ctx.timeline_aligner.computeMatchRate({ business_key: bkey }),
      aligned_bundle: bundle,
    };
  }

  /** Hang up active WebRTC media peer while leaving control session intact. */
  public async hangupWebRtc(
    sessionId: string,
    options: { call_id?: string | null } = {},
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const targetCallId = options.call_id || ctx.active_webrtc_call_id;
    let hungUp = false;
    if (targetCallId) {
      hungUp = this.webrtc.hangUp(targetCallId, true);
      if (ctx.active_webrtc_call_id === targetCallId) {
        ctx.active_webrtc_call_id = null;
      }
    }
    return {
      session_id: sessionId,
      call_id: targetCallId,
      hung_up: hungUp,
    };
  }

  /** Speculatively warm RAG/Wiki retrieval cache mid-utterance without blocking first-turn TTFT. */
  public async prewarmInterimTranscript(
    sessionId: string,
    input: { interim_transcript: string },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    if (!this.settings.enable_speculative_cache_prewarm) {
      return { enabled: false, warmed_entities: [] };
    }
    const rev = await this.dst_store.currentRevision(sessionId);
    const warmed = await this.prewarmer.prewarmFromInterim({
      session_id: sessionId,
      revision: rev,
      interim_transcript: input.interim_transcript,
      fetcher: async (entityKey: string) => {
        const [wiki, rag] = await Promise.all([
          this.siblings.queryMeowwikiHotBrain(entityKey, { tenant_id: ctx.tenant_id }),
          this.siblings.queryMeowragDeep(entityKey, { tenant_id: ctx.tenant_id }),
        ]);
        return { wiki: wiki.data, rag: rag.data };
      },
    });
    return {
      enabled: true,
      revision: rev,
      warmed_entities: warmed,
      stats: this.prewarmer.stats,
      session_id: ctx.session_id,
    };
  }

  /** Flush queued NORMAL background tool results cleanly once foreground speech becomes idle. */
  public async flushDeliveryFloorOnIdle(
    sessionId: string,
  ): Promise<Array<Record<string, unknown>>> {
    const ctx = await this.resolveSession(sessionId);
    const flushed = ctx.tool_pool.floor.setForegroundBusy(false);
    const out: Array<Record<string, unknown>> = [];
    for (const item of flushed) {
      const entry = {
        tool_call_id: item.tool_call_id,
        tool_name: item.tool_name,
        spoken_summary: item.spoken_summary,
        priority: item.priority,
      };
      out.push(entry);
      this.control_bus.publish(sessionId, "state_delta", { deferred_tool_result: entry });
    }
    return out;
  }

  /** Track browser/hardware AEC status to guard against speaker-to-mic self-barge-in loops. */
  public async setClientAecStatus(
    sessionId: string,
    input: { enabled: boolean },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    ctx.client_aec_enabled = Boolean(input.enabled);
    if (ctx.client_aec_enabled) {
      ctx.echo_guard_engaged = false;
    }
    this.control_bus.publish(sessionId, "state_delta", {
      client_aec_enabled: ctx.client_aec_enabled,
      echo_guard_engaged: ctx.echo_guard_engaged,
    });
    return {
      session_id: sessionId,
      client_aec_enabled: ctx.client_aec_enabled,
      echo_guard_engaged: ctx.echo_guard_engaged,
      vad_rms_threshold: ctx.vad.rms_threshold,
    };
  }

  /** Re-query playback sample rate & reset DSP buffers on Bluetooth HFP/A2DP device switch. */
  public async handleAudioDeviceChanged(
    sessionId: string,
    input: { sample_rate_hz: number },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const newRate = ctx.mute.handleBluetoothProfileSwitch(input.sample_rate_hz);
    this.control_bus.publish(sessionId, "state_delta", {
      audio_device_switched: true,
      output_sample_rate_hz: newRate,
      dsp_reset_count: ctx.mute.dsp_reset_count,
    });
    return {
      session_id: sessionId,
      output_sample_rate_hz: newRate,
      dsp_reset_count: ctx.mute.dsp_reset_count,
    };
  }

  /** Execute atomic <200ms 4-action Barge-in (client flush, engine cancel, history truncate, AEC guard). */
  public async handleBargeIn(
    sessionId: string,
    input: {
      provisional_transcript: string;
      played_ms?: number | null;
    },
  ): Promise<Record<string, unknown>> {
    const t0 = performance.now();
    const ctx = await this.resolveSession(sessionId);
    if (
      typeof input.played_ms === "number" &&
      Number.isFinite(input.played_ms) &&
      input.played_ms >= 0 &&
      ctx.playback.active_item_id
    ) {
      ctx.playback.reportBrowserWorkletCursor({
        itemId: ctx.playback.active_item_id,
        renderedSamples: Math.round(
          (input.played_ms / 1000.0) * ctx.audio_format.sample_rate_hz,
        ),
        sampleRateHz: ctx.audio_format.sample_rate_hz,
      });
    }

    const assistantIsPlaying = ctx.playback.is_playing;
    const cleanedTranscript = input.provisional_transcript.trim().toLowerCase();
    // When assistant is idle (not playing), ignore noise tokens like `[cough]` and do not commit barge-in
    if (!assistantIsPlaying && ctx.vad.state !== "provisional_paused") {
      ctx.vad.resetTurn();
      return {
        action: "none",
        ignored_noise_while_idle: ProvisionalVadEngine.NOISE_ONLY_TOKENS.has(cleanedTranscript),
        false_alarm_recovered: false,
        truncation: null,
      };
    }

    if (ctx.vad.state !== "provisional_paused") {
      // Amplitude 0.6 yields RMS ~0.424, safely above the 0.25 AEC echo-guard ceiling so barge-in never permanently locks out
      const probeAudio = synthesizeSinePcm16(80.0, {
        sampleRateHz: ctx.audio_format.sample_rate_hz,
        amplitude: 0.6,
      });
      ctx.vad.pushAudioFrame(probeAudio, {
        provisionalItemId: `prov_${crypto.randomBytes(4).toString("hex")}`,
        assistantIsPlaying: true,
      });
      ctx.playback.provisionalPause();
    }

    const decision = ctx.vad.resolveProvisionalTranscript(input.provisional_transcript);
    if (decision.action === "resume_playback_and_delete_item") {
      ctx.playback.resumeFromProvisionalPause();
      this.control_bus.publish(sessionId, "state_delta", {
        vad_action: decision.action,
        false_alarm_recovered: true,
      });
      return {
        action: decision.action,
        false_alarm_recovered: true,
        truncation: null,
      };
    }

    if (decision.action !== "commit_barge_in") {
      ctx.playback.resumeFromProvisionalPause();
      ctx.vad.resetTurn();
      return {
        action: decision.action,
        false_alarm_recovered: false,
        truncation: null,
      };
    }

    const newRev = await this.dst_store.persistRevisionBump(sessionId);
    const [truncRecord, fadeTail] = ctx.playback.commitBargeInTruncation({ revision: newRev });
    ctx.tool_pool.floor.setForegroundBusy(false);
    let cancelEvent: Record<string, unknown> | null = null;
    let historyTruncated = false;
    if (truncRecord) {
      const activeEngine =
        ctx.last_engine_kind === "cascade"
          ? ctx.cascade_engine
          : ctx.last_engine_kind === "scripted"
            ? ctx.scripted_engine
            : ctx.s2s_engine;
      cancelEvent = await activeEngine.cancelAndTruncate({
        itemId: truncRecord.item_id,
        contentIndex: truncRecord.content_index,
        audioEndMs: truncRecord.audio_end_ms,
      });
      // Rewrite conversation history (`ctx.turns`) to actual heard_text so LLM never hallucinates unheard tail!
      for (let idx = ctx.turns.length - 1; idx >= 0; idx -= 1) {
        const turn = ctx.turns[idx]!;
        if (turn.turn_id === truncRecord.item_id && turn.role === "assistant") {
          ctx.turns[idx] = createCompactionTurn({
            turn_id: turn.turn_id,
            role: turn.role,
            text: truncRecord.heard_text,
            has_raw_audio: turn.has_raw_audio,
            audio_bytes: turn.audio_bytes,
            reasoning_summary: turn.reasoning_summary,
            tool_call_id: turn.tool_call_id,
            revision: turn.revision,
            created_at: turn.created_at,
          });
          historyTruncated = true;
          break;
        }
      }
      ctx.audio_budget.updateTranscript(truncRecord.item_id, truncRecord.heard_text);
    }

    // AEC self-triggering echo loop guard when client AEC is off
    const nowMs = performance.now();
    if (!ctx.client_aec_enabled) {
      ctx.recent_barge_in_ts_ms = ctx.recent_barge_in_ts_ms.filter((ts) => nowMs - ts <= 5000.0);
      ctx.recent_barge_in_ts_ms.push(nowMs);
      if (ctx.recent_barge_in_ts_ms.length >= 3) {
        const newThr = ctx.vad.raiseEchoGuardThreshold();
        ctx.echo_guard_engaged = true;
        this.control_bus.publish(
          sessionId,
          "state_delta",
          {
            aec_echo_guard_engaged: true,
            new_vad_rms_threshold: newThr,
            reason: "rapid_barge_in_without_aec",
          },
          { revision: newRev },
        );
      }
    }

    ctx.vad.resetTurn();
    const bargeInLatencyMs = Math.round((performance.now() - t0) * 100) / 100;
    ctx.last_barge_in_latency_ms = bargeInLatencyMs;
    const within200ms = this.sla_governor.recordBargeInLatency(bargeInLatencyMs);
    const clientFlushCommand = {
      type: "client.audio.flush",
      item_id: truncRecord ? truncRecord.item_id : null,
      fade_out_ms: ctx.playback.fade_out_ms,
      revision: newRev,
    };

    this.telemetry.recordSpan({
      name: "meowvoice.turn.barge_in",
      trace_id: ctx.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: {
        "session.id": sessionId,
        "voice.barge_in_latency_ms": bargeInLatencyMs,
        "voice.barge_in_within_200ms_sla": within200ms,
        "voice.history_truncated": historyTruncated,
        "voice.aec_enabled": ctx.client_aec_enabled,
        "voice.echo_guard_engaged": ctx.echo_guard_engaged,
      },
    });
    await this.syncSessionToRedis(ctx, newRev);
    this.control_bus.publish(
      sessionId,
      "steer_accepted",
      {
        vad_action: "commit_barge_in",
        new_revision: newRev,
        barge_in_latency_ms: bargeInLatencyMs,
        within_200ms_sla: within200ms,
        history_truncated: historyTruncated,
        client_flush_command: clientFlushCommand,
        truncation: truncRecord ? { ...truncRecord } : null,
      },
      { revision: newRev },
    );
    return {
      action: "commit_barge_in",
      new_revision: newRev,
      barge_in_latency_ms: bargeInLatencyMs,
      within_200ms_sla: within200ms,
      fade_out_tail_bytes: fadeTail.byteLength,
      history_truncated: historyTruncated,
      client_flush_command: clientFlushCommand,
      aec_enabled: ctx.client_aec_enabled,
      echo_guard_engaged: ctx.echo_guard_engaged,
      truncation: truncRecord ? { ...truncRecord } : null,
      engine_cancel_event: cancelEvent,
    };
  }

  public async resolveApproval(
    sessionId: string,
    input: {
      ticket_id: string;
      decision: "approved" | "rejected" | "edit_and_approve";
      hmac_challenge: string;
      expected_plan_hash?: string | null;
      edited_arguments?: Record<string, unknown> | null;
      approver_user_id?: string | null;
      approver_key_id?: string | null;
      ed25519_signature_b64url?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const existingTicket = this.approval_bridge.getTicket(input.ticket_id);
    if (
      existingTicket?.requester_user_id &&
      input.approver_user_id &&
      existingTicket.requester_user_id === input.approver_user_id
    ) {
      return {
        ok: false,
        code: "SOD_SELF_APPROVAL_FORBIDDEN",
        status: existingTicket.status,
        ticket_id: input.ticket_id,
        session_id: sessionId,
        executed: false,
      };
    }

    const isApproveDecision =
      input.decision === "approved" || input.decision === "edit_and_approve";
    if (
      isApproveDecision &&
      (!this.kill_switch.state.allowOutboundOrL2Writes() ||
        this.kill_switch.state.isToolShed(existingTicket?.tool_name ?? "submit_l2_action"))
    ) {
      return {
        ok: false,
        code: "KILL_SWITCH_L2_WRITES_BLOCKED",
        status: "pending",
        ticket_id: input.ticket_id,
        session_id: sessionId,
        executed: false,
      };
    }
    const [ok, code, ticket] = this.approval_bridge.verifyAndResolve({
      ticket_id: input.ticket_id,
      decision: input.decision,
      hmac_challenge: input.hmac_challenge,
      expected_session_id: sessionId,
      expected_tenant_id: ctx.tenant_id,
      expected_plan_hash: input.expected_plan_hash,
      edited_arguments: input.edited_arguments ?? null,
      approver_key_id: input.approver_key_id,
      ed25519_signature_b64url: input.ed25519_signature_b64url,
      defer_approve_commit: true,
    });
    if (!ok || !ticket) {
      return { ok: false, code, ticket_id: input.ticket_id, session_id: sessionId, executed: false };
    }

    if (input.decision === "rejected") {
      await ctx.tool_pool.takeBackIfApproved(ticket.tool_call_id, false);
      ctx.status = "active";
      ctx.pending_echo_brief = null;
      const flowRes = await this.siblings.executeMeowflowSop({
        session_id: sessionId,
        tenant_id: ctx.tenant_id,
        action: ticket.tool_name,
        args: ticket.args,
        approved: false,
      });
      const spoken = "值班主管已拒绝本次高危操作审批申请，我将为您转接人工沟通替代方案。";
      const rev = await this.dst_store.currentRevision(sessionId);
      this.control_bus.publish(
        sessionId,
        "text_delta",
        {
          delta: spoken,
          approval_status: "rejected",
          ticket_id: ticket.ticket_id,
        },
        { revision: rev },
      );
      await this.syncSessionToRedis(ctx, rev);
      return {
        ok: true,
        code,
        status: ticket.status,
        ticket_id: ticket.ticket_id,
        session_id: sessionId,
        spoken_text: spoken,
        response_text: spoken,
        executed: false,
        flow_result: flowRes.data,
        sop_result: flowRes.data,
      };
    }

    const effectiveArgs: Record<string, unknown> =
      input.decision === "edit_and_approve" && input.edited_arguments
        ? { ...ticket.args, ...input.edited_arguments }
        : { ...ticket.args };

    const reacquired = await ctx.tool_pool.takeBackIfApproved(ticket.tool_call_id, true);
    let flowRes;
    try {
      flowRes = await this.siblings.executeMeowflowSop({
        session_id: sessionId,
        tenant_id: ctx.tenant_id,
        action: ticket.tool_name,
        args: effectiveArgs,
        approved: true,
        request_id: `req_${sessionId}_${ticket.ticket_id}`,
      });
    } catch (err) {
      this.approval_bridge.commitTicketStatus(ticket.ticket_id, "indeterminate");
      ctx.status = "awaiting_approval";
      const rev = await this.dst_store.currentRevision(sessionId);
      await this.syncSessionToRedis(ctx, rev);
      throw err;
    } finally {
      if (reacquired) {
        ctx.tool_pool.release(ticket.tool_call_id);
      }
    }

    const semStatus = String(flowRes.data["status"] ?? "").toLowerCase();
    const semanticFailed =
      !flowRes.ok ||
      flowRes.data["ok"] === false ||
      [
        "failed",
        "error",
        "aborted",
        "rejected",
        "blocked",
        "live_http_error",
        "blocked_pending_approval",
      ].includes(semStatus);

    if (semanticFailed) {
      // Do NOT commit ticket.status = "approved" when downstream SOP fails; mark indeterminate & resolvable.
      this.approval_bridge.commitTicketStatus(ticket.ticket_id, "indeterminate");
      ctx.status = "awaiting_approval";
      const rev = await this.dst_store.currentRevision(sessionId);
      const errMsg = String(flowRes.data["error"] || "MeowFlow SOP execution failed");
      this.control_bus.publish(
        sessionId,
        "state_delta",
        {
          approval_status: "indeterminate",
          ticket_id: ticket.ticket_id,
          error: errMsg,
        },
        { revision: rev },
      );
      await this.syncSessionToRedis(ctx, rev);
      return {
        ok: false,
        code: "SIBLING_EXECUTION_FAILED",
        status: "indeterminate",
        ticket_id: ticket.ticket_id,
        session_id: sessionId,
        response_text: errMsg,
        executed: false,
        flow_result: flowRes.data,
        sop_result: flowRes.data,
      };
    }

    this.approval_bridge.commitTicketStatus(ticket.ticket_id, "approved");
    ctx.status = "active";
    ctx.pending_echo_brief = null;
    const spoken = String(flowRes.data["summary"] || flowRes.data["answer"] || "审批已通过，操作已完成。");
    const rev = await this.dst_store.currentRevision(sessionId);
    this.control_bus.publish(
      sessionId,
      "text_delta",
      {
        delta: spoken,
        approval_status: "approved",
        ticket_id: ticket.ticket_id,
      },
      { revision: rev },
    );
    await this.syncSessionToRedis(ctx, rev);
    return {
      ok: true,
      code,
      status: ticket.status,
      ticket_id: ticket.ticket_id,
      session_id: sessionId,
      spoken_text: spoken,
      response_text: spoken,
      executed: true,
      edited_arguments: input.decision === "edit_and_approve" ? effectiveArgs : undefined,
      flow_result: flowRes.data,
      sop_result: flowRes.data,
    };
  }

  /** Tier-3 lossless escalation: package External DST state + redacted summary for human agent desktop. */
  public async escalateToHumanAgent(
    sessionId: string,
    options: { reason?: string } = {},
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const reason = options.reason ?? "caller_requested_human";
    const dst = await this.dst_store.getOrCreate(sessionId, { tenantId: ctx.tenant_id });
    const card = buildHumanHandoffCard({
      dst,
      business_key: ctx.business_key || sessionId,
      reason,
      recent_turn_texts: ctx.turns.map((t) => `${t.role}: ${t.text}`),
      evidence_snapshot_count: ctx.video.evidence_snapshots.length,
    });
    const payload: Record<string, unknown> = { ...card };
    this.control_bus.publish(sessionId, "human_handoff_ready", payload, {
      revision: dst.revision,
    });
    this.telemetry.recordSpan({
      name: "meowvoice.session.human_handoff",
      trace_id: ctx.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: {
        "session.id": sessionId,
        "handoff.id": card.handoff_id,
        "handoff.reason": reason,
      },
    });
    return payload;
  }

  /** Aggregate all 6 realtime voice KPIs, 3-tier failover status, Batch QA & Media Worker stats. */
  public getVoiceOpsDashboard(): Record<string, unknown> {
    const sla = this.sla_governor.snapshot();
    const costRates: number[] = [];
    let activeSessions = 0;
    for (const ctx of this._sessions.values()) {
      if (ctx.status !== "closed") activeSessions += 1;
      if (ctx.budget.total_billed_minutes > 0.0) {
        costRates.push(ctx.budget.cost_per_minute_usd);
      }
    }
    const avgCostPerMin =
      costRates.length > 0
        ? Math.round((costRates.reduce((a, b) => a + b, 0) / costRates.length) * 1_000_000) /
          1_000_000
        : 0.0;
    return {
      service: this.settings.service_name,
      kill_switch_level: this.kill_switch.state.level,
      active_sessions: activeSessions,
      total_sessions: this._sessions.size,
      kpis: {
        p90_ttft_ms: sla["p90_ttft_ms"],
        p99_ttft_ms: sla["p99_ttft_ms"],
        p90_e2e_ms: sla["p90_e2e_ms"],
        barge_in_p90_ms: sla["barge_in_p90_ms"],
        mute_glitch_rate: sla["mute_glitch_rate"],
        p90_packet_loss_pct: sla["p90_packet_loss_pct"],
        p90_jitter_ms: sla["p90_jitter_ms"],
        stale_discard_rate: sla["stale_discard_rate"],
        avg_cost_per_minute_usd: avgCostPerMin,
      },
      sla,
      failover_breaker: this.failover_breaker.stats,
      batch_qa: this.batch_qa.stats,
      media_worker: this.media_worker.stats,
      otel_spans_retained: this.telemetry.spans.length,
      otel_errors: this.telemetry.error_count,
    };
  }

  /** Return dual-track compliance audit (`audio_sha256` + redacted text + `diarized_json`) & purge TTL. */
  public async getSessionAudit(
    sessionId: string,
    options: { now_s?: number | null } = {},
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    const purgedAudit = ctx.audit_ledger.purgeExpired({ now_s: options.now_s ?? null });
    const purgedFrames = ctx.video.purgeExpired({ now_s: options.now_s ?? null });
    return {
      session_id: sessionId,
      tenant_id: ctx.tenant_id,
      pii_media_ttl_seconds: this.settings.pii_media_ttl_seconds,
      purged_expired_audit_entries: purgedAudit,
      purged_expired_video_frames: purgedFrames,
      diarized_json: ctx.diarizer.toDiarizedJson(),
      dual_track_audit: ctx.audit_ledger.snapshot(),
    };
  }

  public async closeSession(sessionId: string): Promise<CallSessionSummary> {
    const ctx = await this.resolveSession(sessionId);
    ctx.status = "closed";
    if (ctx.background_tasks.size > 0) {
      await Promise.allSettled([...ctx.background_tasks]);
      ctx.background_tasks.clear();
    }
    const summary = await this.summarizeSession(sessionId);
    ctx.playback.clearAll();
    ctx.diarizer.destroyEphemeralVoiceprints();
    ctx.audit_ledger.purgeExpired();
    ctx.video.purgeExpired();
    const auditSnap = ctx.audit_ledger.snapshot();
    if (ctx.turns.length > 0 || auditSnap.length > 0) {
      const flags: string[] = [];
      if (ctx.pci_gate.paused_for_pci) flags.push("pci_recording_paused");
      const dj = ctx.diarizer.toDiarizedJson();
      const segs = Array.isArray(dj["segments"])
        ? (dj["segments"] as Array<Record<string, unknown>>)
        : [];
      const uniqueSpeakers = new Set(segs.map((s) => String(s["speaker_id"] ?? "caller")));
      this.batch_qa.enqueueFromSession({
        session_id: sessionId,
        tenant_id: ctx.tenant_id,
        turn_texts:
          ctx.turns.length > 0
            ? ctx.turns.map((t) => `${t.role}: ${t.text}`)
            : auditSnap.map((e) => String(e["redacted_transcript"] ?? "")),
        diarized_speaker_count: Math.max(1, uniqueSpeakers.size),
        compliance_flags: flags,
      });
    }
    if (this.settings.zero_data_retention) {
      ctx.audio_budget.clearRawAudio();
      ctx.video.clearEphemeralWindow();
    }
    if ((this.media_worker.stats["rss_mb"] ?? 0) > this.media_worker.rss_restart_mb) {
      this.media_worker.recycleIfIdle();
    }
    this.prewarmer.clearSession(sessionId);
    if (ctx.active_webrtc_call_id) {
      this.webrtc.hangUp(ctx.active_webrtc_call_id, true);
    }
    await this.session_registry.releaseSession(sessionId, this.settings.replica_id);
    this.control_bus.publish(sessionId, "run_completed", { reason: "closed" });
    this.control_bus.deleteSession(sessionId);
    await this.dst_store.deleteSession(sessionId);
    await this.deleteSessionFromRedis(sessionId);
    this._sessions.delete(sessionId);
    return summary;
  }

  public async summarizeSession(sessionId: string): Promise<CallSessionSummary> {
    const ctx = await this.resolveSession(sessionId);
    const rev = await this.dst_store.currentRevision(sessionId);
    return {
      session_id: ctx.session_id,
      tenant_id: ctx.tenant_id,
      direction: ctx.direction,
      engine_mode: ctx.engine_mode,
      codec: ctx.audio_format.codec,
      sample_rate_hz: ctx.audio_format.sample_rate_hz,
      replica_id: this.settings.replica_id,
      revision: rev,
      status: ctx.status,
      created_at: ctx.created_at,
      cost_usd_fraction: ctx.budget.spent_usd.toString(),
      kill_switch_level: this.kill_switch.state.level,
    };
  }

  public async listSessions(options: { tenant_id?: string | null } = {}): Promise<CallSessionSummary[]> {
    const summaries: CallSessionSummary[] = [];
    for (const [sid, ctx] of this._sessions.entries()) {
      if (options.tenant_id != null && ctx.tenant_id !== options.tenant_id) {
        continue;
      }
      summaries.push(await this.summarizeSession(sid));
    }
    return summaries;
  }

  public shutdown(): void {
    if (this._idle_eviction_timer !== null) {
      clearInterval(this._idle_eviction_timer);
      this._idle_eviction_timer = null;
    }
    this.media_worker.close();
    if (this._owns_redis_store && this._redis_store) {
      const store = this._redis_store;
      this._redis_store = null;
      void store.close().catch(() => undefined);
    }
  }

  public async close(): Promise<void> {
    if (this._idle_eviction_timer !== null) {
      clearInterval(this._idle_eviction_timer);
      this._idle_eviction_timer = null;
    }
    const allTasks: Array<Promise<void>> = [];
    for (const [sid, ctx] of this._sessions.entries()) {
      ctx.status = "closed";
      for (const t of ctx.background_tasks) {
        allTasks.push(t);
      }
      ctx.background_tasks.clear();
      ctx.playback.clearAll();
      ctx.diarizer.destroyEphemeralVoiceprints();
      if (ctx.active_webrtc_call_id) {
        this.webrtc.hangUp(ctx.active_webrtc_call_id, true);
        ctx.active_webrtc_call_id = null;
      }
      this.control_bus.closeSessionStreams(sid);
      this.control_bus.deleteSession(sid);
    }
    if (allTasks.length > 0) {
      await Promise.allSettled(allTasks);
    }
    this._sessions.clear();
    this.media_worker.close();
    if (this._owns_redis_store) {
      const store = this._redis_store ?? (this._redis_store_init ? await this._redis_store_init : null);
      this._redis_store = null;
      this._redis_store_init = null;
      if (store) {
        await store.close();
      }
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
