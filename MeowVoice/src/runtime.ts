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
import { RetainedAudioBudget } from "./context/retained-audio.js";
import { VoiceDomainConfig } from "./domain-config.js";
import { type EngineTurnOutput, ReconnectPolicy } from "./engines/base.js";
import { StreamingCascadeEngine } from "./engines/cascade-pipeline.js";
import { DualBrainDelegator } from "./engines/dual-brain.js";
import { OutboundHybridFunnel } from "./engines/outbound-funnel.js";
import { NativeS2SEngine } from "./engines/s2s-adapter.js";
import { ScriptedRealtimeVoiceModel } from "./engines/scripted.js";
import {
  buildAiTransparencyMetadata,
  FailClosedPiiRedactor,
  PciPauseRecordingGate,
  VoiceprintIsolationGuard,
} from "./governance/compliance.js";
import {
  CryptoApprovalBridge,
  toPublicApprovalSummary,
  VoiceConsentVerifier,
} from "./governance/hitl-voice.js";
import { OpsKillSwitchController, VoiceSlaGovernor } from "./governance/kill-switch.js";
import {
  ExactSpeechProtocol,
  GuardianAudioInspector,
  stripReasoningTagsStrict,
} from "./governance/security.js";
import { ConcurrentToolSlotPool } from "./governance/tool-slots.js";
import { SixSiblingClientHub } from "./integrations/siblings.js";
import { MutePrivacyController } from "./media-worker/mute-privacy.js";
import { ProvisionalVadEngine } from "./media-worker/vad.js";
import { IsolatedMediaWorker, type TranscodeResult } from "./media-worker/worker.js";
import {
  AudioCodec,
  AudioFormat,
  type CallSessionSummary,
  type CompactionTurn,
  createCompactionTurn,
  type PendingApprovalRequest,
  RiskTier,
  utcNowIso,
} from "./models.js";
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
  readonly mute: MutePrivacyController;
  readonly playback: PlaybackTracker;
  readonly video: VideoFrameSampler;
  readonly compactor: AntiMuteAudioCompactor;
  readonly audio_budget: RetainedAudioBudget;
  readonly handoff: TwoPhaseVoiceTextHandoff;
  readonly reconnect: ReconnectPolicy;
  readonly dtmf: DtmfBuffer;
  readonly pci_gate: PciPauseRecordingGate;
  readonly tool_pool: ConcurrentToolSlotPool;
  readonly outbound_funnel: OutboundHybridFunnel;
  readonly budget: SessionBudgetLedger;
  readonly s2s_engine: NativeS2SEngine;
  readonly cascade_engine: StreamingCascadeEngine;
  readonly scripted_engine: ScriptedRealtimeVoiceModel;
  last_engine_kind: "s2s" | "cascade" | "scripted";
  turns: CompactionTurn[];
  active_webrtc_call_id: string | null;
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

  public readonly consent_verifier: VoiceConsentVerifier;
  public readonly approval_bridge: CryptoApprovalBridge;
  public readonly guardian: GuardianAudioInspector;
  public readonly exact_speech: ExactSpeechProtocol;
  public readonly voiceprint_guard: VoiceprintIsolationGuard;
  public readonly kill_switch: OpsKillSwitchController;
  public readonly sla_governor: VoiceSlaGovernor;
  public readonly telemetry: VoiceTelemetryCollector;
  public readonly siblings: SixSiblingClientHub;

  private readonly _sessions = new Map<string, VoiceSessionContext>();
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
    this.webrtc = new WebRtcSidebandGateway();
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
    });
    this.dual_brain = new DualBrainDelegator(this.dst_store, {
      unclassifiedSilenceSettleMs: this.settings.unclassified_silence_settle_ms,
    });

    this.consent_verifier = new VoiceConsentVerifier();
    this.approval_bridge = new CryptoApprovalBridge(this.settings.hitl_hmac_secret);
    this.guardian = new GuardianAudioInspector();
    this.exact_speech = new ExactSpeechProtocol(
      this.settings.hitl_hmac_secret,
      this.domain_config.exact_speech_allowlist,
    );
    this.voiceprint_guard = new VoiceprintIsolationGuard();
    this.kill_switch = new OpsKillSwitchController();
    this.sla_governor = new VoiceSlaGovernor({
      target_e2e_ms: this.settings.target_e2e_latency_ms,
      enable_first_turn_prefetch: this.settings.enable_first_turn_heavy_prefetch,
      complex_troubleshoot_hints: this.domain_config.complex_troubleshoot_hints,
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
      }),
      mute: new MutePrivacyController({ outputSampleRateHz: fmt.sample_rate_hz }),
      playback: new PlaybackTracker({
        carrierMarkIntervalMs: this.settings.carrier_mark_interval_ms,
        fadeOutMs: this.settings.barge_in_fade_out_ms,
      }),
      video: new VideoFrameSampler(sid, {
        targetFps: this.settings.video_target_fps,
        phashDedupThreshold: this.settings.video_phash_dedup_threshold,
        slidingWindowFrames: this.settings.video_sliding_window_frames,
        maxFrameBytes: this.settings.video_max_frame_bytes,
        maxFramesPerSession: this.settings.video_max_frames_per_session,
      }),
      compactor: new AntiMuteAudioCompactor({
        retainRawAudioTurns: this.settings.retain_raw_audio_turns,
        retentionRatio: this.settings.compaction_retention_ratio,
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
      tool_pool: new ConcurrentToolSlotPool({
        filler_delay_ms: this.settings.tool_filler_delay_ms,
      }),
      outbound_funnel: new OutboundHybridFunnel(),
      budget: new SessionBudgetLedger({
        session_id: sid,
        hard_cap_usd: this.settings.session_budget_fraction,
      }),
      // Per-session engine instances guarantee zero cross-tenant history/tool/barge-in contamination
      s2s_engine: new NativeS2SEngine({ provider: "offline_s2s" }),
      cascade_engine: new StreamingCascadeEngine(),
      scripted_engine: new ScriptedRealtimeVoiceModel(),
      last_engine_kind: mode === EngineMode.STREAMING_CASCADE ? "cascade" : "s2s",
      turns: [],
      active_webrtc_call_id: null,
    };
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
    } = {},
  ): Promise<VoiceSessionContext> {
    const direction = options.direction ?? "webrtc";
    if (!this.kill_switch.state.allowInboundAiVoice()) {
      throw new Error("KILL_SWITCH_GLOBAL_ACTIVE: transfer caller directly to human agent");
    }
    if (direction === "outbound" && !this.kill_switch.state.allowOutboundOrL2Writes()) {
      throw new Error("KILL_SWITCH_OUTBOUND_PAUSED: outbound calls temporarily halted");
    }

    const sid = options.session_id || `vs_${crypto.randomBytes(6).toString("hex")}`;
    const tenantId = options.tenant_id || this.domain_config.default_tenant_id;
    const mode = options.engine_mode ?? this.settings.default_engine_mode;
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

  /**
   * Resolve a session from local memory, falling back to `RedisVoiceSessionStore.loadSession()`
   * to hydrate cross-replica sessions seamlessly when Redis is configured.
   */
  public async resolveSession(sessionId: string): Promise<VoiceSessionContext> {
    const local = this._sessions.get(sessionId);
    if (local) {
      return local;
    }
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
      Number.isInteger(rawRate) && rawRate > 0 ? rawRate : isTelephony ? 8000 : 24000;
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
    });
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
    await this.dst_store.getOrCreate(sessionId, { tenantId, initialRevision: revision });
    await this.syncSessionToRedis(hydrated, revision);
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
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    if (!this.kill_switch.state.allowInboundAiVoice()) {
      return {
        blocked: true,
        reason: "KILL_SWITCH_GLOBAL_ACTIVE",
        spoken_text: "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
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

    // 2. PCI-DSS automatic recording pause check & PII redaction for control plane
    const pciTriggered = ctx.pci_gate.inspectAndMaybePause(input.utterance);
    const safeDisplayUtterance = FailClosedPiiRedactor.redact(input.utterance);
    const safeApprovalUtterance = pciTriggered
      ? safeDisplayUtterance.replace(/\d{3,}/g, "[REDACTED_PCI]")
      : safeDisplayUtterance;

    // 3. Persist monotonic revision ONCE BEFORE backend work (Ch13 §13.2)
    const revision = await this.dst_store.persistRevisionBump(sessionId);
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
    }

    // 4. Outbound hybrid funnel fast path
    if (ctx.engine_mode === EngineMode.OUTBOUND_HYBRID_FUNNEL) {
      const step = ctx.outbound_funnel.step(input.utterance);
      const [spoken] = stripReasoningTagsStrict(step.spoken_text);
      if (step.pci_pause_recording) {
        ctx.pci_gate.pause("outbound_pci_input");
      }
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
      };
    }

    // 5. Choose per-message effort (preserves KV cache, avoids disabling Thinking)
    const effort = this.sla_governor.chooseMessageEffort(input.utterance);

    // 6. Run selected per-session realtime engine
    let engineOut: EngineTurnOutput;
    if (input.use_scripted) {
      ctx.last_engine_kind = "scripted";
      engineOut = await ctx.scripted_engine.processTurn({
        sessionId,
        userText: input.utterance,
        userAudio: rawAudio,
        audioFormat: ctx.audio_format,
        effortLevel: effort,
        revision,
      });
    } else if (ctx.engine_mode === EngineMode.STREAMING_CASCADE) {
      ctx.last_engine_kind = "cascade";
      engineOut = await ctx.cascade_engine.processTurn({
        sessionId,
        userText: input.utterance,
        userAudio: rawAudio,
        audioFormat: ctx.audio_format,
        effortLevel: effort,
        revision,
      });
    } else {
      ctx.last_engine_kind = "s2s";
      engineOut = await ctx.s2s_engine.processTurn({
        sessionId,
        userText: input.utterance,
        userAudio: rawAudio,
        audioFormat: ctx.audio_format,
        effortLevel: effort,
        revision,
      });
    }

    // 7. Strip reasoning tags (`strictReasoningTags=true`) so CoT is NEVER spoken aloud
    const [spokenText, strippedCot] = stripReasoningTagsStrict(engineOut.text);

    // 8. Dual-Brain delegation to 6-sibling backend if applicable (with 3-level fallback & single revision guard)
    const citations: Array<Record<string, unknown>> = [];
    let pendingApproval: PendingApprovalRequest | null = null;
    let toolMs = 0.0;
    let staleDiscarded = false;

    if (
      ctx.engine_mode === EngineMode.DUAL_BRAIN_DELEGATION ||
      ctx.engine_mode === EngineMode.MULTIMODAL_LIVE_TEAM
    ) {
      const backendHandler = async (
        sid: string,
        text: string,
        rev: number,
        meta: Record<string, unknown>,
      ): Promise<Record<string, unknown>> => {
        const wiki = await this.siblings.queryMeowwikiHotBrain(text, { tenant_id: ctx.tenant_id });
        const rag = await this.siblings.queryMeowragDeep(text, { tenant_id: ctx.tenant_id });
        const gate = await this.siblings.screenWithMeowgate(text, { tenant_id: ctx.tenant_id });
        return {
          wiki: wiki.data,
          rag: rag.data,
          gate: gate.data,
          tool_ms: wiki.latency_ms + rag.latency_ms,
          meta,
          rev,
          sid,
        };
      };

      const requiresL2 =
        input.utterance.includes("审批") ||
        input.utterance.includes("高危") ||
        input.utterance.includes("发运") ||
        input.utterance.toLowerCase().includes("dispatch");

      const deleg = await this.dual_brain.delegateWithRevisionGuard({
        sessionId,
        transcript: input.utterance,
        frontBrainDelegated: input.front_brain_delegated ?? false,
        silenceElapsedMs: input.silence_elapsed_ms ?? 0.0,
        backendFn: backendHandler,
        requireEchoBrief: requiresL2,
        existingRevision: revision,
      });
      staleDiscarded = Boolean(deleg.stale_discarded);

      if (!staleDiscarded && deleg.backend_result) {
        toolMs = Number(deleg.backend_result["tool_ms"] ?? 0.0);
        const wikiObj = deleg.backend_result["wiki"] as Record<string, unknown> | undefined;
        const ragObj = deleg.backend_result["rag"] as Record<string, unknown> | undefined;
        const wikiCits = Array.isArray(wikiObj?.["citations"])
          ? (wikiObj["citations"] as Array<Record<string, unknown>>)
          : [];
        const ragCits = Array.isArray(ragObj?.["citations"])
          ? (ragObj["citations"] as Array<Record<string, unknown>>)
          : [];
        citations.push(...wikiCits, ...ragCits);
        for (const cit of citations) {
          this.control_bus.publish(sessionId, "citation_ready", cit, { revision });
        }
      }

      // L2 cryptographic approval trigger for high-risk voice actions (NEVER emit hmac_challenge!)
      if (!staleDiscarded && requiresL2 && this.kill_switch.state.allowOutboundOrL2Writes()) {
        pendingApproval = this.approval_bridge.createApprovalTicket({
          session_id: sessionId,
          tenant_id: ctx.tenant_id,
          tool_call_id: `tc_${crypto.randomBytes(4).toString("hex")}`,
          tool_name: "submit_l2_action",
          risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
          args: {
            utterance: safeApprovalUtterance.slice(0, 120),
            tenant_id: ctx.tenant_id,
          },
          voice_prompt: "该高危操作已推送审批控制面，等待主管加密审批后执行。",
        });
        ctx.status = "awaiting_approval";
        this.control_bus.publish(
          sessionId,
          "approval_required",
          {
            bridge_status: "approval",
            ticket_id: pendingApproval.ticket_id,
            tenant_id: pendingApproval.tenant_id,
            tool_name: pendingApproval.tool_name,
            plan_hash: pendingApproval.plan_hash,
            action_digest: pendingApproval.action_digest,
            expected_version: pendingApproval.expected_version,
            policy_version: pendingApproval.policy_version,
            expires_at: pendingApproval.expires_at,
            args: pendingApproval.args,
          },
          { revision },
        );
      }
    }

    // 9. Complete prior turn playback item (prevents tracker memory leak) & register new outbound audio
    const outAudioBytes = Buffer.concat(engineOut.audio_chunks.map((c) => c.data));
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

    // 11. Exact Rational USD budget charge (SERVER span only) & OTel Waterfall
    const inSec = ctx.audio_format.msForBytes(rawAudio.byteLength) / 1000.0;
    const outSec = ctx.audio_format.msForBytes(outAudioBytes.byteLength) / 1000.0;
    const isTelephony = ctx.direction === "inbound" || ctx.direction === "outbound";
    ctx.budget.chargeAudioSeconds({
      input_seconds: inSec,
      output_seconds: outSec,
      telephony_seconds: isTelephony ? inSec + outSec : 0.0,
      span_kind: "SERVER",
    });
    const waterfall = this.sla_governor.recordTurnWaterfall({
      turn_id: engineOut.item_id,
      vad_endpointing_ms: 210.0,
      stt_ms: ctx.engine_mode === EngineMode.STREAMING_CASCADE ? 110.0 : 0.0,
      rag_wiki_tool_ms: Math.min(toolMs, 80.0),
      llm_ttft_ms: engineOut.llm_ttft_ms,
      tts_ttfa_ms: engineOut.tts_ttfa_ms,
      transport_jitter_ms: 18.0,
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
      effort_level: effort,
      emitted_carrier_marks: emittedMarks,
      output_level_rms: outputRms,
      pci_recording_paused: pciTriggered || ctx.pci_gate.paused_for_pci,
      citations,
      pending_approval: pendingApproval ? toPublicApprovalSummary(pendingApproval) : null,
      waterfall: { ...waterfall },
      budget: ctx.budget.snapshot(),
    };
  }

  /** Handle Provisional VAD noise rollback vs confirmed barge-in with CJK truncation. */
  public async handleBargeIn(
    sessionId: string,
    input: {
      provisional_transcript: string;
      played_ms?: number | null;
    },
  ): Promise<Record<string, unknown>> {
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
    if (!assistantIsPlaying) {
      ctx.vad.resetTurn();
      return {
        action: "none",
        ignored_noise_while_idle: ProvisionalVadEngine.NOISE_ONLY_TOKENS.has(cleanedTranscript),
        false_alarm_recovered: false,
        truncation: null,
      };
    }

    const probeAudio = synthesizeSinePcm16(80.0, {
      sampleRateHz: ctx.audio_format.sample_rate_hz,
      amplitude: 0.35,
    });
    ctx.vad.pushAudioFrame(probeAudio, {
      provisionalItemId: `prov_${crypto.randomBytes(4).toString("hex")}`,
      assistantIsPlaying: true,
    });
    ctx.playback.provisionalPause();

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
    let cancelEvent: Record<string, unknown> | null = null;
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
    }
    ctx.vad.resetTurn();
    await this.syncSessionToRedis(ctx, newRev);
    this.control_bus.publish(
      sessionId,
      "steer_accepted",
      {
        vad_action: "commit_barge_in",
        new_revision: newRev,
        truncation: truncRecord ? { ...truncRecord } : null,
      },
      { revision: newRev },
    );
    return {
      action: "commit_barge_in",
      new_revision: newRev,
      fade_out_tail_bytes: fadeTail.byteLength,
      truncation: truncRecord ? { ...truncRecord } : null,
      engine_cancel_event: cancelEvent,
    };
  }

  public async resolveApproval(
    sessionId: string,
    input: {
      ticket_id: string;
      decision: "approved" | "rejected";
      hmac_challenge: string;
      expected_plan_hash?: string | null;
      approver_key_id?: string | null;
      ed25519_signature_b64url?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = await this.resolveSession(sessionId);
    if (
      input.decision === "approved" &&
      !this.kill_switch.state.allowOutboundOrL2Writes()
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
      approver_key_id: input.approver_key_id,
      ed25519_signature_b64url: input.ed25519_signature_b64url,
      defer_approve_commit: true,
    });
    if (!ok || !ticket) {
      return { ok: false, code, ticket_id: input.ticket_id, session_id: sessionId, executed: false };
    }

    if (input.decision === "rejected") {
      ctx.status = "active";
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

    let flowRes;
    try {
      flowRes = await this.siblings.executeMeowflowSop({
        session_id: sessionId,
        tenant_id: ctx.tenant_id,
        action: ticket.tool_name,
        args: ticket.args,
        approved: true,
      });
    } catch (err) {
      this.approval_bridge.commitTicketStatus(ticket.ticket_id, "indeterminate");
      ctx.status = "awaiting_approval";
      const rev = await this.dst_store.currentRevision(sessionId);
      await this.syncSessionToRedis(ctx, rev);
      throw err;
    }

    if (!flowRes.ok) {
      // Do NOT commit ticket.status = "approved" when downstream SOP fails; mark indeterminate & resolvable.
      this.approval_bridge.commitTicketStatus(ticket.ticket_id, "indeterminate");
      ctx.status = "awaiting_approval";
      const rev = await this.dst_store.currentRevision(sessionId);
      await this.syncSessionToRedis(ctx, rev);
      return {
        ok: false,
        code: "SIBLING_EXECUTION_FAILED",
        status: "indeterminate",
        ticket_id: ticket.ticket_id,
        session_id: sessionId,
        response_text: String(flowRes.data["error"] || "MeowFlow SOP execution failed"),
        executed: false,
        flow_result: flowRes.data,
        sop_result: flowRes.data,
      };
    }

    this.approval_bridge.commitTicketStatus(ticket.ticket_id, "approved");
    ctx.status = "active";
    const spoken = String(flowRes.data["summary"] || "审批已通过，操作已完成。");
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
      flow_result: flowRes.data,
      sop_result: flowRes.data,
    };
  }

  public async closeSession(sessionId: string): Promise<CallSessionSummary> {
    const ctx = await this.resolveSession(sessionId);
    ctx.status = "closed";
    const summary = await this.summarizeSession(sessionId);
    ctx.playback.clearAll();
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
    this.media_worker.close();
    if (this._owns_redis_store && this._redis_store) {
      const store = this._redis_store;
      this._redis_store = null;
      void store.close().catch(() => undefined);
    }
  }

  public async close(): Promise<void> {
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
