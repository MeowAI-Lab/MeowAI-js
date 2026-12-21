/**
 * Unified MeowVoice Runtime Coordinator tying together all 10 subsystems and 6 sibling templates.
 */

import crypto from "node:crypto";

import { pcm16RmsLevel, synthesizeSinePcm16 } from "./codecs/audio.js";
import { VideoFrameSampler } from "./codecs/video.js";
import { EngineMode, VoiceSettings } from "./config.js";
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
import { CryptoApprovalBridge, VoiceConsentVerifier } from "./governance/hitl-voice.js";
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
import { IsolatedMediaWorker } from "./media-worker/worker.js";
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
  public readonly s2s_engine: NativeS2SEngine;
  public readonly cascade_engine: StreamingCascadeEngine;
  public readonly scripted_engine: ScriptedRealtimeVoiceModel;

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

  public constructor(
    settings?: VoiceSettings | null,
    options: {
      allow_live_siblings?: boolean;
      domain_config?: VoiceDomainConfig | null;
    } = {},
  ) {
    this.settings = settings ?? new VoiceSettings();
    this.domain_config = options.domain_config ?? new VoiceDomainConfig();
    this.media_worker = new IsolatedMediaWorker({
      maxInflightPackets: this.settings.media_worker_max_inflight_packets,
      maxInflightBytes: this.settings.media_worker_max_inflight_bytes,
      rssRestartMb: this.settings.media_worker_rss_restart_mb,
      openblasThreads: this.settings.openblas_num_threads,
    });
    this.session_registry = new CrossReplicaSessionRegistry(this.settings.replica_id);
    this.control_bus = new AudioStrippedControlBus();
    this.webrtc = new WebRtcSidebandGateway();
    this.telnyx_verifier = new ReplayProtectedTelnyxVerifier(
      this.settings.webhook_replay_window_seconds,
    );
    this.ws_governor = new WsConnectionGovernor({
      expected_bearer_token: this.settings.auth_bearer_token,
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
    this.s2s_engine = new NativeS2SEngine({ provider: "offline_s2s" });
    this.cascade_engine = new StreamingCascadeEngine();
    this.scripted_engine = new ScriptedRealtimeVoiceModel();

    this.consent_verifier = new VoiceConsentVerifier();
    this.approval_bridge = new CryptoApprovalBridge(this.settings.hitl_hmac_secret);
    this.guardian = new GuardianAudioInspector();
    this.exact_speech = new ExactSpeechProtocol(this.settings.hitl_hmac_secret);
    this.voiceprint_guard = new VoiceprintIsolationGuard();
    this.kill_switch = new OpsKillSwitchController();
    this.sla_governor = new VoiceSlaGovernor({
      target_e2e_ms: this.settings.target_e2e_latency_ms,
      enable_first_turn_prefetch: this.settings.enable_first_turn_heavy_prefetch,
    });
    this.telemetry = new VoiceTelemetryCollector(this.settings.telemetry_privacy_mode);
    this.siblings = new SixSiblingClientHub(this.settings, {
      allow_live_http: options.allow_live_siblings ?? false,
    });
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
    const tenantId = options.tenant_id || "org-default";
    const mode = options.engine_mode ?? this.settings.default_engine_mode;
    const isTelephony = direction === "inbound" || direction === "outbound";
    const fmt =
      options.audio_format ??
      new AudioFormat({
        codec: isTelephony ? AudioCodec.G711_ULAW : AudioCodec.PCM16,
        sample_rate_hz: isTelephony ? 8000 : 24000,
      });

    const ctx: VoiceSessionContext = {
      session_id: sid,
      tenant_id: tenantId,
      direction,
      engine_mode: mode,
      audio_format: fmt,
      trace_id: `tr_${crypto.randomBytes(8).toString("hex")}`,
      created_at: utcNowIso(),
      status: "active",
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
      turns: [],
      active_webrtc_call_id: null,
    };

    this._sessions.set(sid, ctx);
    await this.session_registry.claimSession(sid, { replica_id: this.settings.replica_id });
    await this.dst_store.getOrCreate(sid, { tenantId });

    const transparency = buildAiTransparencyMetadata({
      session_id: sid,
      disclosure_enabled: this.settings.ai_voice_disclosure_enabled,
      watermark_enabled: this.settings.watermark_enabled,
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

  /** Process one full realtime voice turn across security, PCI, engines, tools, compaction & OTel. */
  public async processUserTurn(
    sessionId: string,
    input: {
      utterance: string;
      user_audio?: Uint8Array | Buffer | null;
      use_scripted?: boolean;
      front_brain_delegated?: boolean;
      silence_elapsed_ms?: number;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = this.getSession(sessionId);
    if (!this.kill_switch.state.allowInboundAiVoice()) {
      return {
        blocked: true,
        reason: "KILL_SWITCH_GLOBAL_ACTIVE",
        spoken_text: "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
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

    // 3. Persist monotonic revision BEFORE backend work (Ch13 §13.2)
    const revision = await this.dst_store.persistRevisionBump(sessionId);
    const rawAudio =
      input.user_audio && input.user_audio.length > 0
        ? Buffer.from(input.user_audio)
        : synthesizeSinePcm16(320.0, { sampleRateHz: ctx.audio_format.sample_rate_hz });
    ctx.pci_gate.writeRecordingChunk(rawAudio);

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

    // 6. Run selected realtime engine
    let engineOut: EngineTurnOutput;
    if (input.use_scripted) {
      engineOut = await this.scripted_engine.processTurn({
        sessionId,
        userText: input.utterance,
        userAudio: rawAudio,
        audioFormat: ctx.audio_format,
        effortLevel: effort,
        revision,
      });
    } else if (ctx.engine_mode === EngineMode.STREAMING_CASCADE) {
      engineOut = await this.cascade_engine.processTurn({
        sessionId,
        userText: input.utterance,
        userAudio: rawAudio,
        audioFormat: ctx.audio_format,
        effortLevel: effort,
        revision,
      });
    } else {
      engineOut = await this.s2s_engine.processTurn({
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

    // 8. Dual-Brain delegation to 6-sibling backend if applicable (with 3-level fallback)
    const citations: Array<Record<string, unknown>> = [];
    let pendingApproval: PendingApprovalRequest | null = null;
    let toolMs = 0.0;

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
        const wiki = await this.siblings.queryMeowwikiHotBrain(text);
        const rag = await this.siblings.queryMeowragDeep(text);
        const gate = await this.siblings.screenWithMeowgate(text);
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
      });

      if (deleg.backend_result) {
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

      // L2 cryptographic approval trigger for high-risk voice actions
      if (requiresL2 && this.kill_switch.state.allowOutboundOrL2Writes()) {
        pendingApproval = this.approval_bridge.createApprovalTicket({
          session_id: sessionId,
          tenant_id: ctx.tenant_id,
          tool_call_id: `tc_${crypto.randomBytes(4).toString("hex")}`,
          tool_name: "submit_l2_action",
          risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
          args: { utterance: input.utterance.slice(0, 120), tenant_id: ctx.tenant_id },
          voice_prompt: "该高危操作已推送审批控制面，等待主管加密审批后执行。",
        });
        ctx.status = "awaiting_approval";
        this.control_bus.publish(
          sessionId,
          "approval_required",
          {
            bridge_status: "approval",
            ticket_id: pendingApproval.ticket_id,
            tool_name: pendingApproval.tool_name,
            plan_hash: pendingApproval.plan_hash,
            action_digest: pendingApproval.action_digest,
            hmac_challenge: pendingApproval.hmac_challenge,
            args: pendingApproval.args,
          },
          { revision },
        );
      }
    }

    // 9. Register outbound audio with PlaybackTracker & RetainedAudioBudget
    const outAudioBytes = Buffer.concat(engineOut.audio_chunks.map((c) => c.data));
    const emittedMarks = ctx.playback.registerSentAudio({
      itemId: engineOut.item_id,
      contentIndex: engineOut.content_index,
      audioBytes: outAudioBytes,
      audioFormat: ctx.audio_format,
      transcriptDelta: spokenText,
    });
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
        text: safeDisplayUtterance,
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
      pending_approval: pendingApproval ? { ...pendingApproval } : null,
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
    const ctx = this.getSession(sessionId);
    if (input.played_ms != null && ctx.playback.active_item_id) {
      ctx.playback.reportBrowserWorkletCursor({
        itemId: ctx.playback.active_item_id,
        renderedSamples: Math.round(
          (input.played_ms / 1000.0) * ctx.audio_format.sample_rate_hz,
        ),
        sampleRateHz: ctx.audio_format.sample_rate_hz,
      });
    }

    const probeAudio = synthesizeSinePcm16(80.0, {
      sampleRateHz: ctx.audio_format.sample_rate_hz,
      amplitude: 0.35,
    });
    ctx.vad.pushAudioFrame(probeAudio, {
      provisionalItemId: `prov_${crypto.randomBytes(4).toString("hex")}`,
      assistantIsPlaying: ctx.playback.is_playing,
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

    const newRev = await this.dst_store.persistRevisionBump(sessionId);
    const [truncRecord, fadeTail] = ctx.playback.commitBargeInTruncation({ revision: newRev });
    if (truncRecord) {
      await this.s2s_engine.cancelAndTruncate({
        itemId: truncRecord.item_id,
        contentIndex: truncRecord.content_index,
        audioEndMs: truncRecord.audio_end_ms,
      });
    }
    ctx.vad.resetTurn();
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
    };
  }

  public async resolveApproval(
    sessionId: string,
    input: {
      ticket_id: string;
      decision: "approved" | "rejected";
      hmac_challenge: string;
      expected_plan_hash?: string | null;
    },
  ): Promise<Record<string, unknown>> {
    const ctx = this.getSession(sessionId);
    const [ok, code, ticket] = this.approval_bridge.verifyAndResolve({
      ticket_id: input.ticket_id,
      decision: input.decision,
      hmac_challenge: input.hmac_challenge,
      expected_plan_hash: input.expected_plan_hash,
    });
    if (!ok || !ticket) {
      return { ok: false, code };
    }

    ctx.status = "active";
    const flowRes = await this.siblings.executeMeowflowSop({
      session_id: sessionId,
      action: ticket.tool_name,
      args: ticket.args,
      approved: input.decision === "approved",
    });
    const spoken =
      input.decision === "approved"
        ? String(flowRes.data["summary"] || "审批已通过，操作已完成。")
        : "值班主管已拒绝本次高危操作审批申请，我将为您转接人工沟通替代方案。";
    this.control_bus.publish(sessionId, "text_delta", {
      delta: spoken,
      approval_status: input.decision,
      ticket_id: input.ticket_id,
    });
    return { ok: true, code, spoken_text: spoken, flow_result: flowRes.data };
  }

  public async closeSession(sessionId: string): Promise<CallSessionSummary> {
    const ctx = this.getSession(sessionId);
    ctx.status = "closed";
    ctx.playback.stopPlayback();
    if (ctx.active_webrtc_call_id) {
      this.webrtc.hangUp(ctx.active_webrtc_call_id, true);
    }
    await this.session_registry.releaseSession(sessionId, this.settings.replica_id);
    this.control_bus.publish(sessionId, "run_completed", { reason: "closed" });
    this.control_bus.closeSessionStreams(sessionId);
    return this.summarizeSession(sessionId);
  }

  public async summarizeSession(sessionId: string): Promise<CallSessionSummary> {
    const ctx = this.getSession(sessionId);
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

  public async listSessions(): Promise<CallSessionSummary[]> {
    const summaries: CallSessionSummary[] = [];
    for (const sid of this._sessions.keys()) {
      summaries.push(await this.summarizeSession(sid));
    }
    return summaries;
  }

  public shutdown(): void {
    this.media_worker.close();
  }
}
