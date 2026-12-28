/**
 * Canonical typed data models for MeowVoice realtime media, state, HITL, compliance, and eval.
 */

export function utcNowIso(): string {
  return new Date().toISOString();
}

export enum AudioCodec {
  PCM16 = "pcm16",
  G711_ULAW = "g711_ulaw",
  G711_ALAW = "g711_alaw",
  OPUS_FRAME = "opus_frame",
}

export interface AudioFormatInput {
  codec?: AudioCodec;
  sample_rate_hz?: number;
  channels?: number;
}

/**
 * Explicit negotiated audio format (prevents 6x G.711 vs PCM16 duration miscalculation).
 */
export class AudioFormat {
  public readonly codec: AudioCodec;
  public readonly sample_rate_hz: number;
  public readonly channels: number;

  public constructor(input: AudioFormatInput = {}) {
    this.codec = input.codec ?? AudioCodec.PCM16;
    this.sample_rate_hz = input.sample_rate_hz ?? 24000;
    this.channels = input.channels ?? 1;
    Object.freeze(this);
  }

  public get bytes_per_sample(): number {
    if (this.codec === AudioCodec.PCM16) return 2;
    return 1;
  }

  public bytesForMs(durationMs: number): number {
    if (this.codec === AudioCodec.OPUS_FRAME) {
      return Math.max(1, Math.round(3.0 * durationMs));
    }
    const samples = Math.round(this.sample_rate_hz * (durationMs / 1000.0));
    return samples * this.channels * this.bytes_per_sample;
  }

  public msForBytes(byteCount: number): number {
    if (byteCount <= 0) return 0.0;
    if (this.codec === AudioCodec.OPUS_FRAME) {
      return Number((byteCount / 3.0).toFixed(3));
    }
    const samples = byteCount / (this.channels * this.bytes_per_sample);
    return Number(((samples / this.sample_rate_hz) * 1000.0).toFixed(3));
  }

  public equals(other: AudioFormat): boolean {
    return (
      this.codec === other.codec &&
      this.sample_rate_hz === other.sample_rate_hz &&
      this.channels === other.channels
    );
  }
}

export interface AudioChunk {
  readonly seq: number;
  readonly data: Buffer;
  readonly audio_format: AudioFormat;
  readonly item_id: string | null;
  readonly content_index: number;
  readonly timestamp_ms: number;
  readonly is_synthetic_silence: boolean;
}

export function createAudioChunk(input: {
  seq: number;
  data: Uint8Array;
  audio_format?: AudioFormat;
  item_id?: string | null;
  content_index?: number;
  timestamp_ms?: number;
  is_synthetic_silence?: boolean;
}): AudioChunk {
  return Object.freeze({
    seq: input.seq,
    data: Buffer.from(input.data),
    audio_format: input.audio_format ?? new AudioFormat(),
    item_id: input.item_id ?? null,
    content_index: input.content_index ?? 0,
    timestamp_ms: input.timestamp_ms ?? 0,
    is_synthetic_silence: input.is_synthetic_silence ?? false,
  });
}

export enum VisualAssetOrigin {
  EVIDENCE_SNAPSHOT = "evidence_snapshot",
  AI_DIAGRAM = "ai_diagram",
}

export enum AvatarRenderMode {
  AVATAR_H264_MSE = "avatar_h264_mse",
  AUDIO_ONLY_FALLBACK = "audio_only_fallback",
}

export interface VideoFrameArtifact {
  readonly frame_id: string;
  readonly session_id: string;
  readonly origin: VisualAssetOrigin;
  readonly mime_type: string;
  readonly width: number;
  readonly height: number;
  readonly phash: string;
  readonly size_bytes: number;
  readonly captured_at: string;
  readonly captured_ts_ms: number;
  readonly business_key: string | null;
  readonly scene_changed: boolean;
  readonly revision: number;
  readonly caption: string;
  readonly data_sha256: string;
  readonly exif_stripped?: boolean;
}

export enum RiskTier {
  L0_READ = "L0_READ",
  L1_VOICE_CONSENT = "L1_VOICE_CONSENT",
  L2_CRYPTO_APPROVAL = "L2_CRYPTO_APPROVAL",
  L3_CRITICAL_ADMIN = "L3_CRITICAL_ADMIN",
}

export enum KillSwitchLevel {
  NORMAL = "normal",
  DEGRADED_AUDIO_ONLY = "degraded_audio_only",
  READ_ONLY_INBOUND = "read_only_inbound",
  GLOBAL_KILL = "global_kill",
}

export enum ToolPriority {
  URGENT = "urgent",
  NORMAL = "normal",
}

export enum VadProvisionalState {
  IDLE = "idle",
  PROVISIONAL_PAUSED = "provisional_paused",
  CONFIRMED_SPEECH = "confirmed_speech",
}

export enum DelegationFallbackLevel {
  NATIVE_DELEGATION = "level1_native_delegation",
  TRANSCRIPT_RECOVERY = "level2_transcript_recovery",
  SETTLED_UNCLASSIFIED = "level3_settled_unclassified",
}

export enum ConsentVerdict {
  CONFIRMED_CONSENT = "confirmed_consent",
  REJECTED_OR_COUNTEROFFER = "rejected_or_counteroffer",
  AMBIGUOUS_NEED_CLARIFICATION = "ambiguous_need_clarification",
}

export type ConsentCategory =
  | "unconditional_consent"
  | "conditional_counteroffer"
  | "hesitation_or_question"
  | "explicit_refusal"
  | "ambiguous";

export interface VoiceConsentResult {
  readonly verdict: ConsentVerdict;
  readonly reason: string;
  readonly quoted_utterance: string;
  readonly requires_echo_brief: boolean;
  readonly verified_without_tools: boolean;
  readonly consent_category?: ConsentCategory;
}

export interface EchoBrief {
  readonly brief_id: string;
  readonly verbatim_quotes: string[];
  readonly extracted_fields: Record<string, unknown>;
  readonly proposed_action: string;
  confirmed: boolean;
}

export interface PlaybackTruncationRecord {
  readonly item_id: string;
  readonly content_index: number;
  readonly server_sent_ms: number;
  readonly audio_end_ms: number;
  readonly full_text: string;
  readonly heard_text: string;
  readonly truncated_tail: string;
  readonly revision: number;
}

export interface CompactionTurn {
  readonly turn_id: string;
  readonly role: "system" | "user" | "assistant" | "tool";
  readonly text: string;
  readonly has_raw_audio: boolean;
  readonly audio_bytes: number;
  readonly reasoning_summary: string | null;
  readonly tool_call_id: string | null;
  readonly revision: number;
  readonly created_at: string;
}

export function createCompactionTurn(input: {
  turn_id: string;
  role: "system" | "user" | "assistant" | "tool";
  text: string;
  has_raw_audio?: boolean;
  audio_bytes?: number;
  reasoning_summary?: string | null;
  tool_call_id?: string | null;
  revision?: number;
  created_at?: string;
}): CompactionTurn {
  return Object.freeze({
    turn_id: input.turn_id,
    role: input.role,
    text: input.text,
    has_raw_audio: input.has_raw_audio ?? false,
    audio_bytes: input.audio_bytes ?? 0,
    reasoning_summary: input.reasoning_summary ?? null,
    tool_call_id: input.tool_call_id ?? null,
    revision: input.revision ?? 0,
    created_at: input.created_at ?? utcNowIso(),
  });
}

export interface DialogStateTracker {
  session_id: string;
  tenant_id: string;
  current_intent: string;
  entity_id: string | null;
  verified_slots: Record<string, unknown>;
  consent_records: string[];
  recording_consented: boolean;
  pci_recording_paused: boolean;
  revision: number;
  rotation_count: number;
  updated_at: string;
}

const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function safeCopySlots(source?: Record<string, unknown>): Record<string, unknown> {
  const target = Object.create(null) as Record<string, unknown>;
  if (source) {
    for (const [k, v] of Object.entries(source)) {
      if (FORBIDDEN_OBJECT_KEYS.has(k)) continue;
      Object.defineProperty(target, k, {
        value: v,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
  }
  return target;
}

export function createDialogStateTracker(input: {
  session_id: string;
  tenant_id?: string;
  current_intent?: string;
  entity_id?: string | null;
  verified_slots?: Record<string, unknown>;
  consent_records?: string[];
  recording_consented?: boolean;
  pci_recording_paused?: boolean;
  revision?: number;
  rotation_count?: number;
  updated_at?: string;
}): DialogStateTracker {
  return {
    session_id: input.session_id,
    tenant_id: input.tenant_id ?? "tenant_default",
    current_intent: input.current_intent ?? "general_support",
    entity_id: input.entity_id ?? null,
    verified_slots: safeCopySlots(input.verified_slots),
    consent_records: [...(input.consent_records ?? [])],
    recording_consented: input.recording_consented ?? false,
    pci_recording_paused: input.pci_recording_paused ?? false,
    revision: input.revision ?? 0,
    rotation_count: input.rotation_count ?? 0,
    updated_at: input.updated_at ?? utcNowIso(),
  };
}

export interface LatencyWaterfall {
  readonly turn_id: string;
  readonly engine_mode: string;
  readonly vad_endpointing_ms: number;
  readonly stt_ms: number;
  readonly rag_wiki_tool_ms: number;
  readonly llm_ttft_ms: number;
  readonly tts_ttfa_ms: number;
  readonly transport_jitter_ms: number;
  readonly e2e_turn_latency_ms: number;
  readonly target_e2e_ms: number;
  readonly within_800ms_sla: boolean;
  readonly within_sla: boolean;
  readonly breached_stages: readonly string[];
  readonly async_backend_ms: number;
}

export interface VoiceControlEvent {
  readonly seq: number;
  readonly session_id: string;
  readonly event_type: string;
  readonly timestamp: string;
  readonly revision: number;
  readonly payload: Record<string, unknown>;
}

export function createVoiceControlEvent(input: {
  seq: number;
  session_id: string;
  event_type: string;
  timestamp?: string;
  revision?: number;
  payload?: Record<string, unknown>;
}): VoiceControlEvent {
  return Object.freeze({
    seq: input.seq,
    session_id: input.session_id,
    event_type: input.event_type,
    timestamp: input.timestamp ?? utcNowIso(),
    revision: input.revision ?? 0,
    payload: { ...(input.payload ?? {}) },
  });
}

export interface PendingApprovalRequest {
  readonly ticket_id: string;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly requester_user_id?: string | null;
  readonly tool_call_id: string;
  readonly tool_name: string;
  readonly risk_tier: RiskTier;
  readonly args: Record<string, unknown>;
  readonly plan_hash: string;
  readonly action_digest: string;
  readonly expected_version: number;
  readonly policy_version: string;
  readonly hmac_challenge: string;
  readonly expires_at: string;
  readonly voice_prompt: string;
  status: "pending" | "in_flight" | "approved" | "rejected" | "expired" | "indeterminate";
}

export interface CallSessionSummary {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly direction: "inbound" | "outbound" | "webrtc";
  readonly engine_mode: string;
  readonly codec: AudioCodec;
  readonly sample_rate_hz: number;
  readonly replica_id: string;
  revision: number;
  status: "active" | "awaiting_approval" | "rotated" | "closed";
  readonly created_at: string;
  cost_usd_fraction: string;
  kill_switch_level: KillSwitchLevel;
}

export enum EvalStage {
  CRAWL = "crawl",
  WALK = "walk",
  RUN = "run",
}

export interface EvalCaseVerdict {
  readonly case_id: string;
  readonly stage: EvalStage;
  readonly passed: boolean;
  readonly transcript_score: number;
  readonly tool_trajectory_ok: boolean;
  readonly backend_final_state_ok: boolean;
  readonly latency_p90_ms: number;
  readonly false_barge_in_rate: number;
  readonly details: string;
  readonly audio_fidelity_ok?: boolean;
  readonly audio_truncated?: boolean;
  readonly asr_transcript_mismatch_tolerated?: boolean;
  readonly judge_mode?: string;
}
