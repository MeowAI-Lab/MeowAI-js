/**
 * Strict configuration with security, privacy, SLA, and zero-Docker local defaults for MeowVoice.
 */

import {
  isDevEnvironment,
  loadPrefixedBaseSettingsEnv,
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  parseEnvBool,
  parseEnvIntStrict,
  parseEnvStringList,
  Rational,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";

function firstNonEmptyEnv(...values: Array<string | undefined | null>): string | undefined {
  for (const v of values) {
    if (typeof v === "string" && v.trim().length > 0) {
      return v.trim();
    }
  }
  return undefined;
}

const DEFAULT_DEV_BEARER_HMAC_SECRET = "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
const DEFAULT_DEV_HITL_HMAC_SECRET = "meowvoice-dev-hitl-hmac-secret-32bytes!!";
const DEFAULT_DEV_MEOWONTOLOGY_JWT_SECRET =
  "meowontology-dev-only-hmac-secret-change-in-production-32b";
const DEFAULT_LOCAL_ALLOWED_HOSTS: readonly string[] = [
  "127.0.0.1",
  "localhost",
  "testserver",
  "meowvoice",
  "meowvoice.internal",
  "host.docker.internal",
  "::1",
];

function parseEnvFloatStrict(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  if (!trimmed || !/^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    throw new Error(`INVALID_ENV_FLOAT:${fieldName}=${raw}`);
  }
  const parsed = Number(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new Error(`INVALID_ENV_FLOAT:${fieldName}=${raw}`);
  }
  return parsed;
}

function parseEnvEnumStrict<T extends string>(
  raw: string,
  validValues: readonly T[],
  fieldName: string,
): T {
  const trimmed = raw.trim();
  if ((validValues as readonly string[]).includes(trimmed)) {
    return trimmed as T;
  }
  throw new Error(`INVALID_ENV_ENUM:${fieldName}=${raw}`);
}

function readEnvBool(env: NodeJS.ProcessEnv, key: string, defaultValue: boolean): boolean {
  const raw = env[key];
  return raw !== undefined ? parseEnvBool(raw, key) : defaultValue;
}

function readEnvInt(env: NodeJS.ProcessEnv, key: string, defaultValue: number): number {
  const raw = env[key];
  return raw !== undefined ? parseEnvIntStrict(raw, key) : defaultValue;
}

function readEnvFloat(env: NodeJS.ProcessEnv, key: string, defaultValue: number): number {
  const raw = env[key];
  return raw !== undefined ? parseEnvFloatStrict(raw, key) : defaultValue;
}

export enum RuntimeProfile {
  LOCAL_ZERO_DOCKER = "local_zero_docker",
  PRODUCTION = "production",
}

export enum EngineMode {
  S2S_NATIVE = "s2s_native",
  STREAMING_CASCADE = "streaming_cascade",
  DUAL_BRAIN_DELEGATION = "dual_brain_delegation",
  MULTIMODAL_LIVE_TEAM = "multimodal_live_team",
  OUTBOUND_HYBRID_FUNNEL = "outbound_hybrid_funnel",
}

export enum SttDeploymentMode {
  LOCAL_ONLY = "local_only",
  CLOUD_EXPLICIT = "cloud_explicit",
}

export enum ThinkingMode {
  ADAPTIVE_EFFORT = "adaptive_effort",
  DISABLED = "disabled",
}

export interface VoiceSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  replica_id?: string;
  profile?: RuntimeProfile;
  default_engine_mode?: EngineMode;
  zero_data_retention?: boolean;
  ai_voice_disclosure_enabled?: boolean;
  watermark_enabled?: boolean;
  stt_deployment_mode?: SttDeploymentMode;
  allow_silent_local_to_cloud_stt_fallback?: boolean;
  pii_media_ttl_seconds?: number;
  target_e2e_latency_ms?: number;
  enable_first_turn_heavy_prefetch?: boolean;
  allow_experimental_first_turn_prefetch_override?: boolean;
  enable_async_lightweight_wiki_prefetch?: boolean;
  enable_speculative_cache_prewarm?: boolean;
  thinking_mode?: ThinkingMode;
  thinking_disabled_eval_verified?: boolean;
  enable_fast_mode?: boolean;
  voice_max_output_tokens?: number;
  turn_time_limit_ms?: number;
  sla_window_size?: number;
  enable_sla_auto_shedding?: boolean;
  require_s2s_parallel_audit?: boolean;
  tool_filler_delay_ms?: number;
  llm_max_retries?: number;
  vad_mode?: "semantic_vad" | "server_vad";
  semantic_vad_eagerness?: "low" | "auto" | "high";
  vad_silence_endpoint_ms?: number;
  vad_incomplete_turn_hold_ms?: number;
  barge_in_sla_ms?: number;
  vad_onset_padding_seconds?: number;
  provisional_vad_confirm_ms?: number;
  barge_in_fade_out_ms?: number;
  carrier_mark_interval_ms?: number;
  unclassified_silence_settle_ms?: number;
  retain_raw_audio_turns?: number;
  compaction_retention_ratio?: number;
  voice_context_window_tokens?: number;
  compaction_trigger_token_ratio?: number;
  retained_audio_max_bytes?: number;
  retained_audio_max_seconds?: number;
  session_rotation_minutes?: number;
  video_target_fps?: number;
  video_phash_dedup_threshold?: number;
  video_scene_change_threshold?: number;
  video_enable_auto_scene_change?: boolean;
  video_sliding_window_frames?: number;
  video_max_frame_bytes?: number;
  video_max_frames_per_session?: number;
  webrtc_stun_urls?: readonly string[];
  webrtc_turn_urls?: readonly string[];
  webrtc_turn_username?: string;
  webrtc_turn_credential?: string;
  cross_modal_align_window_ms?: number;
  avatar_max_packet_loss_pct?: number;
  avatar_max_jitter_ms?: number;
  media_worker_max_inflight_packets?: number;
  media_worker_max_inflight_bytes?: number;
  media_worker_rss_restart_mb?: number;
  media_worker_use_worker_thread?: boolean;
  media_worker_job_timeout_ms?: number;
  reconnect_max_attempts?: number;
  reconnect_max_session_reconnects?: number;
  reconnect_base_delay_s?: number;
  reconnect_max_delay_s?: number;
  reconnect_stable_reset_ms?: number;
  ws_preauth_max_payload_bytes?: number;
  ws_max_pending_per_ip?: number;
  ws_reauth_interval_seconds?: number;
  ws_hard_session_max_seconds?: number;
  allowed_hosts?: readonly string[];
  bearer_hmac_secret?: string;
  auth_bearer_token?: string;
  admin_bearer_token?: string;
  hitl_hmac_secret?: string;
  twilio_auth_token?: string;
  plivo_auth_token?: string;
  telnyx_public_key_hex?: string;
  webhook_replay_window_seconds?: number;
  session_budget_usd?: string;
  redis_url?: string | null;
  database_url?: string | null;
  meowwiki_url?: string;
  meowrag_url?: string;
  meowgate_url?: string;
  meowflow_url?: string;
  meowharness_url?: string;
  meowconsole_url?: string;
  meowontology_url?: string;
  meowontologyUrl?: string;
  meowontology_jwt_secret?: string;
  meowontologyJwtSecret?: string;
}

export class VoiceSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly replica_id: string;
  public readonly profile: RuntimeProfile;
  public readonly default_engine_mode: EngineMode;

  public readonly zero_data_retention: boolean;
  public readonly ai_voice_disclosure_enabled: boolean;
  public readonly watermark_enabled: boolean;
  public readonly stt_deployment_mode: SttDeploymentMode;
  public readonly allow_silent_local_to_cloud_stt_fallback: boolean;
  public readonly pii_media_ttl_seconds: number;

  public readonly target_e2e_latency_ms: number;
  public readonly enable_first_turn_heavy_prefetch: boolean;
  public readonly allow_experimental_first_turn_prefetch_override: boolean;
  public readonly enable_async_lightweight_wiki_prefetch: boolean;
  public readonly enable_speculative_cache_prewarm: boolean;
  public readonly thinking_mode: ThinkingMode;
  public readonly thinking_disabled_eval_verified: boolean;
  public readonly enable_fast_mode: boolean;
  public readonly voice_max_output_tokens: number;
  public readonly turn_time_limit_ms: number;
  public readonly sla_window_size: number;
  public readonly enable_sla_auto_shedding: boolean;
  public readonly require_s2s_parallel_audit: boolean;
  public readonly tool_filler_delay_ms: number;
  public readonly llm_max_retries: number;

  public readonly vad_mode: "semantic_vad" | "server_vad";
  public readonly semantic_vad_eagerness: "low" | "auto" | "high";
  public readonly vad_silence_endpoint_ms: number;
  public readonly vad_incomplete_turn_hold_ms: number;
  public readonly barge_in_sla_ms: number;
  public readonly vad_onset_padding_seconds: number;
  public readonly provisional_vad_confirm_ms: number;
  public readonly barge_in_fade_out_ms: number;
  public readonly carrier_mark_interval_ms: number;
  public readonly unclassified_silence_settle_ms: number;

  public readonly retain_raw_audio_turns: number;
  public readonly compaction_retention_ratio: number;
  public readonly voice_context_window_tokens: number;
  public readonly compaction_trigger_token_ratio: number;
  public readonly retained_audio_max_bytes: number;
  public readonly retained_audio_max_seconds: number;
  public readonly session_rotation_minutes: number;

  public readonly video_target_fps: number;
  public readonly video_phash_dedup_threshold: number;
  public readonly video_scene_change_threshold: number;
  public readonly video_enable_auto_scene_change: boolean;
  public readonly video_sliding_window_frames: number;
  public readonly video_max_frame_bytes: number;
  public readonly video_max_frames_per_session: number;
  public readonly webrtc_stun_urls: string[];
  public readonly webrtc_turn_urls: string[];
  public readonly webrtc_turn_username: string;
  public readonly webrtc_turn_credential: string;
  public readonly cross_modal_align_window_ms: number;
  public readonly avatar_max_packet_loss_pct: number;
  public readonly avatar_max_jitter_ms: number;

  public readonly media_worker_max_inflight_packets: number;
  public readonly media_worker_max_inflight_bytes: number;
  public readonly media_worker_rss_restart_mb: number;
  public readonly media_worker_use_worker_thread: boolean;
  public readonly media_worker_job_timeout_ms: number;

  public readonly reconnect_max_attempts: number;
  public readonly reconnect_max_session_reconnects: number;
  public readonly reconnect_base_delay_s: number;
  public readonly reconnect_max_delay_s: number;
  public readonly reconnect_stable_reset_ms: number;

  public readonly ws_preauth_max_payload_bytes: number;
  public readonly ws_max_pending_per_ip: number;
  public readonly ws_reauth_interval_seconds: number;
  public readonly ws_hard_session_max_seconds: number;
  public readonly allowed_hosts: string[];
  public readonly auth_bearer_token: string;
  public readonly admin_bearer_token: string;
  public readonly hitl_hmac_secret: string;
  public readonly twilio_auth_token: string;
  public readonly plivo_auth_token: string;
  public readonly telnyx_public_key_hex: string;
  public readonly webhook_replay_window_seconds: number;

  public readonly session_budget_usd: string;
  public readonly redis_url: string | null;
  public readonly database_url: string | null;

  public readonly meowwiki_url: string;
  public readonly meowrag_url: string;
  public readonly meowgate_url: string;
  public readonly meowflow_url: string;
  public readonly meowharness_url: string;
  public readonly meowconsole_url: string;
  public readonly meowontology_url: string;
  public readonly meowontology_jwt_secret: string;

  public constructor(init: VoiceSettingsInput = {}) {
    const env = process.env;
    const baseEnv = loadPrefixedBaseSettingsEnv("MEOWVOICE_", env, { fallbackToMeow: true });

    const validProfiles = Object.values(RuntimeProfile);
    const profile: RuntimeProfile =
      init.profile !== undefined
        ? parseEnvEnumStrict(String(init.profile), validProfiles, "profile")
        : env["MEOWVOICE_PROFILE"] !== undefined
          ? parseEnvEnumStrict(env["MEOWVOICE_PROFILE"], validProfiles, "MEOWVOICE_PROFILE")
          : RuntimeProfile.LOCAL_ZERO_DOCKER;

    const validEngineModes = Object.values(EngineMode);
    const defaultEngineMode: EngineMode =
      init.default_engine_mode !== undefined
        ? parseEnvEnumStrict(
            String(init.default_engine_mode),
            validEngineModes,
            "default_engine_mode",
          )
        : env["MEOWVOICE_DEFAULT_ENGINE_MODE"] !== undefined
          ? parseEnvEnumStrict(
              env["MEOWVOICE_DEFAULT_ENGINE_MODE"],
              validEngineModes,
              "MEOWVOICE_DEFAULT_ENGINE_MODE",
            )
          : EngineMode.DUAL_BRAIN_DELEGATION;

    const validSttModes = Object.values(SttDeploymentMode);
    const sttDeploymentMode: SttDeploymentMode =
      init.stt_deployment_mode !== undefined
        ? parseEnvEnumStrict(
            String(init.stt_deployment_mode),
            validSttModes,
            "stt_deployment_mode",
          )
        : env["MEOWVOICE_STT_DEPLOYMENT_MODE"] !== undefined
          ? parseEnvEnumStrict(
              env["MEOWVOICE_STT_DEPLOYMENT_MODE"],
              validSttModes,
              "MEOWVOICE_STT_DEPLOYMENT_MODE",
            )
          : SttDeploymentMode.LOCAL_ONLY;

    const port =
      init.port !== undefined
        ? init.port
        : env["MEOWVOICE_PORT"] !== undefined
          ? parseEnvIntStrict(env["MEOWVOICE_PORT"], "MEOWVOICE_PORT")
          : 8030;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`INVALID_ENV_PORT:MEOWVOICE_PORT=${String(port)}`);
    }

    const strictEnv = resolveStrictEnvironment("MEOWVOICE", env, {
      explicitEnvironment: init.environment ?? null,
      fallbackToMeow: true,
    });
    const effectiveEnv =
      profile === RuntimeProfile.PRODUCTION && isDevEnvironment(strictEnv)
        ? "production"
        : strictEnv;
    const telemetryPrivacy =
      init.telemetry_privacy_mode ?? baseEnv.telemetry_privacy_mode ?? "metadata_only";
    const llmMaxRetries =
      init.llm_max_retries ?? readEnvInt(env, "MEOWVOICE_LLM_MAX_RETRIES", 0);

    if (telemetryPrivacy !== "metadata_only") {
      throw new Error(
        "PRIVACY REDLINE: telemetry_privacy_mode must remain 'metadata_only' (no raw audio in spans)",
      );
    }
    if (llmMaxRetries !== 0) {
      throw new Error("llm_max_retries MUST be 0 in realtime voice to prevent billing storms");
    }

    const isDev = isDevEnvironment(effectiveEnv);
    const hitlSecret =
      firstNonEmptyEnv(init.hitl_hmac_secret, env["MEOWVOICE_HITL_HMAC_SECRET"]) ??
      (isDev ? DEFAULT_DEV_HITL_HMAC_SECRET : "");
    const bearerHmacSecret =
      firstNonEmptyEnv(
        init.bearer_hmac_secret,
        init.hmac_secret,
        env["MEOWVOICE_BEARER_HMAC_SECRET"],
        env["MEOWVOICE_HMAC_SECRET"],
        env["MEOW_HMAC_SECRET"],
      ) ?? (isDev ? DEFAULT_DEV_BEARER_HMAC_SECRET : "");

    super({
      ...baseEnv,
      service_name: init.service_name ?? baseEnv.service_name ?? "meowvoice",
      environment: effectiveEnv,
      telemetry_privacy_mode: telemetryPrivacy,
      inner_llm_max_retries: init.inner_llm_max_retries ?? baseEnv.inner_llm_max_retries ?? 0,
      cors_allowed_origins: init.cors_allowed_origins ?? baseEnv.cors_allowed_origins,
      cors_allow_credentials: init.cors_allow_credentials ?? baseEnv.cors_allow_credentials,
      hmac_secret: bearerHmacSecret,
      zdr_enforced: init.zdr_enforced ?? baseEnv.zdr_enforced ?? true,
      inference_geo: init.inference_geo ?? baseEnv.inference_geo ?? "cn-shanghai",
    });

    this.host = init.host ?? env["MEOWVOICE_HOST"] ?? "127.0.0.1";
    this.port = port;
    this.replica_id = init.replica_id ?? env["MEOWVOICE_REPLICA_ID"] ?? "meowvoice-local-1";
    this.profile = profile;
    this.default_engine_mode = defaultEngineMode;

    this.zero_data_retention =
      init.zero_data_retention ?? readEnvBool(env, "MEOWVOICE_ZERO_DATA_RETENTION", true);
    this.ai_voice_disclosure_enabled =
      init.ai_voice_disclosure_enabled ??
      readEnvBool(env, "MEOWVOICE_AI_VOICE_DISCLOSURE_ENABLED", true);
    this.watermark_enabled =
      init.watermark_enabled ?? readEnvBool(env, "MEOWVOICE_WATERMARK_ENABLED", true);
    this.stt_deployment_mode = sttDeploymentMode;
    this.allow_silent_local_to_cloud_stt_fallback =
      init.allow_silent_local_to_cloud_stt_fallback ??
      readEnvBool(env, "MEOWVOICE_ALLOW_SILENT_LOCAL_TO_CLOUD_STT_FALLBACK", false);

    if (this.allow_silent_local_to_cloud_stt_fallback) {
      throw new Error(
        "PRIVACY REDLINE: Silent local->cloud STT fallback is permanently forbidden",
      );
    }
    this.pii_media_ttl_seconds =
      init.pii_media_ttl_seconds ?? readEnvInt(env, "MEOWVOICE_PII_MEDIA_TTL_SECONDS", 900);
    if (this.pii_media_ttl_seconds < 60) {
      throw new Error("pii_media_ttl_seconds must be >= 60 s");
    }

    this.target_e2e_latency_ms =
      init.target_e2e_latency_ms ?? readEnvInt(env, "MEOWVOICE_TARGET_E2E_LATENCY_MS", 800);
    this.enable_first_turn_heavy_prefetch =
      init.enable_first_turn_heavy_prefetch ??
      readEnvBool(env, "MEOWVOICE_ENABLE_FIRST_TURN_HEAVY_PREFETCH", false);
    this.allow_experimental_first_turn_prefetch_override =
      init.allow_experimental_first_turn_prefetch_override ??
      readEnvBool(env, "MEOWVOICE_ALLOW_EXPERIMENTAL_FIRST_TURN_PREFETCH_OVERRIDE", false);
    if (
      this.enable_first_turn_heavy_prefetch &&
      !this.allow_experimental_first_turn_prefetch_override
    ) {
      throw new Error(
        "SLA REDLINE: enable_first_turn_heavy_prefetch is forbidden in realtime voice " +
          "(causes p90 TTFT degradation); set allow_experimental_first_turn_prefetch_override=true " +
          "only for controlled A/B experiments",
      );
    }

    const validThinkingModes = Object.values(ThinkingMode);
    this.thinking_mode =
      init.thinking_mode !== undefined
        ? parseEnvEnumStrict(String(init.thinking_mode), validThinkingModes, "thinking_mode")
        : env["MEOWVOICE_THINKING_MODE"] !== undefined
          ? parseEnvEnumStrict(
              env["MEOWVOICE_THINKING_MODE"],
              validThinkingModes,
              "MEOWVOICE_THINKING_MODE",
            )
          : ThinkingMode.ADAPTIVE_EFFORT;
    this.thinking_disabled_eval_verified =
      init.thinking_disabled_eval_verified ??
      readEnvBool(env, "MEOWVOICE_THINKING_DISABLED_EVAL_VERIFIED", false);
    if (
      this.thinking_mode === ThinkingMode.DISABLED &&
      !this.thinking_disabled_eval_verified
    ) {
      throw new Error(
        "SLA REDLINE: thinking_mode='disabled' is forbidden without passing eval verification " +
          "(-24pp accuracy collapse); keep adaptive_effort + enable_fast_mode=true or set " +
          "thinking_disabled_eval_verified=true after eval gate sign-off",
      );
    }

    this.enable_fast_mode =
      init.enable_fast_mode ?? readEnvBool(env, "MEOWVOICE_ENABLE_FAST_MODE", true);
    this.voice_max_output_tokens =
      init.voice_max_output_tokens ??
      readEnvInt(env, "MEOWVOICE_VOICE_MAX_OUTPUT_TOKENS", 256);
    if (this.voice_max_output_tokens < 32) {
      throw new Error("voice_max_output_tokens must be >= 32");
    }
    this.turn_time_limit_ms =
      init.turn_time_limit_ms ?? readEnvInt(env, "MEOWVOICE_TURN_TIME_LIMIT_MS", 4000);
    if (this.turn_time_limit_ms < 200) {
      throw new Error("turn_time_limit_ms must be >= 200 ms");
    }
    this.sla_window_size =
      init.sla_window_size ?? readEnvInt(env, "MEOWVOICE_SLA_WINDOW_SIZE", 500);
    if (this.sla_window_size < 1) {
      throw new Error("sla_window_size must be >= 1");
    }
    this.enable_sla_auto_shedding =
      init.enable_sla_auto_shedding ??
      readEnvBool(env, "MEOWVOICE_ENABLE_SLA_AUTO_SHEDDING", true);
    this.require_s2s_parallel_audit =
      init.require_s2s_parallel_audit ??
      readEnvBool(env, "MEOWVOICE_REQUIRE_S2S_PARALLEL_AUDIT", true);

    this.enable_async_lightweight_wiki_prefetch =
      init.enable_async_lightweight_wiki_prefetch ??
      readEnvBool(env, "MEOWVOICE_ENABLE_ASYNC_LIGHTWEIGHT_WIKI_PREFETCH", true);
    this.enable_speculative_cache_prewarm =
      init.enable_speculative_cache_prewarm ??
      readEnvBool(env, "MEOWVOICE_ENABLE_SPECULATIVE_CACHE_PREWARM", true);
    this.tool_filler_delay_ms =
      init.tool_filler_delay_ms ?? readEnvInt(env, "MEOWVOICE_TOOL_FILLER_DELAY_MS", 1200);
    this.llm_max_retries = llmMaxRetries;

    this.vad_mode =
      init.vad_mode !== undefined
        ? parseEnvEnumStrict(String(init.vad_mode), ["semantic_vad", "server_vad"] as const, "vad_mode")
        : env["MEOWVOICE_VAD_MODE"] !== undefined
          ? parseEnvEnumStrict(
              env["MEOWVOICE_VAD_MODE"],
              ["semantic_vad", "server_vad"] as const,
              "MEOWVOICE_VAD_MODE",
            )
          : "semantic_vad";
    this.semantic_vad_eagerness =
      init.semantic_vad_eagerness !== undefined
        ? parseEnvEnumStrict(
            String(init.semantic_vad_eagerness),
            ["low", "auto", "high"] as const,
            "semantic_vad_eagerness",
          )
        : env["MEOWVOICE_SEMANTIC_VAD_EAGERNESS"] !== undefined
          ? parseEnvEnumStrict(
              env["MEOWVOICE_SEMANTIC_VAD_EAGERNESS"],
              ["low", "auto", "high"] as const,
              "MEOWVOICE_SEMANTIC_VAD_EAGERNESS",
            )
          : "auto";
    this.vad_silence_endpoint_ms =
      init.vad_silence_endpoint_ms ??
      readEnvInt(env, "MEOWVOICE_VAD_SILENCE_ENDPOINT_MS", 260);
    if (this.vad_silence_endpoint_ms < 50) {
      throw new Error("vad_silence_endpoint_ms must be >= 50 ms");
    }
    this.vad_incomplete_turn_hold_ms =
      init.vad_incomplete_turn_hold_ms ??
      readEnvInt(env, "MEOWVOICE_VAD_INCOMPLETE_TURN_HOLD_MS", 650);
    if (this.vad_incomplete_turn_hold_ms < 200) {
      throw new Error("vad_incomplete_turn_hold_ms must be >= 200 ms");
    }
    this.barge_in_sla_ms =
      init.barge_in_sla_ms ?? readEnvInt(env, "MEOWVOICE_BARGE_IN_SLA_MS", 200);
    if (this.barge_in_sla_ms < 50) {
      throw new Error("barge_in_sla_ms must be >= 50 ms");
    }

    this.vad_onset_padding_seconds =
      init.vad_onset_padding_seconds ??
      readEnvFloat(env, "MEOWVOICE_VAD_ONSET_PADDING_SECONDS", 0.25);
    this.provisional_vad_confirm_ms =
      init.provisional_vad_confirm_ms ??
      readEnvInt(env, "MEOWVOICE_PROVISIONAL_VAD_CONFIRM_MS", 320);
    this.barge_in_fade_out_ms =
      init.barge_in_fade_out_ms ?? readEnvInt(env, "MEOWVOICE_BARGE_IN_FADE_OUT_MS", 30);
    this.carrier_mark_interval_ms =
      init.carrier_mark_interval_ms ?? readEnvInt(env, "MEOWVOICE_CARRIER_MARK_INTERVAL_MS", 160);
    this.unclassified_silence_settle_ms =
      init.unclassified_silence_settle_ms ??
      readEnvInt(env, "MEOWVOICE_UNCLASSIFIED_SILENCE_SETTLE_MS", 1800);

    this.retain_raw_audio_turns =
      init.retain_raw_audio_turns ?? readEnvInt(env, "MEOWVOICE_RETAIN_RAW_AUDIO_TURNS", 2);
    this.compaction_retention_ratio =
      init.compaction_retention_ratio ??
      readEnvFloat(env, "MEOWVOICE_COMPACTION_RETENTION_RATIO", 0.7);
    this.voice_context_window_tokens =
      init.voice_context_window_tokens ??
      readEnvInt(env, "MEOWVOICE_VOICE_CONTEXT_WINDOW_TOKENS", 32000);
    if (this.voice_context_window_tokens < 1024) {
      throw new Error("voice_context_window_tokens must be >= 1024");
    }
    this.compaction_trigger_token_ratio =
      init.compaction_trigger_token_ratio ??
      readEnvFloat(env, "MEOWVOICE_COMPACTION_TRIGGER_TOKEN_RATIO", 0.75);
    if (this.compaction_trigger_token_ratio < 0.3 || this.compaction_trigger_token_ratio > 0.95) {
      throw new Error("compaction_trigger_token_ratio must stay within [0.3, 0.95]");
    }
    this.retained_audio_max_bytes =
      init.retained_audio_max_bytes ??
      readEnvInt(env, "MEOWVOICE_RETAINED_AUDIO_MAX_BYTES", 64 * 1024 * 1024);
    this.retained_audio_max_seconds =
      init.retained_audio_max_seconds ??
      readEnvInt(env, "MEOWVOICE_RETAINED_AUDIO_MAX_SECONDS", 180);
    this.session_rotation_minutes =
      init.session_rotation_minutes ?? readEnvInt(env, "MEOWVOICE_SESSION_ROTATION_MINUTES", 30);

    this.video_target_fps =
      init.video_target_fps ?? readEnvFloat(env, "MEOWVOICE_VIDEO_TARGET_FPS", 1.0);
    if (this.video_target_fps < 0.25 || this.video_target_fps > 2.0) {
      throw new Error(
        "video_target_fps must stay within [0.25, 2.0] FPS to prevent ViT compute explosion",
      );
    }
    this.video_phash_dedup_threshold =
      init.video_phash_dedup_threshold ??
      readEnvFloat(env, "MEOWVOICE_VIDEO_PHASH_DEDUP_THRESHOLD", 0.98);
    this.video_scene_change_threshold =
      init.video_scene_change_threshold ??
      readEnvFloat(env, "MEOWVOICE_VIDEO_SCENE_CHANGE_THRESHOLD", 0.7);
    if (this.video_scene_change_threshold < 0.1 || this.video_scene_change_threshold > 0.95) {
      throw new Error("video_scene_change_threshold must stay within [0.1, 0.95]");
    }
    this.video_enable_auto_scene_change =
      init.video_enable_auto_scene_change ??
      readEnvBool(env, "MEOWVOICE_VIDEO_ENABLE_AUTO_SCENE_CHANGE", true);
    this.video_sliding_window_frames =
      init.video_sliding_window_frames ??
      readEnvInt(env, "MEOWVOICE_VIDEO_SLIDING_WINDOW_FRAMES", 2);
    this.video_max_frame_bytes =
      init.video_max_frame_bytes ??
      readEnvInt(env, "MEOWVOICE_VIDEO_MAX_FRAME_BYTES", 512 * 1024);
    this.video_max_frames_per_session =
      init.video_max_frames_per_session ??
      readEnvInt(env, "MEOWVOICE_VIDEO_MAX_FRAMES_PER_SESSION", 300);

    const rawStunEnv = env["MEOWVOICE_WEBRTC_STUN_URLS"];
    this.webrtc_stun_urls =
      init.webrtc_stun_urls !== undefined
        ? [...init.webrtc_stun_urls]
        : rawStunEnv !== undefined
          ? parseEnvStringList(rawStunEnv)
          : ["stun:stun.l.google.com:19302"];
    const rawTurnEnv = env["MEOWVOICE_WEBRTC_TURN_URLS"];
    this.webrtc_turn_urls =
      init.webrtc_turn_urls !== undefined
        ? [...init.webrtc_turn_urls]
        : rawTurnEnv !== undefined
          ? parseEnvStringList(rawTurnEnv)
          : [];
    this.webrtc_turn_username =
      init.webrtc_turn_username ?? env["MEOWVOICE_WEBRTC_TURN_USERNAME"] ?? "";
    this.webrtc_turn_credential =
      init.webrtc_turn_credential ?? env["MEOWVOICE_WEBRTC_TURN_CREDENTIAL"] ?? "";

    this.cross_modal_align_window_ms =
      init.cross_modal_align_window_ms ??
      readEnvInt(env, "MEOWVOICE_CROSS_MODAL_ALIGN_WINDOW_MS", 3000);
    if (this.cross_modal_align_window_ms < 100) {
      throw new Error("cross_modal_align_window_ms must be >= 100 ms");
    }
    this.avatar_max_packet_loss_pct =
      init.avatar_max_packet_loss_pct ??
      readEnvFloat(env, "MEOWVOICE_AVATAR_MAX_PACKET_LOSS_PCT", 5.0);
    if (this.avatar_max_packet_loss_pct <= 0) {
      throw new Error("avatar_max_packet_loss_pct must be > 0");
    }
    this.avatar_max_jitter_ms =
      init.avatar_max_jitter_ms ?? readEnvFloat(env, "MEOWVOICE_AVATAR_MAX_JITTER_MS", 80.0);
    if (this.avatar_max_jitter_ms <= 0) {
      throw new Error("avatar_max_jitter_ms must be > 0");
    }

    this.media_worker_max_inflight_packets =
      init.media_worker_max_inflight_packets ??
      readEnvInt(env, "MEOWVOICE_MEDIA_WORKER_MAX_INFLIGHT_PACKETS", 64);
    this.media_worker_max_inflight_bytes =
      init.media_worker_max_inflight_bytes ??
      readEnvInt(env, "MEOWVOICE_MEDIA_WORKER_MAX_INFLIGHT_BYTES", 2 * 1024 * 1024);
    this.media_worker_rss_restart_mb =
      init.media_worker_rss_restart_mb ??
      readEnvInt(env, "MEOWVOICE_MEDIA_WORKER_RSS_RESTART_MB", 400);
    this.media_worker_use_worker_thread =
      init.media_worker_use_worker_thread ??
      readEnvBool(
        env,
        "MEOWVOICE_MEDIA_WORKER_USE_WORKER_THREAD",
        profile === RuntimeProfile.PRODUCTION,
      );
    this.media_worker_job_timeout_ms = Math.max(
      100,
      init.media_worker_job_timeout_ms ??
        readEnvInt(env, "MEOWVOICE_MEDIA_WORKER_JOB_TIMEOUT_MS", 10_000),
    );

    this.reconnect_max_attempts =
      init.reconnect_max_attempts ?? readEnvInt(env, "MEOWVOICE_RECONNECT_MAX_ATTEMPTS", 3);
    this.reconnect_max_session_reconnects =
      init.reconnect_max_session_reconnects ??
      readEnvInt(env, "MEOWVOICE_RECONNECT_MAX_SESSION_RECONNECTS", 50);
    this.reconnect_base_delay_s =
      init.reconnect_base_delay_s ?? readEnvFloat(env, "MEOWVOICE_RECONNECT_BASE_DELAY_S", 0.5);
    this.reconnect_max_delay_s =
      init.reconnect_max_delay_s ?? readEnvFloat(env, "MEOWVOICE_RECONNECT_MAX_DELAY_S", 30.0);
    this.reconnect_stable_reset_ms =
      init.reconnect_stable_reset_ms ??
      readEnvInt(env, "MEOWVOICE_RECONNECT_STABLE_RESET_MS", 30_000);

    this.ws_preauth_max_payload_bytes =
      init.ws_preauth_max_payload_bytes ??
      readEnvInt(env, "MEOWVOICE_WS_PREAUTH_MAX_PAYLOAD_BYTES", 128 * 1024);
    this.ws_max_pending_per_ip =
      init.ws_max_pending_per_ip ?? readEnvInt(env, "MEOWVOICE_WS_MAX_PENDING_PER_IP", 8);
    this.ws_reauth_interval_seconds =
      init.ws_reauth_interval_seconds ??
      readEnvInt(env, "MEOWVOICE_WS_REAUTH_INTERVAL_SECONDS", 60);
    this.ws_hard_session_max_seconds =
      init.ws_hard_session_max_seconds ??
      readEnvInt(env, "MEOWVOICE_WS_HARD_SESSION_MAX_SECONDS", 3600);

    const rawAllowedHostsEnv = env["MEOWVOICE_ALLOWED_HOSTS"] ?? env["MEOW_ALLOWED_HOSTS"];
    this.allowed_hosts =
      init.allowed_hosts !== undefined
        ? [...init.allowed_hosts]
        : rawAllowedHostsEnv !== undefined
          ? parseEnvStringList(rawAllowedHostsEnv)
          : [...DEFAULT_LOCAL_ALLOWED_HOSTS];

    this.auth_bearer_token =
      init.auth_bearer_token ??
      env["MEOWVOICE_AUTH_BEARER_TOKEN"] ??
      env["MEOWVOICE_BEARER_TOKEN"] ??
      "meowvoice-dev-token";
    this.admin_bearer_token =
      init.admin_bearer_token ??
      env["MEOWVOICE_ADMIN_BEARER_TOKEN"] ??
      "meowvoice-dev-admin-token";
    this.hitl_hmac_secret = hitlSecret;
    this.twilio_auth_token =
      init.twilio_auth_token ??
      env["MEOWVOICE_TWILIO_AUTH_TOKEN"] ??
      "twilio-dev-auth-token";
    this.plivo_auth_token =
      init.plivo_auth_token ??
      env["MEOWVOICE_PLIVO_AUTH_TOKEN"] ??
      "plivo-dev-auth-token";
    this.telnyx_public_key_hex =
      init.telnyx_public_key_hex ?? env["MEOWVOICE_TELNYX_PUBLIC_KEY_HEX"] ?? "";
    this.webhook_replay_window_seconds =
      init.webhook_replay_window_seconds ??
      readEnvInt(env, "MEOWVOICE_WEBHOOK_REPLAY_WINDOW_SECONDS", 300);

    this.session_budget_usd =
      init.session_budget_usd ?? env["MEOWVOICE_SESSION_BUDGET_USD"] ?? "1.50";
    const parsedBudget = Rational.fromString(this.session_budget_usd);
    if (!parsedBudget.gt(Rational.ZERO)) {
      throw new Error("session_budget_usd must be positive");
    }

    validateProductionSecret(this.hmac_secret, {
      fieldName: "MEOWVOICE_BEARER_HMAC_SECRET",
      environment: effectiveEnv,
      minLength: 32,
    });
    validateProductionSecret(this.hitl_hmac_secret, {
      fieldName: "hitl_hmac_secret",
      environment: effectiveEnv,
      minLength: 32,
    });
    if (!isDev && this.hmac_secret === this.hitl_hmac_secret) {
      throw new Error(
        "SECURITY REDLINE: MEOWVOICE_BEARER_HMAC_SECRET and MEOWVOICE_HITL_HMAC_SECRET must be distinct in production",
      );
    }
    validateProductionSecret(this.auth_bearer_token, {
      fieldName: "auth_bearer_token",
      environment: effectiveEnv,
      minLength: 24,
    });
    validateProductionSecret(this.admin_bearer_token, {
      fieldName: "admin_bearer_token",
      environment: effectiveEnv,
      minLength: 24,
    });
    if (!isDev && this.auth_bearer_token === this.admin_bearer_token) {
      throw new Error(
        "SECURITY REDLINE: auth_bearer_token and admin_bearer_token must be distinct in production",
      );
    }
    validateProductionSecret(this.twilio_auth_token, {
      fieldName: "twilio_auth_token",
      environment: effectiveEnv,
      minLength: 16,
    });
    validateProductionSecret(this.plivo_auth_token, {
      fieldName: "plivo_auth_token",
      environment: effectiveEnv,
      minLength: 16,
    });

    const rawRedisUrl = env["MEOWVOICE_REDIS_URL"] ?? env["REDIS_URL"];
    this.redis_url =
      init.redis_url !== undefined
        ? init.redis_url
        : rawRedisUrl && rawRedisUrl.trim()
          ? rawRedisUrl.trim()
          : null;
    const rawDatabaseUrl = env["MEOWVOICE_DATABASE_URL"] ?? env["DATABASE_URL"];
    this.database_url =
      init.database_url !== undefined
        ? init.database_url
        : rawDatabaseUrl && rawDatabaseUrl.trim()
          ? rawDatabaseUrl.trim()
          : null;

    this.meowwiki_url =
      init.meowwiki_url ??
      env["MEOWVOICE_MEOWWIKI_URL"] ??
      env["MEOWWIKI_URL"] ??
      "http://127.0.0.1:8020";
    this.meowrag_url =
      init.meowrag_url ??
      env["MEOWVOICE_MEOWRAG_URL"] ??
      env["MEOWRAG_URL"] ??
      "http://127.0.0.1:8000";
    this.meowgate_url =
      init.meowgate_url ??
      env["MEOWVOICE_MEOWGATE_URL"] ??
      env["MEOWGATE_URL"] ??
      "http://127.0.0.1:8095";
    this.meowflow_url =
      init.meowflow_url ??
      env["MEOWVOICE_MEOWFLOW_URL"] ??
      env["MEOWFLOW_URL"] ??
      "http://127.0.0.1:8010";
    this.meowharness_url =
      init.meowharness_url ??
      env["MEOWVOICE_MEOWHARNESS_URL"] ??
      env["MEOWHARNESS_URL"] ??
      "http://127.0.0.1:8090";
    this.meowconsole_url =
      init.meowconsole_url ??
      env["MEOWVOICE_MEOWCONSOLE_URL"] ??
      env["MEOWCONSOLE_URL"] ??
      "http://127.0.0.1:3000";
    this.meowontology_url =
      firstNonEmptyEnv(
        init.meowontology_url,
        init.meowontologyUrl,
        env["MEOWVOICE_MEOWONTOLOGY_URL"],
        env["MEOWONTOLOGY_URL"],
      ) ?? "http://127.0.0.1:8040";
    this.meowontology_jwt_secret =
      firstNonEmptyEnv(
        init.meowontology_jwt_secret,
        init.meowontologyJwtSecret,
        env["MEOWVOICE_MEOWONTOLOGY_JWT_SECRET"],
        env["MEOWONTOLOGY_JWT_SECRET"],
      ) ?? (isDev ? DEFAULT_DEV_MEOWONTOLOGY_JWT_SECRET : "");
  }

  public get meowontologyUrl(): string {
    return this.meowontology_url;
  }

  public get meowontologyJwtSecret(): string {
    return this.meowontology_jwt_secret;
  }

  public get session_budget_fraction(): Rational {
    return Rational.fromString(this.session_budget_usd);
  }

  /** Assemble WebRTC ICE server entries (STUN + optional TURN credentials). */
  public buildWebRtcIceServers(): Array<Record<string, string>> {
    const servers: Array<Record<string, string>> = [];
    for (const stunUrl of this.webrtc_stun_urls) {
      const cleaned = stunUrl.trim();
      if (cleaned) {
        servers.push({ urls: cleaned });
      }
    }
    for (const turnUrl of this.webrtc_turn_urls) {
      const cleaned = turnUrl.trim();
      if (!cleaned) continue;
      const entry: Record<string, string> = { urls: cleaned };
      if (this.webrtc_turn_username) {
        entry["username"] = this.webrtc_turn_username;
      }
      if (this.webrtc_turn_credential) {
        entry["credential"] = this.webrtc_turn_credential;
      }
      servers.push(entry);
    }
    return servers.length > 0 ? servers : [{ urls: "stun:stun.l.google.com:19302" }];
  }
}
