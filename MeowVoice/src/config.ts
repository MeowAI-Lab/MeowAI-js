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
  target_e2e_latency_ms?: number;
  enable_first_turn_heavy_prefetch?: boolean;
  enable_async_lightweight_wiki_prefetch?: boolean;
  enable_speculative_cache_prewarm?: boolean;
  tool_filler_delay_ms?: number;
  llm_max_retries?: number;
  vad_onset_padding_seconds?: number;
  provisional_vad_confirm_ms?: number;
  barge_in_fade_out_ms?: number;
  carrier_mark_interval_ms?: number;
  unclassified_silence_settle_ms?: number;
  retain_raw_audio_turns?: number;
  compaction_retention_ratio?: number;
  retained_audio_max_bytes?: number;
  retained_audio_max_seconds?: number;
  session_rotation_minutes?: number;
  video_target_fps?: number;
  video_phash_dedup_threshold?: number;
  video_sliding_window_frames?: number;
  video_max_frame_bytes?: number;
  video_max_frames_per_session?: number;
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

  public readonly target_e2e_latency_ms: number;
  public readonly enable_first_turn_heavy_prefetch: boolean;
  public readonly enable_async_lightweight_wiki_prefetch: boolean;
  public readonly enable_speculative_cache_prewarm: boolean;
  public readonly tool_filler_delay_ms: number;
  public readonly llm_max_retries: number;

  public readonly vad_onset_padding_seconds: number;
  public readonly provisional_vad_confirm_ms: number;
  public readonly barge_in_fade_out_ms: number;
  public readonly carrier_mark_interval_ms: number;
  public readonly unclassified_silence_settle_ms: number;

  public readonly retain_raw_audio_turns: number;
  public readonly compaction_retention_ratio: number;
  public readonly retained_audio_max_bytes: number;
  public readonly retained_audio_max_seconds: number;
  public readonly session_rotation_minutes: number;

  public readonly video_target_fps: number;
  public readonly video_phash_dedup_threshold: number;
  public readonly video_sliding_window_frames: number;
  public readonly video_max_frame_bytes: number;
  public readonly video_max_frames_per_session: number;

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

    const hitlSecret =
      init.hitl_hmac_secret ??
      env["MEOWVOICE_HITL_HMAC_SECRET"] ??
      "meowvoice-dev-hitl-hmac-secret-32bytes!!";
    const explicitHmacSecret = init.hmac_secret ?? baseEnv.hmac_secret;
    const superHmacSecret =
      explicitHmacSecret !== undefined
        ? explicitHmacSecret
        : isDevEnvironment(effectiveEnv) && hitlSecret.length < 32
          ? undefined
          : hitlSecret;

    super({
      ...baseEnv,
      service_name: init.service_name ?? baseEnv.service_name ?? "meowvoice",
      environment: effectiveEnv,
      telemetry_privacy_mode: telemetryPrivacy,
      inner_llm_max_retries: init.inner_llm_max_retries ?? baseEnv.inner_llm_max_retries ?? 0,
      cors_allowed_origins: init.cors_allowed_origins ?? baseEnv.cors_allowed_origins,
      cors_allow_credentials: init.cors_allow_credentials ?? baseEnv.cors_allow_credentials,
      hmac_secret: superHmacSecret,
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

    this.target_e2e_latency_ms =
      init.target_e2e_latency_ms ?? readEnvInt(env, "MEOWVOICE_TARGET_E2E_LATENCY_MS", 800);
    this.enable_first_turn_heavy_prefetch =
      init.enable_first_turn_heavy_prefetch ??
      readEnvBool(env, "MEOWVOICE_ENABLE_FIRST_TURN_HEAVY_PREFETCH", false);
    this.enable_async_lightweight_wiki_prefetch =
      init.enable_async_lightweight_wiki_prefetch ??
      readEnvBool(env, "MEOWVOICE_ENABLE_ASYNC_LIGHTWEIGHT_WIKI_PREFETCH", true);
    this.enable_speculative_cache_prewarm =
      init.enable_speculative_cache_prewarm ??
      readEnvBool(env, "MEOWVOICE_ENABLE_SPECULATIVE_CACHE_PREWARM", true);
    this.tool_filler_delay_ms =
      init.tool_filler_delay_ms ?? readEnvInt(env, "MEOWVOICE_TOOL_FILLER_DELAY_MS", 1200);
    this.llm_max_retries = llmMaxRetries;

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
    this.video_sliding_window_frames =
      init.video_sliding_window_frames ??
      readEnvInt(env, "MEOWVOICE_VIDEO_SLIDING_WINDOW_FRAMES", 2);
    this.video_max_frame_bytes =
      init.video_max_frame_bytes ??
      readEnvInt(env, "MEOWVOICE_VIDEO_MAX_FRAME_BYTES", 512 * 1024);
    this.video_max_frames_per_session =
      init.video_max_frames_per_session ??
      readEnvInt(env, "MEOWVOICE_VIDEO_MAX_FRAMES_PER_SESSION", 300);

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
          : ["127.0.0.1", "localhost", "testserver", "meowvoice", "meowvoice.internal"];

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

    validateProductionSecret(this.hitl_hmac_secret, {
      fieldName: "hitl_hmac_secret",
      environment: effectiveEnv,
      minLength: 32,
    });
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
  }

  public get session_budget_fraction(): Rational {
    return Rational.fromString(this.session_budget_usd);
  }
}
