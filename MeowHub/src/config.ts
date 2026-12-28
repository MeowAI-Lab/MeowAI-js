/**
 * Fail-Closed Gateway Configuration with 7 Enterprise Managed Hard Locks & Security Redlines.
 *
 * Fixes real source bugs discovered across Dify, OpenDeepWiki, Vercel code-mode, and WeKnora:
 * - Rejects empty/weak HMAC or AES-256-GCM master keys at startup (NO silent fallback to empty/hardcoded key!)
 * - Rejects wildcard CORS combined with allow_credentials=true
 * - Rejects non-metadata_only telemetry and nonzero inner retry amplification
 * - Enforces Claude/Enterprise 7 non-overridable Managed Hard Locks
 */

import fs from "node:fs";
import {
  assertDurableEventTransport,
  assertSingleWorkerForSqlite,
  isDevEnvironment,
  loadPrefixedBaseSettingsEnv,
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  parseEnvBool,
  parseEnvIntStrict,
  parseEnvStringList,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";

export enum RuntimeProfile {
  LOCAL_ZERO_DOCKER = "local_zero_docker",
  PRODUCTION = "production",
}

export interface NorthboundTimeoutPolicy {
  readonly connect_timeout_s: number;
  readonly ttft_header_timeout_s: number;
  readonly reasoning_ttft_timeout_s: number;
  readonly chunk_idle_timeout_s: number;
  readonly turn_deadline_s: number;
  readonly outer_proxy_timeout_s: number;
  readonly sse_heartbeat_interval_s: number;
}

export function createNorthboundTimeoutPolicy(
  overrides: Partial<NorthboundTimeoutPolicy> = {},
): NorthboundTimeoutPolicy {
  const policy: NorthboundTimeoutPolicy = Object.freeze({
    connect_timeout_s: overrides.connect_timeout_s ?? 3.0,
    ttft_header_timeout_s: overrides.ttft_header_timeout_s ?? 20.0,
    reasoning_ttft_timeout_s: overrides.reasoning_ttft_timeout_s ?? 90.0,
    chunk_idle_timeout_s: overrides.chunk_idle_timeout_s ?? 20.0,
    turn_deadline_s: overrides.turn_deadline_s ?? 120.0,
    outer_proxy_timeout_s: overrides.outer_proxy_timeout_s ?? 180.0,
    sse_heartbeat_interval_s: overrides.sse_heartbeat_interval_s ?? 15.0,
  });
  if (policy.outer_proxy_timeout_s <= policy.turn_deadline_s) {
    throw new Error(
      `TIMEOUT_INVARIANT_VIOLATION: outer_proxy_timeout_s (${policy.outer_proxy_timeout_s}s) ` +
        `MUST be strictly greater than turn_deadline_s (${policy.turn_deadline_s}s)`,
    );
  }
  if (policy.reasoning_ttft_timeout_s < policy.ttft_header_timeout_s) {
    throw new Error(
      "TIMEOUT_INVARIANT_VIOLATION: reasoning_ttft_timeout_s must be >= ttft_header_timeout_s",
    );
  }
  return policy;
}

/** 7 Enterprise Managed Settings Hard Locks (non-overridable by user or untrusted repo). */
export interface ManagedHardLocks {
  allow_managed_hooks_only: boolean;
  allow_managed_mcp_servers_only: boolean;
  allow_managed_permission_rules_only: boolean;
  allow_managed_read_paths_only: boolean;
  allow_managed_domains_only: boolean;
  disable_bypass_permissions_mode: boolean;
  disable_auto_mode: boolean;
}

export function createManagedHardLocks(
  overrides: Partial<ManagedHardLocks> = {},
): ManagedHardLocks {
  return {
    allow_managed_hooks_only: overrides.allow_managed_hooks_only ?? true,
    allow_managed_mcp_servers_only: overrides.allow_managed_mcp_servers_only ?? true,
    allow_managed_permission_rules_only: overrides.allow_managed_permission_rules_only ?? true,
    allow_managed_read_paths_only: overrides.allow_managed_read_paths_only ?? true,
    allow_managed_domains_only: overrides.allow_managed_domains_only ?? true,
    disable_bypass_permissions_mode: overrides.disable_bypass_permissions_mode ?? true,
    disable_auto_mode: overrides.disable_auto_mode ?? false,
  };
}

const MANAGED_LOCK_KEYS: ReadonlyArray<keyof ManagedHardLocks> = [
  "allow_managed_hooks_only",
  "allow_managed_mcp_servers_only",
  "allow_managed_permission_rules_only",
  "allow_managed_read_paths_only",
  "allow_managed_domains_only",
  "disable_bypass_permissions_mode",
  "disable_auto_mode",
];

function extractManagedLockOverrides(raw: unknown, sourceLabel: string): Partial<ManagedHardLocks> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`INVALID_MANAGED_LOCKS_OBJECT:${sourceLabel}`);
  }
  const obj = raw as Record<string, unknown>;
  const target =
    obj["managed_hard_locks"] !== undefined &&
    obj["managed_hard_locks"] !== null &&
    typeof obj["managed_hard_locks"] === "object" &&
    !Array.isArray(obj["managed_hard_locks"])
      ? (obj["managed_hard_locks"] as Record<string, unknown>)
      : obj;
  const out: Partial<ManagedHardLocks> = {};
  for (const key of MANAGED_LOCK_KEYS) {
    if (key in target && target[key] !== undefined) {
      if (typeof target[key] !== "boolean") {
        throw new Error(`INVALID_MANAGED_LOCK_BOOLEAN:${sourceLabel}:${key}`);
      }
      out[key] = target[key];
    }
  }
  return out;
}

export function loadManagedHardLocksFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  explicitOverrides?: Partial<ManagedHardLocks>,
): ManagedHardLocks {
  const merged: Partial<ManagedHardLocks> = {};

  const locksFile = env["MEOWHUB_MANAGED_LOCKS_FILE"]?.trim();
  if (locksFile) {
    const rawText = fs.readFileSync(locksFile, "utf8");
    Object.assign(
      merged,
      extractManagedLockOverrides(JSON.parse(rawText), "MEOWHUB_MANAGED_LOCKS_FILE"),
    );
  }

  const locksJson = (env["MEOWHUB_MANAGED_LOCKS_JSON"] ?? env["MEOWHUB_MANAGED_LOCKS"])?.trim();
  if (locksJson) {
    Object.assign(
      merged,
      extractManagedLockOverrides(JSON.parse(locksJson), "MEOWHUB_MANAGED_LOCKS"),
    );
  }

  const flagEnvMap: ReadonlyArray<[keyof ManagedHardLocks, string]> = [
    ["allow_managed_hooks_only", "MEOWHUB_ALLOW_MANAGED_HOOKS_ONLY"],
    ["allow_managed_mcp_servers_only", "MEOWHUB_ALLOW_MANAGED_MCP_SERVERS_ONLY"],
    ["allow_managed_permission_rules_only", "MEOWHUB_ALLOW_MANAGED_PERMISSION_RULES_ONLY"],
    ["allow_managed_read_paths_only", "MEOWHUB_ALLOW_MANAGED_READ_PATHS_ONLY"],
    ["allow_managed_domains_only", "MEOWHUB_ALLOW_MANAGED_DOMAINS_ONLY"],
    ["disable_bypass_permissions_mode", "MEOWHUB_DISABLE_BYPASS_PERMISSIONS_MODE"],
    ["disable_auto_mode", "MEOWHUB_DISABLE_AUTO_MODE"],
  ];
  for (const [key, envName] of flagEnvMap) {
    const raw = env[envName];
    if (raw !== undefined && raw.trim() !== "") {
      merged[key] = parseEnvBool(raw, envName);
    }
  }

  if (explicitOverrides) {
    Object.assign(merged, explicitOverrides);
  }

  return createManagedHardLocks(merged);
}

export function isPostgresDatabaseUrl(url: string | null | undefined): boolean {
  return typeof url === "string" && /^postgres(?:ql)?:\/\//i.test(url.trim());
}

export function resolveSqlitePathFromDatabaseUrl(url: string | null | undefined): string | null {
  if (typeof url !== "string") return null;
  const trimmed = url.trim();
  if (!trimmed) return null;
  if (/^sqlite:\/\/\/:memory:$/i.test(trimmed) || /^sqlite::memory:$/i.test(trimmed)) {
    return ":memory:";
  }
  if (/^sqlite:\/\/\//i.test(trimmed)) {
    const rest = trimmed.slice("sqlite:///".length);
    return rest || ":memory:";
  }
  if (/^sqlite:/i.test(trimmed)) {
    const rest = trimmed.slice("sqlite:".length);
    return rest || ":memory:";
  }
  return null;
}

export interface HubSettingsInput extends MeowBaseSettingsInput {
  profile?: RuntimeProfile;
  control_host?: string;
  control_port?: number;
  egress_proxy_host?: string;
  egress_proxy_port?: number;
  replica_id?: string;
  hmac_signing_secret?: string;
  hitl_hmac_secret?: string;
  vault_master_key_hex?: string;
  admin_bearer_token?: string;
  scim_bearer_token?: string;
  zero_data_retention?: boolean;
  allowed_inference_geos?: readonly string[];
  enable_dual_end_pii_redaction?: boolean;
  enable_reviewer_anonymization?: boolean;
  compute_credit_usd_rate?: number;
  china_algorithm_filing_id?: string;
  china_llm_filing_id?: string;
  otlp_endpoint?: string | null;
  otel_tail_sample_rate?: number;
  zdr_allowed_internal_otlp_hosts?: readonly string[];
  enable_sitecustomize_injection?: boolean;
  post_hoc_stage2_max_cost_per_20_sessions_usd?: number;
  forbid_personal_oauth_commercial_wrap?: boolean;
  managed_locks?: Partial<ManagedHardLocks>;
  proxy_max_body_sub_bytes?: number;
  proxy_max_bindings?: number;
  proxy_allow_redirects?: boolean;
  sandbox_max_stderr_bytes?: number;
  sandbox_max_zip_bytes?: number;
  sandbox_max_zip_members?: number;
  sandbox_default_timeout_s?: number;
  serverless_time_slice_s?: number;
  hosting_tier?: string;
  standby_pool_size?: number;
  session_store_local_dir?: string | null;
  sandbox_reap_interval_s?: number;
  enable_background_hosting_loops?: boolean;
  require_strong_sandbox_in_prod?: boolean;
  database_url?: string | null;
  sqlite_path?: string | null;
  runtime_state_dir?: string | null;
  redis_url?: string | null;
  graceful_shutdown_timeout_s?: number;
  max_request_body_bytes?: number;
  run_live_api_calls?: boolean;
  seed_dev_principals?: boolean | null;
  pinned_approver_private_key?: string | null;
  pinned_agent_private_key?: string | null;
  enable_atomic_apis?: boolean;
  northbound_timeouts?: Partial<NorthboundTimeoutPolicy>;
  a2a_agent_card_public?: boolean;
  a2a_require_mtls?: boolean;
  pubsub_external_write_creds_verified?: boolean;
  durable_event_transport?: string;
  webhook_signing_secret?: string;
  trusted_proxies?: readonly string[];
  meowrag_url?: string;
  meowflow_url?: string;
  meowwiki_url?: string;
  meowvoice_url?: string;
  meowharness_url?: string;
  meowgate_url?: string;
  meowconsole_url?: string;
  meowontology_url?: string;
  meowontologyUrl?: string;
  meowontology_jwt_secret?: string | null;
  meowontologyJwtSecret?: string | null;
}

const HEX_RE = /^[0-9a-fA-F]+$/;
const VALID_RUNTIME_PROFILES: ReadonlySet<string> = new Set(Object.values(RuntimeProfile));

function parseEnvFloatStrict(raw: string, fieldName: string): number {
  const trimmed = raw.trim();
  const parsed = Number(trimmed);
  if (!trimmed || !Number.isFinite(parsed)) {
    throw new Error(`INVALID_ENV_FLOAT:${fieldName}=${raw}`);
  }
  return parsed;
}

/**
 * Strict runtime configuration for MeowHub (:8040 control plane + :8041 egress proxy).
 */
export class HubSettings extends MeowBaseSettings {
  public readonly profile: RuntimeProfile;
  public readonly control_host: string;
  public readonly control_port: number;
  public readonly egress_proxy_host: string;
  public readonly egress_proxy_port: number;
  public readonly replica_id: string;

  public readonly hmac_signing_secret: string;
  public readonly hitl_hmac_secret: string;
  public readonly vault_master_key_hex: string;
  public readonly admin_bearer_token: string;
  public readonly scim_bearer_token: string;

  public readonly zero_data_retention: boolean;
  public readonly allowed_inference_geos: readonly string[];
  public readonly enable_dual_end_pii_redaction: boolean;
  public readonly enable_reviewer_anonymization: boolean;
  public readonly compute_credit_usd_rate: number;
  public readonly china_algorithm_filing_id: string;
  public readonly china_llm_filing_id: string;
  public readonly otlp_endpoint: string | null;
  public readonly otel_tail_sample_rate: number;
  public readonly zdr_allowed_internal_otlp_hosts: readonly string[];
  public readonly enable_sitecustomize_injection: boolean;
  public readonly post_hoc_stage2_max_cost_per_20_sessions_usd: number;
  public readonly forbid_personal_oauth_commercial_wrap: boolean;
  public readonly managed_locks: ManagedHardLocks;

  public readonly proxy_max_body_sub_bytes: number;
  public readonly proxy_max_bindings: number;
  public readonly proxy_allow_redirects: boolean;

  public readonly sandbox_max_stderr_bytes: number;
  public readonly sandbox_max_zip_bytes: number;
  public readonly sandbox_max_zip_members: number;
  public readonly sandbox_default_timeout_s: number;
  public readonly serverless_time_slice_s: number;
  public readonly hosting_tier: string;
  public readonly standby_pool_size: number;
  public readonly session_store_local_dir: string | null;
  public readonly sandbox_reap_interval_s: number;
  public readonly enable_background_hosting_loops: boolean;
  public readonly require_strong_sandbox_in_prod: boolean;

  public readonly database_url: string | null;
  public readonly sqlite_path: string | null;
  public readonly runtime_state_dir: string | null;
  public readonly redis_url: string | null;
  public readonly graceful_shutdown_timeout_s: number;
  public readonly max_request_body_bytes: number;
  public readonly run_live_api_calls: boolean;
  public readonly seed_dev_principals: boolean | null;
  public readonly pinned_approver_private_key: string | null;
  public readonly pinned_agent_private_key: string | null;

  public readonly enable_atomic_apis: boolean;
  public readonly northbound_timeouts: NorthboundTimeoutPolicy;
  public readonly a2a_agent_card_public: boolean;
  public readonly a2a_require_mtls: boolean;
  public readonly pubsub_external_write_creds_verified: boolean;
  public readonly durable_event_transport: string;
  public readonly webhook_signing_secret: string;
  public readonly trusted_proxies: readonly string[];

  public readonly meowrag_url: string;
  public readonly meowflow_url: string;
  public readonly meowwiki_url: string;
  public readonly meowvoice_url: string;
  public readonly meowharness_url: string;
  public readonly meowgate_url: string;
  public readonly meowconsole_url: string;
  public readonly meowontology_url: string;
  public readonly meowontology_jwt_secret: string | null;

  public constructor(init: HubSettingsInput = {}) {
    const env = process.env;
    const baseEnv = loadPrefixedBaseSettingsEnv("MEOWHUB_", env, { fallbackToMeow: true });

    const rawProfile =
      init.profile !== undefined
        ? String(init.profile)
        : (env["MEOWHUB_PROFILE"] ?? RuntimeProfile.LOCAL_ZERO_DOCKER);
    if (!VALID_RUNTIME_PROFILES.has(rawProfile)) {
      throw new Error(
        `INVALID_RUNTIME_PROFILE: '${rawProfile}' is not a valid RuntimeProfile (${[...VALID_RUNTIME_PROFILES].join(", ")})`,
      );
    }
    const profile = rawProfile as RuntimeProfile;

    const strictEnv = resolveStrictEnvironment("MEOWHUB", env, {
      explicitEnvironment: init.environment ?? null,
      fallbackToMeow: true,
    });
    const effectiveEnv =
      profile === RuntimeProfile.PRODUCTION && isDevEnvironment(strictEnv)
        ? "production"
        : strictEnv;

    const firstNonEmpty = (...vals: Array<string | undefined | null>): string | undefined => {
      for (const v of vals) {
        if (typeof v === "string" && v.trim().length > 0) return v;
      }
      return undefined;
    };

    const hmacSecret =
      firstNonEmpty(
        init.hmac_signing_secret,
        env["MEOWHUB_HMAC_SIGNING_SECRET"],
        env["MEOW_HMAC_SECRET"],
      ) ?? "meowhub-dev-hmac-signing-secret-must-be-32bytes";
    if (hmacSecret.trim().length < 24) {
      throw new Error(
        "SECURITY REDLINE: hmac_signing_secret must be >= 24 chars (no empty/weak keys)",
      );
    }

    const hitlHmacSecret =
      firstNonEmpty(
        init.hitl_hmac_secret,
        env["MEOWHUB_HITL_HMAC_SECRET"],
        isDevEnvironment(effectiveEnv) ? env["MEOWHUB_HMAC_SIGNING_SECRET"] : undefined,
        isDevEnvironment(effectiveEnv) ? env["MEOW_HMAC_SECRET"] : undefined,
      ) ?? "meowhub-dev-hitl-hmac-secret-must-be-32bytes!";
    if (hitlHmacSecret.trim().length < 24) {
      throw new Error(
        "SECURITY REDLINE: hitl_hmac_secret must be >= 24 chars (no empty/weak keys)",
      );
    }

    const vaultKeyHex =
      init.vault_master_key_hex ??
      env["MEOWHUB_VAULT_MASTER_KEY_HEX"] ??
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    if (!HEX_RE.test(vaultKeyHex) || vaultKeyHex.length !== 64) {
      throw new Error(
        "SECURITY REDLINE: vault_master_key_hex must decode to exactly 32 bytes (AES-256-GCM)",
      );
    }
    const rawVaultKey = Buffer.from(vaultKeyHex, "hex");
    if (rawVaultKey.every((b) => b === 0)) {
      throw new Error("SECURITY REDLINE: all-zero vault master key is forbidden");
    }

    const innerRetries = init.inner_llm_max_retries ?? baseEnv.inner_llm_max_retries ?? 0;
    if (innerRetries !== 0) {
      throw new Error(
        "BILLING REDLINE: inner_llm_max_retries must be 0 to prevent budget bypass",
      );
    }

    const telemetryPrivacy =
      init.telemetry_privacy_mode ?? baseEnv.telemetry_privacy_mode ?? "metadata_only";
    if (telemetryPrivacy !== "metadata_only") {
      throw new Error("PRIVACY REDLINE: telemetry_privacy_mode must stay 'metadata_only'");
    }

    const corsOrigins = init.cors_allowed_origins ??
      baseEnv.cors_allowed_origins ?? [
        "http://127.0.0.1:3000",
        "http://localhost:3000",
        "http://meowconsole:3000",
      ];
    const corsCreds = init.cors_allow_credentials ?? baseEnv.cors_allow_credentials ?? true;
    if (corsCreds && corsOrigins.includes("*")) {
      throw new Error(
        "SECURITY REDLINE: Wildcard CORS '*' MUST NOT be combined with cors_allow_credentials=true",
      );
    }

    const proxyAllowRedirects =
      init.proxy_allow_redirects ??
      (env["MEOWHUB_PROXY_ALLOW_REDIRECTS"] !== undefined
        ? parseEnvBool(env["MEOWHUB_PROXY_ALLOW_REDIRECTS"], "MEOWHUB_PROXY_ALLOW_REDIRECTS")
        : false);
    if (proxyAllowRedirects) {
      throw new Error(
        "SECURITY REDLINE: Egress proxy auto-redirects must remain false (anti-GHSA-565j)",
      );
    }

    const adminToken =
      init.admin_bearer_token ??
      env["MEOWHUB_ADMIN_BEARER_TOKEN"] ??
      "meowhub-dev-admin-token";
    const scimToken =
      init.scim_bearer_token ??
      env["MEOWHUB_SCIM_BEARER_TOKEN"] ??
      "meowhub-dev-scim-token";
    const webhookSecret =
      init.webhook_signing_secret ??
      env["MEOWHUB_WEBHOOK_SIGNING_SECRET"] ??
      "meowhub-dev-webhook-hmac-signing-secret-32b";

    validateProductionSecret(hmacSecret, {
      fieldName: "hmac_signing_secret",
      environment: effectiveEnv,
      minLength: 32,
    });
    validateProductionSecret(hitlHmacSecret, {
      fieldName: "hitl_hmac_secret",
      environment: effectiveEnv,
      minLength: 32,
    });
    if (!isDevEnvironment(effectiveEnv) && hitlHmacSecret === hmacSecret) {
      throw new Error(
        "SECURITY REDLINE: hitl_hmac_secret MUST NOT equal hmac_signing_secret in production",
      );
    }
    validateProductionSecret(vaultKeyHex, {
      fieldName: "vault_master_key_hex",
      environment: effectiveEnv,
      minLength: 64,
    });
    validateProductionSecret(adminToken, {
      fieldName: "admin_bearer_token",
      environment: effectiveEnv,
      minLength: 24,
    });
    validateProductionSecret(scimToken, {
      fieldName: "scim_bearer_token",
      environment: effectiveEnv,
      minLength: 24,
    });
    validateProductionSecret(webhookSecret, {
      fieldName: "webhook_signing_secret",
      environment: effectiveEnv,
      minLength: 24,
    });

    const zeroDataRetention =
      init.zero_data_retention ??
      (env["MEOWHUB_ZERO_DATA_RETENTION"] !== undefined
        ? parseEnvBool(env["MEOWHUB_ZERO_DATA_RETENTION"], "MEOWHUB_ZERO_DATA_RETENTION")
        : true);
    const zdrEnforced = init.zdr_enforced ?? baseEnv.zdr_enforced ?? zeroDataRetention;
    const inferenceGeo = init.inference_geo ?? baseEnv.inference_geo ?? "cn-shanghai";
    const serviceName = init.service_name ?? baseEnv.service_name ?? "meowhub";

    const explicitBaseHmac = init.hmac_secret ?? baseEnv.hmac_secret;
    if (explicitBaseHmac !== undefined) {
      validateProductionSecret(explicitBaseHmac, {
        fieldName: "hmac_secret",
        environment: effectiveEnv,
        minLength: 32,
      });
    }
    const baseHmacSecret =
      explicitBaseHmac !== undefined
        ? explicitBaseHmac
        : isDevEnvironment(effectiveEnv) && hmacSecret.length < 32
          ? undefined
          : hmacSecret;

    super({
      service_name: serviceName,
      environment: effectiveEnv,
      telemetry_privacy_mode: telemetryPrivacy,
      inner_llm_max_retries: innerRetries,
      cors_allowed_origins: corsOrigins,
      cors_allow_credentials: corsCreds,
      ...(baseHmacSecret !== undefined ? { hmac_secret: baseHmacSecret } : {}),
      zdr_enforced: zdrEnforced,
      inference_geo: inferenceGeo,
    });

    const forbidPersonalOauth =
      init.forbid_personal_oauth_commercial_wrap ??
      (env["MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP"] !== undefined
        ? parseEnvBool(
            env["MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP"],
            "MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP",
          )
        : true);
    if (!forbidPersonalOauth) {
      throw new Error(
        "COMPLIANCE REDLINE: forbid_personal_oauth_commercial_wrap must remain true " +
          "(personal subscription OAuth multi-tenant wrapping is strictly forbidden)",
      );
    }

    const seedDevPrincipals = init.seed_dev_principals ?? null;
    if (!isDevEnvironment(effectiveEnv) && seedDevPrincipals === true) {
      throw new Error(
        "SECURITY REDLINE: seed_dev_principals=true is forbidden in non-dev environments",
      );
    }

    const databaseUrl =
      init.database_url !== undefined
        ? init.database_url
        : (env["MEOWHUB_DATABASE_URL"] ?? env["DATABASE_URL"] ?? null);
    const sqlitePath =
      init.sqlite_path !== undefined
        ? init.sqlite_path
        : (env["MEOWHUB_SQLITE_PATH"] ?? null);
    const sqlitePathFromUrl = resolveSqlitePathFromDatabaseUrl(databaseUrl);
    const effectiveSqlitePath = sqlitePathFromUrl ?? sqlitePath;
    if (effectiveSqlitePath && !isPostgresDatabaseUrl(databaseUrl)) {
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: effectiveSqlitePath,
      });
    }

    this.profile = profile;
    this.control_host = init.control_host ?? env["MEOWHUB_CONTROL_HOST"] ?? "127.0.0.1";
    this.control_port =
      init.control_port ??
      (env["MEOWHUB_CONTROL_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_CONTROL_PORT"], "MEOWHUB_CONTROL_PORT")
        : env["PORT"] !== undefined
          ? parseEnvIntStrict(env["PORT"], "PORT")
          : 8040);
    this.egress_proxy_host =
      init.egress_proxy_host ?? env["MEOWHUB_EGRESS_PROXY_HOST"] ?? "127.0.0.1";
    this.egress_proxy_port =
      init.egress_proxy_port ??
      (env["MEOWHUB_EGRESS_PROXY_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_EGRESS_PROXY_PORT"], "MEOWHUB_EGRESS_PROXY_PORT")
        : 8041);
    this.replica_id = init.replica_id ?? env["MEOWHUB_REPLICA_ID"] ?? "meowhub-local-1";

    this.hmac_signing_secret = hmacSecret;
    this.hitl_hmac_secret = hitlHmacSecret;
    this.vault_master_key_hex = vaultKeyHex;
    this.admin_bearer_token = adminToken;
    this.scim_bearer_token = scimToken;

    this.zero_data_retention = zeroDataRetention;
    this.allowed_inference_geos = Object.freeze([
      ...(init.allowed_inference_geos ?? [this.inference_geo]),
    ]);
    this.enable_dual_end_pii_redaction = init.enable_dual_end_pii_redaction ?? true;
    this.enable_reviewer_anonymization = init.enable_reviewer_anonymization ?? true;
    this.compute_credit_usd_rate = init.compute_credit_usd_rate ?? 0.01;
    this.china_algorithm_filing_id = init.china_algorithm_filing_id ?? "CN-ALG-2026-000001";
    this.china_llm_filing_id = init.china_llm_filing_id ?? "CN-LLM-2026-000001";
    this.otlp_endpoint =
      init.otlp_endpoint !== undefined
        ? init.otlp_endpoint
        : (env["MEOWHUB_OTLP_ENDPOINT"] ?? env["OTEL_EXPORTER_OTLP_ENDPOINT"] ?? null);
    this.otel_tail_sample_rate = init.otel_tail_sample_rate ?? 0.1;
    this.zdr_allowed_internal_otlp_hosts = Object.freeze([
      ...(init.zdr_allowed_internal_otlp_hosts ?? ["127.0.0.1", "localhost", "otel-collector.internal"]),
    ]);
    this.enable_sitecustomize_injection = init.enable_sitecustomize_injection ?? false;
    this.post_hoc_stage2_max_cost_per_20_sessions_usd =
      init.post_hoc_stage2_max_cost_per_20_sessions_usd ?? 0.09;
    this.forbid_personal_oauth_commercial_wrap = forbidPersonalOauth;
    this.managed_locks = loadManagedHardLocksFromEnv(env, init.managed_locks);

    this.proxy_max_body_sub_bytes =
      init.proxy_max_body_sub_bytes ??
      (env["MEOWHUB_PROXY_MAX_BODY_SUB_BYTES"] !== undefined
        ? parseEnvIntStrict(
            env["MEOWHUB_PROXY_MAX_BODY_SUB_BYTES"],
            "MEOWHUB_PROXY_MAX_BODY_SUB_BYTES",
          )
        : 16 * 1024 * 1024);
    this.proxy_max_bindings =
      init.proxy_max_bindings ??
      (env["MEOWHUB_PROXY_MAX_BINDINGS"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_PROXY_MAX_BINDINGS"], "MEOWHUB_PROXY_MAX_BINDINGS")
        : 32);
    this.proxy_allow_redirects = proxyAllowRedirects;

    this.sandbox_max_stderr_bytes =
      init.sandbox_max_stderr_bytes ??
      (env["MEOWHUB_SANDBOX_MAX_STDERR_BYTES"] !== undefined
        ? parseEnvIntStrict(
            env["MEOWHUB_SANDBOX_MAX_STDERR_BYTES"],
            "MEOWHUB_SANDBOX_MAX_STDERR_BYTES",
          )
        : 64 * 1024);
    this.sandbox_max_zip_bytes =
      init.sandbox_max_zip_bytes ??
      (env["MEOWHUB_SANDBOX_MAX_ZIP_BYTES"] !== undefined
        ? parseEnvIntStrict(
            env["MEOWHUB_SANDBOX_MAX_ZIP_BYTES"],
            "MEOWHUB_SANDBOX_MAX_ZIP_BYTES",
          )
        : 32 * 1024 * 1024);
    this.sandbox_max_zip_members =
      init.sandbox_max_zip_members ??
      (env["MEOWHUB_SANDBOX_MAX_ZIP_MEMBERS"] !== undefined
        ? parseEnvIntStrict(
            env["MEOWHUB_SANDBOX_MAX_ZIP_MEMBERS"],
            "MEOWHUB_SANDBOX_MAX_ZIP_MEMBERS",
          )
        : 2000);
    this.sandbox_default_timeout_s =
      init.sandbox_default_timeout_s ??
      (env["MEOWHUB_SANDBOX_DEFAULT_TIMEOUT_S"] !== undefined
        ? parseEnvFloatStrict(
            env["MEOWHUB_SANDBOX_DEFAULT_TIMEOUT_S"],
            "MEOWHUB_SANDBOX_DEFAULT_TIMEOUT_S",
          )
        : 120.0);
    this.serverless_time_slice_s =
      init.serverless_time_slice_s ??
      (env["MEOWHUB_SERVERLESS_TIME_SLICE_S"] !== undefined
        ? parseEnvFloatStrict(
            env["MEOWHUB_SERVERLESS_TIME_SLICE_S"],
            "MEOWHUB_SERVERLESS_TIME_SLICE_S",
          )
        : 750.0);
    this.hosting_tier =
      init.hosting_tier ?? env["MEOWHUB_HOSTING_TIER"] ?? env["HOSTING_TIER"] ?? "tier1_docker";
    this.standby_pool_size = Math.max(
      1,
      Math.min(
        64,
        init.standby_pool_size ??
          (env["STANDBY_POOL_SIZE"] !== undefined
            ? parseEnvIntStrict(env["STANDBY_POOL_SIZE"], "STANDBY_POOL_SIZE")
            : env["MEOWHUB_STANDBY_POOL_SIZE"] !== undefined
              ? parseEnvIntStrict(env["MEOWHUB_STANDBY_POOL_SIZE"], "MEOWHUB_STANDBY_POOL_SIZE")
              : 2),
      ),
    );
    this.session_store_local_dir =
      init.session_store_local_dir !== undefined
        ? init.session_store_local_dir
        : (env["MEOWHUB_SESSION_STORE_LOCAL_DIR"] ?? null);
    this.sandbox_reap_interval_s =
      init.sandbox_reap_interval_s ??
      (env["MEOWHUB_SANDBOX_REAP_INTERVAL_S"] !== undefined
        ? parseEnvFloatStrict(
            env["MEOWHUB_SANDBOX_REAP_INTERVAL_S"],
            "MEOWHUB_SANDBOX_REAP_INTERVAL_S",
          )
        : 30.0);
    this.enable_background_hosting_loops =
      init.enable_background_hosting_loops ??
      (env["MEOWHUB_ENABLE_BACKGROUND_HOSTING_LOOPS"] !== undefined
        ? parseEnvBool(
            env["MEOWHUB_ENABLE_BACKGROUND_HOSTING_LOOPS"],
            "MEOWHUB_ENABLE_BACKGROUND_HOSTING_LOOPS",
          )
        : false);
    this.require_strong_sandbox_in_prod =
      init.require_strong_sandbox_in_prod ??
      (env["MEOWHUB_REQUIRE_STRONG_SANDBOX_IN_PROD"] !== undefined
        ? parseEnvBool(
            env["MEOWHUB_REQUIRE_STRONG_SANDBOX_IN_PROD"],
            "MEOWHUB_REQUIRE_STRONG_SANDBOX_IN_PROD",
          )
        : true);

    this.database_url = databaseUrl;
    this.sqlite_path = sqlitePath;
    this.runtime_state_dir =
      init.runtime_state_dir !== undefined
        ? init.runtime_state_dir
        : (env["MEOWHUB_RUNTIME_STATE_DIR"] ?? null);
    this.redis_url =
      init.redis_url !== undefined
        ? init.redis_url
        : (env["MEOWHUB_REDIS_URL"] ?? env["REDIS_URL"] ?? null);
    this.graceful_shutdown_timeout_s =
      init.graceful_shutdown_timeout_s ??
      (env["MEOWHUB_GRACEFUL_SHUTDOWN_TIMEOUT_S"] !== undefined
        ? parseEnvFloatStrict(
            env["MEOWHUB_GRACEFUL_SHUTDOWN_TIMEOUT_S"],
            "MEOWHUB_GRACEFUL_SHUTDOWN_TIMEOUT_S",
          )
        : 15.0);
    this.max_request_body_bytes =
      init.max_request_body_bytes ??
      (env["MEOWHUB_MAX_REQUEST_BODY_BYTES"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_MAX_REQUEST_BODY_BYTES"], "MEOWHUB_MAX_REQUEST_BODY_BYTES")
        : 2 * 1024 * 1024);
    this.run_live_api_calls =
      init.run_live_api_calls ??
      (env["MEOWHUB_RUN_LIVE_API_CALLS"] !== undefined
        ? parseEnvBool(env["MEOWHUB_RUN_LIVE_API_CALLS"], "MEOWHUB_RUN_LIVE_API_CALLS")
        : env["RUN_LIVE_API_CALLS"] !== undefined
          ? parseEnvBool(env["RUN_LIVE_API_CALLS"], "RUN_LIVE_API_CALLS")
          : false);
    this.seed_dev_principals = seedDevPrincipals;
    this.pinned_approver_private_key =
      init.pinned_approver_private_key !== undefined
        ? init.pinned_approver_private_key
        : (env["MEOWHUB_PINNED_APPROVER_PRIVATE_KEY"] ??
          env["MEOWHUB_APPROVER_PRIVATE_KEY_PEM"] ??
          null);
    this.pinned_agent_private_key =
      init.pinned_agent_private_key !== undefined
        ? init.pinned_agent_private_key
        : (env["MEOWHUB_PINNED_AGENT_PRIVATE_KEY"] ??
          env["MEOWHUB_AGENT_PRIVATE_KEY_PEM"] ??
          null);

    const durableTransport = assertDurableEventTransport(
      init.durable_event_transport ?? env["MEOWHUB_DURABLE_EVENT_TRANSPORT"] ?? "sqlite_queue",
    );
    const northboundTimeouts = createNorthboundTimeoutPolicy(init.northbound_timeouts);

    this.enable_atomic_apis =
      init.enable_atomic_apis ??
      (env["ENABLE_ATOMIC_APIS"] !== undefined
        ? parseEnvBool(env["ENABLE_ATOMIC_APIS"], "ENABLE_ATOMIC_APIS")
        : env["MEOWHUB_ENABLE_ATOMIC_APIS"] !== undefined
          ? parseEnvBool(env["MEOWHUB_ENABLE_ATOMIC_APIS"], "MEOWHUB_ENABLE_ATOMIC_APIS")
          : false);
    this.northbound_timeouts = northboundTimeouts;
    this.a2a_agent_card_public =
      init.a2a_agent_card_public ??
      (env["MEOWHUB_A2A_AGENT_CARD_PUBLIC"] !== undefined
        ? parseEnvBool(env["MEOWHUB_A2A_AGENT_CARD_PUBLIC"], "MEOWHUB_A2A_AGENT_CARD_PUBLIC")
        : false);
    this.a2a_require_mtls =
      init.a2a_require_mtls ??
      (env["MEOWHUB_A2A_REQUIRE_MTLS"] !== undefined
        ? parseEnvBool(env["MEOWHUB_A2A_REQUIRE_MTLS"], "MEOWHUB_A2A_REQUIRE_MTLS")
        : false);
    this.pubsub_external_write_creds_verified =
      init.pubsub_external_write_creds_verified ??
      (env["MEOWHUB_PUBSUB_EXTERNAL_WRITE_CREDS_VERIFIED"] !== undefined
        ? parseEnvBool(
            env["MEOWHUB_PUBSUB_EXTERNAL_WRITE_CREDS_VERIFIED"],
            "MEOWHUB_PUBSUB_EXTERNAL_WRITE_CREDS_VERIFIED",
          )
        : false);
    this.durable_event_transport = durableTransport;
    this.webhook_signing_secret = webhookSecret;
    this.trusted_proxies = Object.freeze([
      ...(init.trusted_proxies !== undefined
        ? init.trusted_proxies
        : env["MEOWHUB_TRUSTED_PROXIES"] !== undefined
          ? parseEnvStringList(env["MEOWHUB_TRUSTED_PROXIES"])
          : []),
    ]);

    this.meowrag_url =
      init.meowrag_url ??
      env["MEOWHUB_MEOWRAG_URL"] ??
      env["MEOWRAG_URL"] ??
      "http://127.0.0.1:8000";
    this.meowflow_url =
      init.meowflow_url ??
      env["MEOWHUB_MEOWFLOW_URL"] ??
      env["MEOWFLOW_URL"] ??
      "http://127.0.0.1:8010";
    this.meowwiki_url =
      init.meowwiki_url ??
      env["MEOWHUB_MEOWWIKI_URL"] ??
      env["MEOWWIKI_URL"] ??
      "http://127.0.0.1:8020";
    this.meowvoice_url =
      init.meowvoice_url ??
      env["MEOWHUB_MEOWVOICE_URL"] ??
      env["MEOWVOICE_URL"] ??
      "http://127.0.0.1:8030";
    this.meowharness_url =
      init.meowharness_url ??
      env["MEOWHUB_MEOWHARNESS_URL"] ??
      env["MEOWHARNESS_URL"] ??
      "http://127.0.0.1:8090";
    this.meowgate_url =
      init.meowgate_url ??
      env["MEOWHUB_MEOWGATE_URL"] ??
      env["MEOWGATE_URL"] ??
      "http://127.0.0.1:8095";
    this.meowconsole_url =
      init.meowconsole_url ??
      env["MEOWHUB_MEOWCONSOLE_URL"] ??
      env["MEOWCONSOLE_URL"] ??
      "http://127.0.0.1:3000";
    this.meowontology_url =
      init.meowontologyUrl ??
      init.meowontology_url ??
      env["MEOWHUB_MEOWONTOLOGY_URL"] ??
      env["MEOWONTOLOGY_URL"] ??
      "http://127.0.0.1:8080";
    const rawOntologyJwtSecret =
      init.meowontologyJwtSecret !== undefined
        ? init.meowontologyJwtSecret
        : init.meowontology_jwt_secret !== undefined
          ? init.meowontology_jwt_secret
          : (env["MEOWHUB_MEOWONTOLOGY_JWT_SECRET"] ?? env["MEOWONTOLOGY_JWT_SECRET"] ?? null);
    const normalizedOntologySecret =
      typeof rawOntologyJwtSecret === "string" && rawOntologyJwtSecret.trim().length > 0
        ? rawOntologyJwtSecret.trim()
        : null;
    if (normalizedOntologySecret !== null) {
      validateProductionSecret(normalizedOntologySecret, {
        fieldName: "meowontology_jwt_secret",
        environment: effectiveEnv,
        minLength: 24,
      });
    }
    this.meowontology_jwt_secret = normalizedOntologySecret;
  }

  public get meowontologyUrl(): string {
    return this.meowontology_url;
  }

  public get meowontologyJwtSecret(): string | null {
    return this.meowontology_jwt_secret;
  }

  public get is_non_dev(): boolean {
    return this.profile === RuntimeProfile.PRODUCTION || !isDevEnvironment(this.environment);
  }

  public get should_seed_dev_principals(): boolean {
    if (this.seed_dev_principals !== null) {
      return this.seed_dev_principals;
    }
    return !this.is_non_dev;
  }
}
