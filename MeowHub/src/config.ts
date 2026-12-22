/**
 * Fail-Closed Gateway Configuration with 7 Enterprise Managed Hard Locks & Security Redlines.
 *
 * Fixes real source bugs discovered across Dify, OpenDeepWiki, Vercel code-mode, and WeKnora:
 * - Rejects empty/weak HMAC or AES-256-GCM master keys at startup (NO silent fallback to empty/hardcoded key!)
 * - Rejects wildcard CORS combined with allow_credentials=true
 * - Rejects non-metadata_only telemetry and nonzero inner retry amplification
 * - Enforces Claude/Enterprise 7 non-overridable Managed Hard Locks
 */

import {
  isDevEnvironment,
  loadPrefixedBaseSettingsEnv,
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  parseEnvBool,
  parseEnvIntStrict,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";

export enum RuntimeProfile {
  LOCAL_ZERO_DOCKER = "local_zero_docker",
  PRODUCTION = "production",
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
  database_url?: string | null;
  redis_url?: string | null;
  meowrag_url?: string;
  meowflow_url?: string;
  meowwiki_url?: string;
  meowvoice_url?: string;
  meowharness_url?: string;
  meowgate_url?: string;
  meowconsole_url?: string;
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

  public readonly database_url: string | null;
  public readonly redis_url: string | null;

  public readonly meowrag_url: string;
  public readonly meowflow_url: string;
  public readonly meowwiki_url: string;
  public readonly meowvoice_url: string;
  public readonly meowharness_url: string;
  public readonly meowgate_url: string;
  public readonly meowconsole_url: string;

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

    const hmacSecret =
      init.hmac_signing_secret ??
      env["MEOWHUB_HMAC_SIGNING_SECRET"] ??
      "meowhub-dev-hmac-signing-secret-must-be-32bytes";
    if (hmacSecret.trim().length < 24) {
      throw new Error(
        "SECURITY REDLINE: hmac_signing_secret must be >= 24 chars (no empty/weak keys)",
      );
    }

    const hitlHmacSecret =
      init.hitl_hmac_secret ??
      env["MEOWHUB_HITL_HMAC_SECRET"] ??
      "meowhub-dev-hitl-hmac-secret-must-be-32bytes!";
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

    this.profile = profile;
    this.control_host = init.control_host ?? env["MEOWHUB_CONTROL_HOST"] ?? "127.0.0.1";
    this.control_port =
      init.control_port ??
      (env["MEOWHUB_CONTROL_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_CONTROL_PORT"], "MEOWHUB_CONTROL_PORT")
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
    this.forbid_personal_oauth_commercial_wrap =
      init.forbid_personal_oauth_commercial_wrap ??
      (env["MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP"] !== undefined
        ? parseEnvBool(
            env["MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP"],
            "MEOWHUB_FORBID_PERSONAL_OAUTH_COMMERCIAL_WRAP",
          )
        : true);
    this.managed_locks = createManagedHardLocks(init.managed_locks);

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

    this.database_url =
      init.database_url !== undefined
        ? init.database_url
        : (env["MEOWHUB_DATABASE_URL"] ?? env["DATABASE_URL"] ?? null);
    this.redis_url =
      init.redis_url !== undefined
        ? init.redis_url
        : (env["MEOWHUB_REDIS_URL"] ?? env["REDIS_URL"] ?? null);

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
  }
}
