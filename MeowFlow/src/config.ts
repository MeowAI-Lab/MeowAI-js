/**
 * MeowFlow ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  loadPrefixedBaseSettingsEnv,
  parseEnvIntStrict,
} from "@meowai/core";

export interface FlowSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  sqlite_path?: string | null;
  database_url?: string | null;
  redis_url?: string | null;
}

export class FlowSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly sqlite_path: string | null;
  public readonly database_url: string | null;
  public readonly redis_url: string | null;

  public constructor(init: FlowSettingsInput = {}) {
    const envBase = loadPrefixedBaseSettingsEnv("MEOWFLOW_", process.env, {
      fallbackToMeow: true,
    });
    const baseInput: MeowBaseSettingsInput = {
      ...envBase,
      service_name: init.service_name ?? envBase.service_name ?? "meowflow",
    };
    const resolvedEnv =
      init.environment ??
      envBase.environment ??
      (process.env["NODE_ENV"]?.trim().toLowerCase() === "production" ? "production" : undefined);
    if (resolvedEnv !== undefined) baseInput.environment = resolvedEnv;
    if (init.telemetry_privacy_mode !== undefined) {
      baseInput.telemetry_privacy_mode = init.telemetry_privacy_mode;
    }
    if (init.inner_llm_max_retries !== undefined) {
      baseInput.inner_llm_max_retries = init.inner_llm_max_retries;
    }
    if (init.cors_allowed_origins !== undefined) {
      baseInput.cors_allowed_origins = init.cors_allowed_origins;
    }
    if (init.cors_allow_credentials !== undefined) {
      baseInput.cors_allow_credentials = init.cors_allow_credentials;
    }
    if (init.hmac_secret !== undefined) baseInput.hmac_secret = init.hmac_secret;
    if (init.zdr_enforced !== undefined) baseInput.zdr_enforced = init.zdr_enforced;
    if (init.inference_geo !== undefined) baseInput.inference_geo = init.inference_geo;

    super(baseInput);

    this.host = init.host ?? process.env["MEOWFLOW_HOST"] ?? "127.0.0.1";
    const rawPort = process.env["MEOWFLOW_PORT"];
    const resolvedPort =
      init.port !== undefined
        ? init.port
        : rawPort !== undefined
          ? parseEnvIntStrict(rawPort, "MEOWFLOW_PORT")
          : 8010;
    if (!Number.isInteger(resolvedPort) || resolvedPort < 1 || resolvedPort > 65535) {
      throw new Error(`INVALID_ENV_INT:MEOWFLOW_PORT=${resolvedPort}`);
    }
    this.port = resolvedPort;
    this.sqlite_path =
      init.sqlite_path !== undefined
        ? init.sqlite_path
        : (process.env["MEOWFLOW_SQLITE_PATH"] ?? null);
    this.database_url =
      init.database_url !== undefined
        ? init.database_url
        : (process.env["MEOWFLOW_DATABASE_URL"] ?? process.env["DATABASE_URL"] ?? null);
    this.redis_url =
      init.redis_url !== undefined
        ? init.redis_url
        : (process.env["MEOWFLOW_REDIS_URL"] ?? process.env["REDIS_URL"] ?? null);
  }
}
