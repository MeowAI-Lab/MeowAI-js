/**
 * MeowGate ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  loadPrefixedBaseSettingsEnv,
  parseEnvIntStrict,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";

import { DEFAULT_DEV_GATE_ADMIN_TOKEN, DEFAULT_DEV_GATE_HMAC_SECRET } from "./constants.js";

export interface GateSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  sqlite_path?: string | null;
  admin_token?: string;
}

export class GateSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly sqlite_path: string | null;
  public readonly admin_token: string;

  public constructor(init: GateSettingsInput = {}, env: NodeJS.ProcessEnv = process.env) {
    const envBase = loadPrefixedBaseSettingsEnv("MEOWGATE_", env, {
      fallbackToMeow: true,
    });
    const resolvedEnv = resolveStrictEnvironment("MEOWGATE", env, {
      explicitEnvironment: init.environment ?? null,
      fallbackToMeow: true,
    });
    super({
      ...envBase,
      service_name: init.service_name ?? envBase.service_name ?? "meowgate",
      environment: resolvedEnv,
      ...(init.telemetry_privacy_mode !== undefined
        ? { telemetry_privacy_mode: init.telemetry_privacy_mode }
        : {}),
      ...(init.inner_llm_max_retries !== undefined
        ? { inner_llm_max_retries: init.inner_llm_max_retries }
        : {}),
      ...(init.cors_allowed_origins !== undefined
        ? { cors_allowed_origins: init.cors_allowed_origins }
        : {}),
      ...(init.cors_allow_credentials !== undefined
        ? { cors_allow_credentials: init.cors_allow_credentials }
        : {}),
      ...(init.hmac_secret !== undefined
        ? { hmac_secret: init.hmac_secret }
        : envBase.hmac_secret !== undefined
          ? {}
          : { hmac_secret: DEFAULT_DEV_GATE_HMAC_SECRET }),
      ...(init.zdr_enforced !== undefined ? { zdr_enforced: init.zdr_enforced } : {}),
      ...(init.inference_geo !== undefined ? { inference_geo: init.inference_geo } : {}),
    });
    this.host = init.host ?? env["MEOWGATE_HOST"] ?? "127.0.0.1";
    if (init.port !== undefined) {
      this.port = init.port;
    } else if (env["MEOWGATE_PORT"] !== undefined) {
      this.port = parseEnvIntStrict(env["MEOWGATE_PORT"], "MEOWGATE_PORT");
    } else {
      this.port = 8095;
    }
    this.sqlite_path =
      init.sqlite_path !== undefined
        ? init.sqlite_path
        : (env["MEOWGATE_SQLITE_PATH"] ?? null);
    this.admin_token =
      init.admin_token ?? env["MEOWGATE_ADMIN_TOKEN"] ?? DEFAULT_DEV_GATE_ADMIN_TOKEN;
    validateProductionSecret(this.admin_token, {
      fieldName: "MEOWGATE_ADMIN_TOKEN",
      environment: this.environment,
      minLength: 24,
    });
  }
}
