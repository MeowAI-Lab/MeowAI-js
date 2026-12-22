/**
 * MeowHarness ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  loadPrefixedBaseSettingsEnv,
  parseEnvIntStrict,
  resolveStrictEnvironment,
} from "@meowai/core";

export interface HarnessSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  sqlite_path?: string | null;
  workspace_root?: string | null;
}

export class HarnessSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly sqlite_path: string | null;
  public readonly workspace_root: string | null;

  public constructor(init: HarnessSettingsInput = {}, env: NodeJS.ProcessEnv = process.env) {
    const envBase = loadPrefixedBaseSettingsEnv("MEOWHARNESS_", env, { fallbackToMeow: true });
    const strictEnvironment = resolveStrictEnvironment("MEOWHARNESS", env, {
      explicitEnvironment: init.environment ?? null,
      fallbackToMeow: true,
    });
    super({
      ...envBase,
      service_name: init.service_name ?? envBase.service_name ?? "meowharness",
      environment: strictEnvironment,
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
      ...(init.hmac_secret !== undefined ? { hmac_secret: init.hmac_secret } : {}),
      ...(init.zdr_enforced !== undefined ? { zdr_enforced: init.zdr_enforced } : {}),
      ...(init.inference_geo !== undefined ? { inference_geo: init.inference_geo } : {}),
    });
    this.host = init.host ?? env["MEOWHARNESS_HOST"] ?? "127.0.0.1";
    if (init.port !== undefined) {
      if (!Number.isInteger(init.port) || init.port < 1 || init.port > 65535) {
        throw new Error(`INVALID_PORT:port=${init.port}`);
      }
      this.port = init.port;
    } else if (env["MEOWHARNESS_PORT"] !== undefined) {
      const parsedPort = parseEnvIntStrict(env["MEOWHARNESS_PORT"], "MEOWHARNESS_PORT");
      if (parsedPort < 1 || parsedPort > 65535) {
        throw new Error(`INVALID_ENV_PORT:MEOWHARNESS_PORT=${env["MEOWHARNESS_PORT"]}`);
      }
      this.port = parsedPort;
    } else {
      this.port = 8090;
    }
    this.sqlite_path =
      init.sqlite_path !== undefined
        ? init.sqlite_path
        : (env["MEOWHARNESS_SQLITE_PATH"] ?? null);
    this.workspace_root =
      init.workspace_root !== undefined
        ? init.workspace_root
        : (env["MEOWHARNESS_WORKSPACE_ROOT"] ?? null);
  }

  public static override fromEnv(env: NodeJS.ProcessEnv = process.env): HarnessSettings {
    return new HarnessSettings({}, env);
  }
}
