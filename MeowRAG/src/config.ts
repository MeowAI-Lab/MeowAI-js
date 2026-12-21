/**
 * MeowRAG ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  loadPrefixedBaseSettingsEnv,
  parseEnvIntStrict,
  type MeowBaseSettingsInput,
} from "@meowai/core";

export interface RAGSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  sqlite_path?: string | null;
  database_url?: string | null;
  redis_url?: string | null;
  meowwiki_url?: string | null;
}

export class RAGSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly sqlite_path: string | null;
  public readonly database_url: string | null;
  public readonly redis_url: string | null;
  public readonly meowwiki_url: string | null;

  public constructor(input: RAGSettingsInput = {}) {
    super({
      ...input,
      service_name: input.service_name ?? "meowrag",
    });
    this.host = input.host ?? "127.0.0.1";
    this.port = input.port ?? 8000;
    this.sqlite_path = input.sqlite_path ?? null;
    this.database_url = input.database_url ?? null;
    this.redis_url = input.redis_url ?? null;
    this.meowwiki_url = input.meowwiki_url ?? null;
  }

  public withUpdates(updates: Partial<RAGSettingsInput>): RAGSettings {
    return new RAGSettings({
      service_name: updates.service_name ?? this.service_name,
      environment: updates.environment ?? this.environment,
      telemetry_privacy_mode: updates.telemetry_privacy_mode ?? this.telemetry_privacy_mode,
      inner_llm_max_retries: updates.inner_llm_max_retries ?? this.inner_llm_max_retries,
      cors_allowed_origins: updates.cors_allowed_origins ?? this.cors_allowed_origins,
      cors_allow_credentials: updates.cors_allow_credentials ?? this.cors_allow_credentials,
      hmac_secret: updates.hmac_secret ?? this.hmac_secret,
      zdr_enforced: updates.zdr_enforced ?? this.zdr_enforced,
      inference_geo: updates.inference_geo ?? this.inference_geo,
      host: updates.host ?? this.host,
      port: updates.port ?? this.port,
      sqlite_path: updates.sqlite_path !== undefined ? updates.sqlite_path : this.sqlite_path,
      database_url: updates.database_url !== undefined ? updates.database_url : this.database_url,
      redis_url: updates.redis_url !== undefined ? updates.redis_url : this.redis_url,
      meowwiki_url: updates.meowwiki_url !== undefined ? updates.meowwiki_url : this.meowwiki_url,
    });
  }

  public static override fromEnv(env: NodeJS.ProcessEnv = process.env): RAGSettings {
    const baseInput = loadPrefixedBaseSettingsEnv("MEOWRAG_", env, { fallbackToMeow: true });
    const portRaw = env["MEOWRAG_PORT"];
    const port =
      portRaw !== undefined ? parseEnvIntStrict(portRaw, "MEOWRAG_PORT") : 8000;
    if (port < 0 || port > 65535) {
      throw new Error(`INVALID_ENV_PORT:MEOWRAG_PORT=${portRaw}`);
    }
    return new RAGSettings({
      ...baseInput,
      service_name: baseInput.service_name ?? "meowrag",
      host: env["MEOWRAG_HOST"] ?? "127.0.0.1",
      port,
      sqlite_path: env["MEOWRAG_SQLITE_PATH"] || null,
      database_url: env["MEOWRAG_DATABASE_URL"] || env["DATABASE_URL"] || null,
      redis_url: env["MEOWRAG_REDIS_URL"] || env["REDIS_URL"] || null,
      meowwiki_url: env["MEOWRAG_MEOWWIKI_URL"] || env["MEOWWIKI_URL"] || null,
    });
  }
}
