/**
 * MeowWiki ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings.
 */

import {
  MeowBaseSettings,
  type MeowBaseSettingsInput,
  loadPrefixedBaseSettingsEnv,
  parseEnvIntStrict,
} from "@meowai/core";

export interface WikiSettingsInput extends MeowBaseSettingsInput {
  host?: string;
  port?: number;
  sqlite_path?: string | null;
  database_url?: string | null;
  redis_url?: string | null;
  vault_export_root?: string | null;
}

export class WikiSettings extends MeowBaseSettings {
  public readonly host: string;
  public readonly port: number;
  public readonly sqlite_path: string | null;
  public readonly database_url: string | null;
  public readonly redis_url: string | null;
  public readonly vault_export_root: string | null;

  public constructor(input: WikiSettingsInput = {}) {
    super({
      ...input,
      service_name: input.service_name ?? "meowwiki",
    });
    this.host = input.host ?? "127.0.0.1";
    this.port = input.port ?? 8020;
    this.sqlite_path = input.sqlite_path ?? null;
    this.database_url = input.database_url ?? null;
    this.redis_url = input.redis_url ?? null;
    this.vault_export_root = input.vault_export_root ?? null;
  }

  public static override fromEnv(env: NodeJS.ProcessEnv = process.env): WikiSettings {
    const baseEnv = loadPrefixedBaseSettingsEnv("MEOWWIKI_", env, { fallbackToMeow: true });
    const portRaw = env["MEOWWIKI_PORT"];
    const port = portRaw !== undefined ? parseEnvIntStrict(portRaw, "MEOWWIKI_PORT") : 8020;
    if (port < 0 || port > 65535) {
      throw new Error(`INVALID_ENV_PORT:MEOWWIKI_PORT=${portRaw}`);
    }
    return new WikiSettings({
      ...baseEnv,
      service_name: baseEnv.service_name ?? "meowwiki",
      host: env["MEOWWIKI_HOST"] || "127.0.0.1",
      port,
      sqlite_path: env["MEOWWIKI_SQLITE_PATH"] || null,
      database_url: env["MEOWWIKI_DATABASE_URL"] || env["DATABASE_URL"] || null,
      redis_url: env["MEOWWIKI_REDIS_URL"] || env["REDIS_URL"] || null,
      vault_export_root: env["MEOWWIKI_VAULT_EXPORT_ROOT"] || null,
    });
  }
}
