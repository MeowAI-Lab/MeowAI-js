#!/usr/bin/env node
/**
 * MeowWiki CLI: info, version, serve (:8020) & zero-stdout-pollution mcp-stdio.
 */

import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { WikiSettings } from "./config.js";
import { createWikiOnlyApp } from "./transports/app.js";
import { buildStandaloneWikiMcpServer } from "./transports/mcp/wiki-server.js";
import { MEOWWIKI_VERSION } from "./version.js";
import { WikiService } from "./wiki/service.js";

export interface ParsedCliArgs {
  cmd: string;
  host: string;
  port: number;
  allowWikiWrite: boolean;
  sqlitePath: string;
}

export type CliParseResult =
  | { ok: true; args: ParsedCliArgs }
  | { ok: false; error: string };

const CLI_USAGE =
  "Usage: meowwiki <info|version|serve|mcp-stdio> [--host 127.0.0.1] [--port 8020] [--allow-wiki-write] [--sqlite-path :memory:]\n";

export function parseCliArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): CliParseResult {
  let values: {
    host?: string;
    port?: string;
    "allow-wiki-write"?: boolean;
    "sqlite-path"?: string;
    version?: boolean;
  };
  let positionals: string[];

  try {
    const parsed = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: true,
      options: {
        host: { type: "string" },
        port: { type: "string" },
        "allow-wiki-write": { type: "boolean", default: false },
        "sqlite-path": { type: "string" },
        version: { type: "boolean", short: "v", default: false },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  if (positionals.length > 1) {
    return { ok: false, error: `Unknown argument: ${positionals[1]}` };
  }

  if (values.version && positionals.length > 0) {
    return { ok: false, error: "Flag --version cannot be combined with a subcommand." };
  }

  const cmd = values.version ? "version" : (positionals[0] ?? "");
  let host = env["MEOWWIKI_HOST"]?.trim() || "127.0.0.1";
  let port = 8020;
  const envPortRaw = env["MEOWWIKI_PORT"]?.trim();
  if (envPortRaw !== undefined && envPortRaw !== "") {
    if (!/^\d+$/.test(envPortRaw)) {
      return { ok: false, error: `Invalid MEOWWIKI_PORT value: ${JSON.stringify(envPortRaw)}` };
    }
    const parsedEnvPort = Number.parseInt(envPortRaw, 10);
    if (!Number.isSafeInteger(parsedEnvPort) || parsedEnvPort < 0 || parsedEnvPort > 65535) {
      return {
        ok: false,
        error: `Invalid MEOWWIKI_PORT value (must be 0..65535): ${JSON.stringify(envPortRaw)}`,
      };
    }
    port = parsedEnvPort;
  }
  const allowWikiWrite = Boolean(values["allow-wiki-write"]);
  let sqlitePath = env["MEOWWIKI_SQLITE_PATH"]?.trim() || ":memory:";

  if (values.host !== undefined) {
    const trimmed = values.host.trim();
    if (!trimmed) {
      return { ok: false, error: "Missing value for --host." };
    }
    host = trimmed;
  }

  if (values.port !== undefined) {
    const trimmed = values.port.trim();
    if (!/^\d+$/.test(trimmed)) {
      return { ok: false, error: `Invalid --port value: ${JSON.stringify(values.port)}` };
    }
    const parsedPort = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
      return {
        ok: false,
        error: `Invalid --port value (must be 0..65535): ${JSON.stringify(values.port)}`,
      };
    }
    port = parsedPort;
  }

  if (values["sqlite-path"] !== undefined) {
    const trimmed = values["sqlite-path"].trim();
    if (!trimmed) {
      return { ok: false, error: "Missing value for --sqlite-path." };
    }
    sqlitePath = trimmed;
  }

  return { ok: true, args: { cmd, host, port, allowWikiWrite, sqlitePath } };
}

export async function runCli(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const parsed = parseCliArgs(argv, env);
  if (!parsed.ok) {
    process.stderr.write(`${parsed.error}\n${CLI_USAGE}`);
    return 1;
  }
  const { args } = parsed;

  if (args.cmd === "version" || args.cmd === "--version" || args.cmd === "-v") {
    process.stdout.write(`meowwiki ${MEOWWIKI_VERSION}\n`);
    return 0;
  }

  if (args.cmd === "info") {
    process.stdout.write(
      `${JSON.stringify(
        {
          name: "MeowWiki",
          version: MEOWWIKI_VERSION,
          default_port: 8020,
          architecture:
            "Standalone Zero-RAG Enterprise LLM Wiki (SQLite WAL+FTS5 default + PG16 RLS adapter [experimental] + Obsidian Vault + 4-Signal Graph + 3-Layer Merge + 2-Stage Lint + SKILL.md Export)",
          surfaces: [
            "REST+SSE",
            "Stateless MCP (HTTP & Stdio)",
            "A2A v1.0",
            "MeowWikiClient SDK",
            "CLI",
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  if (args.cmd === "serve") {
    const logger = configureRuntimeLogging("MeowWiki", { level: "INFO" });
    const settings = WikiSettings.fromEnv(env);
    const effectiveSqlitePath = args.sqlitePath || settings.sqlite_path || ":memory:";
    if (settings.database_url) {
      logger.warn(
        "DATABASE_URL is configured, but standalone WikiService runtime currently executes on SQLiteWikiStore (single-worker WAL mode); PostgresWikiStore is an experimental adapter. Enforcing single-worker SQLite guard.",
        { sqlite_path: effectiveSqlitePath },
      );
    }
    assertSingleWorkerForSqlite({
      databaseUrl: null,
      sqlitePath: effectiveSqlitePath,
      env,
    });
    const wikiSvc = await WikiService.createStandalone({ dbPath: effectiveSqlitePath });
    const app = createWikiOnlyApp(wikiSvc, {
      allowWikiWrite: args.allowWikiWrite,
      vaultExportRoot: settings.vault_export_root,
      allowedOrigins:
        settings.cors_allowed_origins.length > 0 ? settings.cors_allowed_origins : undefined,
      environment: settings.environment,
    });
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      wikiSvc.ready = false;
      void app
        .close()
        .catch((err: unknown) => {
          process.stderr.write(`Error during ${signal} shutdown: ${String(err)}\n`);
        })
        .finally(() => {
          process.exit(0);
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await app.listen({ host: args.host, port: args.port });
    return 0;
  }

  if (args.cmd === "mcp-stdio") {
    // Strictly stderr logging — zero stdout pollution on MCP JSON-RPC stdio!
    configureRuntimeLogging("MeowWiki", { level: "INFO" });
    const settings = WikiSettings.fromEnv(env);
    const effectiveSqlitePath = args.sqlitePath || settings.sqlite_path || ":memory:";
    const wikiSvc = await WikiService.createStandalone({ dbPath: effectiveSqlitePath });
    const mcp = buildStandaloneWikiMcpServer(wikiSvc, { allowWikiWrite: args.allowWikiWrite });
    const transport = new StdioServerTransport();
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      void mcp
        .close()
        .catch(() => undefined)
        .then(() => wikiSvc.shutdown())
        .catch((err: unknown) => {
          process.stderr.write(`Error during ${signal} shutdown: ${String(err)}\n`);
        })
        .finally(() => {
          process.exit(0);
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(CLI_USAGE);
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  runCli()
    .then((code) => {
      if (code !== 0) {
        process.exit(code);
      }
    })
    .catch((err: unknown) => {
      process.stderr.write(`${String(err)}\n`);
      process.exit(1);
    });
}
