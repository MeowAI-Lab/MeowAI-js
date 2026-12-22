#!/usr/bin/env node
/**
 * MeowFlow CLI: info, version, unified REST+MCP HTTP server & pure-stderr MCP Stdio.
 */

import crypto from "node:crypto";
import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { FlowSettings } from "./config.js";
import { createApp } from "./transports/app.js";
import { buildMcpServer } from "./transports/mcp-server.js";
import { MeowFlowService } from "./transports/service.js";
import { MEOWFLOW_VERSION } from "./version.js";

function installShutdownSignals(cleanup: () => Promise<void>): void {
  let shuttingDown = false;
  const handler = (sig: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void cleanup()
      .catch((err) => {
        process.stderr.write(
          `MeowFlow shutdown error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      })
      .finally(() => {
        process.exit(sig === "SIGINT" ? 130 : 0);
      });
  };
  process.once("SIGINT", handler);
  process.once("SIGTERM", handler);
}

function parsePortStrict(raw: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --port value: '${raw}'`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`Invalid --port value (must be 1..65535): '${raw}'`);
  }
  return parsed;
}

export function parseServeArgs(args: readonly string[]): {
  host?: string;
  port?: number;
  sqlitePath: string;
} {
  let values: {
    host?: string;
    port?: string;
    "sqlite-path"?: string;
  };
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: [...args],
      strict: true,
      allowPositionals: true,
      options: {
        host: { type: "string" },
        port: { type: "string" },
        "sqlite-path": { type: "string" },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_PARSE_ARGS_UNKNOWN_OPTION") {
      throw new Error(`Unknown CLI flag: ${msg}`);
    }
    if (code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE") {
      throw new Error(`Missing or invalid CLI flag value: ${msg}`);
    }
    throw err;
  }

  if (positionals.length > 2) {
    throw new Error(`Unexpected positional arguments: ${positionals.slice(2).join(", ")}`);
  }

  const rawHost = values.host ?? positionals[0];
  const rawPort = values.port ?? positionals[1];
  const resolvedPort = rawPort !== undefined ? parsePortStrict(rawPort) : undefined;
  const envSqlite = (process.env["MEOWFLOW_SQLITE_PATH"] ?? "").trim();
  const rawSqlite = values["sqlite-path"];
  const resolvedSqlite =
    rawSqlite !== undefined && rawSqlite.trim() !== ""
      ? rawSqlite.trim()
      : envSqlite || ".meowflow_state.db";

  return {
    ...(rawHost !== undefined ? { host: rawHost } : {}),
    ...(resolvedPort !== undefined ? { port: resolvedPort } : {}),
    sqlitePath: resolvedSqlite,
  };
}

export function createMcpStdioService(
  sqlitePath: string,
  env: NodeJS.ProcessEnv = process.env,
): MeowFlowService {
  // Local MCP Stdio never binds an HTTP listener; exempt from requiring an external HTTP HMAC secret.
  const hasExternalSecret = Boolean(
    (env["MEOWFLOW_HMAC_SECRET"] ?? env["MEOW_HMAC_SECRET"] ?? "").trim(),
  );
  const ephemeralSecret = hasExternalSecret ? undefined : crypto.randomBytes(32).toString("hex");
  const settings = new FlowSettings(
    {
      sqlite_path: sqlitePath,
      ...(ephemeralSecret !== undefined ? { hmac_secret: ephemeralSecret } : {}),
    },
    env,
  );
  return new MeowFlowService({ settings, sqlitePath });
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cmd = argv[0];

  if (cmd === "info") {
    const summary = {
      name: "MeowFlow",
      version: MEOWFLOW_VERSION,
      mode: "pure_template",
      layers: {
        outer:
          "Deterministic State Graph + 3-Tier Durable Runtime (SQLite+Journal / DBOS-PG / Temporal)",
        middle:
          "Topological CapabilityBus (Compaction / Exact USD Budget / OPA+Receipts / FIDES+PII / OTel / Gateway)",
        bottom: "Optional Unified Workspace / 5-Tier Zero-Secret Sandbox",
      },
    };
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return 0;
  }

  if (cmd === "version" || cmd === "--version" || cmd === "-v") {
    process.stdout.write(`meowflow ${MEOWFLOW_VERSION}\n`);
    return 0;
  }

  if (cmd === "serve") {
    const logger = configureRuntimeLogging("MeowFlow", { level: "INFO" });
    const parsed = parseServeArgs(argv.slice(1));
    const settings = new FlowSettings({
      ...(parsed.host !== undefined ? { host: parsed.host } : {}),
      ...(parsed.port !== undefined ? { port: parsed.port } : {}),
      sqlite_path: parsed.sqlitePath,
    });
    // MeowFlowService persists run/session/checkpoint state in SQLite: never let DATABASE_URL bypass the single-worker guard.
    assertSingleWorkerForSqlite({
      databaseUrl: null,
      sqlitePath: parsed.sqlitePath,
    });
    const service = new MeowFlowService({ settings, sqlitePath: parsed.sqlitePath });
    const app = createApp(service);
    installShutdownSignals(async () => {
      logger.info("MeowFlow shutting down gracefully");
      await app.close();
    });
    await app.listen({ host: settings.host, port: settings.port });
    logger.info("MeowFlow HTTP+MCP server listening", {
      host: settings.host,
      port: settings.port,
      environment: settings.environment,
      sqlite_path: parsed.sqlitePath,
    });
    return 0;
  }

  if (cmd === "mcp-stdio") {
    configureRuntimeLogging("MeowFlow", { level: "INFO" });
    const parsed = parseServeArgs(argv.slice(1));
    const service = createMcpStdioService(parsed.sqlitePath);
    const mcp = buildMcpServer(service);
    installShutdownSignals(async () => {
      try {
        await mcp.close();
      } finally {
        await service.aclose();
      }
    });
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(
    "Usage: meowflow <info|version|serve [host] [port] [--sqlite-path PATH]|mcp-stdio [--sqlite-path PATH]>\n",
  );
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  main().then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
