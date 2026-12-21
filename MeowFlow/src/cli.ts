#!/usr/bin/env node
/**
 * MeowFlow CLI: info, version, unified REST+MCP HTTP server & pure-stderr MCP Stdio.
 */

import fs from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createApp } from "./transports/app.js";
import { buildMcpServer } from "./transports/mcp-server.js";
import { MeowFlowService } from "./transports/service.js";
import { MEOWFLOW_VERSION } from "./version.js";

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
  host: string;
  port: number;
  sqlitePath: string;
} {
  let host: string | null = null;
  let port: number | null = null;
  let sqlitePath: string | null = null;
  const positional: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === "--host") {
      if (i + 1 >= args.length) throw new Error("Missing value for flag '--host'");
      host = args[++i]!;
    } else if (arg.startsWith("--host=")) {
      host = arg.slice("--host=".length);
    } else if (arg === "--port") {
      if (i + 1 >= args.length) throw new Error("Missing value for flag '--port'");
      port = parsePortStrict(args[++i]!);
    } else if (arg.startsWith("--port=")) {
      port = parsePortStrict(arg.slice("--port=".length));
    } else if (arg === "--sqlite-path") {
      if (i + 1 >= args.length) throw new Error("Missing value for flag '--sqlite-path'");
      sqlitePath = args[++i]!;
    } else if (arg.startsWith("--sqlite-path=")) {
      sqlitePath = arg.slice("--sqlite-path=".length);
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown CLI flag: '${arg}'`);
    } else {
      positional.push(arg);
    }
  }

  if (positional.length > 2) {
    throw new Error(`Unexpected positional arguments: ${positional.slice(2).join(", ")}`);
  }

  const resolvedPort =
    port ?? (positional[1] !== undefined ? parsePortStrict(positional[1]) : 8010);
  const envSqlite = (process.env["MEOWFLOW_SQLITE_PATH"] ?? "").trim();
  const resolvedSqlite =
    sqlitePath !== null && sqlitePath.trim() !== ""
      ? sqlitePath.trim()
      : envSqlite || ".meowflow_state.db";

  return {
    host: host ?? positional[0] ?? "127.0.0.1",
    port: resolvedPort,
    sqlitePath: resolvedSqlite,
  };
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
    assertSingleWorkerForSqlite({
      databaseUrl: process.env["DATABASE_URL"] ?? null,
      sqlitePath: parsed.sqlitePath,
    });
    const service = new MeowFlowService({ sqlitePath: parsed.sqlitePath });
    const app = createApp(service);
    await app.listen({ host: parsed.host, port: parsed.port });
    logger.info("MeowFlow HTTP+MCP server listening", {
      host: parsed.host,
      port: parsed.port,
      sqlite_path: parsed.sqlitePath,
    });
    return 0;
  }

  if (cmd === "mcp-stdio") {
    configureRuntimeLogging("MeowFlow", { level: "INFO" });
    const parsed = parseServeArgs(argv.slice(1));
    const service = new MeowFlowService({ sqlitePath: parsed.sqlitePath });
    const mcp = buildMcpServer(service);
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(
    "Usage: meowflow <info|version|serve [host] [port] [--sqlite-path PATH]|mcp-stdio [--sqlite-path PATH]>\n",
  );
  return 1;
}

function checkIsEntrypoint(): boolean {
  if (process.argv[1] === undefined) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

const isEntrypoint = checkIsEntrypoint();

if (isEntrypoint) {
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
