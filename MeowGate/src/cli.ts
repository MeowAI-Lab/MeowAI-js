#!/usr/bin/env node
/**
 * MeowGate CLI: info, version, route, serve & zero-stdout-pollution mcp-stdio.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { assertSingleWorkerForSqlite, configureRuntimeLogging } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createPrincipal } from "./domain/models.js";
import { createApp } from "./surfaces/app.js";
import { createStatelessMcpServer } from "./surfaces/mcp-server.js";
import { buildDefaultSidecar } from "./surfaces/sidecar-sdk.js";
import { MEOWGATE_VERSION } from "./version.js";

interface ParsedOption {
  readonly found: boolean;
  readonly value: string | null;
  readonly missingValue: boolean;
}

function parseOption(args: readonly string[], flag: string): ParsedOption {
  const prefix = `${flag}=`;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag) {
      if (i + 1 < args.length) {
        return { found: true, value: args[i + 1] ?? null, missingValue: false };
      }
      return { found: true, value: null, missingValue: true };
    }
    if (arg.startsWith(prefix)) {
      return { found: true, value: arg.slice(prefix.length), missingValue: false };
    }
  }
  return { found: false, value: null, missingValue: false };
}

function resolveSqlitePath(cliValue: string | null): string {
  const fromCli = (cliValue ?? "").trim();
  if (fromCli) {
    return fromCli;
  }
  const fromEnv = (process.env["MEOWGATE_SQLITE_PATH"] ?? "").trim();
  if (fromEnv) {
    return fromEnv;
  }
  return ".meowgate_state.db";
}

function parseStrictPort(raw: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return Number.NaN;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (Number.isNaN(parsed) || parsed < 0 || parsed > 65535) {
    return Number.NaN;
  }
  return parsed;
}

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cmd = argv[0];
  const rest = argv.slice(1);

  if (cmd === "-h" || cmd === "--help") {
    process.stdout.write(
      "Usage: meowgate <info|version|route|serve|mcp-stdio> [options]\n",
    );
    return 0;
  }

  if (!cmd) {
    process.stderr.write(
      "Usage: meowgate <info|version|route|serve|mcp-stdio> [options]\n",
    );
    return 2;
  }

  if (cmd === "version") {
    process.stdout.write(`meowgate ${MEOWGATE_VERSION}\n`);
    return 0;
  }

  if (cmd === "info") {
    const info = {
      name: "MeowGate",
      version: MEOWGATE_VERSION,
      mode: "pure_template",
      architecture:
        "Loop-Free System-1 Decision, Extraction & 50% Batch Engine + Pre-Router / Gatekeeper / Cheap Judge Sidecar",
      surfaces: [
        "TypeScript Sidecar SDK",
        "REST+SSE/JSONL",
        "Stateless MCP (2026-07-28 HTTP & Stdio)",
        "A2A v1.0",
        "CLI",
      ],
    };
    process.stdout.write(`${JSON.stringify(info, null, 2)}\n`);
    return 0;
  }

  if (cmd === "route") {
    const tenantOpt = parseOption(rest, "--tenant-id");
    if (tenantOpt.missingValue) {
      process.stderr.write("Invalid --tenant-id: missing value\n");
      return 2;
    }
    const tenantId = tenantOpt.value ?? "tenant_default";
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i]!;
      if (token === "--tenant-id") {
        i += 1;
        continue;
      }
      if (token.startsWith("--tenant-id=")) {
        continue;
      }
      positional.push(token);
    }
    const text = positional.join(" ").trim();
    if (!text) {
      process.stderr.write("Usage: meowgate route <text> [--tenant-id <id>]\n");
      return 2;
    }
    const sc = buildDefaultSidecar();
    const principal = createPrincipal({
      tenant_id: tenantId,
      user_id: "cli_user",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const [dec, tp] = await sc.preRoute({ text, principal });
    sc.telemetry.flush();
    await sc.aclose();
    process.stdout.write(`${JSON.stringify({ traceparent: tp, decision: dec }, null, 2)}\n`);
    return 0;
  }

  if (cmd === "serve") {
    const hostOpt = parseOption(rest, "--host");
    if (hostOpt.missingValue) {
      process.stderr.write("Invalid --host: missing value\n");
      return 2;
    }
    const host = hostOpt.value ?? "127.0.0.1";

    const portOpt = parseOption(rest, "--port");
    let port = 8095;
    if (portOpt.found) {
      if (portOpt.missingValue || portOpt.value === null) {
        process.stderr.write("Invalid --port: missing value\n");
        return 2;
      }
      port = parseStrictPort(portOpt.value);
      if (Number.isNaN(port)) {
        process.stderr.write(`Invalid --port value: ${portOpt.value}\n`);
        return 2;
      }
    }

    const sqliteOpt = parseOption(rest, "--sqlite-path");
    if (sqliteOpt.missingValue) {
      process.stderr.write("Invalid --sqlite-path: missing value\n");
      return 2;
    }
    const sqlitePath = resolveSqlitePath(sqliteOpt.value);

    const logger = configureRuntimeLogging("MeowGate", { level: "INFO" });
    assertSingleWorkerForSqlite({
      databaseUrl: process.env["DATABASE_URL"] ?? null,
      sqlitePath,
    });
    const app = createApp(buildDefaultSidecar({ sqlitePath }));
    await app.listen({ host, port });
    logger.info("MeowGate server listening", { host, port, sqlite_path: sqlitePath });
    return 0;
  }

  if (cmd === "mcp-stdio") {
    const sqliteOpt = parseOption(rest, "--sqlite-path");
    if (sqliteOpt.missingValue) {
      process.stderr.write("Invalid --sqlite-path: missing value\n");
      return 2;
    }
    const sqlitePath = resolveSqlitePath(sqliteOpt.value);
    // CRITICAL INVARIANT: zero stdout pollution in stdio mode!
    configureRuntimeLogging("MeowGate", { level: "INFO" });
    process.stderr.write("Starting MeowGate Stateless MCP stdio server...\n");
    const mcp = createStatelessMcpServer(buildDefaultSidecar({ sqlitePath }));
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(`Unknown command: ${cmd}\n`);
  return 2;
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return fileURLToPath(import.meta.url) === entry;
  }
}

if (isMainModule()) {
  runCli().then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
