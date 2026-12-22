#!/usr/bin/env node
/**
 * MeowGate CLI: info, version, route, serve & zero-stdout-pollution mcp-stdio.
 */

import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { GateSettings } from "./config.js";
import { createPrincipal } from "./domain/models.js";
import { createApp } from "./surfaces/app.js";
import { createStatelessMcpServer } from "./surfaces/mcp-server.js";
import { buildDefaultSidecar } from "./surfaces/sidecar-sdk.js";
import { MEOWGATE_VERSION } from "./version.js";

const USAGE_LINE = "Usage: meowgate <info|version|route|serve|mcp-stdio> [options]\n";

export type ParsedCliCommand =
  | { readonly kind: "help" }
  | { readonly kind: "info" }
  | { readonly kind: "version" }
  | { readonly kind: "route"; readonly text: string; readonly tenantId: string }
  | {
      readonly kind: "serve";
      readonly host?: string;
      readonly port?: number;
      readonly sqlitePath: string;
    }
  | { readonly kind: "mcp-stdio"; readonly sqlitePath: string }
  | { readonly kind: "error"; readonly message: string; readonly exitCode: 2 };

function resolveSqlitePath(cliValue: string | undefined): string {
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

export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  let values: {
    help?: boolean;
    host?: string;
    port?: string;
    "sqlite-path"?: string;
    "tenant-id"?: string;
  };
  let positionals: string[];

  try {
    const parsed = parseArgs({
      args: [...argv],
      options: {
        help: { type: "boolean", short: "h" },
        host: { type: "string" },
        port: { type: "string" },
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
      },
      strict: true,
      allowPositionals: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    return {
      kind: "error",
      message: `${err instanceof Error ? err.message : String(err)}\n`,
      exitCode: 2,
    };
  }

  if (values.help) {
    return { kind: "help" };
  }

  const [cmd, ...restPositionals] = positionals;
  if (!cmd) {
    return { kind: "error", message: USAGE_LINE, exitCode: 2 };
  }

  const checkDisallowedOptions = (allowed: ReadonlySet<string>): ParsedCliCommand | null => {
    for (const [k, v] of Object.entries(values)) {
      if (v !== undefined && k !== "help" && !allowed.has(k)) {
        return {
          kind: "error",
          message: `Option '--${k}' is not valid for '${cmd}'\n`,
          exitCode: 2,
        };
      }
    }
    return null;
  };

  if (cmd === "version") {
    const optErr = checkDisallowedOptions(new Set());
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'version'\n", exitCode: 2 };
    }
    return { kind: "version" };
  }

  if (cmd === "info") {
    const optErr = checkDisallowedOptions(new Set());
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'info'\n", exitCode: 2 };
    }
    return { kind: "info" };
  }

  if (cmd === "route") {
    const optErr = checkDisallowedOptions(new Set(["tenant-id"]));
    if (optErr) return optErr;
    if (values["tenant-id"] !== undefined && !values["tenant-id"].trim()) {
      return { kind: "error", message: "Invalid --tenant-id: empty value\n", exitCode: 2 };
    }
    const tenantId = values["tenant-id"]?.trim() ?? "tenant_default";
    const text = restPositionals.join(" ").trim();
    if (!text) {
      return {
        kind: "error",
        message: "Usage: meowgate route <text> [--tenant-id <id>]\n",
        exitCode: 2,
      };
    }
    return { kind: "route", text, tenantId };
  }

  if (cmd === "serve") {
    const optErr = checkDisallowedOptions(new Set(["host", "port", "sqlite-path"]));
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'serve'\n", exitCode: 2 };
    }
    if (values.host !== undefined && !values.host.trim()) {
      return { kind: "error", message: "Invalid --host: empty value\n", exitCode: 2 };
    }
    const host = values.host !== undefined ? values.host.trim() : undefined;
    let port: number | undefined;
    if (values.port !== undefined) {
      const parsedPort = parseStrictPort(values.port);
      if (Number.isNaN(parsedPort)) {
        return { kind: "error", message: `Invalid --port value: ${values.port}\n`, exitCode: 2 };
      }
      port = parsedPort;
    }
    const sqlitePath = resolveSqlitePath(values["sqlite-path"]);
    return {
      kind: "serve",
      ...(host !== undefined ? { host } : {}),
      ...(port !== undefined ? { port } : {}),
      sqlitePath,
    };
  }

  if (cmd === "mcp-stdio") {
    const optErr = checkDisallowedOptions(new Set(["sqlite-path"]));
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'mcp-stdio'\n", exitCode: 2 };
    }
    const sqlitePath = resolveSqlitePath(values["sqlite-path"]);
    return { kind: "mcp-stdio", sqlitePath };
  }

  return { kind: "error", message: `Unknown command: ${cmd}\n`, exitCode: 2 };
}

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const parsed = parseCliArgs(argv);

  switch (parsed.kind) {
    case "help":
      process.stdout.write(USAGE_LINE);
      return 0;

    case "error":
      process.stderr.write(parsed.message);
      return parsed.exitCode;

    case "version":
      process.stdout.write(`meowgate ${MEOWGATE_VERSION}\n`);
      return 0;

    case "info": {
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

    case "route": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [dec, tp] = await sc.preRoute({ text: parsed.text, principal });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, decision: dec }, null, 2)}\n`);
      return 0;
    }

    case "serve": {
      const logger = configureRuntimeLogging("MeowGate", { level: "INFO" });
      const settings = new GateSettings({
        ...(parsed.host !== undefined ? { host: parsed.host } : {}),
        ...(parsed.port !== undefined ? { port: parsed.port } : {}),
        sqlite_path: parsed.sqlitePath,
      });
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: settings.sqlite_path,
      });
      const app = createApp(buildDefaultSidecar({ sqlitePath: settings.sqlite_path }), {
        authHmacSecret: settings.hmac_secret,
        adminBearerToken: settings.admin_token,
        environment: settings.environment,
      });
      let closing = false;
      const onSignal = (sig: NodeJS.Signals): void => {
        if (closing) return;
        closing = true;
        logger.info("MeowGate shutting down", { signal: sig });
        void app
          .close()
          .catch((err) => {
            logger.error("MeowGate shutdown error", {
              error: err instanceof Error ? err.message : String(err),
            });
          })
          .finally(() => {
            process.exit(0);
          });
      };
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);

      await app.listen({ host: settings.host, port: settings.port });
      logger.info("MeowGate server listening", {
        host: settings.host,
        port: settings.port,
        sqlite_path: settings.sqlite_path,
      });
      return 0;
    }

    case "mcp-stdio": {
      // CRITICAL INVARIANT: zero stdout pollution in stdio mode!
      configureRuntimeLogging("MeowGate", { level: "INFO" });
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: parsed.sqlitePath,
      });
      process.stderr.write("Starting MeowGate Stateless MCP stdio server...\n");
      const sidecar = buildDefaultSidecar({ sqlitePath: parsed.sqlitePath });
      const mcp = createStatelessMcpServer(sidecar);
      const transport = new StdioServerTransport();
      let closing = false;
      const onSignal = (): void => {
        if (closing) return;
        closing = true;
        void Promise.resolve()
          .then(() => mcp.close())
          .catch(() => undefined)
          .then(() => sidecar.aclose())
          .catch(() => undefined)
          .finally(() => {
            process.exit(0);
          });
      };
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);
      await mcp.connect(transport);
      return 0;
    }
  }
}

if (isMainCliEntry(import.meta.url)) {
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
