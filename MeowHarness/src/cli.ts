#!/usr/bin/env node
/**
 * MeowHarness CLI: info, headless `-p`, unified HTTP server & pure-stderr MCP Stdio.
 */

import { parseArgs } from "node:util";

import { assertSingleWorkerForSqlite, isMainCliEntry } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { PermissionMode, Principal } from "./domain/models.js";
import { createApp } from "./surfaces/app.js";
import { buildMcpServer } from "./surfaces/mcp-server.js";
import { MeowHarnessService } from "./surfaces/service.js";
import { VERSION } from "./version.js";

export interface ParsedCliArgs {
  command: "info" | "run" | "serve" | "mcp-stdio";
  prompt?: string;
  outputFormat: "json" | "text";
  permissionMode: PermissionMode;
  optHost?: string;
  optPort?: number;
  posHost?: string;
  posPort?: number;
  sqlitePath?: string;
}

const VALID_MODES = new Set<string>(Object.values(PermissionMode));

function parsePortStrict(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  return n;
}

function normalizeParseArgsError(command: string, err: unknown): Error {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  const msg = err instanceof Error ? err.message : String(err);
  if (code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE" && msg.includes("argument missing")) {
    return new Error(`Missing value for ${command} option (${msg})`);
  }
  return new Error(`Unknown ${command} option (${msg})`);
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const [cmd, ...rest] = argv;
  if (cmd === "info") {
    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({
        args: rest,
        options: {},
        strict: true,
        allowPositionals: true,
      });
    } catch (err) {
      throw normalizeParseArgsError("info", err);
    }
    if (parsed.positionals.length > 0) {
      throw new Error(`Unknown info option '${parsed.positionals[0]!}'`);
    }
    return {
      command: "info",
      outputFormat: "json",
      permissionMode: PermissionMode.DONT_ASK,
    };
  }
  if (cmd === "run") {
    let values: {
      prompt?: string;
      "output-format"?: string;
      "permission-mode"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          prompt: { type: "string", short: "p" },
          "output-format": { type: "string" },
          "permission-mode": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("run", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown run option '${positionals[0]!}'`);
    }
    const rawFormat = values["output-format"];
    let outputFormat: "json" | "text" = "json";
    if (rawFormat !== undefined) {
      if (rawFormat !== "json" && rawFormat !== "text") {
        throw new Error(`Invalid --output-format '${rawFormat}'`);
      }
      outputFormat = rawFormat;
    }
    const rawMode = values["permission-mode"];
    let permissionMode: PermissionMode = PermissionMode.DONT_ASK;
    if (rawMode !== undefined) {
      if (!VALID_MODES.has(rawMode)) {
        throw new Error(`Invalid --permission-mode '${rawMode}'`);
      }
      permissionMode = rawMode as PermissionMode;
    }
    const prompt = values.prompt;
    if (!prompt) {
      throw new Error("Missing required -p / --prompt argument");
    }
    return { command: "run", prompt, outputFormat, permissionMode };
  }
  if (cmd === "serve") {
    let values: {
      host?: string;
      port?: string;
      "sqlite-path"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          host: { type: "string" },
          port: { type: "string" },
          "sqlite-path": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("serve", err);
    }
    const optHost = values.host;
    const optPort =
      values.port !== undefined ? parsePortStrict(values.port, "--port") : undefined;
    const sqlitePath = values["sqlite-path"];
    const posHost = positionals[0];
    const posPort =
      positionals[1] !== undefined ? parsePortStrict(positionals[1], "port") : undefined;
    return {
      command: "serve",
      outputFormat: "json",
      permissionMode: PermissionMode.DONT_ASK,
      optHost,
      optPort,
      posHost,
      posPort,
      sqlitePath,
    };
  }
  if (cmd === "mcp-stdio") {
    let values: { "sqlite-path"?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          "sqlite-path": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("mcp-stdio", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown mcp-stdio option '${positionals[0]!}'`);
    }
    return {
      command: "mcp-stdio",
      outputFormat: "json",
      permissionMode: PermissionMode.DONT_ASK,
      sqlitePath: values["sqlite-path"],
    };
  }
  throw new Error(`Unknown or missing command '${cmd ?? ""}'. Expected: info|run|serve|mcp-stdio`);
}

export async function runCli(argv: readonly string[]): Promise<number> {
  let args: ParsedCliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (args.command === "info") {
    const payload = {
      name: "MeowHarness",
      version: VERSION,
      mode: "pure_template",
      architecture: "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
      surfaces: [
        "CLI/Headless -p",
        "REST+SSE/AG-UI",
        "ACP",
        "FastMCP HTTP/Stdio",
        "Optional Daemon",
      ],
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  if (args.command === "run") {
    const svc = new MeowHarnessService();
    const principal = new Principal({
      tenant_id: "tenant_default",
      user_id: "headless_ci",
      roles: ["engineer"],
      scopes: ["read"],
    });
    const rv = await svc.astartRun({
      principal,
      prompt: args.prompt!,
      mode: args.permissionMode,
    });
    await svc.aclose();
    if (args.outputFormat === "json") {
      process.stdout.write(`${JSON.stringify(rv, null, 2)}\n`);
    } else {
      process.stdout.write(`${rv.answer}\n`);
    }
    return 0;
  }

  if (args.command === "serve") {
    const host = args.optHost ?? args.posHost ?? "127.0.0.1";
    const port = args.optPort ?? args.posPort ?? 8090;
    const dbPath =
      (args.sqlitePath ?? process.env["MEOWHARNESS_SQLITE_PATH"] ?? "").trim() ||
      ".meowharness_state.db";
    assertSingleWorkerForSqlite({
      databaseUrl: process.env["DATABASE_URL"] ?? null,
      sqlitePath: dbPath,
    });
    const svc = new MeowHarnessService({ sqlitePath: dbPath });
    const app = createApp(svc);
    await app.listen({ host, port });
    process.stderr.write(`[MeowHarness] listening on http://${host}:${port}\n`);
    return 0;
  }

  if (args.command === "mcp-stdio") {
    const dbPath =
      (args.sqlitePath ?? process.env["MEOWHARNESS_SQLITE_PATH"] ?? "").trim() ||
      ".meowharness_state.db";
    const svc = new MeowHarnessService({ sqlitePath: dbPath });
    const mcp = buildMcpServer(svc);
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    process.stderr.write("[MeowHarness] MCP Stdio server ready\n");
    return 0;
  }

  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
