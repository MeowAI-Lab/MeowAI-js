#!/usr/bin/env node
/**
 * MeowHarness CLI: info, headless `-p`, unified HTTP server & pure-stderr MCP Stdio.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { assertSingleWorkerForSqlite } from "@meowai/core";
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

function expandEqualsTokens(tokens: readonly string[]): string[] {
  const expanded: string[] = [];
  for (const tok of tokens) {
    if (tok.startsWith("--") && tok.includes("=")) {
      const eqIdx = tok.indexOf("=");
      expanded.push(tok.slice(0, eqIdx), tok.slice(eqIdx + 1));
    } else {
      expanded.push(tok);
    }
  }
  return expanded;
}

function requireFlagValue(tokens: readonly string[], idx: number, flag: string): string {
  if (idx >= tokens.length) {
    throw new Error(`Missing value for ${flag}`);
  }
  return tokens[idx]!;
}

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

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const [cmd, ...rawRest] = argv;
  const rest = expandEqualsTokens(rawRest);
  if (cmd === "info") {
    return {
      command: "info",
      outputFormat: "json",
      permissionMode: PermissionMode.DONT_ASK,
    };
  }
  if (cmd === "run") {
    let prompt: string | undefined;
    let outputFormat: "json" | "text" = "json";
    let permissionMode: PermissionMode = PermissionMode.DONT_ASK;
    for (let i = 0; i < rest.length; i += 1) {
      const tok = rest[i]!;
      if (tok === "-p" || tok === "--prompt") {
        prompt = requireFlagValue(rest, ++i, tok);
      } else if (tok === "--output-format") {
        const val = requireFlagValue(rest, ++i, "--output-format");
        if (val !== "json" && val !== "text") {
          throw new Error(`Invalid --output-format '${val}'`);
        }
        outputFormat = val;
      } else if (tok === "--permission-mode") {
        const val = requireFlagValue(rest, ++i, "--permission-mode");
        if (!VALID_MODES.has(val)) {
          throw new Error(`Invalid --permission-mode '${val}'`);
        }
        permissionMode = val as PermissionMode;
      } else {
        throw new Error(`Unknown run option '${tok}'`);
      }
    }
    if (!prompt) {
      throw new Error("Missing required -p / --prompt argument");
    }
    return { command: "run", prompt, outputFormat, permissionMode };
  }
  if (cmd === "serve") {
    let optHost: string | undefined;
    let optPort: number | undefined;
    let sqlitePath: string | undefined;
    const positional: string[] = [];
    for (let i = 0; i < rest.length; i += 1) {
      const tok = rest[i]!;
      if (tok === "--host") {
        optHost = requireFlagValue(rest, ++i, "--host");
      } else if (tok === "--port") {
        const raw = requireFlagValue(rest, ++i, "--port");
        optPort = parsePortStrict(raw, "--port");
      } else if (tok === "--sqlite-path") {
        sqlitePath = requireFlagValue(rest, ++i, "--sqlite-path");
      } else if (tok.startsWith("-")) {
        throw new Error(`Unknown serve option '${tok}'`);
      } else {
        positional.push(tok);
      }
    }
    const posHost = positional[0];
    const posPort =
      positional[1] !== undefined ? parsePortStrict(positional[1], "port") : undefined;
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
    let sqlitePath: string | undefined;
    for (let i = 0; i < rest.length; i += 1) {
      const tok = rest[i]!;
      if (tok === "--sqlite-path") {
        sqlitePath = requireFlagValue(rest, ++i, "--sqlite-path");
      } else {
        throw new Error(`Unknown mcp-stdio option '${tok}'`);
      }
    }
    return {
      command: "mcp-stdio",
      outputFormat: "json",
      permissionMode: PermissionMode.DONT_ASK,
      sqlitePath,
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

const isDirectEntry = (() => {
  if (typeof process.argv[1] !== "string" || !process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectEntry) {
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
