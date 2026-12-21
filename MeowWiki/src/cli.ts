#!/usr/bin/env node
/**
 * MeowWiki CLI: info, version, serve (:8020) & zero-stdout-pollution mcp-stdio.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { assertSingleWorkerForSqlite, configureRuntimeLogging } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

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
  const cmd = argv[0] ?? "";
  let host = "127.0.0.1";
  let port = 8020;
  let allowWikiWrite = false;
  let sqlitePath = env["MEOWWIKI_SQLITE_PATH"]?.trim() || ":memory:";

  for (let i = 1; i < argv.length; i += 1) {
    const rawArg = argv[i] ?? "";
    const eqIdx = rawArg.indexOf("=");
    const flag = eqIdx >= 0 ? rawArg.slice(0, eqIdx) : rawArg;
    const inlineVal = eqIdx >= 0 ? rawArg.slice(eqIdx + 1) : null;

    const takeValue = (): string | null => {
      if (inlineVal !== null) {
        return inlineVal;
      }
      if (i + 1 < argv.length) {
        i += 1;
        return argv[i]!;
      }
      return null;
    };

    if (flag === "--host") {
      const val = takeValue();
      if (val === null || !val.trim()) {
        return { ok: false, error: "Missing value for --host." };
      }
      host = val.trim();
    } else if (flag === "--port") {
      const val = takeValue();
      if (val === null || !/^\d+$/.test(val.trim())) {
        return { ok: false, error: `Invalid --port value: ${JSON.stringify(val)}` };
      }
      const parsedPort = Number.parseInt(val.trim(), 10);
      if (!Number.isSafeInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
        return {
          ok: false,
          error: `Invalid --port value (must be 0..65535): ${JSON.stringify(val)}`,
        };
      }
      port = parsedPort;
    } else if (flag === "--allow-wiki-write") {
      if (inlineVal !== null) {
        return { ok: false, error: `Flag --allow-wiki-write does not take a value: ${rawArg}` };
      }
      allowWikiWrite = true;
    } else if (flag === "--sqlite-path") {
      const val = takeValue();
      if (val === null || !val.trim()) {
        return { ok: false, error: "Missing value for --sqlite-path." };
      }
      sqlitePath = val.trim();
    } else {
      return { ok: false, error: `Unknown argument: ${rawArg}` };
    }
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
            "Standalone Zero-RAG Enterprise LLM Wiki (SQLite WAL+FTS5 / PG16 + Obsidian Vault + 4-Signal Graph + 3-Layer Merge + 2-Stage Lint + SKILL.md Export)",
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
    configureRuntimeLogging("MeowWiki", { level: "INFO" });
    assertSingleWorkerForSqlite({
      databaseUrl: env["DATABASE_URL"] ?? null,
      sqlitePath: args.sqlitePath,
      env,
    });
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    const app = createWikiOnlyApp(wikiSvc, { allowWikiWrite: args.allowWikiWrite });
    await app.listen({ host: args.host, port: args.port });
    return 0;
  }

  if (args.cmd === "mcp-stdio") {
    // Strictly stderr logging — zero stdout pollution on MCP JSON-RPC stdio!
    configureRuntimeLogging("MeowWiki", { level: "INFO" });
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    const mcp = buildStandaloneWikiMcpServer(wikiSvc, { allowWikiWrite: args.allowWikiWrite });
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(CLI_USAGE);
  return 1;
}

function checkIsDirectEntry(): boolean {
  if (typeof process === "undefined" || !process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (checkIsDirectEntry()) {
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
