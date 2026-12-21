#!/usr/bin/env node
/**
 * CLI entrypoint (`meowrag serve` | `meowrag mcp-stdio` | `meowrag version`).
 *
 * Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
 * Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url http://127.0.0.1:8020`.
 */

import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { RAGSettings } from "./config.js";
import { createApp } from "./transports/app.js";
import { ServiceContainer } from "./transports/container.js";
import { buildMcpServer } from "./transports/mcp/server.js";
import { MEOWRAG_VERSION } from "./version.js";

export interface ParsedCliArgs {
  command: "version" | "help" | "serve" | "mcp-stdio";
  host: string;
  port: number;
  sqlitePath: string | null;
  wikiUrl: string | null;
}

const CLI_USAGE = [
  "Usage: meowrag <command> [options]",
  "",
  "Commands:",
  "  serve [host] [port]   Run unified HTTP REST + SSE + MCP server",
  "  mcp-stdio             Run standard MCP Stdio server (logs to stderr only)",
  "  version               Print MeowRAG version",
  "",
  "Options:",
  "  --host <host>         Bind host for `serve` (default: 127.0.0.1)",
  "  --port <port>         Bind port for `serve` (default: 8000)",
  "  --sqlite-path <path>  SQLite WAL persistence path",
  "  --wiki-url <url>      Optional external MeowWiki base URL",
  "  -v, --version         Print MeowRAG version",
  "  -h, --help            Show this help message",
].join("\n");

function parsePortValue(raw: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid port value: ${JSON.stringify(raw)}. Expected integer 0..65535.`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid port value: ${JSON.stringify(raw)}. Expected integer 0..65535.`);
  }
  return parsed;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const { values, positionals } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: true,
    options: {
      host: { type: "string" },
      port: { type: "string" },
      "sqlite-path": { type: "string" },
      "wiki-url": { type: "string" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help || positionals[0] === "help") {
    return { command: "help", host: "127.0.0.1", port: 8000, sqlitePath: null, wikiUrl: null };
  }

  const first = positionals[0];
  if (values.version || first === "version" || argv.length === 0) {
    return { command: "version", host: "127.0.0.1", port: 8000, sqlitePath: null, wikiUrl: null };
  }

  if (first !== "serve" && first !== "mcp-stdio") {
    throw new Error(
      `Unknown subcommand: ${JSON.stringify(first)}. Expected one of: serve, mcp-stdio, version.`,
    );
  }

  const command: "serve" | "mcp-stdio" = first;
  const subPositionals = positionals.slice(1);

  if (command === "mcp-stdio") {
    if (values.host !== undefined || values.port !== undefined) {
      throw new Error("Options --host and --port are only supported for the 'serve' subcommand.");
    }
    return {
      command,
      host: "127.0.0.1",
      port: 8000,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: values["wiki-url"] ?? null,
    };
  }

  const resolvedHost = values.host ?? subPositionals[0] ?? "127.0.0.1";
  let resolvedPort = 8000;
  if (values.port !== undefined) {
    resolvedPort = parsePortValue(values.port);
  } else if (subPositionals[1] !== undefined) {
    resolvedPort = parsePortValue(subPositionals[1]);
  }

  return {
    command,
    host: resolvedHost,
    port: resolvedPort,
    sqlitePath: values["sqlite-path"] ?? null,
    wikiUrl: values["wiki-url"] ?? null,
  };
}

async function runServe(parsed: ParsedCliArgs): Promise<void> {
  const cfg = RAGSettings.fromEnv();
  const resolvedWiki = parsed.wikiUrl ?? cfg.meowwiki_url;
  let container: ServiceContainer;

  if (cfg.database_url && !parsed.sqlitePath) {
    container = await ServiceContainer.createFromSettings(
      cfg.withUpdates({ meowwiki_url: resolvedWiki }),
      { ensurePgSchema: true },
    );
  } else {
    const resolvedDb =
      parsed.sqlitePath ||
      cfg.sqlite_path ||
      (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim() ||
      ".meowrag_state.db";
    assertSingleWorkerForSqlite({ databaseUrl: cfg.database_url, sqlitePath: resolvedDb });
    container = await ServiceContainer.createLocalOffline({
      storageMode: "sqlite",
      sqlitePath: resolvedDb,
      auxRetriever: resolvedWiki ? "wiki_hot_brain" : "none",
      wikiBaseUrl: resolvedWiki,
    });
  }

  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const app = createApp(container);
  await app.listen({ host: parsed.host, port: parsed.port });
  logger.info("MeowRAG HTTP+SSE+MCP server listening", {
    host: parsed.host,
    port: parsed.port,
  });

  const shutdown = async () => {
    await app.close();
    process.exit(0);
  };
  process.once("SIGINT", () => {
    void shutdown();
  });
  process.once("SIGTERM", () => {
    void shutdown();
  });
}

async function runMcpStdio(parsed: ParsedCliArgs): Promise<void> {
  // CRITICAL for MCP Stdio: route ALL structured JSON logs to stderr so stdout carries pure JSON-RPC only!
  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const resolvedDb =
    parsed.sqlitePath ||
    (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim() ||
    ".meowrag_state.db";
  const container = await ServiceContainer.createLocalOffline({
    storageMode: "sqlite",
    sqlitePath: resolvedDb,
    auxRetriever: parsed.wikiUrl ? "wiki_hot_brain" : "none",
    wikiBaseUrl: parsed.wikiUrl,
  });
  const mcp = buildMcpServer(container);
  const transport = new StdioServerTransport();
  await mcp.connect(transport);
  logger.info("MeowRAG MCP stdio transport connected", { sqlite_path: resolvedDb });
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const parsed = parseCliArgs(argv);
  if (parsed.command === "help") {
    process.stdout.write(`${CLI_USAGE}\n`);
    return;
  }
  if (parsed.command === "version") {
    process.stdout.write(`meowrag ${MEOWRAG_VERSION}\n`);
    return;
  }
  if (parsed.command === "serve") {
    await runServe(parsed);
    return;
  }
  if (parsed.command === "mcp-stdio") {
    await runMcpStdio(parsed);
  }
}

if (isMainCliEntry(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`MeowRAG fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
