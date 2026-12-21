#!/usr/bin/env node
/**
 * CLI entrypoint (`meowrag serve` | `meowrag mcp-stdio` | `meowrag version`).
 *
 * Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
 * Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url http://127.0.0.1:8020`.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";

import { assertSingleWorkerForSqlite, configureRuntimeLogging } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { RAGSettings } from "./config.js";
import { createApp } from "./transports/app.js";
import { ServiceContainer } from "./transports/container.js";
import { buildMcpServer } from "./transports/mcp/server.js";
import { MEOWRAG_VERSION } from "./version.js";

export interface ParsedCliArgs {
  command: "version" | "serve" | "mcp-stdio";
  host: string;
  port: number;
  sqlitePath: string | null;
  wikiUrl: string | null;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const args = [...argv];
  const first = args[0];
  if (!first || first === "version" || first === "--version" || first === "-v") {
    return { command: "version", host: "127.0.0.1", port: 8000, sqlitePath: null, wikiUrl: null };
  }

  let command: "version" | "serve" | "mcp-stdio";
  if (first === "serve" || first === "mcp-stdio") {
    command = first;
    args.shift();
  } else {
    throw new Error(
      `Unknown subcommand: ${JSON.stringify(first)}. Expected one of: serve, mcp-stdio, version.`,
    );
  }

  let host: string | null = null;
  let port: number | null = null;
  let sqlitePath: string | null = null;
  let wikiUrl: string | null = null;
  const positional: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const rawTok = args[i]!;
    const eqIdx = rawTok.startsWith("--") ? rawTok.indexOf("=") : -1;
    const flag = eqIdx > 2 ? rawTok.slice(0, eqIdx) : rawTok;
    const eqVal = eqIdx > 2 ? rawTok.slice(eqIdx + 1) : null;
    const takeVal = (): string | undefined => (eqVal !== null ? eqVal : args[++i]);

    if (flag === "--host") {
      const val = takeVal();
      if (val !== undefined) host = val;
    } else if (flag === "--port") {
      const val = takeVal();
      if (val !== undefined) port = Number.parseInt(val, 10);
    } else if (flag === "--sqlite-path") {
      const val = takeVal();
      if (val !== undefined) sqlitePath = val;
    } else if (flag === "--wiki-url") {
      const val = takeVal();
      if (val !== undefined) wikiUrl = val;
    } else if (!rawTok.startsWith("-")) {
      positional.push(rawTok);
    }
  }

  let resolvedPort = 8000;
  if (port !== null && !Number.isNaN(port)) {
    resolvedPort = port;
  } else if (positional[1] !== undefined) {
    const posPort = Number.parseInt(positional[1], 10);
    if (!Number.isNaN(posPort)) {
      resolvedPort = posPort;
    }
  }

  return {
    command,
    host: host ?? positional[0] ?? "127.0.0.1",
    port: resolvedPort,
    sqlitePath,
    wikiUrl,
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

let isDirectRun = false;
if (process.argv[1]) {
  try {
    isDirectRun =
      fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    isDirectRun = false;
  }
}

if (isDirectRun) {
  main().catch((err) => {
    process.stderr.write(`MeowRAG fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
