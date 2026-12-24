#!/usr/bin/env node
/**
 * CLI entrypoint (`meowrag serve` | `meowrag mcp-stdio` | `meowrag version`).
 *
 * Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
 * Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url http://127.0.0.1:8020`.
 */

import { parseArgs } from "node:util";

import {
  OpenAICompatibleConfig,
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
  resolveLlmProviderMode,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { RAGSettings, type ChunkStrategyKind } from "./config.js";
import type { EmbeddingProvider } from "./domain/protocols.js";
import { MockEmbeddingProvider } from "./gateway/mock-provider.js";
import { OpenAICompatibleRAGEmbedding } from "./gateway/openai-compat.js";
import { reindexCorpus } from "./ingestion/reindex.js";
import { SQLiteKnowledgeStore } from "./storage/sqlite-store.js";
import { createApp } from "./transports/app.js";
import { ServiceContainer } from "./transports/container.js";
import { buildMcpServer } from "./transports/mcp/server.js";
import { MEOWRAG_VERSION } from "./version.js";

export interface ParsedCliArgs {
  command: "version" | "help" | "serve" | "mcp-stdio" | "reindex";
  host: string;
  port: number;
  sqlitePath: string | null;
  wikiUrl: string | null;
  sourceSqlite?: string | null;
  targetSqlite?: string | null;
  tenantIds?: string[];
  chunkStrategy?: ChunkStrategyKind;
  dryRun?: boolean;
}

const CLI_USAGE = [
  "Usage: meowrag <command> [options]",
  "",
  "Commands:",
  "  serve [host] [port]   Run unified HTTP REST + SSE + MCP server",
  "  mcp-stdio             Run standard MCP Stdio server (logs to stderr only)",
  "  reindex               Blue-green re-index SQLite corpus with active embedding model",
  "  version               Print MeowRAG version",
  "",
  "Options:",
  "  --host <host>             Bind host for `serve` (default: 127.0.0.1)",
  "  --port <port>             Bind port for `serve` (default: 8000)",
  "  --sqlite-path <path>      SQLite WAL persistence path",
  "  --wiki-url <url>          Optional external MeowWiki base URL",
  "  --source-sqlite <path>    Source SQLite DB path for `reindex`",
  "  --target-sqlite <path>    Target SQLite DB path for `reindex`",
  "  --tenant-id <id>          Tenant ID(s) to reindex (comma-separated, default: tenant_default)",
  "  --chunk-strategy <name>   Chunking strategy: recursive|parent_child|sentence_window|semantic",
  "  --dry-run                 Scan & chunk without writing target store",
  "  -v, --version             Print MeowRAG version",
  "  -h, --help                Show this help message",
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

export function parseCliArgs(
  argv: readonly string[],
  options: { defaultHost?: string; defaultPort?: number } = {},
): ParsedCliArgs {
  const defaultHost = options.defaultHost ?? "127.0.0.1";
  const defaultPort = options.defaultPort ?? 8000;
  const { values, positionals } = parseArgs({
    args: [...argv],
    strict: true,
    allowPositionals: true,
    options: {
      host: { type: "string" },
      port: { type: "string" },
      "sqlite-path": { type: "string" },
      "wiki-url": { type: "string" },
      "source-sqlite": { type: "string" },
      "target-sqlite": { type: "string" },
      "tenant-id": { type: "string" },
      "chunk-strategy": { type: "string" },
      "dry-run": { type: "boolean" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help || positionals[0] === "help") {
    return {
      command: "help",
      host: defaultHost,
      port: defaultPort,
      sqlitePath: null,
      wikiUrl: null,
    };
  }

  const first = positionals[0];
  if (values.version || first === "version" || argv.length === 0) {
    return {
      command: "version",
      host: defaultHost,
      port: defaultPort,
      sqlitePath: null,
      wikiUrl: null,
    };
  }

  if (first !== "serve" && first !== "mcp-stdio" && first !== "reindex") {
    throw new Error(
      `Unknown subcommand: ${JSON.stringify(first)}. Expected one of: serve, mcp-stdio, reindex, version.`,
    );
  }

  if (first === "reindex") {
    const rawTenants = (values["tenant-id"] ?? "tenant_default")
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const rawStrategy = (values["chunk-strategy"] ?? "recursive").trim();
    const validStrategies: readonly ChunkStrategyKind[] = [
      "recursive",
      "parent_child",
      "sentence_window",
      "semantic",
    ];
    if (!validStrategies.includes(rawStrategy as ChunkStrategyKind)) {
      throw new Error(`Invalid --chunk-strategy: ${JSON.stringify(rawStrategy)}`);
    }
    return {
      command: "reindex",
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: null,
      sourceSqlite: values["source-sqlite"] ?? null,
      targetSqlite: values["target-sqlite"] ?? null,
      tenantIds: rawTenants.length > 0 ? rawTenants : ["tenant_default"],
      chunkStrategy: rawStrategy as ChunkStrategyKind,
      dryRun: Boolean(values["dry-run"]),
    };
  }

  const command: "serve" | "mcp-stdio" = first;
  const subPositionals = positionals.slice(1);

  if (command === "mcp-stdio") {
    if (values.host !== undefined || values.port !== undefined) {
      throw new Error("Options --host and --port are only supported for the 'serve' subcommand.");
    }
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: values["wiki-url"] ?? null,
    };
  }

  const resolvedHost = values.host ?? subPositionals[0] ?? defaultHost;
  let resolvedPort = defaultPort;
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

async function runServe(parsed: ParsedCliArgs, cfg: RAGSettings): Promise<void> {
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
    assertSingleWorkerForSqlite({ databaseUrl: null, sqlitePath: resolvedDb });
    container = await ServiceContainer.createLocalOffline({
      storageMode: "sqlite",
      sqlitePath: resolvedDb,
      auxRetriever: resolvedWiki ? "wiki_hot_brain" : "none",
      wikiBaseUrl: resolvedWiki,
    });
  }

  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const app = createApp(container, {
    allowedOrigins: cfg.cors_allowed_origins.length > 0 ? cfg.cors_allowed_origins : undefined,
    environment: cfg.environment,
  });
  await app.listen({ host: parsed.host, port: parsed.port });
  logger.info("MeowRAG HTTP+SSE+MCP server listening", {
    host: parsed.host,
    port: parsed.port,
  });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info("MeowRAG received shutdown signal; draining", { signal });
    try {
      await app.close();
    } finally {
      process.exit(0);
    }
  };
  process.once("SIGINT", () => {
    void shutdown("SIGINT");
  });
  process.once("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

async function runMcpStdio(parsed: ParsedCliArgs): Promise<void> {
  // CRITICAL for MCP Stdio: route ALL structured JSON logs to stderr so stdout carries pure JSON-RPC only!
  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const cfg = RAGSettings.fromEnv();
  const resolvedDb =
    parsed.sqlitePath ||
    cfg.sqlite_path ||
    (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim() ||
    ".meowrag_state.db";
  const resolvedWiki = parsed.wikiUrl ?? cfg.meowwiki_url;
  const container = await ServiceContainer.createLocalOffline({
    storageMode: "sqlite",
    sqlitePath: resolvedDb,
    auxRetriever: resolvedWiki ? "wiki_hot_brain" : "none",
    wikiBaseUrl: resolvedWiki,
  });
  const mcp = buildMcpServer(container);
  const transport = new StdioServerTransport();
  await mcp.connect(transport);
  logger.info("MeowRAG MCP stdio transport connected", { sqlite_path: resolvedDb });

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info("MeowRAG MCP stdio shutting down", { signal });
    try {
      await mcp.close();
      await container.shutdown();
    } finally {
      process.exit(0);
    }
  };
  process.once("SIGINT", () => {
    void shutdown("SIGINT");
  });
  process.once("SIGTERM", () => {
    void shutdown("SIGTERM");
  });
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const preview = parseCliArgs(argv);
  if (preview.command === "help") {
    process.stdout.write(`${CLI_USAGE}\n`);
    return;
  }
  if (preview.command === "version") {
    process.stdout.write(`meowrag ${MEOWRAG_VERSION}\n`);
    return;
  }
  if (preview.command === "serve") {
    const cfg = RAGSettings.fromEnv();
    const parsed = parseCliArgs(argv, { defaultHost: cfg.host, defaultPort: cfg.port });
    await runServe(parsed, cfg);
    return;
  }
  if (preview.command === "mcp-stdio") {
    await runMcpStdio(preview);
    return;
  }
  if (preview.command === "reindex") {
    if (!preview.sourceSqlite || !preview.targetSqlite) {
      throw new Error("`meowrag reindex` requires --source-sqlite and --target-sqlite.");
    }
    const cfg = RAGSettings.fromEnv();
    const embedding: EmbeddingProvider =
      resolveLlmProviderMode() === "openai_compat"
        ? new OpenAICompatibleRAGEmbedding(OpenAICompatibleConfig.fromEnv(), {
            queryInstruction: cfg.embedding_query_instruction,
            documentInstruction: cfg.embedding_document_instruction,
            taskTypeMode: cfg.embedding_task_type_mode,
          })
        : new MockEmbeddingProvider();
    const srcStore = new SQLiteKnowledgeStore(preview.sourceSqlite);
    const dstStore = new SQLiteKnowledgeStore(preview.targetSqlite);
    try {
      const report = await reindexCorpus({
        sourceDocStore: srcStore,
        targetDocStore: dstStore,
        newEmbedding: embedding,
        tenantIds: preview.tenantIds ?? ["tenant_default"],
        chunkStrategy: preview.chunkStrategy ?? "recursive",
        dryRun: Boolean(preview.dryRun),
      });
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } finally {
      srcStore.close();
      dstStore.close();
    }
  }
}

if (isMainCliEntry(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`MeowRAG fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
