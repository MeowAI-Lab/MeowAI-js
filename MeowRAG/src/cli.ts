#!/usr/bin/env node
/**
 * CLI entrypoint (`meowrag serve` | `mcp-stdio` | `ingest` | `query` | `doctor` | `reindex` | `eval` | `export-training` | `version`).
 *
 * Pure Enterprise Agentic RAG service CLI (zero bundled business corpus).
 * Connect to standalone `MeowWiki` (`:8020`) via `--wiki-url` and `MeowOntology` (`:8050`) via `--ontology-url`.
 */

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";

import {
  OpenAICompatibleConfig,
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
  resolveLlmProviderMode,
  runStaticPreflight,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { RAGSettings, type ChunkStrategyKind } from "./config.js";
import { RequestContext } from "./domain/context.js";
import { QueryRequestSchema } from "./domain/models.js";
import type { EmbeddingProvider } from "./domain/protocols.js";
import {
  exportRagasJsonl,
  loadGoldenDataset,
  runGoldenEvaluation,
} from "./evals/runner.js";
import {
  buildRaftDataset,
  buildSearchR1Trajectories,
  exportJsonlRecords,
  type RAFTInputItem,
} from "./evals/training-export.js";
import { MockEmbeddingProvider } from "./gateway/mock-provider.js";
import { OpenAICompatibleRAGEmbedding } from "./gateway/openai-compat.js";
import { validateEmbeddingProvider } from "./ingestion/embedding-guard.js";
import { reindexCorpus } from "./ingestion/reindex.js";
import {
  ingestCatalogRows,
  ingestFaqRows,
  parseCsvDictRows,
} from "./ingestion/tabular-ingestor.js";
import { createIngestionJob } from "./ingestion/worker.js";
import { FeedbackStore } from "./observability/flywheel.js";
import { SQLiteKnowledgeStore } from "./storage/sqlite-store.js";
import { createApp } from "./transports/app.js";
import { ServiceContainer, type AuxRetrieverKind } from "./transports/container.js";
import { buildMcpServer } from "./transports/mcp/server.js";
import { MEOWRAG_VERSION } from "./version.js";

export type CliCommandName =
  | "version"
  | "help"
  | "info"
  | "serve"
  | "mcp-stdio"
  | "ingest"
  | "query"
  | "search"
  | "grep"
  | "doctor"
  | "reindex"
  | "eval"
  | "export-training";

export interface ParsedCliArgs {
  command: CliCommandName;
  host: string;
  port: number;
  sqlitePath: string | null;
  wikiUrl: string | null;
  ontologyUrl?: string | null;
  auxRetriever?: AuxRetrieverKind | null;
  // ingest
  inputPath?: string | null;
  category?: string | null;
  aclRoles?: string[];
  tabularMode?: "none" | "faq" | "catalog";
  questionCol?: string;
  answerCol?: string;
  // query / search / grep
  question?: string;
  pattern?: string;
  docIds?: string[];
  topK?: number;
  searchOnly?: boolean;
  // doctor
  checkRemote?: boolean;
  // reindex
  sourceSqlite?: string | null;
  targetSqlite?: string | null;
  tenantIds?: string[];
  chunkStrategy?: ChunkStrategyKind;
  dryRun?: boolean;
  // eval
  dataset?: string | null;
  baselinePassRate?: number | null;
  baselineCost?: number | null;
  exportRagas?: string | null;
  // export-training
  exportMode?: "search_r1" | "raft";
  outputPath?: string | null;
  inputJsonl?: string | null;
  oracleProb?: number;
  limit?: number;
}

const CLI_USAGE = [
  "Usage: meowrag <command> [options]",
  "",
  "Commands:",
  "  serve [host] [port]   Run unified HTTP REST + SSE + MCP server",
  "  mcp-stdio             Run standard MCP Stdio server (logs to stderr only)",
  "  ingest                Offline batch ingest files, directories, or CSV/FAQ tables",
  "  query <question>      Run offline retrieval or full RAG query (supports -p/--prompt)",
  "  search <query>        Run hybrid retrieval search against local SQLite KB",
  "  grep <pattern>        Run safe regex/substring grep across local SQLite KB documents",
  "  info                  Print MeowRAG runtime, storage, and configuration summary as JSON",
  "  doctor                Verify config, embedding ping/dim, provenance, storage & remote services",
  "  reindex               Blue-green re-index SQLite corpus with active embedding model",
  "  eval                  Run offline golden JSONL evaluation & Keep/Revert ratchet",
  "  export-training       Export Search-R1 RL trajectories or RAFT SFT JSONL datasets",
  "  version               Print MeowRAG version",
  "",
  "Common Options:",
  "  --host <host>             Bind host for `serve` (default: 127.0.0.1)",
  "  --port <port>             Bind port for `serve` (default: 8000)",
  "  -p, --prompt <text>       Headless prompt/query alias for `query`/`search`",
  "  --sqlite-path <path>      SQLite WAL persistence path",
  "  --wiki-url <url>          Optional external MeowWiki base URL (:8020)",
  "  --ontology-url <url>      Optional external MeowOntology base URL (:8050)",
  "  --aux-retriever <kind>    none|graph_rag|page_index|wiki_hot_brain",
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

function parseAuxRetriever(raw: string | undefined): AuxRetrieverKind | null {
  if (!raw) return null;
  const val = raw.trim();
  if (val === "none" || val === "graph_rag" || val === "page_index" || val === "wiki_hot_brain") {
    return val;
  }
  throw new Error(`Invalid --aux-retriever: ${JSON.stringify(raw)}`);
}

function resolveAuxKind(explicit: AuxRetrieverKind | null | undefined, wikiUrl: string | null): AuxRetrieverKind {
  if (explicit) return explicit;
  return wikiUrl ? "wiki_hot_brain" : "none";
}

function walkFiles(targetPath: string): string[] {
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  const out: string[] = [];
  const visit = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name.startsWith(".")) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (entry.isFile()) out.push(full);
    }
  };
  visit(targetPath);
  return out;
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
      "ontology-url": { type: "string" },
      "aux-retriever": { type: "string" },
      path: { type: "string" },
      category: { type: "string" },
      "acl-roles": { type: "string" },
      "tabular-mode": { type: "string" },
      "question-col": { type: "string" },
      "answer-col": { type: "string" },
      "top-k": { type: "string" },
      "search-only": { type: "boolean" },
      prompt: { type: "string", short: "p" },
      pattern: { type: "string" },
      "doc-id": { type: "string" },
      "check-remote": { type: "boolean" },
      "source-sqlite": { type: "string" },
      "target-sqlite": { type: "string" },
      "tenant-id": { type: "string" },
      "chunk-strategy": { type: "string" },
      "dry-run": { type: "boolean" },
      dataset: { type: "string" },
      "baseline-pass-rate": { type: "string" },
      "baseline-cost": { type: "string" },
      "export-ragas": { type: "string" },
      mode: { type: "string" },
      output: { type: "string" },
      "input-jsonl": { type: "string" },
      "oracle-prob": { type: "string" },
      limit: { type: "string" },
      version: { type: "boolean", short: "v" },
      help: { type: "boolean", short: "h" },
    },
  });

  if (values.help || positionals[0] === "help") {
    return { command: "help", host: defaultHost, port: defaultPort, sqlitePath: null, wikiUrl: null };
  }

  const first = positionals[0];
  if (values.version || first === "version" || argv.length === 0) {
    return { command: "version", host: defaultHost, port: defaultPort, sqlitePath: null, wikiUrl: null };
  }

  const validCmds = new Set<CliCommandName>([
    "info",
    "serve",
    "mcp-stdio",
    "ingest",
    "query",
    "search",
    "grep",
    "doctor",
    "reindex",
    "eval",
    "export-training",
  ]);
  if (!first || !validCmds.has(first as CliCommandName)) {
    throw new Error(
      `Unknown subcommand: ${JSON.stringify(first)}. Expected one of: serve, mcp-stdio, ingest, query, search, grep, info, doctor, reindex, eval, export-training, version.`,
    );
  }

  const command = first as CliCommandName;
  const subPositionals = positionals.slice(1);
  const rawTenants = (values["tenant-id"] ?? "tenant_default")
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
  const tenantIds = rawTenants.length > 0 ? rawTenants : ["tenant_default"];
  const aclRoles = (values["acl-roles"] ?? "public")
    .split(",")
    .map((r) => r.trim())
    .filter(Boolean);

  if (command === "reindex") {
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
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: null,
      sourceSqlite: values["source-sqlite"] ?? null,
      targetSqlite: values["target-sqlite"] ?? null,
      tenantIds,
      chunkStrategy: rawStrategy as ChunkStrategyKind,
      dryRun: Boolean(values["dry-run"]),
    };
  }

  if (command === "ingest") {
    const tabMode = (values["tabular-mode"] ?? "none").trim();
    if (tabMode !== "none" && tabMode !== "faq" && tabMode !== "catalog") {
      throw new Error(`Invalid --tabular-mode: ${JSON.stringify(tabMode)}`);
    }
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? ".meowrag_state.db",
      wikiUrl: null,
      inputPath: values.path ?? subPositionals[0] ?? null,
      tenantIds,
      category: values.category ?? "general",
      aclRoles: aclRoles.length > 0 ? aclRoles : ["public"],
      tabularMode: tabMode,
      questionCol: values["question-col"] ?? "question",
      answerCol: values["answer-col"] ?? "answer",
    };
  }

  if (command === "info") {
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: values["wiki-url"] ?? null,
      ontologyUrl: values["ontology-url"] ?? null,
    };
  }

  if (command === "query") {
    const promptVal = values.prompt?.trim();
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? ".meowrag_state.db",
      wikiUrl: null,
      question: promptVal || subPositionals.join(" ").trim(),
      tenantIds,
      aclRoles: aclRoles.length > 0 ? aclRoles : ["public"],
      topK: Math.max(1, Number.parseInt(values["top-k"] ?? "5", 10) || 5),
      category: values.category ?? null,
      searchOnly: Boolean(values["search-only"]),
    };
  }

  if (command === "search") {
    const promptVal = values.prompt?.trim();
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? ".meowrag_state.db",
      wikiUrl: null,
      question: promptVal || subPositionals.join(" ").trim(),
      tenantIds,
      aclRoles: aclRoles.length > 0 ? aclRoles : ["public"],
      topK: Math.max(1, Number.parseInt(values["top-k"] ?? "5", 10) || 5),
      category: values.category ?? null,
      searchOnly: true,
    };
  }

  if (command === "grep") {
    const patternVal = values.pattern?.trim() || values.prompt?.trim() || subPositionals.join(" ").trim();
    const docIds = values["doc-id"]
      ? values["doc-id"]
          .split(",")
          .map((d) => d.trim())
          .filter(Boolean)
      : undefined;
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? ".meowrag_state.db",
      wikiUrl: null,
      pattern: patternVal,
      ...(docIds && docIds.length > 0 ? { docIds } : {}),
      tenantIds,
      aclRoles: aclRoles.length > 0 ? aclRoles : ["public"],
      limit: Math.max(1, Number.parseInt(values.limit ?? "20", 10) || 20),
    };
  }

  if (command === "doctor") {
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: values["wiki-url"] ?? null,
      ontologyUrl: values["ontology-url"] ?? null,
      checkRemote: Boolean(values["check-remote"]),
    };
  }

  if (command === "eval") {
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: null,
      dataset: values.dataset ?? null,
      topK: Math.max(1, Number.parseInt(values["top-k"] ?? "5", 10) || 5),
      baselinePassRate:
        values["baseline-pass-rate"] !== undefined
          ? Number.parseFloat(values["baseline-pass-rate"])
          : null,
      baselineCost:
        values["baseline-cost"] !== undefined ? Number.parseFloat(values["baseline-cost"]) : null,
      exportRagas: values["export-ragas"] ?? null,
    };
  }

  if (command === "export-training") {
    const modeRaw = (values.mode ?? "").trim();
    if (modeRaw !== "search_r1" && modeRaw !== "raft") {
      throw new Error("`meowrag export-training` requires --mode search_r1|raft.");
    }
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: null,
      exportMode: modeRaw,
      outputPath: values.output ?? null,
      inputJsonl: values["input-jsonl"] ?? null,
      tenantIds,
      oracleProb:
        values["oracle-prob"] !== undefined ? Number.parseFloat(values["oracle-prob"]) : 0.8,
      limit: Math.max(1, Number.parseInt(values.limit ?? "500", 10) || 500),
    };
  }

  if (command === "mcp-stdio") {
    if (values.host !== undefined || values.port !== undefined) {
      throw new Error("Options --host and --port are only supported for the 'serve' subcommand.");
    }
    const ontologyUrl = values["ontology-url"] ?? undefined;
    const auxRetriever = parseAuxRetriever(values["aux-retriever"]) ?? undefined;
    return {
      command,
      host: defaultHost,
      port: defaultPort,
      sqlitePath: values["sqlite-path"] ?? null,
      wikiUrl: values["wiki-url"] ?? null,
      ...(ontologyUrl !== undefined ? { ontologyUrl } : {}),
      ...(auxRetriever !== undefined ? { auxRetriever } : {}),
    };
  }

  const resolvedHost = values.host ?? subPositionals[0] ?? defaultHost;
  let resolvedPort = defaultPort;
  if (values.port !== undefined) {
    resolvedPort = parsePortValue(values.port);
  } else if (subPositionals[1] !== undefined) {
    resolvedPort = parsePortValue(subPositionals[1]);
  }
  const ontologyUrl = values["ontology-url"] ?? undefined;
  const auxRetriever = parseAuxRetriever(values["aux-retriever"]) ?? undefined;

  return {
    command: "serve",
    host: resolvedHost,
    port: resolvedPort,
    sqlitePath: values["sqlite-path"] ?? null,
    wikiUrl: values["wiki-url"] ?? null,
    ...(ontologyUrl !== undefined ? { ontologyUrl } : {}),
    ...(auxRetriever !== undefined ? { auxRetriever } : {}),
  };
}

async function runServe(parsed: ParsedCliArgs, cfg: RAGSettings): Promise<void> {
  const resolvedWiki = parsed.wikiUrl ?? cfg.meowwiki_url;
  const resolvedOnto = parsed.ontologyUrl ?? cfg.meowontology_url;
  const resolvedAux = resolveAuxKind(parsed.auxRetriever, resolvedWiki);
  const usePostgres = Boolean(cfg.database_url && !parsed.sqlitePath);
  let effectiveCfg: RAGSettings;

  if (usePostgres) {
    effectiveCfg = cfg.withUpdates({
      meowwiki_url: resolvedWiki,
      meowontology_url: resolvedOnto,
    });
  } else {
    const resolvedDb =
      parsed.sqlitePath ||
      cfg.sqlite_path ||
      (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim() ||
      ".meowrag_state.db";
    assertSingleWorkerForSqlite({ databaseUrl: null, sqlitePath: resolvedDb });
    effectiveCfg = cfg.withUpdates({
      database_url: null,
      sqlite_path: resolvedDb,
      meowwiki_url: resolvedWiki,
      meowontology_url: resolvedOnto,
    });
  }

  const container = await ServiceContainer.createFromSettings(effectiveCfg, {
    auxRetriever: resolvedAux,
    ensurePgSchema: usePostgres,
  });

  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const hasExplicitCorsEnv = Boolean(
    process.env["MEOWRAG_CORS_ALLOWED_ORIGINS"]?.trim() ||
      process.env["MEOW_CORS_ALLOWED_ORIGINS"]?.trim(),
  );
  const app = createApp(container, {
    allowedOrigins:
      hasExplicitCorsEnv && cfg.cors_allowed_origins.length > 0
        ? cfg.cors_allowed_origins
        : undefined,
    environment: cfg.environment,
    enableAtomicApis: cfg.enable_atomic_apis,
  });
  try {
    await container.startup();
    await app.listen({ host: parsed.host, port: parsed.port });
  } catch (err) {
    await container.shutdown();
    throw err;
  }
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
  const logger = configureRuntimeLogging("MeowRAG", { level: "INFO" });
  const cfg = RAGSettings.fromEnv();
  const resolvedWiki = parsed.wikiUrl ?? cfg.meowwiki_url;
  const resolvedOnto = parsed.ontologyUrl ?? cfg.meowontology_url;
  const resolvedAux = resolveAuxKind(parsed.auxRetriever, resolvedWiki);
  const usePostgres = Boolean(cfg.database_url && !parsed.sqlitePath);
  const resolvedDb =
    parsed.sqlitePath ||
    cfg.sqlite_path ||
    (process.env["MEOWRAG_SQLITE_PATH"] ?? "").trim() ||
    ".meowrag_state.db";

  let effectiveCfg: RAGSettings;
  if (usePostgres) {
    effectiveCfg = cfg.withUpdates({
      meowwiki_url: resolvedWiki,
      meowontology_url: resolvedOnto,
    });
  } else {
    assertSingleWorkerForSqlite({ databaseUrl: null, sqlitePath: resolvedDb });
    effectiveCfg = cfg.withUpdates({
      database_url: null,
      sqlite_path: resolvedDb,
      meowwiki_url: resolvedWiki,
      meowontology_url: resolvedOnto,
    });
  }

  const container = await ServiceContainer.createFromSettings(effectiveCfg, {
    auxRetriever: resolvedAux,
    ensurePgSchema: usePostgres,
  });
  const mcp = buildMcpServer(container);
  const transport = new StdioServerTransport();
  try {
    await container.startup();
    await mcp.connect(transport);
  } catch (err) {
    await container.shutdown();
    throw err;
  }
  logger.info("MeowRAG MCP stdio transport connected", {
    storage: usePostgres ? "postgres" : "sqlite",
    sqlite_path: usePostgres ? null : resolvedDb,
  });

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

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const preview = parseCliArgs(argv);
  if (preview.command === "help") {
    process.stdout.write(`${CLI_USAGE}\n`);
    return 0;
  }
  if (preview.command === "version") {
    process.stdout.write(`meowrag ${MEOWRAG_VERSION}\n`);
    return 0;
  }
  if (preview.command === "info") {
    const cfg = RAGSettings.fromEnv();
    const resolvedSqlite = preview.sqlitePath ?? cfg.sqlite_path;
    const storageMode = cfg.database_url && !preview.sqlitePath
      ? "postgres"
      : resolvedSqlite
        ? "sqlite"
        : "memory";
    const payload = {
      service: "meowrag",
      version: MEOWRAG_VERSION,
      node_version: process.version,
      environment: cfg.environment,
      llm_provider_mode: resolveLlmProviderMode(),
      storage_mode: storageMode,
      sqlite_path: storageMode === "sqlite" ? resolvedSqlite : null,
      database_configured: Boolean(cfg.database_url),
      redis_configured: Boolean(cfg.redis_url),
      embedding_dimension: cfg.embedding_dimension,
      synthesis_mode: cfg.synthesis_mode,
      enable_atomic_apis: cfg.enable_atomic_apis,
      strict_xml_fence_all_tools: cfg.strict_xml_fence_all_tools,
      meowwiki_configured: Boolean(preview.wikiUrl ?? cfg.meowwiki_url),
      meowontology_configured: Boolean(preview.ontologyUrl ?? cfg.meowontology_url),
      commands: [
        "serve",
        "mcp-stdio",
        "ingest",
        "query",
        "search",
        "grep",
        "info",
        "doctor",
        "reindex",
        "eval",
        "export-training",
        "version",
      ],
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }
  if (preview.command === "serve") {
    const cfg = RAGSettings.fromEnv();
    const parsed = parseCliArgs(argv, { defaultHost: cfg.host, defaultPort: cfg.port });
    await runServe(parsed, cfg);
    return 0;
  }
  if (preview.command === "mcp-stdio") {
    await runMcpStdio(preview);
    return 0;
  }
  if (preview.command === "ingest") {
    if (!preview.inputPath || !fs.existsSync(preview.inputPath)) {
      process.stderr.write(`${JSON.stringify({ error: `Path not found: ${preview.inputPath}` })}\n`);
      return 1;
    }
    const dbPath = preview.sqlitePath ?? ".meowrag_state.db";
    const tenantId = preview.tenantIds?.[0] ?? "tenant_default";
    const roles = preview.aclRoles ?? ["public"];
    const category = preview.category ?? "general";
    const files = walkFiles(preview.inputPath);
    const container = await ServiceContainer.createLocalOffline({
      storageMode: "sqlite",
      sqlitePath: dbPath,
    });
    const ctx = new RequestContext({
      tenant_id: tenantId,
      user_id: "cli_ingest",
      acl_roles: [...roles, "admin"],
    });
    let indexed = 0;
    let skipped = 0;
    let failed = 0;
    const results: Array<Record<string, unknown>> = [];
    try {
      for (const fp of files) {
        const raw = fs.readFileSync(fp);
        const ext = path.extname(fp).toLowerCase();
        const docId = path.parse(fp).name || path.basename(fp);
        try {
          if (
            (preview.tabularMode === "faq" || preview.tabularMode === "catalog") &&
            (ext === ".csv" || ext === ".tsv" || ext === ".jsonl")
          ) {
            const rows: Array<Record<string, unknown>> =
              ext === ".jsonl"
                ? raw
                    .toString("utf8")
                    .split(/\r?\n/)
                    .filter((l) => l.trim())
                    .map((l) => JSON.parse(l) as Record<string, unknown>)
                : parseCsvDictRows(raw);
            const tres =
              preview.tabularMode === "faq"
                ? await ingestFaqRows({
                    ctx,
                    docId,
                    title: docId,
                    rows,
                    docStore: container.doc_store,
                    vectorIndex: container.vector_index,
                    embedding: container.embedding,
                    questionCol: preview.questionCol,
                    answerCol: preview.answerCol,
                    category,
                    aclRoles: roles,
                    router: container.router,
                  })
                : await ingestCatalogRows({
                    ctx,
                    docId,
                    title: docId,
                    rows,
                    docStore: container.doc_store,
                    vectorIndex: container.vector_index,
                    embedding: container.embedding,
                    category,
                    aclRoles: roles,
                  });
            indexed += 1;
            results.push({ file: fp, doc_id: tres.doc_id, action: tres.mode, chunks: tres.chunk_count });
          } else {
            const job = createIngestionJob({
              tenant_id: tenantId,
              doc_id: docId,
              title: docId,
              filename: path.basename(fp),
              raw_bytes: raw,
              category,
              acl_roles: roles,
              max_attempts: 1,
            });
            container.ingestion_queue.enqueue(job);
            const jres = await container.ingestion_worker.processJob(job.job_id);
            if (jres && jres["action"] === "indexed") indexed += 1;
            else if (jres && jres["action"] === "skipped_unchanged") skipped += 1;
            else failed += 1;
            results.push({ file: fp, doc_id: docId, result: jres });
          }
        } catch (err) {
          failed += 1;
          results.push({ file: fp, doc_id: docId, error: err instanceof Error ? err.message : String(err) });
        }
      }
      process.stdout.write(
        `${JSON.stringify(
          { sqlite_path: dbPath, tenant_id: tenantId, files_total: files.length, indexed, skipped, failed, results },
          null,
          2,
        )}\n`,
      );
      return failed > 0 && indexed === 0 ? 1 : 0;
    } finally {
      await container.shutdown();
    }
  }

  if (preview.command === "query" || preview.command === "search") {
    if (!preview.question) {
      throw new Error(
        `\`meowrag ${preview.command}\` requires a question/query string (positional or -p/--prompt).`,
      );
    }
    const dbPath = preview.sqlitePath ?? ".meowrag_state.db";
    const tenantId = preview.tenantIds?.[0] ?? "tenant_default";
    const container = await ServiceContainer.createLocalOffline({
      storageMode: "sqlite",
      sqlitePath: dbPath,
    });
    const ctx = new RequestContext({
      tenant_id: tenantId,
      user_id: `cli_${preview.command}`,
      acl_roles: preview.aclRoles ?? ["public"],
    });
    try {
      if (preview.command === "search" || preview.searchOnly) {
        const [items, ledger] = await container.retrieveEvidence(ctx, {
          query: preview.question,
          topK: preview.topK ?? 5,
          category: preview.category ?? null,
        });
        process.stdout.write(
          `${JSON.stringify(
            {
              mode: "search_only",
              query: preview.question,
              count: items.length,
              items: items.map((e) => ({
                doc_id: e.chunk.doc_id,
                chunk_id: e.chunk.chunk_id,
                score: e.score,
                page_no: e.chunk.page_no,
                line_range: `${e.chunk.start_line}-${e.chunk.end_line}`,
                content: e.chunk.content,
              })),
              retrieval_ledger: ledger,
            },
            null,
            2,
          )}\n`,
        );
      } else {
        const resp = await container.executeQuery(
          ctx,
          QueryRequestSchema.parse({
            question: preview.question,
            top_k: preview.topK ?? 5,
            category_filter: preview.category ?? null,
          }),
        );
        process.stdout.write(`${JSON.stringify(resp, null, 2)}\n`);
      }
      return 0;
    } finally {
      await container.shutdown();
    }
  }

  if (preview.command === "grep") {
    if (!preview.pattern) {
      throw new Error("`meowrag grep` requires a pattern (positional, --pattern, or -p).");
    }
    const dbPath = preview.sqlitePath ?? ".meowrag_state.db";
    const tenantId = preview.tenantIds?.[0] ?? "tenant_default";
    const container = await ServiceContainer.createLocalOffline({
      storageMode: "sqlite",
      sqlitePath: dbPath,
    });
    const ctx = new RequestContext({
      tenant_id: tenantId,
      user_id: "cli_grep",
      acl_roles: preview.aclRoles ?? ["public"],
    });
    try {
      const matches = await container.doc_store.grepDocuments(ctx, preview.pattern, {
        docIds: preview.docIds ?? null,
        limit: preview.limit ?? 20,
      });
      process.stdout.write(
        `${JSON.stringify(
          {
            pattern: preview.pattern,
            count: matches.length,
            matches,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    } finally {
      await container.shutdown();
    }
  }

  if (preview.command === "doctor") {
    const cfg = RAGSettings.fromEnv();
    const dbPath = preview.sqlitePath ?? cfg.sqlite_path ?? ":memory:";
    const wikiUrl = preview.wikiUrl ?? cfg.meowwiki_url;
    const ontoUrl = preview.ontologyUrl ?? cfg.meowontology_url;
    const checks: Array<Record<string, unknown>> = [];
    let healthy = true;
    const pf = runStaticPreflight({
      service: "meowrag",
      environment: cfg.environment,
      configuredEmbeddingDim: cfg.embedding_dimension,
    });
    if (!pf.ok) {
      healthy = false;
    }
    checks.push({ name: "startup_preflight", ok: pf.ok, report: pf });
    const container = await ServiceContainer.createLocalOffline({
      storageMode: dbPath !== ":memory:" ? "sqlite" : "memory",
      sqlitePath: dbPath,
      wikiBaseUrl: wikiUrl,
      ontologyBaseUrl: ontoUrl,
    });
    try {
      try {
        await validateEmbeddingProvider(container.embedding);
        checks.push({
          name: "embedding_ping",
          ok: true,
          model_id: container.embedding.model_id,
          dimension: container.embedding.dimension,
        });
      } catch (err) {
        healthy = false;
        checks.push({ name: "embedding_ping", ok: false, error: String(err) });
      }
      try {
        const drift = await container.verifyVectorProvenance();
        checks.push({ name: "vector_provenance", ok: true, min_cosine: drift });
      } catch (err) {
        healthy = false;
        checks.push({ name: "vector_provenance", ok: false, error: String(err) });
      }
      checks.push({
        name: "storage",
        ok: true,
        backend: container.doc_store.constructor.name,
        sqlite_path: dbPath,
      });
      if (preview.checkRemote) {
        for (const [name, url] of [
          ["meowwiki", wikiUrl],
          ["meowontology", ontoUrl],
        ] as const) {
          if (!url) continue;
          try {
            const r = await fetch(`${url.replace(/\/+$/, "")}/healthz`, {
              signal: AbortSignal.timeout(3000),
            });
            const ok = r.status === 200;
            if (!ok) healthy = false;
            checks.push({ name, ok, status_code: r.status, url });
          } catch (err) {
            healthy = false;
            checks.push({ name, ok: false, url, error: String(err) });
          }
        }
      }
      process.stdout.write(
        `${JSON.stringify({ healthy, version: MEOWRAG_VERSION, checks }, null, 2)}\n`,
      );
      return healthy ? 0 : 1;
    } finally {
      await container.shutdown();
    }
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
      return 0;
    } finally {
      srcStore.close();
      dstStore.close();
    }
  }

  if (preview.command === "eval") {
    if (!preview.dataset) {
      throw new Error("`meowrag eval` requires --dataset <path>.");
    }
    const container = await ServiceContainer.createLocalOffline({
      storageMode: preview.sqlitePath ? "sqlite" : "memory",
      sqlitePath: preview.sqlitePath ?? ":memory:",
    });
    try {
      const cases = loadGoldenDataset(preview.dataset);
      const report = await runGoldenEvaluation(container, cases, {
        topK: preview.topK ?? 5,
        baselinePassRate: preview.baselinePassRate ?? null,
        baselineCostPerTask: preview.baselineCost ?? null,
      });
      if (preview.exportRagas) {
        exportRagasJsonl(report, preview.exportRagas);
      }
      const { outcomes: _omit, ...summary } = report;
      process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
      return report.ratchet_decision === "REVERT" ? 1 : 0;
    } finally {
      await container.shutdown();
    }
  }

  if (preview.command === "export-training") {
    if (!preview.outputPath) {
      throw new Error("`meowrag export-training` requires --output <path>.");
    }
    const tenantId = preview.tenantIds?.[0] ?? "tenant_default";
    fs.mkdirSync(path.dirname(path.resolve(preview.outputPath)), { recursive: true });
    if (preview.exportMode === "search_r1") {
      if (!preview.sqlitePath) {
        process.stderr.write(`${JSON.stringify({ error: "--sqlite-path is required for search_r1" })}\n`);
        return 1;
      }
      const store = new FeedbackStore({ sqlitePath: preview.sqlitePath });
      const traces = store.listRunTraces(tenantId, { limit: preview.limit ?? 500 });
      store.close();
      const trajs = buildSearchR1Trajectories(traces);
      const jsonl = exportJsonlRecords(trajs.map((t) => ({ ...t })));
      fs.writeFileSync(preview.outputPath, jsonl, "utf8");
      process.stdout.write(
        `${JSON.stringify({ mode: "search_r1", count: trajs.length, output: preview.outputPath })}\n`,
      );
      return 0;
    }
    if (!preview.inputJsonl) {
      process.stderr.write(`${JSON.stringify({ error: "--input-jsonl is required for raft" })}\n`);
      return 1;
    }
    const rawLines = fs
      .readFileSync(preview.inputJsonl, "utf8")
      .split(/\r?\n/)
      .filter((l) => l.trim())
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const items: RAFTInputItem[] = rawLines.map((row, idx) => ({
      sample_id: String(row["sample_id"] ?? `s_${idx + 1}`),
      question: String(row["question"] ?? ""),
      oracle_passage: String(row["oracle_passage"] ?? ""),
      oracle_doc_id: String(row["oracle_doc_id"] ?? `doc_${idx + 1}`),
      distractor_passages: Array.isArray(row["distractor_passages"])
        ? row["distractor_passages"].map(String)
        : [],
      gold_answer: String(row["gold_answer"] ?? row["answer"] ?? ""),
      verbatim_quote: String(row["verbatim_quote"] ?? row["answer"] ?? ""),
    }));
    const samples = buildRaftDataset(items, { oracleProbability: preview.oracleProb ?? 0.8 });
    fs.writeFileSync(preview.outputPath, exportJsonlRecords(samples.map((s) => ({ ...s }))), "utf8");
    process.stdout.write(
      `${JSON.stringify({ mode: "raft", count: samples.length, output: preview.outputPath })}\n`,
    );
    return 0;
  }

  return 1;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const code = await runCli(argv);
  if (code !== 0) {
    process.exit(code);
  }
}

if (isMainCliEntry(import.meta.url)) {
  main().catch((err) => {
    process.stderr.write(`MeowRAG fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
