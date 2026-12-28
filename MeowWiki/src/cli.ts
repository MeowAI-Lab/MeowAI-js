#!/usr/bin/env node
/**
 * MeowWiki CLI: info, version, serve (:8020), mcp-stdio, lint, rebuild-subindex,
 * search, dream, eval & ingest-convert.
 */

import fsp from "node:fs/promises";
import path from "node:path";
import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  configureRuntimeLogging,
  isMainCliEntry,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { WikiSettings } from "./config.js";
import { DEFAULT_TENANT_ID } from "./data/index.js";
import { RequestContext } from "./domain/context.js";
import { evaluateWikiFiveKpis } from "./evals/wiki-eval.js";
import { createWikiOnlyApp } from "./transports/app.js";
import { buildStandaloneWikiMcpServer } from "./transports/mcp/wiki-server.js";
import { MEOWWIKI_VERSION } from "./version.js";
import {
  type SupportedSourceFormat,
  convertDocumentToRawMarkdown,
} from "./wiki/ingest-convert.js";
import { lintVaultDisk } from "./wiki/linter.js";
import { WikiService } from "./wiki/service.js";

export interface ParsedCliArgs {
  cmd: string;
  host: string;
  port: number;
  allowWikiWrite: boolean;
  sqlitePath: string;
  vaultDir: string | null;
  query: string | null;
  topK: number;
  tenantId: string;
  dryRun: boolean;
  threshold: number;
  inputPath: string | null;
  format: SupportedSourceFormat | null;
  title: string | null;
  sourceId: string | null;
  bizDate: string | null;
}

export type CliParseResult =
  | { ok: true; args: ParsedCliArgs }
  | { ok: false; error: string };

const CLI_USAGE =
  "Usage: meowwiki <info|version|serve|mcp-stdio|lint|rebuild-subindex|search|dream|eval|ingest-convert> " +
  "[--host 127.0.0.1] [--port 8020] [--allow-wiki-write] [--sqlite-path :memory:] " +
  "[--vault-dir <dir>] [--query <q>] [--top-k 8] [--tenant-id <id>] [--dry-run] [--threshold 500] [--input <file>]\n";

export function parseCliArgs(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): CliParseResult {
  let values: {
    host?: string;
    port?: string;
    "allow-wiki-write"?: boolean;
    "sqlite-path"?: string;
    "vault-dir"?: string;
    query?: string;
    "top-k"?: string;
    "tenant-id"?: string;
    "dry-run"?: boolean;
    threshold?: string;
    input?: string;
    format?: string;
    title?: string;
    "source-id"?: string;
    "biz-date"?: string;
    version?: boolean;
  };
  let positionals: string[];

  try {
    const parsed = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: true,
      options: {
        host: { type: "string" },
        port: { type: "string" },
        "allow-wiki-write": { type: "boolean", default: false },
        "sqlite-path": { type: "string" },
        "vault-dir": { type: "string" },
        query: { type: "string" },
        "top-k": { type: "string" },
        "tenant-id": { type: "string" },
        "dry-run": { type: "boolean", default: false },
        threshold: { type: "string" },
        input: { type: "string" },
        format: { type: "string" },
        title: { type: "string" },
        "source-id": { type: "string" },
        "biz-date": { type: "string" },
        version: { type: "boolean", short: "v", default: false },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }

  if (positionals.length > 1) {
    return { ok: false, error: `Unknown argument: ${positionals[1]}` };
  }

  if (values.version && positionals.length > 0) {
    return { ok: false, error: "Flag --version cannot be combined with a subcommand." };
  }

  const cmd = values.version ? "version" : (positionals[0] ?? "");
  let host = env["MEOWWIKI_HOST"]?.trim() || "127.0.0.1";
  let port = 8020;
  const envPortRaw = env["MEOWWIKI_PORT"]?.trim();
  if (envPortRaw !== undefined && envPortRaw !== "") {
    if (!/^\d+$/.test(envPortRaw)) {
      return { ok: false, error: `Invalid MEOWWIKI_PORT value: ${JSON.stringify(envPortRaw)}` };
    }
    const parsedEnvPort = Number.parseInt(envPortRaw, 10);
    if (!Number.isSafeInteger(parsedEnvPort) || parsedEnvPort < 0 || parsedEnvPort > 65535) {
      return {
        ok: false,
        error: `Invalid MEOWWIKI_PORT value (must be 0..65535): ${JSON.stringify(envPortRaw)}`,
      };
    }
    port = parsedEnvPort;
  }
  const allowWikiWrite = Boolean(values["allow-wiki-write"]);
  let sqlitePath = env["MEOWWIKI_SQLITE_PATH"]?.trim() || ":memory:";

  if (values.host !== undefined) {
    const trimmed = values.host.trim();
    if (!trimmed) {
      return { ok: false, error: "Missing value for --host." };
    }
    host = trimmed;
  }

  if (values.port !== undefined) {
    const trimmed = values.port.trim();
    if (!/^\d+$/.test(trimmed)) {
      return { ok: false, error: `Invalid --port value: ${JSON.stringify(values.port)}` };
    }
    const parsedPort = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(parsedPort) || parsedPort < 0 || parsedPort > 65535) {
      return {
        ok: false,
        error: `Invalid --port value (must be 0..65535): ${JSON.stringify(values.port)}`,
      };
    }
    port = parsedPort;
  }

  if (values["sqlite-path"] !== undefined) {
    const trimmed = values["sqlite-path"].trim();
    if (!trimmed) {
      return { ok: false, error: "Missing value for --sqlite-path." };
    }
    sqlitePath = trimmed;
  }

  let topK = 8;
  if (values["top-k"] !== undefined) {
    const parsedK = Number.parseInt(values["top-k"].trim(), 10);
    if (!Number.isSafeInteger(parsedK) || parsedK < 1 || parsedK > 100) {
      return { ok: false, error: `Invalid --top-k value: ${JSON.stringify(values["top-k"])}` };
    }
    topK = parsedK;
  }

  let threshold = 500;
  if (values.threshold !== undefined) {
    const parsedT = Number.parseInt(values.threshold.trim(), 10);
    if (!Number.isSafeInteger(parsedT) || parsedT < 1) {
      return {
        ok: false,
        error: `Invalid --threshold value: ${JSON.stringify(values.threshold)}`,
      };
    }
    threshold = parsedT;
  }

  let format: SupportedSourceFormat | null = null;
  if (values.format !== undefined) {
    const f = values.format.trim().toLowerCase();
    if (f !== "markdown" && f !== "html" && f !== "text" && f !== "csv" && f !== "json") {
      return { ok: false, error: `Invalid --format value: ${JSON.stringify(values.format)}` };
    }
    format = f;
  }

  return {
    ok: true,
    args: {
      cmd,
      host,
      port,
      allowWikiWrite,
      sqlitePath,
      vaultDir: values["vault-dir"]?.trim() || null,
      query: values.query?.trim() || null,
      topK,
      tenantId: values["tenant-id"]?.trim() || DEFAULT_TENANT_ID,
      dryRun: Boolean(values["dry-run"]),
      threshold,
      inputPath: values.input?.trim() || null,
      format,
      title: values.title?.trim() || null,
      sourceId: values["source-id"]?.trim() || null,
      bizDate: values["biz-date"]?.trim() || null,
    },
  };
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
            "Standalone Zero-RAG Enterprise LLM Wiki (SQLite WAL+FTS5 default + PG16 RLS adapter [experimental] + Obsidian Vault + 4-Signal Graph + 3-Layer Merge + 2-Stage Lint + SKILL.md Export)",
          surfaces: [
            "REST+SSE",
            "Stateless MCP (HTTP & Stdio)",
            "A2A v1.0",
            "MeowWikiClient SDK",
            "CLI",
          ],
          cli_commands: [
            "info",
            "version",
            "serve",
            "mcp-stdio",
            "lint",
            "rebuild-subindex",
            "search",
            "dream",
            "eval",
            "ingest-convert",
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  if (args.cmd === "lint") {
    if (args.vaultDir) {
      const diskReport = await lintVaultDisk(args.vaultDir);
      process.stdout.write(`${JSON.stringify(diskReport, null, 2)}\n`);
      return diskReport.healthy ? 0 : 2;
    }
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    try {
      const ctx = new RequestContext({
        tenant_id: args.tenantId,
        user_id: "cli_lint",
        acl_roles: ["admin"],
      });
      const report = await wikiSvc.linter.runLint(ctx);
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return report.healthy ? 0 : 2;
    } finally {
      await wikiSvc.shutdown();
    }
  }

  if (args.cmd === "rebuild-subindex") {
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    try {
      const ctx = new RequestContext({
        tenant_id: args.tenantId,
        user_id: "cli_subindex",
        acl_roles: ["admin"],
      });
      const indexMd = await wikiSvc.store.renderIndexMd(ctx, {
        subIndexThreshold: args.threshold,
      });
      const pages = await wikiSvc.store.listPages(ctx, { limit: 5000 });
      const domains = [
        ...new Set(
          pages
            .filter((p) => p.frontmatter.slug.includes("/"))
            .map((p) => p.frontmatter.slug.split("/", 1)[0]!),
        ),
      ].sort();
      const subIndexes: Record<string, string> = {};
      for (const dom of domains) {
        subIndexes[dom] = await wikiSvc.store.renderSubIndexMd(ctx, dom);
      }
      if (args.vaultDir) {
        const root = path.resolve(args.vaultDir);
        await fsp.mkdir(path.join(root, "wiki", "sub-index"), { recursive: true });
        await fsp.writeFile(path.join(root, "wiki", "index.md"), indexMd, "utf8");
        for (const [dom, md] of Object.entries(subIndexes)) {
          await fsp.writeFile(path.join(root, "wiki", "sub-index", `${dom}.md`), md, "utf8");
        }
      }
      process.stdout.write(
        `${JSON.stringify(
          {
            rebuilt: true,
            total_pages: pages.length,
            threshold: args.threshold,
            domains,
            degraded_subindex_mode: pages.length > args.threshold,
            vault_dir: args.vaultDir,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    } finally {
      await wikiSvc.shutdown();
    }
  }

  if (args.cmd === "search") {
    if (!args.query) {
      process.stderr.write("Missing required --query <text> for `search` command.\n");
      return 1;
    }
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    try {
      const ctx = new RequestContext({
        tenant_id: args.tenantId,
        user_id: "cli_search",
        acl_roles: ["admin"],
      });
      const res = await wikiSvc.search_engine.search(ctx, args.query, { topK: args.topK });
      process.stdout.write(
        `${JSON.stringify(
          {
            query: res.query,
            bm25_short_circuit: res.bm25_short_circuit,
            hit_count: res.hits.length,
            hits: res.hits.map((h) => ({
              slug: h.page.frontmatter.slug,
              title: h.page.frontmatter.title,
              score: h.score,
              matched_via: h.matched_via,
              snippet: h.snippet,
            })),
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    } finally {
      await wikiSvc.shutdown();
    }
  }

  if (args.cmd === "dream") {
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    try {
      const ctx = new RequestContext({
        tenant_id: args.tenantId,
        user_id: "cli_dream",
        acl_roles: ["admin"],
      });
      const res = await wikiSvc.dreamer.runNightlyDream(ctx, {
        sessionNotes: [],
        dryRun: args.dryRun,
        bizDate: args.bizDate,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } finally {
      await wikiSvc.shutdown();
    }
  }

  if (args.cmd === "eval") {
    const wikiSvc = await WikiService.createStandalone({ dbPath: args.sqlitePath });
    try {
      const ctx = new RequestContext({
        tenant_id: args.tenantId,
        user_id: "cli_eval",
        acl_roles: ["admin"],
      });
      const report = await evaluateWikiFiveKpis(ctx, wikiSvc, []);
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return report.all_five_passed ? 0 : 2;
    } finally {
      await wikiSvc.shutdown();
    }
  }

  if (args.cmd === "ingest-convert") {
    if (!args.inputPath || !args.vaultDir) {
      process.stderr.write(
        "Missing required --input <file> and --vault-dir <dir> for `ingest-convert` command.\n",
      );
      return 1;
    }
    const result = await convertDocumentToRawMarkdown({
      inputPath: args.inputPath,
      vaultDir: args.vaultDir,
      format: args.format ?? undefined,
      title: args.title ?? undefined,
      sourceId: args.sourceId ?? undefined,
    });
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }

  if (args.cmd === "serve") {
    const logger = configureRuntimeLogging("MeowWiki", { level: "INFO" });
    const settings = WikiSettings.fromEnv(env);
    const effectiveSqlitePath = args.sqlitePath || settings.sqlite_path || ":memory:";
    if (settings.database_url) {
      logger.warn(
        "DATABASE_URL is configured, but standalone WikiService runtime currently executes on SQLiteWikiStore (single-worker WAL mode); PostgresWikiStore is an experimental adapter. Enforcing single-worker SQLite guard.",
        { sqlite_path: effectiveSqlitePath },
      );
    }
    assertSingleWorkerForSqlite({
      databaseUrl: null,
      sqlitePath: effectiveSqlitePath,
      env,
    });
    const wikiSvc = await WikiService.createStandalone({ dbPath: effectiveSqlitePath });
    const hasExplicitCorsEnv = Boolean(
      env["MEOWWIKI_CORS_ALLOWED_ORIGINS"]?.trim() || env["MEOW_CORS_ALLOWED_ORIGINS"]?.trim(),
    );
    const app = createWikiOnlyApp(wikiSvc, {
      allowWikiWrite: args.allowWikiWrite,
      vaultExportRoot: settings.vault_export_root,
      allowedOrigins:
        hasExplicitCorsEnv && settings.cors_allowed_origins.length > 0
          ? settings.cors_allowed_origins
          : undefined,
      environment: settings.environment,
    });
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      wikiSvc.ready = false;
      void app
        .close()
        .catch((err: unknown) => {
          process.stderr.write(`Error during ${signal} shutdown: ${String(err)}\n`);
        })
        .finally(() => {
          process.exit(0);
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await app.listen({ host: args.host, port: args.port });
    return 0;
  }

  if (args.cmd === "mcp-stdio") {
    // Strictly stderr logging — zero stdout pollution on MCP JSON-RPC stdio!
    configureRuntimeLogging("MeowWiki", { level: "INFO" });
    const settings = WikiSettings.fromEnv(env);
    const effectiveSqlitePath = args.sqlitePath || settings.sqlite_path || ":memory:";
    const wikiSvc = await WikiService.createStandalone({ dbPath: effectiveSqlitePath });
    const mcp = buildStandaloneWikiMcpServer(wikiSvc, { allowWikiWrite: args.allowWikiWrite });
    const transport = new StdioServerTransport();
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      void mcp
        .close()
        .catch(() => undefined)
        .then(() => wikiSvc.shutdown())
        .catch((err: unknown) => {
          process.stderr.write(`Error during ${signal} shutdown: ${String(err)}\n`);
        })
        .finally(() => {
          process.exit(0);
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(CLI_USAGE);
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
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
