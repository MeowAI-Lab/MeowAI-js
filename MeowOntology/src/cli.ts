#!/usr/bin/env node
/**
 * MeowOntology CLI: info, version, serve (:8050), mcp-stdio, validate-pack, compile-pack, eval.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  parseEnvIntStrict,
  resolveStrictEnvironment,
} from "@meowai/core/config-base";
import { isMainCliEntry } from "@meowai/core/node-utils";

import { OntologyCompiler } from "./compiler.js";
import { loadOntologyPackFromDir } from "./domain/specs.js";
import { OntologyEngine } from "./engine.js";
import { runOntologyEvalGate } from "./evals.js";
import { runMcpStdioServer } from "./mcp-stdio.js";
import {
  createApp,
  MEOWONTOLOGY_VERSION,
  resolveOntologyJwtSecret,
} from "./server.js";

const CLI_USAGE =
  "Usage: meowontology <info|version|serve|mcp-stdio|validate-pack|compile-pack|eval> " +
  "[--host 127.0.0.1] [--port 8050] [--sqlite-path :memory:] [--pack-dir ./ontology] [--out-dir <dir>]\n";

function defaultPackDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  return resolve(here, "..", "ontology");
}

export function parseValidPort(rawPort: string): number {
  const port = parseEnvIntStrict(rawPort, "MEOWONTOLOGY_PORT");
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port ${JSON.stringify(rawPort)}: must be an integer between 1 and 65535.`);
  }
  return port;
}

export async function runCli(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let values: {
    host?: string;
    port?: string;
    "sqlite-path"?: string;
    "pack-dir"?: string;
    "out-dir"?: string;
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
        "sqlite-path": { type: "string" },
        "pack-dir": { type: "string" },
        "out-dir": { type: "string" },
        version: { type: "boolean", short: "v", default: false },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n${CLI_USAGE}`);
    return 1;
  }

  const cmd = values.version ? "version" : (positionals[0] ?? "");
  if (cmd === "version") {
    process.stdout.write(`meowontology ${MEOWONTOLOGY_VERSION}\n`);
    return 0;
  }
  if (cmd === "info") {
    process.stdout.write(
      `${JSON.stringify(
        {
          name: "MeowOntology",
          version: MEOWONTOLOGY_VERSION,
          default_port: 8050,
          commands: [
            "info",
            "version",
            "serve",
            "mcp-stdio",
            "validate-pack",
            "compile-pack",
            "eval",
          ],
          capabilities: [
            "Ontology-as-Code 5-File Strict Safe YAML Pack & Compiler",
            "ObjectTypes & ObjectInstances (Tenant-Partitioned + PII/hidden_from_llm)",
            "Directed Typed Links, Bi-Temporal as_of, Dynamic InvalidationAgent & Hub-Damping Pruning",
            "0-LLM Deterministic Causal Rules (MISSING_REQUIRED_FIELD -> needs_human_review)",
            "OBO & Dual-Authority Ed25519 Signed L0/L1/L2/L3 Action Runtime",
            "PG16 FORCE RLS Store, CDC Sync (content_hash/fencing_token/DLQ) & 4-Dim Eval Gate",
            "Authenticated HTTP POST /mcp & Pure Node mcp-stdio JSON-RPC 2.0",
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  if (cmd === "validate-pack") {
    const packDir = values["pack-dir"]?.trim() || positionals[1] || defaultPackDir();
    try {
      const pack = loadOntologyPackFromDir(packDir);
      const compiler = new OntologyCompiler();
      const report = compiler.validatePack(pack);
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return report.valid ? 0 : 1;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  if (cmd === "compile-pack") {
    const packDir = values["pack-dir"]?.trim() || positionals[1] || defaultPackDir();
    try {
      const pack = loadOntologyPackFromDir(packDir);
      const compiler = new OntologyCompiler();
      const validation = compiler.validatePack(pack);
      if (!validation.valid) {
        process.stderr.write(`${JSON.stringify(validation, null, 2)}\n`);
        return 1;
      }
      const jsonSchema = compiler.emitJsonSchema(pack);
      const pgDdl = compiler.emitPgDdl(pack);
      const cypher = compiler.emitCypherConstraints(pack);
      const promptBundle = compiler.emitPromptBundle(pack);

      const outDir = values["out-dir"]?.trim();
      if (outDir) {
        mkdirSync(outDir, { recursive: true });
        writeFileSync(join(outDir, "schema.json"), JSON.stringify(jsonSchema, null, 2), "utf8");
        writeFileSync(join(outDir, "schema.pg.sql"), pgDdl, "utf8");
        writeFileSync(join(outDir, "constraints.cypher"), cypher, "utf8");
        writeFileSync(
          join(outDir, "prompt_bundle.json"),
          JSON.stringify(promptBundle, null, 2),
          "utf8",
        );
      }

      process.stdout.write(
        `${JSON.stringify(
          {
            compiled: true,
            ontology_version: pack.manifest.ontology_version,
            ontology_sha256: pack.manifest.ontology_sha256,
            out_dir: outDir ?? null,
            artifacts: ["schema.json", "schema.pg.sql", "constraints.cypher", "prompt_bundle.json"],
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  if (cmd === "eval") {
    const packDir = values["pack-dir"]?.trim() || positionals[1] || defaultPackDir();
    try {
      const pack = loadOntologyPackFromDir(packDir);
      const report = runOntologyEvalGate(pack);
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return report.passed ? 0 : 1;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
  }

  if (cmd === "mcp-stdio") {
    const sqlitePath =
      values["sqlite-path"]?.trim() || env["MEOWONTOLOGY_SQLITE_PATH"]?.trim() || ":memory:";
    const packDir = values["pack-dir"]?.trim() || env["MEOWONTOLOGY_PACK_DIR"]?.trim() || null;
    await runMcpStdioServer({ sqlitePath, packDir, env });
    return 0;
  }

  if (cmd === "serve") {
    const host = values.host?.trim() || env["MEOWONTOLOGY_HOST"]?.trim() || "127.0.0.1";
    const rawPort = values.port ?? env["MEOWONTOLOGY_PORT"] ?? "8050";
    let port: number;
    try {
      port = parseValidPort(rawPort);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const sqlitePath =
      values["sqlite-path"]?.trim() || env["MEOWONTOLOGY_SQLITE_PATH"]?.trim() || ":memory:";

    // Fail-closed startup guards BEFORE opening SQLite or binding sockets
    assertSingleWorkerForSqlite({
      sqlitePath: sqlitePath === ":memory:" ? null : sqlitePath,
      env,
    });
    const resolvedEnv = resolveStrictEnvironment("MEOWONTOLOGY", env, { fallbackToMeow: true });
    const jwtSecret = resolveOntologyJwtSecret(undefined, env, {
      environment: resolvedEnv,
      host,
    });

    const engine = new OntologyEngine(sqlitePath);
    const app = createApp(engine, {
      jwtSecret,
      environment: resolvedEnv,
      host,
      env,
    });

    let shuttingDown = false;
    const shutdown = (): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.removeListener("SIGINT", shutdown);
      process.removeListener("SIGTERM", shutdown);
      void (async () => {
        try {
          await app.close();
        } catch {
          // best-effort graceful close
        } finally {
          engine.close();
        }
      })();
    };

    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    try {
      await app.listen({ host, port });
    } catch (err) {
      process.removeListener("SIGINT", shutdown);
      process.removeListener("SIGTERM", shutdown);
      try {
        await app.close();
      } catch {
        // ignore close failure on listen error
      }
      engine.close();
      throw err;
    }
    return 0;
  }

  process.stderr.write(CLI_USAGE);
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  runCli()
    .then((code) => {
      if (code !== 0) process.exit(code);
    })
    .catch((err: unknown) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    });
}
