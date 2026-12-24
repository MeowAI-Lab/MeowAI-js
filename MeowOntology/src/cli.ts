#!/usr/bin/env node
/**
 * MeowOntology CLI: info, version, serve (:8050).
 */

import { parseArgs } from "node:util";

import { isMainCliEntry } from "@meowai/core";

import { OntologyEngine } from "./engine.js";
import { createApp, DEFAULT_DEV_ONTOLOGY_SECRET, MEOWONTOLOGY_VERSION } from "./server.js";

const CLI_USAGE =
  "Usage: meowontology <info|version|serve> [--host 127.0.0.1] [--port 8050] [--sqlite-path :memory:]\n";

export async function runCli(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let values: { host?: string; port?: string; "sqlite-path"?: string; version?: boolean };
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
          capabilities: [
            "ObjectTypes & ObjectInstances",
            "Directed Typed Links & ACL Pre-Filtered BFS",
            "Deterministic Causal Rules",
            "L1/L2 Action Validation & HITL Gate",
            "Text2SQL Schema Hints Export",
          ],
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }
  if (cmd === "serve") {
    const host = values.host?.trim() || env["MEOWONTOLOGY_HOST"]?.trim() || "127.0.0.1";
    const port = Number.parseInt(values.port?.trim() || env["MEOWONTOLOGY_PORT"]?.trim() || "8050", 10);
    const sqlitePath = values["sqlite-path"]?.trim() || env["MEOWONTOLOGY_SQLITE_PATH"]?.trim() || ":memory:";
    const jwtSecret = env["MEOWONTOLOGY_JWT_SECRET"]?.trim() || DEFAULT_DEV_ONTOLOGY_SECRET;

    const engine = new OntologyEngine(sqlitePath);
    const app = createApp(engine, { jwtSecret });
    const shutdown = (): void => {
      void app
        .close()
        .finally(() => {
          engine.close();
          process.exit(0);
        });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await app.listen({ host, port });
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
      process.stderr.write(`${String(err)}\n`);
      process.exit(1);
    });
}
