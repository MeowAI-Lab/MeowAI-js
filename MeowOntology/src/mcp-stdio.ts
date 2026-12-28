/**
 * Pure Node.js (`node:readline`) JSON-RPC 2.0 Stdio MCP Server for MeowOntology.
 * - All diagnostic logs go STRICTLY to `stderr` (`stdout` is reserved exclusively for JSON-RPC frames).
 * - Supports `MEOWONTOLOGY_STDIO_TENANT_ID`, `MEOWONTOLOGY_STDIO_USER_ID`, `MEOWONTOLOGY_STDIO_ROLES`.
 */

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";

import { OntologyContext } from "./domain/context.js";
import { loadOntologyPackFromDir } from "./domain/specs.js";
import { OntologyEngine } from "./engine.js";
import { handleMcpJsonRpc } from "./mcp-handler.js";

export interface McpStdioOptions {
  engine?: OntologyEngine;
  sqlitePath?: string | null;
  packDir?: string | null;
  env?: NodeJS.ProcessEnv;
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
}

export function resolveStdioContext(env: NodeJS.ProcessEnv = process.env): OntologyContext {
  const tenantId = env["MEOWONTOLOGY_STDIO_TENANT_ID"]?.trim() || "tenant_default";
  const userId = env["MEOWONTOLOGY_STDIO_USER_ID"]?.trim() || "stdio_user";
  const rolesRaw = env["MEOWONTOLOGY_STDIO_ROLES"];
  const aclRoles =
    rolesRaw !== undefined
      ? rolesRaw
          .split(",")
          .map((r) => r.trim())
          .filter(Boolean)
      : ["public"];
  return new OntologyContext({ tenantId, userId, aclRoles });
}

export async function runMcpStdioServer(opts?: McpStdioOptions): Promise<void> {
  const env = opts?.env ?? process.env;
  const input = opts?.input ?? process.stdin;
  const output = opts?.output ?? process.stdout;
  const stderr = opts?.stderr ?? process.stderr;

  const ctx = resolveStdioContext(env);
  const ownsEngine = !opts?.engine;
  const sqlitePath = opts?.sqlitePath ?? env["MEOWONTOLOGY_SQLITE_PATH"] ?? ":memory:";
  const engine = opts?.engine ?? new OntologyEngine(sqlitePath);

  if (opts?.packDir) {
    const pack = loadOntologyPackFromDir(opts.packDir, { tenantId: ctx.tenantId });
    const adminCtx = new OntologyContext({
      tenantId: ctx.tenantId,
      userId: "stdio_bootstrap",
      aclRoles: ["admin"],
    });
    engine.loadPack(adminCtx, pack);
  }

  stderr.write(
    `[MeowOntology mcp-stdio] ready (tenant=${ctx.tenantId}, user=${ctx.userId}, roles=${[...ctx.aclRoles].join(",")})\n`,
  );

  const rl = createInterface({ input, crlfDelay: Infinity });

  try {
    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (!line) continue;

      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        stderr.write(`[MeowOntology mcp-stdio] invalid JSON frame: ${msg}\n`);
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          })}\n`,
        );
        continue;
      }

      const response = handleMcpJsonRpc(engine, ctx, parsed);
      if (response !== null) {
        output.write(`${JSON.stringify(response)}\n`);
      }
    }
  } finally {
    rl.close();
    if (ownsEngine) {
      engine.close();
    }
  }
}
