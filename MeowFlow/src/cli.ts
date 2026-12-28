#!/usr/bin/env node
/**
 * MeowFlow CLI: info, version, run, workflows, resume, sessions, component, serve & mcp-stdio.
 */

import crypto from "node:crypto";
import readline from "node:readline";
import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  assertStartupPreflight,
  configureRuntimeLogging,
  isMainCliEntry,
  runLivePreflight,
  runStaticPreflight,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { FlowSettings } from "./config.js";
import { PermissionTier, Principal, createMessage } from "./domain/models.js";
import { createApp } from "./transports/app.js";
import { buildMcpServer } from "./transports/mcp-server.js";
import { MeowFlowService } from "./transports/service.js";
import { MEOWFLOW_VERSION } from "./version.js";

function installShutdownSignals(cleanup: () => Promise<void>): void {
  let shuttingDown = false;
  const handler = (sig: NodeJS.Signals): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void cleanup()
      .catch((err) => {
        process.stderr.write(
          `MeowFlow shutdown error: ${err instanceof Error ? err.message : String(err)}\n`,
        );
      })
      .finally(() => {
        process.exit(sig === "SIGINT" ? 130 : 0);
      });
  };
  process.once("SIGINT", handler);
  process.once("SIGTERM", handler);
}

function parsePortStrict(raw: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --port value: '${raw}'`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new Error(`Invalid --port value (must be 1..65535): '${raw}'`);
  }
  return parsed;
}

export function parseServeArgs(args: readonly string[]): {
  host?: string;
  port?: number;
  sqlitePath: string;
} {
  let values: {
    host?: string;
    port?: string;
    "sqlite-path"?: string;
  };
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: [...args],
      strict: true,
      allowPositionals: true,
      options: {
        host: { type: "string" },
        port: { type: "string" },
        "sqlite-path": { type: "string" },
      },
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_PARSE_ARGS_UNKNOWN_OPTION") {
      throw new Error(`Unknown CLI flag: ${msg}`);
    }
    if (code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE") {
      throw new Error(`Missing or invalid CLI flag value: ${msg}`);
    }
    throw err;
  }

  if (positionals.length > 2) {
    throw new Error(`Unexpected positional arguments: ${positionals.slice(2).join(", ")}`);
  }

  const rawHost = values.host ?? positionals[0];
  const rawPort = values.port ?? positionals[1];
  const resolvedPort = rawPort !== undefined ? parsePortStrict(rawPort) : undefined;
  const envSqlite = (process.env["MEOWFLOW_SQLITE_PATH"] ?? "").trim();
  const rawSqlite = values["sqlite-path"];
  const resolvedSqlite =
    rawSqlite !== undefined && rawSqlite.trim() !== ""
      ? rawSqlite.trim()
      : envSqlite || ".meowflow_state.db";

  return {
    ...(rawHost !== undefined ? { host: rawHost } : {}),
    ...(resolvedPort !== undefined ? { port: resolvedPort } : {}),
    sqlitePath: resolvedSqlite,
  };
}

export function createMcpStdioService(
  sqlitePath: string,
  env: NodeJS.ProcessEnv = process.env,
): MeowFlowService {
  const hasExternalSecret = Boolean(
    (env["MEOWFLOW_HMAC_SECRET"] ?? env["MEOW_HMAC_SECRET"] ?? "").trim(),
  );
  const ephemeralSecret = hasExternalSecret ? undefined : crypto.randomBytes(32).toString("hex");
  const settings = new FlowSettings(
    {
      sqlite_path: sqlitePath,
      ...(ephemeralSecret !== undefined ? { hmac_secret: ephemeralSecret } : {}),
    },
    env,
  );
  return new MeowFlowService({ settings, sqlitePath });
}

function cliPrincipal(tenantId = "tenant_default"): Principal {
  return new Principal({
    tenant_id: tenantId,
    user_id: "cli_operator",
    roles: ["admin", "approver"],
    scopes: ["read", "write", "admin"],
  });
}

function emitOutput(payload: Record<string, unknown>, options: { jsonSentinel?: boolean } = {}): void {
  const body = JSON.stringify(payload, null, 2);
  if (options.jsonSentinel) {
    process.stdout.write(`=== BEGIN_JSON ===\n${body}\n=== END_JSON ===\n`);
  } else {
    process.stdout.write(`${body}\n`);
  }
}

export async function runChatRepl(options: {
  service: MeowFlowService;
  principal: Principal;
  workflowName?: string | null;
  sessionId?: string | null;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
}): Promise<{ session_id: string | null; turns: number }> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const rl = readline.createInterface({
    input,
    output,
    terminal: Boolean((input as { isTTY?: boolean }).isTTY),
  });
  let currentSessionId = options.sessionId ?? null;
  let lastInterruptedRunId: string | null = null;
  let turns = 0;

  output.write(
    `MeowFlow interactive chat REPL (v${MEOWFLOW_VERSION}). Type /help for commands, /exit to quit.\n`,
  );
  try {
    for await (const rawLine of rl) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line === "/exit" || line === "/quit") {
        output.write("Bye.\n");
        break;
      }
      if (line === "/help") {
        output.write(
          "Commands: /help, /session, /workflows, /approve <ticket_id>, /reject <ticket_id>, /exit\n",
        );
        continue;
      }
      if (line === "/session") {
        output.write(`${JSON.stringify({ session_id: currentSessionId })}\n`);
        continue;
      }
      if (line === "/workflows") {
        output.write(`${JSON.stringify({ workflows: options.service.listWorkflows() })}\n`);
        continue;
      }
      if (line.startsWith("/approve ") || line.startsWith("/reject ")) {
        const isApprove = line.startsWith("/approve ");
        const ticketId = line.slice(isApprove ? 9 : 8).trim();
        if (!lastInterruptedRunId || !ticketId) {
          output.write("No interrupted run or missing ticket_id.\n");
          continue;
        }
        const resumed = await options.service.aresumeRun({
          principal: options.principal,
          runId: lastInterruptedRunId,
          ticketId,
          decision: isApprove ? "approve" : "reject",
          allowSelfApproval: true,
        });
        if (resumed.status !== "interrupted") {
          lastInterruptedRunId = null;
        }
        output.write(`[${resumed.status}] ${resumed.answer || JSON.stringify(resumed.pending_interrupt)}\n`);
        continue;
      }
      const rec = await options.service.astartRun({
        principal: options.principal,
        query: line,
        sessionId: currentSessionId,
        workflowName: options.workflowName ?? null,
      });
      currentSessionId = rec.session_id;
      turns += 1;
      if (rec.status === "interrupted") {
        lastInterruptedRunId = rec.run_id;
        const tid = String(rec.pending_interrupt?.["ticket_id"] ?? "");
        output.write(
          `[interrupted run=${rec.run_id} ticket=${tid}] Use /approve ${tid} or /reject ${tid}\n`,
        );
      } else {
        lastInterruptedRunId = null;
        output.write(`${rec.answer || `[${rec.status}]`}\n`);
      }
    }
  } finally {
    rl.close();
  }
  return { session_id: currentSessionId, turns };
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const cmd = argv[0];

  if (cmd === "preflight" || cmd === "doctor") {
    const { values } = parseArgs({
      args: [...argv.slice(1)],
      strict: true,
      allowPositionals: false,
      options: {
        live: { type: "boolean" },
        "require-env": { type: "string", multiple: true },
        "embedding-dim": { type: "string" },
      },
    });
    const settings = new FlowSettings();
    const reqEnvs = Array.isArray(values["require-env"]) ? values["require-env"] : [];
    const embDim =
      values["embedding-dim"] && /^\d+$/.test(values["embedding-dim"].trim())
        ? Number.parseInt(values["embedding-dim"].trim(), 10)
        : null;
    const report = values.live
      ? await runLivePreflight({
          service: "meowflow",
          environment: settings.environment,
          requiredEnvVars: reqEnvs,
          expectedEmbeddingDim: embDim,
        })
      : runStaticPreflight({
          service: "meowflow",
          environment: settings.environment,
          requiredEnvVars: reqEnvs,
          configuredEmbeddingDim: embDim,
        });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.ok ? 0 : 1;
  }

  if (cmd === "info") {
    const svc = new MeowFlowService();
    const summary = {
      name: "MeowFlow",
      version: MEOWFLOW_VERSION,
      mode: "pure_template",
      capabilities: svc.listCapabilities(),
      workflows: svc.listWorkflows(),
      release_bundle: svc.releaseBundle(),
      layers: {
        outer:
          "Deterministic State Graph + 3-Tier Durable Runtime (SQLite+Journal / DBOS-PG / Temporal)",
        middle:
          "7-Slot Onion CapabilityBus (Observability / Budget+Loop / Guardrails / Compaction / Gateway / Policy+Authz / Verifier)",
        bottom: "Optional Unified Workspace / 5-Tier Zero-Secret Sandbox",
      },
    };
    await svc.aclose();
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return 0;
  }

  if (cmd === "version" || cmd === "--version" || cmd === "-v") {
    process.stdout.write(`meowflow ${MEOWFLOW_VERSION}\n`);
    return 0;
  }

  if (cmd === "workflows") {
    const svc = new MeowFlowService();
    emitOutput({ workflows: svc.listWorkflows(), capabilities: svc.listCapabilities() });
    await svc.aclose();
    return 0;
  }

  if (cmd === "sessions") {
    const { values } = parseArgs({
      args: [...argv.slice(1)],
      strict: true,
      allowPositionals: false,
      options: {
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
      },
    });
    const svc = new MeowFlowService({ sqlitePath: values["sqlite-path"] ?? null });
    const list = svc.listSessions({ principal: cliPrincipal(values["tenant-id"]) });
    emitOutput({ sessions: list });
    await svc.aclose();
    return 0;
  }

  if (cmd === "chat") {
    const { values } = parseArgs({
      args: [...argv.slice(1)],
      strict: true,
      allowPositionals: false,
      options: {
        workflow: { type: "string" },
        "session-id": { type: "string" },
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
      },
    });
    const svc = new MeowFlowService({ sqlitePath: values["sqlite-path"] ?? null });
    try {
      await runChatRepl({
        service: svc,
        principal: cliPrincipal(values["tenant-id"]),
        workflowName: values.workflow ?? null,
        sessionId: values["session-id"] ?? null,
      });
      return 0;
    } finally {
      await svc.aclose();
    }
  }

  if (cmd === "run") {
    const { values, positionals } = parseArgs({
      args: [...argv.slice(1)],
      strict: true,
      allowPositionals: true,
      options: {
        prompt: { type: "string", short: "p" },
        workflow: { type: "string" },
        "session-id": { type: "string" },
        "output-format": { type: "string" },
        "json-sentinel": { type: "boolean" },
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
      },
    });
    const query = (values.prompt ?? positionals.join(" ")).trim();
    if (!query) {
      process.stderr.write("Usage: meowflow run -p <prompt> [--workflow <name>] [--session-id <id>] [--output-format text|json] [--json-sentinel]\n");
      return 2;
    }
    const svc = new MeowFlowService({ sqlitePath: values["sqlite-path"] ?? null });
    try {
      const rec = await svc.astartRun({
        principal: cliPrincipal(values["tenant-id"]),
        query,
        sessionId: values["session-id"] ?? null,
        workflowName: values.workflow ?? null,
      });
      if ((values["output-format"] ?? "json") === "text" && !values["json-sentinel"]) {
        process.stdout.write(`${rec.answer || rec.status}\n`);
      } else {
        emitOutput(rec as unknown as Record<string, unknown>, {
          jsonSentinel: Boolean(values["json-sentinel"]),
        });
      }
      return rec.status === "failed" || rec.status === "aborted" ? 1 : 0;
    } finally {
      await svc.aclose();
    }
  }

  if (cmd === "resume") {
    const { values } = parseArgs({
      args: [...argv.slice(1)],
      strict: true,
      allowPositionals: false,
      options: {
        "run-id": { type: "string" },
        "ticket-id": { type: "string" },
        decision: { type: "string" },
        reason: { type: "string" },
        "response-text": { type: "string" },
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
      },
    });
    const runId = (values["run-id"] ?? "").trim();
    const ticketId = (values["ticket-id"] ?? "").trim();
    const dec = (values.decision ?? "approve").trim() as
      | "approve"
      | "approved"
      | "edit_and_approve"
      | "reject"
      | "rejected"
      | "respond";
    if (!runId || !ticketId) {
      process.stderr.write("Usage: meowflow resume --run-id <id> --ticket-id <id> --decision <approve|reject|respond>\n");
      return 2;
    }
    const svc = new MeowFlowService({ sqlitePath: values["sqlite-path"] ?? null });
    try {
      const rec = await svc.aresumeRun({
        principal: cliPrincipal(values["tenant-id"]),
        runId,
        ticketId,
        decision: dec,
        reason: values.reason ?? "",
        responseText: values["response-text"] ?? null,
        allowSelfApproval: true,
      });
      emitOutput(rec as unknown as Record<string, unknown>);
      return rec.status === "completed" ? 0 : 1;
    } finally {
      await svc.aclose();
    }
  }

  if (cmd === "component") {
    const sub = argv[1];
    const svc = new MeowFlowService();
    try {
      if (sub === "guard") {
        const { values, positionals } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: true,
          options: { text: { type: "string" }, "tenant-id": { type: "string" } },
        });
        const text = (values.text ?? positionals.join(" ")).trim();
        const res = await svc.componentGuard({ text, principal: cliPrincipal(values["tenant-id"]) });
        emitOutput(res);
        return res.allowed ? 0 : 1;
      }
      if (sub === "policy-check") {
        const { values } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: false,
          options: {
            tool: { type: "string" },
            args: { type: "string" },
            tier: { type: "string" },
            "tenant-id": { type: "string" },
          },
        });
        const toolName = (values.tool ?? "").trim();
        if (!toolName) {
          process.stderr.write("Usage: meowflow component policy-check --tool <name> [--args <json>]\n");
          return 2;
        }
        const parsedArgs = values.args ? (JSON.parse(values.args) as Record<string, unknown>) : {};
        const tier = (values.tier as PermissionTier | undefined) ?? PermissionTier.L1_REVERSIBLE_WRITE;
        const res = await svc.componentPolicyCheck({
          toolName,
          arguments: parsedArgs,
          permissionTier: tier,
          principal: cliPrincipal(values["tenant-id"]),
        });
        emitOutput(res);
        return res.action === "allow" ? 0 : 1;
      }
      if (sub === "compact") {
        const { values } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: false,
          options: { messages: { type: "string" }, target: { type: "string" } },
        });
        const rawMsgs = values.messages
          ? (JSON.parse(values.messages) as Array<{ role: "user" | "assistant" | "system"; content: string }>)
          : [];
        const built = rawMsgs.map((m, idx) =>
          createMessage({ message_id: `cli_${idx}`, role: m.role, content: m.content }),
        );
        const res = svc.componentCompact({
          messages: built,
          targetMessages: values.target ? Number.parseInt(values.target, 10) : undefined,
        });
        emitOutput(res as unknown as Record<string, unknown>);
        return 0;
      }
      if (sub === "route") {
        const { values, positionals } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: true,
          options: { query: { type: "string" } },
        });
        const query = (values.query ?? positionals.join(" ")).trim();
        const res = svc.componentRoute({ query });
        emitOutput(res as unknown as Record<string, unknown>);
        return 0;
      }
      if (sub === "budget-estimate") {
        const { values } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: false,
          options: {
            model: { type: "string" },
            "input-tokens": { type: "string" },
            "output-tokens": { type: "string" },
          },
        });
        const res = svc.componentBudgetEstimate({
          model: values.model ?? "frontier-default",
          estimatedInputTokens: Number.parseInt(values["input-tokens"] ?? "1000", 10),
          maxOutputTokens: Number.parseInt(values["output-tokens"] ?? "512", 10),
        });
        emitOutput(res);
        return 0;
      }
      if (sub === "verify") {
        const { values, positionals } = parseArgs({
          args: [...argv.slice(2)],
          strict: true,
          allowPositionals: true,
          options: { text: { type: "string" }, keys: { type: "string" } },
        });
        const text = (values.text ?? positionals.join(" ")).trim();
        const expectedKeys = values.keys
          ? values.keys.split(",").map((k) => k.trim()).filter(Boolean)
          : undefined;
        const res = svc.componentVerify({ text, expectedKeys });
        emitOutput(res);
        return res.ok ? 0 : 1;
      }
      process.stderr.write(
        "Usage: meowflow component <guard|policy-check|compact|route|budget-estimate|verify> [options]\n",
      );
      return 2;
    } finally {
      await svc.aclose();
    }
  }

  if (cmd === "serve") {
    const logger = configureRuntimeLogging("MeowFlow", { level: "INFO" });
    const parsed = parseServeArgs(argv.slice(1));
    const settings = new FlowSettings({
      ...(parsed.host !== undefined ? { host: parsed.host } : {}),
      ...(parsed.port !== undefined ? { port: parsed.port } : {}),
      sqlite_path: parsed.sqlitePath,
    });
    assertStartupPreflight(
      runStaticPreflight({ service: "meowflow", environment: settings.environment }),
    );
    assertSingleWorkerForSqlite({
      databaseUrl: null,
      sqlitePath: parsed.sqlitePath,
    });
    const service = new MeowFlowService({ settings, sqlitePath: parsed.sqlitePath });
    const app = createApp(service);
    installShutdownSignals(async () => {
      logger.info("MeowFlow shutting down gracefully");
      await app.close();
    });
    await app.listen({ host: settings.host, port: settings.port });
    logger.info("MeowFlow HTTP+MCP server listening", {
      host: settings.host,
      port: settings.port,
      environment: settings.environment,
      sqlite_path: parsed.sqlitePath,
    });
    return 0;
  }

  if (cmd === "mcp-stdio") {
    configureRuntimeLogging("MeowFlow", { level: "INFO" });
    const parsed = parseServeArgs(argv.slice(1));
    const service = createMcpStdioService(parsed.sqlitePath);
    const mcp = buildMcpServer(service);
    installShutdownSignals(async () => {
      try {
        await mcp.close();
      } finally {
        await service.aclose();
      }
    });
    const transport = new StdioServerTransport();
    await mcp.connect(transport);
    return 0;
  }

  process.stderr.write(
    "Usage: meowflow <info|version|chat|run|workflows|resume|sessions|component|serve|mcp-stdio> [options]\n",
  );
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  main().then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
