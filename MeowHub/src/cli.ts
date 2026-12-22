#!/usr/bin/env node
/**
 * MeowHub CLI: `meowhub serve | serve-proxy | eval | info | mcp`.
 */

import { parseArgs } from "node:util";
import { configureRuntimeLogging, isMainCliEntry } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createControlApp } from "./api/control-app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { HubSettings } from "./config.js";
import { CrossHarnessBenchmarkRunner } from "./evaluation/benchmark.js";
import { HarnessKind, SandboxBackendKind } from "./models.js";
import { createEgressProxyApp } from "./proxy/egress-app.js";
import { MeowHubRuntime } from "./runtime.js";
import { VERSION } from "./version.js";

const USAGE_TEXT =
  "Usage: meowhub <command> [options]\n\n" +
  "Commands:\n" +
  "  info                               Print gateway config, Managed Hard Locks & sibling URLs\n" +
  "  eval [--trials <n>]                Run cross-(Model, Harness) pass^k benchmark gate\n" +
  "  serve [--host H] [--port P]        Run MeowHub Control Plane (:8040)\n" +
  "  serve-proxy [--host H] [--port P]  Run MeowHub Zero-Credential Egress Proxy (:8041)\n" +
  "  mcp                                Run MCP platform control plane over stdio\n";

export interface ParsedHubCliArgs {
  command: string | null;
  help: boolean;
  trials?: string;
  host?: string;
  port?: string;
}

export function parseFlagValue(args: readonly string[], flag: string): string | null {
  const optName = flag.replace(/^-+/, "");
  if (!optName) return null;
  const { values } = parseArgs({
    args: [...args],
    strict: false,
    allowPositionals: true,
    options: {
      [optName]: { type: "string" },
    },
  });
  const val = values[optName];
  return typeof val === "string" ? val : null;
}

export function parseCliArgs(argv: readonly string[]): ParsedHubCliArgs {
  const { values, positionals } = parseArgs({
    args: [...argv],
    options: {
      help: { type: "boolean", short: "h" },
      trials: { type: "string" },
      host: { type: "string" },
      port: { type: "string" },
    },
    allowPositionals: true,
    strict: true,
  });
  return {
    command: positionals[0] ?? null,
    help: Boolean(values.help),
    trials: values.trials,
    host: values.host,
    port: values.port,
  };
}

function parsePortOption(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --port value: ${raw}`);
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid --port range (0-65535): ${raw}`);
  }
  return parsed;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let parsed: ParsedHubCliArgs;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  const { command, help } = parsed;
  if (help || !command) {
    process.stdout.write(USAGE_TEXT);
    return help ? 0 : 1;
  }

  const settings = new HubSettings();

  if (command === "info") {
    const payload = {
      service: settings.service_name,
      version: VERSION,
      mode: "pure_template",
      control_port: settings.control_port,
      egress_proxy_port: settings.egress_proxy_port,
      profile: settings.profile,
      managed_hard_locks: settings.managed_locks,
      zero_data_retention: settings.zero_data_retention,
      inference_geo: settings.inference_geo,
      supported_harnesses: Object.values(HarnessKind),
      supported_sandbox_backends: Object.values(SandboxBackendKind),
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  if (command === "eval") {
    const trialsRaw = parsed.trials;
    const trials = trialsRaw ? Math.max(1, Number.parseInt(trialsRaw, 10) || 3) : 3;
    const report = await new CrossHarnessBenchmarkRunner(settings).runMatrix({ trials });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.all_passed ? 0 : 1;
  }

  if (command === "serve") {
    let port: number;
    try {
      port = parsePortOption(parsed.port, settings.control_port);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
    const logger = configureRuntimeLogging("MeowHub");
    const host = parsed.host ?? settings.control_host;
    const rt = new MeowHubRuntime(settings, { sync_external_proxy: true });
    const app = createControlApp(rt);
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals) => {
      if (shuttingDown) return;
      shuttingDown = true;
      logger.info(`Received ${signal}; shutting down MeowHub control plane cleanly`);
      void app
        .close()
        .finally(() => {
          rt.close();
          return rt.flushPendingProxyRevocations();
        })
        .finally(() => {
          process.exit(0);
        });
    };
    process.once("SIGINT", () => shutdown("SIGINT"));
    process.once("SIGTERM", () => shutdown("SIGTERM"));
    await app.listen({ host, port });
    logger.info(`MeowHub control plane listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "serve-proxy") {
    let port: number;
    try {
      port = parsePortOption(parsed.port, settings.egress_proxy_port);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }
    const logger = configureRuntimeLogging("MeowHubProxy");
    const host = parsed.host ?? settings.egress_proxy_host;
    const proxyControlToken =
      process.env["MEOWHUB_PROXY_CONTROL_TOKEN"]?.trim() || settings.admin_bearer_token;
    const app = createEgressProxyApp({
      control_token: proxyControlToken,
    });
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals) => {
      if (shuttingDown) return;
      shuttingDown = true;
      logger.info(`Received ${signal}; shutting down MeowHub egress proxy cleanly`);
      void app.close().finally(() => {
        process.exit(0);
      });
    };
    process.once("SIGINT", () => shutdown("SIGINT"));
    process.once("SIGTERM", () => shutdown("SIGTERM"));
    await app.listen({ host, port });
    logger.info(`MeowHub egress proxy listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "mcp") {
    configureRuntimeLogging("MeowHub");
    const server = buildMcpServer();
    const transport = new StdioServerTransport();
    const shutdown = () => {
      void server.close().finally(() => {
        process.exit(0);
      });
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await server.connect(transport);
    return 0;
  }

  process.stderr.write(`Unknown command: ${command}\n`);
  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  main().then(
    (code) => {
      if (code !== 0) process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
