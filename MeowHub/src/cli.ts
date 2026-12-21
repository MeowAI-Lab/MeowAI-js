#!/usr/bin/env node
/**
 * MeowHub CLI: `meowhub serve | serve-proxy | eval | info | mcp`.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { configureRuntimeLogging } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createControlApp } from "./api/control-app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { HubSettings } from "./config.js";
import { CrossHarnessBenchmarkRunner } from "./evaluation/benchmark.js";
import { HarnessKind, SandboxBackendKind } from "./models.js";
import { createEgressProxyApp } from "./proxy/egress-app.js";
import { VERSION } from "./version.js";

export function parseFlagValue(args: readonly string[], flag: string): string | null {
  const eqPrefix = `${flag}=`;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag && i + 1 < args.length) {
      return args[i + 1] ?? null;
    }
    if (arg.startsWith(eqPrefix)) {
      return arg.slice(eqPrefix.length);
    }
  }
  return null;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const command = argv[0];
  if (!command || command === "-h" || command === "--help") {
    process.stdout.write(
      "Usage: meowhub <command> [options]\n\n" +
        "Commands:\n" +
        "  info                               Print gateway config, Managed Hard Locks & sibling URLs\n" +
        "  eval [--trials <n>]                Run cross-(Model, Harness) pass^k benchmark gate\n" +
        "  serve [--host H] [--port P]        Run MeowHub Control Plane (:8040)\n" +
        "  serve-proxy [--host H] [--port P]  Run MeowHub Zero-Credential Egress Proxy (:8041)\n" +
        "  mcp                                Run MCP platform control plane over stdio\n",
    );
    return command ? 0 : 1;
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
    const trialsRaw = parseFlagValue(argv, "--trials");
    const trials = trialsRaw ? Math.max(1, Number.parseInt(trialsRaw, 10) || 3) : 3;
    const report = await new CrossHarnessBenchmarkRunner(settings).runMatrix({ trials });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.all_passed ? 0 : 1;
  }

  if (command === "serve") {
    const logger = configureRuntimeLogging("MeowHub");
    const host = parseFlagValue(argv, "--host") ?? settings.control_host;
    const portRaw = parseFlagValue(argv, "--port");
    const port = portRaw ? Number.parseInt(portRaw, 10) : settings.control_port;
    const app = createControlApp();
    await app.listen({ host, port });
    logger.info(`MeowHub control plane listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "serve-proxy") {
    const logger = configureRuntimeLogging("MeowHubProxy");
    const host = parseFlagValue(argv, "--host") ?? settings.egress_proxy_host;
    const portRaw = parseFlagValue(argv, "--port");
    const port = portRaw ? Number.parseInt(portRaw, 10) : settings.egress_proxy_port;
    const app = createEgressProxyApp();
    await app.listen({ host, port });
    logger.info(`MeowHub egress proxy listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "mcp") {
    configureRuntimeLogging("MeowHub");
    const server = buildMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
    return 0;
  }

  process.stderr.write(`Unknown command: ${command}\n`);
  return 1;
}

function isMainEntry(): boolean {
  if (typeof process === "undefined" || !process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainEntry()) {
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
