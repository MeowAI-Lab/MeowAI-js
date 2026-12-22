#!/usr/bin/env node
/**
 * MeowHub CLI: `meowhub serve | serve-proxy | eval | info | mcp`.
 */

import { parseArgs } from "node:util";
import {
  configureRuntimeLogging,
  isDevEnvironment,
  isMainCliEntry,
  parseEnvBool,
  parseEnvIntStrict,
  resolveStrictEnvironment,
  validateProductionSecret,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createControlApp } from "./api/control-app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { createManagedHardLocks, HubSettings, RuntimeProfile } from "./config.js";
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

  if (command === "info") {
    const env = process.env;
    const rawProfile = (env["MEOWHUB_PROFILE"] ?? RuntimeProfile.LOCAL_ZERO_DOCKER).trim();
    const controlPort =
      env["MEOWHUB_CONTROL_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_CONTROL_PORT"], "MEOWHUB_CONTROL_PORT")
        : 8040;
    const egressProxyPort =
      env["MEOWHUB_EGRESS_PROXY_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_EGRESS_PROXY_PORT"], "MEOWHUB_EGRESS_PROXY_PORT")
        : 8041;
    const zeroDataRetention =
      env["MEOWHUB_ZERO_DATA_RETENTION"] !== undefined
        ? parseEnvBool(env["MEOWHUB_ZERO_DATA_RETENTION"], "MEOWHUB_ZERO_DATA_RETENTION")
        : true;
    const payload = {
      service: env["MEOWHUB_SERVICE_NAME"] ?? "meowhub",
      version: VERSION,
      mode: "pure_template",
      control_port: controlPort,
      egress_proxy_port: egressProxyPort,
      profile: rawProfile,
      managed_hard_locks: createManagedHardLocks(),
      zero_data_retention: zeroDataRetention,
      inference_geo: env["MEOWHUB_INFERENCE_GEO"] ?? env["MEOW_INFERENCE_GEO"] ?? "cn-shanghai",
      supported_harnesses: Object.values(HarnessKind),
      supported_sandbox_backends: Object.values(SandboxBackendKind),
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  if (command === "serve-proxy") {
    const env = process.env;
    const rawProfile = (env["MEOWHUB_PROFILE"] ?? "").trim().toLowerCase();
    const strictEnv = resolveStrictEnvironment("MEOWHUB", env, { fallbackToMeow: true });
    const effectiveEnv =
      rawProfile === RuntimeProfile.PRODUCTION && isDevEnvironment(strictEnv)
        ? "production"
        : strictEnv;
    const isProd = !isDevEnvironment(effectiveEnv);

    const proxyAllowRedirects =
      env["MEOWHUB_PROXY_ALLOW_REDIRECTS"] !== undefined
        ? parseEnvBool(env["MEOWHUB_PROXY_ALLOW_REDIRECTS"], "MEOWHUB_PROXY_ALLOW_REDIRECTS")
        : false;
    if (proxyAllowRedirects) {
      throw new Error(
        "SECURITY REDLINE: Egress proxy auto-redirects must remain false (anti-GHSA-565j)",
      );
    }

    const defaultProxyPort =
      env["MEOWHUB_EGRESS_PROXY_PORT"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_EGRESS_PROXY_PORT"], "MEOWHUB_EGRESS_PROXY_PORT")
        : 8041;
    let port: number;
    try {
      port = parsePortOption(parsed.port, defaultProxyPort);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const proxyMaxBindings =
      env["MEOWHUB_PROXY_MAX_BINDINGS"] !== undefined
        ? parseEnvIntStrict(env["MEOWHUB_PROXY_MAX_BINDINGS"], "MEOWHUB_PROXY_MAX_BINDINGS")
        : 32;
    const proxyMaxBodyBytes =
      env["MEOWHUB_PROXY_MAX_BODY_SUB_BYTES"] !== undefined
        ? parseEnvIntStrict(
            env["MEOWHUB_PROXY_MAX_BODY_SUB_BYTES"],
            "MEOWHUB_PROXY_MAX_BODY_SUB_BYTES",
          )
        : 16 * 1024 * 1024;
    const redisUrl = env["MEOWHUB_REDIS_URL"] ?? env["REDIS_URL"] ?? null;

    const proxyControlToken = (
      env["MEOWHUB_PROXY_CONTROL_TOKEN"]?.trim() ||
      env["MEOWHUB_ADMIN_BEARER_TOKEN"]?.trim() ||
      (isProd ? "" : "meowhub-dev-admin-token")
    ).trim();
    if (isProd) {
      validateProductionSecret(proxyControlToken, {
        fieldName: "proxy_control_token",
        environment: effectiveEnv,
        minLength: 24,
      });
    }

    const logger = configureRuntimeLogging("MeowHubProxy");
    const host = parsed.host ?? env["MEOWHUB_EGRESS_PROXY_HOST"] ?? "127.0.0.1";
    const app = createEgressProxyApp({
      control_token: proxyControlToken,
      max_bindings: proxyMaxBindings,
      max_body_bytes: proxyMaxBodyBytes,
      redis_url: redisUrl,
      production_mode: isProd,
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

  const settings = new HubSettings();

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
