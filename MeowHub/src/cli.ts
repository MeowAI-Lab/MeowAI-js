#!/usr/bin/env node
/**
 * MeowHub CLI: `meowhub serve | serve-proxy | eval | info | mcp-stdio` (alias: `mcp`).
 */

import { parseArgs } from "node:util";
import {
  assertStartupPreflight,
  configureRuntimeLogging,
  isDevEnvironment,
  isMainCliEntry,
  parseEnvBool,
  parseEnvIntStrict,
  parseEnvStringList,
  resolveStrictEnvironment,
  runLivePreflight,
  runStaticPreflight,
  validateProductionSecret,
  verifyReleaseBundlePinnedForProduction,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createControlApp } from "./api/control-app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { HubSettings, loadManagedHardLocksFromEnv, RuntimeProfile } from "./config.js";
import { CrossHarnessBenchmarkRunner } from "./evaluation/benchmark.js";
import { GracefulShutdownCoordinator } from "./lifecycle.js";
import { HarnessKind, SandboxBackendKind } from "./models.js";
import { createEgressProxyApp } from "./proxy/egress-app.js";
import { OwaspSkillStaticScanner, type SmokeStepResponse } from "./release/index.js";
import { MeowHubRuntime } from "./runtime.js";
import { VERSION } from "./version.js";

const USAGE_TEXT =
  "Usage: meowhub <command> [options]\n\n" +
  "Commands:\n" +
  "  info                               Print gateway config, Managed Hard Locks & sibling URLs\n" +
  "  eval [--trials <n>]                Run cross-(Model, Harness) pass^k benchmark gate\n" +
  "  serve [--host H] [--port P]        Run MeowHub Control Plane (:8040)\n" +
  "  serve-proxy [--host H] [--port P]  Run MeowHub Zero-Credential Egress Proxy (:8041)\n" +
  "  mcp-stdio                          Run MCP platform control plane over stdio (alias: mcp)\n";

export interface ParsedHubCliArgs {
  command: string | null;
  help: boolean;
  live?: boolean;
  requireEnv?: string[];
  trials?: string;
  host?: string;
  port?: string;
  prompt?: string;
  harness?: string;
  sandbox?: string;
  suite?: string;
  toVersion?: string;
  reason?: string;
  level?: string;
  shedTool?: string[];
  fallbackModel?: string;
  dir?: string;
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
      live: { type: "boolean" },
      "require-env": { type: "string", multiple: true },
      trials: { type: "string" },
      host: { type: "string" },
      port: { type: "string" },
      prompt: { type: "string" },
      harness: { type: "string" },
      sandbox: { type: "string" },
      suite: { type: "string" },
      "to-version": { type: "string" },
      reason: { type: "string" },
      level: { type: "string" },
      "shed-tool": { type: "string", multiple: true },
      "fallback-model": { type: "string" },
      dir: { type: "string" },
    },
    allowPositionals: true,
    strict: true,
  });
  return {
    command: positionals[0] ?? null,
    help: Boolean(values.help),
    ...(values.live !== undefined ? { live: Boolean(values.live) } : {}),
    ...(values["require-env"] !== undefined ? { requireEnv: values["require-env"] } : {}),
    trials: values.trials,
    host: values.host,
    port: values.port,
    prompt: values.prompt,
    harness: values.harness,
    sandbox: values.sandbox,
    suite: values.suite,
    toVersion: values["to-version"],
    reason: values.reason,
    level: values.level,
    shedTool: values["shed-tool"],
    fallbackModel: values["fallback-model"],
    dir: values.dir,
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
        : env["PORT"] !== undefined
          ? parseEnvIntStrict(env["PORT"], "PORT")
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
      managed_hard_locks: loadManagedHardLocksFromEnv(env),
      trusted_proxies:
        env["MEOWHUB_TRUSTED_PROXIES"] !== undefined
          ? parseEnvStringList(env["MEOWHUB_TRUSTED_PROXIES"])
          : [],
      zero_data_retention: zeroDataRetention,
      inference_geo: env["MEOWHUB_INFERENCE_GEO"] ?? env["MEOW_INFERENCE_GEO"] ?? "cn-shanghai",
      supported_harnesses: Object.values(HarnessKind),
      supported_sandbox_backends: Object.values(SandboxBackendKind),
      siblings: {
        meowrag: env["MEOWHUB_MEOWRAG_URL"] ?? env["MEOWRAG_URL"] ?? "http://127.0.0.1:8000",
        meowflow: env["MEOWHUB_MEOWFLOW_URL"] ?? env["MEOWFLOW_URL"] ?? "http://127.0.0.1:8010",
        meowwiki: env["MEOWHUB_MEOWWIKI_URL"] ?? env["MEOWWIKI_URL"] ?? "http://127.0.0.1:8020",
        meowvoice: env["MEOWHUB_MEOWVOICE_URL"] ?? env["MEOWVOICE_URL"] ?? "http://127.0.0.1:8030",
        meowharness:
          env["MEOWHUB_MEOWHARNESS_URL"] ?? env["MEOWHARNESS_URL"] ?? "http://127.0.0.1:8090",
        meowgate: env["MEOWHUB_MEOWGATE_URL"] ?? env["MEOWGATE_URL"] ?? "http://127.0.0.1:8095",
        meowconsole:
          env["MEOWHUB_MEOWCONSOLE_URL"] ?? env["MEOWCONSOLE_URL"] ?? "http://127.0.0.1:3000",
        meowontology:
          env["MEOWHUB_MEOWONTOLOGY_URL"] ?? env["MEOWONTOLOGY_URL"] ?? "http://127.0.0.1:8080",
      },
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
        : env["PORT"] !== undefined
          ? parseEnvIntStrict(env["PORT"], "PORT")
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
    const proxyShutdown = new GracefulShutdownCoordinator();
    const app = createEgressProxyApp({
      control_token: proxyControlToken,
      max_bindings: proxyMaxBindings,
      max_body_bytes: proxyMaxBodyBytes,
      redis_url: redisUrl,
      production_mode: isProd,
      shutdown: proxyShutdown,
    });
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals) => {
      if (shuttingDown) return;
      shuttingDown = true;
      proxyShutdown.markDraining(`signal_${signal.toLowerCase()}`);
      logger.info(`Received ${signal}; draining MeowHub egress proxy cleanly`);
      void proxyShutdown
        .drainAndFlush({ reason: `signal_${signal.toLowerCase()}` })
        .finally(() => app.close())
        .finally(() => {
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

  if (command === "preflight" || command === "doctor") {
    const report = parsed.live
      ? await runLivePreflight({
          service: "meowhub",
          environment: settings.environment,
          requiredEnvVars: parsed.requireEnv ?? [],
        })
      : runStaticPreflight({
          service: "meowhub",
          environment: settings.environment,
          requiredEnvVars: parsed.requireEnv ?? [],
        });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.ok ? 0 : 1;
  }

  if (command === "eval") {
    const trialsRaw = parsed.trials;
    const trials = trialsRaw ? Math.max(1, Number.parseInt(trialsRaw, 10) || 3) : 3;
    const report = await new CrossHarnessBenchmarkRunner(settings).runMatrix({ trials });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.all_passed ? 0 : 1;
  }

  if (command === "run-once") {
    const promptText = parsed.prompt?.trim();
    if (!promptText) {
      process.stderr.write("Missing required --prompt for run-once\n");
      return 1;
    }
    const harnessKind = (parsed.harness ?? HarnessKind.SCRIPTED) as HarnessKind;
    const sandboxBackend = (parsed.sandbox ?? SandboxBackendKind.LOCAL_ISOLATED) as SandboxBackendKind;
    const rt = new MeowHubRuntime(settings);
    const rec = await rt.createHostedSession({
      harness_kind: harnessKind,
      sandbox_backend: sandboxBackend,
    });
    try {
      const turn = await rt.promptSession(rec.session_id, { prompt: promptText });
      const frames = Array.isArray(turn["frames"]) ? turn["frames"] : [];
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: true,
            mode: "tier1_run_once",
            session_id: rec.session_id,
            harness_kind: rec.harness_kind,
            frames_count: frames.length,
            turn_llm_usd_fraction: turn["turn_llm_usd_fraction"],
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    } finally {
      rt.closeSession(rec.session_id);
      await rt.session_store.flushMirrors();
      rt.close();
    }
  }

  if (command === "serve") {
    assertStartupPreflight(
      runStaticPreflight({ service: "meowhub", environment: settings.environment }),
    );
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
    if (settings.is_non_dev) {
      verifyReleaseBundlePinnedForProduction(rt.buildReleaseBundle());
    }
    const app = createControlApp(rt);
    let shuttingDown = false;
    const shutdown = (signal: NodeJS.Signals) => {
      if (shuttingDown) return;
      shuttingDown = true;
      rt.shutdown.markDraining(`signal_${signal.toLowerCase()}`);
      logger.info(`Received ${signal}; draining MeowHub control plane cleanly`);
      void rt.shutdown
        .drainAndFlush({ reason: `signal_${signal.toLowerCase()}` })
        .finally(() => app.close())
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

  if (command === "scan-skills") {
    const dir = parsed.dir?.trim();
    if (!dir) {
      process.stderr.write("Missing required --dir for scan-skills\n");
      return 1;
    }
    const rep = new OwaspSkillStaticScanner().scanDirectory(dir);
    process.stdout.write(`${JSON.stringify(rep, null, 2)}\n`);
    return rep.passed ? 0 : 1;
  }

  if (command === "kill-switch") {
    const rt = new MeowHubRuntime(settings);
    const st = rt.kill_switch.applyHotConfig({
      level: parsed.level ?? "normal",
      reason: parsed.reason ?? "cli_ops_override",
      updated_by: "cli_operator",
      shed_tools: parsed.shedTool ?? [],
      forced_fallback_model: parsed.fallbackModel ?? null,
    });
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          level: st.level,
          shed_tools: [...st.shed_tools].sort(),
          forced_fallback_model: st.forced_fallback_model,
          reason: st.reason,
        },
        null,
        2,
      )}\n`,
    );
    rt.close();
    return 0;
  }

  if (command === "rollback") {
    const toVer = parsed.toVersion?.trim();
    if (!toVer) {
      process.stderr.write("Missing required --to-version for rollback\n");
      return 1;
    }
    const rt = new MeowHubRuntime(settings);
    if (toVer !== rt.release_registry.active_version) {
      rt.registerCurrentReleaseBundle({ version_tag: toVer, activate: false });
    }
    const ev = rt.release_registry.rollbackTo(toVer, {
      operator_id: "cli_operator",
      reason: parsed.reason ?? "cli_operator_rollback",
      audit_trail: rt.audit,
    });
    process.stdout.write(`${JSON.stringify(ev, null, 2)}\n`);
    rt.close();
    return 0;
  }

  if (command === "smoke") {
    const suitePath = parsed.suite?.trim();
    if (!suitePath) {
      process.stderr.write("Missing required --suite for smoke\n");
      return 1;
    }
    const rt = new MeowHubRuntime(settings);
    const app = createControlApp(rt);
    const headers = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const smokeRep = await rt.smoke_runner.runSuiteFile(suitePath, async (step): Promise<SmokeStepResponse> => {
        const method = String(step["method"] ?? "GET").toUpperCase() as "GET" | "POST";
        const url = String(step["path"] ?? "/healthz");
        const body = step["body"] as Record<string, unknown> | undefined;
        const resp = await app.inject({
          method,
          url,
          headers,
          ...(body !== undefined ? { payload: body } : {}),
        });
        let rid: string | null = null;
        try {
          const parsedJson = resp.json() as Record<string, unknown>;
          rid =
            typeof parsedJson["id"] === "string"
              ? parsedJson["id"]
              : typeof parsedJson["response_id"] === "string"
                ? parsedJson["response_id"]
                : null;
        } catch {
          rid = null;
        }
        return { status_code: resp.statusCode, text: resp.body, response_id: rid };
      });
      process.stdout.write(`${JSON.stringify(smokeRep, null, 2)}\n`);
      return smokeRep["passed"] ? 0 : 1;
    } finally {
      await app.close();
      rt.close();
    }
  }

  if (command === "mcp-stdio" || command === "mcp") {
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
