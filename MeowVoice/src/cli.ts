#!/usr/bin/env node
/**
 * MeowVoice CLI: `meowvoice serve | eval | info | mcp`.
 */

import { parseArgs } from "node:util";
import { configureRuntimeLogging, isMainCliEntry } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createApp } from "./api/app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { VoiceSettings } from "./config.js";
import { VoiceEvalHarness } from "./evaluation/runner.js";
import { MeowVoiceRuntime } from "./runtime.js";
import { VERSION } from "./version.js";

export function parseFlagValue(args: readonly string[], flag: string): string | null {
  const isLong = flag.startsWith("--");
  const name = flag.replace(/^-+/, "");
  if (!name) return null;
  const { values } = parseArgs({
    args: [...args],
    options: {
      [name]: isLong || name.length !== 1 ? { type: "string" } : { type: "string", short: name },
    },
    allowPositionals: true,
    strict: false,
  });
  const value = values[name];
  return typeof value === "string" ? value : null;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let values: {
    help?: boolean;
    runs?: string;
    host?: string;
    port?: string;
  };
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: [...argv],
      options: {
        help: { type: "boolean", short: "h" },
        runs: { type: "string" },
        host: { type: "string" },
        port: { type: "string" },
      },
      allowPositionals: true,
      strict: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 1;
  }

  const helpRequested = values.help === true;
  const command = positionals[0];
  if (helpRequested || !command) {
    process.stdout.write(
      "Usage: meowvoice <command> [options]\n\n" +
        "Commands:\n" +
        "  info                         Print service configuration, SLA invariants & sibling endpoints\n" +
        "  eval [--runs <n>]            Run Crawl -> Walk -> Run voice eval harness\n" +
        "  serve [--host H] [--port P]  Run Fastify + WebSocket + WebRTC + SIP gateway (:8030)\n" +
        "  mcp                          Run MCP voice control plane server over stdio\n",
    );
    return helpRequested ? 0 : 1;
  }

  const settings = new VoiceSettings();

  if (command === "info") {
    const payload = {
      service: settings.service_name,
      version: VERSION,
      mode: "pure_template",
      port: settings.port,
      profile: settings.profile,
      default_engine_mode: settings.default_engine_mode,
      target_e2e_latency_ms: settings.target_e2e_latency_ms,
      first_turn_heavy_prefetch: settings.enable_first_turn_heavy_prefetch,
      llm_max_retries: settings.llm_max_retries,
      allow_silent_local_to_cloud_stt_fallback:
        settings.allow_silent_local_to_cloud_stt_fallback,
      telemetry_privacy_mode: settings.telemetry_privacy_mode,
      zero_data_retention: settings.zero_data_retention,
      inference_geo: settings.inference_geo,
      siblings: {
        meowwiki: settings.meowwiki_url,
        meowrag: settings.meowrag_url,
        meowgate: settings.meowgate_url,
        meowflow: settings.meowflow_url,
        meowharness: settings.meowharness_url,
        meowconsole: settings.meowconsole_url,
      },
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 0;
  }

  if (command === "eval") {
    const runsRaw = typeof values.runs === "string" ? values.runs : null;
    const runs = runsRaw ? Math.max(1, Number.parseInt(runsRaw, 10) || 3) : 3;
    const report = await new VoiceEvalHarness(settings).runFullSuite(runs);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.all_passed ? 0 : 1;
  }

  if (command === "serve") {
    const logger = configureRuntimeLogging("MeowVoice");
    const host = typeof values.host === "string" ? values.host : settings.host;
    const portRaw = typeof values.port === "string" ? values.port : null;
    const parsedPort = portRaw ? Number.parseInt(portRaw, 10) : Number.NaN;
    const port = Number.isFinite(parsedPort) ? parsedPort : settings.port;
    const runtime = new MeowVoiceRuntime(settings);
    const app = createApp(runtime);
    let shuttingDown = false;
    const handleSignal = (signal: NodeJS.Signals): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      logger.info(`Received ${signal}; shutting down MeowVoice gracefully`);
      void (async () => {
        try {
          await app.close();
        } finally {
          runtime.shutdown();
          await runtime.close();
          process.exitCode = 0;
        }
      })();
    };
    process.once("SIGINT", handleSignal);
    process.once("SIGTERM", handleSignal);
    await app.listen({ host, port });
    logger.info(`MeowVoice gateway listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "mcp") {
    configureRuntimeLogging("MeowVoice");
    const runtime = new MeowVoiceRuntime(settings);
    const server = buildMcpServer(runtime, {
      principal: "stdio_local_admin",
      roles: ["admin"],
      is_admin: true,
    });
    const handleSignal = (): void => {
      void server.close().catch(() => undefined);
      runtime.shutdown();
      void runtime.close().catch(() => undefined);
    };
    process.once("SIGINT", handleSignal);
    process.once("SIGTERM", handleSignal);
    const transport = new StdioServerTransport();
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
