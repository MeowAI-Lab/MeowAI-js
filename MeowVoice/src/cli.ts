#!/usr/bin/env node
/**
 * MeowVoice CLI: `meowvoice serve | eval | info | mcp`.
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { configureRuntimeLogging } from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { createApp } from "./api/app.js";
import { buildMcpServer } from "./api/mcp-server.js";
import { VoiceSettings } from "./config.js";
import { VoiceEvalHarness } from "./evaluation/runner.js";
import { VERSION } from "./version.js";

export function parseFlagValue(args: readonly string[], flag: string): string | null {
  const prefix = `${flag}=`;
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === flag && i + 1 < args.length) {
      return args[i + 1] ?? null;
    }
    if (arg.startsWith(prefix)) {
      return arg.slice(prefix.length);
    }
  }
  return null;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const command = argv[0];
  if (!command || command === "-h" || command === "--help") {
    process.stdout.write(
      "Usage: meowvoice <command> [options]\n\n" +
        "Commands:\n" +
        "  info                         Print service configuration, SLA invariants & sibling endpoints\n" +
        "  eval [--runs <n>]            Run Crawl -> Walk -> Run voice eval harness\n" +
        "  serve [--host H] [--port P]  Run Fastify + WebSocket + WebRTC + SIP gateway (:8030)\n" +
        "  mcp                          Run MCP voice control plane server over stdio\n",
    );
    return command ? 0 : 1;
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
    const runsRaw = parseFlagValue(argv, "--runs");
    const runs = runsRaw ? Math.max(1, Number.parseInt(runsRaw, 10) || 3) : 3;
    const report = await new VoiceEvalHarness(settings).runFullSuite(runs);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.all_passed ? 0 : 1;
  }

  if (command === "serve") {
    const logger = configureRuntimeLogging("MeowVoice");
    const host = parseFlagValue(argv, "--host") ?? settings.host;
    const portRaw = parseFlagValue(argv, "--port");
    const port = portRaw ? Number.parseInt(portRaw, 10) : settings.port;
    const app = createApp();
    await app.listen({ host, port });
    logger.info(`MeowVoice gateway listening on http://${host}:${port}`);
    return 0;
  }

  if (command === "mcp") {
    configureRuntimeLogging("MeowVoice");
    const server = buildMcpServer();
    const transport = new StdioServerTransport();
    await server.connect(transport);
    return 0;
  }

  process.stderr.write(`Unknown command: ${command}\n`);
  return 1;
}

function isMainModule(): boolean {
  if (typeof process === "undefined" || !process.argv[1]) {
    return false;
  }
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) {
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
