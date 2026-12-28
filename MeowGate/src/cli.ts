#!/usr/bin/env node
/**
 * MeowGate CLI: info, version, route, pipeline, extract, guard, judge, decide, batch, serve & mcp-stdio.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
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

import { GateSettings } from "./config.js";
import { FailMode, RiskTier, createPrincipal } from "./domain/models.js";
import { runStage7CiEvalGate } from "./evals/ci-gate.js";
import { createApp } from "./surfaces/app.js";
import { createStatelessMcpServer } from "./surfaces/mcp-server.js";
import { MeowGateSidecar, buildDefaultSidecar } from "./surfaces/sidecar-sdk.js";
import { MEOWGATE_VERSION } from "./version.js";

const USAGE_LINE =
  "Usage: meowgate <info|version|preflight|eval-gate|route|pipeline|extract|guard|judge|decide|batch|serve|mcp-stdio> [options]\n";

export type ParsedCliCommand =
  | { readonly kind: "help" }
  | { readonly kind: "info" }
  | { readonly kind: "preflight"; readonly live: boolean; readonly requireEnv: readonly string[] }
  | {
      readonly kind: "eval-gate";
      readonly promptfooConfig?: string;
      readonly maxHnFpr: number;
      readonly minKappa: number;
    }
  | { readonly kind: "version" }
  | { readonly kind: "route"; readonly text: string; readonly tenantId: string }
  | {
      readonly kind: "pipeline";
      readonly text: string;
      readonly tenantId: string;
      readonly documentText?: string;
      readonly options?: readonly string[];
      readonly predicate?: string;
      readonly rubric?: string;
      readonly candidateOutput?: string;
    }
  | {
      readonly kind: "extract";
      readonly documentText: string;
      readonly tenantId: string;
    }
  | {
      readonly kind: "guard-ingress";
      readonly text: string;
      readonly tenantId: string;
    }
  | {
      readonly kind: "guard-action";
      readonly intent: string;
      readonly action: string;
      readonly args: Record<string, unknown>;
      readonly riskTier: RiskTier | null;
      readonly tenantId: string;
    }
  | {
      readonly kind: "judge";
      readonly rubric: string;
      readonly candidate: string;
      readonly expected?: string;
      readonly tenantId: string;
    }
  | {
      readonly kind: "decide";
      readonly stateText: string;
      readonly options?: readonly string[];
      readonly predicate?: string;
      readonly tenantId: string;
    }
  | {
      readonly kind: "batch-advise";
      readonly itemCount: number;
      readonly sharedPrefixTokens: number;
      readonly perItemDynamicTokens: number;
      readonly perItemOutputTokens: number;
      readonly slaHours: number;
    }
  | {
      readonly kind: "serve";
      readonly host?: string;
      readonly port?: number;
      readonly sqlitePath: string;
    }
  | { readonly kind: "mcp-stdio"; readonly sqlitePath: string }
  | { readonly kind: "error"; readonly message: string; readonly exitCode: 2 };

function resolveSqlitePath(cliValue: string | undefined): string {
  const fromCli = (cliValue ?? "").trim();
  if (fromCli) {
    return fromCli;
  }
  const fromEnv = (process.env["MEOWGATE_SQLITE_PATH"] ?? "").trim();
  if (fromEnv) {
    return fromEnv;
  }
  return ".meowgate_state.db";
}

function parseStrictPort(raw: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return Number.NaN;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (Number.isNaN(parsed) || parsed < 0 || parsed > 65535) {
    return Number.NaN;
  }
  return parsed;
}

function parseNonNegInt(raw: string | undefined, name: string): number | string {
  if (raw === undefined || !/^\d+$/.test(raw.trim())) {
    return `Invalid or missing --${name}: expected non-negative integer\n`;
  }
  return Number.parseInt(raw.trim(), 10);
}

export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  let values: {
    help?: boolean;
    live?: boolean;
    "require-env"?: string[];
    host?: string;
    port?: string;
    "sqlite-path"?: string;
    "tenant-id"?: string;
    "document-text"?: string;
    file?: string;
    options?: string;
    predicate?: string;
    rubric?: string;
    candidate?: string;
    expected?: string;
    intent?: string;
    action?: string;
    args?: string;
    "risk-tier"?: string;
    items?: string;
    "prefix-tokens"?: string;
    "dynamic-tokens"?: string;
    "output-tokens"?: string;
    "sla-hours"?: string;
    "promptfoo-config"?: string;
    "max-hn-fpr"?: string;
    "min-kappa"?: string;
  };
  let positionals: string[];

  try {
    const parsed = parseArgs({
      args: [...argv],
      options: {
        help: { type: "boolean", short: "h" },
        live: { type: "boolean" },
        "require-env": { type: "string", multiple: true },
        host: { type: "string" },
        port: { type: "string" },
        "sqlite-path": { type: "string" },
        "tenant-id": { type: "string" },
        "document-text": { type: "string" },
        file: { type: "string" },
        options: { type: "string" },
        predicate: { type: "string" },
        rubric: { type: "string" },
        candidate: { type: "string" },
        expected: { type: "string" },
        intent: { type: "string" },
        action: { type: "string" },
        args: { type: "string" },
        "risk-tier": { type: "string" },
        items: { type: "string" },
        "prefix-tokens": { type: "string" },
        "dynamic-tokens": { type: "string" },
        "output-tokens": { type: "string" },
        "sla-hours": { type: "string" },
        "promptfoo-config": { type: "string" },
        "max-hn-fpr": { type: "string" },
        "min-kappa": { type: "string" },
      },
      strict: true,
      allowPositionals: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (err) {
    return {
      kind: "error",
      message: `${err instanceof Error ? err.message : String(err)}\n`,
      exitCode: 2,
    };
  }

  if (values.help) {
    return { kind: "help" };
  }

  const [cmd, ...restPositionals] = positionals;
  if (!cmd) {
    return { kind: "error", message: USAGE_LINE, exitCode: 2 };
  }

  const checkDisallowedOptions = (allowed: ReadonlySet<string>): ParsedCliCommand | null => {
    for (const [k, v] of Object.entries(values)) {
      if (v !== undefined && k !== "help" && !allowed.has(k)) {
        return {
          kind: "error",
          message: `Option '--${k}' is not valid for '${cmd}'\n`,
          exitCode: 2,
        };
      }
    }
    return null;
  };

  const resolveTenantId = (): string | ParsedCliCommand => {
    if (values["tenant-id"] !== undefined && !values["tenant-id"].trim()) {
      return { kind: "error", message: "Invalid --tenant-id: empty value\n", exitCode: 2 };
    }
    return values["tenant-id"]?.trim() ?? "tenant_default";
  };

  if (cmd === "version") {
    const optErr = checkDisallowedOptions(new Set());
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'version'\n", exitCode: 2 };
    }
    return { kind: "version" };
  }

  if (cmd === "preflight" || cmd === "doctor") {
    const optErr = checkDisallowedOptions(new Set(["live", "require-env"]));
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: `Unexpected arguments for '${cmd}'\n`, exitCode: 2 };
    }
    return {
      kind: "preflight",
      live: Boolean(values.live),
      requireEnv: values["require-env"] ?? [],
    };
  }

  if (cmd === "eval-gate") {
    const optErr = checkDisallowedOptions(
      new Set(["promptfoo-config", "max-hn-fpr", "min-kappa"]),
    );
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'eval-gate'\n", exitCode: 2 };
    }
    const maxHnFpr = values["max-hn-fpr"] !== undefined ? Number(values["max-hn-fpr"]) : 0.05;
    const minKappa = values["min-kappa"] !== undefined ? Number(values["min-kappa"]) : 0.75;
    if (!Number.isFinite(maxHnFpr) || maxHnFpr < 0 || maxHnFpr > 1) {
      return { kind: "error", message: "Invalid --max-hn-fpr: expected [0, 1]\n", exitCode: 2 };
    }
    if (!Number.isFinite(minKappa) || minKappa < -1 || minKappa > 1) {
      return { kind: "error", message: "Invalid --min-kappa: expected [-1, 1]\n", exitCode: 2 };
    }
    return {
      kind: "eval-gate",
      ...(values["promptfoo-config"] !== undefined
        ? { promptfooConfig: values["promptfoo-config"] }
        : {}),
      maxHnFpr,
      minKappa,
    };
  }

  if (cmd === "info") {
    const optErr = checkDisallowedOptions(new Set());
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'info'\n", exitCode: 2 };
    }
    return { kind: "info" };
  }

  if (cmd === "route") {
    const optErr = checkDisallowedOptions(new Set(["tenant-id"]));
    if (optErr) return optErr;
    const tenantId = resolveTenantId();
    if (typeof tenantId !== "string") return tenantId;
    const text = restPositionals.join(" ").trim();
    if (!text) {
      return {
        kind: "error",
        message: "Usage: meowgate route <text> [--tenant-id <id>]\n",
        exitCode: 2,
      };
    }
    return { kind: "route", text, tenantId };
  }

  if (cmd === "pipeline") {
    const optErr = checkDisallowedOptions(
      new Set(["tenant-id", "document-text", "options", "predicate", "rubric", "candidate"]),
    );
    if (optErr) return optErr;
    const tenantId = resolveTenantId();
    if (typeof tenantId !== "string") return tenantId;
    const text = restPositionals.join(" ").trim();
    if (!text) {
      return {
        kind: "error",
        message:
          "Usage: meowgate pipeline <text> [--document-text <doc>] [--options a,b] [--rubric <r>]\n",
        exitCode: 2,
      };
    }
    const opts = values.options
      ? values.options
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
    return {
      kind: "pipeline",
      text,
      tenantId,
      ...(values["document-text"] !== undefined ? { documentText: values["document-text"] } : {}),
      ...(opts && opts.length > 0 ? { options: opts } : {}),
      ...(values.predicate !== undefined ? { predicate: values.predicate } : {}),
      ...(values.rubric !== undefined ? { rubric: values.rubric } : {}),
      ...(values.candidate !== undefined ? { candidateOutput: values.candidate } : {}),
    };
  }

  if (cmd === "extract") {
    const optErr = checkDisallowedOptions(new Set(["tenant-id", "file"]));
    if (optErr) return optErr;
    const tenantId = resolveTenantId();
    if (typeof tenantId !== "string") return tenantId;
    let documentText = restPositionals.join(" ").trim();
    if (values.file) {
      try {
        documentText = fs.readFileSync(values.file, "utf8");
      } catch (err) {
        return {
          kind: "error",
          message: `Failed to read --file '${values.file}': ${err instanceof Error ? err.message : String(err)}\n`,
          exitCode: 2,
        };
      }
    }
    if (!documentText) {
      return {
        kind: "error",
        message: "Usage: meowgate extract <document_text> | --file <path> [--tenant-id <id>]\n",
        exitCode: 2,
      };
    }
    return { kind: "extract", documentText, tenantId };
  }

  if (cmd === "guard") {
    const [sub, ...subPos] = restPositionals;
    if (sub === "ingress") {
      const optErr = checkDisallowedOptions(new Set(["tenant-id"]));
      if (optErr) return optErr;
      const tenantId = resolveTenantId();
      if (typeof tenantId !== "string") return tenantId;
      const text = subPos.join(" ").trim();
      if (!text) {
        return {
          kind: "error",
          message: "Usage: meowgate guard ingress <text> [--tenant-id <id>]\n",
          exitCode: 2,
        };
      }
      return { kind: "guard-ingress", text, tenantId };
    }
    if (sub === "action") {
      const optErr = checkDisallowedOptions(
        new Set(["tenant-id", "intent", "action", "args", "risk-tier"]),
      );
      if (optErr) return optErr;
      const tenantId = resolveTenantId();
      if (typeof tenantId !== "string") return tenantId;
      const intent = (values.intent ?? "").trim();
      const action = (values.action ?? "").trim();
      if (!intent || !action) {
        return {
          kind: "error",
          message:
            "Usage: meowgate guard action --intent <text> --action <name> [--args <json>] [--risk-tier low|medium|high]\n",
          exitCode: 2,
        };
      }
      let parsedArgs: Record<string, unknown> = {};
      if (values.args) {
        try {
          const obj = JSON.parse(values.args) as unknown;
          if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
            return { kind: "error", message: "--args must be a JSON object\n", exitCode: 2 };
          }
          parsedArgs = obj as Record<string, unknown>;
        } catch (err) {
          return {
            kind: "error",
            message: `Invalid JSON for --args: ${err instanceof Error ? err.message : String(err)}\n`,
            exitCode: 2,
          };
        }
      }
      let riskTier: RiskTier | null = null;
      if (values["risk-tier"]) {
        const norm = values["risk-tier"].trim().toLowerCase();
        if (norm === "low") riskTier = RiskTier.LOW;
        else if (norm === "medium") riskTier = RiskTier.MEDIUM;
        else if (norm === "high") riskTier = RiskTier.HIGH;
        else {
          return {
            kind: "error",
            message: `Invalid --risk-tier '${values["risk-tier"]}': use low, medium, or high\n`,
            exitCode: 2,
          };
        }
      }
      return { kind: "guard-action", intent, action, args: parsedArgs, riskTier, tenantId };
    }
    return {
      kind: "error",
      message: "Usage: meowgate guard <ingress|action> [options]\n",
      exitCode: 2,
    };
  }

  if (cmd === "judge") {
    const optErr = checkDisallowedOptions(new Set(["tenant-id", "rubric", "candidate", "expected"]));
    if (optErr) return optErr;
    const tenantId = resolveTenantId();
    if (typeof tenantId !== "string") return tenantId;
    const rubric = (values.rubric ?? "").trim();
    const candidate = (values.candidate ?? restPositionals.join(" ")).trim();
    if (!rubric || !candidate) {
      return {
        kind: "error",
        message: "Usage: meowgate judge --rubric <text> --candidate <text> [--expected <ref>]\n",
        exitCode: 2,
      };
    }
    return {
      kind: "judge",
      rubric,
      candidate,
      ...(values.expected !== undefined ? { expected: values.expected } : {}),
      tenantId,
    };
  }

  if (cmd === "decide") {
    const optErr = checkDisallowedOptions(new Set(["tenant-id", "options", "predicate"]));
    if (optErr) return optErr;
    const tenantId = resolveTenantId();
    if (typeof tenantId !== "string") return tenantId;
    const stateText = restPositionals.join(" ").trim();
    const opts = values.options
      ? values.options
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
    if (!stateText || ((!opts || opts.length === 0) && !values.predicate)) {
      return {
        kind: "error",
        message: "Usage: meowgate decide <state_text> --options <a,b,c> | --predicate <text>\n",
        exitCode: 2,
      };
    }
    return {
      kind: "decide",
      stateText,
      ...(opts && opts.length > 0 ? { options: opts } : {}),
      ...(values.predicate !== undefined ? { predicate: values.predicate } : {}),
      tenantId,
    };
  }

  if (cmd === "batch") {
    const [sub] = restPositionals;
    if (sub !== "advise") {
      return {
        kind: "error",
        message:
          "Usage: meowgate batch advise --items <n> --prefix-tokens <n> --dynamic-tokens <n> --output-tokens <n> [--sla-hours <h>]\n",
        exitCode: 2,
      };
    }
    const optErr = checkDisallowedOptions(
      new Set(["items", "prefix-tokens", "dynamic-tokens", "output-tokens", "sla-hours"]),
    );
    if (optErr) return optErr;
    const items = parseNonNegInt(values.items, "items");
    if (typeof items === "string") return { kind: "error", message: items, exitCode: 2 };
    const prefixTok = parseNonNegInt(values["prefix-tokens"], "prefix-tokens");
    if (typeof prefixTok === "string") return { kind: "error", message: prefixTok, exitCode: 2 };
    const dynTok = parseNonNegInt(values["dynamic-tokens"], "dynamic-tokens");
    if (typeof dynTok === "string") return { kind: "error", message: dynTok, exitCode: 2 };
    const outTok = parseNonNegInt(values["output-tokens"], "output-tokens");
    if (typeof outTok === "string") return { kind: "error", message: outTok, exitCode: 2 };
    const slaHours = values["sla-hours"] !== undefined ? Number(values["sla-hours"]) : 24.0;
    if (!Number.isFinite(slaHours) || slaHours <= 0) {
      return { kind: "error", message: "Invalid --sla-hours: must be positive\n", exitCode: 2 };
    }
    return {
      kind: "batch-advise",
      itemCount: Math.max(1, items),
      sharedPrefixTokens: prefixTok,
      perItemDynamicTokens: dynTok,
      perItemOutputTokens: outTok,
      slaHours,
    };
  }

  if (cmd === "serve") {
    const optErr = checkDisallowedOptions(new Set(["host", "port", "sqlite-path"]));
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'serve'\n", exitCode: 2 };
    }
    if (values.host !== undefined && !values.host.trim()) {
      return { kind: "error", message: "Invalid --host: empty value\n", exitCode: 2 };
    }
    const host = values.host !== undefined ? values.host.trim() : undefined;
    let port: number | undefined;
    if (values.port !== undefined) {
      const parsedPort = parseStrictPort(values.port);
      if (Number.isNaN(parsedPort)) {
        return { kind: "error", message: `Invalid --port value: ${values.port}\n`, exitCode: 2 };
      }
      port = parsedPort;
    }
    const sqlitePath = resolveSqlitePath(values["sqlite-path"]);
    return {
      kind: "serve",
      ...(host !== undefined ? { host } : {}),
      ...(port !== undefined ? { port } : {}),
      sqlitePath,
    };
  }

  if (cmd === "mcp-stdio") {
    const optErr = checkDisallowedOptions(new Set(["sqlite-path"]));
    if (optErr) return optErr;
    if (restPositionals.length > 0) {
      return { kind: "error", message: "Unexpected arguments for 'mcp-stdio'\n", exitCode: 2 };
    }
    const sqlitePath = resolveSqlitePath(values["sqlite-path"]);
    return { kind: "mcp-stdio", sqlitePath };
  }

  return { kind: "error", message: `Unknown command: ${cmd}\n`, exitCode: 2 };
}

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const parsed = parseCliArgs(argv);

  switch (parsed.kind) {
    case "help":
      process.stdout.write(USAGE_LINE);
      return 0;

    case "error":
      process.stderr.write(parsed.message);
      return parsed.exitCode;

    case "version":
      process.stdout.write(`meowgate ${MEOWGATE_VERSION}\n`);
      return 0;

    case "eval-gate": {
      let pfPath: string | null = null;
      if (parsed.promptfooConfig) {
        pfPath = parsed.promptfooConfig;
      } else {
        const cliDir = path.dirname(fileURLToPath(import.meta.url));
        const candidate = path.resolve(cliDir, "..", "evals", "promptfooconfig.yaml");
        if (fs.existsSync(candidate)) {
          pfPath = candidate;
        }
      }
      const rep = runStage7CiEvalGate({
        maxHardNegativeFpr: parsed.maxHnFpr,
        minCohensKappa: parsed.minKappa,
        promptfooConfigPath: pfPath,
      });
      process.stdout.write(`${JSON.stringify(rep.toDict(), null, 2)}\n`);
      return rep.gate_passed ? 0 : 1;
    }

    case "preflight": {
      const settings = new GateSettings();
      const report = parsed.live
        ? await runLivePreflight({
            service: "meowgate",
            environment: settings.environment,
            requiredEnvVars: parsed.requireEnv,
          })
        : runStaticPreflight({
            service: "meowgate",
            environment: settings.environment,
            requiredEnvVars: parsed.requireEnv,
          });
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
      return report.ok ? 0 : 1;
    }

    case "info": {
      const sc = buildDefaultSidecar();
      const bundle = sc.releaseBundle();
      await sc.aclose();
      const info = {
        name: "MeowGate",
        version: MEOWGATE_VERSION,
        mode: "pure_template",
        architecture:
          "Loop-Free System-1 Decision, Extraction & 50% Batch Engine + Pre-Router / Gatekeeper / Cheap Judge Sidecar",
        surfaces: [
          "TypeScript Sidecar SDK",
          "REST+SSE/JSONL",
          "Stateless MCP (2026-07-28 HTTP & Stdio)",
          "A2A v1.0",
          "CLI",
        ],
        release_bundle: bundle,
      };
      process.stdout.write(`${JSON.stringify(info, null, 2)}\n`);
      return 0;
    }

    case "route": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [dec, tp] = await sc.preRoute({ text: parsed.text, principal });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, decision: dec }, null, 2)}\n`);
      return 0;
    }

    case "pipeline": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [report, tp] = await sc.runPipeline({
        text: parsed.text,
        principal,
        documentText: parsed.documentText ?? null,
        decisionOptions: parsed.options ?? null,
        predicate: parsed.predicate ?? null,
        rubric: parsed.rubric ?? null,
        candidateOutput: parsed.candidateOutput ?? null,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, report }, null, 2)}\n`);
      return report.status === "completed" ? 0 : 1;
    }

    case "extract": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [out, tp] = await sc.extractAndCheckCompliance({
        documentText: parsed.documentText,
        principal,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, ...out }, null, 2)}\n`);
      return out["verdict"] === "reject" ? 1 : 0;
    }

    case "guard-ingress": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [verdict, tp] = await sc.guardIngress({
        text: parsed.text,
        principal,
        failMode: FailMode.CLOSED,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, verdict }, null, 2)}\n`);
      return verdict.action === "allow" ? 0 : 1;
    }

    case "guard-action": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [verdict, tp] = await sc.guardActionBlind({
        trustedUserIntent: parsed.intent,
        proposedAction: parsed.action,
        proposedArgs: parsed.args,
        principal,
        riskTier: parsed.riskTier,
        failMode: FailMode.CLOSED,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, verdict }, null, 2)}\n`);
      return verdict.action === "allow" ? 0 : 1;
    }

    case "judge": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [verdict, tp] = await sc.judgeOutput({
        rubric: parsed.rubric,
        candidateOutput: parsed.candidate,
        principal,
        expectedReference: parsed.expected ?? null,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, verdict }, null, 2)}\n`);
      return verdict.passed ? 0 : 1;
    }

    case "decide": {
      const sc = buildDefaultSidecar();
      const principal = createPrincipal({
        tenant_id: parsed.tenantId,
        user_id: "cli_user",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const [verdict, tp] = await sc.decideSystem1({
        stateText: parsed.stateText,
        principal,
        options: parsed.options ?? null,
        predicate: parsed.predicate ?? null,
      });
      sc.telemetry.flush();
      await sc.aclose();
      process.stdout.write(`${JSON.stringify({ traceparent: tp, verdict }, null, 2)}\n`);
      return verdict.abstained ? 1 : 0;
    }

    case "batch-advise": {
      const rec = MeowGateSidecar.adviseBatchVsCached({
        itemCount: parsed.itemCount,
        sharedPrefixTokens: parsed.sharedPrefixTokens,
        perItemDynamicTokens: parsed.perItemDynamicTokens,
        perItemOutputTokens: parsed.perItemOutputTokens,
        slaHours: parsed.slaHours,
      });
      process.stdout.write(
        `${JSON.stringify(
          {
            recommended_track: rec.recommended_track,
            online_cached_usd: rec.online_cached_usd.toString(),
            offline_batch_usd: rec.offline_batch_usd.toString(),
            reason: rec.reason,
          },
          null,
          2,
        )}\n`,
      );
      return 0;
    }

    case "serve": {
      const logger = configureRuntimeLogging("MeowGate", { level: "INFO" });
      const settings = new GateSettings({
        ...(parsed.host !== undefined ? { host: parsed.host } : {}),
        ...(parsed.port !== undefined ? { port: parsed.port } : {}),
        sqlite_path: parsed.sqlitePath,
      });
      assertStartupPreflight(
        runStaticPreflight({ service: "meowgate", environment: settings.environment }),
      );
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: settings.sqlite_path,
      });
      const app = createApp(buildDefaultSidecar({ sqlitePath: settings.sqlite_path }), {
        authHmacSecret: settings.hmac_secret,
        adminBearerToken: settings.admin_token,
        environment: settings.environment,
      });
      let closing = false;
      const onSignal = (sig: NodeJS.Signals): void => {
        if (closing) return;
        closing = true;
        logger.info("MeowGate shutting down", { signal: sig });
        void app
          .close()
          .catch((err) => {
            logger.error("MeowGate shutdown error", {
              error: err instanceof Error ? err.message : String(err),
            });
          })
          .finally(() => {
            process.exit(0);
          });
      };
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);

      await app.listen({ host: settings.host, port: settings.port });
      logger.info("MeowGate server listening", {
        host: settings.host,
        port: settings.port,
        sqlite_path: settings.sqlite_path,
      });
      return 0;
    }

    case "mcp-stdio": {
      // CRITICAL INVARIANT: zero stdout pollution in stdio mode!
      configureRuntimeLogging("MeowGate", { level: "INFO" });
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: parsed.sqlitePath,
      });
      process.stderr.write("Starting MeowGate Stateless MCP stdio server...\n");
      const sidecar = buildDefaultSidecar({ sqlitePath: parsed.sqlitePath });
      const mcp = createStatelessMcpServer(sidecar);
      const transport = new StdioServerTransport();
      let closing = false;
      const onSignal = (): void => {
        if (closing) return;
        closing = true;
        void Promise.resolve()
          .then(() => mcp.close())
          .catch(() => undefined)
          .then(() => sidecar.aclose())
          .catch(() => undefined)
          .finally(() => {
            process.exit(0);
          });
      };
      process.once("SIGINT", onSignal);
      process.once("SIGTERM", onSignal);
      await mcp.connect(transport);
      return 0;
    }
  }
}

if (isMainCliEntry(import.meta.url)) {
  runCli().then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
