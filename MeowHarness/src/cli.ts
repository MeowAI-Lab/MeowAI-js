#!/usr/bin/env node
/**
 * MeowHarness CLI: info, headless `-p`, interactive `chat` REPL, atomic vehicle subcommands,
 * unified HTTP server & pure-stderr MCP Stdio.
 */

import path from "node:path";
import * as readline from "node:readline/promises";
import { parseArgs } from "node:util";

import {
  assertSingleWorkerForSqlite,
  assertStartupPreflight,
  isMainCliEntry,
  runLivePreflight,
  runStaticPreflight,
} from "@meowai/core";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";

import { HarnessSettings } from "./config.js";
import type { RewindMode } from "./core/session.js";
import { PermissionMode, PermissionTier, Principal } from "./domain/models.js";
import { createApp } from "./surfaces/app.js";
import { buildMcpServer, resolveStdioPrincipal } from "./surfaces/mcp-server.js";
import { MeowHarnessService } from "./surfaces/service.js";
import { LongHorizonScaffolder } from "./vehicles/extensibility/scaffolding.js";
import { VERSION } from "./version.js";

export type CliCommand =
  | "info"
  | "preflight"
  | "run"
  | "chat"
  | "serve"
  | "mcp-stdio"
  | "verify"
  | "policy-check"
  | "skills"
  | "repomap"
  | "scaffold"
  | "garden"
  | "sessions"
  | "compact"
  | "budget-estimate"
  | "browser";

export interface ParsedCliArgs {
  command: CliCommand;
  live?: boolean;
  requireEnv?: string[];
  embeddingDim?: number;
  subcommand?: string;
  targetName?: string;
  prompt?: string;
  outputFormat: "json" | "text";
  jsonSentinel: boolean;
  permissionMode: PermissionMode;
  sessionId?: string;
  maxSteps?: number;
  workspace?: string;
  skillsDir?: string;
  configDir?: string;
  optHost?: string;
  optPort?: number;
  posHost?: string;
  posPort?: number;
  sqlitePath?: string;
  toolName?: string;
  shellCommand?: string;
  permissionTier?: PermissionTier;
  docGardening?: boolean;
  maxTokens?: number;
  projectName?: string;
  tenantId?: string;
  userId?: string;
  messagesJson?: string;
  targetCount?: number;
  modelName?: string;
  inputTokens?: number;
  outputTokens?: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  isBatch?: boolean;
  url?: string;
  allowedDomains?: string[];
  linesJson?: string;
  maxLines?: number;
  imageWidth?: number;
  imageHeight?: number;
  x1?: number;
  y1?: number;
  x2?: number;
  y2?: number;
  prescale?: boolean;
}

const VALID_MODES = new Set<string>(Object.values(PermissionMode));
const VALID_TIERS = new Set<string>(Object.values(PermissionTier));

function parsePortStrict(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  return n;
}

function parsePositiveIntStrict(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n) || n < 1) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  return n;
}

function parseNonNegativeIntStrict(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`Invalid ${label} '${raw}'`);
  }
  return n;
}

function normalizeParseArgsError(command: string, err: unknown): Error {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  const msg = err instanceof Error ? err.message : String(err);
  if (code === "ERR_PARSE_ARGS_INVALID_OPTION_VALUE" && msg.includes("argument missing")) {
    return new Error(`Missing value for ${command} option (${msg})`);
  }
  return new Error(`Unknown ${command} option (${msg})`);
}

function resolveSkillsDir(args: {
  skillsDir?: string;
  configDir?: string;
  workspace?: string;
}): string | undefined {
  if (args.skillsDir) return path.resolve(args.skillsDir);
  if (args.configDir) return path.join(path.resolve(args.configDir), "skills");
  if (args.workspace) return path.join(path.resolve(args.workspace), ".agents", "skills");
  return undefined;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const [cmd, ...rest] = argv;
  if (cmd === "preflight" || cmd === "doctor") {
    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({
        args: rest,
        options: {
          live: { type: "boolean" },
          "require-env": { type: "string", multiple: true },
          "embedding-dim": { type: "string" },
        },
        strict: true,
        allowPositionals: false,
      });
    } catch (err) {
      throw normalizeParseArgsError(cmd, err);
    }
    const reqEnvs = Array.isArray(parsed.values["require-env"])
      ? parsed.values["require-env"].map(String)
      : [];
    const embRaw = parsed.values["embedding-dim"];
    const embeddingDim =
      typeof embRaw === "string" && embRaw.trim()
        ? parsePositiveIntStrict(embRaw, "--embedding-dim")
        : undefined;
    return {
      command: "preflight",
      live: Boolean(parsed.values["live"]),
      requireEnv: reqEnvs,
      ...(embeddingDim !== undefined ? { embeddingDim } : {}),
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
    };
  }
  if (cmd === "info") {
    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({
        args: rest,
        options: {},
        strict: true,
        allowPositionals: true,
      });
    } catch (err) {
      throw normalizeParseArgsError("info", err);
    }
    if (parsed.positionals.length > 0) {
      throw new Error(`Unknown info option '${parsed.positionals[0]!}'`);
    }
    return {
      command: "info",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
    };
  }
  if (cmd === "run") {
    let values: {
      prompt?: string;
      "output-format"?: string;
      "permission-mode"?: string;
      "json-sentinel"?: boolean;
      "session-id"?: string;
      "max-steps"?: string;
      workspace?: string;
      "skills-dir"?: string;
      "config-dir"?: string;
      "sqlite-path"?: string;
      "tenant-id"?: string;
      "user-id"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          prompt: { type: "string", short: "p" },
          "output-format": { type: "string" },
          "permission-mode": { type: "string" },
          "json-sentinel": { type: "boolean" },
          "session-id": { type: "string" },
          "max-steps": { type: "string" },
          workspace: { type: "string" },
          "skills-dir": { type: "string" },
          "config-dir": { type: "string" },
          "sqlite-path": { type: "string" },
          "tenant-id": { type: "string" },
          "user-id": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("run", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown run option '${positionals[0]!}'`);
    }
    const rawFormat = values["output-format"];
    let outputFormat: "json" | "text" = "json";
    if (rawFormat !== undefined) {
      if (rawFormat !== "json" && rawFormat !== "text") {
        throw new Error(`Invalid --output-format '${rawFormat}'`);
      }
      outputFormat = rawFormat;
    }
    const rawMode = values["permission-mode"];
    let permissionMode: PermissionMode = PermissionMode.DONT_ASK;
    if (rawMode !== undefined) {
      if (!VALID_MODES.has(rawMode)) {
        throw new Error(`Invalid --permission-mode '${rawMode}'`);
      }
      permissionMode = rawMode as PermissionMode;
    }
    const prompt = values.prompt;
    if (!prompt) {
      throw new Error("Missing required -p / --prompt argument");
    }
    return {
      command: "run",
      prompt,
      outputFormat,
      jsonSentinel: Boolean(values["json-sentinel"]),
      permissionMode,
      sessionId: values["session-id"],
      maxSteps:
        values["max-steps"] !== undefined
          ? parsePositiveIntStrict(values["max-steps"], "--max-steps")
          : undefined,
      workspace: values.workspace,
      skillsDir: values["skills-dir"],
      configDir: values["config-dir"],
      sqlitePath: values["sqlite-path"],
      tenantId: values["tenant-id"],
      userId: values["user-id"],
    };
  }
  if (cmd === "chat") {
    let values: {
      "permission-mode"?: string;
      "session-id"?: string;
      "max-steps"?: string;
      workspace?: string;
      "skills-dir"?: string;
      "config-dir"?: string;
      "sqlite-path"?: string;
      "tenant-id"?: string;
      "user-id"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          "permission-mode": { type: "string" },
          "session-id": { type: "string" },
          "max-steps": { type: "string" },
          workspace: { type: "string" },
          "skills-dir": { type: "string" },
          "config-dir": { type: "string" },
          "sqlite-path": { type: "string" },
          "tenant-id": { type: "string" },
          "user-id": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("chat", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown chat option '${positionals[0]!}'`);
    }
    const rawMode = values["permission-mode"];
    let permissionMode: PermissionMode = PermissionMode.PLAN;
    if (rawMode !== undefined) {
      if (!VALID_MODES.has(rawMode)) {
        throw new Error(`Invalid --permission-mode '${rawMode}'`);
      }
      permissionMode = rawMode as PermissionMode;
    }
    return {
      command: "chat",
      outputFormat: "text",
      jsonSentinel: false,
      permissionMode,
      sessionId: values["session-id"],
      maxSteps:
        values["max-steps"] !== undefined
          ? parsePositiveIntStrict(values["max-steps"], "--max-steps")
          : undefined,
      workspace: values.workspace,
      skillsDir: values["skills-dir"],
      configDir: values["config-dir"],
      sqlitePath: values["sqlite-path"],
      tenantId: values["tenant-id"],
      userId: values["user-id"],
    };
  }
  if (cmd === "serve") {
    let values: {
      host?: string;
      port?: string;
      "sqlite-path"?: string;
      workspace?: string;
      "skills-dir"?: string;
      "config-dir"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          host: { type: "string" },
          port: { type: "string" },
          "sqlite-path": { type: "string" },
          workspace: { type: "string" },
          "skills-dir": { type: "string" },
          "config-dir": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("serve", err);
    }
    const optHost = values.host;
    const optPort =
      values.port !== undefined ? parsePortStrict(values.port, "--port") : undefined;
    const posHost = positionals[0];
    const posPort =
      positionals[1] !== undefined ? parsePortStrict(positionals[1], "port") : undefined;
    return {
      command: "serve",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      optHost,
      optPort,
      posHost,
      posPort,
      sqlitePath: values["sqlite-path"],
      workspace: values.workspace,
      skillsDir: values["skills-dir"],
      configDir: values["config-dir"],
    };
  }
  if (cmd === "mcp-stdio") {
    let values: {
      "sqlite-path"?: string;
      workspace?: string;
      "skills-dir"?: string;
      "config-dir"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          "sqlite-path": { type: "string" },
          workspace: { type: "string" },
          "skills-dir": { type: "string" },
          "config-dir": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("mcp-stdio", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown mcp-stdio option '${positionals[0]!}'`);
    }
    return {
      command: "mcp-stdio",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      sqlitePath: values["sqlite-path"],
      workspace: values.workspace,
      skillsDir: values["skills-dir"],
      configDir: values["config-dir"],
    };
  }
  if (cmd === "verify") {
    let values: { workspace?: string; "doc-gardening"?: boolean };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          workspace: { type: "string" },
          "doc-gardening": { type: "boolean" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("verify", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown verify option '${positionals[0]!}'`);
    }
    return {
      command: "verify",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      workspace: values.workspace,
      docGardening: Boolean(values["doc-gardening"]),
    };
  }
  if (cmd === "policy-check") {
    let values: {
      tool?: string;
      command?: string;
      tier?: string;
      mode?: string;
      "tenant-id"?: string;
      "user-id"?: string;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          tool: { type: "string" },
          command: { type: "string" },
          tier: { type: "string" },
          mode: { type: "string" },
          "tenant-id": { type: "string" },
          "user-id": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("policy-check", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown policy-check option '${positionals[0]!}'`);
    }
    if (!values.tool) {
      throw new Error("Missing required --tool argument for policy-check");
    }
    const tier = values.tier ?? PermissionTier.L2_HIGH_RISK_WRITE;
    if (!VALID_TIERS.has(tier)) {
      throw new Error(`Invalid --tier '${tier}'`);
    }
    const mode = values.mode ?? PermissionMode.DEFAULT;
    if (!VALID_MODES.has(mode)) {
      throw new Error(`Invalid --mode '${mode}'`);
    }
    return {
      command: "policy-check",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: mode as PermissionMode,
      toolName: values.tool,
      shellCommand: values.command,
      permissionTier: tier as PermissionTier,
      tenantId: values["tenant-id"],
      userId: values["user-id"],
    };
  }
  if (cmd === "skills") {
    const [sub, ...subRest] = rest;
    if (sub !== "list" && sub !== "activate") {
      throw new Error("Expected: skills list | skills activate <name>");
    }
    let values: { "skills-dir"?: string; workspace?: string; "config-dir"?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: subRest,
        options: {
          "skills-dir": { type: "string" },
          workspace: { type: "string" },
          "config-dir": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("skills", err);
    }
    if (sub === "activate" && positionals.length !== 1) {
      throw new Error("skills activate requires <skill-name>");
    }
    if (sub === "list" && positionals.length > 0) {
      throw new Error(`Unknown skills list option '${positionals[0]!}'`);
    }
    return {
      command: "skills",
      subcommand: sub,
      targetName: positionals[0],
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      workspace: values.workspace,
      skillsDir: values["skills-dir"],
      configDir: values["config-dir"],
    };
  }
  if (cmd === "repomap") {
    let values: { workspace?: string; "max-tokens"?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          workspace: { type: "string" },
          "max-tokens": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("repomap", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown repomap option '${positionals[0]!}'`);
    }
    return {
      command: "repomap",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      workspace: values.workspace,
      maxTokens:
        values["max-tokens"] !== undefined
          ? parsePositiveIntStrict(values["max-tokens"], "--max-tokens")
          : 1024,
    };
  }
  if (cmd === "scaffold") {
    const [sub, ...subRest] = rest;
    if (sub !== "init" && sub !== "smoke") {
      throw new Error("Expected: scaffold init | scaffold smoke");
    }
    let values: { workspace?: string; name?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: subRest,
        options: {
          workspace: { type: "string" },
          name: { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("scaffold", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown scaffold option '${positionals[0]!}'`);
    }
    return {
      command: "scaffold",
      subcommand: sub,
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      workspace: values.workspace,
      projectName: values.name,
    };
  }
  if (cmd === "garden") {
    let values: { workspace?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: { workspace: { type: "string" } },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("garden", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown garden option '${positionals[0]!}'`);
    }
    return {
      command: "garden",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      workspace: values.workspace,
    };
  }
  if (cmd === "sessions") {
    let values: { "sqlite-path"?: string; "tenant-id"?: string; "user-id"?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          "sqlite-path": { type: "string" },
          "tenant-id": { type: "string" },
          "user-id": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("sessions", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown sessions option '${positionals[0]!}'`);
    }
    return {
      command: "sessions",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      sqlitePath: values["sqlite-path"],
      tenantId: values["tenant-id"],
      userId: values["user-id"],
    };
  }
  if (cmd === "compact") {
    let values: { messages?: string; "target-count"?: string };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          messages: { type: "string" },
          "target-count": { type: "string" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("compact", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown compact option '${positionals[0]!}'`);
    }
    if (!values.messages) {
      throw new Error("Missing required --messages JSON array for compact");
    }
    return {
      command: "compact",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      messagesJson: values.messages,
      targetCount:
        values["target-count"] !== undefined
          ? parsePositiveIntStrict(values["target-count"], "--target-count")
          : undefined,
    };
  }
  if (cmd === "budget-estimate") {
    let values: {
      model?: string;
      "input-tokens"?: string;
      "output-tokens"?: string;
      "cache-read-tokens"?: string;
      "cache-write-tokens"?: string;
      batch?: boolean;
    };
    let positionals: string[];
    try {
      ({ values, positionals } = parseArgs({
        args: rest,
        options: {
          model: { type: "string" },
          "input-tokens": { type: "string" },
          "output-tokens": { type: "string" },
          "cache-read-tokens": { type: "string" },
          "cache-write-tokens": { type: "string" },
          batch: { type: "boolean" },
        },
        strict: true,
        allowPositionals: true,
      }));
    } catch (err) {
      throw normalizeParseArgsError("budget-estimate", err);
    }
    if (positionals.length > 0) {
      throw new Error(`Unknown budget-estimate option '${positionals[0]!}'`);
    }
    if (!values.model) {
      throw new Error("Missing required --model argument for budget-estimate");
    }
    return {
      command: "budget-estimate",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      modelName: values.model,
      inputTokens:
        values["input-tokens"] !== undefined
          ? parseNonNegativeIntStrict(values["input-tokens"], "--input-tokens")
          : 0,
      outputTokens:
        values["output-tokens"] !== undefined
          ? parseNonNegativeIntStrict(values["output-tokens"], "--output-tokens")
          : 0,
      cacheReadTokens:
        values["cache-read-tokens"] !== undefined
          ? parseNonNegativeIntStrict(values["cache-read-tokens"], "--cache-read-tokens")
          : 0,
      cacheWriteTokens:
        values["cache-write-tokens"] !== undefined
          ? parseNonNegativeIntStrict(values["cache-write-tokens"], "--cache-write-tokens")
          : 0,
      isBatch: Boolean(values.batch),
    };
  }
  if (cmd === "browser") {
    const [sub, ...subRest] = rest;
    if (sub !== "check" && sub !== "ax-truncate" && sub !== "crop") {
      throw new Error("Expected: browser check | browser ax-truncate | browser crop");
    }
    if (sub === "check") {
      let parsed: ReturnType<typeof parseArgs>;
      try {
        parsed = parseArgs({
          args: subRest,
          options: {
            url: { type: "string" },
            "allow-domain": { type: "string", multiple: true },
          },
          strict: true,
          allowPositionals: false,
        });
      } catch (err) {
        throw normalizeParseArgsError("browser check", err);
      }
      const url = typeof parsed.values["url"] === "string" ? parsed.values["url"] : "";
      if (!url) {
        throw new Error("Missing required --url argument for browser check");
      }
      const allowedDomains = Array.isArray(parsed.values["allow-domain"])
        ? parsed.values["allow-domain"].map(String)
        : [];
      return {
        command: "browser",
        subcommand: "check",
        outputFormat: "json",
        jsonSentinel: false,
        permissionMode: PermissionMode.DONT_ASK,
        url,
        allowedDomains,
      };
    }
    if (sub === "ax-truncate") {
      let parsed: ReturnType<typeof parseArgs>;
      try {
        parsed = parseArgs({
          args: subRest,
          options: {
            lines: { type: "string" },
            "max-lines": { type: "string" },
          },
          strict: true,
          allowPositionals: false,
        });
      } catch (err) {
        throw normalizeParseArgsError("browser ax-truncate", err);
      }
      const linesJson = typeof parsed.values["lines"] === "string" ? parsed.values["lines"] : "";
      if (!linesJson) {
        throw new Error("Missing required --lines JSON array for browser ax-truncate");
      }
      const rawMax = parsed.values["max-lines"];
      return {
        command: "browser",
        subcommand: "ax-truncate",
        outputFormat: "json",
        jsonSentinel: false,
        permissionMode: PermissionMode.DONT_ASK,
        linesJson,
        maxLines:
          typeof rawMax === "string" ? parsePositiveIntStrict(rawMax, "--max-lines") : undefined,
      };
    }
    let parsed: ReturnType<typeof parseArgs>;
    try {
      parsed = parseArgs({
        args: subRest,
        options: {
          width: { type: "string" },
          height: { type: "string" },
          x1: { type: "string" },
          y1: { type: "string" },
          x2: { type: "string" },
          y2: { type: "string" },
          prescale: { type: "boolean" },
        },
        strict: true,
        allowPositionals: false,
      });
    } catch (err) {
      throw normalizeParseArgsError("browser crop", err);
    }
    const reqInt = (k: string): number => {
      const v = parsed.values[k];
      if (typeof v !== "string") {
        throw new Error(`Missing required --${k} argument for browser crop`);
      }
      return parseNonNegativeIntStrict(v, `--${k}`);
    };
    return {
      command: "browser",
      subcommand: "crop",
      outputFormat: "json",
      jsonSentinel: false,
      permissionMode: PermissionMode.DONT_ASK,
      imageWidth: reqInt("width"),
      imageHeight: reqInt("height"),
      x1: reqInt("x1"),
      y1: reqInt("y1"),
      x2: reqInt("x2"),
      y2: reqInt("y2"),
      prescale: Boolean(parsed.values["prescale"]),
    };
  }
  throw new Error(
    `Unknown or missing command '${cmd ?? ""}'. Expected: info|preflight|run|chat|serve|mcp-stdio|verify|policy-check|skills|repomap|scaffold|garden|sessions|compact|budget-estimate|browser`,
  );
}

export interface ChatReplOptions {
  service: MeowHarnessService;
  principal?: Principal;
  initialMode?: PermissionMode;
  sessionId?: string | null;
  maxSteps?: number;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
}

/**
 * Lightweight zero-dependency interactive terminal REPL (`meowharness chat`).
 * Supports `/plan`, `/act`, `/verify`, `/skills`, `/rewind`, `/fork`, `/status`, `/help`, `/exit`.
 */
export async function runChatRepl(options: ChatReplOptions): Promise<number> {
  const principal =
    options.principal ??
    new Principal({
      tenant_id: "tenant_default",
      user_id: "cli_operator",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  let mode: PermissionMode = options.initialMode ?? PermissionMode.PLAN;
  let sessionId: string | null = options.sessionId ?? null;

  const rl = readline.createInterface({ input, output, terminal: false });
  output.write(
    `[MeowHarness chat v${VERSION}] mode=${mode} (type /help for commands, /exit to quit)\n`,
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
          "Commands: /plan | /act | /verify | /skills | /compact | /policy <tool> [cmd] | /repomap [tokens] | /rewind [mode] | /fork | /status | /help | /exit\n",
        );
        continue;
      }
      if (line === "/compact") {
        if (!sessionId) {
          output.write("[compact] no active session yet.\n");
          continue;
        }
        const msgs = options.service.getSessionMessages({ principal, sessionId });
        const res = options.service.componentCompact({
          messages: msgs.map((m) => ({
            role: m.role,
            content: m.content,
            message_id: m.message_id,
            pinned: m.pinned,
          })),
        });
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }
      if (line.startsWith("/policy")) {
        const parts = line.split(/\s+/).slice(1);
        const toolName = parts[0] || "shell_exec";
        const shellCmd = parts.slice(1).join(" ");
        const res = await options.service.componentPolicyCheck({
          principal,
          toolName,
          arguments: shellCmd ? { command: shellCmd } : {},
          mode,
        });
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }
      if (line.startsWith("/repomap")) {
        const rawTok = line.split(/\s+/)[1];
        const maxMapTokens = rawTok && /^\d+$/.test(rawTok) ? Number.parseInt(rawTok, 10) : 1024;
        const res = options.service.componentRepoMap({ maxMapTokens });
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }
      if (line === "/plan") {
        mode = PermissionMode.PLAN;
        output.write(`[mode] switched to ${mode}\n`);
        continue;
      }
      if (line === "/act") {
        mode = PermissionMode.ACCEPT_EDITS;
        output.write(`[mode] switched to ${mode}\n`);
        continue;
      }
      if (line === "/status") {
        output.write(
          `${JSON.stringify({
            session_id: sessionId,
            mode,
            kill_switch: options.service.control_plane.level,
            workspace_root: options.service.workspace_root,
          })}\n`,
        );
        continue;
      }
      if (line === "/verify") {
        const res = await options.service.componentVerify();
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }
      if (line === "/skills") {
        const res = options.service.componentListSkills();
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }
      if (line === "/fork") {
        if (!sessionId) {
          output.write("[fork] no active session yet.\n");
          continue;
        }
        const forked = options.service.forkSession({ principal, sourceId: sessionId });
        sessionId = forked.session_id;
        output.write(`[fork] active session is now ${sessionId}\n`);
        continue;
      }
      if (line.startsWith("/rewind")) {
        if (!sessionId) {
          output.write("[rewind] no active session yet.\n");
          continue;
        }
        const arg = line.split(/\s+/)[1] ?? "conversation_only";
        const rwMode: RewindMode =
          arg === "code_only" ||
          arg === "conversation_only" ||
          arg === "both" ||
          arg === "summarize_from"
            ? arg
            : "conversation_only";
        const res = await options.service.arewindSession({
          principal,
          sessionId,
          mode: rwMode,
        });
        output.write(`${JSON.stringify(res)}\n`);
        continue;
      }

      const rv = await options.service.astartRun({
        principal,
        prompt: line,
        sessionId,
        mode,
        maxSteps: options.maxSteps,
      });
      sessionId = rv.session_id;
      output.write(`[${rv.status}] ${rv.answer}\n`);
    }
  } finally {
    rl.close();
  }
  return 0;
}

export async function runCli(argv: readonly string[]): Promise<number> {
  let args: ParsedCliArgs;
  try {
    args = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (args.command === "preflight") {
    const settings = HarnessSettings.fromEnv();
    const report = args.live
      ? await runLivePreflight({
          service: "meowharness",
          environment: settings.environment,
          requiredEnvVars: args.requireEnv ?? [],
          expectedEmbeddingDim: args.embeddingDim ?? null,
        })
      : runStaticPreflight({
          service: "meowharness",
          environment: settings.environment,
          requiredEnvVars: args.requireEnv ?? [],
          configuredEmbeddingDim: args.embeddingDim ?? null,
        });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return report.ok ? 0 : 1;
  }

  if (args.command === "info") {
    const svc = new MeowHarnessService({ settings: HarnessSettings.fromEnv() });
    try {
      const payload = {
        name: "MeowHarness",
        version: VERSION,
        mode: "pure_template",
        architecture: "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
        release_bundle: svc.releaseBundle(),
        components: svc.listComponents(),
        surfaces: [
          "CLI/Headless -p",
          "CLI/Interactive chat REPL",
          "REST+SSE/AG-UI",
          "ACP",
          "MCP Streamable HTTP/Stdio",
          "Optional Daemon",
        ],
      };
      process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
      return 0;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "run") {
    const settings = HarnessSettings.fromEnv();
    const svc = new MeowHarnessService({
      settings,
      workspaceRoot: args.workspace,
      skillsRoot: resolveSkillsDir(args),
      sqlitePath: args.sqlitePath,
    });
    const principal = new Principal({
      tenant_id: args.tenantId?.trim() || "tenant_default",
      user_id: args.userId?.trim() || "headless_ci",
      roles: ["engineer"],
      scopes: ["read"],
    });
    let rv;
    try {
      rv = await svc.astartRun({
        principal,
        prompt: args.prompt!,
        sessionId: args.sessionId ?? null,
        mode: args.permissionMode,
        maxSteps: args.maxSteps,
      });
    } finally {
      await svc.aclose();
    }
    if (args.jsonSentinel) {
      process.stdout.write(
        `=== BEGIN_JSON ===\n${JSON.stringify(rv, null, 2)}\n=== END_JSON ===\n`,
      );
    } else if (args.outputFormat === "json") {
      process.stdout.write(`${JSON.stringify(rv, null, 2)}\n`);
    } else {
      process.stdout.write(`${rv.answer}\n`);
    }
    return rv.status === "completed" ? 0 : 1;
  }

  if (args.command === "chat") {
    const settings = HarnessSettings.fromEnv();
    const svc = new MeowHarnessService({
      settings,
      workspaceRoot: args.workspace,
      skillsRoot: resolveSkillsDir(args),
      sqlitePath: args.sqlitePath,
    });
    const chatPrincipal = new Principal({
      tenant_id: args.tenantId?.trim() || "tenant_default",
      user_id: args.userId?.trim() || "cli_operator",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    try {
      return await runChatRepl({
        service: svc,
        principal: chatPrincipal,
        initialMode: args.permissionMode,
        sessionId: args.sessionId ?? null,
        maxSteps: args.maxSteps,
      });
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "verify") {
    const svc = new MeowHarnessService({
      settings: HarnessSettings.fromEnv(),
      workspaceRoot: args.workspace,
    });
    try {
      const res = await svc.componentVerify({
        workspaceRoot: args.workspace,
        checkDocGardening: args.docGardening,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return res["passed"] === true ? 0 : 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "policy-check") {
    const svc = new MeowHarnessService({ settings: HarnessSettings.fromEnv() });
    const principal = new Principal({
      tenant_id: args.tenantId?.trim() || "tenant_default",
      user_id: args.userId?.trim() || "cli_policy_probe",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    try {
      const res = await svc.componentPolicyCheck({
        principal,
        toolName: args.toolName!,
        arguments: args.shellCommand ? { command: args.shellCommand } : {},
        permissionTier: args.permissionTier,
        mode: args.permissionMode,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return res["allowed"] === true ? 0 : 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "skills") {
    const svc = new MeowHarnessService({
      settings: HarnessSettings.fromEnv(),
      workspaceRoot: args.workspace,
      skillsRoot: resolveSkillsDir(args),
    });
    try {
      if (args.subcommand === "list") {
        const res = svc.componentListSkills();
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        return 0;
      }
      const res = svc.componentActivateSkill({ name: args.targetName! });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "repomap") {
    const svc = new MeowHarnessService({
      settings: HarnessSettings.fromEnv(),
      workspaceRoot: args.workspace,
    });
    try {
      const res = svc.componentRepoMap({ maxMapTokens: args.maxTokens ?? 1024 });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "scaffold") {
    const root = path.resolve(args.workspace ?? process.cwd());
    const scaffolder = new LongHorizonScaffolder();
    if (args.subcommand === "init") {
      const res = scaffolder.initWorkspace(root, { projectName: args.projectName });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    }
    const res = await scaffolder.runSmoke(root);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return res["passed"] === true ? 0 : 1;
  }

  if (args.command === "garden") {
    const svc = new MeowHarnessService({
      settings: HarnessSettings.fromEnv(),
      workspaceRoot: args.workspace,
    });
    try {
      const rep = svc.componentDocGardening();
      process.stdout.write(`${JSON.stringify(rep, null, 2)}\n`);
      return rep.healthy ? 0 : 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "sessions") {
    const settings = HarnessSettings.fromEnv();
    const dbPath = (args.sqlitePath ?? settings.sqlite_path ?? "").trim() || null;
    const svc = new MeowHarnessService({ settings, sqlitePath: dbPath });
    const principal = new Principal({
      tenant_id: args.tenantId?.trim() || "tenant_default",
      user_id: args.userId?.trim() || "cli_operator",
      roles: ["engineer"],
      scopes: ["read"],
    });
    try {
      const sessions = svc.listSessions({ principal });
      process.stdout.write(`${JSON.stringify(sessions, null, 2)}\n`);
      return 0;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "compact") {
    const svc = new MeowHarnessService({ settings: HarnessSettings.fromEnv() });
    try {
      const parsedMsgs = JSON.parse(args.messagesJson!) as Array<{
        role: string;
        content: string;
        message_id?: string;
        pinned?: boolean;
      }>;
      if (!Array.isArray(parsedMsgs)) {
        throw new Error("--messages must be a JSON array");
      }
      const res = svc.componentCompact({
        messages: parsedMsgs,
        targetCount: args.targetCount,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "budget-estimate") {
    const svc = new MeowHarnessService({ settings: HarnessSettings.fromEnv() });
    try {
      const res = svc.componentBudgetEstimate({
        model: args.modelName!,
        inputTokens: args.inputTokens,
        outputTokens: args.outputTokens,
        cacheReadTokens: args.cacheReadTokens,
        cacheWriteTokens: args.cacheWriteTokens,
        isBatch: args.isBatch,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "browser") {
    const svc = new MeowHarnessService({
      settings: HarnessSettings.fromEnv(),
      browserAllowedDomains: args.allowedDomains ?? [],
    });
    try {
      if (args.subcommand === "check") {
        const res = svc.componentBrowserCheckUrl({
          url: args.url!,
          allowedDomains: args.allowedDomains,
        });
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        return res["allowed"] === true ? 0 : 1;
      }
      if (args.subcommand === "ax-truncate") {
        const parsedLines = JSON.parse(args.linesJson!) as unknown;
        if (!Array.isArray(parsedLines)) {
          throw new Error("--lines must be a JSON array of strings");
        }
        const res = svc.componentBrowserAxTruncate({
          lines: parsedLines.map(String),
          maxLines: args.maxLines,
        });
        process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        return 0;
      }
      const res = svc.componentBrowserCrop({
        imageWidth: args.imageWidth!,
        imageHeight: args.imageHeight!,
        x1: args.x1!,
        y1: args.y1!,
        x2: args.x2!,
        y2: args.y2!,
        prescale: args.prescale,
      });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return 0;
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    } finally {
      await svc.aclose();
    }
  }

  if (args.command === "serve") {
    const settings = HarnessSettings.fromEnv();
    assertStartupPreflight(
      runStaticPreflight({ service: "meowharness", environment: settings.environment }),
    );
    const host = args.optHost ?? args.posHost ?? settings.host;
    const port = args.optPort ?? args.posPort ?? settings.port;
    const dbPath =
      (args.sqlitePath ?? settings.sqlite_path ?? "").trim() || ".meowharness_state.db";
    assertSingleWorkerForSqlite({
      databaseUrl: null,
      sqlitePath: dbPath,
    });
    const svc = new MeowHarnessService({
      settings,
      sqlitePath: dbPath,
      workspaceRoot: args.workspace,
      skillsRoot: resolveSkillsDir(args),
    });
    const app = createApp(svc);
    let shuttingDown = false;
    const shutdown = async (sig: string): Promise<void> => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.stderr.write(`[MeowHarness] received ${sig}, shutting down cleanly...\n`);
      try {
        await app.close();
      } finally {
        process.exit(0);
      }
    };
    process.once("SIGINT", () => void shutdown("SIGINT"));
    process.once("SIGTERM", () => void shutdown("SIGTERM"));
    await app.listen({ host, port });
    process.stderr.write(`[MeowHarness] listening on http://${host}:${port}\n`);
    return 0;
  }

  if (args.command === "mcp-stdio") {
    const settings = HarnessSettings.fromEnv();
    const dbPath =
      (args.sqlitePath ?? settings.sqlite_path ?? "").trim() || ".meowharness_state.db";
    const svc = new MeowHarnessService({
      settings,
      sqlitePath: dbPath,
      workspaceRoot: args.workspace,
      skillsRoot: resolveSkillsDir(args),
    });
    const mcp = buildMcpServer(svc, { defaultPrincipal: resolveStdioPrincipal() });
    const transport = new StdioServerTransport();
    let shuttingDown = false;
    const shutdown = async (sig: string): Promise<void> => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.stderr.write(`[MeowHarness] received ${sig}, closing MCP stdio...\n`);
      try {
        await mcp.close();
        await svc.aclose();
      } finally {
        process.exit(0);
      }
    };
    process.once("SIGINT", () => void shutdown("SIGINT"));
    process.once("SIGTERM", () => void shutdown("SIGTERM"));
    await mcp.connect(transport);
    process.stderr.write("[MeowHarness] MCP Stdio server ready\n");
    return 0;
  }

  return 1;
}

if (isMainCliEntry(import.meta.url)) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      if (code !== 0) process.exit(code);
    },
    (err) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    },
  );
}
