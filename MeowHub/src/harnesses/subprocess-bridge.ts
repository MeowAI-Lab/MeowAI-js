/**
 * Wave 4 P9: Real External CLI Subprocess Streaming Bridge (Claude Code / Codex / Gemini CLI / ACP).
 *
 * Spawns real external CLI binaries inside isolated temp `$HOME` with:
 * - Scrubbed host environment (zero host API keys enter child processes; only `meowhc_*` placeholders + `:8041` proxy URL).
 * - BatBadBut (CVE-2024-27980) `.bat`/`.cmd` executable block.
 * - Bounded stderr capture (64 KiB hard cap) preventing memory exhaustion.
 * - Hard turn timeout with POSIX process-group kill (`process.kill(-pid, "SIGKILL")`).
 * - Real async stdout NDJSON / plain-text parser mapping child events onto canonical `HarnessEventFrame`s.
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";

import { type HeadlessCiAuditResult, auditHeadlessCiConfig } from "@meowai/core";

import { CommonToolName, type HarnessEventFrame, HarnessKind } from "../models.js";
import type { EightEncodingStreamRedactor } from "../proxy/dlp-redactor.js";
import {
  BaseHarnessV1Adapter,
  HarnessCapabilityError,
  HarnessSessionHandle,
  type HarnessStartOptions,
  resolveNativePermissionConfig,
} from "./base.js";

const SECRET_ENV_SUBSTRINGS = [
  "API_KEY",
  "SECRET",
  "TOKEN",
  "PASSWORD",
  "CREDENTIAL",
  "PRIVATE_KEY",
  "KEY",
  "PAT",
  "AUTH",
  "COOKIE",
  "DATABASE_URL",
] as const;

const FORBIDDEN_PERSONAL_OAUTH_ENV_KEYS: ReadonlySet<string> = new Set([
  "CLAUDE_CODE_OAUTH_TOKEN",
  "CLAUDE_AI_OAUTH",
  "ANTHROPIC_OAUTH_TOKEN",
]);

const PERSONAL_OAUTH_VALUE_PREFIXES = [
  "sk-ant-oat01-",
  "sk-ant-ort01-",
  "sk-ant-sid01-",
] as const;

const DEFAULT_MAX_STDOUT_LINE_BYTES = 1024 * 1024; // 1 MiB per line
const DEFAULT_MAX_TOTAL_STDOUT_BYTES = 4 * 1024 * 1024; // 4 MiB total stdout
const DEFAULT_MAX_EVENTS = 2000;

const RAW_SECRET_PATTERNS: readonly RegExp[] = [
  /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
];

function scrubBridgeText(text: string, redactor?: EightEncodingStreamRedactor | null): string {
  let out = redactor ? redactor.redactText(text)[0] : text;
  for (const re of RAW_SECRET_PATTERNS) {
    out = out.replace(re, "[REDACTED_SECRET]");
  }
  return out;
}

function scrubBridgeValue(
  value: unknown,
  redactor?: EightEncodingStreamRedactor | null,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof value === "string") {
    return scrubBridgeText(value, redactor);
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) return "[Circular]";
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => scrubBridgeValue(item, redactor, seen));
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubBridgeValue(v, redactor, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Build a scrubbed zero-secret child env with isolated `$HOME` and optional `:8041` JSON REST egress gateway env.
 * `HTTP_PROXY`/`HTTPS_PROXY` are only exported when `set_http_proxy_env` is explicitly enabled.
 */
export function buildScrubbedCliEnv(input: {
  isolated_home: string;
  egress_proxy_url?: string | null;
  tunnel_token?: string | null;
  placeholder_env?: Record<string, string> | null;
  base_env?: Record<string, string | undefined> | null;
  set_http_proxy_env?: boolean;
}): Record<string, string> {
  const src = input.base_env ?? process.env;
  const clean: Record<string, string> = {
    PATH: src["PATH"] ?? "/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    HOME: input.isolated_home,
    CLAUDE_CONFIG_DIR: path.join(input.isolated_home, ".claude"),
    XDG_CONFIG_HOME: path.join(input.isolated_home, ".config"),
    XDG_CACHE_HOME: path.join(input.isolated_home, ".cache"),
  };
  if (input.egress_proxy_url) {
    clean["MEOWHUB_EGRESS_PROXY_URL"] = input.egress_proxy_url;
    clean["MEOWHUB_EGRESS_FORWARD_URL"] = `${input.egress_proxy_url.replace(/\/+$/, "")}/proxy/forward`;
    if (input.set_http_proxy_env) {
      clean["HTTP_PROXY"] = input.egress_proxy_url;
      clean["HTTPS_PROXY"] = input.egress_proxy_url;
      clean["NO_PROXY"] = "127.0.0.1,localhost";
    }
  }
  if (input.tunnel_token) {
    clean["MEOWHUB_TUNNEL_TOKEN"] = input.tunnel_token;
  }
  for (const [k, v] of Object.entries(input.placeholder_env ?? {})) {
    const upperK = k.toUpperCase();
    const lowerV = v.trim().toLowerCase();
    if (
      FORBIDDEN_PERSONAL_OAUTH_ENV_KEYS.has(upperK) ||
      PERSONAL_OAUTH_VALUE_PREFIXES.some((pfx) => lowerV.startsWith(pfx))
    ) {
      throw new HarnessCapabilityError(
        `COMMERCIAL_COMPLIANCE_PERSONAL_OAUTH_FORBIDDEN: refusing personal OAuth env var '${k}'`,
      );
    }
    if (SECRET_ENV_SUBSTRINGS.some((s) => upperK.includes(s)) && !v.startsWith("meowhc_")) {
      throw new HarnessCapabilityError(
        `ZERO_SECRET_VIOLATION: refusing to inject raw secret into CLI env var '${k}'`,
      );
    }
    clean[k] = v;
  }
  return clean;
}

export interface CliLaunchSpec {
  readonly harness_kind: HarnessKind;
  readonly executable: string;
  readonly base_args: readonly string[];
  readonly prompt_flag: string | null;
  readonly workdir: string | null;
  readonly egress_proxy_url: string | null;
  readonly tunnel_token?: string | null;
  readonly placeholder_env: Record<string, string>;
  readonly timeout_seconds: number;
  readonly max_stderr_bytes: number;
  readonly max_stdout_line_bytes: number;
  readonly max_total_stdout_bytes: number;
  readonly max_events: number;
  readonly dlp_redactor?: EightEncodingStreamRedactor | null;
  readonly uses_interactive_oauth?: boolean;
  readonly ci_job_has_contents_write?: boolean;
}

export function createCliLaunchSpec(
  input: Pick<CliLaunchSpec, "harness_kind" | "executable"> &
    Partial<Omit<CliLaunchSpec, "harness_kind" | "executable">>,
): CliLaunchSpec {
  return Object.freeze({
    harness_kind: input.harness_kind,
    executable: input.executable,
    base_args: [...(input.base_args ?? [])],
    prompt_flag: input.prompt_flag !== undefined ? input.prompt_flag : "-p",
    workdir: input.workdir ?? null,
    egress_proxy_url:
      input.egress_proxy_url !== undefined ? input.egress_proxy_url : "http://127.0.0.1:8041",
    tunnel_token: input.tunnel_token ?? null,
    placeholder_env: { ...(input.placeholder_env ?? {}) },
    timeout_seconds: input.timeout_seconds ?? 120.0,
    max_stderr_bytes: input.max_stderr_bytes ?? 65_536,
    max_stdout_line_bytes: input.max_stdout_line_bytes ?? DEFAULT_MAX_STDOUT_LINE_BYTES,
    max_total_stdout_bytes: input.max_total_stdout_bytes ?? DEFAULT_MAX_TOTAL_STDOUT_BYTES,
    max_events: input.max_events ?? DEFAULT_MAX_EVENTS,
    dlp_redactor: input.dlp_redactor ?? null,
    uses_interactive_oauth: input.uses_interactive_oauth ?? false,
    ci_job_has_contents_write: input.ci_job_has_contents_write ?? false,
  });
}

function whichExecutable(exe: string): string | null {
  const pathEnv = process.env["PATH"] ?? "/usr/local/bin:/usr/bin:/bin";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, exe);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      const stat = fs.statSync(candidate);
      if (stat.isFile()) return candidate;
    } catch {
      // continue
    }
  }
  return null;
}

/**
 * Real subprocess streaming bridge conforming 100% to `BaseHarnessV1Adapter`.
 */
export class SubprocessCliHarnessBridge extends BaseHarnessV1Adapter {
  public readonly spec: CliLaunchSpec;
  public readonly harness_kind: HarnessKind;
  public readonly dlp_redactor: EightEncodingStreamRedactor | null;
  public override supports_builtin_approvals = true;
  public override supports_manual_compaction = false;
  public override supports_lossless_suspend = true;
  public readonly builtin_tool_map: Record<CommonToolName, string> = {
    [CommonToolName.READ]: "read",
    [CommonToolName.WRITE]: "write",
    [CommonToolName.EDIT]: "edit",
    [CommonToolName.BASH]: "bash",
    [CommonToolName.GREP]: "grep",
    [CommonToolName.GLOB]: "glob",
    [CommonToolName.WEB_SEARCH]: "web_search",
    [CommonToolName.ASK_USER_QUESTIONS]: "ask_user",
  };

  public constructor(spec: CliLaunchSpec, redactor?: EightEncodingStreamRedactor | null) {
    super();
    this.spec = spec;
    this.harness_kind = spec.harness_kind;
    this.dlp_redactor = redactor ?? spec.dlp_redactor ?? null;
  }

  public resolveExecutable(): string {
    const exe = this.spec.executable;
    const lowerRaw = exe.toLowerCase();
    if (lowerRaw.endsWith(".bat") || lowerRaw.endsWith(".cmd")) {
      throw new HarnessCapabilityError(
        `BATBADBUT_BLOCKED: refusing batch executable '${exe}'`,
      );
    }

    let candidate: string | null = null;
    if (path.isAbsolute(exe) && fs.existsSync(exe)) {
      candidate = exe;
    } else {
      candidate = whichExecutable(exe);
    }
    if (!candidate) {
      throw new HarnessCapabilityError(
        `CLI_EXECUTABLE_NOT_FOUND: '${exe}' not found on PATH for ${this.harness_kind}`,
      );
    }

    // Resolve symlinks BEFORE checking .bat/.cmd to prevent symlinked batch file bypass
    let resolved = candidate;
    try {
      resolved = fs.realpathSync(candidate);
    } catch {
      throw new HarnessCapabilityError(
        `CLI_EXECUTABLE_NOT_FOUND: failed to resolve executable '${exe}'`,
      );
    }
    const lowerResolved = resolved.toLowerCase();
    if (lowerResolved.endsWith(".bat") || lowerResolved.endsWith(".cmd")) {
      throw new HarnessCapabilityError(
        `BATBADBUT_BLOCKED: refusing symlinked batch executable '${exe}' -> '${resolved}'`,
      );
    }
    return resolved;
  }

  public buildCommand(prompt: string): string[] {
    const exe = this.resolveExecutable();
    const cmd = [exe, ...this.spec.base_args];
    if (this.spec.prompt_flag !== null) {
      cmd.push(this.spec.prompt_flag, prompt);
    } else {
      // Terminate option parsing so prompts starting with `-` cannot inject CLI flags
      cmd.push("--", prompt);
    }
    return cmd;
  }

  public static auditHeadlessSafety(options: {
    isolatedHome: string;
    hasApiKey?: boolean;
    usesInteractiveOAuth?: boolean;
    jobHasContentsWrite?: boolean;
  }): HeadlessCiAuditResult {
    return auditHeadlessCiConfig({
      hasApiKey: options.hasApiKey ?? true,
      usesInteractiveOAuth: options.usesInteractiveOAuth ?? false,
      claudeConfigDir: path.join(options.isolatedHome, ".claude"),
      hostHomeDir: process.env["HOME"] ?? null,
      jobHasContentsWrite: options.jobHasContentsWrite ?? false,
      stdinDevnull: true,
    });
  }

  public async doStart(options: HarnessStartOptions): Promise<HarnessSessionHandle> {
    const nativePerm = resolveNativePermissionConfig({
      harness_kind: this.harness_kind,
      requested_tier: options.permission_tier,
      managed_locks: options.managed_locks,
    });
    const handle = new HarnessSessionHandle({
      session_id: options.session_id,
      harness_kind: this.harness_kind,
      permission_tier: options.permission_tier,
      native_permission_config: nativePerm,
      restricted_sandbox: options.restricted_sandbox,
      active_model: options.model_id || `${this.harness_kind}-cli`,
      extra_meta: {
        executable: this.spec.executable,
        egress_proxy_url: this.spec.egress_proxy_url,
        rules_chars: options.trusted_rules_prompt.length,
      },
    });
    this.handshakeEd25519Bridge({ host_keypair: options.host_keypair, handle });
    return handle;
  }

  public async doPromptTurn(
    handle: HarnessSessionHandle,
    options: { prompt: string },
  ): Promise<HarnessEventFrame[]> {
    if (!handle.bridge_hello_received) {
      throw new HarnessCapabilityError("Cannot send prompt before Ed25519 bridge-hello");
    }

    const safeSessionId = handle.session_id.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64) || "session";
    const isolatedHome = fs.mkdtempSync(
      path.join(os.tmpdir(), `meowhub_cli_${safeSessionId}_`),
    );
    try {
      const audit = SubprocessCliHarnessBridge.auditHeadlessSafety({
        isolatedHome,
        hasApiKey: !(this.spec.uses_interactive_oauth ?? false),
        usesInteractiveOAuth: this.spec.uses_interactive_oauth ?? false,
        jobHasContentsWrite: this.spec.ci_job_has_contents_write ?? false,
      });
      if (!audit.ok) {
        throw new HarnessCapabilityError(`HEADLESS_CI_AUDIT_FAILED:${audit.violations.join(",")}`);
      }
      const cmd = this.buildCommand(options.prompt);
      const itemId = `cli_${crypto.randomBytes(5).toString("hex")}`;
      const events: HarnessEventFrame[] = [
        handle.emit("item_started", {
          item_id: itemId,
          harness: this.harness_kind,
          executable: this.spec.executable,
        }),
      ];
      const env = buildScrubbedCliEnv({
        isolated_home: isolatedHome,
        egress_proxy_url: this.spec.egress_proxy_url,
        tunnel_token: this.spec.tunnel_token ?? null,
        placeholder_env: this.spec.placeholder_env,
      });
      const cwdStr = this.spec.workdir ? path.resolve(this.spec.workdir) : isolatedHome;
      const useDetached = process.platform !== "win32";
      const redactor = this.dlp_redactor;
      const maxLineBytes = Math.max(1024, this.spec.max_stdout_line_bytes);
      const maxTotalBytes = Math.max(maxLineBytes, this.spec.max_total_stdout_bytes);
      const maxEvents = Math.max(10, this.spec.max_events);

      const result = await new Promise<{
        timedOut: boolean;
        stdoutTruncated: boolean;
        exitCode: number;
        signal: NodeJS.Signals | null;
        stderrBuf: Buffer;
      }>((resolve, reject) => {
        const proc = spawn(cmd[0]!, cmd.slice(1), {
          cwd: cwdStr,
          env,
          detached: useDetached,
          stdio: ["ignore", "pipe", "pipe"],
        });

        const stderrChunks: Buffer[] = [];
        let stderrBytes = 0;
        const stdoutDecoder = new StringDecoder("utf8");
        let stdoutRemainder = "";
        let totalStdoutBytes = 0;
        let stdoutTruncated = false;
        let timedOut = false;

        const pushMappedLine = (line: string): void => {
          if (!line) return;
          if (events.length >= maxEvents) {
            stdoutTruncated = true;
            return;
          }
          events.push(SubprocessCliHarnessBridge.mapStdoutLine(handle, itemId, line, redactor));
        };

        const timer = setTimeout(() => {
          timedOut = true;
          try {
            if (useDetached && proc.pid !== undefined) {
              process.kill(-proc.pid, "SIGKILL");
            } else {
              proc.kill("SIGKILL");
            }
          } catch {
            // Process may have already exited
          }
        }, Math.max(1, Math.round(this.spec.timeout_seconds * 1000)));

        proc.stdout.on("data", (chunk: Buffer) => {
          if (stdoutTruncated) return;
          const remainingBudget = maxTotalBytes - totalStdoutBytes;
          if (remainingBudget <= 0) {
            stdoutTruncated = true;
            stdoutRemainder = "";
            return;
          }
          const slice =
            chunk.byteLength > remainingBudget ? chunk.subarray(0, remainingBudget) : chunk;
          if (chunk.byteLength > remainingBudget) {
            stdoutTruncated = true;
          }
          totalStdoutBytes += slice.byteLength;
          stdoutRemainder += stdoutDecoder.write(slice);

          const lines = stdoutRemainder.split(/\r?\n/);
          stdoutRemainder = lines.pop() ?? "";
          for (const line of lines) {
            if (Buffer.byteLength(line, "utf8") > maxLineBytes) {
              stdoutTruncated = true;
              pushMappedLine(Buffer.from(line, "utf8").subarray(0, maxLineBytes).toString("utf8"));
            } else {
              pushMappedLine(line);
            }
          }
          if (Buffer.byteLength(stdoutRemainder, "utf8") > maxLineBytes) {
            stdoutTruncated = true;
            pushMappedLine(
              Buffer.from(stdoutRemainder, "utf8").subarray(0, maxLineBytes).toString("utf8"),
            );
            stdoutRemainder = "";
          }
        });

        proc.stderr.on("data", (chunk: Buffer) => {
          const remaining = this.spec.max_stderr_bytes - stderrBytes;
          if (remaining > 0) {
            const slice = chunk.byteLength > remaining ? chunk.subarray(0, remaining) : chunk;
            stderrChunks.push(slice);
            stderrBytes += slice.byteLength;
          }
        });

        proc.once("error", (err) => {
          clearTimeout(timer);
          reject(err);
        });

        proc.once("close", (code, signal) => {
          clearTimeout(timer);
          if (!stdoutTruncated) {
            stdoutRemainder += stdoutDecoder.end();
            const tail = stdoutRemainder.replace(/\r?\n$/, "");
            if (tail.trim().length > 0) {
              if (Buffer.byteLength(tail, "utf8") > maxLineBytes) {
                stdoutTruncated = true;
                pushMappedLine(
                  Buffer.from(tail, "utf8").subarray(0, maxLineBytes).toString("utf8"),
                );
              } else {
                pushMappedLine(tail);
              }
            }
          }
          const signalNum =
            signal !== null
              ? (os.constants.signals as Record<string, number | undefined>)[signal]
              : undefined;
          const exitCode = code !== null ? code : signal !== null ? -(signalNum ?? 1) : 0;
          resolve({
            timedOut,
            stdoutTruncated,
            exitCode,
            signal,
            stderrBuf: Buffer.concat(stderrChunks),
          });
        });
      });

      if (result.stdoutTruncated) {
        events.push(
          handle.emit("error", {
            item_id: itemId,
            code: "CLI_STDOUT_TRUNCATED",
            detail: `CLI subprocess stdout exceeded cap (max_total_stdout_bytes=${maxTotalBytes}, max_events=${maxEvents})`,
          }),
        );
      }

      if (result.timedOut) {
        events.push(
          handle.emit("error", {
            item_id: itemId,
            code: "CLI_TURN_TIMEOUT",
            detail: `CLI subprocess exceeded ${this.spec.timeout_seconds}s and was killed.`,
          }),
        );
        return events;
      }

      if (result.exitCode !== 0) {
        const scrubbedStderr = scrubBridgeText(result.stderrBuf.toString("utf8"), redactor);
        events.push(
          handle.emit("error", {
            item_id: itemId,
            code: "CLI_NONZERO_EXIT",
            exit_code: result.exitCode,
            ...(result.signal !== null ? { signal: result.signal } : {}),
            stderr: scrubbedStderr,
            stderr_bytes: result.stderrBuf.byteLength,
          }),
        );
      }
      return events;
    } finally {
      fs.rmSync(isolatedHome, { recursive: true, force: true });
    }
  }

  public static mapStdoutLine(
    handle: HarnessSessionHandle,
    itemId: string,
    line: string,
    redactor?: EightEncodingStreamRedactor | null,
  ): HarnessEventFrame {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: scrubBridgeText(line, redactor),
      });
    }
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return handle.emit("delta", {
        item_id: itemId,
        kind: "text",
        content: scrubBridgeText(line, redactor),
      });
    }
    const obj = scrubBridgeValue(parsed, redactor) as Record<string, unknown>;
    const evType = String(obj["type"] ?? "").toLowerCase();
    if (evType === "tool_use" || evType === "tool_call") {
      return handle.emit("tool_call", {
        item_id: itemId,
        tool_name: String(obj["name"] ?? obj["tool_name"] ?? "unknown"),
        args: (obj["input"] ?? obj["args"] ?? {}) as Record<string, unknown>,
      });
    }
    if (evType === "file_change") {
      return handle.emit("file_change", { item_id: itemId, ...obj });
    }
    if (evType === "error") {
      return handle.emit("error", { item_id: itemId, ...obj });
    }
    const content = obj["content"] || obj["text"] || obj["result"] || scrubBridgeText(line, redactor);
    return handle.emit("delta", { item_id: itemId, kind: "text", content: String(content) });
  }
}

/** Factory creating real CLI subprocess bridges for Claude Code, Codex, Gemini CLI, or ACP (fail-closed on unsupported kinds). */
export function buildCliBridgeForHarness(
  harnessKind: HarnessKind,
  options: {
    workdir?: string | null;
    egress_proxy_url?: string | null;
    tunnel_token?: string | null;
    placeholder_env?: Record<string, string> | null;
    extra_args?: readonly string[];
    timeout_seconds?: number;
    dlp_redactor?: EightEncodingStreamRedactor | null;
  } = {},
): SubprocessCliHarnessBridge {
  const defaults: Partial<Record<HarnessKind, [string, readonly string[], string | null]>> = {
    [HarnessKind.CLAUDE_CODE]: [
      "claude",
      ["--output-format=stream-json", "--verbose", "--setting-sources=project"],
      "-p",
    ],
    [HarnessKind.CODEX]: ["codex", ["exec", "--json"], null],
    [HarnessKind.GEMINI_CLI]: ["gemini", ["--output-format=stream-json"], "-p"],
    [HarnessKind.ACP_OPENHANDS]: ["openhands", ["--headless"], "-t"],
  };
  const entry = defaults[harnessKind];
  if (!entry) {
    throw new HarnessCapabilityError(`UNSUPPORTED_CLI_HARNESS_KIND:${harnessKind}`);
  }
  const [exe, baseArgs, promptFlag] = entry;
  const spec = createCliLaunchSpec({
    harness_kind: harnessKind,
    executable: exe,
    base_args: [...baseArgs, ...(options.extra_args ?? [])],
    prompt_flag: promptFlag,
    workdir: options.workdir ?? null,
    egress_proxy_url:
      options.egress_proxy_url !== undefined ? options.egress_proxy_url : "http://127.0.0.1:8041",
    tunnel_token: options.tunnel_token ?? null,
    placeholder_env: options.placeholder_env ?? {},
    timeout_seconds: options.timeout_seconds ?? 120.0,
    dlp_redactor: options.dlp_redactor ?? null,
  });
  return new SubprocessCliHarnessBridge(spec, options.dlp_redactor ?? null);
}
