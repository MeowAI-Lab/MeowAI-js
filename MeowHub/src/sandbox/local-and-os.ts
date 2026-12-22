/**
 * Local Isolated Sandbox (Minimal 5-Var Env + Isolated $HOME + Bounded Stderr) & OS Native Spec Builder.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { SandboxBackendKind } from "../models.js";
import {
  createExecCommandResult,
  type ExecCommandResult,
  NetworkSandboxSession,
} from "./base.js";

/** Blinko / Dify minimal env allowlist — NEVER inherit full host `process.env`. */
export const MINIMAL_SAFE_ENV_KEYS: ReadonlySet<string> = new Set([
  "PATH",
  "LANG",
  "LC_ALL",
  "TERM",
  "TZ",
]);

/**
 * Construct minimal zero-secret sandbox env with isolated `$HOME`.
 *
 * NOTE: MeowHub `:8041` is a JSON REST egress gateway (`POST /proxy/forward`) authenticated
 * by `MEOWHUB_TUNNEL_TOKEN`, NOT an HTTP `CONNECT` proxy. Therefore `MEOWHUB_EGRESS_PROXY_URL`
 * and `MEOWHUB_TUNNEL_TOKEN` are exported by default; `HTTP_PROXY`/`HTTPS_PROXY` are only
 * set when an external HTTP CONNECT bridge is explicitly opted in (`set_http_proxy_env: true`).
 */
export function buildMinimalSandboxEnv(input: {
  isolated_home: string;
  egress_proxy_url: string;
  tunnel_token?: string | null;
  bridge_public_key_env: Record<string, string>;
  placeholders: Record<string, string>;
  clear_pay_per_token_api_keys?: boolean;
  set_http_proxy_env?: boolean;
}): Record<string, string> {
  const env: Record<string, string> = {
    PATH: "/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    TERM: "xterm-256color",
    TZ: "UTC",
    HOME: input.isolated_home,
    XDG_CONFIG_HOME: `${input.isolated_home}/.config`,
    CLAUDE_CONFIG_DIR: `${input.isolated_home}/.claude`,
    CODEX_HOME: `${input.isolated_home}/.codex`,
    MEOWHUB_EGRESS_PROXY_URL: input.egress_proxy_url,
    ...(input.tunnel_token ? { MEOWHUB_TUNNEL_TOKEN: input.tunnel_token } : {}),
    ...(input.set_http_proxy_env
      ? {
          HTTPS_PROXY: input.egress_proxy_url,
          HTTP_PROXY: input.egress_proxy_url,
          NO_PROXY: "",
        }
      : {}),
    ...input.bridge_public_key_env,
    ...input.placeholders,
  };
  if (input.clear_pay_per_token_api_keys) {
    delete env["ANTHROPIC_API_KEY"];
    delete env["OPENAI_API_KEY"];
    delete env["ANTHROPIC_BASE_URL"];
  }
  return env;
}

/** Cap CLI `stderr` cleanly so noisy subprocesses cannot OOM host gateway. */
export function truncateStderrBounded(
  rawStderr: Uint8Array | Buffer,
  maxBytes = 64 * 1024,
): [string, boolean] {
  const buf = Buffer.from(rawStderr);
  if (buf.byteLength <= maxBytes) {
    return [buf.toString("utf8"), false];
  }
  const tail = buf.subarray(buf.byteLength - maxBytes);
  return [`[TRUNCATED_STDERR]\n${tail.toString("utf8")}`, true];
}

/** Provision a zero-Docker local sandbox with per-session workspace & isolated `$HOME`. */
export function createLocalIsolatedSandbox(input: {
  session_id: string;
  egress_proxy_url: string;
  tunnel_token?: string | null;
  bridge_public_key_env: Record<string, string>;
  placeholders: Record<string, string>;
  base_dir?: string | null;
  set_http_proxy_env?: boolean;
}): [NetworkSandboxSession, Record<string, string>] {
  const ownsTempRoot = !input.base_dir;
  const safeSessionId =
    input.session_id.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 64) || "session";
  const root = input.base_dir
    ? path.resolve(input.base_dir)
    : fs.mkdtempSync(path.join(os.tmpdir(), `meowhub-${safeSessionId}-`));
  const ws = path.join(root, "workspace");
  const home = path.join(root, "home");
  fs.mkdirSync(ws, { recursive: true });
  fs.mkdirSync(home, { recursive: true });

  const env = buildMinimalSandboxEnv({
    isolated_home: home,
    egress_proxy_url: input.egress_proxy_url,
    tunnel_token: input.tunnel_token ?? null,
    bridge_public_key_env: input.bridge_public_key_env,
    placeholders: input.placeholders,
    set_http_proxy_env: input.set_http_proxy_env,
  });
  const sbx = new NetworkSandboxSession({
    sandbox_id: `sbx_loc_${crypto.randomBytes(5).toString("hex")}`,
    backend_kind: SandboxBackendKind.LOCAL_ISOLATED,
    workspace_dir: ws,
    isolated_home_dir: home,
    owned_root_dir: ownsTempRoot ? root : null,
    token_in_sandbox: false,
    owned_by_gateway: true,
    injected_placeholders: { ...input.placeholders },
  });
  return [sbx, env];
}

function escapeSeatbeltString(value: string): string {
  if (/[\0\r\n]/.test(value)) {
    throw new Error("INVALID_SEATBELT_PATH: control characters forbidden in Seatbelt profile path");
  }
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/** Generate hardened Linux Bubblewrap + Fail-Closed Landlock + PR_SET_DUMPABLE=0 / macOS Seatbelt spec. */
export function buildOsNativeSandboxSpec(input: {
  workspace_dir: string;
  isolated_home: string;
  ro_credential_token_file?: string | null;
}): Record<string, unknown> {
  const escapedWorkspace = escapeSeatbeltString(input.workspace_dir);
  const bwrapArgs = [
    "bwrap",
    "--unshare-all",
    "--unshare-net",
    "--die-with-parent",
    "--new-session",
    "--ro-bind",
    "/usr",
    "/usr",
    "--bind",
    input.workspace_dir,
    "/workspace",
    "--bind",
    input.isolated_home,
    "/home/sandbox",
    "--chdir",
    "/workspace",
  ];
  if (input.ro_credential_token_file) {
    bwrapArgs.push("--ro-bind", input.ro_credential_token_file, "/run/meowhub/token");
  }
  return {
    linux_bwrap_argv: bwrapArgs,
    landlock_fail_closed: true,
    landlock_best_effort: false,
    pr_set_dumpable: 0,
    macos_seatbelt_profile:
      "(version 1)\n(deny default)\n" +
      `(allow file-read* file-write* (subpath "${escapedWorkspace}"))\n` +
      "(deny network*)\n",
    token_in_sandbox: false,
  };
}

export function makeBoundedExecResult(
  exitCode: number,
  stdout: Uint8Array | Buffer,
  stderr: Uint8Array | Buffer,
  maxStderr = 65536,
): ExecCommandResult {
  const [errText, trunc] = truncateStderrBounded(stderr, maxStderr);
  return createExecCommandResult({
    exit_code: exitCode,
    stdout: Buffer.from(stdout).toString("utf8"),
    stderr: errText,
    stderr_truncated: trunc,
  });
}
