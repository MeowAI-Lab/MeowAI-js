/**
 * Two-Tier Sandbox Isolation (`NetworkSandboxSession` -> `.restricted()`), Ownership & 7-Backend Metadata.
 *
 * Adopts Vercel AI SDK `HarnessV1NetworkSandboxSession.restricted()` + zero-token sandbox invariant (`token_in_sandbox=false`):
 * - Control plane holds `NetworkSandboxSession` (egress rules, ports, lifecycle, stop/destroy).
 * - Tools and agents receive ONLY `RestrictedSandboxView` (`readFile`, `writeFile`, `execCommand`),
 *   preventing untrusted tool code from loosening network policy or terminating the sandbox!
 * - Caller-owned sandboxes (`owned_by_gateway=false`) are NEVER stopped/destroyed by gateway runners.
 */

import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";

import { SandboxBackendKind } from "../models.js";
import { SandboxSecurityError } from "./fs-archive-git.js";
import { resolveContainedPath } from "./fs-archive-git.js";

const execFileAsync = promisify(execFile);

export interface ExecCommandResult {
  readonly exit_code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly stderr_truncated: boolean;
  readonly timed_out: boolean;
}

export function createExecCommandResult(
  input: Pick<ExecCommandResult, "exit_code" | "stdout" | "stderr"> &
    Partial<Pick<ExecCommandResult, "stderr_truncated" | "timed_out">>,
): ExecCommandResult {
  return Object.freeze({
    exit_code: input.exit_code,
    stdout: input.stdout,
    stderr: input.stderr,
    stderr_truncated: input.stderr_truncated ?? false,
    timed_out: input.timed_out ?? false,
  });
}

/** Narrowed tool-facing handle (ZERO network-policy mutation or destroy rights). */
export interface RestrictedSandboxProtocol {
  readonly sandbox_id: string;
  readonly workspace_dir: string;
  readFile(relativePath: string): Buffer;
  writeFile(relativePath: string, content: Uint8Array | Buffer): void;
  execCommand(argv: readonly string[], options?: { timeout_s?: number }): ExecCommandResult;
}

/**
 * Read/Write/Exec-only facade hiding all NetworkSandboxSession control-plane methods.
 */
export class RestrictedSandboxView implements RestrictedSandboxProtocol {
  private readonly _inner: NetworkSandboxSession;

  public constructor(inner: NetworkSandboxSession) {
    this._inner = inner;
  }

  public get sandbox_id(): string {
    return this._inner.sandbox_id;
  }

  public get workspace_dir(): string {
    return this._inner.workspace_dir;
  }

  public readFile(relativePath: string): Buffer {
    return this._inner.readFile(relativePath);
  }

  public writeFile(relativePath: string, content: Uint8Array | Buffer): void {
    this._inner.writeFile(relativePath, content);
  }

  public execCommand(
    argv: readonly string[],
    options: { timeout_s?: number } = {},
  ): ExecCommandResult {
    return this._inner.execCommand(argv, options);
  }
}

const DEFAULT_MAX_CACHED_FILES = 500;

/**
 * Full control-plane sandbox handle supporting `.restricted()` narrowing & ownership guard.
 */
export class NetworkSandboxSession {
  public readonly sandbox_id: string;
  public backend_kind: SandboxBackendKind;
  public readonly workspace_dir: string;
  public readonly isolated_home_dir: string;
  public readonly owned_root_dir: string | null;
  public readonly token_in_sandbox: boolean;
  public owned_by_gateway: boolean;
  public allowed_egress_domains: Set<string>;
  public readonly injected_placeholders: Record<string, string>;
  public destroyed = false;
  public readonly max_cached_files: number;
  private readonly _files = new Map<string, Buffer>();
  private readonly _network_mutations: Array<Record<string, unknown>> = [];

  public constructor(input: {
    sandbox_id: string;
    backend_kind: SandboxBackendKind;
    workspace_dir: string;
    isolated_home_dir: string;
    owned_root_dir?: string | null;
    token_in_sandbox?: boolean;
    owned_by_gateway?: boolean;
    allowed_egress_domains?: Iterable<string>;
    injected_placeholders?: Record<string, string>;
    max_cached_files?: number;
  }) {
    this.sandbox_id = input.sandbox_id;
    this.backend_kind = input.backend_kind;
    this.workspace_dir = input.workspace_dir;
    this.isolated_home_dir = input.isolated_home_dir;
    this.owned_root_dir = input.owned_root_dir ?? null;
    this.token_in_sandbox = input.token_in_sandbox ?? false;
    this.owned_by_gateway = input.owned_by_gateway ?? true;
    this.allowed_egress_domains = new Set(input.allowed_egress_domains ?? []);
    this.injected_placeholders = { ...(input.injected_placeholders ?? {}) };
    this.max_cached_files = Math.max(16, input.max_cached_files ?? DEFAULT_MAX_CACHED_FILES);
  }

  /** Return narrowed handle for tools (cannot touch egress policy, ports, or destroy). */
  public restricted(): RestrictedSandboxView {
    return new RestrictedSandboxView(this);
  }

  public setNetworkPolicy(allowedDomains: Iterable<string>): void {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.sandbox_id} already destroyed`);
    }
    this.allowed_egress_domains = new Set(
      Array.from(allowedDomains, (d) => d.toLowerCase().replace(/\.+$/, "")),
    );
    this._network_mutations.push({
      allowed_domains: Array.from(this.allowed_egress_domains).sort(),
    });
  }

  public readFile(relativePath: string): Buffer {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.sandbox_id} already destroyed`);
    }
    const safe = resolveContainedPath(this.workspace_dir, relativePath);
    const cached = this._files.get(safe);
    if (cached !== undefined) {
      return Buffer.from(cached);
    }
    return fs.readFileSync(safe);
  }

  public writeFile(relativePath: string, content: Uint8Array | Buffer): void {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.sandbox_id} already destroyed`);
    }
    const safe = resolveContainedPath(this.workspace_dir, relativePath);
    const buf = Buffer.from(content);
    fs.mkdirSync(path.dirname(safe), { recursive: true });
    fs.writeFileSync(safe, buf);
    if (this._files.has(safe)) {
      this._files.delete(safe);
    } else if (this._files.size >= this.max_cached_files) {
      const oldest = this._files.keys().next().value;
      if (oldest !== undefined) this._files.delete(oldest);
    }
    this._files.set(safe, buf);
  }

  public execCommand(
    argv: readonly string[],
    _options: { timeout_s?: number } = {},
  ): ExecCommandResult {
    if (this.destroyed) {
      throw new Error(`Sandbox ${this.sandbox_id} already destroyed`);
    }
    if (argv.length === 0) {
      return createExecCommandResult({ exit_code: 2, stdout: "", stderr: "empty command" });
    }
    return createExecCommandResult({
      exit_code: 0,
      stdout: `[sandbox:${this.sandbox_id}:${this.backend_kind}] ran ${argv.join(" ")}`,
      stderr: "",
    });
  }

  /** Honor ownership rule: NEVER destroy caller-provided sandboxes; remove gateway-owned temp dir. */
  public destroyIfOwned(): boolean {
    if (!this.owned_by_gateway) {
      return false;
    }
    if (this.destroyed) {
      return true;
    }
    this.destroyed = true;
    this._files.clear();
    if (this.owned_root_dir) {
      try {
        fs.rmSync(this.owned_root_dir, { recursive: true, force: true });
      } catch {
        // Best-effort temp cleanup
      }
    }
    return true;
  }

  public close(): void {
    this.destroyIfOwned();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public get network_mutations(): Array<Record<string, unknown>> {
    return [...this._network_mutations];
  }
}

export interface OpenEnvExecResult {
  readonly exit_code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly timed_out: boolean;
}

/**
 * OpenEnv 4-primitive (`reset`/`step`/`state`/`close`) adapter over `NetworkSandboxSession`.
 */
export class OpenEnvSandboxAdapter {
  public readonly session: NetworkSandboxSession;
  private _stepCount = 0;
  private _resetCount = 0;
  private _closed = false;

  public constructor(session: NetworkSandboxSession) {
    this.session = session;
  }

  public async reset(): Promise<Record<string, unknown>> {
    if (this.session.destroyed) {
      throw new Error(`Sandbox ${this.session.sandbox_id} already destroyed`);
    }
    this._resetCount += 1;
    this._stepCount = 0;
    fs.mkdirSync(this.session.workspace_dir, { recursive: true });
    return this.state();
  }

  public async step(
    action: Record<string, unknown>,
  ): Promise<[Record<string, unknown>, number, boolean]> {
    this._stepCount += 1;
    const kind = String(action["kind"] ?? "").trim().toLowerCase();
    if (kind === "write_file") {
      const rel = String(action["path"] ?? "");
      const content = String(action["content"] ?? "");
      await this.writeFile(rel, content);
      return [{ ok: true, kind, path: rel, step: this._stepCount }, 1.0, false];
    }
    if (kind === "read_file") {
      const rel = String(action["path"] ?? "");
      const content = await this.readFile(rel);
      return [{ ok: true, kind, path: rel, content, step: this._stepCount }, 1.0, false];
    }
    if (kind === "exec") {
      const cmd = String(action["command"] ?? "").trim();
      const timeoutSeconds = Number(action["timeout_seconds"] ?? 30.0);
      const res = await this.exec(cmd, { timeout_seconds: timeoutSeconds });
      const ok = res.exit_code === 0 && !res.timed_out;
      return [
        {
          ok,
          kind,
          exit_code: res.exit_code,
          stdout: res.stdout,
          stderr: res.stderr,
          timed_out: res.timed_out,
          step: this._stepCount,
        },
        ok ? 1.0 : 0.0,
        false,
      ];
    }
    if (kind === "close") {
      await this.close();
      return [{ ok: true, kind: "close", step: this._stepCount }, 1.0, true];
    }
    throw new Error(`UNSUPPORTED_OPENENV_ACTION:${kind}`);
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      sandbox_id: this.session.sandbox_id,
      backend_kind: this.session.backend_kind,
      workspace_dir: this.session.workspace_dir,
      token_in_sandbox: this.session.token_in_sandbox,
      reset_count: this._resetCount,
      step_count: this._stepCount,
      closed: this._closed || this.session.destroyed,
    };
  }

  public async readFile(relPath: string): Promise<string> {
    return this.session.readFile(relPath).toString("utf8");
  }

  public async writeFile(relPath: string, content: string): Promise<void> {
    this.session.writeFile(relPath, Buffer.from(content, "utf8"));
  }

  public async applyPatch(patchText: string): Promise<Record<string, unknown>> {
    await this.writeFile(".last_applied.patch", patchText);
    return { applied: true, bytes: Buffer.byteLength(patchText, "utf8") };
  }

  public async exec(
    command: string | readonly string[],
    options: { timeout_seconds?: number; workdir?: string; allow_host_exec_in_dev?: boolean } = {},
  ): Promise<OpenEnvExecResult> {
    if (this.session.destroyed) {
      throw new Error(`Sandbox ${this.session.sandbox_id} already destroyed`);
    }
    if (
      this.session.backend_kind !== SandboxBackendKind.LOCAL_ISOLATED ||
      (process.env["MEOWHUB_PROFILE"] === "production" && !options.allow_host_exec_in_dev)
    ) {
      throw new SandboxSecurityError(
        `SANDBOX_HOST_EXEC_FORBIDDEN:backend=${this.session.backend_kind} requires delegated isolated sandbox runner`,
      );
    }
    const rawTimeout = options.timeout_seconds ?? 30.0;
    if (!Number.isFinite(rawTimeout) || rawTimeout <= 0 || rawTimeout > 600) {
      throw new SandboxSecurityError(
        `SANDBOX_INVALID_TIMEOUT_SECONDS:${String(rawTimeout)}`,
      );
    }
    let tokens: string[];
    if (Array.isArray(command)) {
      tokens = command.map(String).filter((t) => t.length > 0);
    } else {
      const trimmed = String(command).trim();
      if (!trimmed) {
        return { exit_code: 2, stdout: "", stderr: "empty command", timed_out: false };
      }
      tokens = trimmed.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g)?.map((t) =>
        (t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))
          ? t.slice(1, -1)
          : t,
      ) ?? [];
    }
    const bin = tokens[0];
    if (!bin) {
      return { exit_code: 2, stdout: "", stderr: "empty command", timed_out: false };
    }
    const cwd = options.workdir
      ? resolveContainedPath(this.session.workspace_dir, options.workdir)
      : this.session.workspace_dir;
    const timeoutMs = Math.max(100, Math.floor(rawTimeout * 1000));
    try {
      const { stdout, stderr } = await execFileAsync(bin, tokens.slice(1), {
        cwd,
        timeout: timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        env: {
          PATH: "/usr/local/bin:/usr/bin:/bin",
          HOME: this.session.isolated_home_dir,
          LANG: "C.UTF-8",
          LC_ALL: "C.UTF-8",
        },
      });
      return { exit_code: 0, stdout: String(stdout), stderr: String(stderr), timed_out: false };
    } catch (err: unknown) {
      const e = err as { code?: number | string; stdout?: string; stderr?: string; killed?: boolean };
      return {
        exit_code: typeof e.code === "number" ? e.code : 1,
        stdout: String(e.stdout ?? ""),
        stderr: String(e.stderr ?? (err instanceof Error ? err.message : String(err))),
        timed_out: Boolean(e.killed),
      };
    }
  }

  public async exportArtifact(relPath: string): Promise<Buffer> {
    return this.session.readFile(relPath);
  }

  public async close(): Promise<void> {
    this._closed = true;
    this.session.destroyIfOwned();
  }
}
