/**
 * Two-Tier Sandbox Isolation (`NetworkSandboxSession` -> `.restricted()`), Ownership & 7-Backend Metadata.
 *
 * Adopts Vercel AI SDK `HarnessV1NetworkSandboxSession.restricted()` + Pydantic AI `token_in_sandbox`:
 * - Control plane holds `NetworkSandboxSession` (egress rules, ports, lifecycle, stop/destroy).
 * - Tools and agents receive ONLY `RestrictedSandboxView` (`readFile`, `writeFile`, `execCommand`),
 *   preventing untrusted tool code from loosening network policy or terminating the sandbox!
 * - Caller-owned sandboxes (`owned_by_gateway=false`) are NEVER stopped/destroyed by gateway runners.
 */

import fs from "node:fs";
import path from "node:path";

import type { SandboxBackendKind } from "../models.js";
import { resolveContainedPath } from "./fs-archive-git.js";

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

/**
 * Full control-plane sandbox handle supporting `.restricted()` narrowing & ownership guard.
 */
export class NetworkSandboxSession {
  public readonly sandbox_id: string;
  public backend_kind: SandboxBackendKind;
  public readonly workspace_dir: string;
  public readonly isolated_home_dir: string;
  public readonly token_in_sandbox: boolean;
  public owned_by_gateway: boolean;
  public allowed_egress_domains: Set<string>;
  public readonly injected_placeholders: Record<string, string>;
  public destroyed = false;
  private readonly _files = new Map<string, Buffer>();
  private readonly _network_mutations: Array<Record<string, unknown>> = [];

  public constructor(input: {
    sandbox_id: string;
    backend_kind: SandboxBackendKind;
    workspace_dir: string;
    isolated_home_dir: string;
    token_in_sandbox?: boolean;
    owned_by_gateway?: boolean;
    allowed_egress_domains?: Iterable<string>;
    injected_placeholders?: Record<string, string>;
  }) {
    this.sandbox_id = input.sandbox_id;
    this.backend_kind = input.backend_kind;
    this.workspace_dir = input.workspace_dir;
    this.isolated_home_dir = input.isolated_home_dir;
    this.token_in_sandbox = input.token_in_sandbox ?? false;
    this.owned_by_gateway = input.owned_by_gateway ?? true;
    this.allowed_egress_domains = new Set(input.allowed_egress_domains ?? []);
    this.injected_placeholders = { ...(input.injected_placeholders ?? {}) };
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
    const safe = resolveContainedPath(this.workspace_dir, relativePath);
    const cached = this._files.get(safe);
    if (cached !== undefined) {
      return Buffer.from(cached);
    }
    return fs.readFileSync(safe);
  }

  public writeFile(relativePath: string, content: Uint8Array | Buffer): void {
    const safe = resolveContainedPath(this.workspace_dir, relativePath);
    const buf = Buffer.from(content);
    fs.mkdirSync(path.dirname(safe), { recursive: true });
    fs.writeFileSync(safe, buf);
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

  /** Honor Vercel ownership rule: NEVER destroy caller-provided sandboxes. */
  public destroyIfOwned(): boolean {
    if (!this.owned_by_gateway) {
      return false;
    }
    this.destroyed = true;
    return true;
  }

  public get network_mutations(): Array<Record<string, unknown>> {
    return [...this._network_mutations];
  }
}
