/**
 * 5-Tier Pluggable Sandbox Backends (L0 NoSandbox -> L4 Bus-Gated PTC) + PendingStartJournal.
 */

import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { resolveContainedPath } from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../domain/errors.js";
import { type ToolResult, createToolCall, createToolResult } from "../domain/models.js";
import type { SandboxRuntimeProtocol, ToolProtocol } from "../domain/protocols.js";
import type { CapabilityBus } from "../harness/bus.js";
import {
  type RunContext,
  type ToolExecutionRequest,
  createToolExecutionRequest,
} from "../harness/context.js";

export type SandboxExecRunner = (
  argv: readonly string[],
  env: Record<string, string>,
  timeoutSeconds: number,
) => Promise<Record<string, unknown>>;

function isExecutableFile(candidate: string): boolean {
  try {
    if (!fs.statSync(candidate).isFile()) return false;
    fs.accessSync(candidate, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function whichSync(binaryName: string): string | null {
  if (!binaryName) return null;
  if (binaryName.includes("/") || binaryName.includes("\\")) {
    return isExecutableFile(binaryName) ? binaryName : null;
  }
  const pathEnv = process.env["PATH"] ?? "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, binaryName);
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function buildMinimalSandboxEnv(homeDir = "/tmp"): Record<string, string> {
  return {
    PATH: "/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    HOME: homeDir,
  };
}

const SAFE_SANDBOX_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const DEFAULT_MAX_SUBPROCESS_OUTPUT_BYTES = 2 * 1024 * 1024;

function assertValidSandboxId(sandboxId: string): string {
  if (!SAFE_SANDBOX_ID_RE.test(sandboxId)) {
    throw new PolicyDeniedError(
      `Invalid sandboxId '${sandboxId}': must match /^[A-Za-z0-9_-]{1,128}$/.`,
      { ruleId: "INVALID_SANDBOX_ID" },
    );
  }
  return sandboxId;
}

export class PendingStartJournal {
  public readonly journal_dir: string;
  private readonly inMemory = new Map<string, Record<string, unknown>>();

  public constructor(journalDir: string) {
    this.journal_dir = journalDir;
  }

  private entryPath(sandboxId: string): string {
    const safeId = assertValidSandboxId(sandboxId);
    return path.join(this.journal_dir, `pending_${safeId}.json`);
  }

  public recordPendingSync(sandboxId: string, metadata: Record<string, unknown>): void {
    fs.mkdirSync(this.journal_dir, { recursive: true });
    const payload = { sandbox_id: sandboxId, ...metadata };
    this.inMemory.set(sandboxId, payload);
    const target = this.entryPath(sandboxId);
    const tmp = `${target}.${crypto.randomUUID().slice(0, 8)}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(payload), "utf8");
    fs.renameSync(tmp, target);
  }

  public clearSync(sandboxId: string): void {
    this.inMemory.delete(sandboxId);
    const p = this.entryPath(sandboxId);
    try {
      fs.unlinkSync(p);
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== "ENOENT") {
        throw err;
      }
    }
  }

  public listOrphansSync(): Array<Record<string, unknown>> {
    if (!fs.existsSync(this.journal_dir)) return [];
    const files = fs
      .readdirSync(this.journal_dir)
      .filter((f) => f.startsWith("pending_") && f.endsWith(".json"))
      .sort();
    return files.map(
      (f) => JSON.parse(fs.readFileSync(path.join(this.journal_dir, f), "utf8")) as Record<string, unknown>,
    );
  }

  public async recordPending(sandboxId: string, metadata: Record<string, unknown>): Promise<void> {
    this.recordPendingSync(sandboxId, metadata);
  }

  public async clear(sandboxId: string): Promise<void> {
    this.clearSync(sandboxId);
  }

  public async listOrphans(): Promise<Array<Record<string, unknown>>> {
    return this.listOrphansSync();
  }
}

function runSubprocessWithTimeout(options: {
  cmd: string;
  args: readonly string[];
  cwd?: string;
  env: Record<string, string>;
  timeoutSeconds: number;
  maxOutputBytes?: number;
}): Promise<{ exit_code: number; stdout: string; stderr: string; timed_out: boolean }> {
  const maxBytes = Math.max(1024, options.maxOutputBytes ?? DEFAULT_MAX_SUBPROCESS_OUTPUT_BYTES);
  return new Promise((resolve, reject) => {
    const child = spawn(options.cmd, [...options.args], {
      cwd: options.cwd,
      env: options.env,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let stdoutTruncated = false;
    let stderrTruncated = false;
    let timedOut = false;

    child.stdout.on("data", (chunk: Buffer) => {
      if (stdoutBytes >= maxBytes) {
        stdoutTruncated = true;
        return;
      }
      const remaining = maxBytes - stdoutBytes;
      if (chunk.length > remaining) {
        stdoutChunks.push(chunk.subarray(0, remaining));
        stdoutBytes += remaining;
        stdoutTruncated = true;
      } else {
        stdoutChunks.push(chunk);
        stdoutBytes += chunk.length;
      }
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (stderrBytes >= maxBytes) {
        stderrTruncated = true;
        return;
      }
      const remaining = maxBytes - stderrBytes;
      if (chunk.length > remaining) {
        stderrChunks.push(chunk.subarray(0, remaining));
        stderrBytes += remaining;
        stderrTruncated = true;
      } else {
        stderrChunks.push(chunk);
        stderrBytes += chunk.length;
      }
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (process.platform !== "win32" && child.pid !== undefined) {
          process.kill(-child.pid, "SIGKILL");
        } else {
          child.kill("SIGKILL");
        }
      } catch {
        // process may have exited just before signal
      }
    }, Math.max(1, Math.round(options.timeoutSeconds * 1000)));

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (timedOut) {
        resolve({
          exit_code: 124,
          stdout: "",
          stderr: "Command timed out and process group killed",
          timed_out: true,
        });
      } else {
        let exitCode: number;
        if (code !== null) {
          exitCode = code;
        } else if (signal !== null) {
          const sigNum = os.constants.signals[signal];
          exitCode = typeof sigNum === "number" ? 128 + sigNum : 128;
        } else {
          exitCode = 1;
        }
        const outText =
          Buffer.concat(stdoutChunks).toString("utf8") +
          (stdoutTruncated ? "\n[stdout truncated at output cap]" : "");
        const errText =
          Buffer.concat(stderrChunks).toString("utf8") +
          (stderrTruncated ? "\n[stderr truncated at output cap]" : "");
        resolve({
          exit_code: exitCode,
          stdout: outText,
          stderr: errText,
          timed_out: false,
        });
      }
    });
  });
}

export class NoSandboxBackend implements SandboxRuntimeProtocol {
  private closed = false;
  private steps = 0;

  public get backend_name(): string {
    return "no_sandbox";
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    return { backend: this.backend_name, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("NoSandboxBackend is closed");
    this.steps += 1;
    return { ok: true, step: this.steps, action_type: action["type"] ?? "noop" };
  }

  public async state(): Promise<Record<string, unknown>> {
    return { backend: this.backend_name, closed: this.closed, steps: this.steps };
  }

  public async close(): Promise<void> {
    this.closed = true;
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async execShell(
    _argv: readonly string[],
    _options?: { cwd?: string; timeoutSeconds?: number },
  ): Promise<Record<string, unknown>> {
    throw new PolicyDeniedError(
      "Shell execution is disabled in L0 NoSandboxBackend; mount a real sandbox tier if needed.",
      { ruleId: "NOSANDBOX_SHELL_DENY" },
    );
  }

  public async exportArtifact(_relPath: string): Promise<Buffer> {
    throw new PolicyDeniedError("Artifact export disabled in L0 NoSandboxBackend.", {
      ruleId: "NOSANDBOX_ARTIFACT_DENY",
    });
  }
}

export class LocalOSSandboxBackend implements SandboxRuntimeProtocol {
  private readonly workspaceRoot: string;
  private readonly probeFn: (() => boolean) | null;
  private readonly runner: SandboxExecRunner | null;
  private readonly allowUnsandboxedDev: boolean;
  private closed = false;
  private steps = 0;
  private probed = false;
  public last_wrapped_argv: readonly string[] = [];

  public constructor(options: {
    workspaceRoot: string;
    probeFn?: (() => boolean) | null;
    runner?: SandboxExecRunner | null;
    allowUnsandboxedDev?: boolean;
  }) {
    fs.mkdirSync(path.resolve(options.workspaceRoot), { recursive: true });
    this.workspaceRoot = fs.realpathSync(path.resolve(options.workspaceRoot));
    this.probeFn = options.probeFn ?? null;
    this.runner = options.runner ?? null;
    this.allowUnsandboxedDev = options.allowUnsandboxedDev ?? false;
  }

  public static defaultOsProbe(options: { targetOs?: string | null } = {}): boolean {
    const osName = (options.targetOs ?? process.platform).toLowerCase();
    if (osName === "darwin") {
      return whichSync("sandbox-exec") !== null;
    }
    if (osName === "linux") {
      return whichSync("bwrap") !== null;
    }
    return false;
  }

  public get backend_name(): string {
    return "local_os_sandbox";
  }

  public buildSeatbeltProfile(): string {
    if (/[\0\r\n]/.test(this.workspaceRoot)) {
      throw new PolicyDeniedError(
        "Workspace root contains forbidden control characters for Seatbelt profile.",
        { ruleId: "INVALID_SEATBELT_PATH" },
      );
    }
    const escapedRoot = this.workspaceRoot.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
    return (
      "(version 1)\n" +
      "(deny default)\n" +
      "(allow process*)\n" +
      "(allow file-read*)\n" +
      "(allow sysctl-read)\n" +
      `(allow file-write* (subpath "${escapedRoot}") (subpath "/tmp") (subpath "/private/tmp"))\n` +
      "(deny network*)\n"
    );
  }

  public buildWrappedArgv(
    argv: readonly string[],
    options: { targetOs?: string | null } = {},
  ): string[] {
    const osName = (options.targetOs ?? process.platform).toLowerCase();
    if (osName === "darwin") {
      return ["sandbox-exec", "-p", this.buildSeatbeltProfile(), "--", ...argv];
    }
    if (osName === "linux") {
      return [
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--bind",
        this.workspaceRoot,
        this.workspaceRoot,
        "--",
        ...argv,
      ];
    }
    if (this.allowUnsandboxedDev) {
      return [...argv];
    }
    throw new PolicyDeniedError(
      `Unsupported OS '${osName}' for LocalOSSandboxBackend without explicit allowUnsandboxedDev: true.`,
      { ruleId: "SANDBOX_OS_UNSUPPORTED" },
    );
  }

  public async reset(): Promise<Record<string, unknown>> {
    const probeOk = this.probeFn ? this.probeFn() : LocalOSSandboxBackend.defaultOsProbe();
    if (!probeOk && !this.allowUnsandboxedDev) {
      throw new PolicyDeniedError(
        "Local OS sandbox probe failed; refusing fail-open fallback to unsandboxed host execution.",
        { ruleId: "SANDBOX_PROBE_FAILED" },
      );
    }
    this.probed = true;
    this.closed = false;
    this.steps = 0;
    return { backend: this.backend_name, os: process.platform.toLowerCase(), status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("LocalOSSandboxBackend is closed");
    this.steps += 1;
    const argv = action["argv"];
    if (Array.isArray(argv) && argv.length > 0) {
      return this.execShell(argv.map(String));
    }
    return { ok: true, step: this.steps };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      probed: this.probed,
      closed: this.closed,
      steps: this.steps,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    const timeoutSeconds = options.timeoutSeconds ?? 30.0;
    if (this.closed) throw new Error("LocalOSSandboxBackend is closed");
    if (!this.probed) {
      await this.reset();
    }
    const env = buildMinimalSandboxEnv(this.workspaceRoot);
    const wrapped = this.buildWrappedArgv(argv);
    this.last_wrapped_argv = Object.freeze([...wrapped]);
    if (this.runner) {
      return this.runner(wrapped, env, timeoutSeconds);
    }
    const execArgv =
      this.allowUnsandboxedDev && !LocalOSSandboxBackend.defaultOsProbe()
        ? [...argv]
        : wrapped;
    const res = await runSubprocessWithTimeout({
      cmd: execArgv[0]!,
      args: execArgv.slice(1),
      cwd: this.workspaceRoot,
      env,
      timeoutSeconds,
    });
    return { exit_code: res.exit_code, stdout: res.stdout, stderr: res.stderr };
  }

  public async exportArtifact(relPath: string): Promise<Buffer> {
    const safePath = resolveContainedPath(this.workspaceRoot, relPath);
    return fs.readFileSync(safePath);
  }
}

export const MANDATORY_DOCKER_HARDENING_FLAGS: readonly string[] = Object.freeze([
  "--network",
  "none",
  "--cap-drop",
  "all",
  "--security-opt",
  "no-new-privileges",
  "--pids-limit",
  "64",
  "--tmpfs",
  "/tmp:rw,size=64M",
  "--read-only",
]);

export class DockerCliSandboxRunner {
  public readonly docker_bin: string;
  private readonly whichFn: (name: string) => string | null;

  public constructor(
    options: { dockerBin?: string; whichFn?: ((name: string) => string | null) | null } = {},
  ) {
    this.docker_bin = options.dockerBin ?? "docker";
    this.whichFn = options.whichFn ?? whichSync;
  }

  public isAvailable(): boolean {
    return this.whichFn(this.docker_bin) !== null;
  }

  public async run(
    argv: readonly string[],
    env: Record<string, string>,
    timeoutSeconds: number,
  ): Promise<Record<string, unknown>> {
    const resolved = this.whichFn(this.docker_bin);
    if (resolved === null) {
      throw new PolicyDeniedError(
        `Docker binary '${this.docker_bin}' not found on PATH; refusing fail-open host execution.`,
        { ruleId: "DOCKER_CLI_NOT_FOUND" },
      );
    }
    const cmd =
      argv.length > 0 && argv[0] === "docker" ? [resolved, ...argv.slice(1)] : [...argv];
    let containerName: string | null = null;
    const nameIdx = cmd.indexOf("--name");
    if (nameIdx !== -1 && nameIdx + 1 < cmd.length) {
      containerName = cmd[nameIdx + 1]!;
    }

    const res = await runSubprocessWithTimeout({
      cmd: cmd[0]!,
      args: cmd.slice(1),
      env,
      timeoutSeconds,
    });
    if (res.timed_out) {
      if (containerName !== null) {
        await runSubprocessWithTimeout({
          cmd: resolved,
          args: ["rm", "-f", containerName],
          env,
          timeoutSeconds: 10,
        }).catch(() => undefined);
      }
      return {
        exit_code: 124,
        stdout: "",
        stderr: `Container '${containerName ?? "unknown"}' timed out and was force-removed.`,
        timed_out: true,
      };
    }
    return {
      exit_code: res.exit_code,
      stdout: res.stdout,
      stderr: res.stderr,
      timed_out: false,
    };
  }

  public asRunnerFn(): SandboxExecRunner {
    return (argv, env, timeoutSeconds) => this.run(argv, env, timeoutSeconds);
  }
}

export class HardenedDockerSandboxBackend implements SandboxRuntimeProtocol {
  public readonly sandbox_id: string;
  public readonly image: string;
  public readonly cpus: string;
  public readonly memory: string;
  public readonly workspace_mount: string | null;
  private readonly journal: PendingStartJournal | null;
  private readonly runner: SandboxExecRunner | null;
  private closed = false;
  private steps = 0;
  public last_docker_argv: readonly string[] = [];

  public constructor(options: {
    sandboxId: string;
    image?: string;
    cpus?: string;
    memory?: string;
    workspaceMount?: string | null;
    journal?: PendingStartJournal | null;
    runner?: SandboxExecRunner | null;
    useRealDockerCli?: boolean;
  }) {
    this.sandbox_id = assertValidSandboxId(options.sandboxId);
    this.image = options.image ?? "meowflow-sandbox:0.1.0";
    this.cpus = options.cpus ?? "1.0";
    this.memory = options.memory ?? "512m";
    this.workspace_mount = options.workspaceMount
      ? path.resolve(options.workspaceMount)
      : null;
    this.journal = options.journal ?? null;
    this.runner =
      options.runner ??
      (options.useRealDockerCli ? new DockerCliSandboxRunner().asRunnerFn() : null);
  }

  public get backend_name(): string {
    return "hardened_docker_sandbox";
  }

  public buildDockerRunArgv(innerArgv: readonly string[]): string[] {
    const mountArgs =
      this.workspace_mount !== null
        ? ["-v", `${this.workspace_mount}:/workspace:rw`, "-w", "/workspace"]
        : [];
    return [
      "docker",
      "run",
      "--rm",
      "--name",
      `meowflow_${this.sandbox_id}_${crypto.randomUUID().slice(0, 8)}`,
      ...MANDATORY_DOCKER_HARDENING_FLAGS,
      "--user",
      "10001:10001",
      "--cpus",
      this.cpus,
      "--memory",
      this.memory,
      "--add-host",
      "metadata.google.internal:127.0.0.1",
      ...mountArgs,
      this.image,
      ...innerArgv,
    ];
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    if (this.journal) {
      await this.journal.recordPending(this.sandbox_id, {
        backend: this.backend_name,
        image: this.image,
      });
    }
    return { backend: this.backend_name, sandbox_id: this.sandbox_id, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("HardenedDockerSandboxBackend is closed");
    this.steps += 1;
    const argv = action["argv"];
    if (Array.isArray(argv) && argv.length > 0) {
      return this.execShell(argv.map(String));
    }
    return { ok: true, step: this.steps };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      sandbox_id: this.sandbox_id,
      closed: this.closed,
      steps: this.steps,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.journal) {
      await this.journal.clear(this.sandbox_id);
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("HardenedDockerSandboxBackend is closed");
    const dockerArgv = this.buildDockerRunArgv(argv);
    this.last_docker_argv = Object.freeze([...dockerArgv]);
    const env = buildMinimalSandboxEnv();
    if (this.runner) {
      return this.runner(dockerArgv, env, options.timeoutSeconds ?? 30.0);
    }
    throw new PolicyDeniedError(
      "HardenedDockerSandboxBackend requires an active container runner; refusing simulated exit_code=0.",
      { ruleId: "DOCKER_SANDBOX_RUNNER_UNAVAILABLE" },
    );
  }

  public async exportArtifact(relPath: string): Promise<Buffer> {
    if (!this.workspace_mount) {
      throw new PolicyDeniedError("Cannot export artifact without workspaceMount.", {
        ruleId: "DOCKER_ARTIFACT_MOUNT_MISSING",
      });
    }
    const safePath = resolveContainedPath(this.workspace_mount, relPath);
    return fs.readFileSync(safePath);
  }
}

export class StandbyPrewarmPool {
  public readonly available_ids: string[];
  public readonly leased_ids = new Set<string>();
  private nextFallbackId = 0;

  public constructor(options: { availableIds?: readonly string[] } = {}) {
    this.available_ids = [...(options.availableIds ?? [])];
  }

  public acquire(fallbackPrefix = "vm"): string {
    let vmId: string;
    if (this.available_ids.length > 0) {
      vmId = this.available_ids.shift()!;
    } else {
      do {
        this.nextFallbackId += 1;
        vmId = `${fallbackPrefix}_${this.nextFallbackId}`;
      } while (this.leased_ids.has(vmId));
    }
    this.leased_ids.add(vmId);
    return vmId;
  }

  public destroy(vmId: string): void {
    this.leased_ids.delete(vmId);
  }
}

export type MicroVMProvider = "gvisor" | "firecracker" | "e2b" | "modal" | "k8s_pod";

export class MicroVMSandboxBackend implements SandboxRuntimeProtocol {
  public readonly provider: MicroVMProvider;
  public readonly pool: StandbyPrewarmPool;
  private readonly journal: PendingStartJournal | null;
  private readonly runner: SandboxExecRunner | null;
  public leased_vm_id: string | null = null;
  private closed = false;
  private steps = 0;

  public constructor(
    options: {
      provider?: MicroVMProvider;
      pool?: StandbyPrewarmPool | null;
      journal?: PendingStartJournal | null;
      runner?: SandboxExecRunner | null;
    } = {},
  ) {
    this.provider = options.provider ?? "firecracker";
    this.pool =
      options.pool ?? new StandbyPrewarmPool({ availableIds: ["warm_vm_1", "warm_vm_2"] });
    this.journal = options.journal ?? null;
    this.runner = options.runner ?? null;
  }

  public get backend_name(): string {
    return `microvm_${this.provider}`;
  }

  public buildK8sNetworkPolicy(
    options: { namespace?: string } = {},
  ): Record<string, unknown> {
    return {
      apiVersion: "networking.k8s.io/v1",
      kind: "NetworkPolicy",
      metadata: {
        name: "meowflow-sandbox-zero-egress",
        namespace: options.namespace ?? "meowflow-sandboxes",
      },
      spec: {
        podSelector: { matchLabels: { app: "meowflow-sandbox" } },
        policyTypes: ["Ingress", "Egress"],
        ingress: [],
        egress: [
          {
            to: [{ ipBlock: { cidr: "10.96.0.10/32" } }],
            ports: [{ protocol: "UDP", port: 53 }],
          },
        ],
      },
    };
  }

  public async reset(): Promise<Record<string, unknown>> {
    if (this.leased_vm_id !== null) {
      this.pool.destroy(this.leased_vm_id);
      if (this.journal) {
        await this.journal.clear(this.leased_vm_id);
      }
      this.leased_vm_id = null;
    }
    this.closed = false;
    this.steps = 0;
    this.leased_vm_id = this.pool.acquire(this.provider);
    if (this.journal) {
      await this.journal.recordPending(this.leased_vm_id, {
        backend: this.backend_name,
        provider: this.provider,
      });
    }
    return { backend: this.backend_name, vm_id: this.leased_vm_id, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("MicroVMSandboxBackend is closed");
    this.steps += 1;
    return { ok: true, vm_id: this.leased_vm_id, step: this.steps, action };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      vm_id: this.leased_vm_id,
      closed: this.closed,
      steps: this.steps,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.leased_vm_id !== null) {
      this.pool.destroy(this.leased_vm_id);
      if (this.journal) {
        await this.journal.clear(this.leased_vm_id);
      }
      this.leased_vm_id = null;
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("MicroVMSandboxBackend is closed");
    if (this.leased_vm_id === null) {
      await this.reset();
    }
    const env = buildMinimalSandboxEnv();
    if (this.runner) {
      return this.runner(argv, env, options.timeoutSeconds ?? 30.0);
    }
    throw new PolicyDeniedError(
      `MicroVMSandboxBackend(${this.provider}) requires an active microVM runner; refusing simulated exit_code=0.`,
      { ruleId: "MICROVM_SANDBOX_RUNNER_UNAVAILABLE" },
    );
  }
}

export class InProcessPTCSandbox {
  private readonly bus: CapabilityBus;
  private readonly toolMap = new Map<string, ToolProtocol>();

  public constructor(options: { bus: CapabilityBus; tools: readonly ToolProtocol[] }) {
    this.bus = options.bus;
    for (const t of options.tools) {
      this.toolMap.set(t.spec.name, t);
    }
  }

  public async invokeHostTool(options: {
    ctx: RunContext<unknown>;
    toolName: string;
    arguments: Record<string, unknown>;
    idempotencyKey?: string | null;
  }): Promise<ToolResult> {
    const tool = this.toolMap.get(options.toolName);
    if (!tool) {
      return createToolResult({
        call_id: options.ctx.env.id_gen.nextId("ptc"),
        tool_name: options.toolName,
        envelope: ToolResultEnvelope.failure({
          errorCode: "UNKNOWN_TOOL",
          hint: `Tool '${options.toolName}' is not exposed to PTC.`,
        }),
        is_error: true,
      });
    }
    const req = createToolExecutionRequest({
      call: createToolCall({
        call_id: options.ctx.env.id_gen.nextId("ptc"),
        name: options.toolName,
        arguments: { ...options.arguments },
      }),
      spec: tool.spec,
      idempotency_key: options.idempotencyKey ?? null,
      surface: "ptc",
    });

    const terminal = async (
      runCtx: RunContext<unknown>,
      r: ToolExecutionRequest,
    ): Promise<ToolResult> => {
      const env = await tool.execute({
        arguments: r.call.arguments,
        principal: runCtx.principal,
        idempotencyKey: r.idempotency_key,
      });
      return createToolResult({
        call_id: r.call.call_id,
        tool_name: r.call.name,
        envelope: env,
        is_error: !env.ok,
      });
    };

    return this.bus.executeToolCall(options.ctx, req, terminal);
  }

  public async runBatchProgram(options: {
    ctx: RunContext<unknown>;
    steps: readonly (readonly [string, Record<string, unknown>])[];
    reducer: (results: ToolResult[]) => Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const results: ToolResult[] = [];
    for (const [toolName, args] of options.steps) {
      const res = await this.invokeHostTool({
        ctx: options.ctx,
        toolName,
        arguments: args,
      });
      results.push(res);
    }
    return {
      response_inclusion: "excluded",
      steps_executed: results.length,
      reduced_output: options.reducer(results),
    };
  }
}

export interface CloudSandboxClientLike {
  createSession(options: { provider: string; sandboxId: string }): Promise<{ sessionId: string }>;
  execCommand(options: {
    sessionId: string;
    argv: readonly string[];
    env: Record<string, string>;
    timeoutSeconds: number;
  }): Promise<Record<string, unknown>>;
  exportFile(options: { sessionId: string; relPath: string }): Promise<Buffer>;
  destroySession(sessionId: string): Promise<void>;
}

export class CloudSandboxBackendAdapter implements SandboxRuntimeProtocol {
  public readonly provider: "e2b" | "modal" | "k8s_pod";
  public readonly sandbox_id: string;
  private readonly client: CloudSandboxClientLike | null;
  private readonly journal: PendingStartJournal | null;
  private sessionId: string | null = null;
  private closed = false;
  private steps = 0;

  public constructor(options: {
    provider?: "e2b" | "modal" | "k8s_pod";
    sandboxId?: string;
    client?: CloudSandboxClientLike | null;
    journal?: PendingStartJournal | null;
  } = {}) {
    this.provider = options.provider ?? "e2b";
    this.sandbox_id = assertValidSandboxId(options.sandboxId ?? `cloud_${this.provider}`);
    this.client = options.client ?? null;
    this.journal = options.journal ?? null;
  }

  public get backend_name(): string {
    return `cloud_sandbox_${this.provider}`;
  }

  private requireClient(): CloudSandboxClientLike {
    if (!this.client) {
      throw new PolicyDeniedError(
        `CloudSandboxBackendAdapter(${this.provider}) requires a configured client SDK/endpoint; failing closed.`,
        { ruleId: "CLOUD_SANDBOX_CLIENT_UNAVAILABLE" },
      );
    }
    return this.client;
  }

  public async reset(): Promise<Record<string, unknown>> {
    const cli = this.requireClient();
    if (this.sessionId !== null) {
      await cli.destroySession(this.sessionId).catch(() => undefined);
      this.sessionId = null;
    }
    this.closed = false;
    this.steps = 0;
    if (this.journal) {
      await this.journal.recordPending(this.sandbox_id, {
        backend: this.backend_name,
        provider: this.provider,
      });
    }
    const created = await cli.createSession({
      provider: this.provider,
      sandboxId: this.sandbox_id,
    });
    this.sessionId = created.sessionId;
    return {
      backend: this.backend_name,
      session_id: this.sessionId,
      status: "ready",
    };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error(`${this.backend_name} is closed`);
    this.steps += 1;
    const argv = action["argv"];
    if (Array.isArray(argv) && argv.length > 0) {
      return this.execShell(argv.map(String));
    }
    return { ok: true, step: this.steps, session_id: this.sessionId };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      session_id: this.sessionId,
      closed: this.closed,
      steps: this.steps,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    const sid = this.sessionId;
    this.sessionId = null;
    if (sid !== null && this.client !== null) {
      await this.client.destroySession(sid).catch(() => undefined);
    }
    if (this.journal) {
      await this.journal.clear(this.sandbox_id);
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error(`${this.backend_name} is closed`);
    const cli = this.requireClient();
    if (this.sessionId === null) {
      await this.reset();
    }
    return cli.execCommand({
      sessionId: this.sessionId!,
      argv,
      env: buildMinimalSandboxEnv(),
      timeoutSeconds: options.timeoutSeconds ?? 30.0,
    });
  }

  public async exportArtifact(relPath: string): Promise<Buffer> {
    if (this.closed) throw new Error(`${this.backend_name} is closed`);
    const cli = this.requireClient();
    if (this.sessionId === null) {
      throw new PolicyDeniedError("Cloud sandbox session not started.", {
        ruleId: "CLOUD_SANDBOX_NOT_STARTED",
      });
    }
    return cli.exportFile({ sessionId: this.sessionId, relPath });
  }
}

export function buildSandboxFromEnv(options: {
  workspaceRoot: string;
  sandboxId?: string;
  mode?: string | null;
  dockerImage?: string | null;
}): NoSandboxBackend | LocalOSSandboxBackend | HardenedDockerSandboxBackend {
  const resolved = (options.mode || process.env["MEOWFLOW_SANDBOX_MODE"] || "none")
    .trim()
    .toLowerCase();
  if (resolved === "docker") {
    const img =
      (
        options.dockerImage ||
        process.env["MEOWFLOW_SANDBOX_IMAGE"] ||
        "meowflow-sandbox:0.1.0"
      ).trim() || "meowflow-sandbox:0.1.0";
    return new HardenedDockerSandboxBackend({
      sandboxId: options.sandboxId ?? "default",
      image: img,
      workspaceMount: options.workspaceRoot,
      useRealDockerCli: true,
    });
  }
  if (
    resolved === "local_os" ||
    resolved === "os" ||
    resolved === "seatbelt" ||
    resolved === "bwrap"
  ) {
    return new LocalOSSandboxBackend({ workspaceRoot: options.workspaceRoot });
  }
  return new NoSandboxBackend();
}
