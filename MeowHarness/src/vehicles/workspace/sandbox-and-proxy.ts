/**
 * Vehicle 1B: 5-Tier Zero-Secret Sandboxes, Bus-Gated PTC, DNS-Pinning SSRF, Egress Proxy & Archive Guard.
 */

import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import vm from "node:vm";
import zlib from "node:zlib";

import {
  type ParsedTarEntry,
  SandboxSecurityError,
  isForbiddenIp,
  parseTarEntriesSafe,
  resolveWithExistingRealpath,
} from "@meowai/core";

import { PolicyDeniedError } from "../../domain/errors.js";
import {
  type Principal,
  type ToolCall,
  type ToolResult,
  createToolCall,
} from "../../domain/models.js";
import type {
  ExecutionSurface,
  SandboxRuntimeProtocol,
  ToolProtocol,
} from "../../domain/protocols.js";
import { assertPathContained, assertSafeStorageId } from "./fs-and-repomap.js";

const execFileAsync = promisify(execFile);

export type SandboxExecRunner = (
  argv: readonly string[],
  env: Record<string, string>,
  timeoutSeconds: number,
) => Promise<Record<string, unknown>>;

export type GovernanceExecFn = (
  call: ToolCall,
  tool: ToolProtocol,
  principal: Principal,
  surface: ExecutionSurface,
  idempotencyKey: string | null,
) => Promise<ToolResult>;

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

/**
 * Zero-secret 4-variable env preventing host API keys/tokens from entering compute sandboxes.
 */
export function buildMinimalSandboxEnv(homeDir = "/tmp"): Record<string, string> {
  return {
    PATH: "/usr/local/bin:/usr/bin:/bin",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    HOME: homeDir,
  };
}

function defaultWhich(bin: string): string | null {
  if (path.isAbsolute(bin) || bin.includes(path.sep)) {
    try {
      fs.accessSync(bin, fs.constants.X_OK);
      return bin;
    } catch {
      return null;
    }
  }
  const envPath = process.env["PATH"] ?? "";
  for (const dir of envPath.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, bin);
    try {
      const st = fs.statSync(candidate);
      if (st.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch {
      // continue
    }
  }
  return null;
}

const DEFAULT_MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024;

function execSubprocessWithTimeout(
  argv: readonly string[],
  options: {
    cwd?: string;
    env: Record<string, string>;
    timeoutSeconds: number;
    maxOutputBytes?: number;
  },
): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve, reject) => {
    const cmd = argv[0];
    if (!cmd) {
      resolve({ exitCode: 1, stdout: "", stderr: "Empty command", timedOut: false });
      return;
    }
    const maxBytes = Math.max(1024, options.maxOutputBytes ?? DEFAULT_MAX_SUBPROCESS_OUTPUT_BYTES);
    const child = spawn(cmd, argv.slice(1), {
      cwd: options.cwd,
      env: options.env,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let outBytes = 0;
    let errBytes = 0;
    let timedOut = false;
    let settled = false;

    child.stdout.on("data", (chunk: Buffer) => {
      if (outBytes >= maxBytes) return;
      const rem = maxBytes - outBytes;
      const slice = chunk.length <= rem ? chunk : chunk.subarray(0, rem);
      outChunks.push(slice);
      outBytes += slice.length;
    });
    child.stderr.on("data", (chunk: Buffer) => {
      if (errBytes >= maxBytes) return;
      const rem = maxBytes - errBytes;
      const slice = chunk.length <= rem ? chunk : chunk.subarray(0, rem);
      errChunks.push(slice);
      errBytes += slice.length;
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
        // ignore if already exited
      }
    }, Math.max(10, Math.round(options.timeoutSeconds * 1000)));

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const sigNum =
        signal && Object.hasOwn(os.constants.signals, signal)
          ? os.constants.signals[signal as keyof typeof os.constants.signals]
          : null;
      const exitCode = timedOut
        ? 124
        : code !== null
          ? code
          : sigNum !== null
            ? 128 + sigNum
            : 137;
      resolve({
        exitCode,
        stdout: timedOut ? "" : Buffer.concat(outChunks).toString("utf8"),
        stderr: timedOut
          ? "Timed out and process group killed"
          : Buffer.concat(errChunks).toString("utf8"),
        timedOut,
      });
    });
  });
}

/**
 * Crash-safe orphan sandbox ledger cleared ONLY after verified container/VM destruction.
 */
export class PendingStartJournal {
  public readonly journal_dir: string;

  public constructor(journalDir: string) {
    this.journal_dir = path.resolve(journalDir);
  }

  private entryPath(sandboxId: string): string {
    const safeId = assertSafeStorageId(sandboxId, "sandbox_id");
    return assertPathContained(this.journal_dir, path.join(this.journal_dir, `pending_${safeId}.json`));
  }

  public recordSync(sandboxId: string, meta: Record<string, unknown>): void {
    fs.mkdirSync(this.journal_dir, { recursive: true });
    fs.writeFileSync(
      this.entryPath(sandboxId),
      JSON.stringify({ sandbox_id: sandboxId, ...meta }),
      "utf8",
    );
  }

  public clearSync(sandboxId: string): void {
    const p = this.entryPath(sandboxId);
    if (fs.existsSync(p)) {
      fs.unlinkSync(p);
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

  public async record(sandboxId: string, meta: Record<string, unknown>): Promise<void> {
    this.recordSync(sandboxId, meta);
  }

  public async clear(sandboxId: string): Promise<void> {
    this.clearSync(sandboxId);
  }

  public async listOrphans(): Promise<Array<Record<string, unknown>>> {
    return this.listOrphansSync();
  }
}

/**
 * L0: Pure virtual zero-overhead backend blocking Shell.
 */
export class NoSandboxBackend implements SandboxRuntimeProtocol {
  public readonly backend_name = "no_sandbox";
  private closed = false;
  private steps = 0;

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    return { backend: this.backend_name, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("NoSandboxBackend closed");
    this.steps += 1;
    return { ok: true, step: this.steps, action };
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
    throw new PolicyDeniedError("Shell disabled in L0 NoSandboxBackend.", {
      ruleId: "NOSANDBOX_SHELL_DENY",
    });
  }
}

/**
 * L1: Native OS sandbox (Seatbelt / Bubblewrap+Landlock) with Fail-Closed startup probe.
 */
export class LocalOSSandboxBackend implements SandboxRuntimeProtocol {
  public readonly backend_name = "local_os_sandbox";
  private readonly rootDir: string;
  private readonly probeFn: (() => boolean) | null;
  private readonly runner: SandboxExecRunner | null;
  private readonly allowUnsandboxedDev: boolean;
  private closed = false;
  private probed = false;
  private steps = 0;
  public last_wrapped_argv: readonly string[] = [];

  public constructor(options: {
    workspaceRoot: string;
    probeFn?: (() => boolean) | null;
    runner?: SandboxExecRunner | null;
    allowUnsandboxedDev?: boolean;
  }) {
    this.rootDir = resolveWithExistingRealpath(options.workspaceRoot);
    this.probeFn = options.probeFn ?? null;
    this.runner = options.runner ?? null;
    this.allowUnsandboxedDev = options.allowUnsandboxedDev ?? false;
  }

  public static defaultOsProbe(options: { targetOs?: string | null } = {}): boolean {
    const osName = (options.targetOs ?? os.platform()).toLowerCase();
    if (osName === "darwin") return defaultWhich("sandbox-exec") !== null;
    if (osName === "linux") return defaultWhich("bwrap") !== null;
    return false;
  }

  public buildSeatbeltProfile(): string {
    const normalizedRoot = resolveWithExistingRealpath(this.rootDir)
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"');
    return (
      "(version 1)\n(deny default)\n(allow process*)\n(allow file-read*)\n(allow sysctl-read)\n" +
      `(allow file-write* (subpath "${normalizedRoot}") (subpath "/tmp") (subpath "/private/tmp"))\n` +
      "(deny network*)\n"
    );
  }

  public buildWrappedArgv(
    argv: readonly string[],
    options: { targetOs?: string | null; cwd?: string | null } = {},
  ): string[] {
    const osName = (options.targetOs ?? os.platform()).toLowerCase();
    if (osName === "darwin") {
      return ["sandbox-exec", "-p", this.buildSeatbeltProfile(), "--", ...argv];
    }
    if (osName === "linux") {
      const resolvedCwd = options.cwd ? assertPathContained(this.rootDir, options.cwd) : this.rootDir;
      return [
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/bin",
        "/bin",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--bind",
        this.rootDir,
        this.rootDir,
        "--chdir",
        resolvedCwd,
        "--",
        ...argv,
      ];
    }
    if (this.allowUnsandboxedDev) {
      return [...argv];
    }
    throw new PolicyDeniedError(
      `Unsupported OS '${osName}' for LocalOSSandboxBackend without explicit allowUnsandboxedDev=true.`,
      { ruleId: "SANDBOX_OS_UNSUPPORTED" },
    );
  }

  public async reset(): Promise<Record<string, unknown>> {
    const probeOk = this.probeFn ? this.probeFn() : LocalOSSandboxBackend.defaultOsProbe();
    if (!probeOk && !this.allowUnsandboxedDev) {
      throw new PolicyDeniedError(
        "Local OS sandbox probe failed; refusing fail-open unsandboxed fallback.",
        { ruleId: "SANDBOX_PROBE_FAILED" },
      );
    }
    this.probed = true;
    this.closed = false;
    this.steps = 0;
    return { backend: this.backend_name, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("LocalOSSandboxBackend closed");
    this.steps += 1;
    return { ok: true, step: this.steps, action };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      closed: this.closed,
      probed: this.probed,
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
    if (this.closed) throw new Error("LocalOSSandboxBackend closed");
    if (!this.probed) {
      await this.reset();
    }
    const timeoutSeconds = options.timeoutSeconds ?? 30.0;
    const effectiveCwd = options.cwd
      ? assertPathContained(this.rootDir, options.cwd)
      : this.rootDir;
    const env = buildMinimalSandboxEnv(this.rootDir);
    const wrapped = this.buildWrappedArgv(argv, { cwd: effectiveCwd });
    this.last_wrapped_argv = wrapped;
    if (this.runner !== null) {
      return await this.runner(wrapped, env, timeoutSeconds);
    }
    const execArgv =
      this.allowUnsandboxedDev && !LocalOSSandboxBackend.defaultOsProbe() ? [...argv] : wrapped;
    const res = await execSubprocessWithTimeout(execArgv, {
      cwd: effectiveCwd,
      env,
      timeoutSeconds,
    });
    return {
      exit_code: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  }

  public async exportArtifact(
    relPath: string,
    options: { maxBytes?: number } = {},
  ): Promise<Uint8Array> {
    const resolved = assertPathContained(this.rootDir, relPath);
    const maxBytes = Math.max(1024, options.maxBytes ?? 5 * 1024 * 1024);
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new PolicyDeniedError(`Artifact '${relPath}' must be a regular non-symlink file.`, {
        ruleId: "ARTIFACT_INVALID_FILE",
      });
    }
    if (st.size > maxBytes) {
      throw new PolicyDeniedError(`Artifact '${relPath}' exceeds ${maxBytes} bytes.`, {
        ruleId: "ARTIFACT_TOO_LARGE",
      });
    }
    return new Uint8Array(fs.readFileSync(resolved));
  }
}

/**
 * Wave 4 P6: Real `docker run` subprocess runner with fail-closed binary probe & timeout cleanup.
 */
export class DockerCliSandboxRunner {
  public readonly docker_bin: string;
  private readonly whichFn: (bin: string) => string | null;
  private readonly hostEnv: NodeJS.ProcessEnv;
  private readonly activeContainers = new Set<string>();

  public constructor(
    options: {
      dockerBin?: string;
      whichFn?: ((bin: string) => string | null) | null;
      hostEnv?: NodeJS.ProcessEnv | null;
    } = {},
  ) {
    this.docker_bin = options.dockerBin ?? "docker";
    this.whichFn = options.whichFn ?? defaultWhich;
    this.hostEnv = options.hostEnv ?? process.env;
  }

  public buildHostDockerCliEnv(baseEnv: Record<string, string>): Record<string, string> {
    const merged: Record<string, string> = { ...baseEnv };
    for (const key of ["DOCKER_HOST", "DOCKER_CONTEXT", "XDG_RUNTIME_DIR"] as const) {
      const val = this.hostEnv[key];
      if (!merged[key] && val !== undefined && val !== "") {
        merged[key] = val;
      }
    }
    const hostHome = this.hostEnv["HOME"];
    if ((!merged["HOME"] || merged["HOME"] === "/tmp") && hostHome !== undefined && hostHome !== "") {
      merged["HOME"] = hostHome;
    }
    return merged;
  }

  public isAvailable(): boolean {
    return this.whichFn(this.docker_bin) !== null;
  }

  public async forceRemoveContainer(containerName: string): Promise<void> {
    const resolved = this.whichFn(this.docker_bin);
    this.activeContainers.delete(containerName);
    if (resolved === null || !containerName) return;
    try {
      await execFileAsync(resolved, ["rm", "-f", containerName], {
        timeout: 5000,
        env: this.buildHostDockerCliEnv(buildMinimalSandboxEnv()),
      });
    } catch {
      // ignore cleanup failure if container already removed
    }
  }

  public async close(): Promise<void> {
    const remaining = [...this.activeContainers];
    this.activeContainers.clear();
    for (const name of remaining) {
      await this.forceRemoveContainer(name);
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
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
    if (
      argv.length === 0 ||
      (argv[0] !== "docker" && argv[0] !== this.docker_bin && argv[0] !== resolved)
    ) {
      throw new PolicyDeniedError(
        `DockerCliSandboxRunner refuses non-docker executable '${argv[0] ?? ""}'.`,
        { ruleId: "DOCKER_CLI_INVALID_ARGV" },
      );
    }
    const cmd = [resolved, ...argv.slice(1)];
    let containerName: string | null = null;
    const nameIdx = cmd.indexOf("--name");
    if (nameIdx !== -1 && nameIdx + 1 < cmd.length) {
      containerName = cmd[nameIdx + 1]!;
      this.activeContainers.add(containerName);
    }

    const hostCliEnv = this.buildHostDockerCliEnv(env);
    try {
      const res = await execSubprocessWithTimeout(cmd, { env: hostCliEnv, timeoutSeconds });
      if (res.timedOut) {
        if (containerName !== null) {
          await this.forceRemoveContainer(containerName);
        }
        return {
          exit_code: 124,
          stdout: "",
          stderr: `Container '${containerName ?? "unknown"}' timed out and was force-removed.`,
          timed_out: true,
        };
      }
      if (containerName !== null) {
        this.activeContainers.delete(containerName);
      }
      return {
        exit_code: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        timed_out: false,
      };
    } catch (err) {
      if (containerName !== null) {
        await this.forceRemoveContainer(containerName);
      }
      throw err;
    }
  }

  public asRunner(): SandboxExecRunner {
    return (argv, env, timeoutSeconds) => this.run(argv, env, timeoutSeconds);
  }
}

/**
 * L2: Docker sandbox with 6 mandatory hardening flags, UID 10001, cgroup v2 & orphan journal.
 */
export class HardenedDockerSandboxBackend implements SandboxRuntimeProtocol {
  public readonly backend_name = "hardened_docker_sandbox";
  public readonly sandbox_id: string;
  public readonly image: string;
  public readonly workspace_mount: string | null;
  private readonly journal: PendingStartJournal | null;
  private readonly runner: SandboxExecRunner | null;
  private readonly dockerCliRunner: DockerCliSandboxRunner | null;
  private closed = false;
  private steps = 0;

  public constructor(options: {
    sandboxId: string;
    image?: string;
    workspaceMount?: string | null;
    journal?: PendingStartJournal | null;
    runner?: SandboxExecRunner | null;
    dockerCliRunner?: DockerCliSandboxRunner | null;
    useRealDockerCli?: boolean;
  }) {
    this.sandbox_id = assertSafeStorageId(options.sandboxId, "sandbox_id");
    this.image = options.image ?? "meowharness-sandbox:0.1.0";
    this.workspace_mount = options.workspaceMount
      ? resolveWithExistingRealpath(options.workspaceMount)
      : null;
    this.journal = options.journal ?? null;
    this.dockerCliRunner =
      options.dockerCliRunner ??
      (options.useRealDockerCli && !options.runner ? new DockerCliSandboxRunner() : null);
    this.runner =
      options.runner ?? (this.dockerCliRunner ? this.dockerCliRunner.asRunner() : null);
  }

  public buildDockerArgv(innerArgv: readonly string[]): string[] {
    const mountArgs =
      this.workspace_mount !== null
        ? ["-v", `${this.workspace_mount}:/workspace:rw`, "-w", "/workspace"]
        : [];
    const execSuffix = crypto.randomBytes(6).toString("hex");
    return [
      "docker",
      "run",
      "--rm",
      "--name",
      `mh_${this.sandbox_id}_${execSuffix}`,
      ...MANDATORY_DOCKER_HARDENING_FLAGS,
      "--user",
      "10001:10001",
      "--cpus",
      "1.0",
      "--memory",
      "512m",
      ...mountArgs,
      this.image,
      ...innerArgv,
    ];
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    if (this.journal !== null) {
      await this.journal.record(this.sandbox_id, { backend: this.backend_name });
    }
    return { backend: this.backend_name, sandbox_id: this.sandbox_id, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("HardenedDockerSandboxBackend closed");
    this.steps += 1;
    return { ok: true, step: this.steps, action };
  }

  public async state(): Promise<Record<string, unknown>> {
    return { backend: this.backend_name, closed: this.closed, steps: this.steps };
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.dockerCliRunner !== null) {
      await this.dockerCliRunner.close();
    }
    if (this.journal !== null) {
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
    if (this.closed) throw new Error("HardenedDockerSandboxBackend closed");
    const dockerArgv = this.buildDockerArgv(argv);
    const env = buildMinimalSandboxEnv();
    if (this.runner !== null) {
      return await this.runner(dockerArgv, env, options.timeoutSeconds ?? 30.0);
    }
    throw new PolicyDeniedError(
      "HardenedDockerSandboxBackend requires an active container runner; refusing simulated exit_code=0.",
      { ruleId: "DOCKER_SANDBOX_RUNNER_UNAVAILABLE" },
    );
  }
}

export class StandbyPrewarmPool {
  public readonly available_ids: string[];
  public readonly leased_ids = new Set<string>();

  public constructor(availableIds: readonly string[] = ["warm_vm_1", "warm_vm_2"]) {
    this.available_ids = [...availableIds];
  }

  public acquire(prefix = "vm"): string {
    const vmId =
      this.available_ids.length > 0
        ? this.available_ids.shift()!
        : `${prefix}_${this.leased_ids.size + 1}`;
    this.leased_ids.add(vmId);
    return vmId;
  }

  public destroy(vmId: string): void {
    this.leased_ids.delete(vmId);
  }
}

export type MicroVMProvider = "gvisor" | "firecracker" | "e2b" | "modal" | "k8s_pod";

/**
 * L3: Multi-tenant gVisor / Firecracker / E2B / Modal / K8s Pod-per-Session + Standby Pool.
 */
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
    this.pool = options.pool ?? new StandbyPrewarmPool();
    this.journal = options.journal ?? null;
    this.runner = options.runner ?? null;
  }

  public get backend_name(): string {
    return `microvm_${this.provider}`;
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    this.leased_vm_id = this.pool.acquire(this.provider);
    if (this.journal !== null) {
      await this.journal.record(this.leased_vm_id, { backend: this.backend_name });
    }
    return { backend: this.backend_name, vm_id: this.leased_vm_id, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("MicroVMSandboxBackend closed");
    this.steps += 1;
    return { ok: true, step: this.steps, vm_id: this.leased_vm_id, action };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      closed: this.closed,
      vm_id: this.leased_vm_id,
      steps: this.steps,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
    if (this.leased_vm_id !== null) {
      this.pool.destroy(this.leased_vm_id);
      if (this.journal !== null) {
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
    if (this.closed) throw new Error("MicroVMSandboxBackend closed");
    if (this.leased_vm_id === null) {
      await this.reset();
    }
    const env = buildMinimalSandboxEnv();
    if (this.runner !== null) {
      return await this.runner(argv, env, options.timeoutSeconds ?? 30.0);
    }
    throw new PolicyDeniedError(
      `MicroVMSandboxBackend(${this.provider}) requires an active microVM runner; refusing simulated exit_code=0.`,
      { ruleId: "MICROVM_SANDBOX_RUNNER_UNAVAILABLE" },
    );
  }
}

/**
 * L4: CodeAct / Programmatic Tool Calling enforcing 100% re-entry through unified Governance Gate.
 */
export class InProcessPTCSandbox {
  private readonly tools = new Map<string, ToolProtocol>();
  private readonly governedExecutor: GovernanceExecFn;

  public constructor(options: {
    tools: readonly ToolProtocol[];
    governedExecutor: GovernanceExecFn;
  }) {
    for (const t of options.tools) {
      this.tools.set(t.spec.name, t);
    }
    this.governedExecutor = options.governedExecutor;
  }

  public async runBatch(options: {
    principal: Principal;
    steps: ReadonlyArray<readonly [string, Record<string, unknown>]>;
    reducer: (results: ToolResult[]) => Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    const results: ToolResult[] = [];
    for (let i = 0; i < options.steps.length; i += 1) {
      const [toolName, args] = options.steps[i]!;
      const tool = this.tools.get(toolName);
      if (!tool) {
        throw new Error(`Unknown PTC tool '${toolName}'`);
      }
      const call = createToolCall({
        call_id: `ptc_${i + 1}`,
        name: toolName,
        arguments: { ...args },
      });
      const res = await this.governedExecutor(call, tool, options.principal, "ptc", null);
      results.push(res);
    }
    return {
      response_inclusion: "excluded",
      steps_executed: results.length,
      reduced_output: options.reducer(results),
    };
  }
}

export type CloudSandboxProviderName = "e2b" | "modal" | "daytona";

/**
 * L3 Cloud Sandbox Adapter (E2B / Modal / Daytona) supporting SandboxRuntimeProtocol + exportArtifact
 * + crash-safe PendingStartJournal. Fails closed when neither remote API endpoint nor test runner is configured.
 */
export class CloudSandboxAdapter implements SandboxRuntimeProtocol {
  public readonly provider: CloudSandboxProviderName;
  public readonly sandbox_id: string;
  public readonly endpoint: string | null;
  private readonly apiKey: string | null;
  private readonly journal: PendingStartJournal | null;
  private readonly runner: SandboxExecRunner | null;
  private readonly artifactFetcher:
    | ((filePath: string, maxBytes: number) => Promise<Uint8Array>)
    | null;
  private closed = false;
  private steps = 0;

  public constructor(options: {
    provider?: CloudSandboxProviderName;
    sandboxId?: string;
    endpoint?: string | null;
    apiKey?: string | null;
    journal?: PendingStartJournal | null;
    runner?: SandboxExecRunner | null;
    artifactFetcher?: ((filePath: string, maxBytes: number) => Promise<Uint8Array>) | null;
  } = {}) {
    this.provider = options.provider ?? "e2b";
    this.sandbox_id = assertSafeStorageId(
      options.sandboxId ?? `${this.provider}_${crypto.randomBytes(4).toString("hex")}`,
      "sandbox_id",
    );
    this.endpoint = options.endpoint ?? null;
    this.apiKey = options.apiKey ?? null;
    this.journal = options.journal ?? null;
    this.runner = options.runner ?? null;
    this.artifactFetcher = options.artifactFetcher ?? null;
  }

  public get backend_name(): string {
    return `cloud_${this.provider}`;
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    this.steps = 0;
    if (this.journal !== null) {
      await this.journal.record(this.sandbox_id, { backend: this.backend_name });
    }
    return { backend: this.backend_name, sandbox_id: this.sandbox_id, status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("CloudSandboxAdapter closed");
    this.steps += 1;
    return { ok: true, step: this.steps, sandbox_id: this.sandbox_id, action };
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
    if (this.journal !== null) {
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
    if (this.closed) throw new Error("CloudSandboxAdapter closed");
    const env = buildMinimalSandboxEnv();
    const timeoutSeconds = options.timeoutSeconds ?? 30.0;
    if (this.runner !== null) {
      return await this.runner(argv, env, timeoutSeconds);
    }
    if (this.endpoint && this.apiKey) {
      const resp = await fetch(`${this.endpoint.replace(/\/+$/, "")}/v1/sandboxes/${this.sandbox_id}/exec`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.apiKey}`,
        },
        body: JSON.stringify({ argv: [...argv], cwd: options.cwd ?? "/workspace", timeout_seconds: timeoutSeconds }),
        redirect: "manual",
        signal: AbortSignal.timeout(Math.max(500, Math.round(timeoutSeconds * 1000))),
      });
      if (!resp.ok) {
        throw new PolicyDeniedError(
          `CloudSandboxAdapter(${this.provider}) HTTP ${resp.status}`,
          { ruleId: "CLOUD_SANDBOX_HTTP_ERROR" },
        );
      }
      return (await resp.json()) as Record<string, unknown>;
    }
    throw new PolicyDeniedError(
      `CloudSandboxAdapter(${this.provider}) requires configured endpoint+apiKey or runner; refusing simulated execution.`,
      { ruleId: "CLOUD_SANDBOX_UNCONFIGURED" },
    );
  }

  public async exportArtifact(
    filePath: string,
    options: { maxBytes?: number } = {},
  ): Promise<Uint8Array> {
    const maxBytes = Math.max(1024, options.maxBytes ?? 5 * 1024 * 1024);
    if (this.artifactFetcher !== null) {
      const bytes = await this.artifactFetcher(filePath, maxBytes);
      if (bytes.byteLength > maxBytes) {
        throw new PolicyDeniedError(`Artifact '${filePath}' exceeds ${maxBytes} bytes.`, {
          ruleId: "ARTIFACT_TOO_LARGE",
        });
      }
      return bytes;
    }
    throw new PolicyDeniedError(
      `CloudSandboxAdapter(${this.provider}) artifact export unavailable without active remote backend.`,
      { ruleId: "CLOUD_SANDBOX_ARTIFACT_UNAVAILABLE" },
    );
  }
}

const FORBIDDEN_CODEACT_TOKENS_RE =
  /\b(?:process|require|import|eval|Function|globalThis|global|Buffer|child_process|fs|constructor|__proto__|prototype)\b/;

/**
 * In-process SDK-ONLY Restricted CodeAct Runner (NEVER exposed via HTTP or MCP).
 * Executes short JavaScript expressions/async blocks inside a stripped `node:vm` context
 * where every tool invocation routes 100% through the unified `GovernanceExecFn` spine.
 */
export class RestrictedCodeActRunner {
  private readonly tools = new Map<string, ToolProtocol>();
  private readonly governedExecutor: GovernanceExecFn;
  private readonly timeoutMs: number;
  private readonly maxCalls: number;

  public constructor(options: {
    tools: readonly ToolProtocol[];
    governedExecutor: GovernanceExecFn;
    timeoutMs?: number;
    maxCalls?: number;
  }) {
    for (const t of options.tools) {
      this.tools.set(t.spec.name, t);
    }
    this.governedExecutor = options.governedExecutor;
    this.timeoutMs = Math.max(50, Math.min(options.timeoutMs ?? 2_000, 10_000));
    this.maxCalls = Math.max(1, Math.min(options.maxCalls ?? 16, 64));
  }

  public async execute(options: {
    code: string;
    principal: Principal;
    inputs?: Record<string, unknown>;
  }): Promise<{ ok: boolean; result: unknown; tool_calls_executed: number }> {
    if (FORBIDDEN_CODEACT_TOKENS_RE.test(options.code)) {
      throw new PolicyDeniedError(
        "RestrictedCodeActRunner blocked forbidden host/reflection identifier.",
        { ruleId: "CODEACT_FORBIDDEN_TOKEN" },
      );
    }
    let callCount = 0;
    const callTool = async (
      toolName: string,
      args: Record<string, unknown> = {},
    ): Promise<Record<string, unknown>> => {
      callCount += 1;
      if (callCount > this.maxCalls) {
        throw new PolicyDeniedError(`CodeAct tool call limit (${this.maxCalls}) exceeded.`, {
          ruleId: "CODEACT_CALL_LIMIT",
        });
      }
      const tool = this.tools.get(toolName);
      if (!tool) {
        throw new PolicyDeniedError(`Unknown CodeAct tool '${toolName}'.`, {
          ruleId: "CODEACT_UNKNOWN_TOOL",
        });
      }
      const res = await this.governedExecutor(
        createToolCall({ call_id: `codeact_${callCount}`, name: toolName, arguments: { ...args } }),
        tool,
        options.principal,
        "ptc",
        null,
      );
      return res.envelope.toJSON();
    };

    const sandboxObj = Object.create(null) as Record<string, unknown>;
    sandboxObj["callTool"] = callTool;
    sandboxObj["inputs"] = Object.freeze(structuredClone(options.inputs ?? {}));
    sandboxObj["JSON"] = JSON;
    sandboxObj["Math"] = Math;
    sandboxObj["Object"] = Object;
    sandboxObj["Array"] = Array;
    sandboxObj["Number"] = Number;
    sandboxObj["String"] = String;
    sandboxObj["Boolean"] = Boolean;
    const ctx = vm.createContext(sandboxObj, {
      codeGeneration: { strings: false, wasm: false },
    });
    const script = new vm.Script(`(async () => {\n${options.code}\n})()`);
    const executionPromise = script.runInContext(ctx, { timeout: this.timeoutMs }) as Promise<unknown>;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const value = await Promise.race([
        executionPromise,
        new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            reject(
              new PolicyDeniedError(`CodeAct timed out after ${this.timeoutMs}ms.`, {
                ruleId: "CODEACT_TIMEOUT",
              }),
            );
          }, this.timeoutMs);
        }),
      ]);
      return { ok: true, result: value, tool_calls_executed: callCount };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}

export function isIpBlocked(ipText: string): boolean {
  const [bad, reason] = isForbiddenIp(ipText);
  if (bad && reason.startsWith("UNPARSEABLE_IP:")) {
    throw new Error(`Not an IP literal: ${ipText}`);
  }
  return bad;
}

export type ResolverFn = (host: string, port: number) => string[];
export type AsyncResolverFn = (host: string, port: number) => Promise<string[]> | string[];

export class DnsPinningSsrfGuard {
  public readonly allowed_domains: ReadonlySet<string> | null;
  private readonly resolver: ResolverFn | null;
  private readonly asyncResolver: AsyncResolverFn | null;

  public constructor(
    options: {
      allowedDomains?: Iterable<string> | null;
      resolver?: ResolverFn | null;
      asyncResolver?: AsyncResolverFn | null;
    } = {},
  ) {
    this.allowed_domains = options.allowedDomains
      ? new Set(Array.from(options.allowedDomains, (d) => d.toLowerCase()))
      : null;
    this.resolver = options.resolver ?? null;
    this.asyncResolver = options.asyncResolver ?? null;
  }

  private preValidateUrl(url: string): { host: string; port: number; literalIp: string | null } {
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new PolicyDeniedError("Only http/https allowed.", { ruleId: "SSRF_SCHEME_DENY" });
    }
    const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      throw new PolicyDeniedError("Only http/https allowed.", { ruleId: "SSRF_SCHEME_DENY" });
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) {
      throw new PolicyDeniedError("Missing hostname.", { ruleId: "SSRF_NO_HOST" });
    }
    if (this.allowed_domains !== null && !this.allowed_domains.has(host)) {
      throw new PolicyDeniedError(`Host '${host}' outside egress allowlist.`, {
        ruleId: "EGRESS_DENY",
      });
    }
    const port = parsed.port ? Number(parsed.port) : scheme === "https" ? 443 : 80;
    try {
      if (isIpBlocked(host)) {
        throw new PolicyDeniedError(`Blocked IP '${host}'.`, { ruleId: "SSRF_BLOCKED_IP" });
      }
      return { host, port, literalIp: host };
    } catch (err) {
      if (err instanceof PolicyDeniedError) throw err;
    }
    return { host, port, literalIp: null };
  }

  private verifyResolvedIps(
    host: string,
    port: number,
    ips: readonly string[],
  ): readonly [string, string, number] {
    if (ips.length === 0 || ips.some((ip) => isForbiddenIp(ip)[0])) {
      throw new PolicyDeniedError(`Host '${host}' resolved to blocked internal/IMDS IP.`, {
        ruleId: "SSRF_BLOCKED_IP",
      });
    }
    return [host, ips[0]!, port];
  }

  public validateAndPin(url: string): readonly [string, string, number] {
    const { host, port, literalIp } = this.preValidateUrl(url);
    if (literalIp !== null) {
      return [host, literalIp, port];
    }
    if (this.resolver === null) {
      throw new PolicyDeniedError(
        `Synchronous DNS resolution unavailable for hostname '${host}'; provide a sync resolver or call validateAndPinAsync().`,
        { ruleId: "SSRF_SYNC_DNS_UNAVAILABLE" },
      );
    }
    const ips = this.resolver(host, port);
    return this.verifyResolvedIps(host, port, ips);
  }

  public async validateAndPinAsync(url: string): Promise<readonly [string, string, number]> {
    const { host, port, literalIp } = this.preValidateUrl(url);
    if (literalIp !== null) {
      return [host, literalIp, port];
    }
    let ips: string[];
    if (this.asyncResolver !== null) {
      ips = await this.asyncResolver(host, port);
    } else if (this.resolver !== null) {
      ips = this.resolver(host, port);
    } else {
      try {
        const records = await dns.promises.lookup(host, { all: true });
        ips = [...new Set(records.map((r) => r.address))].sort();
      } catch {
        ips = [];
      }
    }
    return this.verifyResolvedIps(host, port, ips);
  }
}

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Host-only credential injection proxy via 256-bit single-job tunnel token.
 */
export class ZeroCredentialEgressProxy {
  public readonly ssrf_guard: DnsPinningSsrfGuard;
  private readonly creds = new Map<string, Record<string, string>>();
  private readonly tokens = new Map<string, { token: string; expiresAtMs: number }>();
  private readonly maxTunnels: number;
  private readonly defaultTtlMs: number;

  public constructor(options: {
    ssrfGuard: DnsPinningSsrfGuard;
    hostCredentials?: Record<string, Record<string, string>> | null;
    maxTunnels?: number;
    defaultTtlSeconds?: number;
  }) {
    this.ssrf_guard = options.ssrfGuard;
    this.maxTunnels = Math.max(16, options.maxTunnels ?? 2_048);
    this.defaultTtlMs = Math.max(1_000, Math.round((options.defaultTtlSeconds ?? 3_600) * 1000));
    for (const [k, v] of Object.entries(options.hostCredentials ?? {})) {
      this.creds.set(k.toLowerCase(), { ...v });
    }
  }

  private pruneExpired(nowMs: number): void {
    for (const [jid, entry] of this.tokens.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.tokens.delete(jid);
      }
    }
  }

  public openTunnel(jobId: string, options: { ttlSeconds?: number } = {}): string {
    const nowMs = Date.now();
    this.pruneExpired(nowMs);
    while (this.tokens.size >= this.maxTunnels && !this.tokens.has(jobId)) {
      const oldest = this.tokens.keys().next().value;
      if (oldest === undefined) break;
      this.tokens.delete(oldest);
    }
    const ttlMs =
      options.ttlSeconds !== undefined
        ? Math.max(1, Math.round(options.ttlSeconds * 1000))
        : this.defaultTtlMs;
    const tok = crypto.randomBytes(32).toString("hex");
    this.tokens.set(jobId, { token: tok, expiresAtMs: nowMs + ttlMs });
    return tok;
  }

  public revokeTunnel(jobId: string): boolean {
    return this.tokens.delete(jobId);
  }

  private assertValidTunnel(jobId: string, tunnelToken: string): void {
    const entry = this.tokens.get(jobId);
    if (!entry || entry.expiresAtMs <= Date.now()) {
      if (entry) this.tokens.delete(jobId);
      throw new PolicyDeniedError("Invalid or expired tunnel token.", {
        ruleId: "TUNNEL_AUTH_DENY",
      });
    }
    if (!timingSafeEqualString(entry.token, tunnelToken)) {
      throw new PolicyDeniedError("Invalid tunnel token.", { ruleId: "TUNNEL_AUTH_DENY" });
    }
  }

  public prepareRequest(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
  }): readonly [string, Record<string, string>] {
    this.assertValidTunnel(options.jobId, options.tunnelToken);
    const [host, pinnedIp] = this.ssrf_guard.validateAndPin(options.url);
    return [pinnedIp, { ...(this.creds.get(host) ?? {}) }];
  }

  public async prepareRequestAsync(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
  }): Promise<readonly [string, Record<string, string>]> {
    this.assertValidTunnel(options.jobId, options.tunnelToken);
    const [host, pinnedIp] = await this.ssrf_guard.validateAndPinAsync(options.url);
    return [pinnedIp, { ...(this.creds.get(host) ?? {}) }];
  }
}

interface ParsedZipEntry {
  filename: string;
  compressionMethod: number;
  compressedSize: number;
  fileSize: number;
  externalAttr: number;
  localHeaderOffset: number;
}

const ALLOWED_TAR_TYPEFLAGS = new Set(["0", "\0", "5"]);

function hasUnsafeArchivePath(name: string): boolean {
  if (!name || name.includes("\0") || name.includes("\\") || /^[A-Za-z]:/.test(name)) {
    return true;
  }
  return name.startsWith("/") || name.split("/").includes("..");
}

function parseZipCentralDirectory(buf: Buffer): ParsedZipEntry[] {
  const minEocd = 22;
  if (buf.length < minEocd) {
    throw new Error("Invalid ZIP archive: too short");
  }
  const searchStart = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - minEocd; i >= searchStart; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid ZIP archive: EOCD not found");
  }
  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  const entries: ParsedZipEntry[] = [];
  let cursor = cdOffset;
  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Invalid ZIP central directory header");
    }
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > buf.length) {
      throw new Error("Invalid ZIP central directory entry bounds");
    }
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    entries.push({
      filename,
      compressionMethod,
      compressedSize,
      fileSize: uncompressedSize,
      externalAttr,
      localHeaderOffset,
    });
    cursor += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

function mapTarSecurityError(err: SandboxSecurityError): PolicyDeniedError {
  const msg = err.message;
  if (msg.startsWith("TAR_UNSUPPORTED_COMPRESSION")) {
    return new PolicyDeniedError(msg, { ruleId: "TAR_UNSUPPORTED_COMPRESSION" });
  }
  if (msg.startsWith("TAR_GZIP_BOMB") || msg.startsWith("TAR_SIZE_OVERFLOW")) {
    return new PolicyDeniedError(msg, { ruleId: "TAR_BOMB_DENY" });
  }
  return new PolicyDeniedError(msg, { ruleId: "TAR_MALFORMED_DENY" });
}

export class SafeArchiveGuard {
  public readonly max_entries: number;
  public readonly max_uncompressed_bytes: number;
  public readonly max_expansion_ratio: number;

  public constructor(
    options: {
      maxEntries?: number;
      maxUncompressedBytes?: number;
      maxExpansionRatio?: number;
    } = {},
  ) {
    this.max_entries = options.maxEntries ?? 200;
    this.max_uncompressed_bytes = options.maxUncompressedBytes ?? 20_000_000;
    this.max_expansion_ratio = options.maxExpansionRatio ?? 50.0;
  }

  public validateZipBytes(rawZip: Uint8Array): string[] {
    const buf = Buffer.from(rawZip);
    const comp = Math.max(1, buf.length);
    const maxByRatio = Math.floor(comp * this.max_expansion_ratio);
    const effectiveCap = Math.min(this.max_uncompressed_bytes, Math.max(0, maxByRatio));
    let total = 0;
    const names: string[] = [];
    const infos = parseZipCentralDirectory(buf);
    if (infos.length > this.max_entries) {
      throw new PolicyDeniedError("ZIP entry cap exceeded", { ruleId: "ZIP_ENTRY_CAP" });
    }
    for (const info of infos) {
      if (hasUnsafeArchivePath(info.filename)) {
        throw new PolicyDeniedError(`Zip-Slip blocked: ${info.filename}`, {
          ruleId: "ZIP_SLIP_DENY",
        });
      }
      if (((info.externalAttr >>> 16) & 0o170000) === 0o120000) {
        throw new PolicyDeniedError(`ZIP symlink blocked: ${info.filename}`, {
          ruleId: "ZIP_SYMLINK_DENY",
        });
      }

      const lfh = info.localHeaderOffset;
      if (lfh + 30 > buf.length || buf.readUInt32LE(lfh) !== 0x04034b50) {
        throw new PolicyDeniedError(`Invalid ZIP local header: ${info.filename}`, {
          ruleId: "ZIP_MALFORMED_DENY",
        });
      }
      const lfhNameLen = buf.readUInt16LE(lfh + 26);
      const lfhExtraLen = buf.readUInt16LE(lfh + 28);
      const dataStart = lfh + 30 + lfhNameLen + lfhExtraLen;
      if (dataStart > buf.length) {
        throw new PolicyDeniedError(`Invalid ZIP local header bounds: ${info.filename}`, {
          ruleId: "ZIP_MALFORMED_DENY",
        });
      }
      const lfhFilename = buf.subarray(lfh + 30, lfh + 30 + lfhNameLen).toString("utf8");
      if (lfhFilename !== info.filename) {
        throw new PolicyDeniedError(
          `ZIP LFH/CD filename mismatch: lfh='${lfhFilename}' vs cd='${info.filename}'`,
          { ruleId: "ZIP_LFH_MISMATCH_DENY" },
        );
      }

      if (info.filename.endsWith("/")) {
        names.push(info.filename);
        continue;
      }

      // Fast reject if declared CD size already exceeds cap, but NEVER trust CD size alone!
      if (total + info.fileSize > effectiveCap) {
        throw new PolicyDeniedError("ZIP bomb blocked", { ruleId: "ZIP_BOMB_DENY" });
      }

      const dataEnd = dataStart + info.compressedSize;
      if (dataEnd > buf.length) {
        throw new PolicyDeniedError(`Invalid ZIP data range: ${info.filename}`, {
          ruleId: "ZIP_MALFORMED_DENY",
        });
      }
      const rawSlice = buf.subarray(dataStart, dataEnd);
      const remaining = effectiveCap - total;
      let actualLen: number;

      if (info.compressionMethod === 0) {
        if (rawSlice.length > remaining) {
          throw new PolicyDeniedError("ZIP bomb blocked", { ruleId: "ZIP_BOMB_DENY" });
        }
        actualLen = rawSlice.length;
      } else if (info.compressionMethod === 8) {
        let inflated: Buffer;
        try {
          inflated = zlib.inflateRawSync(rawSlice, { maxOutputLength: Math.max(1, remaining) });
        } catch (err) {
          const code = (err as NodeJS.ErrnoException)?.code ?? "";
          const msg = err instanceof Error ? err.message : "";
          if (
            err instanceof RangeError ||
            code === "ERR_BUFFER_TOO_LARGE" ||
            msg.includes("maxOutputLength") ||
            msg.includes("Cannot create a Buffer")
          ) {
            throw new PolicyDeniedError("ZIP bomb blocked", { ruleId: "ZIP_BOMB_DENY" });
          }
          throw new PolicyDeniedError(`ZIP decompression failed: ${info.filename}`, {
            ruleId: "ZIP_MALFORMED_DENY",
          });
        }
        actualLen = inflated.length;
      } else {
        throw new PolicyDeniedError(
          `Unsupported ZIP compression method ${info.compressionMethod}: ${info.filename}`,
          { ruleId: "ZIP_UNSUPPORTED_METHOD" },
        );
      }

      total += actualLen;
      if (total > this.max_uncompressed_bytes || total / comp > this.max_expansion_ratio) {
        throw new PolicyDeniedError("ZIP bomb blocked", { ruleId: "ZIP_BOMB_DENY" });
      }
      names.push(info.filename);
    }
    return names;
  }

  public validateTarBytes(rawTar: Uint8Array): string[] {
    const buf = Buffer.from(rawTar);
    let members: readonly ParsedTarEntry[];
    try {
      members = parseTarEntriesSafe(buf, this.max_uncompressed_bytes);
    } catch (err) {
      if (err instanceof SandboxSecurityError) {
        throw mapTarSecurityError(err);
      }
      throw err;
    }
    if (members.length > this.max_entries) {
      throw new PolicyDeniedError("TAR entry cap exceeded", { ruleId: "TAR_ENTRY_CAP" });
    }
    const names: string[] = [];
    let total = 0;
    for (const m of members) {
      if (hasUnsafeArchivePath(m.name)) {
        throw new PolicyDeniedError(`TAR traversal blocked: ${m.name}`, {
          ruleId: "TAR_TRAVERSAL_DENY",
        });
      }
      if (m.typeflag === "2" || m.typeflag === "1") {
        throw new PolicyDeniedError(`TAR link smuggling blocked: ${m.name}`, {
          ruleId: "TAR_LINK_DENY",
        });
      }
      if (!ALLOWED_TAR_TYPEFLAGS.has(m.typeflag)) {
        throw new PolicyDeniedError(`TAR unsupported typeflag '${m.typeflag}' blocked: ${m.name}`, {
          ruleId: "TAR_TYPEFLAG_DENY",
        });
      }
      total += m.size;
      if (total > this.max_uncompressed_bytes) {
        throw new PolicyDeniedError("TAR byte cap exceeded", { ruleId: "TAR_BOMB_DENY" });
      }
      names.push(m.name);
    }
    return names;
  }
}

/**
 * Select sandbox tier via `MEOWHARNESS_SANDBOX_MODE=local_os|docker|none` (default `local_os`).
 */
export function buildSandboxFromEnv(options: {
  workspaceRoot: string;
  sandboxId?: string;
  mode?: string | null;
  dockerImage?: string | null;
}): NoSandboxBackend | LocalOSSandboxBackend | HardenedDockerSandboxBackend {
  const resolved = (options.mode ?? process.env["MEOWHARNESS_SANDBOX_MODE"] ?? "local_os")
    .trim()
    .toLowerCase();
  if (resolved === "docker") {
    const img =
      options.dockerImage ?? process.env["MEOWHARNESS_SANDBOX_IMAGE"] ?? "meowharness-sandbox:0.1.0";
    return new HardenedDockerSandboxBackend({
      sandboxId: options.sandboxId ?? "default",
      image: img,
      workspaceMount: options.workspaceRoot,
      useRealDockerCli: true,
    });
  }
  if (resolved === "none") {
    return new NoSandboxBackend();
  }
  return new LocalOSSandboxBackend({ workspaceRoot: options.workspaceRoot });
}
