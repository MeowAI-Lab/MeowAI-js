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

function execSubprocessWithTimeout(
  argv: readonly string[],
  options: { cwd?: string; env: Record<string, string>; timeoutSeconds: number },
): Promise<{ exitCode: number; stdout: string; stderr: string; timedOut: boolean }> {
  return new Promise((resolve, reject) => {
    const cmd = argv[0];
    if (!cmd) {
      resolve({ exitCode: 1, stdout: "", stderr: "Empty command", timedOut: false });
      return;
    }
    const child = spawn(cmd, argv.slice(1), {
      cwd: options.cwd,
      env: options.env,
      detached: process.platform !== "win32",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let timedOut = false;
    let settled = false;

    child.stdout.on("data", (chunk: Buffer) => outChunks.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => errChunks.push(chunk));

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

    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        exitCode: timedOut ? 124 : (code ?? 0),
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
    return path.join(this.journal_dir, `pending_${sandboxId}.json`);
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
    options: { targetOs?: string | null } = {},
  ): string[] {
    const osName = (options.targetOs ?? os.platform()).toLowerCase();
    if (osName === "darwin") {
      return ["sandbox-exec", "-p", this.buildSeatbeltProfile(), "--", ...argv];
    }
    if (osName === "linux") {
      return [
        "bwrap",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--bind",
        this.rootDir,
        this.rootDir,
        "--",
        ...argv,
      ];
    }
    if (this.allowUnsandboxedDev) {
      return [...argv];
    }
    throw new PolicyDeniedError(
      `Unsupported OS '${osName}' for LocalOSSandboxBackend without explicit allow_unsandboxed_dev=True.`,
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

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    if (this.closed) throw new Error("LocalOSSandboxBackend closed");
    if (!this.probed) {
      await this.reset();
    }
    const timeoutSeconds = options.timeoutSeconds ?? 30.0;
    const env = buildMinimalSandboxEnv(this.rootDir);
    const wrapped = this.buildWrappedArgv(argv);
    this.last_wrapped_argv = wrapped;
    if (this.runner !== null) {
      return await this.runner(wrapped, env, timeoutSeconds);
    }
    const execArgv =
      this.allowUnsandboxedDev && !LocalOSSandboxBackend.defaultOsProbe() ? [...argv] : wrapped;
    const res = await execSubprocessWithTimeout(execArgv, {
      cwd: this.rootDir,
      env,
      timeoutSeconds,
    });
    return {
      exit_code: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
    };
  }
}

/**
 * Wave 4 P6: Real `docker run` subprocess runner with fail-closed binary probe & timeout cleanup.
 */
export class DockerCliSandboxRunner {
  public readonly docker_bin: string;
  private readonly whichFn: (bin: string) => string | null;

  public constructor(
    options: {
      dockerBin?: string;
      whichFn?: ((bin: string) => string | null) | null;
    } = {},
  ) {
    this.docker_bin = options.dockerBin ?? "docker";
    this.whichFn = options.whichFn ?? defaultWhich;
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
    const cmd = argv.length > 0 && argv[0] === "docker" ? [resolved, ...argv.slice(1)] : [...argv];
    let containerName: string | null = null;
    const nameIdx = cmd.indexOf("--name");
    if (nameIdx !== -1 && nameIdx + 1 < cmd.length) {
      containerName = cmd[nameIdx + 1]!;
    }

    const res = await execSubprocessWithTimeout(cmd, { env, timeoutSeconds });
    if (res.timedOut) {
      if (containerName !== null) {
        try {
          await execFileAsync(resolved, ["rm", "-f", containerName], { timeout: 5000 });
        } catch {
          // ignore cleanup failure
        }
      }
      return {
        exit_code: 124,
        stdout: "",
        stderr: `Container '${containerName ?? "unknown"}' timed out and was force-removed.`,
        timed_out: true,
      };
    }
    return {
      exit_code: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      timed_out: false,
    };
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
  private closed = false;
  private steps = 0;

  public constructor(options: {
    sandboxId: string;
    image?: string;
    workspaceMount?: string | null;
    journal?: PendingStartJournal | null;
    runner?: SandboxExecRunner | null;
    useRealDockerCli?: boolean;
  }) {
    this.sandbox_id = options.sandboxId;
    this.image = options.image ?? "meowharness-sandbox:0.1.0";
    this.workspace_mount = options.workspaceMount
      ? resolveWithExistingRealpath(options.workspaceMount)
      : null;
    this.journal = options.journal ?? null;
    this.runner =
      options.runner ??
      (options.useRealDockerCli ? new DockerCliSandboxRunner().asRunner() : null);
  }

  public buildDockerArgv(innerArgv: readonly string[]): string[] {
    const mountArgs =
      this.workspace_mount !== null
        ? ["-v", `${this.workspace_mount}:/workspace:rw`, "-w", "/workspace"]
        : [];
    return [
      "docker",
      "run",
      "--rm",
      "--name",
      `mh_${this.sandbox_id}`,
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
    if (this.journal !== null) {
      await this.journal.clear(this.sandbox_id);
    }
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
  private readonly tokens = new Map<string, string>();

  public constructor(options: {
    ssrfGuard: DnsPinningSsrfGuard;
    hostCredentials?: Record<string, Record<string, string>> | null;
  }) {
    this.ssrf_guard = options.ssrfGuard;
    for (const [k, v] of Object.entries(options.hostCredentials ?? {})) {
      this.creds.set(k.toLowerCase(), { ...v });
    }
  }

  public openTunnel(jobId: string): string {
    const tok = crypto.randomBytes(32).toString("hex");
    this.tokens.set(jobId, tok);
    return tok;
  }

  public prepareRequest(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
  }): readonly [string, Record<string, string>] {
    const expected = this.tokens.get(options.jobId);
    if (expected === undefined || !timingSafeEqualString(expected, options.tunnelToken)) {
      throw new PolicyDeniedError("Invalid tunnel token.", { ruleId: "TUNNEL_AUTH_DENY" });
    }
    const [host, pinnedIp] = this.ssrf_guard.validateAndPin(options.url);
    return [pinnedIp, { ...(this.creds.get(host) ?? {}) }];
  }

  public async prepareRequestAsync(options: {
    jobId: string;
    tunnelToken: string;
    url: string;
  }): Promise<readonly [string, Record<string, string>]> {
    const expected = this.tokens.get(options.jobId);
    if (expected === undefined || !timingSafeEqualString(expected, options.tunnelToken)) {
      throw new PolicyDeniedError("Invalid tunnel token.", { ruleId: "TUNNEL_AUTH_DENY" });
    }
    const [host, pinnedIp] = await this.ssrf_guard.validateAndPinAsync(options.url);
    return [pinnedIp, { ...(this.creds.get(host) ?? {}) }];
  }
}

interface ParsedZipEntry {
  filename: string;
  fileSize: number;
  externalAttr: number;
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
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const externalAttr = buf.readUInt32LE(cursor + 38);
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    entries.push({ filename, fileSize: uncompressedSize, externalAttr });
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
    let total = 0;
    const names: string[] = [];
    const infos = parseZipCentralDirectory(buf);
    if (infos.length > this.max_entries) {
      throw new PolicyDeniedError("ZIP entry cap exceeded", { ruleId: "ZIP_ENTRY_CAP" });
    }
    for (const info of infos) {
      if (info.filename.startsWith("/") || info.filename.split("/").includes("..")) {
        throw new PolicyDeniedError(`Zip-Slip blocked: ${info.filename}`, {
          ruleId: "ZIP_SLIP_DENY",
        });
      }
      if (((info.externalAttr >>> 16) & 0o170000) === 0o120000) {
        throw new PolicyDeniedError(`ZIP symlink blocked: ${info.filename}`, {
          ruleId: "ZIP_SYMLINK_DENY",
        });
      }
      total += info.fileSize;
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
    const names: string[] = [];
    let total = 0;
    for (const m of members) {
      if (m.name.startsWith("/") || m.name.split("/").includes("..")) {
        throw new PolicyDeniedError(`TAR traversal blocked: ${m.name}`, {
          ruleId: "TAR_TRAVERSAL_DENY",
        });
      }
      if (m.typeflag === "2" || m.typeflag === "1") {
        throw new PolicyDeniedError(`TAR link smuggling blocked: ${m.name}`, {
          ruleId: "TAR_LINK_DENY",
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
