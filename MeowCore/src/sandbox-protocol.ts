/**
 * M6 Shared Foundation: Framework-Agnostic OpenEnv SandboxProvider Protocol,
 * ManagedSandboxSession (`try...finally` mandatory teardown), POSIX Process-Group Killer,
 * Minimal Zero-Credential Env & Docker Hardening Flags.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

export const MANDATORY_DOCKER_HARDENING_FLAGS: readonly string[] = [
  "--network=none",
  "--read-only",
  "--cap-drop=ALL",
  "--security-opt=no-new-privileges:true",
  "--pids-limit=256",
  "--memory=512m",
  "--cpus=1.0",
  "--user=65534:65534",
];

export function buildMinimalSandboxEnv(workspaceRoot: string): Record<string, string> {
  return {
    PATH: "/usr/local/bin:/usr/bin:/bin",
    HOME: workspaceRoot,
    TMPDIR: "/tmp",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    NO_COLOR: "1",
  };
}

export interface SandboxExecResult {
  readonly exit_code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly timed_out: boolean;
}

export interface SandboxProvider {
  readonly backend_name: string;
  reset(): Promise<Record<string, unknown>>;
  step(action: Record<string, unknown>): Promise<[Record<string, unknown>, number, boolean]>;
  state(): Promise<Record<string, unknown>>;
  readFile(filePath: string): Promise<string>;
  writeFile(filePath: string, content: string): Promise<void>;
  applyPatch(unifiedDiff: string): Promise<Record<string, unknown>>;
  exec(
    command: string,
    options?: { timeoutSeconds?: number; workdir?: string | null },
  ): Promise<SandboxExecResult>;
  exportArtifact(filePath: string, options?: { maxBytes?: number }): Promise<Uint8Array>;
  close(): Promise<void>;
}

export class ManagedSandboxSession<P extends SandboxProvider = SandboxProvider> {
  public readonly provider: P;
  private closed = false;

  public constructor(provider: P) {
    this.provider = provider;
  }

  public async run<T>(fn: (provider: P) => Promise<T>): Promise<T> {
    await this.provider.reset();
    try {
      return await fn(this.provider);
    } finally {
      await this.close();
    }
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    await this.provider.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export async function runInIsolatedProcessGroup(
  argv: readonly string[],
  options: {
    cwd?: string;
    env?: Record<string, string>;
    timeoutSeconds?: number;
    stdinData?: string;
  } = {},
): Promise<SandboxExecResult> {
  if (argv.length === 0) {
    throw new Error("EMPTY_ARGV");
  }
  const [cmd, ...args] = argv;
  const timeoutMs = Math.max(100, Math.round((options.timeoutSeconds ?? 30.0) * 1000));
  const useDetached = process.platform !== "win32";

  return await new Promise<SandboxExecResult>((resolve, reject) => {
    const child = spawn(cmd!, args, {
      cwd: options.cwd,
      env: options.env ?? buildMinimalSandboxEnv(options.cwd ?? process.cwd()),
      detached: useDetached,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let timedOut = false;

    child.stdout?.on("data", (c: Buffer) => stdoutChunks.push(c));
    child.stderr?.on("data", (c: Buffer) => stderrChunks.push(c));

    if (options.stdinData !== undefined) {
      child.stdin?.write(options.stdinData, "utf8");
    }
    child.stdin?.end();

    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) {
        try {
          if (useDetached) process.kill(-child.pid, "SIGKILL");
          else child.kill("SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore already exited
          }
        }
      }
    }, timeoutMs);

    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });

    child.once("close", (code) => {
      clearTimeout(timer);
      resolve({
        exit_code: timedOut ? 124 : (code ?? 1),
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        stderr: timedOut
          ? "Process timed out and process group was killed."
          : Buffer.concat(stderrChunks).toString("utf8"),
        timed_out: timedOut,
      });
    });
  });
}

export class PendingStartJournal {
  public readonly ledgerPath: string;

  public constructor(ledgerPath: string) {
    this.ledgerPath = path.resolve(ledgerPath);
    fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true, mode: 0o700 });
  }

  public recordPending(sandboxId: string): void {
    const items = this.listPending();
    if (!items.includes(sandboxId)) {
      items.push(sandboxId);
      fs.writeFileSync(this.ledgerPath, JSON.stringify(items, null, 2), { encoding: "utf8", mode: 0o600 });
    }
  }

  public markCleaned(sandboxId: string): void {
    const items = this.listPending().filter((id) => id !== sandboxId);
    fs.writeFileSync(this.ledgerPath, JSON.stringify(items, null, 2), { encoding: "utf8", mode: 0o600 });
  }

  public listPending(): string[] {
    if (!fs.existsSync(this.ledgerPath)) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(this.ledgerPath, "utf8")) as unknown;
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  }
}
