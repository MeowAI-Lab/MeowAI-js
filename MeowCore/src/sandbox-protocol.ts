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
  private entries = new Map<string, Record<string, unknown>>();

  public constructor(ledgerPath: string) {
    this.ledgerPath = path.resolve(ledgerPath);
    fs.mkdirSync(path.dirname(this.ledgerPath), { recursive: true, mode: 0o700 });
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.ledgerPath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.ledgerPath, "utf8")) as unknown;
      if (Array.isArray(parsed)) {
        for (const id of parsed) {
          this.entries.set(String(id), { started_at: Date.now() / 1000 });
        }
      } else if (parsed !== null && typeof parsed === "object") {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          this.entries.set(
            k,
            v !== null && typeof v === "object"
              ? { ...(v as Record<string, unknown>) }
              : { started_at: Date.now() / 1000 },
          );
        }
      }
    } catch {
      this.entries.clear();
    }
  }

  private flush(): void {
    const obj: Record<string, Record<string, unknown>> = {};
    for (const [k, v] of this.entries.entries()) {
      obj[k] = v;
    }
    const tmp = `${this.ledgerPath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { encoding: "utf8", mode: 0o600 });
    fs.renameSync(tmp, this.ledgerPath);
  }

  public recordPending(sandboxId: string, metadata: Record<string, unknown> = {}): void {
    this.entries.set(sandboxId, { started_at: Date.now() / 1000, ...metadata });
    this.flush();
  }

  public markCleaned(sandboxId: string): void {
    if (this.entries.delete(sandboxId)) {
      this.flush();
    }
  }

  public listPending(): string[] {
    return [...this.entries.keys()].sort();
  }

  public snapshotEntries(): Record<string, Record<string, unknown>> {
    const out: Record<string, Record<string, unknown>> = {};
    for (const [k, v] of this.entries.entries()) {
      out[k] = { ...v };
    }
    return out;
  }
}

export class OrphanSandboxReaper {
  public readonly journal: PendingStartJournal;
  public readonly defaultTtlSeconds: number;
  public readonly reapedIds: string[] = [];

  public constructor(
    journal: PendingStartJournal,
    options: { defaultTtlSeconds?: number } = {},
  ) {
    this.journal = journal;
    this.defaultTtlSeconds = Math.max(1.0, options.defaultTtlSeconds ?? 1800.0);
  }

  public async reapExpired(
    destroyFn: (sandboxId: string, meta: Record<string, unknown>) => Promise<boolean> | boolean,
    options: { ttlSeconds?: number; nowEpochSeconds?: number } = {},
  ): Promise<string[]> {
    const cutoff =
      options.ttlSeconds !== undefined ? Math.max(0.0, options.ttlSeconds) : this.defaultTtlSeconds;
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    const reaped: string[] = [];
    for (const [sbxId, meta] of Object.entries(this.journal.snapshotEntries())) {
      const startedAt = Number(meta["started_at"] ?? 0);
      if (now - startedAt < cutoff) continue;
      let destroyed = false;
      try {
        destroyed = Boolean(await destroyFn(sbxId, { ...meta }));
      } catch {
        destroyed = false;
      }
      if (destroyed) {
        this.journal.markCleaned(sbxId);
        reaped.push(sbxId);
        this.reapedIds.push(sbxId);
      }
    }
    return reaped;
  }
}
