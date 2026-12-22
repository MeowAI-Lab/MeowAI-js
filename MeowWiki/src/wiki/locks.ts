/**
 * Crash-safe concurrency locking & serial commit coordination (QMD BEGIN EXCLUSIVE + OpenClaw + LLMWiki).
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { resolveWithExistingRealpath } from "@meowai/core";

import { MeowWikiError } from "../domain/errors.js";

export class SidecarLockBusyError extends MeowWikiError {
  public override readonly code = "WIKI_LOCK_BUSY";

  public constructor(lockDb: string) {
    super(`Sidecar exclusive lock busy: ${lockDb}`);
  }
}

/**
 * QMD-inspired SQLite `BEGIN EXCLUSIVE` crash-safe lock.
 * CRITICAL INVARIANT: NEVER `unlink()` the lock DB file (prevents POSIX inode race!).
 */
export class SidecarExclusiveLock {
  public readonly lock_db_path: string;
  private readonly busyTimeoutMs: number;
  private conn: DatabaseSync | null = null;

  public constructor(lockDbPath: string, options: { busyTimeoutMs?: number } = {}) {
    this.lock_db_path = path.resolve(lockDbPath);
    fs.mkdirSync(path.dirname(this.lock_db_path), { recursive: true });
    this.busyTimeoutMs = Math.max(0, Math.trunc(options.busyTimeoutMs ?? 50));
  }

  public acquire(): void {
    const conn = new DatabaseSync(this.lock_db_path);
    try {
      conn.exec(`PRAGMA busy_timeout = ${this.busyTimeoutMs};`);
      conn.exec("PRAGMA journal_mode = WAL;");
      conn.exec("BEGIN EXCLUSIVE;");
    } catch {
      try {
        conn.close();
      } catch {
        // ignore close error
      }
      throw new SidecarLockBusyError(this.lock_db_path);
    }
    this.conn = conn;
  }

  public release(): void {
    if (this.conn) {
      try {
        this.conn.exec("COMMIT;");
      } catch {
        try {
          this.conn.exec("ROLLBACK;");
        } catch {
          // ignore
        }
      } finally {
        this.conn.close();
        this.conn = null;
      }
    }
  }

  public async withLock<T>(fn: () => Promise<T> | T): Promise<T> {
    this.acquire();
    try {
      return await fn();
    } finally {
      this.release();
    }
  }

  public [Symbol.dispose](): void {
    this.release();
  }
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T> | T): Promise<T> {
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.chain;
    this.chain = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

function resolveCanonicalLockKey(vaultRoot: string): string {
  try {
    return resolveWithExistingRealpath(vaultRoot);
  } catch {
    return path.resolve(vaultRoot);
  }
}

export class CanonicalVaultMutationCoordinator {
  private readonly locks = new Map<string, AsyncMutex>();
  private readonly maxLocks: number;

  public constructor(options: { maxLocks?: number } = {}) {
    this.maxLocks = Math.max(16, Math.trunc(options.maxLocks ?? 1000));
  }

  private lockFor(vaultRoot: string): AsyncMutex {
    const canonical = resolveCanonicalLockKey(vaultRoot);
    let lock = this.locks.get(canonical);
    if (!lock) {
      while (this.locks.size >= this.maxLocks) {
        const oldest = this.locks.keys().next();
        if (oldest.done) break;
        this.locks.delete(oldest.value);
      }
      lock = new AsyncMutex();
      this.locks.set(canonical, lock);
    }
    return lock;
  }

  public async runSerialized<T>(vaultRoot: string, fn: () => Promise<T>): Promise<T> {
    return this.lockFor(vaultRoot).runExclusive(fn);
  }
}

export class IngestCommitCoordinator {
  private readonly maxConcurrency: number;
  private readonly maxCommitHistory: number;
  public readonly commit_history: string[] = [];

  public constructor(options: { maxPrepareConcurrency?: number; maxCommitHistory?: number } = {}) {
    this.maxConcurrency = Math.max(1, Math.trunc(options.maxPrepareConcurrency ?? 6));
    this.maxCommitHistory = Math.max(64, Math.trunc(options.maxCommitHistory ?? 5000));
  }

  public async runBatchIngest(options: {
    sourceIds: readonly string[];
    prepareFn: (sourceId: string) => Promise<Record<string, unknown>>;
    commitFn: (
      sourceId: string,
      draft: Record<string, unknown>,
    ) => Promise<Record<string, unknown>>;
  }): Promise<Array<Record<string, unknown>>> {
    // Phase 1: Bounded concurrent prepare preserving original task-start order
    const prepared: Array<[string, Record<string, unknown>]> = new Array(options.sourceIds.length);
    let nextIdx = 0;

    const worker = async (): Promise<void> => {
      while (nextIdx < options.sourceIds.length) {
        const myIdx = nextIdx;
        nextIdx += 1;
        const sid = options.sourceIds[myIdx]!;
        const draft = await options.prepareFn(sid);
        prepared[myIdx] = [sid, draft];
      }
    };

    const workerCount = Math.min(this.maxConcurrency, options.sourceIds.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    // Phase 2: Strict task-start-order serial commit
    const committed: Array<Record<string, unknown>> = [];
    for (const [sid, draft] of prepared) {
      const res = await options.commitFn(sid, draft);
      this.commit_history.push(sid);
      if (this.commit_history.length > this.maxCommitHistory) {
        this.commit_history.splice(0, this.commit_history.length - this.maxCommitHistory);
      }
      committed.push(res);
    }
    return committed;
  }
}
