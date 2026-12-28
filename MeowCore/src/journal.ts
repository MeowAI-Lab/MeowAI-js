/**
 * M5 + Stage 8 Shared Foundation: Crash-Safe `CoreWorkflowJournal` (`O_EXCL` run reservation,
 * atomic exclusive resume lock, `renameSync` atomic snapshots, `fsync`, torn-tail recovery,
 * `SHA-256(kind|label|prompt|schema)` step cache keys), `SqliteIdempotencyOutbox` (Effectively-Once)
 * & `PersistentLifoSaga` (SQLite WAL crash-survivable LIFO compensator).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { canonicalizeJcs, sha256JcsHex, utcNowIso } from "./crypto.js";
import { resolveContainedPath } from "./security.js";

const SAFE_RUN_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;

export class ToctouDriftError extends Error {
  public readonly expectedDigest: string;
  public readonly actualDigest: string;

  public constructor(expectedDigest: string, actualDigest: string) {
    super(`TOCTOU state drift detected: expected=${expectedDigest}, actual=${actualDigest}`);
    this.name = "ToctouDriftError";
    this.expectedDigest = expectedDigest;
    this.actualDigest = actualDigest;
  }
}

export class RunAlreadyExistsError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "RunAlreadyExistsError";
  }
}

export class ConcurrentResumeError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ConcurrentResumeError";
  }
}

export class IdempotencyConflictError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "IdempotencyConflictError";
  }
}

export function makeIdempotencyKey(params: {
  tenantId: string;
  namespace: string;
  payload: unknown;
}): string {
  const digest = sha256JcsHex({
    tenant_id: params.tenantId,
    namespace: params.namespace,
    payload: params.payload,
  });
  return `idem_${params.namespace.replace(/[^a-zA-Z0-9_-]/g, "_")}_${digest.slice(0, 24)}`;
}

export function verifyToctouState(expectedDigest: string, currentPayload: unknown): string {
  const actual = sha256JcsHex(currentPayload);
  if (actual !== expectedDigest) {
    throw new ToctouDriftError(expectedDigest, actual);
  }
  return actual;
}

export interface JournalRecord {
  readonly semantic_key: string;
  readonly payload: Record<string, unknown>;
  readonly written_at: string;
}

export class CoreWorkflowJournal {
  public readonly journalDir: string;
  public readonly journalPath: string;
  private readonly lockPath: string;
  private readonly snapshotPath: string;
  private lockFd: number | null = null;

  public constructor(
    journalDir: string,
    options: { filename?: string; reserveExclusive?: boolean } = {},
  ) {
    this.journalDir = path.resolve(journalDir);
    fs.mkdirSync(this.journalDir, { recursive: true, mode: 0o700 });
    const filename = options.filename ?? "workflow.journal.jsonl";
    this.journalPath = resolveContainedPath(this.journalDir, filename);
    const stem = filename.endsWith(".jsonl") ? filename.slice(0, -6) : path.parse(filename).name;
    this.lockPath = resolveContainedPath(this.journalDir, `${stem}.lock`);
    this.snapshotPath = resolveContainedPath(this.journalDir, `${stem}.snapshot.json`);

    if (options.reserveExclusive) {
      try {
        const fd = fs.openSync(
          this.journalPath,
          fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
          0o600,
        );
        fs.closeSync(fd);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code === "EEXIST") {
          throw new RunAlreadyExistsError(
            `RUN_ID_ALREADY_RESERVED: journal '${path.basename(this.journalPath)}' already exists.`,
          );
        }
        throw err;
      }
    }
  }

  public static reserveRunId(journalDir: string, runId: string): CoreWorkflowJournal {
    if (!SAFE_RUN_ID_RE.test(runId) || runId.includes("..")) {
      throw new Error(`Invalid runId '${runId}' for CoreWorkflowJournal.`);
    }
    return new CoreWorkflowJournal(journalDir, {
      filename: `${runId}.journal.jsonl`,
      reserveExclusive: true,
    });
  }

  public static semanticKey(namespace: string, payload: unknown): string {
    const raw = canonicalizeJcs({ ns: namespace, payload });
    return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
  }

  public static stepCacheKey(options: {
    kind: string;
    label: string;
    prompt?: string;
    schema?: unknown;
  }): string {
    const raw = canonicalizeJcs({
      kind: options.kind.trim(),
      label: options.label.trim(),
      prompt: options.prompt ?? "",
      schema: options.schema ?? null,
    });
    return crypto.createHash("sha256").update(raw, "utf8").digest("hex");
  }

  public acquireExclusiveLock(): void {
    if (this.lockFd !== null) return;
    try {
      this.lockFd = fs.openSync(
        this.lockPath,
        fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR,
        0o600,
      );
      fs.writeSync(this.lockFd, `${process.pid}\n`, undefined, "utf8");
      fs.fsyncSync(this.lockFd);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "EEXIST") {
        throw new ConcurrentResumeError(
          `CONCURRENT_RESUME_LOCKED: journal lock held for '${path.basename(this.journalPath)}'.`,
        );
      }
      throw err;
    }
  }

  public releaseExclusiveLock(): void {
    if (this.lockFd === null) return;
    const fd = this.lockFd;
    this.lockFd = null;
    try {
      fs.closeSync(fd);
    } finally {
      fs.rmSync(this.lockPath, { force: true });
    }
  }

  public withExclusiveLock<T>(fn: () => T): T {
    this.acquireExclusiveLock();
    try {
      return fn();
    } finally {
      this.releaseExclusiveLock();
    }
  }

  public writeAtomicSnapshot(state: Record<string, unknown>): string {
    const payload = canonicalizeJcs(state);
    const tmpPath = path.join(
      this.journalDir,
      `.${path.basename(this.snapshotPath)}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`,
    );
    const fd = fs.openSync(tmpPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
    try {
      fs.writeSync(fd, payload, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, this.snapshotPath);
    return this.snapshotPath;
  }

  public readSnapshot(): Record<string, unknown> | null {
    if (!fs.existsSync(this.snapshotPath)) return null;
    const loaded: unknown = JSON.parse(fs.readFileSync(this.snapshotPath, "utf8"));
    return loaded && typeof loaded === "object" && !Array.isArray(loaded)
      ? { ...(loaded as Record<string, unknown>) }
      : null;
  }

  public append(semanticKey: string, payload: Record<string, unknown>): JournalRecord {
    const rec: JournalRecord = {
      semantic_key: semanticKey,
      payload: { ...payload },
      written_at: utcNowIso(),
    };
    const line = `${JSON.stringify(rec)}\n`;
    const fd = fs.openSync(this.journalPath, "a", 0o600);
    try {
      fs.writeSync(fd, line, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return rec;
  }

  public loadAll(): Map<string, Record<string, unknown>> {
    const out = new Map<string, Record<string, unknown>>();
    if (!fs.existsSync(this.journalPath)) return out;
    const raw = fs.readFileSync(this.journalPath, "utf8");
    const lines = raw.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const ln = lines[i]!.trim();
      if (!ln) continue;
      try {
        const parsed = JSON.parse(ln) as Partial<JournalRecord>;
        if (typeof parsed.semantic_key === "string" && parsed.payload && typeof parsed.payload === "object") {
          out.set(parsed.semantic_key, { ...(parsed.payload as Record<string, unknown>) });
        }
      } catch {
        // Torn-tail crash tolerance: ignore corrupt final line only
        if (i < lines.length - 1) {
          throw new Error(`CORRUPT_JOURNAL_LINE:${i + 1}`);
        }
      }
    }
    return out;
  }
}

function openWalSqlite(sqlitePath: string): DatabaseSync {
  if (sqlitePath !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(sqlitePath)), { recursive: true });
  }
  const db = new DatabaseSync(sqlitePath);
  db.exec("PRAGMA busy_timeout = 5000;");
  if (sqlitePath !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }
  return db;
}

export class SqliteIdempotencyOutbox {
  private readonly db: DatabaseSync;
  private readonly inFlight = new Map<string, Promise<unknown>>();
  private closed = false;

  public constructor(sqlitePath = ":memory:") {
    this.db = openWalSqlite(sqlitePath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meowcore_outbox (
        idempotency_key TEXT PRIMARY KEY,
        action_digest TEXT NOT NULL,
        result_json TEXT NOT NULL,
        committed_at_utc TEXT NOT NULL
      );
    `);
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  private lookup(idempotencyKey: string): { actionDigest: string; result: Record<string, unknown> } | null {
    const row = this.db
      .prepare("SELECT action_digest, result_json FROM meowcore_outbox WHERE idempotency_key = ?")
      .get(idempotencyKey) as { action_digest: string; result_json: string } | undefined;
    if (!row) return null;
    return {
      actionDigest: String(row.action_digest),
      result: JSON.parse(String(row.result_json)) as Record<string, unknown>,
    };
  }

  public hasKey(idempotencyKey: string): boolean {
    return this.lookup(idempotencyKey) !== null;
  }

  public getResult(idempotencyKey: string): Record<string, unknown> | null {
    const found = this.lookup(idempotencyKey);
    return found ? { ...found.result } : null;
  }

  public async executeOnce(options: {
    idempotencyKey: string;
    actionDigest: string;
    fn: () => Promise<Record<string, unknown>> | Record<string, unknown>;
  }): Promise<readonly [Record<string, unknown>, boolean]> {
    while (this.inFlight.has(options.idempotencyKey)) {
      await this.inFlight.get(options.idempotencyKey);
    }
    const run = (async (): Promise<readonly [Record<string, unknown>, boolean]> => {
      const existing = this.lookup(options.idempotencyKey);
      if (existing !== null) {
        if (existing.actionDigest !== options.actionDigest) {
          throw new IdempotencyConflictError(`IDEMPOTENCY_DIGEST_CONFLICT:key=${options.idempotencyKey}`);
        }
        return [existing.result, true];
      }
      const result = await options.fn();
      const res = this.db
        .prepare(
          `INSERT OR IGNORE INTO meowcore_outbox (idempotency_key, action_digest, result_json, committed_at_utc)
           VALUES (?, ?, ?, ?)`,
        )
        .run(options.idempotencyKey, options.actionDigest, canonicalizeJcs(result), utcNowIso());
      if (Number(res.changes ?? 0) === 0) {
        const after = this.lookup(options.idempotencyKey);
        if (after) {
          if (after.actionDigest !== options.actionDigest) {
            throw new IdempotencyConflictError(`IDEMPOTENCY_DIGEST_CONFLICT:key=${options.idempotencyKey}`);
          }
          return [after.result, true];
        }
      }
      return [{ ...result }, false];
    })();
    this.inFlight.set(options.idempotencyKey, run);
    try {
      return await run;
    } finally {
      this.inFlight.delete(options.idempotencyKey);
    }
  }
}

export interface CoreSagaReconciliationItem {
  readonly run_id: string;
  readonly step_name: string;
  readonly compensation_key: string;
  readonly error: string;
  readonly recorded_at_utc: string;
}

export type SagaCompensateFn = (compensationKey: string) => Promise<void> | void;

export class PersistentLifoSaga {
  private readonly runId: string;
  private readonly stack: Array<readonly [string, string, SagaCompensateFn | null]> = [];
  private readonly executedKeys = new Set<string>();
  public readonly compensated_steps: string[] = [];
  public readonly reconciliation_queue: CoreSagaReconciliationItem[] = [];
  private db: DatabaseSync | null = null;

  public constructor(options: { runId: string; sqlitePath?: string | null }) {
    this.runId = options.runId;
    if (options.sqlitePath !== undefined && options.sqlitePath !== null) {
      this.db = openWalSqlite(options.sqlitePath);
      this.initDb();
    }
  }

  private initDb(): void {
    if (!this.db) return;
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meowcore_saga_steps (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        step_name TEXT NOT NULL,
        compensation_key TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending'
      );
      CREATE TABLE IF NOT EXISTS meowcore_saga_executed (
        compensation_key TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        step_name TEXT NOT NULL,
        executed_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS meowcore_saga_reconciliation (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        step_name TEXT NOT NULL,
        compensation_key TEXT NOT NULL,
        error TEXT NOT NULL,
        recorded_at_utc TEXT NOT NULL
      );
    `);
    const execRows = this.db
      .prepare("SELECT compensation_key, step_name FROM meowcore_saga_executed WHERE run_id = ?")
      .all(this.runId) as Array<{ compensation_key: string; step_name: string }>;
    for (const r of execRows) {
      this.executedKeys.add(String(r.compensation_key));
      this.compensated_steps.push(String(r.step_name));
    }
    const recRows = this.db
      .prepare(
        "SELECT run_id, step_name, compensation_key, error, recorded_at_utc FROM meowcore_saga_reconciliation WHERE run_id = ? ORDER BY id ASC",
      )
      .all(this.runId) as unknown as Array<CoreSagaReconciliationItem>;
    for (const r of recRows) {
      this.reconciliation_queue.push(Object.freeze({ ...r }));
    }
  }

  public close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  public pendingStepNames(): string[] {
    if (this.db) {
      const rows = this.db
        .prepare("SELECT step_name FROM meowcore_saga_steps WHERE run_id = ? AND status = 'pending' ORDER BY seq DESC")
        .all(this.runId) as Array<{ step_name: string }>;
      return rows.map((r) => String(r.step_name));
    }
    return [...this.stack].reverse().map((s) => s[0]);
  }

  public register(
    stepName: string,
    compensate: SagaCompensateFn,
    options: { compensationKey?: string | null } = {},
  ): string {
    const compKey =
      options.compensationKey ??
      makeIdempotencyKey({
        tenantId: this.runId,
        namespace: `comp_${stepName}`,
        payload: { run_id: this.runId, step_name: stepName },
      });
    this.stack.push([stepName, compKey, compensate]);
    if (this.db) {
      const exists = this.db
        .prepare("SELECT 1 FROM meowcore_saga_steps WHERE run_id = ? AND compensation_key = ?")
        .get(this.runId, compKey);
      if (!exists) {
        this.db
          .prepare("INSERT INTO meowcore_saga_steps (run_id, step_name, compensation_key, status) VALUES (?, ?, ?, 'pending')")
          .run(this.runId, stepName, compKey);
      }
    }
    return compKey;
  }

  public async compensateAll(
    options: { registry?: Record<string, SagaCompensateFn> | null } = {},
  ): Promise<string[]> {
    const executedNow: string[] = [];
    const work: Array<readonly [string, string, SagaCompensateFn | null]> = [];
    if (this.stack.length > 0) {
      while (this.stack.length > 0) {
        work.push(this.stack.pop()!);
      }
    } else if (this.db) {
      const rows = this.db
        .prepare("SELECT step_name, compensation_key FROM meowcore_saga_steps WHERE run_id = ? AND status = 'pending' ORDER BY seq DESC")
        .all(this.runId) as Array<{ step_name: string; compensation_key: string }>;
      for (const r of rows) {
        const sname = String(r.step_name);
        work.push([sname, String(r.compensation_key), options.registry?.[sname] ?? null]);
      }
    }

    for (const [stepName, compKey, fn] of work) {
      if (this.executedKeys.has(compKey)) continue;
      try {
        if (!fn) throw new Error(`MISSING_COMPENSATION_HANDLER:${stepName}`);
        await fn(compKey);
        this.executedKeys.add(compKey);
        this.compensated_steps.push(stepName);
        executedNow.push(stepName);
        if (this.db) {
          this.db
            .prepare("INSERT OR IGNORE INTO meowcore_saga_executed (compensation_key, run_id, step_name, executed_at_utc) VALUES (?, ?, ?, ?)")
            .run(compKey, this.runId, stepName, utcNowIso());
          this.db
            .prepare("UPDATE meowcore_saga_steps SET status = 'compensated' WHERE run_id = ? AND compensation_key = ?")
            .run(this.runId, compKey);
        }
      } catch (err) {
        const item: CoreSagaReconciliationItem = Object.freeze({
          run_id: this.runId,
          step_name: stepName,
          compensation_key: compKey,
          error: err instanceof Error ? err.message : String(err),
          recorded_at_utc: utcNowIso(),
        });
        this.reconciliation_queue.push(item);
        if (this.db) {
          this.db
            .prepare("UPDATE meowcore_saga_steps SET status = 'reconciliation_required' WHERE run_id = ? AND compensation_key = ?")
            .run(this.runId, compKey);
          this.db
            .prepare("INSERT INTO meowcore_saga_reconciliation (run_id, step_name, compensation_key, error, recorded_at_utc) VALUES (?, ?, ?, ?, ?)")
            .run(item.run_id, item.step_name, item.compensation_key, item.error, item.recorded_at_utc);
        }
      }
    }
    return executedNow;
  }
}
