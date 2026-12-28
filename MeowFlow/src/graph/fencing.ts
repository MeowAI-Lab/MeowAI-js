/**
 * Side-effect fencing: ToolEffectRecord, Outbox Effectively-Once, LIFO Saga, Generation Fence & SLA timers.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { ApprovalIndeterminateError, WorkflowBlockedError } from "../domain/errors.js";
import { type ClockPort, SystemClock, canonicalJsonBytes, sha256Hex } from "../domain/ports.js";

function openFencingSqlite(sqlitePath: string): DatabaseSync {
  if (sqlitePath !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(sqlitePath)), { recursive: true });
  }
  const conn = new DatabaseSync(sqlitePath);
  if (sqlitePath !== ":memory:") {
    conn.exec("PRAGMA journal_mode=WAL;");
  }
  conn.exec("PRAGMA busy_timeout = 5000;");
  return conn;
}

export enum ToolEffectStatus {
  PENDING_UNCERTAIN = "pending_uncertain",
  COMMITTED = "committed",
  FAILED_CLEAN = "failed_clean",
  COMPENSATED = "compensated",
}

export interface ToolEffectRecord {
  readonly effect_id: string;
  readonly run_id: string;
  readonly thread_id: string;
  readonly step: number;
  readonly tool_name: string;
  readonly idempotency_key: string;
  readonly action_digest: string;
  status: ToolEffectStatus;
  result_summary: Record<string, unknown> | null;
  readonly recorded_at_utc: Date;
}

export interface RecoveryInspection {
  readonly thread_id: string;
  readonly safe_to_auto_replay: boolean;
  readonly uncertain_effect_ids: readonly string[];
  readonly committed_effect_ids: readonly string[];
  readonly reason: string;
}

export class EffectLedger {
  private readonly clock: ClockPort;
  private readonly records = new Map<string, ToolEffectRecord>();
  private db: DatabaseSync | null = null;

  public constructor(options: { clock?: ClockPort | null; sqlitePath?: string | null } = {}) {
    this.clock = options.clock ?? new SystemClock();
    if (options.sqlitePath) {
      this.db = openFencingSqlite(options.sqlitePath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS meowflow_effects (
          effect_id TEXT PRIMARY KEY,
          thread_id TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_meowflow_effects_thread ON meowflow_effects(thread_id);
      `);
      const rows = this.db.prepare("SELECT payload_json FROM meowflow_effects").all() as Array<{
        payload_json: string;
      }>;
      for (const row of rows) {
        const rec = EffectLedger.parseRecord(row.payload_json);
        this.records.set(rec.effect_id, rec);
      }
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private static parseRecord(raw: string): ToolEffectRecord {
    const obj = JSON.parse(raw) as Record<string, unknown>;
    return {
      effect_id: String(obj["effect_id"]),
      run_id: String(obj["run_id"]),
      thread_id: String(obj["thread_id"]),
      step: Number(obj["step"]),
      tool_name: String(obj["tool_name"]),
      idempotency_key: String(obj["idempotency_key"]),
      action_digest: String(obj["action_digest"]),
      status: obj["status"] as ToolEffectStatus,
      result_summary: (obj["result_summary"] as Record<string, unknown> | null) ?? null,
      recorded_at_utc: new Date(String(obj["recorded_at_utc"])),
    };
  }

  private persist(record: ToolEffectRecord): void {
    if (this.db === null) return;
    const payload = JSON.stringify({
      ...record,
      recorded_at_utc: record.recorded_at_utc.toISOString(),
    });
    this.db
      .prepare(
        "INSERT OR REPLACE INTO meowflow_effects (effect_id, thread_id, payload_json) VALUES (?, ?, ?)",
      )
      .run(record.effect_id, record.thread_id, payload);
  }

  private reloadThread(threadId: string): ToolEffectRecord[] {
    if (this.db === null) {
      return [...this.records.values()].filter((r) => r.thread_id === threadId);
    }
    const rows = this.db
      .prepare("SELECT payload_json FROM meowflow_effects WHERE thread_id = ?")
      .all(threadId) as Array<{ payload_json: string }>;
    const out: ToolEffectRecord[] = [];
    for (const row of rows) {
      const rec = EffectLedger.parseRecord(row.payload_json);
      this.records.set(rec.effect_id, rec);
      out.push(rec);
    }
    return out;
  }

  public beginEffect(options: {
    effectId: string;
    runId: string;
    threadId: string;
    step: number;
    toolName: string;
    idempotencyKey: string;
    arguments: Record<string, unknown>;
  }): ToolEffectRecord {
    const record: ToolEffectRecord = {
      effect_id: options.effectId,
      run_id: options.runId,
      thread_id: options.threadId,
      step: options.step,
      tool_name: options.toolName,
      idempotency_key: options.idempotencyKey,
      action_digest: sha256Hex({ tool_name: options.toolName, arguments: options.arguments }),
      status: ToolEffectStatus.PENDING_UNCERTAIN,
      result_summary: null,
      recorded_at_utc: this.clock.nowUtc(),
    };
    this.records.set(options.effectId, record);
    this.persist(record);
    return record;
  }

  public markCommitted(
    effectId: string,
    options: { resultSummary?: Record<string, unknown> | null } = {},
  ): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.COMMITTED;
    rec.result_summary = { ...(options.resultSummary ?? {}) };
    this.persist(rec);
    return rec;
  }

  public markFailedClean(effectId: string): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.FAILED_CLEAN;
    this.persist(rec);
    return rec;
  }

  public markCompensated(effectId: string): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.COMPENSATED;
    this.persist(rec);
    return rec;
  }

  public inspectRecovery(threadId: string): RecoveryInspection {
    const threadRecords = this.reloadThread(threadId);
    const uncertain = threadRecords
      .filter((r) => r.status === ToolEffectStatus.PENDING_UNCERTAIN)
      .map((r) => r.effect_id);
    const committed = threadRecords
      .filter((r) => r.status === ToolEffectStatus.COMMITTED)
      .map((r) => r.effect_id);
    if (uncertain.length > 0) {
      return Object.freeze({
        thread_id: threadId,
        safe_to_auto_replay: false,
        uncertain_effect_ids: Object.freeze(uncertain),
        committed_effect_ids: Object.freeze(committed),
        reason:
          `Thread '${threadId}' has ${uncertain.length} uncertain side effect(s); ` +
          "automatic replay forbidden to prevent duplicate external mutations.",
      });
    }
    return Object.freeze({
      thread_id: threadId,
      safe_to_auto_replay: true,
      uncertain_effect_ids: Object.freeze([]),
      committed_effect_ids: Object.freeze(committed),
      reason: "All recorded side effects are resolved; safe to resume.",
    });
  }

  public assertSafeToAdvance(threadId: string): void {
    const inspection = this.inspectRecovery(threadId);
    if (!inspection.safe_to_auto_replay) {
      throw new ApprovalIndeterminateError(inspection.reason);
    }
  }
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const prev = this.chain;
    this.chain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

const MAX_OUTBOX_ENTRIES = 50_000;
const MAX_GENERATION_HISTORY = 50_000;

export class IdempotencyOutbox {
  private readonly clock: ClockPort;
  private readonly maxEntries: number;
  private readonly committed = new Map<
    string,
    { action_digest: string; result: Record<string, unknown>; committed_at_utc: string }
  >();
  private readonly keyLocks = new Map<string, { lock: AsyncMutex; refs: number }>();
  private db: DatabaseSync | null = null;

  public constructor(
    options: { clock?: ClockPort | null; maxEntries?: number; sqlitePath?: string | null } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    const rawMax = options.maxEntries ?? MAX_OUTBOX_ENTRIES;
    this.maxEntries = Number.isFinite(rawMax) ? Math.max(64, Math.trunc(rawMax)) : MAX_OUTBOX_ENTRIES;
    if (options.sqlitePath) {
      this.db = openFencingSqlite(options.sqlitePath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS meowflow_outbox (
          idempotency_key TEXT PRIMARY KEY,
          action_digest TEXT NOT NULL,
          result_json TEXT NOT NULL,
          committed_at_utc TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'committed'
        );
      `);
      try {
        this.db.exec(
          "ALTER TABLE meowflow_outbox ADD COLUMN status TEXT NOT NULL DEFAULT 'committed';",
        );
      } catch {
        // column already exists
      }
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private cacheCommitted(
    idempotencyKey: string,
    entry: { action_digest: string; result: Record<string, unknown>; committed_at_utc: string },
  ): void {
    if (this.committed.has(idempotencyKey)) {
      this.committed.delete(idempotencyKey);
    } else if (this.committed.size >= this.maxEntries) {
      const oldest = this.committed.keys().next().value;
      if (oldest !== undefined) this.committed.delete(oldest);
    }
    this.committed.set(idempotencyKey, entry);
  }

  private loadKey(idempotencyKey: string): {
    action_digest: string;
    result: Record<string, unknown>;
    committed_at_utc: string;
  } | null {
    if (this.db !== null) {
      const row = this.db
        .prepare(
          "SELECT action_digest, result_json, committed_at_utc, status FROM meowflow_outbox WHERE idempotency_key = ?",
        )
        .get(idempotencyKey) as
        | {
            action_digest: string;
            result_json: string;
            committed_at_utc: string;
            status: string;
          }
        | undefined;
      if (!row || row.status !== "committed") return null;
      const entry = {
        action_digest: row.action_digest,
        result: JSON.parse(row.result_json) as Record<string, unknown>,
        committed_at_utc: row.committed_at_utc,
      };
      this.cacheCommitted(idempotencyKey, entry);
      return entry;
    }
    return this.committed.get(idempotencyKey) ?? null;
  }

  public hasKey(idempotencyKey: string): boolean {
    return this.loadKey(idempotencyKey) !== null;
  }

  public getResult(idempotencyKey: string): Record<string, unknown> | null {
    const entry = this.loadKey(idempotencyKey);
    return entry ? { ...entry.result } : null;
  }

  public async executeOnce(options: {
    idempotencyKey: string;
    actionDigest: string;
    fn: () => Promise<Record<string, unknown>> | Record<string, unknown>;
  }): Promise<[Record<string, unknown>, boolean]> {
    let entry = this.keyLocks.get(options.idempotencyKey);
    if (!entry) {
      entry = { lock: new AsyncMutex(), refs: 0 };
      this.keyLocks.set(options.idempotencyKey, entry);
    }
    entry.refs += 1;
    try {
      return await entry.lock.runExclusive(async () => {
        if (this.db !== null) {
          this.db.exec("BEGIN IMMEDIATE");
          let existingCommitted: {
            action_digest: string;
            result: Record<string, unknown>;
            committed_at_utc: string;
          } | null = null;
          try {
            const row = this.db
              .prepare(
                "SELECT action_digest, result_json, committed_at_utc, status FROM meowflow_outbox WHERE idempotency_key = ?",
              )
              .get(options.idempotencyKey) as
              | {
                  action_digest: string;
                  result_json: string;
                  committed_at_utc: string;
                  status: string;
                }
              | undefined;
            if (row !== undefined) {
              if (row.action_digest !== options.actionDigest) {
                this.db.exec("COMMIT");
                throw new WorkflowBlockedError(
                  `Idempotency key '${options.idempotencyKey}' reused with conflicting payload digest`,
                );
              }
              if (row.status === "in_progress") {
                this.db.exec("COMMIT");
                throw new WorkflowBlockedError(
                  `Idempotency key '${options.idempotencyKey}' is already in progress`,
                );
              }
              existingCommitted = {
                action_digest: row.action_digest,
                result: JSON.parse(row.result_json) as Record<string, unknown>,
                committed_at_utc: row.committed_at_utc,
              };
              this.db.exec("COMMIT");
            } else {
              const claimedAt = this.clock.nowUtc().toISOString();
              this.db
                .prepare(
                  "INSERT INTO meowflow_outbox (idempotency_key, action_digest, result_json, committed_at_utc, status) VALUES (?, ?, '{}', ?, 'in_progress')",
                )
                .run(options.idempotencyKey, options.actionDigest, claimedAt);
              this.db.exec("COMMIT");
            }
          } catch (err) {
            try {
              this.db.exec("ROLLBACK");
            } catch {
              // already committed or rolled back
            }
            throw err;
          }

          if (existingCommitted !== null) {
            this.cacheCommitted(options.idempotencyKey, existingCommitted);
            return [{ ...existingCommitted.result }, true];
          }

          let result: Record<string, unknown>;
          try {
            result = await options.fn();
          } catch (err) {
            if (this.db !== null) {
              this.db
                .prepare(
                  "DELETE FROM meowflow_outbox WHERE idempotency_key = ? AND status = 'in_progress'",
                )
                .run(options.idempotencyKey);
            }
            throw err;
          }

          const committedAt = this.clock.nowUtc().toISOString();
          if (this.db !== null) {
            this.db
              .prepare(
                "UPDATE meowflow_outbox SET result_json = ?, committed_at_utc = ?, status = 'committed' WHERE idempotency_key = ?",
              )
              .run(
                canonicalJsonBytes({ ...result }).toString("utf8"),
                committedAt,
                options.idempotencyKey,
              );
          }
          this.cacheCommitted(options.idempotencyKey, {
            action_digest: options.actionDigest,
            result: { ...result },
            committed_at_utc: committedAt,
          });
          return [{ ...result }, false];
        }

        const existing = this.committed.get(options.idempotencyKey) ?? null;
        if (existing !== null) {
          if (existing.action_digest !== options.actionDigest) {
            throw new WorkflowBlockedError(
              `Idempotency key '${options.idempotencyKey}' reused with conflicting payload digest`,
            );
          }
          return [{ ...existing.result }, true];
        }

        const result = await options.fn();
        const committedAt = this.clock.nowUtc().toISOString();
        this.cacheCommitted(options.idempotencyKey, {
          action_digest: options.actionDigest,
          result: { ...result },
          committed_at_utc: committedAt,
        });
        return [{ ...result }, false];
      });
    } finally {
      entry.refs -= 1;
      if (entry.refs <= 0 && this.keyLocks.get(options.idempotencyKey) === entry) {
        this.keyLocks.delete(options.idempotencyKey);
      }
    }
  }
}

export interface SagaStep {
  readonly step_name: string;
  readonly compensation_key?: string;
  readonly compensate: (compKey: string) => Promise<void> | void;
}

export interface ReconciliationItem {
  readonly run_id: string;
  readonly step_name: string;
  readonly compensation_key: string;
  readonly error: string;
  readonly recorded_at_utc: Date;
}

export class SagaOrchestrator {
  private readonly runId: string;
  private readonly clock: ClockPort;
  private readonly stack: Array<{
    step_name: string;
    compensation_key: string;
    compensate: (compKey: string) => Promise<void> | void;
  }> = [];
  private readonly inMemoryHandlers = new Map<
    string,
    (compKey: string) => Promise<void> | void
  >();
  private readonly stepNameCounts = new Map<string, number>();
  private readonly compensateMutex = new AsyncMutex();
  private readonly executedKeys = new Set<string>();
  public readonly compensated_steps: string[] = [];
  public readonly reconciliation_queue: ReconciliationItem[] = [];
  private db: DatabaseSync | null = null;

  public constructor(options: {
    runId: string;
    clock?: ClockPort | null;
    sqlitePath?: string | null;
  }) {
    this.runId = options.runId;
    this.clock = options.clock ?? new SystemClock();
    if (options.sqlitePath !== undefined && options.sqlitePath !== null) {
      this.db = openFencingSqlite(options.sqlitePath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS meowflow_saga_steps (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id TEXT NOT NULL,
          step_name TEXT NOT NULL,
          compensation_key TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'pending'
        );
        CREATE TABLE IF NOT EXISTS meowflow_saga_executed (
          compensation_key TEXT PRIMARY KEY,
          run_id TEXT NOT NULL,
          step_name TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meowflow_saga_reconciliation (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          run_id TEXT NOT NULL,
          step_name TEXT NOT NULL,
          compensation_key TEXT NOT NULL,
          error TEXT NOT NULL,
          recorded_at_utc TEXT NOT NULL
        );
      `);
      for (const r of this.db
        .prepare("SELECT step_name, COUNT(*) as cnt FROM meowflow_saga_steps WHERE run_id = ? GROUP BY step_name")
        .all(this.runId) as Array<{ step_name: string; cnt: number }>) {
        this.stepNameCounts.set(String(r.step_name), Number(r.cnt));
      }
      for (const r of this.db
        .prepare("SELECT compensation_key, step_name FROM meowflow_saga_executed WHERE run_id = ?")
        .all(this.runId) as Array<{ compensation_key: string; step_name: string }>) {
        this.executedKeys.add(String(r.compensation_key));
        this.compensated_steps.push(String(r.step_name));
      }
      for (const r of this.db
        .prepare(
          "SELECT run_id, step_name, compensation_key, error, recorded_at_utc FROM meowflow_saga_reconciliation WHERE run_id = ? ORDER BY id ASC",
        )
        .all(this.runId) as Array<{
        run_id: string;
        step_name: string;
        compensation_key: string;
        error: string;
        recorded_at_utc: string;
      }>) {
        this.reconciliation_queue.push(
          Object.freeze({
            run_id: String(r.run_id),
            step_name: String(r.step_name),
            compensation_key: String(r.compensation_key),
            error: String(r.error),
            recorded_at_utc: new Date(String(r.recorded_at_utc)),
          }),
        );
      }
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public pendingStepNames(): string[] {
    if (this.db !== null) {
      const rows = this.db
        .prepare(
          "SELECT step_name FROM meowflow_saga_steps WHERE run_id = ? AND status = 'pending' ORDER BY seq DESC",
        )
        .all(this.runId) as Array<{ step_name: string }>;
      return rows.map((r) => String(r.step_name));
    }
    return [...this.stack].reverse().map((s) => s.step_name);
  }

  public register(
    stepName: string,
    compensate: (compKey: string) => Promise<void> | void,
  ): void {
    const nextCount = (this.stepNameCounts.get(stepName) ?? 0) + 1;
    this.stepNameCounts.set(stepName, nextCount);
    const compKey =
      nextCount === 1
        ? `${this.runId}:comp_${stepName}`
        : `${this.runId}:comp_${stepName}#${nextCount}`;
    this.inMemoryHandlers.set(compKey, compensate);
    this.stack.push({ step_name: stepName, compensation_key: compKey, compensate });
    if (this.db !== null) {
      this.db
        .prepare(
          "INSERT INTO meowflow_saga_steps (run_id, step_name, compensation_key, status) VALUES (?, ?, ?, 'pending')",
        )
        .run(this.runId, stepName, compKey);
    }
  }

  public async compensateAll(
    options: { registry?: Record<string, (compKey: string) => Promise<void> | void> | null } = {},
  ): Promise<string[]> {
    return this.compensateMutex.runExclusive(async () => {
      const executedNow: string[] = [];
      const work: Array<
        readonly [string, string, ((compKey: string) => Promise<void> | void) | null]
      > = [];
      if (this.db !== null) {
        // Merge persisted DB pending steps with in-memory handlers (LIFO by seq DESC)
        this.stack.length = 0;
        const rows = this.db
          .prepare(
            "SELECT step_name, compensation_key FROM meowflow_saga_steps WHERE run_id = ? AND status = 'pending' ORDER BY seq DESC",
          )
          .all(this.runId) as Array<{ step_name: string; compensation_key: string }>;
        const registry = options.registry ?? null;
        for (const r of rows) {
          const sname = String(r.step_name);
          const compKey = String(r.compensation_key);
          const fn =
            this.inMemoryHandlers.get(compKey) ??
            (registry !== null && Object.hasOwn(registry, sname) ? (registry[sname] ?? null) : null);
          work.push([sname, compKey, fn]);
        }
      } else {
        while (this.stack.length > 0) {
          const step = this.stack.pop()!;
          work.push([step.step_name, step.compensation_key, step.compensate]);
        }
      }
      for (const [stepName, compKey, fn] of work) {
        if (this.executedKeys.has(compKey)) {
          continue;
        }
        try {
          if (!fn) throw new Error(`MISSING_COMPENSATION_HANDLER:${stepName}`);
          await fn(compKey);
          this.executedKeys.add(compKey);
          this.inMemoryHandlers.delete(compKey);
          this.compensated_steps.push(stepName);
          executedNow.push(stepName);
          if (this.db !== null) {
            this.db
              .prepare(
                "INSERT OR IGNORE INTO meowflow_saga_executed (compensation_key, run_id, step_name) VALUES (?, ?, ?)",
              )
              .run(compKey, this.runId, stepName);
            this.db
              .prepare(
                "UPDATE meowflow_saga_steps SET status = 'compensated' WHERE run_id = ? AND compensation_key = ?",
              )
              .run(this.runId, compKey);
          }
        } catch (err) {
          const item: ReconciliationItem = Object.freeze({
            run_id: this.runId,
            step_name: stepName,
            compensation_key: compKey,
            error: err instanceof Error ? err.message : String(err),
            recorded_at_utc: this.clock.nowUtc(),
          });
          this.reconciliation_queue.push(item);
          if (this.db !== null) {
            this.db
              .prepare(
                "UPDATE meowflow_saga_steps SET status = 'reconciliation_required' WHERE run_id = ? AND compensation_key = ?",
              )
              .run(this.runId, compKey);
            this.db
              .prepare(
                `INSERT INTO meowflow_saga_reconciliation (run_id, step_name, compensation_key, error, recorded_at_utc)
                 VALUES (?, ?, ?, ?, ?)`,
              )
              .run(
                item.run_id,
                item.step_name,
                item.compensation_key,
                item.error,
                item.recorded_at_utc.toISOString(),
              );
          }
        }
      }
      return executedNow;
    });
  }
}

interface LeaseRecord {
  thread_id: string;
  owner_id: string;
  generation: number;
  expires_at_ms: number;
}

export class GenerationFence {
  private readonly clock: ClockPort;
  private readonly leaseTtlSeconds: number;
  private readonly leases = new Map<string, LeaseRecord>();
  private readonly lastGeneration = new Map<string, number>();
  private db: DatabaseSync | null = null;

  public constructor(
    options: { clock?: ClockPort | null; leaseTtlSeconds?: number; sqlitePath?: string | null } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    const ttl = options.leaseTtlSeconds ?? 30.0;
    if (!Number.isFinite(ttl) || ttl <= 0) {
      throw new RangeError(`leaseTtlSeconds must be a finite number > 0, got ${String(ttl)}`);
    }
    this.leaseTtlSeconds = ttl;
    if (options.sqlitePath) {
      this.db = openFencingSqlite(options.sqlitePath);
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS meowflow_leases (
          thread_id TEXT PRIMARY KEY,
          owner_id TEXT,
          generation INTEGER NOT NULL,
          expires_at_ms INTEGER
        );
      `);
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private readDbLease(threadId: string): [LeaseRecord | null, number] {
    if (this.db === null) return [null, 0];
    const row = this.db
      .prepare("SELECT owner_id, generation, expires_at_ms FROM meowflow_leases WHERE thread_id = ?")
      .get(threadId) as
      | { owner_id: string | null; generation: number; expires_at_ms: number | null }
      | undefined;
    if (!row) return [null, 0];
    const gen = Number(row.generation);
    if (row.owner_id === null || row.expires_at_ms === null) {
      return [null, gen];
    }
    return [
      {
        thread_id: threadId,
        owner_id: String(row.owner_id),
        generation: gen,
        expires_at_ms: Number(row.expires_at_ms),
      },
      gen,
    ];
  }

  public acquire(options: { threadId: string; ownerId: string }): number {
    const nowMs = this.clock.nowUtc().getTime();
    if (this.db !== null) {
      this.db.exec("BEGIN IMMEDIATE");
      try {
        const [existing, lastGen] = this.readDbLease(options.threadId);
        if (
          existing !== null &&
          existing.owner_id !== options.ownerId &&
          existing.expires_at_ms > nowMs
        ) {
          throw new WorkflowBlockedError(
            `Thread '${options.threadId}' is actively owned by '${existing.owner_id}' ` +
              `(generation=${existing.generation}) until ${new Date(existing.expires_at_ms).toISOString()}`,
          );
        }
        const nextGen = Math.max(existing !== null ? existing.generation : 0, lastGen) + 1;
        const expiresAtMs = Math.round(nowMs + this.leaseTtlSeconds * 1000);
        this.db
          .prepare(
            "INSERT OR REPLACE INTO meowflow_leases (thread_id, owner_id, generation, expires_at_ms) VALUES (?, ?, ?, ?)",
          )
          .run(options.threadId, options.ownerId, nextGen, expiresAtMs);
        this.db.exec("COMMIT");
        this.lastGeneration.set(options.threadId, nextGen);
        this.leases.set(options.threadId, {
          thread_id: options.threadId,
          owner_id: options.ownerId,
          generation: nextGen,
          expires_at_ms: expiresAtMs,
        });
        return nextGen;
      } catch (err) {
        try {
          this.db.exec("ROLLBACK");
        } catch {
          // ignore rollback error
        }
        throw err;
      }
    }

    const existing = this.leases.get(options.threadId);
    if (existing !== undefined && existing.owner_id !== options.ownerId && existing.expires_at_ms > nowMs) {
      throw new WorkflowBlockedError(
        `Thread '${options.threadId}' is actively owned by '${existing.owner_id}' ` +
          `(generation=${existing.generation}) until ${new Date(existing.expires_at_ms).toISOString()}`,
      );
    }
    const prevGen = Math.max(
      existing !== undefined ? existing.generation : 0,
      this.lastGeneration.get(options.threadId) ?? 0,
    );
    const nextGen = prevGen + 1;
    if (!this.lastGeneration.has(options.threadId) && this.lastGeneration.size >= MAX_GENERATION_HISTORY) {
      const oldest = this.lastGeneration.keys().next().value;
      if (oldest !== undefined) this.lastGeneration.delete(oldest);
    }
    this.lastGeneration.set(options.threadId, nextGen);
    this.leases.set(options.threadId, {
      thread_id: options.threadId,
      owner_id: options.ownerId,
      generation: nextGen,
      expires_at_ms: nowMs + this.leaseTtlSeconds * 1000,
    });
    return nextGen;
  }

  public renew(options: { threadId: string; ownerId: string; generation: number }): void {
    const nowMs = this.clock.nowUtc().getTime();
    const newExp = Math.round(nowMs + this.leaseTtlSeconds * 1000);
    if (this.db !== null) {
      const info = this.db
        .prepare(
          "UPDATE meowflow_leases SET expires_at_ms = ? WHERE thread_id = ? AND owner_id = ? AND generation = ? AND expires_at_ms > ?",
        )
        .run(newExp, options.threadId, options.ownerId, options.generation, nowMs);
      if (info.changes !== 1) {
        this.assertValid(options);
        throw new WorkflowBlockedError(
          `Failed to renew generation lease for thread '${options.threadId}'`,
        );
      }
    } else {
      this.assertValid(options);
    }
    const lease = this.leases.get(options.threadId);
    if (lease) {
      lease.expires_at_ms = newExp;
    }
  }

  public assertValid(options: { threadId: string; ownerId: string; generation: number }): void {
    const current = this.db !== null ? this.readDbLease(options.threadId)[0] : (this.leases.get(options.threadId) ?? null);
    if (!current) {
      throw new WorkflowBlockedError(`No active generation lease for thread '${options.threadId}'`);
    }
    if (current.owner_id !== options.ownerId || current.generation !== options.generation) {
      throw new WorkflowBlockedError(
        `Stale generation fence for thread '${options.threadId}': ` +
          `got (${options.ownerId}, gen=${options.generation}), active is (${current.owner_id}, gen=${current.generation})`,
      );
    }
    const nowMs = this.clock.nowUtc().getTime();
    if (current.expires_at_ms <= nowMs) {
      throw new WorkflowBlockedError(
        `Expired generation lease for thread '${options.threadId}': ` +
          `expired at ${new Date(current.expires_at_ms).toISOString()} <= ${new Date(nowMs).toISOString()}`,
      );
    }
  }

  public release(options: { threadId: string; ownerId: string; generation: number }): void {
    if (this.db !== null) {
      this.db
        .prepare(
          "UPDATE meowflow_leases SET owner_id = NULL, expires_at_ms = NULL WHERE thread_id = ? AND owner_id = ? AND generation = ?",
        )
        .run(options.threadId, options.ownerId, options.generation);
    }
    const current = this.leases.get(options.threadId);
    if (
      current !== undefined &&
      current.owner_id === options.ownerId &&
      current.generation === options.generation
    ) {
      this.leases.delete(options.threadId);
    }
  }
}

export enum SlaAction {
  NONE = "none",
  REMIND = "remind",
  ESCALATE = "escalate",
  FAIL_CLOSED_CANCEL = "fail_closed_cancel",
}

export interface SlaTimerPolicy {
  readonly remind_after_hours: number;
  readonly escalate_after_hours: number;
  readonly cancel_after_hours: number;
}

export function createSlaTimerPolicy(
  input: {
    remind_after_hours?: number;
    escalate_after_hours?: number;
    cancel_after_hours?: number;
  } = {},
): SlaTimerPolicy {
  const remind = input.remind_after_hours ?? 4.0;
  const escalate = input.escalate_after_hours ?? 12.0;
  const cancel = input.cancel_after_hours ?? 24.0;
  if (remind <= 0 || escalate <= 0 || cancel <= 0) {
    throw new Error("SLA hours must be > 0");
  }
  return Object.freeze({
    remind_after_hours: remind,
    escalate_after_hours: escalate,
    cancel_after_hours: cancel,
  });
}

export interface SlaTicketState {
  readonly ticket_id: string;
  readonly created_at_utc: Date;
  reminded: boolean;
  escalated: boolean;
  cancelled: boolean;
}

export class SlaTimerEvaluator {
  private readonly policy: SlaTimerPolicy;
  private readonly clock: ClockPort;
  private readonly tickets = new Map<string, SlaTicketState>();

  public constructor(options: { policy?: SlaTimerPolicy | null; clock?: ClockPort | null } = {}) {
    this.policy = options.policy ?? createSlaTimerPolicy();
    this.clock = options.clock ?? new SystemClock();
  }

  public registerTicket(ticketId: string): SlaTicketState {
    const state: SlaTicketState = {
      ticket_id: ticketId,
      created_at_utc: this.clock.nowUtc(),
      reminded: false,
      escalated: false,
      cancelled: false,
    };
    this.tickets.set(ticketId, state);
    return state;
  }

  public evaluate(ticketId: string): SlaAction {
    const state = this.tickets.get(ticketId);
    if (!state) throw new Error(`Unknown SLA ticket '${ticketId}'`);
    if (state.cancelled) {
      return SlaAction.NONE;
    }
    const elapsedHours =
      (this.clock.nowUtc().getTime() - state.created_at_utc.getTime()) / 3_600_000.0;
    if (elapsedHours >= this.policy.cancel_after_hours) {
      state.cancelled = true;
      return SlaAction.FAIL_CLOSED_CANCEL;
    }
    if (elapsedHours >= this.policy.escalate_after_hours && !state.escalated) {
      state.escalated = true;
      return SlaAction.ESCALATE;
    }
    if (elapsedHours >= this.policy.remind_after_hours && !state.reminded) {
      state.reminded = true;
      return SlaAction.REMIND;
    }
    return SlaAction.NONE;
  }
}
