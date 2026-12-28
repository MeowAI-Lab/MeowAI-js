/**
 * Zero-Docker SQLite WAL Checkpointer + Cross-Process SHA-256 WorkflowJournal (native `node:sqlite`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { CoreWorkflowJournal } from "@meowai/core";

import { PolicyDeniedError, WorkflowBlockedError } from "../../domain/errors.js";
import {
  type ClockPort,
  SystemClock,
  canonicalJsonBytes,
  sha256Hex,
} from "../../domain/ports.js";
import {
  type CheckpointFieldCipher,
  type CheckpointRecord,
  type DurableExecutionBackend,
  type PendingWriteRecord,
  createCheckpointRecord,
  createPendingWriteRecord,
} from "./base.js";

const SQLITE_SCHEMA = `
CREATE TABLE IF NOT EXISTS checkpoints (
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    parent_checkpoint_id TEXT,
    step INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    next_nodes_json TEXT NOT NULL,
    topology_hash TEXT NOT NULL,
    pending_interrupt_json TEXT,
    generation INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(thread_id, checkpoint_id)
);

CREATE TABLE IF NOT EXISTS checkpoint_writes (
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    writes_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY(thread_id, checkpoint_id, task_id)
);

CREATE TABLE IF NOT EXISTS delta_logs (
    thread_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    step INTEGER NOT NULL,
    delta_json TEXT NOT NULL,
    seq INTEGER PRIMARY KEY AUTOINCREMENT
);

CREATE TABLE IF NOT EXISTS thread_blocks (
    thread_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patched_markers (
    thread_id TEXT NOT NULL,
    change_id TEXT NOT NULL,
    PRIMARY KEY(thread_id, change_id)
);
`;

export class SQLiteCheckpointer implements DurableExecutionBackend {
  public readonly backend_name = "sqlite_checkpointer";
  private readonly dbPath: string;
  private readonly clock: ClockPort;
  private readonly fieldCipher: CheckpointFieldCipher | null;
  private readonly conn: DatabaseSync;
  private closed = false;

  public constructor(
    dbPath = ":memory:",
    options: { clock?: ClockPort | null; fieldCipher?: CheckpointFieldCipher | null } = {},
  ) {
    this.dbPath = dbPath;
    this.clock = options.clock ?? new SystemClock();
    this.fieldCipher = options.fieldCipher ?? null;
    if (this.dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(this.dbPath)), { recursive: true });
    }
    this.conn = new DatabaseSync(this.dbPath);
    if (this.dbPath !== ":memory:") {
      this.conn.exec("PRAGMA journal_mode=WAL;");
    }
    this.conn.exec("PRAGMA busy_timeout = 5000;");
    this.conn.exec("PRAGMA synchronous=NORMAL;");
    this.conn.exec(SQLITE_SCHEMA);
  }

  public get is_in_memory(): boolean {
    return this.dbPath === ":memory:";
  }

  public close(): void {
    if (!this.closed) {
      this.closed = true;
      this.conn.close();
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private rowToRecord(row: Record<string, unknown>): CheckpointRecord {
    const pendingRaw = row["pending_interrupt_json"];
    const rec = createCheckpointRecord({
      thread_id: String(row["thread_id"]),
      checkpoint_id: String(row["checkpoint_id"]),
      parent_checkpoint_id:
        row["parent_checkpoint_id"] !== null && row["parent_checkpoint_id"] !== undefined
          ? String(row["parent_checkpoint_id"])
          : null,
      step: Number(row["step"]),
      state: JSON.parse(String(row["state_json"])) as Record<string, unknown>,
      next_nodes: JSON.parse(String(row["next_nodes_json"])) as string[],
      topology_hash: String(row["topology_hash"]),
      pending_interrupt:
        pendingRaw !== null && pendingRaw !== undefined
          ? (JSON.parse(String(pendingRaw)) as Record<string, unknown>)
          : null,
      generation: Number(row["generation"]),
      created_at_utc: new Date(String(row["created_at_utc"])),
    });
    return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(rec) : rec;
  }

  public async saveCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    step: number;
    state: Record<string, unknown>;
    parentCheckpointId?: string | null;
  }): Promise<void> {
    const record = createCheckpointRecord({
      thread_id: options.threadId,
      checkpoint_id: options.checkpointId,
      parent_checkpoint_id: options.parentCheckpointId ?? null,
      step: options.step,
      state: options.state,
      created_at_utc: this.clock.nowUtc(),
    });
    await this.saveCheckpointRecord(record);
  }

  public async loadLatestCheckpoint(options: {
    threadId: string;
  }): Promise<Record<string, unknown> | null> {
    const record = await this.loadLatestRecord(options);
    return record ? structuredClone(record.state) : null;
  }

  public async saveCheckpointRecord(record: CheckpointRecord): Promise<void> {
    const toStore = this.fieldCipher !== null ? this.fieldCipher.encryptRecord(record) : record;
    this.conn
      .prepare(
        `
        INSERT OR REPLACE INTO checkpoints (
          thread_id, checkpoint_id, parent_checkpoint_id, step,
          state_json, next_nodes_json, topology_hash,
          pending_interrupt_json, generation, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `,
      )
      .run(
        toStore.thread_id,
        toStore.checkpoint_id,
        toStore.parent_checkpoint_id,
        toStore.step,
        canonicalJsonBytes(toStore.state).toString("utf8"),
        canonicalJsonBytes([...toStore.next_nodes]).toString("utf8"),
        toStore.topology_hash,
        toStore.pending_interrupt !== null
          ? canonicalJsonBytes(toStore.pending_interrupt).toString("utf8")
          : null,
        toStore.generation,
        toStore.created_at_utc.toISOString(),
      );
  }

  public async loadLatestRecord(options: { threadId: string }): Promise<CheckpointRecord | null> {
    const row = this.conn
      .prepare("SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq DESC LIMIT 1")
      .get(options.threadId) as Record<string, unknown> | undefined;
    return row ? this.rowToRecord(row) : null;
  }

  public async loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<CheckpointRecord | null> {
    const row = this.conn
      .prepare("SELECT * FROM checkpoints WHERE thread_id = ? AND checkpoint_id = ? LIMIT 1")
      .get(options.threadId, options.checkpointId) as Record<string, unknown> | undefined;
    return row ? this.rowToRecord(row) : null;
  }

  public async listHistory(options: { threadId: string }): Promise<CheckpointRecord[]> {
    const rows = this.conn
      .prepare("SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq ASC")
      .all(options.threadId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.rowToRecord(r));
  }

  public async putWrites(record: PendingWriteRecord): Promise<void> {
    const stored = this.fieldCipher ? this.fieldCipher.encryptWrites(record) : record;
    this.conn
      .prepare(
        `
        INSERT OR REPLACE INTO checkpoint_writes (
          thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?)
        `,
      )
      .run(
        stored.thread_id,
        stored.checkpoint_id,
        stored.task_id,
        stored.node_name,
        canonicalJsonBytes(stored.writes).toString("utf8"),
        stored.created_at_utc.toISOString(),
      );
  }

  public async loadWrites(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<PendingWriteRecord[]> {
    const rows = this.conn
      .prepare(
        "SELECT * FROM checkpoint_writes WHERE thread_id = ? AND checkpoint_id = ? ORDER BY task_id ASC",
      )
      .all(options.threadId, options.checkpointId) as Array<Record<string, unknown>>;
    return rows.map((r) => {
      const rec = createPendingWriteRecord({
        thread_id: String(r["thread_id"]),
        checkpoint_id: String(r["checkpoint_id"]),
        task_id: String(r["task_id"]),
        node_name: String(r["node_name"]),
        writes: JSON.parse(String(r["writes_json"])) as Record<string, unknown>,
        created_at_utc: new Date(String(r["created_at_utc"])),
      });
      return this.fieldCipher ? this.fieldCipher.decryptWrites(rec) : rec;
    });
  }

  public async appendDelta(options: {
    threadId: string;
    channelName: string;
    step: number;
    deltaItems: readonly unknown[];
  }): Promise<void> {
    const storedItems = this.fieldCipher
      ? this.fieldCipher.encryptDeltaItems({
          threadId: options.threadId,
          channelName: options.channelName,
          items: options.deltaItems,
        })
      : [...options.deltaItems];
    this.conn
      .prepare(
        "INSERT INTO delta_logs (thread_id, channel_name, step, delta_json) VALUES (?, ?, ?, ?)",
      )
      .run(
        options.threadId,
        options.channelName,
        options.step,
        canonicalJsonBytes(storedItems).toString("utf8"),
      );
  }

  public async loadDeltas(options: {
    threadId: string;
    channelName: string;
    afterStep?: number;
  }): Promise<Array<[number, unknown[]]>> {
    const rows = this.conn
      .prepare(
        "SELECT step, delta_json FROM delta_logs WHERE thread_id = ? AND channel_name = ? AND step > ? ORDER BY seq ASC",
      )
      .all(options.threadId, options.channelName, options.afterStep ?? -1) as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => {
      const parsed = JSON.parse(String(r["delta_json"])) as unknown[];
      const items = this.fieldCipher
        ? this.fieldCipher.decryptDeltaItems({
            threadId: options.threadId,
            channelName: options.channelName,
            items: parsed,
          })
        : parsed;
      return [Number(r["step"]), items];
    });
  }

  public async copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string> {
    this.conn.exec("BEGIN IMMEDIATE;");
    try {
      const blocked = this.conn
        .prepare("SELECT reason FROM thread_blocks WHERE thread_id = ?")
        .get(options.sourceThreadId) as Record<string, unknown> | undefined;
      if (blocked) {
        throw new WorkflowBlockedError(
          `Cannot fork blocked thread '${options.sourceThreadId}': ${String(blocked["reason"])}`,
        );
      }
      const rows = this.conn
        .prepare("SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq ASC")
        .all(options.sourceThreadId) as Array<Record<string, unknown>>;
      if (rows.length === 0) {
        throw new Error(`Source thread '${options.sourceThreadId}' has no checkpoints`);
      }

      const copiedRows: Array<Record<string, unknown>> = [];
      let foundTarget = options.upToCheckpointId == null;
      for (const row of rows) {
        copiedRows.push(row);
        if (
          options.upToCheckpointId != null &&
          String(row["checkpoint_id"]) === options.upToCheckpointId
        ) {
          foundTarget = true;
          break;
        }
      }
      if (!foundTarget) {
        throw new Error(
          `Checkpoint '${options.upToCheckpointId}' not found in thread '${options.sourceThreadId}'`,
        );
      }

      const idMap = new Map<string, string>();
      let lastNewCp = "";
      const insertCp = this.conn.prepare(`
        INSERT INTO checkpoints (
          thread_id, checkpoint_id, parent_checkpoint_id, step,
          state_json, next_nodes_json, topology_hash,
          pending_interrupt_json, generation, created_at_utc
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (let idx = 0; idx < copiedRows.length; idx += 1) {
        const row = copiedRows[idx]!;
        const oldCp = String(row["checkpoint_id"]);
        const newCp = `${options.targetThreadId}_cp_${String(idx + 1).padStart(4, "0")}`;
        idMap.set(oldCp, newCp);
        const oldParent = row["parent_checkpoint_id"];
        const newParent =
          oldParent !== null && oldParent !== undefined
            ? (idMap.get(String(oldParent)) ?? null)
            : null;
        insertCp.run(
          options.targetThreadId,
          newCp,
          newParent,
          Number(row["step"]),
          String(row["state_json"]),
          String(row["next_nodes_json"]),
          String(row["topology_hash"]),
          row["pending_interrupt_json"] !== undefined && row["pending_interrupt_json"] !== null
            ? String(row["pending_interrupt_json"])
            : null,
          1,
          String(row["created_at_utc"]),
        );
        lastNewCp = newCp;
      }

      const maxStep = Number(copiedRows[copiedRows.length - 1]!["step"]);
      const deltaRows = this.conn
        .prepare(
          "SELECT channel_name, step, delta_json FROM delta_logs WHERE thread_id = ? AND step <= ? ORDER BY seq ASC",
        )
        .all(options.sourceThreadId, maxStep) as Array<Record<string, unknown>>;
      const insertDelta = this.conn.prepare(
        "INSERT INTO delta_logs (thread_id, channel_name, step, delta_json) VALUES (?, ?, ?, ?)",
      );
      for (const dr of deltaRows) {
        insertDelta.run(
          options.targetThreadId,
          String(dr["channel_name"]),
          Number(dr["step"]),
          String(dr["delta_json"]),
        );
      }
      const markerRows = this.conn
        .prepare("SELECT change_id FROM patched_markers WHERE thread_id = ?")
        .all(options.sourceThreadId) as Array<Record<string, unknown>>;
      const insertMarker = this.conn.prepare(
        "INSERT OR IGNORE INTO patched_markers (thread_id, change_id) VALUES (?, ?)",
      );
      for (const mr of markerRows) {
        insertMarker.run(options.targetThreadId, String(mr["change_id"]));
      }

      this.conn.exec("COMMIT;");
      return lastNewCp;
    } catch (err) {
      try {
        this.conn.exec("ROLLBACK;");
      } catch {
        // ignore rollback error if transaction is already closed
      }
      throw err;
    }
  }

  public async markLineageBlocked(options: { threadId: string; reason: string }): Promise<void> {
    this.conn
      .prepare("INSERT OR REPLACE INTO thread_blocks (thread_id, reason) VALUES (?, ?)")
      .run(options.threadId, options.reason);
  }

  public async isLineageBlocked(options: { threadId: string }): Promise<[boolean, string]> {
    const row = this.conn
      .prepare("SELECT reason FROM thread_blocks WHERE thread_id = ?")
      .get(options.threadId) as Record<string, unknown> | undefined;
    return row ? [true, String(row["reason"])] : [false, ""];
  }

  public async recordPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    const info = this.conn
      .prepare("INSERT OR IGNORE INTO patched_markers (thread_id, change_id) VALUES (?, ?)")
      .run(options.threadId, options.changeId);
    return Number(info.changes) > 0;
  }

  public async hasPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    const row = this.conn
      .prepare("SELECT 1 FROM patched_markers WHERE thread_id = ? AND change_id = ?")
      .get(options.threadId, options.changeId);
    return row !== undefined;
  }
}

export function journalEntryKey(options: {
  kind: string;
  label: string;
  payload: unknown;
}): string {
  return sha256Hex({ kind: options.kind, label: options.label, payload: options.payload });
}

const ACTIVE_FLOW_JOURNAL_LOCKS = new Set<string>();
const SAFE_RUN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export class WorkflowJournal {
  private readonly dir: string;
  private readonly runId: string;
  private readonly lockPath: string;
  private readonly journalPath: string;
  private readonly snapshotPath: string;
  private lockDb: DatabaseSync | null = null;

  public constructor(journalDir: string, runId: string) {
    if (!SAFE_RUN_ID_RE.test(runId)) {
      throw new PolicyDeniedError(
        `Invalid WorkflowJournal runId '${runId}': must match /^[A-Za-z0-9_-]{1,128}$/.`,
        { ruleId: "INVALID_RUN_ID" },
      );
    }
    this.dir = path.resolve(journalDir);
    this.runId = runId;
    fs.mkdirSync(this.dir, { recursive: true });
    this.lockPath = path.join(this.dir, `${runId}.lock`);
    this.journalPath = path.join(this.dir, `${runId}.journal.jsonl`);
    this.snapshotPath = path.join(this.dir, `${runId}.snapshot.json`);
  }

  public [Symbol.dispose](): void {
    this.releaseExclusiveLock();
  }

  public acquireExclusiveLock(): void {
    if (this.lockDb !== null) return;
    if (ACTIVE_FLOW_JOURNAL_LOCKS.has(this.lockPath)) {
      throw new WorkflowBlockedError(
        `Concurrent resume blocked: WorkflowJournal lock held for '${this.runId}'`,
      );
    }
    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(this.lockPath);
      db.exec("PRAGMA busy_timeout = 0;");
      db.exec("CREATE TABLE IF NOT EXISTS _journal_lock (id INTEGER PRIMARY KEY);");
      db.exec("BEGIN EXCLUSIVE;");
      ACTIVE_FLOW_JOURNAL_LOCKS.add(this.lockPath);
      this.lockDb = db;
    } catch {
      if (db !== null) {
        try {
          db.close();
        } catch {
          // ignore
        }
      }
      throw new WorkflowBlockedError(
        `Concurrent resume blocked: WorkflowJournal lock held for '${this.runId}'`,
      );
    }
  }

  public releaseExclusiveLock(): void {
    if (this.lockDb !== null) {
      const db = this.lockDb;
      this.lockDb = null;
      try {
        db.exec("COMMIT;");
      } catch {
        try {
          db.exec("ROLLBACK;");
        } catch {
          // ignore
        }
      } finally {
        try {
          db.close();
        } finally {
          ACTIVE_FLOW_JOURNAL_LOCKS.delete(this.lockPath);
        }
      }
    }
  }

  public appendResult(options: { key: string; result: unknown }): void {
    const line = `${canonicalJsonBytes({ key: options.key, result: options.result }).toString("utf8")}\n`;
    const fd = fs.openSync(this.journalPath, "a", 0o600);
    try {
      fs.writeSync(fd, line, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  public runCached<T>(options: { key: string; fn: () => T }): readonly [T, boolean] {
    const entries = this.loadEntries();
    if (Object.hasOwn(entries, options.key)) {
      return [entries[options.key] as T, true];
    }
    const result = options.fn();
    this.appendResult({ key: options.key, result });
    return [result, false];
  }

  public async arunCached<T>(options: {
    key: string;
    fn: () => Promise<T> | T;
  }): Promise<readonly [T, boolean]> {
    const entries = this.loadEntries();
    if (Object.hasOwn(entries, options.key)) {
      return [entries[options.key] as T, true];
    }
    const result = await options.fn();
    this.appendResult({ key: options.key, result });
    return [result, false];
  }

  public loadEntries(): Record<string, unknown> {
    if (!fs.existsSync(this.journalPath)) {
      return {};
    }
    const entries: Record<string, unknown> = {};
    for (const line of fs.readFileSync(this.journalPath, "utf8").split(/\r?\n/)) {
      if (!line.trim()) continue;
      const item = JSON.parse(line) as { key: string; result: unknown };
      entries[String(item.key)] = item.result;
    }
    return entries;
  }

  public writeAtomicSnapshot(state: Record<string, unknown>): void {
    const suffix = crypto.randomBytes(8).toString("hex");
    const tmpPath = path.join(this.dir, `${this.runId}.snapshot.tmp.${process.pid}.${suffix}`);
    const payload = canonicalJsonBytes(state).toString("utf8");
    const flags =
      fs.constants.O_WRONLY |
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(tmpPath, flags, 0o600);
    try {
      fs.writeSync(fd, payload, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, this.snapshotPath);
  }

  public readSnapshot(): Record<string, unknown> | null {
    if (!fs.existsSync(this.snapshotPath)) {
      return null;
    }
    return JSON.parse(fs.readFileSync(this.snapshotPath, "utf8")) as Record<string, unknown>;
  }
}

export function journalStepCacheKey(options: {
  kind: string;
  label: string;
  prompt?: string;
  schema?: unknown;
}): string {
  return CoreWorkflowJournal.stepCacheKey(options);
}
