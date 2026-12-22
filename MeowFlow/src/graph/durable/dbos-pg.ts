/**
 * DBOS / PostgreSQL 16 native durable execution adapter & production RLS schema.
 */

import crypto from "node:crypto";

import { WorkflowBlockedError } from "../../domain/errors.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import {
  type CheckpointRecord,
  type DurableExecutionBackend,
  type PendingWriteRecord,
  createCheckpointRecord,
  createPendingWriteRecord,
} from "./base.js";

export const DBOS_PG16_SCHEMA_SQL = `
-- MeowFlow DBOS-compatible PostgreSQL 16 Durable Execution Schema (with full tenant RLS + Advisory Locks)
CREATE TABLE IF NOT EXISTS meowflow_checkpoints (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    parent_checkpoint_id TEXT,
    step INTEGER NOT NULL,
    state_json JSONB NOT NULL,
    next_nodes_json JSONB NOT NULL,
    topology_hash TEXT NOT NULL,
    pending_interrupt_json JSONB,
    generation BIGINT NOT NULL DEFAULT 1,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    seq BIGSERIAL PRIMARY KEY,
    UNIQUE(tenant_id, thread_id, checkpoint_id)
);

CREATE TABLE IF NOT EXISTS meowflow_checkpoint_writes (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    writes_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, thread_id, checkpoint_id, task_id)
);

CREATE TABLE IF NOT EXISTS meowflow_delta_logs (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    step INTEGER NOT NULL,
    delta_json JSONB NOT NULL,
    seq BIGSERIAL PRIMARY KEY
);
CREATE INDEX IF NOT EXISTS idx_meowflow_delta_logs_tenant_thread
    ON meowflow_delta_logs (tenant_id, thread_id, channel_name, step);

CREATE TABLE IF NOT EXISTS meowflow_outbox_idempotency (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    idempotency_key TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    result_json JSONB NOT NULL,
    committed_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS meowflow_thread_blocks (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    blocked_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, thread_id)
);

CREATE TABLE IF NOT EXISTS meowflow_patched_markers (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    change_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id, thread_id, change_id)
);

ALTER TABLE meowflow_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_checkpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_checkpoints_tenant_isolation ON meowflow_checkpoints;
CREATE POLICY meowflow_checkpoints_tenant_isolation ON meowflow_checkpoints
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_checkpoint_writes ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_checkpoint_writes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_checkpoint_writes_tenant_isolation ON meowflow_checkpoint_writes;
CREATE POLICY meowflow_checkpoint_writes_tenant_isolation ON meowflow_checkpoint_writes
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_delta_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_delta_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_delta_logs_tenant_isolation ON meowflow_delta_logs;
CREATE POLICY meowflow_delta_logs_tenant_isolation ON meowflow_delta_logs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_outbox_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_outbox_idempotency FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_outbox_idempotency_tenant_isolation ON meowflow_outbox_idempotency;
CREATE POLICY meowflow_outbox_idempotency_tenant_isolation ON meowflow_outbox_idempotency
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_thread_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_thread_blocks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_thread_blocks_tenant_isolation ON meowflow_thread_blocks;
CREATE POLICY meowflow_thread_blocks_tenant_isolation ON meowflow_thread_blocks
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_patched_markers ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_patched_markers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_patched_markers_tenant_isolation ON meowflow_patched_markers;
CREATE POLICY meowflow_patched_markers_tenant_isolation ON meowflow_patched_markers
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
`;

export function pgAdvisoryLockKey(threadId: string, tenantId?: string): bigint {
  const input =
    tenantId !== undefined && tenantId.length > 0 ? `${tenantId}\0${threadId}` : threadId;
  const digest = crypto.createHash("sha256").update(input, "utf8").digest();
  return digest.readBigInt64BE(0);
}

export class DBOSPostgresRuntime implements DurableExecutionBackend {
  public readonly backend_name = "dbos_postgres";
  public readonly schema_sql = DBOS_PG16_SCHEMA_SQL;
  public readonly dsn: string | null;
  public readonly tenant_id: string;
  private readonly clock: ClockPort;
  private readonly checkpoints = new Map<string, CheckpointRecord[]>();
  private readonly writes = new Map<string, Map<string, PendingWriteRecord>>();
  private readonly deltas = new Map<string, Array<[number, unknown[]]>>();
  private readonly blocked = new Map<string, string>();
  private readonly patches = new Map<string, Set<string>>();
  public readonly advisory_locks_acquired: bigint[] = [];

  public constructor(
    options: { dsn?: string | null; tenantId?: string; clock?: ClockPort | null } = {},
  ) {
    this.dsn = options.dsn ?? null;
    this.tenant_id = options.tenantId ?? "tenant_default";
    this.clock = options.clock ?? new SystemClock();
  }

  private recordLock(threadId: string): bigint {
    const key = pgAdvisoryLockKey(`${this.tenant_id}\0${threadId}`);
    if (this.advisory_locks_acquired.length >= 10_000) {
      this.advisory_locks_acquired.shift();
    }
    this.advisory_locks_acquired.push(key);
    return key;
  }

  public async saveCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    step: number;
    state: Record<string, unknown>;
    parentCheckpointId?: string | null;
  }): Promise<void> {
    await this.saveCheckpointRecord(
      createCheckpointRecord({
        thread_id: options.threadId,
        checkpoint_id: options.checkpointId,
        parent_checkpoint_id: options.parentCheckpointId ?? null,
        step: options.step,
        state: options.state,
        created_at_utc: this.clock.nowUtc(),
      }),
    );
  }

  public async loadLatestCheckpoint(options: {
    threadId: string;
  }): Promise<Record<string, unknown> | null> {
    const rec = await this.loadLatestRecord(options);
    return rec ? structuredClone(rec.state) : null;
  }

  public async saveCheckpointRecord(record: CheckpointRecord): Promise<void> {
    this.recordLock(record.thread_id);
    const existing = this.checkpoints.get(record.thread_id) ?? [];
    const filtered = existing.filter((c) => c.checkpoint_id !== record.checkpoint_id);
    filtered.push(createCheckpointRecord(record));
    this.checkpoints.set(record.thread_id, filtered);
  }

  public async loadLatestRecord(options: { threadId: string }): Promise<CheckpointRecord | null> {
    const bucket = this.checkpoints.get(options.threadId);
    if (!bucket || bucket.length === 0) return null;
    return createCheckpointRecord(bucket[bucket.length - 1]!);
  }

  public async loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<CheckpointRecord | null> {
    for (const rec of this.checkpoints.get(options.threadId) ?? []) {
      if (rec.checkpoint_id === options.checkpointId) {
        return createCheckpointRecord(rec);
      }
    }
    return null;
  }

  public async listHistory(options: { threadId: string }): Promise<CheckpointRecord[]> {
    return (this.checkpoints.get(options.threadId) ?? []).map((r) => createCheckpointRecord(r));
  }

  public async putWrites(record: PendingWriteRecord): Promise<void> {
    this.recordLock(record.thread_id);
    const k = `${record.thread_id}\0${record.checkpoint_id}`;
    let bucket = this.writes.get(k);
    if (!bucket) {
      bucket = new Map();
      this.writes.set(k, bucket);
    }
    bucket.set(record.task_id, createPendingWriteRecord(record));
  }

  public async loadWrites(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<PendingWriteRecord[]> {
    const bucket = this.writes.get(`${options.threadId}\0${options.checkpointId}`);
    if (!bucket) return [];
    return [...bucket.keys()]
      .sort()
      .map((k) => createPendingWriteRecord(bucket.get(k)!));
  }

  public async appendDelta(options: {
    threadId: string;
    channelName: string;
    step: number;
    deltaItems: readonly unknown[];
  }): Promise<void> {
    this.recordLock(options.threadId);
    const k = `${options.threadId}\0${options.channelName}`;
    const list = this.deltas.get(k) ?? [];
    list.push([options.step, structuredClone([...options.deltaItems])]);
    this.deltas.set(k, list);
  }

  public async loadDeltas(options: {
    threadId: string;
    channelName: string;
    afterStep?: number;
  }): Promise<Array<[number, unknown[]]>> {
    const after = options.afterStep ?? -1;
    const rows = this.deltas.get(`${options.threadId}\0${options.channelName}`) ?? [];
    return rows
      .filter(([step]) => step > after)
      .map(([step, items]) => [step, structuredClone(items)]);
  }

  public async copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string> {
    this.recordLock(options.sourceThreadId);
    const blockedReason = this.blocked.get(options.sourceThreadId);
    if (blockedReason !== undefined) {
      throw new WorkflowBlockedError(
        `Cannot fork blocked thread '${options.sourceThreadId}': ${blockedReason}`,
      );
    }
    const source = this.checkpoints.get(options.sourceThreadId);
    if (!source || source.length === 0) {
      throw new Error(`Source thread '${options.sourceThreadId}' has no checkpoints`);
    }

    const selected: CheckpointRecord[] = [];
    let found = options.upToCheckpointId == null;
    for (const rec of source) {
      selected.push(rec);
      if (options.upToCheckpointId != null && rec.checkpoint_id === options.upToCheckpointId) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw new Error(
        `Checkpoint '${options.upToCheckpointId}' not found in thread '${options.sourceThreadId}'`,
      );
    }

    const idMap = new Map<string, string>();
    const copied: CheckpointRecord[] = [];
    for (let idx = 0; idx < selected.length; idx += 1) {
      const rec = selected[idx]!;
      const newCp = `${options.targetThreadId}_cp_${String(idx + 1).padStart(4, "0")}`;
      idMap.set(rec.checkpoint_id, newCp);
      const newParent =
        rec.parent_checkpoint_id !== null ? (idMap.get(rec.parent_checkpoint_id) ?? null) : null;
      copied.push(
        createCheckpointRecord({
          ...rec,
          thread_id: options.targetThreadId,
          checkpoint_id: newCp,
          parent_checkpoint_id: newParent,
          generation: 1,
        }),
      );
    }
    this.checkpoints.set(options.targetThreadId, copied);

    const maxStep = selected[selected.length - 1]!.step;
    for (const [key, items] of [...this.deltas.entries()]) {
      const sep = key.indexOf("\0");
      const tid = key.slice(0, sep);
      const chName = key.slice(sep + 1);
      if (tid === options.sourceThreadId) {
        this.deltas.set(
          `${options.targetThreadId}\0${chName}`,
          items
            .filter(([step]) => step <= maxStep)
            .map(([step, delta]) => [step, structuredClone(delta)]),
        );
      }
    }
    const srcMarkers = this.patches.get(options.sourceThreadId);
    if (srcMarkers && srcMarkers.size > 0) {
      this.patches.set(options.targetThreadId, new Set(srcMarkers));
    }
    return copied[copied.length - 1]!.checkpoint_id;
  }

  public async markLineageBlocked(options: { threadId: string; reason: string }): Promise<void> {
    this.blocked.set(options.threadId, options.reason);
  }

  public async isLineageBlocked(options: { threadId: string }): Promise<[boolean, string]> {
    const reason = this.blocked.get(options.threadId);
    return reason !== undefined ? [true, reason] : [false, ""];
  }

  public async recordPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    let bucket = this.patches.get(options.threadId);
    if (!bucket) {
      bucket = new Set();
      this.patches.set(options.threadId, bucket);
    }
    if (bucket.has(options.changeId)) return false;
    bucket.add(options.changeId);
    return true;
  }

  public async hasPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    return this.patches.get(options.threadId)?.has(options.changeId) ?? false;
  }
}

export interface PgClientLike {
  query(sql: string, params?: unknown[]): Promise<{ rows: Array<Record<string, unknown>>; rowCount?: number | null }>;
  release(): void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

export class PostgresDbosStore {
  /**
   * Wave 4 P11: Real PostgreSQL 16 DBOS durable store backed by optional `pg` Pool.
   * Enforces transaction-scoped RLS (`app.current_tenant_id`), `pg_advisory_xact_lock`,
   * checkpoint persistence, and transactional outbox exact-once idempotency.
   */
  private readonly dsn: string;
  private readonly tenantId: string;
  private readonly poolMaxSize: number;
  private pool: PgPoolLike | null;

  public constructor(
    dsn: string,
    options: {
      tenantId?: string;
      poolMaxSize?: number;
      pool?: PgPoolLike | null;
    } = {},
  ) {
    this.dsn = dsn;
    const resolvedTenant = (options.tenantId ?? "tenant_default").trim();
    if (!resolvedTenant) {
      throw new WorkflowBlockedError("PostgresDbosStore requires a non-empty tenantId.");
    }
    this.tenantId = resolvedTenant;
    this.poolMaxSize = options.poolMaxSize ?? 10;
    this.pool = options.pool ?? null;
  }

  private resolveTenantId(override?: string | null): string {
    const tid = (override !== undefined && override !== null ? override : this.tenantId).trim();
    if (!tid) {
      throw new WorkflowBlockedError("PostgresDbosStore operation requires a non-empty tenantId.");
    }
    return tid;
  }

  public async open(): Promise<void> {
    if (this.pool !== null) return;
    try {
      const pgModName = "pg";
      const pgMod = (await import(pgModName)) as {
        Pool?: new (opts: Record<string, unknown>) => PgPoolLike;
        default?: { Pool?: new (opts: Record<string, unknown>) => PgPoolLike };
      };
      const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
      if (!PoolCtor) {
        throw new Error("pg module does not export Pool");
      }
      this.pool = new PoolCtor({
        connectionString: this.dsn,
        max: this.poolMaxSize,
      });
    } catch {
      throw new Error(
        "pg driver is required for PostgresDbosStore. Install `pg` in MeowFlow.",
      );
    }
  }

  public async close(): Promise<void> {
    if (this.pool !== null) {
      await this.pool.end();
      this.pool = null;
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private requirePool(): PgPoolLike {
    if (this.pool === null) {
      throw new Error("PostgresDbosStore is not opened. Call `await store.open()` first.");
    }
    return this.pool;
  }

  private async withTransaction<T>(fn: (client: PgClientLike) => Promise<T>): Promise<T> {
    const client = await this.requirePool().connect();
    try {
      await client.query("BEGIN");
      const res = await fn(client);
      await client.query("COMMIT");
      return res;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    } finally {
      client.release();
    }
  }

  public async ensureSchema(): Promise<void> {
    await this.withTransaction(async (client) => {
      await client.query(DBOS_PG16_SCHEMA_SQL);
    });
  }

  public async saveCheckpointRecord(
    record: CheckpointRecord,
    options: { tenantId?: string | null } = {},
  ): Promise<void> {
    const tid = this.resolveTenantId(options.tenantId);
    const lockKey = pgAdvisoryLockKey(`${tid}\0${record.thread_id}`).toString();
    await this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [lockKey]);
      await client.query(
        `
        INSERT INTO meowflow_checkpoints (
          tenant_id, thread_id, checkpoint_id, parent_checkpoint_id,
          step, state_json, next_nodes_json, topology_hash,
          pending_interrupt_json, generation, created_at_utc
        ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8, $9::jsonb, $10, $11)
        ON CONFLICT (tenant_id, thread_id, checkpoint_id) DO UPDATE SET
          state_json = EXCLUDED.state_json,
          next_nodes_json = EXCLUDED.next_nodes_json,
          pending_interrupt_json = EXCLUDED.pending_interrupt_json,
          generation = EXCLUDED.generation
        `,
        [
          tid,
          record.thread_id,
          record.checkpoint_id,
          record.parent_checkpoint_id,
          record.step,
          JSON.stringify(record.state),
          JSON.stringify([...record.next_nodes]),
          record.topology_hash,
          record.pending_interrupt !== null ? JSON.stringify(record.pending_interrupt) : null,
          record.generation,
          record.created_at_utc.toISOString(),
        ],
      );
    });
  }

  public async loadLatestRecord(options: {
    threadId: string;
    tenantId?: string | null;
  }): Promise<CheckpointRecord | null> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        SELECT thread_id, checkpoint_id, parent_checkpoint_id, step,
               state_json, next_nodes_json, topology_hash,
               pending_interrupt_json, generation, created_at_utc
        FROM meowflow_checkpoints
        WHERE tenant_id = $1 AND thread_id = $2
        ORDER BY seq DESC
        LIMIT 1
        `,
        [tid, options.threadId],
      );
      const row = res.rows[0];
      if (!row) return null;
      const stateVal =
        typeof row["state_json"] === "string"
          ? (JSON.parse(row["state_json"]) as Record<string, unknown>)
          : ((row["state_json"] as Record<string, unknown> | null) ?? {});
      const nextVal =
        typeof row["next_nodes_json"] === "string"
          ? (JSON.parse(row["next_nodes_json"]) as string[])
          : ((row["next_nodes_json"] as string[] | null) ?? []);
      const intVal =
        typeof row["pending_interrupt_json"] === "string"
          ? (JSON.parse(row["pending_interrupt_json"]) as Record<string, unknown>)
          : ((row["pending_interrupt_json"] as Record<string, unknown> | null) ?? null);
      const createdRaw = row["created_at_utc"];
      const created =
        createdRaw instanceof Date
          ? createdRaw
          : typeof createdRaw === "string"
            ? new Date(createdRaw)
            : new Date();
      return createCheckpointRecord({
        thread_id: String(row["thread_id"]),
        checkpoint_id: String(row["checkpoint_id"]),
        parent_checkpoint_id:
          row["parent_checkpoint_id"] != null ? String(row["parent_checkpoint_id"]) : null,
        step: Number(row["step"]),
        state: stateVal,
        next_nodes: nextVal,
        topology_hash: String(row["topology_hash"]),
        pending_interrupt: intVal,
        generation: Number(row["generation"]),
        created_at_utc: created,
      });
    });
  }

  public async recordOutboxOnce(options: {
    idempotencyKey: string;
    actionDigest: string;
    result: Record<string, unknown>;
    tenantId?: string | null;
  }): Promise<boolean> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        INSERT INTO meowflow_outbox_idempotency (
          tenant_id, idempotency_key, action_digest, result_json
        ) VALUES ($1, $2, $3, $4::jsonb)
        ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
        `,
        [tid, options.idempotencyKey, options.actionDigest, JSON.stringify(options.result)],
      );
      if (res.rowCount && res.rowCount > 0) {
        return true;
      }
      const existing = await client.query(
        `
        SELECT action_digest FROM meowflow_outbox_idempotency
        WHERE tenant_id = $1 AND idempotency_key = $2
        LIMIT 1
        `,
        [tid, options.idempotencyKey],
      );
      const existingDigest = existing.rows[0]?.["action_digest"];
      if (typeof existingDigest === "string" && existingDigest !== options.actionDigest) {
        throw new WorkflowBlockedError(
          `Outbox idempotency key '${options.idempotencyKey}' conflict: action_digest mismatch (${existingDigest} != ${options.actionDigest}).`,
        );
      }
      return false;
    });
  }
}
