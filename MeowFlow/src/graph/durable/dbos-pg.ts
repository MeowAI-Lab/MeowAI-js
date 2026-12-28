/**
 * DBOS / PostgreSQL 16 native durable execution adapter & production RLS schema.
 */

import crypto from "node:crypto";

import { buildCjkSearchTokens } from "@meowai/core";

import { WorkflowBlockedError } from "../../domain/errors.js";
import type { Principal } from "../../domain/models.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import {
  type CheckpointFieldCipher,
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

CREATE TABLE IF NOT EXISTS meowflow_leases (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    owner_id TEXT,
    generation BIGINT NOT NULL DEFAULT 1,
    expires_at_utc TIMESTAMPTZ,
    PRIMARY KEY(tenant_id, thread_id)
);

CREATE TABLE IF NOT EXISTS meowflow_effects (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    effect_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, effect_id)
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

ALTER TABLE meowflow_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_leases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_leases_tenant_isolation ON meowflow_leases;
CREATE POLICY meowflow_leases_tenant_isolation ON meowflow_leases
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_effects ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_effects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_effects_tenant_isolation ON meowflow_effects;
CREATE POLICY meowflow_effects_tenant_isolation ON meowflow_effects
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
  private readonly fieldCipher: CheckpointFieldCipher | null;
  private readonly checkpoints = new Map<string, CheckpointRecord[]>();
  private readonly writes = new Map<string, Map<string, PendingWriteRecord>>();
  private readonly deltas = new Map<string, Array<[number, unknown[]]>>();
  private readonly blocked = new Map<string, string>();
  private readonly patches = new Map<string, Set<string>>();
  public readonly advisory_locks_acquired: bigint[] = [];

  public constructor(
    options: {
      dsn?: string | null;
      tenantId?: string;
      clock?: ClockPort | null;
      fieldCipher?: CheckpointFieldCipher | null;
    } = {},
  ) {
    this.dsn = options.dsn ?? null;
    this.tenant_id = options.tenantId ?? "tenant_default";
    this.clock = options.clock ?? new SystemClock();
    this.fieldCipher = options.fieldCipher ?? null;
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
    const stored = this.fieldCipher !== null ? this.fieldCipher.encryptRecord(record) : record;
    const existing = this.checkpoints.get(stored.thread_id) ?? [];
    const filtered = existing.filter((c) => c.checkpoint_id !== stored.checkpoint_id);
    filtered.push(createCheckpointRecord(stored));
    this.checkpoints.set(stored.thread_id, filtered);
  }

  public async loadLatestRecord(options: { threadId: string }): Promise<CheckpointRecord | null> {
    const bucket = this.checkpoints.get(options.threadId);
    if (!bucket || bucket.length === 0) return null;
    const rec = createCheckpointRecord(bucket[bucket.length - 1]!);
    return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(rec) : rec;
  }

  public async loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<CheckpointRecord | null> {
    for (const rec of this.checkpoints.get(options.threadId) ?? []) {
      if (rec.checkpoint_id === options.checkpointId) {
        const cp = createCheckpointRecord(rec);
        return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(cp) : cp;
      }
    }
    return null;
  }

  public async listHistory(options: { threadId: string }): Promise<CheckpointRecord[]> {
    return (this.checkpoints.get(options.threadId) ?? []).map((r) => {
      const cp = createCheckpointRecord(r);
      return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(cp) : cp;
    });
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

export class PostgresDbosStore implements DurableExecutionBackend {
  /**
   * Wave 4 P11 + Wave 3 Full DurableExecutionBackend: Real PostgreSQL 16 DBOS durable store backed by optional `pg` Pool.
   * Enforces transaction-scoped RLS (`app.current_tenant_id`), `pg_advisory_xact_lock`,
   * checkpoint persistence, pending writes, delta logs, lineage blocks, patches & transactional outbox idempotency.
   */
  public readonly backend_name = "postgres_dbos";
  private readonly dsn: string;
  private readonly tenantId: string;
  private readonly poolMaxSize: number;
  private readonly fieldCipher: CheckpointFieldCipher | null;
  private pool: PgPoolLike | null;

  public constructor(
    dsn: string,
    options: {
      tenantId?: string;
      poolMaxSize?: number;
      pool?: PgPoolLike | null;
      fieldCipher?: CheckpointFieldCipher | null;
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
    this.fieldCipher = options.fieldCipher ?? null;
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
    const stored = this.fieldCipher !== null ? this.fieldCipher.encryptRecord(record) : record;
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
          stored.thread_id,
          stored.checkpoint_id,
          stored.parent_checkpoint_id,
          stored.step,
          JSON.stringify(stored.state),
          JSON.stringify([...stored.next_nodes]),
          stored.topology_hash,
          stored.pending_interrupt !== null ? JSON.stringify(stored.pending_interrupt) : null,
          stored.generation,
          stored.created_at_utc.toISOString(),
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
      const rec = createCheckpointRecord({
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
      return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(rec) : rec;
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
        created_at_utc: new Date(),
      }),
    );
  }

  public async loadLatestCheckpoint(options: {
    threadId: string;
  }): Promise<Record<string, unknown> | null> {
    const rec = await this.loadLatestRecord(options);
    return rec ? structuredClone(rec.state) : null;
  }

  private static rowToCheckpoint(row: Record<string, unknown>): CheckpointRecord {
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
      topology_hash: String(row["topology_hash"] ?? ""),
      pending_interrupt: intVal,
      generation: Number(row["generation"] ?? 1),
      created_at_utc: created,
    });
  }

  public async loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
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
        WHERE tenant_id = $1 AND thread_id = $2 AND checkpoint_id = $3
        LIMIT 1
        `,
        [tid, options.threadId, options.checkpointId],
      );
      const row = res.rows[0];
      if (!row) return null;
      const cp = PostgresDbosStore.rowToCheckpoint(row);
      return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(cp) : cp;
    });
  }

  public async listHistory(options: {
    threadId: string;
    tenantId?: string | null;
  }): Promise<CheckpointRecord[]> {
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
        ORDER BY seq ASC
        `,
        [tid, options.threadId],
      );
      return res.rows.map((r) => {
        const cp = PostgresDbosStore.rowToCheckpoint(r);
        return this.fieldCipher !== null ? this.fieldCipher.decryptRecord(cp) : cp;
      });
    });
  }

  public async putWrites(
    record: PendingWriteRecord,
    options: { tenantId?: string | null } = {},
  ): Promise<void> {
    const tid = this.resolveTenantId(options.tenantId);
    const lockKey = pgAdvisoryLockKey(`${tid}\0${record.thread_id}`).toString();
    await this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [lockKey]);
      await client.query(
        `
        INSERT INTO meowflow_checkpoint_writes (
          tenant_id, thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
        ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
        ON CONFLICT (tenant_id, thread_id, checkpoint_id, task_id) DO UPDATE SET
          node_name = EXCLUDED.node_name,
          writes_json = EXCLUDED.writes_json
        `,
        [
          tid,
          record.thread_id,
          record.checkpoint_id,
          record.task_id,
          record.node_name,
          JSON.stringify((this.fieldCipher ? this.fieldCipher.encryptWrites(record, tid) : record).writes),
          record.created_at_utc.toISOString(),
        ],
      );
    });
  }

  public async loadWrites(options: {
    threadId: string;
    checkpointId: string;
    tenantId?: string | null;
  }): Promise<PendingWriteRecord[]> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        SELECT thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
        FROM meowflow_checkpoint_writes
        WHERE tenant_id = $1 AND thread_id = $2 AND checkpoint_id = $3
        ORDER BY task_id ASC
        `,
        [tid, options.threadId, options.checkpointId],
      );
      return res.rows.map((row) => {
        const w =
          typeof row["writes_json"] === "string"
            ? (JSON.parse(row["writes_json"]) as Record<string, unknown>)
            : ((row["writes_json"] as Record<string, unknown> | null) ?? {});
        const createdRaw = row["created_at_utc"];
        const created =
          createdRaw instanceof Date
            ? createdRaw
            : typeof createdRaw === "string"
              ? new Date(createdRaw)
              : new Date();
        const rec = createPendingWriteRecord({
          thread_id: String(row["thread_id"]),
          checkpoint_id: String(row["checkpoint_id"]),
          task_id: String(row["task_id"]),
          node_name: String(row["node_name"]),
          writes: w,
          created_at_utc: created,
        });
        return this.fieldCipher ? this.fieldCipher.decryptWrites(rec, tid) : rec;
      });
    });
  }

  public async appendDelta(options: {
    threadId: string;
    channelName: string;
    step: number;
    deltaItems: readonly unknown[];
    tenantId?: string | null;
  }): Promise<void> {
    const tid = this.resolveTenantId(options.tenantId);
    const lockKey = pgAdvisoryLockKey(options.threadId, tid).toString();
    const storedItems = this.fieldCipher
      ? this.fieldCipher.encryptDeltaItems({
          threadId: options.threadId,
          channelName: options.channelName,
          items: options.deltaItems,
          tenantId: tid,
        })
      : [...options.deltaItems];
    await this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [lockKey]);
      await client.query(
        `
        INSERT INTO meowflow_delta_logs (tenant_id, thread_id, channel_name, step, delta_json)
        VALUES ($1, $2, $3, $4, $5::jsonb)
        `,
        [tid, options.threadId, options.channelName, options.step, JSON.stringify(storedItems)],
      );
    });
  }

  public async loadDeltas(options: {
    threadId: string;
    channelName: string;
    afterStep?: number;
    tenantId?: string | null;
  }): Promise<Array<[number, unknown[]]>> {
    const tid = this.resolveTenantId(options.tenantId);
    const afterStep = options.afterStep ?? -1;
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        SELECT step, delta_json FROM meowflow_delta_logs
        WHERE tenant_id = $1 AND thread_id = $2 AND channel_name = $3 AND step > $4
        ORDER BY seq ASC
        `,
        [tid, options.threadId, options.channelName, afterStep],
      );
      return res.rows.map((row) => {
        const rawItems =
          typeof row["delta_json"] === "string"
            ? (JSON.parse(row["delta_json"]) as unknown[])
            : ((row["delta_json"] as unknown[] | null) ?? []);
        const items = this.fieldCipher
          ? this.fieldCipher.decryptDeltaItems({
              threadId: options.threadId,
              channelName: options.channelName,
              items: rawItems,
              tenantId: tid,
            })
          : rawItems;
        return [Number(row["step"]), items];
      });
    });
  }

  public async copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
    tenantId?: string | null;
  }): Promise<string> {
    const tid = this.resolveTenantId(options.tenantId);
    const srcLock = pgAdvisoryLockKey(options.sourceThreadId, tid);
    const dstLock = pgAdvisoryLockKey(options.targetThreadId, tid);
    const [firstLock, secondLock] = srcLock <= dstLock ? [srcLock, dstLock] : [dstLock, srcLock];
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [firstLock.toString()]);
      if (secondLock !== firstLock) {
        await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [secondLock.toString()]);
      }
      const blockRes = await client.query(
        "SELECT reason FROM meowflow_thread_blocks WHERE tenant_id = $1 AND thread_id = $2 LIMIT 1",
        [tid, options.sourceThreadId],
      );
      if (blockRes.rows.length > 0) {
        throw new WorkflowBlockedError(
          `Cannot fork blocked thread '${options.sourceThreadId}': ${String(blockRes.rows[0]!["reason"] ?? "")}`,
        );
      }
      const histRes = await client.query(
        `
        SELECT thread_id, checkpoint_id, parent_checkpoint_id, step,
               state_json, next_nodes_json, topology_hash,
               pending_interrupt_json, generation, created_at_utc
        FROM meowflow_checkpoints
        WHERE tenant_id = $1 AND thread_id = $2
        ORDER BY seq ASC
        `,
        [tid, options.sourceThreadId],
      );
      const history = histRes.rows.map((r) => PostgresDbosStore.rowToCheckpoint(r));
      if (history.length === 0) {
        throw new Error(`Source thread '${options.sourceThreadId}' has no checkpoints`);
      }
      const selected: CheckpointRecord[] = [];
      let found = options.upToCheckpointId == null;
      for (const rec of history) {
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
      let lastCp = "";
      for (let idx = 0; idx < selected.length; idx += 1) {
        const rec = selected[idx]!;
        const newCp = `${options.targetThreadId}_cp_${String(idx + 1).padStart(4, "0")}`;
        idMap.set(rec.checkpoint_id, newCp);
        const newParent =
          rec.parent_checkpoint_id !== null ? (idMap.get(rec.parent_checkpoint_id) ?? null) : null;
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
            options.targetThreadId,
            newCp,
            newParent,
            rec.step,
            JSON.stringify(rec.state),
            JSON.stringify([...rec.next_nodes]),
            rec.topology_hash,
            rec.pending_interrupt !== null ? JSON.stringify(rec.pending_interrupt) : null,
            1,
            rec.created_at_utc.toISOString(),
          ],
        );
        lastCp = newCp;
      }

      const maxStep = selected[selected.length - 1]!.step;
      await client.query(
        `
        INSERT INTO meowflow_delta_logs (tenant_id, thread_id, channel_name, step, delta_json)
        SELECT $1, $2, channel_name, step, delta_json
        FROM meowflow_delta_logs
        WHERE tenant_id = $3 AND thread_id = $4 AND step <= $5
        ORDER BY seq ASC
        `,
        [tid, options.targetThreadId, tid, options.sourceThreadId, maxStep],
      );
      await client.query(
        `
        INSERT INTO meowflow_patched_markers (tenant_id, thread_id, change_id)
        SELECT $1, $2, change_id
        FROM meowflow_patched_markers
        WHERE tenant_id = $3 AND thread_id = $4
        ON CONFLICT (tenant_id, thread_id, change_id) DO NOTHING
        `,
        [tid, options.targetThreadId, tid, options.sourceThreadId],
      );
      return lastCp;
    });
  }

  public async markLineageBlocked(options: {
    threadId: string;
    reason: string;
    tenantId?: string | null;
  }): Promise<void> {
    const tid = this.resolveTenantId(options.tenantId);
    await this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query(
        `
        INSERT INTO meowflow_thread_blocks (tenant_id, thread_id, reason)
        VALUES ($1, $2, $3)
        ON CONFLICT (tenant_id, thread_id) DO UPDATE SET reason = EXCLUDED.reason
        `,
        [tid, options.threadId, options.reason],
      );
    });
  }

  public async isLineageBlocked(options: {
    threadId: string;
    tenantId?: string | null;
  }): Promise<[boolean, string]> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        SELECT reason FROM meowflow_thread_blocks
        WHERE tenant_id = $1 AND thread_id = $2
        LIMIT 1
        `,
        [tid, options.threadId],
      );
      const row = res.rows[0];
      return row ? [true, String(row["reason"] ?? "")] : [false, ""];
    });
  }

  public async recordPatch(options: {
    threadId: string;
    changeId: string;
    tenantId?: string | null;
  }): Promise<boolean> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        INSERT INTO meowflow_patched_markers (tenant_id, thread_id, change_id)
        VALUES ($1, $2, $3)
        ON CONFLICT (tenant_id, thread_id, change_id) DO NOTHING
        `,
        [tid, options.threadId, options.changeId],
      );
      return Boolean(res.rowCount && res.rowCount > 0);
    });
  }

  public async hasPatch(options: {
    threadId: string;
    changeId: string;
    tenantId?: string | null;
  }): Promise<boolean> {
    const tid = this.resolveTenantId(options.tenantId);
    return this.withTransaction(async (client) => {
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res = await client.query(
        `
        SELECT 1 FROM meowflow_patched_markers
        WHERE tenant_id = $1 AND thread_id = $2 AND change_id = $3
        LIMIT 1
        `,
        [tid, options.threadId, options.changeId],
      );
      return res.rows.length > 0;
    });
  }
}

export const PGVECTOR_SCHEMA_SQL = `
CREATE EXTENSION IF NOT EXISTS vector;
CREATE TABLE IF NOT EXISTS meowflow_vector_documents (
    tenant_id TEXT NOT NULL CHECK (tenant_id <> '') DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    doc_id TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'default',
    content TEXT NOT NULL,
    cjk_tokens TEXT NOT NULL,
    embedding vector(1536),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, namespace, doc_id)
);
ALTER TABLE meowflow_vector_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_vector_documents FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_vector_documents_tenant_isolation ON meowflow_vector_documents;
CREATE POLICY meowflow_vector_documents_tenant_isolation ON meowflow_vector_documents
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
`;

export class PrincipalScopedVectorStore {
  private readonly store: PostgresVectorStore;
  private readonly principal: Principal;

  public constructor(store: PostgresVectorStore, principal: Principal) {
    this.store = store;
    this.principal = principal;
  }

  public async put(options: {
    namespace: string;
    key: string;
    value: Record<string, unknown>;
    embedding?: readonly number[];
    content?: string | null;
  }): Promise<void> {
    await this.store.put({
      verifiedTenantId: this.principal.tenant_id,
      namespace: options.namespace,
      key: options.key,
      value: options.value,
      embedding: options.embedding,
      content: options.content,
    });
  }

  public async get(options: {
    namespace: string;
    key: string;
  }): Promise<Record<string, unknown> | null> {
    return this.store.get({
      verifiedTenantId: this.principal.tenant_id,
      namespace: options.namespace,
      key: options.key,
    });
  }

  public async delete(options: { namespace: string; key: string }): Promise<boolean> {
    return this.store.delete({
      verifiedTenantId: this.principal.tenant_id,
      namespace: options.namespace,
      key: options.key,
    });
  }

  public async search(options: {
    namespace: string;
    queryEmbedding?: readonly number[];
    queryText?: string;
    topK?: number;
  }): Promise<Array<{ key: string; score: number; value: Record<string, unknown> }>> {
    return this.store.search({
      verifiedTenantId: this.principal.tenant_id,
      namespace: options.namespace,
      queryEmbedding: options.queryEmbedding,
      queryText: options.queryText,
      topK: options.topK,
    });
  }
}

export class PostgresVectorStore {
  public readonly schema_sql = PGVECTOR_SCHEMA_SQL;
  private readonly pool: PgPoolLike | null;
  private readonly tenantId: string;
  private readonly localItems = new Map<
    string,
    { tenantId: string; namespace: string; key: string; value: Record<string, unknown>; embedding: number[]; content: string }
  >();

  public constructor(options: { pool?: PgPoolLike | null; tenantId?: string } = {}) {
    if (options.pool !== undefined && options.pool !== null) {
      const tid = (options.tenantId ?? "").trim();
      if (!tid && options.tenantId !== undefined) {
        throw new WorkflowBlockedError("PostgresVectorStore requires a non-empty tenantId.");
      }
      this.pool = options.pool;
      this.tenantId = tid;
    } else {
      this.pool = null;
      this.tenantId = (options.tenantId ?? "").trim();
    }
  }

  public forPrincipal(principal: Principal): PrincipalScopedVectorStore {
    return new PrincipalScopedVectorStore(this, principal);
  }

  private static cosine(a: readonly number[], b: readonly number[]): number {
    if (a.length === 0 || a.length !== b.length) return 0;
    let dot = 0;
    let na = 0;
    let nb = 0;
    for (let i = 0; i < a.length; i += 1) {
      const x = a[i]!;
      const y = b[i]!;
      if (!Number.isFinite(x) || !Number.isFinite(y)) return 0;
      dot += x * y;
      na += x * x;
      nb += y * y;
    }
    const denom = Math.sqrt(na) * Math.sqrt(nb);
    return Number.isFinite(denom) && denom > 0 && Number.isFinite(dot) ? dot / denom : 0;
  }

  private static sanitizeTopK(rawTopK?: number): number {
    const n = rawTopK ?? 5;
    if (!Number.isFinite(n)) return 5;
    return Math.max(1, Math.min(100, Math.trunc(n)));
  }

  private static formatVectorLiteralOrNull(embedding: readonly number[]): string | null {
    if (embedding.length === 0) return null;
    const parts: string[] = [];
    for (let i = 0; i < embedding.length; i += 1) {
      const n = Number(embedding[i]);
      if (!Number.isFinite(n)) {
        throw new Error(`Invalid non-finite embedding value at index ${i}`);
      }
      parts.push(n.toFixed(6));
    }
    return `[${parts.join(",")}]`;
  }

  public async ensureSchema(): Promise<void> {
    if (this.pool === null) return;
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(PGVECTOR_SCHEMA_SQL);
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  public async put(options: {
    verifiedTenantId: string;
    namespace: string;
    key: string;
    value: Record<string, unknown>;
    embedding?: readonly number[];
    content?: string | null;
  }): Promise<void> {
    const tid = options.verifiedTenantId.trim();
    if (!tid) {
      throw new WorkflowBlockedError("MISSING_VERIFIED_TENANT_ID");
    }
    const body = options.content ?? JSON.stringify(options.value);
    const emb = options.embedding ? [...options.embedding] : [];
    if (this.pool !== null) {
      await this.upsertDocument({
        docId: options.key,
        content: body,
        embedding: emb,
        namespace: options.namespace,
        metadata: options.value,
        tenantId: tid,
      });
      return;
    }
    const mapKey = `${tid}\0${options.namespace}\0${options.key}`;
    this.localItems.set(mapKey, {
      tenantId: tid,
      namespace: options.namespace,
      key: options.key,
      value: structuredClone(options.value),
      embedding: emb,
      content: body,
    });
  }

  public async get(options: {
    verifiedTenantId: string;
    namespace: string;
    key: string;
  }): Promise<Record<string, unknown> | null> {
    const tid = options.verifiedTenantId.trim();
    if (!tid) {
      throw new WorkflowBlockedError("MISSING_VERIFIED_TENANT_ID");
    }
    if (this.pool !== null) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
        const res = await client.query(
          `
          SELECT metadata_json FROM meowflow_vector_documents
          WHERE tenant_id = $1 AND namespace = $2 AND doc_id = $3
          LIMIT 1
          `,
          [tid, options.namespace, options.key],
        );
        await client.query("COMMIT");
        const row = res.rows[0];
        if (!row) return null;
        const raw = row["metadata_json"];
        return typeof raw === "string"
          ? (JSON.parse(raw) as Record<string, unknown>)
          : structuredClone((raw as Record<string, unknown>) ?? {});
      } catch (err) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw err;
      } finally {
        client.release();
      }
    }
    const entry = this.localItems.get(`${tid}\0${options.namespace}\0${options.key}`);
    return entry ? structuredClone(entry.value) : null;
  }

  public async delete(options: {
    verifiedTenantId: string;
    namespace: string;
    key: string;
  }): Promise<boolean> {
    const tid = options.verifiedTenantId.trim();
    if (!tid) {
      throw new WorkflowBlockedError("MISSING_VERIFIED_TENANT_ID");
    }
    if (this.pool !== null) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
        const res = await client.query(
          `
          DELETE FROM meowflow_vector_documents
          WHERE tenant_id = $1 AND namespace = $2 AND doc_id = $3
          `,
          [tid, options.namespace, options.key],
        );
        await client.query("COMMIT");
        return Boolean(res.rowCount && res.rowCount > 0);
      } catch (err) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw err;
      } finally {
        client.release();
      }
    }
    return this.localItems.delete(`${tid}\0${options.namespace}\0${options.key}`);
  }

  public async search(options: {
    verifiedTenantId: string;
    namespace: string;
    queryEmbedding?: readonly number[];
    queryText?: string;
    topK?: number;
  }): Promise<Array<{ key: string; score: number; value: Record<string, unknown> }>> {
    const tid = options.verifiedTenantId.trim();
    if (!tid) {
      throw new WorkflowBlockedError("MISSING_VERIFIED_TENANT_ID");
    }
    const topK = PostgresVectorStore.sanitizeTopK(options.topK);
    if (this.pool !== null) {
      const rows = await this.searchHybrid({
        queryText: options.queryText ?? "",
        queryEmbedding: options.queryEmbedding ?? [],
        namespace: options.namespace,
        topK,
        tenantId: tid,
      });
      return rows.map((r) => {
        const raw = r["metadata_json"];
        const val =
          typeof raw === "string"
            ? (JSON.parse(raw) as Record<string, unknown>)
            : structuredClone((raw as Record<string, unknown>) ?? {});
        const rawScore = Number(r["hybrid_score"] ?? r["cosine_score"] ?? 0);
        const safeScore = Number.isFinite(rawScore) ? rawScore : 0;
        return {
          key: String(r["doc_id"] ?? ""),
          score: Number(safeScore.toFixed(6)),
          value: val,
        };
      });
    }
    const qEmb = options.queryEmbedding ?? [];
    const qLow = (options.queryText ?? "").trim().toLowerCase();
    const scored: Array<{ key: string; score: number; value: Record<string, unknown> }> = [];
    for (const item of this.localItems.values()) {
      if (item.tenantId !== tid || item.namespace !== options.namespace) continue;
      const vecSim =
        qEmb.length > 0 && item.embedding.length > 0
          ? PostgresVectorStore.cosine(qEmb, item.embedding)
          : 0;
      const kwSim = qLow && item.content.toLowerCase().includes(qLow) ? 1.0 : 0.0;
      let score = 1.0;
      if (qEmb.length > 0 && qLow) score = 0.7 * vecSim + 0.3 * kwSim;
      else if (qEmb.length > 0) score = vecSim;
      else if (qLow) score = kwSim;
      scored.push({ key: item.key, score: Number(score.toFixed(6)), value: structuredClone(item.value) });
    }
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, topK);
  }

  public async upsertDocument(options: {
    docId: string;
    content: string;
    embedding: readonly number[];
    namespace?: string;
    metadata?: Record<string, unknown>;
    tenantId?: string | null;
  }): Promise<void> {
    if (this.pool === null) {
      await this.put({
        verifiedTenantId: options.tenantId ?? this.tenantId,
        namespace: options.namespace ?? "default",
        key: options.docId,
        value: options.metadata ?? { content: options.content },
        embedding: options.embedding,
        content: options.content,
      });
      return;
    }
    const tid = (options.tenantId ?? this.tenantId).trim();
    if (!tid) {
      throw new WorkflowBlockedError("PostgresVectorStore upsert requires a non-empty tenantId.");
    }
    const cjkTokens = buildCjkSearchTokens(options.content, { includeUnigrams: true });
    const vecLiteral = PostgresVectorStore.formatVectorLiteralOrNull(options.embedding);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      await client.query(
        `
        INSERT INTO meowflow_vector_documents (
          tenant_id, doc_id, namespace, content, cjk_tokens, embedding, metadata_json
        ) VALUES ($1, $2, $3, $4, $5, $6::vector, $7::jsonb)
        ON CONFLICT (tenant_id, namespace, doc_id) DO UPDATE SET
          content = EXCLUDED.content,
          cjk_tokens = EXCLUDED.cjk_tokens,
          embedding = EXCLUDED.embedding,
          metadata_json = EXCLUDED.metadata_json,
          updated_at_utc = NOW()
        `,
        [
          tid,
          options.docId,
          options.namespace ?? "default",
          options.content,
          cjkTokens,
          vecLiteral,
          JSON.stringify(options.metadata ?? {}),
        ],
      );
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  public async searchHybrid(options: {
    queryText: string;
    queryEmbedding: readonly number[];
    namespace?: string;
    topK?: number;
    tenantId?: string | null;
  }): Promise<Array<Record<string, unknown>>> {
    if (this.pool === null) {
      const hits = await this.search({
        verifiedTenantId: options.tenantId ?? this.tenantId,
        namespace: options.namespace ?? "default",
        queryEmbedding: options.queryEmbedding,
        queryText: options.queryText,
        topK: options.topK,
      });
      return hits.map((h) => ({ doc_id: h.key, metadata_json: h.value, cosine_score: h.score, hybrid_score: h.score }));
    }
    const tid = (options.tenantId ?? this.tenantId).trim();
    if (!tid) {
      throw new WorkflowBlockedError("PostgresVectorStore search requires a non-empty tenantId.");
    }
    const cjkQuery = buildCjkSearchTokens(options.queryText, { includeUnigrams: true });
    const vecLiteral = PostgresVectorStore.formatVectorLiteralOrNull(options.queryEmbedding);
    const topK = PostgresVectorStore.sanitizeTopK(options.topK);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const res =
        vecLiteral === null
          ? await client.query(
              `
              SELECT doc_id, content, metadata_json,
                     0.0::double precision AS cosine_score,
                     ts_rank_cd(to_tsvector('simple', cjk_tokens), plainto_tsquery('simple', $3)) AS hybrid_score
              FROM meowflow_vector_documents
              WHERE tenant_id = $1 AND namespace = $2
              ORDER BY hybrid_score DESC
              LIMIT $4
              `,
              [tid, options.namespace ?? "default", cjkQuery, topK],
            )
          : await client.query(
              `
              SELECT doc_id, content, metadata_json,
                     COALESCE(1.0 - (embedding <=> $4::vector), 0.0) AS cosine_score,
                     (
                       0.7 * COALESCE(1.0 - (embedding <=> $4::vector), 0.0)
                       + 0.3 * ts_rank_cd(to_tsvector('simple', cjk_tokens), plainto_tsquery('simple', $3))
                     ) AS hybrid_score
              FROM meowflow_vector_documents
              WHERE tenant_id = $1 AND namespace = $2
              ORDER BY hybrid_score DESC
              LIMIT $5
              `,
              [tid, options.namespace ?? "default", cjkQuery, vecLiteral, topK],
            );
      await client.query("COMMIT");
      return res.rows;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }
}
