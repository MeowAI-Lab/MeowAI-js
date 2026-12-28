/**
 * Durable SQLite WAL Persistence Store for MeowConsole Runtime State.
 *
 * Persists decoupled runtime records across process restarts & browser refreshes:
 * - `sessions` (including serialized `messages`)
 * - `artifacts` + `artifact_versions` (decoupled from chat messages, Canvas Contract #3)
 * - `async_tasks` (Ambient Inbox >15s background tasks)
 *
 * Uses Node built-in `node:sqlite` (`DatabaseSync`) with zero external dependencies and
 * graceful in-memory fallback when `:memory:` or unavailable.
 */

import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import type {
  ArtifactRecord,
  ArtifactVersion,
  AsyncTaskRecord,
} from "@/shared/interaction-modes";
import type { PiiAccessLogEntry } from "@/shared/crypto-types";
import type { SessionSummary, UIMessage } from "@/shared/protocol";

export interface PersistedSessionRow extends SessionSummary {
  messages: UIMessage[];
}

interface SqliteLikeStatement {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

interface SqliteLikeDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteLikeStatement;
}

interface StoreHandles {
  readonly db: SqliteLikeDb;
  readonly upsertSession: SqliteLikeStatement;
  readonly selectAllSessions: SqliteLikeStatement;
  readonly upsertArtifact: SqliteLikeStatement;
  readonly insertArtifactVersion: SqliteLikeStatement;
  readonly selectAllArtifacts: SqliteLikeStatement;
  readonly selectArtifactVersions: SqliteLikeStatement;
  readonly upsertAsyncTask: SqliteLikeStatement;
  readonly selectAllAsyncTasks: SqliteLikeStatement;
  readonly upsertApprovalTicket: SqliteLikeStatement;
  readonly selectAllApprovalTickets: SqliteLikeStatement;
  readonly insertConsumedIdempotencyKey: SqliteLikeStatement;
  readonly selectAllConsumedIdempotencyKeys: SqliteLikeStatement;
  readonly insertAuditReceipt: SqliteLikeStatement;
  readonly selectAllAuditReceipts: SqliteLikeStatement;
  readonly insertPiiAccessLog: SqliteLikeStatement;
  readonly selectPiiAccessLogsByTenant: SqliteLikeStatement;
  readonly insertWebhookDedupKey: SqliteLikeStatement;
}

function tryOpenStoreDb(dbPath: string): StoreHandles | null {
  try {
    if (dbPath && dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    const req = createRequire(import.meta.url);
    const sqliteModuleId = ["node", "sqlite"].join(":");
    const mod = req(sqliteModuleId) as {
      DatabaseSync: new (path: string) => SqliteLikeDb;
    };
    const db = new mod.DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec(`
      CREATE TABLE IF NOT EXISTS console_sessions (
        session_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_console_sessions_tenant ON console_sessions(tenant_id, owner_id);

      CREATE TABLE IF NOT EXISTS console_artifacts (
        artifact_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        meta_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_console_artifacts_tenant ON console_artifacts(tenant_id, owner_id);

      CREATE TABLE IF NOT EXISTS console_artifact_versions (
        artifact_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        version_json TEXT NOT NULL,
        PRIMARY KEY (artifact_id, version)
      );

      CREATE TABLE IF NOT EXISTS console_async_tasks (
        task_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_console_async_tasks_tenant ON console_async_tasks(tenant_id, owner_id);

      CREATE TABLE IF NOT EXISTS approval_tickets (
        ticket_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_approval_tickets_tenant ON approval_tickets(tenant_id);

      CREATE TABLE IF NOT EXISTS consumed_idempotency_keys (
        idempotency_key TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        consumed_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_receipts (
        receipt_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_receipts_tenant_seq ON audit_receipts(tenant_id, seq);

      CREATE TABLE IF NOT EXISTS pii_access_logs (
        log_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        viewer_id TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        accessed_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pii_access_logs_tenant ON pii_access_logs(tenant_id, accessed_at);

      CREATE TABLE IF NOT EXISTS webhook_dedup_keys (
        dedup_key TEXT PRIMARY KEY,
        received_at TEXT NOT NULL
      );
    `);
    return {
      db,
      upsertSession: db.prepare(`
        INSERT INTO console_sessions(session_id, tenant_id, owner_id, payload_json, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(session_id) DO UPDATE SET
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at
      `),
      selectAllSessions: db.prepare("SELECT payload_json FROM console_sessions ORDER BY updated_at DESC"),
      upsertArtifact: db.prepare(`
        INSERT INTO console_artifacts(artifact_id, tenant_id, owner_id, session_id, meta_json, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(artifact_id) DO UPDATE SET
          meta_json = excluded.meta_json,
          updated_at = excluded.updated_at
      `),
      insertArtifactVersion: db.prepare(`
        INSERT OR REPLACE INTO console_artifact_versions(artifact_id, version, version_json)
        VALUES (?, ?, ?)
      `),
      selectAllArtifacts: db.prepare("SELECT artifact_id, meta_json FROM console_artifacts ORDER BY updated_at DESC"),
      selectArtifactVersions: db.prepare(
        "SELECT version_json FROM console_artifact_versions WHERE artifact_id = ? ORDER BY version ASC",
      ),
      upsertAsyncTask: db.prepare(`
        INSERT INTO console_async_tasks(task_id, tenant_id, owner_id, payload_json, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(task_id) DO UPDATE SET
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at
      `),
      selectAllAsyncTasks: db.prepare("SELECT payload_json FROM console_async_tasks ORDER BY updated_at DESC"),
      upsertApprovalTicket: db.prepare(`
        INSERT INTO approval_tickets(ticket_id, tenant_id, payload_json, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(ticket_id) DO UPDATE SET
          payload_json = excluded.payload_json,
          updated_at = excluded.updated_at
      `),
      selectAllApprovalTickets: db.prepare(
        "SELECT payload_json FROM approval_tickets ORDER BY updated_at DESC",
      ),
      insertConsumedIdempotencyKey: db.prepare(`
        INSERT OR IGNORE INTO consumed_idempotency_keys(idempotency_key, tenant_id, consumed_at)
        VALUES (?, ?, ?)
      `),
      selectAllConsumedIdempotencyKeys: db.prepare(
        "SELECT idempotency_key FROM consumed_idempotency_keys",
      ),
      insertAuditReceipt: db.prepare(`
        INSERT OR IGNORE INTO audit_receipts(receipt_id, tenant_id, seq, payload_json)
        VALUES (?, ?, ?, ?)
      `),
      selectAllAuditReceipts: db.prepare(
        "SELECT payload_json FROM audit_receipts ORDER BY seq ASC",
      ),
      insertPiiAccessLog: db.prepare(`
        INSERT OR REPLACE INTO pii_access_logs(log_id, tenant_id, viewer_id, payload_json, accessed_at)
        VALUES (?, ?, ?, ?, ?)
      `),
      selectPiiAccessLogsByTenant: db.prepare(
        "SELECT payload_json FROM pii_access_logs WHERE tenant_id = ? ORDER BY accessed_at DESC LIMIT ?",
      ),
      insertWebhookDedupKey: db.prepare(`
        INSERT OR IGNORE INTO webhook_dedup_keys(dedup_key, received_at)
        VALUES (?, ?)
      `),
    };
  } catch {
    return null;
  }
}

export class ConsoleSqliteStore {
  private readonly handles: StoreHandles | null;

  constructor(sqlitePath = ":memory:") {
    this.handles = tryOpenStoreDb(sqlitePath);
  }

  isPersistent(): boolean {
    return this.handles !== null;
  }

  saveSession(session: PersistedSessionRow): void {
    if (!this.handles) return;
    this.handles.upsertSession.run(
      session.sessionId,
      session.tenantId,
      session.ownerId,
      JSON.stringify(session),
      session.updatedAt,
    );
  }

  loadAllSessions(): PersistedSessionRow[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllSessions.all() as Array<{ payload_json: string }>;
    const out: PersistedSessionRow[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(r.payload_json) as PersistedSessionRow);
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  saveArtifact(record: ArtifactRecord): void {
    if (!this.handles) return;
    const { versions, ...meta } = record;
    this.handles.upsertArtifact.run(
      record.artifactId,
      record.tenantId,
      record.ownerId,
      record.sessionId,
      JSON.stringify(meta),
      record.updatedAt,
    );
    for (const ver of versions) {
      this.handles.insertArtifactVersion.run(
        record.artifactId,
        ver.version,
        JSON.stringify(ver),
      );
    }
  }

  saveArtifactVersion(artifactId: string, version: ArtifactVersion): void {
    if (!this.handles) return;
    this.handles.insertArtifactVersion.run(
      artifactId,
      version.version,
      JSON.stringify(version),
    );
  }

  loadAllArtifacts(): ArtifactRecord[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllArtifacts.all() as Array<{
      artifact_id: string;
      meta_json: string;
    }>;
    const out: ArtifactRecord[] = [];
    for (const r of rows) {
      try {
        const meta = JSON.parse(r.meta_json) as Omit<ArtifactRecord, "versions">;
        const verRows = this.handles.selectArtifactVersions.all(r.artifact_id) as Array<{
          version_json: string;
        }>;
        const versions: ArtifactVersion[] = [];
        for (const vr of verRows) {
          versions.push(JSON.parse(vr.version_json) as ArtifactVersion);
        }
        if (versions.length > 0) {
          out.push({ ...meta, versions });
        }
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  saveAsyncTask(task: AsyncTaskRecord): void {
    if (!this.handles) return;
    this.handles.upsertAsyncTask.run(
      `${task.tenantId}\u0000${task.taskId}`,
      task.tenantId,
      task.ownerId,
      JSON.stringify(task),
      task.updatedAt,
    );
  }

  loadAllAsyncTasks(): AsyncTaskRecord[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllAsyncTasks.all() as Array<{ payload_json: string }>;
    const out: AsyncTaskRecord[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(r.payload_json) as AsyncTaskRecord);
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  // --- Stage 3: HITL Approval Ledger, Idempotency Keys, Audit Receipts, PII Logs & Webhook Dedup ---
  saveApprovalTicket(ticketId: string, tenantId: string, payload: unknown): void {
    if (!this.handles) return;
    this.handles.upsertApprovalTicket.run(
      ticketId,
      tenantId,
      JSON.stringify(payload),
      new Date().toISOString(),
    );
  }

  loadAllApprovalTickets<T>(): T[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllApprovalTickets.all() as Array<{ payload_json: string }>;
    const out: T[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(r.payload_json) as T);
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  saveConsumedIdempotencyKey(idempotencyKey: string, tenantId: string): void {
    if (!this.handles) return;
    this.handles.insertConsumedIdempotencyKey.run(
      idempotencyKey,
      tenantId,
      new Date().toISOString(),
    );
  }

  loadAllConsumedIdempotencyKeys(): string[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllConsumedIdempotencyKeys.all() as Array<{
      idempotency_key: string;
    }>;
    return rows.map((r) => r.idempotency_key);
  }

  saveAuditReceipt(receiptId: string, tenantId: string, seq: number, payload: unknown): void {
    if (!this.handles) return;
    this.handles.insertAuditReceipt.run(
      receiptId,
      tenantId,
      seq,
      JSON.stringify(payload),
    );
  }

  loadAllAuditReceipts<T>(): T[] {
    if (!this.handles) return [];
    const rows = this.handles.selectAllAuditReceipts.all() as Array<{ payload_json: string }>;
    const out: T[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(r.payload_json) as T);
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  savePiiAccessLog(entry: PiiAccessLogEntry): void {
    if (!this.handles) return;
    this.handles.insertPiiAccessLog.run(
      entry.logId,
      entry.tenantId,
      entry.viewerId,
      JSON.stringify(entry),
      entry.accessedAt,
    );
  }

  loadPiiAccessLogs(tenantId: string, limit = 100): PiiAccessLogEntry[] {
    if (!this.handles) return [];
    const rows = this.handles.selectPiiAccessLogsByTenant.all(tenantId, limit) as Array<{
      payload_json: string;
    }>;
    const out: PiiAccessLogEntry[] = [];
    for (const r of rows) {
      try {
        out.push(JSON.parse(r.payload_json) as PiiAccessLogEntry);
      } catch {
        // Skip corrupt row cleanly
      }
    }
    return out;
  }

  /**
   * Atomically claim a `(turn_id, call_id)` webhook dedup key in SQLite.
   * Returns `true` if newly inserted, `false` if duplicate, or `null` if SQLite unavailable.
   */
  tryClaimWebhookDedupKey(dedupKey: string): boolean | null {
    if (!this.handles) return null;
    const res = this.handles.insertWebhookDedupKey.run(
      dedupKey,
      new Date().toISOString(),
    ) as { changes?: number | bigint } | undefined;
    return Number(res?.changes ?? 0) > 0;
  }
}
