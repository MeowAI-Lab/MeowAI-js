/**
 * Crash-safe SQLite WAL backend implementing `HubStateStoreProtocol` via Node 24+ native `node:sqlite`.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { ensureSqliteSchemaVersion } from "@meowai/core";

import type { PrincipalRecord } from "../models.js";
import type {
  HubStateStoreProtocol,
  StoredAuditRecordRow,
  StoredBudgetPolicyRow,
  StoredFinopsEntryRow,
} from "./protocol.js";

export class SqliteHubStore implements HubStateStoreProtocol {
  public readonly backendName = "sqlite_wal";
  private readonly _pathStr: string;
  private readonly _db: DatabaseSync;
  private _closed = false;

  public constructor(sqlitePath = ":memory:") {
    this._pathStr = sqlitePath;
    if (sqlitePath !== ":memory:") {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this._db = new DatabaseSync(sqlitePath);
    try {
      this._db.exec("PRAGMA busy_timeout = 5000;");
      if (sqlitePath !== ":memory:") {
        this._db.exec("PRAGMA journal_mode = WAL;");
        this._db.exec("PRAGMA synchronous = NORMAL;");
      }
      this._db.exec(`
      CREATE TABLE IF NOT EXISTS hub_sessions (
          session_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_sessions_org ON hub_sessions(org_id);

      CREATE TABLE IF NOT EXISTS hub_event_frames (
          session_id TEXT NOT NULL,
          org_id TEXT NOT NULL,
          seq INTEGER NOT NULL,
          frame_json TEXT NOT NULL,
          PRIMARY KEY (session_id, seq)
      );
      CREATE INDEX IF NOT EXISTS idx_hub_frames_org ON hub_event_frames(session_id, org_id, seq);

      CREATE TABLE IF NOT EXISTS hub_principals (
          principal_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          disabled INTEGER NOT NULL DEFAULT 0,
          payload_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_hitl_tickets (
          ticket_id TEXT PRIMARY KEY,
          session_id TEXT NOT NULL,
          org_id TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_tickets_org ON hub_hitl_tickets(org_id);

      CREATE TABLE IF NOT EXISTS hub_idempotency_keys (
          idempotency_key TEXT PRIMARY KEY,
          org_id TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS hub_budget_policies (
          org_id TEXT NOT NULL,
          team_id TEXT NOT NULL,
          cap_num TEXT NOT NULL,
          cap_den TEXT NOT NULL,
          warn_num TEXT NOT NULL,
          warn_den TEXT NOT NULL,
          downgrade_model_id TEXT NOT NULL,
          PRIMARY KEY (org_id, team_id)
      );

      CREATE TABLE IF NOT EXISTS hub_finops_entries (
          entry_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          team_id TEXT NOT NULL,
          harness_id TEXT NOT NULL,
          category TEXT NOT NULL,
          cost_num TEXT NOT NULL,
          cost_den TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_finops_org ON hub_finops_entries(org_id);

      CREATE TABLE IF NOT EXISTS hub_audit_records (
          record_id TEXT PRIMARY KEY,
          track TEXT NOT NULL,
          org_id TEXT NOT NULL,
          seq INTEGER NOT NULL,
          prev_hash TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_audit_org ON hub_audit_records(org_id, track, seq);

      CREATE TABLE IF NOT EXISTS hub_a2a_tasks (
          task_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          context_id TEXT NOT NULL,
          status TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_a2a_org_ctx ON hub_a2a_tasks(org_id, context_id);

      CREATE TABLE IF NOT EXISTS hub_async_jobs (
          run_id TEXT PRIMARY KEY,
          org_id TEXT NOT NULL,
          status TEXT NOT NULL,
          payload_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_hub_async_org ON hub_async_jobs(org_id);

      CREATE TABLE IF NOT EXISTS hub_webhook_dedup (
          dedup_key TEXT PRIMARY KEY,
          org_id TEXT NOT NULL
      );
    `);
      ensureSqliteSchemaVersion(this._db, {
        component: "meowhub_state",
        expectedVersion: 1,
        description: "MeowHub sessions, SCIM tombstones, HITL tickets, idempotency, FinOps & audit chain",
      });
    } catch (err) {
      this._closed = true;
      try {
        this._db.close();
      } catch {
        // ignore close error during constructor rollback
      }
      throw err;
    }
  }

  public saveSessionSnapshot(
    sessionId: string,
    orgId: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._db
      .prepare("SELECT org_id FROM hub_sessions WHERE session_id = ?")
      .get(sessionId) as { org_id?: string } | undefined;
    if (existing && String(existing.org_id) !== orgId) {
      throw new Error(`CROSS_ORG_SESSION_OVERWRITE_FORBIDDEN:${sessionId}`);
    }
    this._db
      .prepare(
        `INSERT INTO hub_sessions (session_id, org_id, payload_json)
         VALUES (?, ?, ?)
         ON CONFLICT(session_id) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .run(sessionId, orgId, JSON.stringify(payload));
  }

  public getSessionSnapshot(
    sessionId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const row = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_sessions WHERE session_id = ? AND org_id = ?")
            .get(sessionId, options.orgId)
        : this._db
            .prepare("SELECT payload_json FROM hub_sessions WHERE session_id = ?")
            .get(sessionId)
    ) as { payload_json?: string } | undefined;
    return row?.payload_json ? (JSON.parse(String(row.payload_json)) as Record<string, unknown>) : null;
  }

  public listSessionSnapshots(
    options: { orgId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const rows = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_sessions WHERE org_id = ? ORDER BY rowid ASC")
            .all(options.orgId)
        : this._db.prepare("SELECT payload_json FROM hub_sessions ORDER BY rowid ASC").all()
    ) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(String(r.payload_json)) as Record<string, unknown>);
  }

  public appendEventFrame(
    sessionId: string,
    orgId: string,
    seq: number,
    frame: Record<string, unknown>,
  ): void {
    this._db
      .prepare(
        `INSERT OR REPLACE INTO hub_event_frames (session_id, org_id, seq, frame_json)
         VALUES (?, ?, ?, ?)`,
      )
      .run(sessionId, orgId, Math.trunc(seq), JSON.stringify(frame));
  }

  public listEventFrames(
    sessionId: string,
    options: { orgId?: string | null; sinceSeq?: number } = {},
  ): Array<Record<string, unknown>> {
    const sinceSeq = Math.trunc(options.sinceSeq ?? 0);
    const rows = (
      options.orgId != null
        ? this._db
            .prepare(
              `SELECT frame_json FROM hub_event_frames
               WHERE session_id = ? AND org_id = ? AND seq > ?
               ORDER BY seq ASC`,
            )
            .all(sessionId, options.orgId, sinceSeq)
        : this._db
            .prepare(
              `SELECT frame_json FROM hub_event_frames
               WHERE session_id = ? AND seq > ?
               ORDER BY seq ASC`,
            )
            .all(sessionId, sinceSeq)
    ) as Array<{ frame_json: string }>;
    return rows.map((r) => JSON.parse(String(r.frame_json)) as Record<string, unknown>);
  }

  public upsertPrincipal(principal: PrincipalRecord): PrincipalRecord {
    this._db.exec("BEGIN IMMEDIATE");
    try {
      const existing = this._db
        .prepare("SELECT org_id, disabled FROM hub_principals WHERE principal_id = ?")
        .get(principal.principal_id) as { org_id?: string; disabled?: number | bigint } | undefined;
      if (existing && String(existing.org_id) !== principal.org_id) {
        throw new Error(
          `CROSS_ORG_PRINCIPAL_OVERWRITE_FORBIDDEN:${principal.principal_id}:${String(existing.org_id)}!=${principal.org_id}`,
        );
      }
      const next: PrincipalRecord =
        existing && Number(existing.disabled) === 1
          ? { ...principal, disabled: true }
          : { ...principal };
      this._db
        .prepare(
          `INSERT INTO hub_principals (principal_id, org_id, disabled, payload_json)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(principal_id) DO UPDATE SET
             disabled = CASE WHEN hub_principals.disabled = 1 THEN 1 ELSE excluded.disabled END,
             payload_json = excluded.payload_json
           WHERE hub_principals.org_id = excluded.org_id`,
        )
        .run(next.principal_id, next.org_id, next.disabled ? 1 : 0, JSON.stringify(next));
      this._db.exec("COMMIT");
      return next;
    } catch (err) {
      this._db.exec("ROLLBACK");
      throw err;
    }
  }

  public getPrincipal(principalId: string): PrincipalRecord | null {
    const row = this._db
      .prepare("SELECT payload_json, disabled FROM hub_principals WHERE principal_id = ?")
      .get(principalId) as { payload_json?: string; disabled?: number | bigint } | undefined;
    if (!row?.payload_json) return null;
    const parsed = JSON.parse(String(row.payload_json)) as PrincipalRecord;
    if (Number(row.disabled) === 1 && !parsed.disabled) {
      return { ...parsed, disabled: true };
    }
    return parsed;
  }

  public setPrincipalDisabled(principalId: string, disabled = true): boolean {
    const existing = this.getPrincipal(principalId);
    if (!existing) return false;
    const updated: PrincipalRecord = { ...existing, disabled };
    this._db
      .prepare("UPDATE hub_principals SET disabled = ?, payload_json = ? WHERE principal_id = ?")
      .run(disabled ? 1 : 0, JSON.stringify(updated), principalId);
    return true;
  }

  public saveHitlTicket(
    ticketId: string,
    sessionId: string,
    orgId: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._db
      .prepare("SELECT org_id FROM hub_hitl_tickets WHERE ticket_id = ?")
      .get(ticketId) as { org_id?: string } | undefined;
    if (existing && String(existing.org_id) !== orgId) {
      throw new Error(`CROSS_ORG_TICKET_OVERWRITE_FORBIDDEN:${ticketId}`);
    }
    this._db
      .prepare(
        `INSERT INTO hub_hitl_tickets (ticket_id, session_id, org_id, payload_json)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(ticket_id) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .run(ticketId, sessionId, orgId, JSON.stringify(payload));
  }

  public getHitlTicket(
    ticketId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const row = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_hitl_tickets WHERE ticket_id = ? AND org_id = ?")
            .get(ticketId, options.orgId)
        : this._db
            .prepare("SELECT payload_json FROM hub_hitl_tickets WHERE ticket_id = ?")
            .get(ticketId)
    ) as { payload_json?: string } | undefined;
    return row?.payload_json ? (JSON.parse(String(row.payload_json)) as Record<string, unknown>) : null;
  }

  public recordIdempotencyKeyOnce(idempotencyKey: string, orgId: string): boolean {
    const res = this._db
      .prepare("INSERT OR IGNORE INTO hub_idempotency_keys (idempotency_key, org_id) VALUES (?, ?)")
      .run(idempotencyKey, orgId);
    return Number(res.changes ?? 0) > 0;
  }

  public hasIdempotencyKey(idempotencyKey: string): boolean {
    const row = this._db
      .prepare("SELECT 1 AS ok FROM hub_idempotency_keys WHERE idempotency_key = ?")
      .get(idempotencyKey);
    return row !== undefined;
  }

  public saveBudgetPolicy(policy: StoredBudgetPolicyRow): void {
    this._db
      .prepare(
        `INSERT INTO hub_budget_policies (
           org_id, team_id, cap_num, cap_den, warn_num, warn_den, downgrade_model_id
         ) VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(org_id, team_id) DO UPDATE SET
           cap_num = excluded.cap_num,
           cap_den = excluded.cap_den,
           warn_num = excluded.warn_num,
           warn_den = excluded.warn_den,
           downgrade_model_id = excluded.downgrade_model_id`,
      )
      .run(
        policy.org_id,
        policy.team_id,
        policy.cap_num,
        policy.cap_den,
        policy.warn_num,
        policy.warn_den,
        policy.downgrade_model_id,
      );
  }

  public getBudgetPolicy(orgId: string, teamId: string): StoredBudgetPolicyRow | null {
    const row = this._db
      .prepare("SELECT * FROM hub_budget_policies WHERE org_id = ? AND team_id = ?")
      .get(orgId, teamId) as StoredBudgetPolicyRow | undefined;
    return row ? { ...row } : null;
  }

  public appendFinopsEntry(entry: StoredFinopsEntryRow): void {
    this._db
      .prepare(
        `INSERT OR IGNORE INTO hub_finops_entries (
           entry_id, org_id, team_id, harness_id, category, cost_num, cost_den, payload_json
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        entry.entry_id,
        entry.org_id,
        entry.team_id,
        entry.harness_id,
        entry.category,
        entry.cost_num,
        entry.cost_den,
        JSON.stringify(entry.payload),
      );
  }

  public listFinopsEntries(options: { orgId?: string | null } = {}): StoredFinopsEntryRow[] {
    const rows = (
      options.orgId != null
        ? this._db
            .prepare("SELECT * FROM hub_finops_entries WHERE org_id = ? ORDER BY rowid ASC")
            .all(options.orgId)
        : this._db.prepare("SELECT * FROM hub_finops_entries ORDER BY rowid ASC").all()
    ) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      entry_id: String(r["entry_id"]),
      org_id: String(r["org_id"]),
      team_id: String(r["team_id"]),
      harness_id: String(r["harness_id"]),
      category: String(r["category"]),
      cost_num: String(r["cost_num"]),
      cost_den: String(r["cost_den"]),
      payload: JSON.parse(String(r["payload_json"])) as Record<string, unknown>,
    }));
  }

  public appendAuditRecord(record: StoredAuditRecordRow): void {
    this._db.exec("BEGIN IMMEDIATE");
    try {
      const existing = this._db
        .prepare("SELECT org_id, record_hash FROM hub_audit_records WHERE record_id = ?")
        .get(record.record_id) as { org_id?: string; record_hash?: string } | undefined;
      if (existing) {
        if (
          String(existing.org_id) !== record.org_id ||
          String(existing.record_hash) !== record.record_hash
        ) {
          throw new Error(`AUDIT_RECORD_IMMUTABLE_TAMPER_FORBIDDEN:${record.record_id}`);
        }
        this._db.exec("COMMIT");
        return;
      }
      this._db
        .prepare(
          `INSERT INTO hub_audit_records (
             record_id, track, org_id, seq, prev_hash, record_hash, payload_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          record.record_id,
          record.track,
          record.org_id,
          Math.trunc(record.seq),
          record.prev_hash,
          record.record_hash,
          JSON.stringify(record.payload),
        );
      this._db.exec("COMMIT");
    } catch (err) {
      this._db.exec("ROLLBACK");
      throw err;
    }
  }

  public listAuditRecords(
    options: { orgId?: string | null; track?: string | null } = {},
  ): StoredAuditRecordRow[] {
    const clauses: string[] = [];
    const params: string[] = [];
    if (options.orgId != null) {
      clauses.push("org_id = ?");
      params.push(options.orgId);
    }
    if (options.track != null) {
      clauses.push("track = ?");
      params.push(options.track);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this._db
      .prepare(`SELECT * FROM hub_audit_records ${where} ORDER BY seq ASC, rowid ASC`)
      .all(...params) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      record_id: String(r["record_id"]),
      track: String(r["track"]),
      org_id: String(r["org_id"]),
      seq: Number(r["seq"]),
      prev_hash: String(r["prev_hash"]),
      record_hash: String(r["record_hash"]),
      payload: JSON.parse(String(r["payload_json"])) as Record<string, unknown>,
    }));
  }

  public saveA2aTask(
    taskId: string,
    orgId: string,
    contextId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._db
      .prepare("SELECT org_id FROM hub_a2a_tasks WHERE task_id = ?")
      .get(taskId) as { org_id?: string } | undefined;
    if (existing && String(existing.org_id) !== orgId) {
      throw new Error(`CROSS_ORG_A2A_TASK_OVERWRITE_FORBIDDEN:${taskId}`);
    }
    this._db
      .prepare(
        `INSERT INTO hub_a2a_tasks (task_id, org_id, context_id, status, payload_json)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(task_id) DO UPDATE SET
           context_id = excluded.context_id,
           status = excluded.status,
           payload_json = excluded.payload_json`,
      )
      .run(taskId, orgId, contextId, status, JSON.stringify(payload));
  }

  public getA2aTask(
    taskId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const row = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_a2a_tasks WHERE task_id = ? AND org_id = ?")
            .get(taskId, options.orgId)
        : this._db
            .prepare("SELECT payload_json FROM hub_a2a_tasks WHERE task_id = ?")
            .get(taskId)
    ) as { payload_json?: string } | undefined;
    return row?.payload_json ? (JSON.parse(String(row.payload_json)) as Record<string, unknown>) : null;
  }

  public listA2aTasks(
    options: { orgId?: string | null; contextId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const clauses: string[] = [];
    const params: string[] = [];
    if (options.orgId != null) {
      clauses.push("org_id = ?");
      params.push(options.orgId);
    }
    if (options.contextId != null) {
      clauses.push("context_id = ?");
      params.push(options.contextId);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    const rows = this._db
      .prepare(`SELECT payload_json FROM hub_a2a_tasks ${where} ORDER BY rowid ASC`)
      .all(...params) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(String(r.payload_json)) as Record<string, unknown>);
  }

  public saveAsyncJob(
    runId: string,
    orgId: string,
    status: string,
    payload: Record<string, unknown>,
  ): void {
    const existing = this._db
      .prepare("SELECT org_id FROM hub_async_jobs WHERE run_id = ?")
      .get(runId) as { org_id?: string } | undefined;
    if (existing && String(existing.org_id) !== orgId) {
      throw new Error(`CROSS_ORG_ASYNC_JOB_OVERWRITE_FORBIDDEN:${runId}`);
    }
    this._db
      .prepare(
        `INSERT INTO hub_async_jobs (run_id, org_id, status, payload_json)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(run_id) DO UPDATE SET
           status = excluded.status,
           payload_json = excluded.payload_json`,
      )
      .run(runId, orgId, status, JSON.stringify(payload));
  }

  public getAsyncJob(
    runId: string,
    options: { orgId?: string | null } = {},
  ): Record<string, unknown> | null {
    const row = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_async_jobs WHERE run_id = ? AND org_id = ?")
            .get(runId, options.orgId)
        : this._db
            .prepare("SELECT payload_json FROM hub_async_jobs WHERE run_id = ?")
            .get(runId)
    ) as { payload_json?: string } | undefined;
    return row?.payload_json ? (JSON.parse(String(row.payload_json)) as Record<string, unknown>) : null;
  }

  public listAsyncJobs(
    options: { orgId?: string | null } = {},
  ): Array<Record<string, unknown>> {
    const rows = (
      options.orgId != null
        ? this._db
            .prepare("SELECT payload_json FROM hub_async_jobs WHERE org_id = ? ORDER BY rowid ASC")
            .all(options.orgId)
        : this._db.prepare("SELECT payload_json FROM hub_async_jobs ORDER BY rowid ASC").all()
    ) as Array<{ payload_json: string }>;
    return rows.map((r) => JSON.parse(String(r.payload_json)) as Record<string, unknown>);
  }

  public recordWebhookDedupOnce(turnId: string, callId: string, orgId: string): boolean {
    const key = `${turnId}:${callId}`;
    const res = this._db
      .prepare("INSERT OR IGNORE INTO hub_webhook_dedup (dedup_key, org_id) VALUES (?, ?)")
      .run(key, orgId);
    return Number(res.changes ?? 0) > 0;
  }

  public hasWebhookDedup(turnId: string, callId: string): boolean {
    const key = `${turnId}:${callId}`;
    const row = this._db
      .prepare("SELECT 1 AS ok FROM hub_webhook_dedup WHERE dedup_key = ?")
      .get(key);
    return row !== undefined;
  }

  public flush(): void {
    if (this._closed) return;
    if (this._pathStr !== ":memory:") {
      this._db.exec("PRAGMA wal_checkpoint(PASSIVE);");
    }
  }

  public close(): void {
    if (this._closed) return;
    this._closed = true;
    this._db.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }
}
