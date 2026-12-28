/**
 * Wave A-06: ADR-001 Compliant Layer-0 SQLite WAL Record + Tombstone + Idempotency Store.
 *
 * Uses Node.js 24+ native `node:sqlite` (`DatabaseSync`) with zero C++ native module compilation.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { ensureSqliteSchemaVersion } from "./schema-version.js";

const CREDENTIAL_PATTERNS: readonly RegExp[] = [
  /\bsk-[A-Za-z0-9_-]{16,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /\bBearer\s+[A-Za-z0-9._-]{24,}\b/,
];

export function containsPlaintextCredential(text: string): boolean {
  return CREDENTIAL_PATTERNS.some((p) => p.test(text));
}

export interface StoredRecordRow {
  readonly record_id: string;
  readonly tenant_id: string;
  readonly owner_id: string;
  readonly kind: string;
  readonly content: string;
  readonly content_hash: string;
  readonly valid_at_iso: string;
  readonly invalid_at_iso: string | null;
  readonly observed_at_iso: string;
  readonly human_locked: boolean;
  readonly confidence: number;
  readonly epoch_id: number;
  readonly metadata: Record<string, unknown>;
}

interface RawScopedRow {
  record_id: string;
  tenant_id: string;
  owner_id: string;
  kind: string;
  content: string;
  content_hash: string;
  valid_at_iso: string;
  invalid_at_iso: string | null;
  observed_at_iso: string;
  human_locked: number | bigint;
  confidence: number;
  epoch_id: number | bigint;
  metadata_json: string;
}

export class SqliteTombstoneRecordStore {
  private readonly db: DatabaseSync;
  public readonly pathStr: string;
  private closed = false;

  public constructor(sqlitePath = ":memory:") {
    this.pathStr = sqlitePath;
    if (sqlitePath !== ":memory:") {
      fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
    }
    this.db = new DatabaseSync(sqlitePath);
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (sqlitePath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scoped_records (
          record_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          owner_id TEXT NOT NULL,
          kind TEXT NOT NULL DEFAULT 'semantic',
          content TEXT NOT NULL,
          content_hash TEXT NOT NULL,
          valid_at_iso TEXT NOT NULL,
          invalid_at_iso TEXT,
          observed_at_iso TEXT NOT NULL,
          human_locked INTEGER NOT NULL DEFAULT 0,
          confidence REAL NOT NULL DEFAULT 0.9,
          epoch_id INTEGER NOT NULL DEFAULT 1,
          metadata_json TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX IF NOT EXISTS idx_scoped_records_owner
          ON scoped_records(tenant_id, owner_id);

      CREATE TABLE IF NOT EXISTS record_tombstones (
          tenant_id TEXT NOT NULL,
          owner_id TEXT NOT NULL,
          content_hash TEXT NOT NULL,
          PRIMARY KEY (tenant_id, owner_id, content_hash)
      );

      CREATE TABLE IF NOT EXISTS dedup_markers (
          namespace TEXT NOT NULL,
          marker_id TEXT NOT NULL,
          PRIMARY KEY (namespace, marker_id)
      );
    `);
    ensureSqliteSchemaVersion(this.db, {
      component: "meowcore_tombstone",
      expectedVersion: 1,
      description: "Scoped records, RTBF tombstones, and dedup markers",
    });
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public getRecord(
    recordId: string,
    options: { tenantId?: string; ownerId?: string } = {},
  ): StoredRecordRow | null {
    let row: RawScopedRow | undefined;
    if (options.tenantId !== undefined && options.ownerId !== undefined) {
      row = this.db
        .prepare("SELECT * FROM scoped_records WHERE record_id = ? AND tenant_id = ? AND owner_id = ?")
        .get(recordId, options.tenantId, options.ownerId) as RawScopedRow | undefined;
    } else if (options.tenantId !== undefined) {
      row = this.db
        .prepare("SELECT * FROM scoped_records WHERE record_id = ? AND tenant_id = ?")
        .get(recordId, options.tenantId) as RawScopedRow | undefined;
    } else {
      row = this.db
        .prepare("SELECT * FROM scoped_records WHERE record_id = ?")
        .get(recordId) as RawScopedRow | undefined;
    }
    return row ? SqliteTombstoneRecordStore.toRow(row) : null;
  }

  public putRecord(row: StoredRecordRow): void {
    const res = this.db
      .prepare(
        `
        INSERT INTO scoped_records (
            record_id, tenant_id, owner_id, kind, content, content_hash,
            valid_at_iso, invalid_at_iso, observed_at_iso, human_locked,
            confidence, epoch_id, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(record_id) DO UPDATE SET
            kind = excluded.kind,
            content = excluded.content,
            content_hash = excluded.content_hash,
            valid_at_iso = excluded.valid_at_iso,
            invalid_at_iso = excluded.invalid_at_iso,
            observed_at_iso = excluded.observed_at_iso,
            human_locked = excluded.human_locked,
            confidence = excluded.confidence,
            epoch_id = excluded.epoch_id,
            metadata_json = excluded.metadata_json
        WHERE scoped_records.tenant_id = excluded.tenant_id
          AND scoped_records.owner_id = excluded.owner_id
        `,
      )
      .run(
        row.record_id,
        row.tenant_id,
        row.owner_id,
        row.kind,
        row.content,
        row.content_hash,
        row.valid_at_iso,
        row.invalid_at_iso,
        row.observed_at_iso,
        row.human_locked ? 1 : 0,
        row.confidence,
        row.epoch_id,
        JSON.stringify(row.metadata ?? {}),
      );
    if (Number(res.changes ?? 0) === 0) {
      throw new Error(`CROSS_TENANT_RECORD_CONFLICT:${row.record_id}`);
    }
  }

  public deleteAndTombstone(params: {
    tenantId: string;
    ownerId: string;
    recordId: string;
  }): boolean {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT tenant_id, owner_id, content_hash FROM scoped_records WHERE record_id = ?")
        .get(params.recordId) as
        | { tenant_id: string; owner_id: string; content_hash: string }
        | undefined;
      if (!row || row.tenant_id !== params.tenantId || row.owner_id !== params.ownerId) {
        this.db.exec("COMMIT");
        return false;
      }
      this.db
        .prepare(
          "INSERT OR IGNORE INTO record_tombstones (tenant_id, owner_id, content_hash) VALUES (?, ?, ?)",
        )
        .run(params.tenantId, params.ownerId, row.content_hash);
      this.db.prepare("DELETE FROM scoped_records WHERE record_id = ?").run(params.recordId);
      this.db.exec("COMMIT");
      return true;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  public isTombstoned(params: {
    tenantId: string;
    ownerId: string;
    contentHash: string;
  }): boolean {
    const row = this.db
      .prepare(
        "SELECT 1 AS found FROM record_tombstones WHERE tenant_id = ? AND owner_id = ? AND content_hash = ?",
      )
      .get(params.tenantId, params.ownerId, params.contentHash);
    return row !== undefined;
  }

  public listRecords(params: { tenantId: string; ownerId: string }): StoredRecordRow[] {
    const rows = this.db
      .prepare("SELECT * FROM scoped_records WHERE tenant_id = ? AND owner_id = ?")
      .all(params.tenantId, params.ownerId) as unknown as RawScopedRow[];
    return rows.map((r) => SqliteTombstoneRecordStore.toRow(r));
  }

  public markDedupOnce(params: { namespace: string; markerId: string }): boolean {
    const res = this.db
      .prepare("INSERT OR IGNORE INTO dedup_markers (namespace, marker_id) VALUES (?, ?)")
      .run(params.namespace, params.markerId);
    return Number(res.changes) > 0;
  }

  public hasDedupMarker(params: { namespace: string; markerId: string }): boolean {
    const row = this.db
      .prepare("SELECT 1 AS found FROM dedup_markers WHERE namespace = ? AND marker_id = ?")
      .get(params.namespace, params.markerId);
    return row !== undefined;
  }

  private static toRow(row: RawScopedRow): StoredRecordRow {
    return {
      record_id: String(row.record_id),
      tenant_id: String(row.tenant_id),
      owner_id: String(row.owner_id),
      kind: String(row.kind),
      content: String(row.content),
      content_hash: String(row.content_hash),
      valid_at_iso: String(row.valid_at_iso),
      invalid_at_iso: row.invalid_at_iso !== null ? String(row.invalid_at_iso) : null,
      observed_at_iso: String(row.observed_at_iso),
      human_locked: Boolean(Number(row.human_locked)),
      confidence: Number(row.confidence),
      epoch_id: Number(row.epoch_id),
      metadata: JSON.parse(String(row.metadata_json || "{}")) as Record<string, unknown>,
    };
  }
}
