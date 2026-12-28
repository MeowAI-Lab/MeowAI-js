/**
 * Wave A-03 & A-04: Zero-Docker SQLite WAL + FTS5 DocumentStore, VectorIndex & EventStore.
 * Powered by Node.js 24+ native `node:sqlite` (`DatabaseSync`).
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  buildCjkSearchTokens,
  buildFts5MatchExpr,
  ensureSqliteSchemaVersion,
  type SchemaVersionInfo,
} from "@meowai/core";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import {
  ContentStatus,
  TaintLevel,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type GrepMatch,
  type OutlineItem,
  type RetrievedEvidence,
  type RunEvent,
} from "../domain/models.js";
import type { DocumentStore, EventStore, VectorIndex } from "../domain/protocols.js";
import { validateSafeRegex } from "../retrieval/explorer.js";
import {
  compileFilterAstSql,
  escapeSqlLikeWildcards,
  type FilterGroup,
} from "../retrieval/query-intelligence.js";
import { cosineSimilarity, splitLines, utf8TruncateLines } from "./memory-store.js";

const SQLITE_DDL = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS documents (
    tenant_id    TEXT NOT NULL,
    doc_id       TEXT NOT NULL,
    title        TEXT NOT NULL,
    category     TEXT NOT NULL,
    content      TEXT NOT NULL,
    acl_roles    TEXT NOT NULL,
    version      INTEGER NOT NULL,
    updated_at   TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    status       TEXT NOT NULL,
    taint_level  TEXT NOT NULL,
    metadata     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, doc_id)
);

CREATE TABLE IF NOT EXISTS chunks (
    tenant_id     TEXT NOT NULL,
    chunk_id      TEXT NOT NULL,
    doc_id        TEXT NOT NULL,
    title         TEXT NOT NULL,
    section_path  TEXT NOT NULL,
    content       TEXT NOT NULL,
    index_text    TEXT NOT NULL DEFAULT '',
    search_tokens TEXT NOT NULL DEFAULT '',
    start_line    INTEGER NOT NULL,
    end_line      INTEGER NOT NULL,
    page_no       INTEGER,
    acl_roles     TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    content_hash  TEXT NOT NULL,
    embedding     TEXT,
    taint_level   TEXT NOT NULL,
    metadata      TEXT NOT NULL,
    PRIMARY KEY (tenant_id, chunk_id),
    FOREIGN KEY (tenant_id, doc_id) REFERENCES documents (tenant_id, doc_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sqlite_chunks_tenant_doc ON chunks (tenant_id, doc_id);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    tenant_id UNINDEXED,
    chunk_id UNINDEXED,
    doc_id UNINDEXED,
    search_tokens
);

CREATE TABLE IF NOT EXISTS run_events (
    run_id     TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    payload    TEXT NOT NULL,
    timestamp  TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);

CREATE TABLE IF NOT EXISTS store_metadata (
    meta_key   TEXT PRIMARY KEY,
    meta_value TEXT NOT NULL
);
`;

interface RawDocRow {
  tenant_id: string;
  doc_id: string;
  title: string;
  category: string;
  content: string;
  acl_roles: string;
  version: number | bigint;
  updated_at: string;
  content_hash: string;
  status: string;
  taint_level: string;
  metadata: string;
}

interface RawChunkRow {
  tenant_id: string;
  chunk_id: string;
  doc_id: string;
  title: string;
  section_path: string;
  content: string;
  index_text?: string;
  start_line: number | bigint;
  end_line: number | bigint;
  page_no: number | bigint | null;
  acl_roles: string;
  updated_at: string;
  content_hash: string;
  embedding: string | Uint8Array | null;
  taint_level: string;
  metadata: string;
  doc_acl_roles?: string;
  doc_category?: string;
  bm25_rank?: number;
}

function parseSafeAclRoles(raw: unknown): string[] | null {
  if (typeof raw !== "string") {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return null;
    }
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return null;
  }
}

function canCtxAccessRawAcl(ctx: RequestContext, rawAcl: unknown): boolean {
  const roles = parseSafeAclRoles(rawAcl);
  if (roles === null) {
    return false;
  }
  return ctx.canAccessRoles(new Set(roles));
}

function parseSafeJsonObject(raw: unknown): Record<string, unknown> {
  if (typeof raw !== "string") {
    return {};
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Malformed legacy metadata falls back safely to empty object
  }
  return {};
}

function encodeEmbedding(
  vec: readonly number[] | null,
  binary: boolean,
): Buffer | string | null {
  if (vec === null) {
    return null;
  }
  if (!binary) {
    return JSON.stringify(vec);
  }
  const buf = Buffer.allocUnsafe(vec.length * 4);
  for (let i = 0; i < vec.length; i += 1) {
    buf.writeFloatLE(vec[i]!, i * 4);
  }
  return buf;
}

function parseSafeEmbedding(raw: string | Uint8Array | null): number[] | null {
  if (!raw) {
    return null;
  }
  if (raw instanceof Uint8Array) {
    if (raw.byteLength === 0 || raw.byteLength % 4 !== 0) {
      return null;
    }
    const count = raw.byteLength / 4;
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const out = new Array<number>(count);
    for (let i = 0; i < count; i += 1) {
      const val = view.getFloat32(i * 4, true);
      if (!Number.isFinite(val)) {
        return null;
      }
      out[i] = val;
    }
    return out;
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.every((v) => typeof v === "number" && Number.isFinite(v))) {
      return parsed;
    }
  } catch {
    // Malformed legacy embedding ignored safely
  }
  return null;
}

function buildSqliteAclPredicate(
  columnExpr: string,
  roles: readonly string[],
): { sql: string; params: string[] } {
  if (roles.includes("admin")) {
    return { sql: "1 = 1", params: [] };
  }
  const effectiveRoles = [...new Set(["public", ...roles])];
  const placeholders = effectiveRoles.map(() => "?").join(", ");
  return {
    sql:
      `(CASE WHEN json_valid(${columnExpr}) AND json_type(${columnExpr}) = 'array' ` +
      `THEN (json_array_length(${columnExpr}) = 0 OR EXISTS (SELECT 1 FROM json_each(${columnExpr}) WHERE value IN (${placeholders}))) ` +
      `ELSE 0 END)`,
    params: effectiveRoles,
  };
}

export class SQLiteKnowledgeStore implements DocumentStore, VectorIndex, EventStore {
  private readonly dbPath: string;
  private readonly rrfK: number;
  private readonly recencyHalfLifeDays: number;
  private readonly maxDenseScan: number;
  private readonly denseScanMode: "recent_bounded" | "full_authorized";
  private readonly binaryEmbeddings: boolean;
  private readonly db: DatabaseSync;
  public readonly schema_info: SchemaVersionInfo;
  private closed = false;

  public constructor(
    dbPath = ":memory:",
    options: {
      rrfK?: number;
      recencyHalfLifeDays?: number;
      maxDenseScan?: number;
      denseScanMode?: "recent_bounded" | "full_authorized";
      binaryEmbeddings?: boolean;
    } = {},
  ) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.rrfK = options.rrfK ?? 60;
    this.recencyHalfLifeDays = options.recencyHalfLifeDays ?? 365.0;
    this.maxDenseScan = Math.max(50, options.maxDenseScan ?? 500);
    this.denseScanMode = options.denseScanMode ?? "recent_bounded";
    this.binaryEmbeddings = options.binaryEmbeddings ?? true;
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(SQLITE_DDL);

    const cols = new Set(
      (this.db.prepare("PRAGMA table_info(chunks)").all() as Array<{ name: string }>).map(
        (r) => r.name,
      ),
    );
    if (!cols.has("index_text")) {
      this.db.exec("ALTER TABLE chunks ADD COLUMN index_text TEXT NOT NULL DEFAULT ''");
    }
    if (!cols.has("search_tokens")) {
      this.db.exec("ALTER TABLE chunks ADD COLUMN search_tokens TEXT NOT NULL DEFAULT ''");
    }

    const ftsCountRow = this.db.prepare("SELECT COUNT(*) AS cnt FROM chunks_fts").get() as {
      cnt: number | bigint;
    };
    const chunkCountRow = this.db.prepare("SELECT COUNT(*) AS cnt FROM chunks").get() as {
      cnt: number | bigint;
    };
    if (Number(chunkCountRow.cnt) > 0 && Number(ftsCountRow.cnt) === 0) {
      const rows = this.db
        .prepare(
          "SELECT tenant_id, chunk_id, doc_id, title, section_path, content, index_text FROM chunks",
        )
        .all() as unknown as Array<{
        tenant_id: string;
        chunk_id: string;
        doc_id: string;
        title: string;
        section_path: string;
        content: string;
        index_text: string;
      }>;
      const updStmt = this.db.prepare(
        "UPDATE chunks SET search_tokens = ? WHERE tenant_id = ? AND chunk_id = ?",
      );
      const insFtsStmt = this.db.prepare(
        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
      );
      for (const r of rows) {
        const searchable = r.index_text || `${r.title} ${r.section_path} ${r.content}`;
        const toks = buildCjkSearchTokens(searchable);
        updStmt.run(toks, r.tenant_id, r.chunk_id);
        insFtsStmt.run(r.tenant_id, r.chunk_id, r.doc_id, toks);
      }
    }

    this.schema_info = ensureSqliteSchemaVersion(this.db, {
      component: "meowrag_sqlite",
      expectedVersion: 2,
      description: "Documents, chunks with CJK FTS5 search_tokens, and run_events",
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

  public async [Symbol.asyncDispose](): Promise<void> {
    this.close();
  }

  private static rowToDoc(row: RawDocRow): Document {
    const roles = parseSafeAclRoles(row.acl_roles);
    return createDocument({
      tenant_id: row.tenant_id,
      doc_id: row.doc_id,
      title: row.title,
      category: row.category,
      content: row.content,
      acl_roles: roles ?? ["__malformed_acl_deny__"],
      version: Number(row.version),
      updated_at: new Date(row.updated_at),
      content_hash: row.content_hash,
      status: row.status as ContentStatus,
      taint_level: row.taint_level as TaintLevel,
      metadata: parseSafeJsonObject(row.metadata),
    });
  }

  private static rowToChunk(row: RawChunkRow): Chunk {
    const metadata = parseSafeJsonObject(row.metadata);
    if (metadata["category"] === undefined && row.doc_category !== undefined) {
      metadata["category"] = row.doc_category;
    }
    const roles = parseSafeAclRoles(row.acl_roles);
    const parentChunkId =
      typeof metadata["parent_chunk_id"] === "string" ? metadata["parent_chunk_id"] : null;
    return createChunk({
      tenant_id: row.tenant_id,
      chunk_id: row.chunk_id,
      doc_id: row.doc_id,
      parent_chunk_id: parentChunkId,
      title: row.title,
      section_path: row.section_path,
      content: row.content,
      index_text: row.index_text ?? "",
      start_line: Number(row.start_line),
      end_line: Number(row.end_line),
      page_no: row.page_no != null ? Number(row.page_no) : null,
      acl_roles: roles ?? ["__malformed_acl_deny__"],
      updated_at: new Date(row.updated_at),
      content_hash: row.content_hash,
      embedding: parseSafeEmbedding(row.embedding),
      taint_level: row.taint_level as TaintLevel,
      metadata,
    });
  }

  public async upsertDocument(
    doc: Document,
    chunks: readonly Chunk[],
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<void> {
    const callerCtx = options.callerCtx ?? null;
    if (callerCtx && callerCtx.tenant_id !== doc.tenant_id) {
      throw new TenantAccessDeniedError("Cannot write document across tenant boundary.");
    }
    for (const ch of chunks) {
      if (ch.tenant_id !== doc.tenant_id || ch.doc_id !== doc.doc_id) {
        throw new Error("Chunk tenant_id/doc_id must match parent Document.");
      }
      if (ch.embedding !== null && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (callerCtx && !callerCtx.acl_roles.has("admin")) {
        const existingRow = this.db
          .prepare("SELECT acl_roles FROM documents WHERE tenant_id = ? AND doc_id = ?")
          .get(doc.tenant_id, doc.doc_id) as { acl_roles: string } | undefined;
        if (existingRow) {
          if (!canCtxAccessRawAcl(callerCtx, existingRow.acl_roles)) {
            throw new TenantAccessDeniedError(
              `Caller lacks ACL permission to overwrite existing document '${doc.doc_id}'.`,
            );
          }
        }
      }

      this.db
        .prepare(
          `
          INSERT INTO documents (
              tenant_id, doc_id, title, category, content, acl_roles,
              version, updated_at, content_hash, status, taint_level, metadata
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT (tenant_id, doc_id) DO UPDATE SET
              title = excluded.title,
              category = excluded.category,
              content = excluded.content,
              acl_roles = excluded.acl_roles,
              version = excluded.version,
              updated_at = excluded.updated_at,
              content_hash = excluded.content_hash,
              status = excluded.status,
              taint_level = excluded.taint_level,
              metadata = excluded.metadata
          `,
        )
        .run(
          doc.tenant_id,
          doc.doc_id,
          doc.title,
          doc.category,
          doc.content,
          JSON.stringify([...doc.acl_roles].sort()),
          doc.version,
          doc.updated_at.toISOString(),
          doc.content_hash,
          doc.status,
          doc.taint_level,
          JSON.stringify(doc.metadata),
        );

      this.db
        .prepare("DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?")
        .run(doc.tenant_id, doc.doc_id);
      this.db
        .prepare("DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?")
        .run(doc.tenant_id, doc.doc_id);

      const insChunk = this.db.prepare(
        `
        INSERT INTO chunks (
            tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
            start_line, end_line, page_no, acl_roles, updated_at,
            content_hash, embedding, taint_level, metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `,
      );
      const insFts = this.db.prepare(
        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
      );

      for (const ch of chunks) {
        const toks = buildCjkSearchTokens(
          ch.index_text || `${ch.title} ${ch.section_path} ${ch.content}`,
        );
        insChunk.run(
          ch.tenant_id,
          ch.chunk_id,
          ch.doc_id,
          ch.title,
          ch.section_path,
          ch.content,
          ch.index_text,
          toks,
          ch.start_line,
          ch.end_line,
          ch.page_no,
          JSON.stringify([...ch.acl_roles].sort()),
          ch.updated_at.toISOString(),
          ch.content_hash,
          encodeEmbedding(ch.embedding, this.binaryEmbeddings),
          ch.taint_level,
          JSON.stringify(
            ch.parent_chunk_id && ch.metadata["parent_chunk_id"] === undefined
              ? { ...ch.metadata, parent_chunk_id: ch.parent_chunk_id }
              : ch.metadata,
          ),
        );
        insFts.run(ch.tenant_id, ch.chunk_id, ch.doc_id, toks);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async upsertChunks(
    chunks: readonly Chunk[],
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<void> {
    if (chunks.length === 0) return;
    const callerCtx = options.callerCtx ?? null;
    for (const ch of chunks) {
      if (callerCtx && callerCtx.tenant_id !== ch.tenant_id) {
        throw new TenantAccessDeniedError("Cannot write chunks across tenant boundary.");
      }
      if (ch.embedding !== null && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
    }
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const checkExistingChunk = this.db.prepare(
        "SELECT doc_id, acl_roles FROM chunks WHERE tenant_id = ? AND chunk_id = ?",
      );
      for (const ch of chunks) {
        const existingChunk = checkExistingChunk.get(ch.tenant_id, ch.chunk_id) as
          | { doc_id: string; acl_roles: string }
          | undefined;
        if (existingChunk) {
          if (existingChunk.doc_id !== ch.doc_id) {
            throw new TenantAccessDeniedError(
              `Chunk '${ch.chunk_id}' belongs to document '${existingChunk.doc_id}', not '${ch.doc_id}'.`,
            );
          }
          if (
            callerCtx &&
            !callerCtx.acl_roles.has("admin") &&
            !canCtxAccessRawAcl(callerCtx, existingChunk.acl_roles)
          ) {
            throw new TenantAccessDeniedError(
              `Caller lacks ACL permission to update chunk '${ch.chunk_id}'.`,
            );
          }
        }
      }

      if (callerCtx && !callerCtx.acl_roles.has("admin")) {
        const checkDoc = this.db.prepare(
          "SELECT acl_roles FROM documents WHERE tenant_id = ? AND doc_id = ?",
        );
        const checkedDocs = new Set<string>();
        for (const ch of chunks) {
          const dk = `${ch.tenant_id}\0${ch.doc_id}`;
          if (checkedDocs.has(dk)) continue;
          checkedDocs.add(dk);
          const existingRow = checkDoc.get(ch.tenant_id, ch.doc_id) as
            | { acl_roles: string }
            | undefined;
          if (existingRow) {
            if (!canCtxAccessRawAcl(callerCtx, existingRow.acl_roles)) {
              throw new TenantAccessDeniedError(
                `Caller lacks ACL permission to update chunks for document '${ch.doc_id}'.`,
              );
            }
          }
        }
      }

      const stmt = this.db.prepare(
        `
        INSERT INTO chunks (
            tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
            start_line, end_line, page_no, acl_roles, updated_at,
            content_hash, embedding, taint_level, metadata
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
            title = excluded.title,
            section_path = excluded.section_path,
            content = excluded.content,
            index_text = excluded.index_text,
            search_tokens = excluded.search_tokens,
            start_line = excluded.start_line,
            end_line = excluded.end_line,
            page_no = excluded.page_no,
            acl_roles = excluded.acl_roles,
            content_hash = excluded.content_hash,
            embedding = excluded.embedding,
            taint_level = excluded.taint_level,
            metadata = excluded.metadata,
            updated_at = excluded.updated_at
        `,
      );
      const delFts = this.db.prepare("DELETE FROM chunks_fts WHERE tenant_id = ? AND chunk_id = ?");
      const insFts = this.db.prepare(
        "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
      );
      for (const ch of chunks) {
        const toks = buildCjkSearchTokens(
          ch.index_text || `${ch.title} ${ch.section_path} ${ch.content}`,
        );
        stmt.run(
          ch.tenant_id,
          ch.chunk_id,
          ch.doc_id,
          ch.title,
          ch.section_path,
          ch.content,
          ch.index_text,
          toks,
          ch.start_line,
          ch.end_line,
          ch.page_no,
          JSON.stringify([...ch.acl_roles].sort()),
          ch.updated_at.toISOString(),
          ch.content_hash,
          encodeEmbedding(ch.embedding, this.binaryEmbeddings),
          ch.taint_level,
          JSON.stringify(
            ch.parent_chunk_id && ch.metadata["parent_chunk_id"] === undefined
              ? { ...ch.metadata, parent_chunk_id: ch.parent_chunk_id }
              : ch.metadata,
          ),
        );
        delFts.run(ch.tenant_id, ch.chunk_id);
        insFts.run(ch.tenant_id, ch.chunk_id, ch.doc_id, toks);
      }
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async getDocument(ctx: RequestContext, docId: string): Promise<Document | null> {
    const row = this.db
      .prepare("SELECT * FROM documents WHERE tenant_id = ? AND doc_id = ?")
      .get(ctx.tenant_id, docId) as RawDocRow | undefined;
    if (!row || !canCtxAccessRawAcl(ctx, row.acl_roles)) return null;
    return SQLiteKnowledgeStore.rowToDoc(row);
  }

  public async getDocumentChunks(ctx: RequestContext, docId: string): Promise<Chunk[]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return [];
    const rows = this.db
      .prepare(
        "SELECT * FROM chunks WHERE tenant_id = ? AND doc_id = ? ORDER BY start_line ASC, chunk_id ASC",
      )
      .all(ctx.tenant_id, docId) as unknown as RawChunkRow[];
    return rows.map((r) => SQLiteKnowledgeStore.rowToChunk(r));
  }

  public async getMetaKv(key: string): Promise<string | null> {
    const row = this.db
      .prepare("SELECT meta_value FROM store_metadata WHERE meta_key = ?")
      .get(key) as { meta_value?: unknown } | undefined;
    return typeof row?.meta_value === "string" ? row.meta_value : null;
  }

  public async setMetaKv(key: string, value: string): Promise<void> {
    this.db
      .prepare(
        "INSERT INTO store_metadata (meta_key, meta_value) VALUES (?, ?) " +
          "ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value",
      )
      .run(key, value);
  }

  public async deleteDocument(ctx: RequestContext, docId: string): Promise<boolean> {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT * FROM documents WHERE tenant_id = ? AND doc_id = ?")
        .get(ctx.tenant_id, docId) as RawDocRow | undefined;
      if (!row || !canCtxAccessRawAcl(ctx, row.acl_roles)) {
        this.db.exec("COMMIT");
        return false;
      }
      this.db
        .prepare("DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?")
        .run(ctx.tenant_id, docId);
      const res = this.db
        .prepare("DELETE FROM documents WHERE tenant_id = ? AND doc_id = ?")
        .run(ctx.tenant_id, docId);
      this.db.exec("COMMIT");
      return Number(res.changes) > 0;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async deleteDocumentChunks(ctx: RequestContext, docId: string): Promise<number> {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare("SELECT * FROM documents WHERE tenant_id = ? AND doc_id = ?")
        .get(ctx.tenant_id, docId) as RawDocRow | undefined;
      if (!row || !canCtxAccessRawAcl(ctx, row.acl_roles)) {
        this.db.exec("COMMIT");
        return 0;
      }
      this.db
        .prepare("DELETE FROM chunks_fts WHERE tenant_id = ? AND doc_id = ?")
        .run(ctx.tenant_id, docId);
      const res = this.db
        .prepare("DELETE FROM chunks WHERE tenant_id = ? AND doc_id = ?")
        .run(ctx.tenant_id, docId);
      this.db.exec("COMMIT");
      return Number(res.changes);
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async listDocuments(
    ctx: RequestContext,
    options: { category?: string | null; prefix?: string | null } = {},
  ): Promise<Document[]> {
    const docAcl = buildSqliteAclPredicate("acl_roles", [...ctx.acl_roles]);
    const clauses = ["tenant_id = ?", docAcl.sql];
    const params: Array<string> = [ctx.tenant_id, ...docAcl.params];
    if (options.category != null) {
      clauses.push("category = ?");
      params.push(options.category);
    }
    if (options.prefix != null) {
      clauses.push("(doc_id LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\')");
      const like = `${escapeSqlLikeWildcards(options.prefix)}%`;
      params.push(like, like);
    }
    const sql = `SELECT * FROM documents WHERE ${clauses.join(" AND ")} ORDER BY doc_id`;
    const rows = this.db.prepare(sql).all(...params) as unknown as RawDocRow[];
    return rows
      .filter((r) => canCtxAccessRawAcl(ctx, r.acl_roles))
      .map((r) => SQLiteKnowledgeStore.rowToDoc(r));
  }

  public async getOutline(ctx: RequestContext, docId: string): Promise<OutlineItem[]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return [];
    const lines = splitLines(doc.content);
    const rawHeadings: Array<[number, string, number]> = [];
    let inFence = false;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      if (line.trim().startsWith("```")) {
        inFence = !inFence;
        continue;
      }
      if (inFence) continue;
      const m = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
      if (m) rawHeadings.push([m[1]!.length, m[2]!, i + 1]);
    }
    return rawHeadings.map(([level, heading, startLine], i) => {
      const next = rawHeadings[i + 1];
      return {
        level,
        heading,
        start_line: startLine,
        end_line: next ? next[2] - 1 : Math.max(startLine, lines.length),
      };
    });
  }

  public async readSection(
    ctx: RequestContext,
    docId: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number } = {},
  ): Promise<[string, string | null]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) return ["", null];
    const lines = splitLines(doc.content);
    const safeStart = Math.max(1, options.startLine ?? 1);
    const safeEnd =
      options.endLine != null ? Math.min(lines.length, options.endLine) : lines.length;
    if (safeStart > lines.length || safeStart > safeEnd) return ["", null];
    const [formatted, nextLine] = utf8TruncateLines(lines.slice(safeStart - 1, safeEnd), {
      startLineNo: safeStart,
      maxBytes: options.maxBytes ?? 30720,
    });
    return [formatted, nextLine !== null ? `${docId}:${nextLine}` : null];
  }

  public async grepDocuments(
    ctx: RequestContext,
    pattern: string,
    options: { docIds?: readonly string[] | null; limit?: number } = {},
  ): Promise<GrepMatch[]> {
    validateSafeRegex(pattern);
    const compiled = new RegExp(pattern, "i");
    const limit = options.limit ?? 20;
    const docs = await this.listDocuments(ctx);
    const docFilter = options.docIds ? new Set(options.docIds) : null;
    const matches: GrepMatch[] = [];
    let scannedBytes = 0;

    for (const doc of docs) {
      if (docFilter !== null && !docFilter.has(doc.doc_id)) continue;
      const lines = splitLines(doc.content);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]!;
        scannedBytes += Buffer.byteLength(line, "utf8");
        if (scannedBytes > 1_048_576) return matches;
        if (compiled.test(line)) {
          matches.push({
            doc_id: doc.doc_id,
            title: doc.title,
            line_no: i + 1,
            line_text: line.trim(),
          });
          if (matches.length >= limit) return matches;
        }
      }
    }
    return matches;
  }

  public async searchHybrid(
    ctx: RequestContext,
    query: string,
    queryEmbedding: readonly number[] | null,
    options: { topK?: number; category?: string | null; metadataFilter?: unknown } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 10;
    const ftsExpr = buildFts5MatchExpr(query);
    const ftsLimit = Math.max(topK * 8, 64);
    const lexical: Array<[Chunk, number]> = [];
    const seenChunks = new Map<string, Chunk>();
    const rolesList = [...ctx.acl_roles];
    const chunkAcl = buildSqliteAclPredicate("c.acl_roles", rolesList);
    const docAcl = buildSqliteAclPredicate("d.acl_roles", rolesList);

    let filterSql = "";
    let filterParams: Array<string | number> = [];
    if (
      options.metadataFilter &&
      typeof options.metadataFilter === "object" &&
      "predicates" in options.metadataFilter
    ) {
      const [compiledSql, compiledParams] = compileFilterAstSql(
        options.metadataFilter as FilterGroup,
        { dialect: "sqlite" },
      );
      filterSql = compiledSql;
      filterParams = compiledParams.map((p) => (typeof p === "number" ? p : String(p)));
    }

    if (ftsExpr) {
      let ftsSql =
        "SELECT c.*, d.acl_roles AS doc_acl_roles, d.category AS doc_category, bm25(chunks_fts) AS bm25_rank " +
        "FROM chunks_fts f " +
        "JOIN chunks c ON c.tenant_id = f.tenant_id AND c.chunk_id = f.chunk_id " +
        "JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id " +
        `WHERE chunks_fts MATCH ? AND f.tenant_id = ? AND ${chunkAcl.sql} AND ${docAcl.sql}`;
      const ftsParams: Array<string | number> = [
        ftsExpr,
        ctx.tenant_id,
        ...chunkAcl.params,
        ...docAcl.params,
      ];
      if (options.category != null) {
        ftsSql += " AND d.category = ?";
        ftsParams.push(options.category);
      }
      if (filterSql) {
        ftsSql += ` AND (${filterSql})`;
        ftsParams.push(...filterParams);
      }
      ftsSql += " ORDER BY bm25_rank ASC LIMIT ?";
      ftsParams.push(ftsLimit);

      const ftsRows = this.db.prepare(ftsSql).all(...ftsParams) as unknown as RawChunkRow[];
      const exactCodes = query.match(/[A-Z]{2,}(?:-[A-Z0-9]+)+/g) ?? [];
      for (const r of ftsRows) {
        if (!canCtxAccessRawAcl(ctx, r.doc_acl_roles) || !canCtxAccessRawAcl(ctx, r.acl_roles)) {
          continue;
        }
        const ch = SQLiteKnowledgeStore.rowToChunk(r);
        seenChunks.set(ch.chunk_id, ch);
        let lexScore = 1.0 / (1.0 + Math.max(0.0, Number(r.bm25_rank ?? 0) + 10.0));
        if (exactCodes.some((code) => ch.content.includes(code))) {
          lexScore += 0.5;
        }
        lexical.push([ch, lexScore]);
      }
    }

    const denseCandidates: Chunk[] = [...seenChunks.values()];
    if (queryEmbedding !== null) {
      let denseSql =
        "SELECT c.*, d.acl_roles AS doc_acl_roles, d.category AS doc_category FROM chunks c " +
        "JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id " +
        `WHERE c.tenant_id = ? AND c.embedding IS NOT NULL AND ${chunkAcl.sql} AND ${docAcl.sql}`;
      const denseParams: Array<string | number> = [
        ctx.tenant_id,
        ...chunkAcl.params,
        ...docAcl.params,
      ];
      if (options.category != null) {
        denseSql += " AND d.category = ?";
        denseParams.push(options.category);
      }
      if (filterSql) {
        denseSql += ` AND (${filterSql})`;
        denseParams.push(...filterParams);
      }
      if (this.denseScanMode === "recent_bounded") {
        denseSql += " ORDER BY c.updated_at DESC LIMIT ?";
        denseParams.push(this.maxDenseScan);
      }

      const denseRows = this.db.prepare(denseSql).all(...denseParams) as unknown as RawChunkRow[];
      for (const r of denseRows) {
        const cid = String(r.chunk_id);
        if (seenChunks.has(cid)) continue;
        if (!canCtxAccessRawAcl(ctx, r.doc_acl_roles) || !canCtxAccessRawAcl(ctx, r.acl_roles)) {
          continue;
        }
        const ch = SQLiteKnowledgeStore.rowToChunk(r);
        seenChunks.set(cid, ch);
        denseCandidates.push(ch);
      }
    }

    const dense: Array<[Chunk, number]> = [];
    if (queryEmbedding !== null) {
      for (const ch of denseCandidates) {
        if (ch.embedding !== null) {
          const sim = cosineSimilarity(queryEmbedding, ch.embedding);
          if (sim > 0) dense.push([ch, sim]);
        }
      }
    }

    lexical.sort((a, b) => b[1] - a[1]);
    dense.sort((a, b) => b[1] - a[1]);

    const rrf = new Map<string, number>();
    const byId = new Map<string, Chunk>();
    const rawLexById = new Map<string, number>();
    const rawDenseById = new Map<string, number>();
    const candCap = Math.max(topK * 3, 20);
    lexical.slice(0, candCap).forEach(([ch, score], idx) => {
      rrf.set(ch.chunk_id, (rrf.get(ch.chunk_id) ?? 0) + 1.0 / (this.rrfK + idx + 1));
      byId.set(ch.chunk_id, ch);
      rawLexById.set(ch.chunk_id, score);
    });
    dense.slice(0, candCap).forEach(([ch, sim], idx) => {
      rrf.set(ch.chunk_id, (rrf.get(ch.chunk_id) ?? 0) + 1.0 / (this.rrfK + idx + 1));
      byId.set(ch.chunk_id, ch);
      rawDenseById.set(ch.chunk_id, sim);
    });

    if (rrf.size === 0) return [];

    const nowMs = Date.now();
    let maxRrf = 0;
    for (const v of rrf.values()) {
      if (v > maxRrf) maxRrf = v;
    }
    if (maxRrf === 0) maxRrf = 1.0;

    const out: RetrievedEvidence[] = [];
    for (const [cid, raw] of rrf.entries()) {
      const ch = byId.get(cid)!;
      const ageDays = Math.max(0.0, (nowMs - ch.updated_at.getTime()) / 86_400_000);
      const recency = 0.85 + 0.15 * Math.exp((-Math.LN2 * ageDays) / this.recencyHalfLifeDays);
      const enrichedMeta: Record<string, unknown> = { ...ch.metadata };
      const rawDense = rawDenseById.get(cid);
      if (rawDense !== undefined) {
        enrichedMeta["raw_dense_cosine"] = Number(rawDense.toFixed(6));
      }
      const rawLex = rawLexById.get(cid);
      if (rawLex !== undefined) {
        enrichedMeta["raw_lexical_score"] = Number(rawLex.toFixed(6));
      }
      out.push(
        createRetrievedEvidence({
          chunk: { ...ch, metadata: enrichedMeta },
          score: Math.round(((raw / maxRrf) * recency) * 1_000_000) / 1_000_000,
          source_engine: "sqlite_fts5_hybrid_rrf",
        }),
      );
    }

    out.sort((a, b) => b.score - a.score);
    return out.slice(0, topK);
  }

  public async append(
    runId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<RunEvent> {
    const now = new Date();
    const row = this.db
      .prepare("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM run_events WHERE run_id = ?")
      .get(runId) as { max_seq: number | bigint };
    const seq = Number(row.max_seq) + 1;
    this.db
      .prepare(
        "INSERT INTO run_events (run_id, seq, event_type, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
      )
      .run(runId, seq, eventType, JSON.stringify(payload), now.toISOString());
    return { seq, run_id: runId, event_type: eventType, payload, timestamp: now };
  }

  public async replaySince(runId: string, lastSeq = 0): Promise<RunEvent[]> {
    const rows = this.db
      .prepare("SELECT * FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq ASC")
      .all(runId, lastSeq) as unknown as Array<{
      seq: number | bigint;
      run_id: string;
      event_type: string;
      payload: string;
      timestamp: string;
    }>;
    return rows.map((r) => ({
      seq: Number(r.seq),
      run_id: r.run_id,
      event_type: r.event_type,
      payload: JSON.parse(r.payload) as Record<string, unknown>,
      timestamp: new Date(r.timestamp),
    }));
  }
}
