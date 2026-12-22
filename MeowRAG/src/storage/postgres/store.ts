/**
 * Production PostgreSQL 16 (pgvector + FTS + RLS) DocumentStore & VectorIndex adapter.
 *
 * Enforces:
 * - Transaction-scoped `set_config('app.tenant_id', ..., true)` and `set_config('app.acl_roles', ..., true)` (PG RLS).
 * - Explicit index-level SQL `WHERE tenant_id = $1 AND ('public' = ANY(acl_roles) OR acl_roles && $2::text[])`.
 * - Advisory transaction lock (`pg_advisory_xact_lock`) preventing split-brain double writes.
 * - `embed_before_replace` semantics inside a single ACID transaction.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import {
  buildCjkSearchTokens,
  ensurePostgresSchemaVersion,
} from "@meowai/core";

import { RequestContext } from "../../domain/context.js";
import { TenantAccessDeniedError } from "../../domain/errors.js";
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
} from "../../domain/models.js";
import type { DocumentStore, VectorIndex } from "../../domain/protocols.js";
import { validateSafeRegex } from "../../retrieval/explorer.js";
import { escapeSqlLikeWildcards } from "../../retrieval/query-intelligence.js";
import { splitLines, utf8TruncateLines } from "../memory-store.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = path.resolve(__dirname, "schema.sql");

export interface PgClientLike {
  query(
    sql: string,
    params?: readonly unknown[],
  ): Promise<{ rows: Array<Record<string, unknown>>; rowCount: number | null }>;
  release(): void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
}

function advisoryLockKey(tenantId: string, docId: string): bigint {
  const digest = crypto.createHash("sha256").update(`${tenantId}:${docId}`, "utf8").digest();
  return digest.readBigInt64BE(0);
}

function parseVectorLiteral(vec: readonly number[] | null): string | null {
  if (!vec) {
    return null;
  }
  return `[${vec.map((v) => v.toFixed(8)).join(",")}]`;
}

function toDate(val: unknown): Date {
  if (val instanceof Date) {
    return val;
  }
  return new Date(String(val ?? new Date().toISOString()));
}

function toStringArray(val: unknown): string[] {
  if (Array.isArray(val)) {
    return val.map((x) => String(x));
  }
  if (typeof val === "string" && val.startsWith("{") && val.endsWith("}")) {
    return val
      .slice(1, -1)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return ["__malformed_acl_deny__"];
}

function toRecord(val: unknown): Record<string, unknown> {
  if (val && typeof val === "object" && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  if (typeof val === "string") {
    try {
      return JSON.parse(val) as Record<string, unknown>;
    } catch {
      return {};
    }
  }
  return {};
}

export class PostgresKnowledgeStore implements DocumentStore, VectorIndex {
  private readonly dsn: string;
  private readonly rrfK: number;
  private readonly poolMinSize: number;
  private readonly poolMaxSize: number;
  private readonly embeddingDimension: number | null;
  private pool: PgPoolLike | null = null;

  public constructor(
    dsn: string,
    options: {
      rrfK?: number;
      poolMinSize?: number;
      poolMaxSize?: number;
      embeddingDimension?: number | null;
      pool?: PgPoolLike;
    } = {},
  ) {
    this.dsn = dsn;
    this.rrfK = options.rrfK ?? 60;
    this.poolMinSize = options.poolMinSize ?? 2;
    this.poolMaxSize = options.poolMaxSize ?? 10;
    this.embeddingDimension =
      options.embeddingDimension != null && Number.isSafeInteger(options.embeddingDimension) && options.embeddingDimension > 0
        ? options.embeddingDimension
        : null;
    if (options.pool) {
      this.pool = options.pool;
    }
  }

  public async open(): Promise<void> {
    if (this.pool) {
      return;
    }
    let PoolCtor: new (config: Record<string, unknown>) => PgPoolLike;
    try {
      const modName = "pg";
      const mod = (await import(modName)) as {
        Pool?: new (config: Record<string, unknown>) => PgPoolLike;
        default?: { Pool?: new (config: Record<string, unknown>) => PgPoolLike };
      };
      const ctor = mod.Pool ?? mod.default?.Pool;
      if (!ctor) {
        throw new Error("pg.Pool export missing");
      }
      PoolCtor = ctor;
    } catch (err) {
      throw new Error(
        `pg is required for PostgresKnowledgeStore. Install optional dependency 'pg': ${String(err)}`,
      );
    }
    this.pool = new PoolCtor({
      connectionString: this.dsn,
      min: this.poolMinSize,
      max: this.poolMaxSize,
    });
  }

  public async close(): Promise<void> {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private requirePool(): PgPoolLike {
    if (!this.pool) {
      throw new Error("PostgresKnowledgeStore is not opened. Call `await store.open()` first.");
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

  private static async bindRls(client: PgClientLike, ctx: RequestContext): Promise<void> {
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [ctx.tenant_id]);
    const rolesCsv = [...ctx.acl_roles].sort().join(",");
    await client.query("SELECT set_config('app.acl_roles', $1, true)", [rolesCsv]);
  }

  public async ensureSchema(
    options: { embeddingDimension?: number | null } = {},
  ): Promise<void> {
    let ddl: string;
    try {
      ddl = await fsp.readFile(SCHEMA_PATH, "utf8");
    } catch {
      // Fallback when compiled into dist/ without schema.sql copied adjacent
      const fallbackPath = path.resolve(__dirname, "../../../src/storage/postgres/schema.sql");
      ddl = await fsp.readFile(fallbackPath, "utf8");
    }
    const dim = options.embeddingDimension ?? this.embeddingDimension;
    if (dim != null) {
      if (!Number.isSafeInteger(dim) || dim <= 0 || dim > 16000) {
        throw new Error(`Invalid PG embedding dimension: ${String(dim)}`);
      }
      ddl = ddl.replace(/\bembedding\s+vector\b/g, `embedding vector(${dim})`);
      if (dim <= 2000) {
        ddl +=
          "\nCREATE INDEX IF NOT EXISTS idx_chunks_embed_hnsw ON chunks USING hnsw (embedding vector_cosine_ops);\n";
      } else {
        ddl +=
          `\nCREATE INDEX IF NOT EXISTS idx_chunks_embed_hnsw ON chunks USING hnsw ((embedding::halfvec(${dim})) halfvec_cosine_ops);\n`;
      }
    }
    await this.withTransaction(async (client) => {
      await client.query(ddl);
      await ensurePostgresSchemaVersion(client, {
        component: "meowrag_postgres",
        expectedVersion: 3,
        description: "PG16 pgvector (configurable dim) + CJK search_tokens FTS + FORCE RLS",
      });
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
      if (ch.embedding && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
    }

    const lockId = advisoryLockKey(doc.tenant_id, doc.doc_id).toString();
    await this.withTransaction(async (client) => {
      await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [lockId]);
      // Bind tenant-scoped admin RLS first to inspect existing row ACLs atomically under FORCE RLS
      const adminInspectCtx = new RequestContext({
        tenant_id: doc.tenant_id,
        user_id: callerCtx?.user_id ?? "system_writer",
        acl_roles: ["admin", "public", ...doc.acl_roles],
      });
      await PostgresKnowledgeStore.bindRls(client, adminInspectCtx);

      if (callerCtx && !callerCtx.acl_roles.has("admin")) {
        const existingRes = await client.query(
          "SELECT acl_roles FROM documents WHERE tenant_id = $1 AND doc_id = $2 FOR UPDATE",
          [doc.tenant_id, doc.doc_id],
        );
        const existingRow = existingRes.rows[0];
        if (existingRow) {
          const existingRoles = toStringArray(existingRow["acl_roles"]);
          if (!callerCtx.canAccessRoles(existingRoles)) {
            throw new TenantAccessDeniedError(
              `Caller lacks ACL permission to overwrite existing document '${doc.doc_id}'.`,
            );
          }
        }
      }

      // Purge all prior chunks for this verified parent doc under tenant-scoped admin RLS
      // so non-admin updates never leave orphaned mismatched-ACL chunks behind under FORCE RLS.
      await client.query("DELETE FROM chunks WHERE tenant_id = $1 AND doc_id = $2", [
        doc.tenant_id,
        doc.doc_id,
      ]);

      // Re-bind RLS to the caller's exact roles before executing document & chunk INSERTs
      if (callerCtx && !callerCtx.acl_roles.has("admin")) {
        await PostgresKnowledgeStore.bindRls(client, callerCtx);
      }

      await client.query(
        `
        INSERT INTO documents (
            tenant_id, doc_id, title, category, content, acl_roles, version,
            updated_at, content_hash, status, taint_level, metadata
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
        ON CONFLICT (tenant_id, doc_id) DO UPDATE SET
            title = EXCLUDED.title,
            category = EXCLUDED.category,
            content = EXCLUDED.content,
            acl_roles = EXCLUDED.acl_roles,
            version = EXCLUDED.version,
            updated_at = EXCLUDED.updated_at,
            content_hash = EXCLUDED.content_hash,
            status = EXCLUDED.status,
            taint_level = EXCLUDED.taint_level,
            metadata = EXCLUDED.metadata
        `,
        [
          doc.tenant_id,
          doc.doc_id,
          doc.title,
          doc.category,
          doc.content,
          [...doc.acl_roles].sort(),
          doc.version,
          doc.updated_at,
          doc.content_hash,
          doc.status,
          doc.taint_level,
          JSON.stringify(doc.metadata),
        ],
      );
      for (const ch of chunks) {
        const vecLit = parseVectorLiteral(ch.embedding);
        const searchToks = buildCjkSearchTokens(
          ch.index_text || `${ch.title} ${ch.section_path} ${ch.content}`,
        );
        await client.query(
          `
          INSERT INTO chunks (
              tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
              start_line, end_line, page_no, acl_roles, updated_at,
              content_hash, embedding, taint_level, metadata
          ) VALUES (
              $1, $2, $3, $4, $5, $6, $7, $8,
              $9, $10, $11, $12, $13,
              $14, $15::vector, $16, $17::jsonb
          )
          `,
          [
            ch.tenant_id,
            ch.chunk_id,
            ch.doc_id,
            ch.title,
            ch.section_path,
            ch.content,
            ch.index_text,
            searchToks,
            ch.start_line,
            ch.end_line,
            ch.page_no,
            [...ch.acl_roles].sort(),
            ch.updated_at,
            ch.content_hash,
            vecLit,
            ch.taint_level,
            JSON.stringify(ch.metadata),
          ],
        );
      }
    });
  }

  public async upsertChunks(
    chunks: readonly Chunk[],
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<void> {
    if (chunks.length === 0) {
      return;
    }
    const callerCtx = options.callerCtx ?? null;
    for (const ch of chunks) {
      if (callerCtx && callerCtx.tenant_id !== ch.tenant_id) {
        throw new TenantAccessDeniedError("Cannot write chunks across tenant boundary.");
      }
      if (ch.embedding && !ch.embedding.every((v) => Number.isFinite(v))) {
        throw new Error(`Non-finite embedding detected in chunk ${ch.chunk_id}.`);
      }
    }
    await this.withTransaction(async (client) => {
      // Inspect existing chunk ownership and parent document ACLs under tenant-scoped admin RLS
      // first so FORCE RLS never hides restricted rows from cross-doc or caller ACL checks.
      const checkedDocs = new Set<string>();
      let inspectedTenant: string | null = null;
      for (const ch of chunks) {
        if (inspectedTenant !== ch.tenant_id) {
          await PostgresKnowledgeStore.bindRls(
            client,
            new RequestContext({
              tenant_id: ch.tenant_id,
              user_id: callerCtx?.user_id ?? "system_writer",
              acl_roles: ["admin"],
            }),
          );
          inspectedTenant = ch.tenant_id;
        }

        const existingChunkRes = await client.query(
          "SELECT doc_id, acl_roles FROM chunks WHERE tenant_id = $1 AND chunk_id = $2",
          [ch.tenant_id, ch.chunk_id],
        );
        const existingChunkRow = existingChunkRes.rows[0];
        if (existingChunkRow) {
          const existingDocId = String(existingChunkRow["doc_id"] ?? "");
          if (existingDocId !== ch.doc_id) {
            throw new TenantAccessDeniedError(
              `Chunk '${ch.chunk_id}' belongs to document '${existingDocId}', not '${ch.doc_id}'.`,
            );
          }
          if (callerCtx && !callerCtx.acl_roles.has("admin")) {
            const existingChunkRoles = toStringArray(existingChunkRow["acl_roles"]);
            if (!callerCtx.canAccessRoles(existingChunkRoles)) {
              throw new TenantAccessDeniedError(
                `Caller lacks ACL permission to update chunk '${ch.chunk_id}'.`,
              );
            }
          }
        }

        if (callerCtx && !callerCtx.acl_roles.has("admin")) {
          const dk = `${ch.tenant_id}\0${ch.doc_id}`;
          if (!checkedDocs.has(dk)) {
            checkedDocs.add(dk);
            const parentRes = await client.query(
              "SELECT acl_roles FROM documents WHERE tenant_id = $1 AND doc_id = $2",
              [ch.tenant_id, ch.doc_id],
            );
            const parentRow = parentRes.rows[0];
            if (parentRow) {
              const parentRoles = toStringArray(parentRow["acl_roles"]);
              if (!callerCtx.canAccessRoles(parentRoles)) {
                throw new TenantAccessDeniedError(
                  `Caller lacks ACL permission to update chunks for document '${ch.doc_id}'.`,
                );
              }
            }
          }
        }
      }

      let boundTenant: string | null = null;
      for (const ch of chunks) {
        if (boundTenant !== ch.tenant_id) {
          const rlsCtx =
            callerCtx ??
            new RequestContext({
              tenant_id: ch.tenant_id,
              user_id: "system_writer",
              acl_roles: ["admin", "public", ...ch.acl_roles],
            });
          await PostgresKnowledgeStore.bindRls(client, rlsCtx);
          boundTenant = ch.tenant_id;
        }
        const vecLit = parseVectorLiteral(ch.embedding);
        const searchToks = buildCjkSearchTokens(
          ch.index_text || `${ch.title} ${ch.section_path} ${ch.content}`,
        );
        await client.query(
          `
          INSERT INTO chunks (
              tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens,
              start_line, end_line, page_no, acl_roles, updated_at,
              content_hash, embedding, taint_level, metadata
          ) VALUES (
              $1, $2, $3, $4, $5, $6, $7, $8,
              $9, $10, $11, $12, $13,
              $14, $15::vector, $16, $17::jsonb
          )
          ON CONFLICT (tenant_id, chunk_id) DO UPDATE SET
              title = EXCLUDED.title,
              section_path = EXCLUDED.section_path,
              content = EXCLUDED.content,
              index_text = EXCLUDED.index_text,
              search_tokens = EXCLUDED.search_tokens,
              start_line = EXCLUDED.start_line,
              end_line = EXCLUDED.end_line,
              page_no = EXCLUDED.page_no,
              acl_roles = EXCLUDED.acl_roles,
              content_hash = EXCLUDED.content_hash,
              embedding = EXCLUDED.embedding,
              taint_level = EXCLUDED.taint_level,
              metadata = EXCLUDED.metadata,
              updated_at = EXCLUDED.updated_at
          `,
          [
            ch.tenant_id,
            ch.chunk_id,
            ch.doc_id,
            ch.title,
            ch.section_path,
            ch.content,
            ch.index_text,
            searchToks,
            ch.start_line,
            ch.end_line,
            ch.page_no,
            [...ch.acl_roles].sort(),
            ch.updated_at,
            ch.content_hash,
            vecLit,
            ch.taint_level,
            JSON.stringify(ch.metadata),
          ],
        );
      }
    });
  }

  public async deleteDocument(ctx: RequestContext, docId: string): Promise<boolean> {
    return this.withTransaction(async (client) => {
      await PostgresKnowledgeStore.bindRls(client, ctx);
      const res = await client.query(
        `
        DELETE FROM documents
        WHERE tenant_id = $1 AND doc_id = $2
          AND ('public' = ANY(acl_roles) OR 'admin' = ANY($3::text[]) OR acl_roles && $3::text[])
        `,
        [ctx.tenant_id, docId, [...ctx.acl_roles].sort()],
      );
      return Number(res.rowCount ?? 0) > 0;
    });
  }

  public async deleteDocumentChunks(ctx: RequestContext, docId: string): Promise<number> {
    return this.withTransaction(async (client) => {
      await PostgresKnowledgeStore.bindRls(client, ctx);
      const res = await client.query(
        `
        DELETE FROM chunks
        WHERE tenant_id = $1 AND doc_id = $2
          AND ('public' = ANY(acl_roles) OR 'admin' = ANY($3::text[]) OR acl_roles && $3::text[])
        `,
        [ctx.tenant_id, docId, [...ctx.acl_roles].sort()],
      );
      return Number(res.rowCount ?? 0);
    });
  }

  public async getDocument(ctx: RequestContext, docId: string): Promise<Document | null> {
    return this.withTransaction(async (client) => {
      await PostgresKnowledgeStore.bindRls(client, ctx);
      const res = await client.query(
        `
        SELECT tenant_id, doc_id, title, category, content, acl_roles, version,
               updated_at, content_hash, status, taint_level, metadata
        FROM documents
        WHERE tenant_id = $1 AND doc_id = $2
          AND ('public' = ANY(acl_roles) OR 'admin' = ANY($3::text[]) OR acl_roles && $3::text[])
        `,
        [ctx.tenant_id, docId, [...ctx.acl_roles].sort()],
      );
      const row = res.rows[0];
      return row ? PostgresKnowledgeStore.rowToDoc(row) : null;
    });
  }

  public async listDocuments(
    ctx: RequestContext,
    options: { category?: string | null; prefix?: string | null } = {},
  ): Promise<Document[]> {
    return this.withTransaction(async (client) => {
      await PostgresKnowledgeStore.bindRls(client, ctx);
      const clauses = [
        "tenant_id = $1",
        "('public' = ANY(acl_roles) OR 'admin' = ANY($2::text[]) OR acl_roles && $2::text[])",
      ];
      const params: unknown[] = [ctx.tenant_id, [...ctx.acl_roles].sort()];
      if (options.category != null) {
        params.push(options.category);
        clauses.push(`category = $${params.length}`);
      }
      if (options.prefix != null) {
        const like = `${escapeSqlLikeWildcards(options.prefix)}%`;
        params.push(like);
        const p1 = params.length;
        params.push(like);
        const p2 = params.length;
        clauses.push(`(doc_id LIKE $${p1} ESCAPE '\\' OR title LIKE $${p2} ESCAPE '\\')`);
      }
      const sql =
        "SELECT tenant_id, doc_id, title, category, content, acl_roles, version, " +
        "updated_at, content_hash, status, taint_level, metadata " +
        `FROM documents WHERE ${clauses.join(" AND ")} ORDER BY doc_id`;
      const res = await client.query(sql, params);
      return res.rows.map((r) => PostgresKnowledgeStore.rowToDoc(r));
    });
  }

  public async getOutline(ctx: RequestContext, docId: string): Promise<OutlineItem[]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) {
      return [];
    }
    const lines = splitLines(doc.content);
    const rawHeadings: Array<[number, string, number]> = [];
    let inFence = false;
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i]!;
      const lineNo = i + 1;
      if (line.trim().startsWith("```")) {
        inFence = !inFence;
        continue;
      }
      if (inFence) {
        continue;
      }
      const m = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
      if (m) {
        rawHeadings.push([m[1]!.length, m[2]!, lineNo]);
      }
    }
    return rawHeadings.map(([lvl, heading, start], idx) => ({
      level: lvl,
      heading,
      start_line: start,
      end_line:
        idx + 1 < rawHeadings.length
          ? rawHeadings[idx + 1]![2] - 1
          : Math.max(start, lines.length),
    }));
  }

  public async readSection(
    ctx: RequestContext,
    docId: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number } = {},
  ): Promise<[string, string | null]> {
    const doc = await this.getDocument(ctx, docId);
    if (!doc) {
      return ["", null];
    }
    const lines = splitLines(doc.content);
    const safeStart = Math.max(1, options.startLine ?? 1);
    const safeEnd =
      options.endLine != null ? Math.min(lines.length, options.endLine) : lines.length;
    if (safeStart > lines.length || safeStart > safeEnd) {
      return ["", null];
    }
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
    const docs = await this.listDocuments(ctx);
    const docFilter = options.docIds ? new Set(options.docIds) : null;
    const limit = Math.max(1, options.limit ?? 20);
    const compiled = new RegExp(pattern, "i");
    const matches: GrepMatch[] = [];
    const maxScanBytes = 1_048_576;
    const deadline = performance.now() + 2000;
    let scannedBytes = 0;

    for (const doc of docs) {
      if (docFilter && !docFilter.has(doc.doc_id)) {
        continue;
      }
      const lines = splitLines(doc.content);
      for (let i = 0; i < lines.length; i += 1) {
        if (performance.now() > deadline) {
          return matches;
        }
        const line = lines[i]!;
        scannedBytes += Buffer.byteLength(line, "utf8");
        if (scannedBytes > maxScanBytes) {
          return matches;
        }
        if (compiled.test(line)) {
          matches.push({
            doc_id: doc.doc_id,
            title: doc.title,
            line_no: i + 1,
            line_text: line.trim(),
          });
          if (matches.length >= limit) {
            return matches;
          }
        }
      }
    }
    return matches;
  }

  public async searchHybrid(
    ctx: RequestContext,
    query: string,
    queryEmbedding: readonly number[] | null,
    options: { topK?: number; category?: string | null } = {},
  ): Promise<RetrievedEvidence[]> {
    const topK = options.topK ?? 10;
    const category = options.category ?? null;
    const vecLit = parseVectorLiteral(queryEmbedding);
    const roles = [...ctx.acl_roles].sort();
    const pgQuery = buildCjkSearchTokens(query, { includeUnigrams: false }) || query;

    return this.withTransaction(async (client) => {
      await PostgresKnowledgeStore.bindRls(client, ctx);
      const res = await client.query(
        `
        WITH authorized AS (
            SELECT c.*, d.category AS doc_category
            FROM chunks c
            JOIN documents d ON d.tenant_id = c.tenant_id AND d.doc_id = c.doc_id
            WHERE c.tenant_id = $1
              AND ('public' = ANY(c.acl_roles) OR 'admin' = ANY($2::text[]) OR c.acl_roles && $2::text[])
              AND ('public' = ANY(d.acl_roles) OR 'admin' = ANY($3::text[]) OR d.acl_roles && $3::text[])
              AND ($4::text IS NULL OR d.category = $5::text)
        ),
        fts AS (
            SELECT chunk_id,
                   ROW_NUMBER() OVER (ORDER BY ts_rank_cd(fts_tsv, plainto_tsquery('simple', $6)) DESC) AS r
            FROM authorized
            WHERE fts_tsv @@ plainto_tsquery('simple', $7)
            LIMIT $8
        ),
        dense AS (
            SELECT chunk_id,
                   ROW_NUMBER() OVER (ORDER BY embedding <=> $9::vector ASC) AS r
            FROM authorized
            WHERE $10::vector IS NOT NULL AND embedding IS NOT NULL
            LIMIT $11
        ),
        rrf AS (
            SELECT coalesce(f.chunk_id, d.chunk_id) AS chunk_id,
                   coalesce(1.0 / ($12 + f.r), 0.0) + coalesce(1.0 / ($13 + d.r), 0.0) AS score
            FROM fts f
            FULL OUTER JOIN dense d ON f.chunk_id = d.chunk_id
        )
        SELECT a.tenant_id, a.chunk_id, a.doc_id, a.title, a.section_path, a.content,
               a.start_line, a.end_line, a.page_no, a.acl_roles, a.updated_at,
               a.content_hash, a.taint_level, a.metadata, a.doc_category, r.score
        FROM rrf r
        JOIN authorized a ON a.chunk_id = r.chunk_id
        ORDER BY r.score DESC
        LIMIT $14
        `,
        [
          ctx.tenant_id,
          roles,
          roles,
          category,
          category,
          pgQuery,
          pgQuery,
          topK * 3,
          vecLit,
          vecLit,
          topK * 3,
          this.rrfK,
          this.rrfK,
          topK,
        ],
      );
      const rows = res.rows;
      const rawMax =
        rows.length > 0 ? Math.max(...rows.map((r) => Number(r["score"] ?? 0))) : 1.0;
      const maxScore = rawMax > 0 ? rawMax : 1.0;
      return rows.map((r) => {
        const meta = toRecord(r["metadata"]);
        if (meta["category"] === undefined && r["doc_category"] != null) {
          meta["category"] = String(r["doc_category"]);
        }
        return createRetrievedEvidence({
          chunk: createChunk({
            tenant_id: String(r["tenant_id"]),
            chunk_id: String(r["chunk_id"]),
            doc_id: String(r["doc_id"]),
            title: String(r["title"] ?? ""),
            section_path: String(r["section_path"] ?? ""),
            content: String(r["content"]),
            start_line: Number(r["start_line"] ?? 1),
            end_line: Number(r["end_line"] ?? 1),
            page_no: r["page_no"] != null ? Number(r["page_no"]) : null,
            acl_roles: toStringArray(r["acl_roles"]),
            updated_at: toDate(r["updated_at"]),
            content_hash: String(r["content_hash"]),
            taint_level: (String(r["taint_level"]) as TaintLevel) || TaintLevel.TRUSTED,
            metadata: meta,
          }),
          score: Number((Number(r["score"] ?? 0) / maxScore).toFixed(6)),
          source_engine: "pg_hybrid_rrf",
        });
      });
    });
  }

  private static rowToDoc(row: Record<string, unknown>): Document {
    return createDocument({
      tenant_id: String(row["tenant_id"]),
      doc_id: String(row["doc_id"]),
      title: String(row["title"]),
      category: String(row["category"] ?? "general"),
      content: String(row["content"]),
      acl_roles: toStringArray(row["acl_roles"]),
      version: Number(row["version"] ?? 1),
      updated_at: toDate(row["updated_at"]),
      content_hash: String(row["content_hash"]),
      status: (String(row["status"]) as ContentStatus) || ContentStatus.READY,
      taint_level: (String(row["taint_level"]) as TaintLevel) || TaintLevel.TRUSTED,
      metadata: toRecord(row["metadata"]),
    });
  }
}
