/**
 * Wave 4 (P2) + Wave A (A-03) + Wave C (C-03/C-05):
 * Production PostgreSQL 16 (CJK FTS + RLS + Advisory Lock) Wiki Store Adapter.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildCjkSearchTokens,
  ensurePostgresSchemaVersion,
  type PgAsyncCursorLike,
} from "@meowai/core";

import { validateAclRoles, type RequestContext } from "../domain/context.js";
import { OptimisticLockConflictError, TenantAccessDeniedError } from "../domain/errors.js";
import { assertHumanLockedBlocksIntact, type WikiPageRecord } from "./models.js";
import { formatIndexMarkdown, type IndexPageSummary } from "./store.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
let cachedPgSchemaSql: string | null = null;

async function resolvePgSchemaPath(): Promise<string> {
  const direct = path.join(THIS_DIR, "pg_schema.sql");
  try {
    await fsp.access(direct);
    return direct;
  } catch {
    return path.resolve(THIS_DIR, "..", "..", "src", "wiki", "pg_schema.sql");
  }
}

export async function loadPgWikiSchemaSql(): Promise<string> {
  if (cachedPgSchemaSql === null) {
    cachedPgSchemaSql = await fsp.readFile(await resolvePgSchemaPath(), "utf8");
  }
  return cachedPgSchemaSql;
}

export function wikiAdvisoryLockKey(tenantId: string, slug: string): bigint {
  const digest = crypto
    .createHash("sha256")
    .update(`meowwiki:${tenantId}:${slug}`, "utf8")
    .digest();
  return digest.readBigInt64BE(0);
}

export interface PgQueryResult {
  rows: Array<Record<string, unknown>>;
}

export interface PgClientLike extends PgAsyncCursorLike {
  query(sql: string, params?: readonly unknown[]): Promise<PgQueryResult>;
  release?(): void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end?(): Promise<void>;
  close?(): Promise<void>;
}

export class PostgresWikiStore {
  private readonly dsn: string;
  private readonly poolMinSize: number;
  private readonly poolMaxSize: number;
  private pool: PgPoolLike | null;

  public constructor(
    dsn: string,
    options: { poolMinSize?: number; poolMaxSize?: number; pool?: PgPoolLike | null } = {},
  ) {
    this.dsn = dsn;
    this.poolMinSize = options.poolMinSize ?? 2;
    this.poolMaxSize = options.poolMaxSize ?? 10;
    this.pool = options.pool ?? null;
  }

  public async open(): Promise<void> {
    if (this.pool !== null) {
      return;
    }
    try {
      const pgModuleName = "pg";
      const pgModule = (await import(pgModuleName)) as {
        Pool?: new (opts: Record<string, unknown>) => PgPoolLike;
        default?: { Pool?: new (opts: Record<string, unknown>) => PgPoolLike };
      };
      const PoolCtor = pgModule.Pool ?? pgModule.default?.Pool;
      if (!PoolCtor) {
        throw new Error("pg.Pool export not found");
      }
      this.pool = new PoolCtor({
        connectionString: this.dsn,
        min: this.poolMinSize,
        max: this.poolMaxSize,
      });
    } catch (err) {
      throw new Error(
        `pg driver is required for PostgresWikiStore. Install optional dependency \`pg\`: ${String(err)}`,
      );
    }
  }

  public async close(): Promise<void> {
    if (this.pool !== null) {
      if (typeof this.pool.end === "function") {
        await this.pool.end();
      } else if (typeof this.pool.close === "function") {
        await this.pool.close();
      }
      this.pool = null;
    }
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public requirePool(): PgPoolLike {
    if (this.pool === null) {
      throw new Error("PostgresWikiStore is not opened. Call `await store.open()` first.");
    }
    return this.pool;
  }

  private async withTransaction<T>(fn: (client: PgClientLike) => Promise<T>): Promise<T> {
    const pool = this.requirePool();
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    } finally {
      client.release?.();
    }
  }

  public async ensureSchema(): Promise<void> {
    const ddl = await loadPgWikiSchemaSql();
    await this.withTransaction(async (client) => {
      await client.query(ddl);
      await ensurePostgresSchemaVersion(client, {
        component: "meowwiki_postgres",
        expectedVersion: 2,
        description: "PG16 CJK search_tokens FTS + FORCE RLS + advisory-locked wiki_pages",
      });
    });
  }

  private static async bindRls(
    client: PgClientLike,
    tenantId: string,
    aclRoles: Iterable<string>,
  ): Promise<void> {
    const validatedRoles = validateAclRoles(aclRoles);
    await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await client.query("SELECT set_config('app.acl_roles', $1, true)", [
      [...new Set(validatedRoles)].sort().join(","),
    ]);
  }

  public async upsertPage(
    page: WikiPageRecord,
    options: {
      expectedVersion?: number | null;
      callerCtx?: RequestContext | null;
      allowHumanOverride?: boolean;
    } = {},
  ): Promise<void> {
    const expectedVersion = options.expectedVersion ?? null;
    const callerCtx = options.callerCtx ?? null;
    const allowHumanOverride = options.allowHumanOverride ?? false;
    const fm = page.frontmatter;
    const validatedPageAclRoles = [...new Set(validateAclRoles(fm.acl_roles))].sort();
    if (callerCtx !== null) {
      if (
        fm.tenant_id !== callerCtx.tenant_id ||
        !callerCtx.canAccessRoles(new Set(validatedPageAclRoles))
      ) {
        throw new TenantAccessDeniedError(
          `Caller lacks tenant/ACL permission to write wiki_page:${fm.slug}.`,
        );
      }
    }
    const searchTokens = buildCjkSearchTokens(
      `${fm.title} ${fm.summary} ${fm.aliases.join(" ")} ${fm.tags.join(" ")} ${page.body}`,
    );
    const lockKey = wikiAdvisoryLockKey(fm.tenant_id, fm.slug);
    const rlsRoles = callerCtx ? callerCtx.acl_roles : fm.acl_roles;

    await this.withTransaction(async (client) => {
      // Bind tenant-scoped admin inspection first so FORCE ROW LEVEL SECURITY never hides
      // an existing restricted row from optimistic-lock, human-lock, or ACL-overwrite verification.
      await PostgresWikiStore.bindRls(client, fm.tenant_id, ["admin"]);
      // Serialize concurrent writers per (tenant_id, slug) inside transaction
      await client.query("SELECT pg_advisory_xact_lock($1)", [lockKey.toString()]);

      let effectiveVersion = fm.version;
      const res = await client.query(
        "SELECT version, acl_roles, locked_by_human, markdown, body FROM wiki_pages WHERE tenant_id = $1 AND slug = $2 FOR UPDATE",
        [fm.tenant_id, fm.slug],
      );
      const firstRow = res.rows[0];
      if (firstRow) {
        if (callerCtx !== null) {
          const existingAcl = Array.isArray(firstRow["acl_roles"])
            ? (firstRow["acl_roles"] as string[])
            : ["__malformed_acl_deny__"];
          if (!callerCtx.canAccessRoles(new Set(existingAcl))) {
            throw new TenantAccessDeniedError(
              `Caller lacks ACL permission to overwrite wiki_page:${fm.slug}.`,
            );
          }
        }
        const effectiveOverride =
          allowHumanOverride && (callerCtx === null || callerCtx.acl_roles.has("admin"));
        if (Boolean(firstRow["locked_by_human"]) && !effectiveOverride) {
          throw new OptimisticLockConflictError(
            `Wiki page '${fm.slug}' is locked_by_human=true; human override required.`,
          );
        }
        const existingMd = String(firstRow["markdown"] ?? firstRow["body"] ?? "");
        assertHumanLockedBlocksIntact({
          slug: fm.slug,
          existingMarkdown: existingMd,
          candidateMarkdown: page.markdown || page.body,
          allowHumanOverride: effectiveOverride,
        });
      }
      if (expectedVersion !== null) {
        const actualVersion = firstRow ? Number(firstRow["version"]) : 0;
        if (actualVersion !== expectedVersion) {
          throw new OptimisticLockConflictError(
            `Optimistic lock conflict for wiki_page:${fm.slug} ` +
              `(expected v${expectedVersion}, actual v${actualVersion}).`,
          );
        }
        effectiveVersion = Math.max(fm.version, actualVersion + 1);
      }
      // Re-bind strict caller/target RLS context before executing DML
      await PostgresWikiStore.bindRls(client, fm.tenant_id, rlsRoles);

      await client.query(
        `
        INSERT INTO wiki_pages (
            tenant_id, slug, page_id, title, page_type, summary, aliases, tags,
            status, confidence, sources, acl_roles, locked_by_human, valid_from,
            valid_to, git_commit_sha, version, body, markdown, search_tokens,
            human_locked_hashes, source_sha256, line_count, created_at, updated_at, last_verified
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8,
            $9, $10, $11, $12, $13, $14,
            $15, $16, $17, $18, $19, $20,
            $21::jsonb, $22, $23, $24, $25, $26
        )
        ON CONFLICT (tenant_id, slug) DO UPDATE SET
            page_id = EXCLUDED.page_id,
            title = EXCLUDED.title,
            page_type = EXCLUDED.page_type,
            summary = EXCLUDED.summary,
            aliases = EXCLUDED.aliases,
            tags = EXCLUDED.tags,
            status = EXCLUDED.status,
            confidence = EXCLUDED.confidence,
            sources = EXCLUDED.sources,
            acl_roles = EXCLUDED.acl_roles,
            locked_by_human = EXCLUDED.locked_by_human,
            valid_from = EXCLUDED.valid_from,
            valid_to = EXCLUDED.valid_to,
            git_commit_sha = EXCLUDED.git_commit_sha,
            version = EXCLUDED.version,
            body = EXCLUDED.body,
            markdown = EXCLUDED.markdown,
            search_tokens = EXCLUDED.search_tokens,
            human_locked_hashes = EXCLUDED.human_locked_hashes,
            source_sha256 = EXCLUDED.source_sha256,
            line_count = EXCLUDED.line_count,
            updated_at = EXCLUDED.updated_at,
            last_verified = EXCLUDED.last_verified
        `,
        [
          fm.tenant_id,
          fm.slug,
          fm.id,
          fm.title,
          fm.type,
          fm.summary,
          [...fm.aliases],
          [...fm.tags],
          fm.status,
          fm.confidence,
          [...fm.sources],
          [...new Set(fm.acl_roles)].sort(),
          fm.locked_by_human,
          fm.valid_from.toISOString(),
          fm.valid_to ? fm.valid_to.toISOString() : null,
          fm.git_commit_sha,
          effectiveVersion,
          page.body,
          page.markdown,
          searchTokens,
          JSON.stringify(page.human_locked_hashes),
          page.source_sha256,
          page.line_count,
          fm.created_at.toISOString(),
          fm.updated_at.toISOString(),
          fm.last_verified.toISOString(),
        ],
      );
    });
  }

  public async searchPagesPrefiltered(
    ctx: RequestContext,
    query: string,
    options: { topK?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const topK = options.topK ?? 8;
    const roles = [...ctx.acl_roles].sort();
    const pgQuery = buildCjkSearchTokens(query, { includeUnigrams: false }) || query;

    return this.withTransaction(async (client) => {
      await PostgresWikiStore.bindRls(client, ctx.tenant_id, ctx.acl_roles);
      const res = await client.query(
        `
        SELECT slug, title, page_type, summary, body, version, status,
               ts_rank_cd(fts_tsv, plainto_tsquery('simple', $1)) AS score
        FROM wiki_pages
        WHERE tenant_id = $2
          AND ('public' = ANY(acl_roles) OR 'admin' = ANY($3::TEXT[]) OR acl_roles && $3::TEXT[])
          AND fts_tsv @@ plainto_tsquery('simple', $4)
        ORDER BY score DESC
        LIMIT $5
        `,
        [pgQuery, ctx.tenant_id, roles, pgQuery, topK],
      );
      return res.rows.map((r) => ({
        slug: String(r["slug"]),
        title: String(r["title"]),
        type: String(r["page_type"]),
        summary: String(r["summary"]),
        snippet: String(r["body"] ?? "").slice(0, 320),
        version: Number(r["version"]),
        status: String(r["status"]),
        score: Number(r["score"]),
      }));
    });
  }

  public async renderIndexMd(
    ctx: RequestContext,
    subIndexThresholdOrOpts: number | { subIndexThreshold?: number } = 500,
  ): Promise<string> {
    const threshold =
      typeof subIndexThresholdOrOpts === "number"
        ? subIndexThresholdOrOpts
        : (subIndexThresholdOrOpts.subIndexThreshold ?? 500);
    const roles = [...ctx.acl_roles].sort();

    return this.withTransaction(async (client) => {
      await PostgresWikiStore.bindRls(client, ctx.tenant_id, ctx.acl_roles);
      const res = await client.query(
        `
        SELECT slug, title, page_type, summary, aliases
        FROM wiki_pages
        WHERE tenant_id = $1
          AND ('public' = ANY(acl_roles) OR 'admin' = ANY($2::TEXT[]) OR acl_roles && $2::TEXT[])
        ORDER BY slug
        LIMIT 5000
        `,
        [ctx.tenant_id, roles],
      );
      const summaries: IndexPageSummary[] = res.rows.map((r) => ({
        slug: String(r["slug"]),
        title: String(r["title"]),
        type: String(r["page_type"]),
        summary: String(r["summary"] ?? ""),
        aliases: Array.isArray(r["aliases"]) ? (r["aliases"] as string[]) : [],
      }));
      return formatIndexMarkdown(ctx.tenant_id, summaries, threshold);
    });
  }
}
