/**
 * Zero-Vector Authoritative SQLite WAL + FTS5 WikiStore (PG16-Schema Compatible).
 *
 * Uses Node.js 24+ native `node:sqlite` (`DatabaseSync`, WAL + FTS5, zero native C++ addons).
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import { ensureSqliteSchemaVersion, type SchemaVersionInfo } from "@meowai/core";

import type { RequestContext } from "../domain/context.js";
import { OptimisticLockConflictError, TenantAccessDeniedError } from "../domain/errors.js";
import type { TaintLevel } from "../domain/models.js";
import { utf8TruncateLines } from "../storage/memory-store.js";
import {
  type RawSource,
  type WikiContribution,
  type WikiLogEntry,
  type WikiPageRecord,
  type WikiPageRevision,
  type WikiReviewItem,
  assertHumanLockedBlocksIntact,
  createRawSource,
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
  createWikiPageRevision,
  createWikiReviewItem,
  extractWikilinks,
  parseWikiMarkdown,
  renderWikiMarkdown,
  splitLines,
} from "./models.js";
import { RawPathSecurityError, isSensitiveOrExcludedPath } from "./raw-store.js";

const HYPHEN_CODE_RE = /[a-z0-9]+(?:-[a-z0-9]+)+/g;
const ALNUM_WORD_RE = /[a-z0-9_]+/g;
const CJK_RUN_RE = /[\u4e00-\u9fff]+/g;

export function buildCjkFtsTokens(text: string): string {
  const lowered = text.toLowerCase();
  const tokens: string[] = [];

  for (const match of lowered.matchAll(HYPHEN_CODE_RE)) {
    const code = match[0];
    tokens.push(code.replaceAll("-", "_"));
    tokens.push(...code.split("-"));
  }

  for (const match of lowered.matchAll(ALNUM_WORD_RE)) {
    const word = match[0];
    if (word.length >= 2) {
      tokens.push(word);
    }
  }

  for (const match of lowered.matchAll(CJK_RUN_RE)) {
    const run = match[0];
    if (run.length === 1) {
      tokens.push(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.push(run.slice(i, i + 2));
      }
      for (const ch of run) {
        tokens.push(ch);
      }
    }
  }

  return tokens.join(" ");
}

export function extractPrecisionTokens(text: string): string[] {
  const lowered = text.toLowerCase();
  const out: string[] = [];

  for (const match of lowered.matchAll(HYPHEN_CODE_RE)) {
    out.push(match[0].replaceAll("-", "_"));
  }
  for (const match of lowered.matchAll(ALNUM_WORD_RE)) {
    if (match[0].length >= 2) {
      out.push(match[0]);
    }
  }
  for (const match of lowered.matchAll(CJK_RUN_RE)) {
    const run = match[0];
    if (run.length >= 2) {
      for (let i = 0; i < run.length - 1; i += 1) {
        out.push(run.slice(i, i + 2));
      }
    } else {
      out.push(run);
    }
  }

  return out;
}

export function buildFts5MatchQuery(query: string): string {
  const seen: string[] = [];
  const seenSet = new Set<string>();
  for (const tok of extractPrecisionTokens(query)) {
    if (!seenSet.has(tok)) {
      seenSet.add(tok);
      seen.push(tok);
    }
    if (seen.length >= 48) {
      break;
    }
  }
  if (seen.length === 0) {
    return "";
  }
  return seen.map((t) => `"${t}"`).join(" OR ");
}

const SQLITE_WIKI_DDL = `
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS wiki_raw_sources (
    tenant_id    TEXT NOT NULL,
    source_id    TEXT NOT NULL,
    title        TEXT NOT NULL,
    rel_path     TEXT NOT NULL,
    category     TEXT NOT NULL,
    content      TEXT NOT NULL,
    acl_roles    TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    taint_level  TEXT NOT NULL,
    metadata     TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_id)
);

CREATE TABLE IF NOT EXISTS wiki_pages (
    tenant_id           TEXT NOT NULL,
    slug                TEXT NOT NULL,
    page_id             TEXT NOT NULL,
    title               TEXT NOT NULL,
    page_type           TEXT NOT NULL,
    summary             TEXT NOT NULL,
    aliases             TEXT NOT NULL,
    tags                TEXT NOT NULL,
    status              TEXT NOT NULL,
    confidence          TEXT NOT NULL,
    sources             TEXT NOT NULL,
    acl_roles           TEXT NOT NULL,
    locked_by_human     INTEGER NOT NULL,
    valid_from          TEXT NOT NULL,
    valid_to            TEXT,
    git_commit_sha      TEXT,
    version             INTEGER NOT NULL,
    body                TEXT NOT NULL,
    markdown            TEXT NOT NULL,
    human_locked_hashes TEXT NOT NULL,
    source_sha256       TEXT NOT NULL,
    line_count          INTEGER NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    last_verified       TEXT NOT NULL,
    PRIMARY KEY (tenant_id, slug)
);

CREATE VIRTUAL TABLE IF NOT EXISTS wiki_pages_fts USING fts5(
    tenant_id UNINDEXED,
    slug UNINDEXED,
    title_tokens,
    alias_tokens,
    body_tokens,
    tokenize = 'unicode61 tokenchars _'
);

CREATE TABLE IF NOT EXISTS wiki_page_links (
    tenant_id   TEXT NOT NULL,
    source_slug TEXT NOT NULL,
    target_slug TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_slug, target_slug),
    FOREIGN KEY (tenant_id, source_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sqlite_wiki_links_target
    ON wiki_page_links (tenant_id, target_slug);

CREATE TABLE IF NOT EXISTS wiki_contributions (
    tenant_id     TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    page_slug     TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_id, page_slug),
    FOREIGN KEY (tenant_id, page_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS wiki_page_revisions (
    tenant_id   TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    slug        TEXT NOT NULL,
    version     INTEGER NOT NULL,
    markdown    TEXT NOT NULL,
    reason      TEXT NOT NULL,
    author_id   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, revision_id)
);

CREATE INDEX IF NOT EXISTS idx_sqlite_wiki_rev_slug
    ON wiki_page_revisions (tenant_id, slug, version DESC);

CREATE TABLE IF NOT EXISTS wiki_review_queue (
    tenant_id    TEXT NOT NULL,
    review_id    TEXT NOT NULL,
    kind         TEXT NOT NULL,
    slug         TEXT NOT NULL,
    severity     TEXT NOT NULL,
    summary      TEXT NOT NULL,
    diff_preview TEXT NOT NULL,
    status       TEXT NOT NULL,
    acl_roles    TEXT NOT NULL DEFAULT '["public"]',
    created_at   TEXT NOT NULL,
    resolved_at  TEXT,
    PRIMARY KEY (tenant_id, review_id)
);

CREATE TABLE IF NOT EXISTS wiki_log_entries (
    tenant_id      TEXT NOT NULL,
    entry_id       TEXT NOT NULL,
    operation      TEXT NOT NULL,
    summary        TEXT NOT NULL,
    affected_slugs TEXT NOT NULL,
    acl_roles      TEXT NOT NULL DEFAULT '["public"]',
    created_at     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entry_id)
);
`;

class AsyncMutex {
  private tail: Promise<void> = Promise.resolve();

  public async run<T>(fn: () => T | Promise<T>): Promise<T> {
    const prev = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => {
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

type DbRow = Record<string, unknown>;

function formatUtcMinute(d: Date): string {
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

function escapeSqlLikePattern(raw: string): string {
  return raw.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

function parseSafeStringArray(raw: unknown): string[] {
  if (typeof raw !== "string") {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === "string");
    }
  } catch {
    // Malformed legacy JSON falls back safely to empty list
  }
  return [];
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

function safeJsonAclPredicate(
  colExpr: string,
  rolePlaceholders: string,
  isAdmin = false,
): string {
  return (
    `(CASE WHEN json_valid(${colExpr}) AND json_type(${colExpr}) = 'array' ` +
    `THEN (${isAdmin ? "1 = 1 OR " : ""}EXISTS (SELECT 1 FROM json_each(${colExpr}) AS r WHERE r.value IN (${rolePlaceholders}))) ` +
    `ELSE 0 END)`
  );
}

function clampPagination(
  options: { limit?: number; offset?: number },
  defaultLimit: number,
  maxLimit: number,
): { limit: number; offset: number } {
  const rawLimit = options.limit ?? defaultLimit;
  const rawOffset = options.offset ?? 0;
  const limit = Number.isFinite(rawLimit)
    ? Math.max(1, Math.min(maxLimit, Math.trunc(rawLimit)))
    : defaultLimit;
  const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;
  return { limit, offset };
}

export interface IndexPageSummary {
  readonly slug: string;
  readonly title: string;
  readonly type: string;
  readonly summary: string;
  readonly aliases?: readonly string[];
}

export function formatIndexMarkdown(
  tenantId: string,
  pages: readonly IndexPageSummary[],
  subIndexThreshold = 500,
): string {
  const threshold = Number.isFinite(subIndexThreshold)
    ? Math.max(1, Math.trunc(subIndexThreshold))
    : 500;
  if (pages.length > threshold) {
    const domainCounts = new Map<string, number>();
    for (const p of pages) {
      const dom = p.slug.includes("/") ? p.slug.split("/", 1)[0]! : "root";
      domainCounts.set(dom, (domainCounts.get(dom) ?? 0) + 1);
    }
    const sortedDomains = [...domainCounts.entries()].sort((a, b) =>
      b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0]),
    );
    const maxDomainsShown = 20;
    const shown = sortedDomains.slice(0, maxDomainsShown);
    const remaining = sortedDomains.slice(maxDomainsShown);
    const lines = [
      `# Wiki Index (\`${tenantId}\`)`,
      "",
      `> Total authorized pages: ${pages.length} (degraded sub-index directory; threshold=${threshold})`,
      "",
      "## Domain Sub-Indexes",
    ];
    for (const [dom, count] of shown) {
      lines.push(`- [[sub-index/${dom}|${dom}]] (${count} pages)`);
    }
    if (remaining.length > 0) {
      const remPages = remaining.reduce((acc, [, c]) => acc + c, 0);
      lines.push(`- *(${remaining.length} more domains, ${remPages} pages — query via \`wiki_map(domain=...)\`)*`);
    }
    lines.push("");
    lines.push("Use `wiki_map(domain=...)` or `[[sub-index/<domain>]]` to drill into a specific domain.");
    return `${lines.join("\n").trim()}\n`;
  }

  const lines = [
    `# Wiki Index (\`${tenantId}\`)`,
    "",
    `> Total authorized pages: ${pages.length}`,
    "",
  ];
  const byType = new Map<string, IndexPageSummary[]>();
  for (const p of pages) {
    const arr = byType.get(p.type) ?? [];
    arr.push(p);
    byType.set(p.type, arr);
  }
  for (const ptype of ["source", "entity", "concept", "synthesis", "decision"] as const) {
    const group = byType.get(ptype);
    if (!group || group.length === 0) {
      continue;
    }
    lines.push(`## ${ptype}`);
    for (const p of group) {
      const summary = p.summary || p.title;
      const aliases = p.aliases ?? [];
      const aliasesStr =
        aliases.length > 0 ? ` (aliases: ${aliases.slice(0, 3).join(", ")})` : "";
      lines.push(`- [[${p.slug}|${p.title}]]: ${summary.slice(0, 50)}${aliasesStr}`);
    }
    lines.push("");
  }
  return `${lines.join("\n").trim()}\n`;
}

export class SQLiteWikiStore {
  public readonly db_path: string;
  public readonly schema_info: SchemaVersionInfo;
  private readonly conn: DatabaseSync;
  private readonly globalLock = new AsyncMutex();
  private readonly tenantLocks = new Map<string, AsyncMutex>();
  private closed = false;

  public constructor(dbPath = ":memory:") {
    this.db_path = dbPath;
    if (this.db_path !== ":memory:" && !this.db_path.startsWith("file:")) {
      fs.mkdirSync(path.dirname(path.resolve(this.db_path)), { recursive: true });
    }
    this.conn = new DatabaseSync(this.db_path);
    this.conn.exec(SQLITE_WIKI_DDL);
    this.ensureAclColumns();
    this.schema_info = ensureSqliteSchemaVersion(this.conn, {
      component: "meowwiki_sqlite",
      expectedVersion: 2,
      description: "Zero-vector Wiki raw sources, pages, CJK FTS5, revisions, and audit ledger",
    });
  }

  private ensureAclColumns(): void {
    for (const table of ["wiki_review_queue", "wiki_log_entries"] as const) {
      const cols = this.conn.prepare(`PRAGMA table_info(${table})`).all() as DbRow[];
      const hasAcl = cols.some((c) => String(c["name"]) === "acl_roles");
      if (!hasAcl) {
        this.conn.exec(
          `ALTER TABLE ${table} ADD COLUMN acl_roles TEXT NOT NULL DEFAULT '["public"]'`,
        );
      }
    }
  }

  private runImmediateTx<T>(fn: () => T): T {
    this.conn.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.conn.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.conn.exec("ROLLBACK");
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
  }

  public get connection(): DatabaseSync {
    return this.conn;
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

  private lockFor(tenantId: string): AsyncMutex {
    let lock = this.tenantLocks.get(tenantId);
    if (!lock) {
      while (this.tenantLocks.size >= 2000) {
        const oldest = this.tenantLocks.keys().next();
        if (oldest.done) break;
        this.tenantLocks.delete(oldest.value);
      }
      lock = new AsyncMutex();
      this.tenantLocks.set(tenantId, lock);
    }
    return lock;
  }

  private static rowToRaw(row: DbRow): RawSource {
    const roles = parseSafeAclRoles(row["acl_roles"]);
    return createRawSource({
      source_id: String(row["source_id"]),
      tenant_id: String(row["tenant_id"]),
      title: String(row["title"]),
      rel_path: String(row["rel_path"]),
      category: String(row["category"]),
      content: String(row["content"]),
      acl_roles: roles ?? ["__malformed_acl_deny__"],
      content_hash: String(row["content_hash"]),
      taint_level: String(row["taint_level"]) as TaintLevel,
      metadata: parseSafeJsonObject(row["metadata"]),
      created_at: new Date(String(row["created_at"])),
    });
  }

  private static rowToPage(row: DbRow, wikilinks?: string[]): WikiPageRecord {
    const roles = parseSafeAclRoles(row["acl_roles"]);
    const fm = createWikiFrontmatter({
      id: String(row["page_id"]),
      slug: String(row["slug"]),
      title: String(row["title"]),
      type: String(row["page_type"]) as
        | "source"
        | "concept"
        | "entity"
        | "synthesis"
        | "decision",
      summary: String(row["summary"]),
      aliases: parseSafeStringArray(row["aliases"]),
      tags: parseSafeStringArray(row["tags"]),
      status: String(row["status"]) as "draft" | "active" | "contested" | "superseded",
      confidence: String(row["confidence"]) as "high" | "medium" | "low",
      sources: parseSafeStringArray(row["sources"]),
      tenant_id: String(row["tenant_id"]),
      acl_roles: roles ?? ["__malformed_acl_deny__"],
      locked_by_human: Boolean(Number(row["locked_by_human"])),
      valid_from: new Date(String(row["valid_from"])),
      valid_to: row["valid_to"] ? new Date(String(row["valid_to"])) : null,
      git_commit_sha: row["git_commit_sha"] ? String(row["git_commit_sha"]) : null,
      version: Number(row["version"]),
      created_at: new Date(String(row["created_at"])),
      updated_at: new Date(String(row["updated_at"])),
      last_verified: new Date(String(row["last_verified"])),
    });
    const body = String(row["body"]);
    return createWikiPageRecord({
      frontmatter: fm,
      body,
      markdown: String(row["markdown"]),
      wikilinks: wikilinks ?? extractWikilinks(body),
      human_locked_hashes: parseSafeStringArray(row["human_locked_hashes"]),
      source_sha256: String(row["source_sha256"]),
      line_count: Number(row["line_count"]),
    });
  }

  // ------------------------------------------------------------------
  // Immutable `raw/` Sources
  // ------------------------------------------------------------------
  public async putRawSource(
    source: RawSource,
    options: { callerCtx?: RequestContext | null } = {},
  ): Promise<[RawSource, boolean]> {
    if (isSensitiveOrExcludedPath(source.rel_path)) {
      throw new RawPathSecurityError(
        `Sensitive/excluded raw path rejected: ${JSON.stringify(source.rel_path)}`,
      );
    }
    const callerCtx = options.callerCtx ?? null;
    if (callerCtx !== null) {
      if (source.tenant_id !== callerCtx.tenant_id || !callerCtx.canAccessRoles(source.acl_roles)) {
        throw new TenantAccessDeniedError(
          `Caller lacks tenant/ACL permission to write raw source '${source.source_id}'.`,
        );
      }
    }

    return this.lockFor(source.tenant_id).run(() =>
      this.globalLock.run(() =>
        this.runImmediateTx(() => {
          const existing = this.conn
            .prepare(
              "SELECT content_hash, acl_roles FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?",
            )
            .get(source.tenant_id, source.source_id) as DbRow | undefined;

          if (existing && callerCtx !== null) {
            if (!canCtxAccessRawAcl(callerCtx, existing["acl_roles"])) {
              throw new TenantAccessDeniedError(
                `Caller lacks ACL permission to overwrite existing raw source '${source.source_id}'.`,
              );
            }
          }

          if (existing && String(existing["content_hash"]) === source.content_hash) {
            return [source, false] as [RawSource, boolean];
          }

          this.conn
            .prepare(
              `
              INSERT INTO wiki_raw_sources (
                  tenant_id, source_id, title, rel_path, category, content,
                  acl_roles, content_hash, taint_level, metadata, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT (tenant_id, source_id) DO UPDATE SET
                  title = excluded.title,
                  rel_path = excluded.rel_path,
                  category = excluded.category,
                  content = excluded.content,
                  acl_roles = excluded.acl_roles,
                  content_hash = excluded.content_hash,
                  taint_level = excluded.taint_level,
                  metadata = excluded.metadata
              `,
            )
            .run(
              source.tenant_id,
              source.source_id,
              source.title,
              source.rel_path,
              source.category,
              source.content,
              JSON.stringify([...source.acl_roles].sort()),
              source.content_hash,
              source.taint_level,
              JSON.stringify(source.metadata),
              source.created_at.toISOString(),
            );
          return [source, true] as [RawSource, boolean];
        }),
      ),
    );
  }

  public async getRawSource(ctx: RequestContext, sourceId: string): Promise<RawSource | null> {
    const row = await this.globalLock.run(
      () =>
        this.conn
          .prepare("SELECT * FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?")
          .get(ctx.tenant_id, sourceId) as DbRow | undefined,
    );
    if (!row || !canCtxAccessRawAcl(ctx, row["acl_roles"])) {
      return null;
    }
    return SQLiteWikiStore.rowToRaw(row);
  }

  public async listRawSources(
    ctx: RequestContext,
    options: { category?: string | null; limit?: number; offset?: number } = {},
  ): Promise<RawSource[]> {
    const { limit, offset } = clampPagination(options, 2000, 5000);
    const allowedRoles = [...new Set([...ctx.acl_roles, "public"])].sort();
    const rolePlaceholders = allowedRoles.map(() => "?").join(", ");
    const clauses = [
      "tenant_id = ?",
      safeJsonAclPredicate("acl_roles", rolePlaceholders, ctx.acl_roles.has("admin")),
    ];
    const params: SQLInputValue[] = [ctx.tenant_id, ...allowedRoles];
    if (options.category != null) {
      clauses.push("category = ?");
      params.push(options.category);
    }
    params.push(limit, offset);
    const sql = `SELECT * FROM wiki_raw_sources WHERE ${clauses.join(" AND ")} ORDER BY source_id LIMIT ? OFFSET ?`;

    const rows = await this.globalLock.run(
      () => this.conn.prepare(sql).all(...params) as DbRow[],
    );
    return rows
      .filter((r) => canCtxAccessRawAcl(ctx, r["acl_roles"]))
      .map((r) => SQLiteWikiStore.rowToRaw(r));
  }

  public async listContributingSourceIds(
    ctx: RequestContext,
    pageSlug: string,
  ): Promise<string[]> {
    return this.globalLock.run(() => {
      const rows = this.conn
        .prepare(
          "SELECT source_id FROM wiki_contributions WHERE tenant_id = ? AND page_slug = ? ORDER BY source_id",
        )
        .all(ctx.tenant_id, pageSlug) as DbRow[];
      return rows.map((r) => String(r["source_id"]));
    });
  }

  public async readRawLines(
    ctx: RequestContext,
    sourceId: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number } = {},
  ): Promise<[string, string | null]> {
    const src = await this.getRawSource(ctx, sourceId);
    if (!src) {
      return ["", null];
    }
    const lines = splitLines(src.content);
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
    return [formatted, nextLine !== null ? `${sourceId}:${nextLine}` : null];
  }

  public async decidePageFate(
    ctx: RequestContext,
    sourceId: string,
  ): Promise<{ delete_candidates: string[]; recompile_candidates: string[] }> {
    return this.globalLock.run(() => {
      const affectedRows = this.conn
        .prepare("SELECT page_slug FROM wiki_contributions WHERE tenant_id = ? AND source_id = ?")
        .all(ctx.tenant_id, sourceId) as DbRow[];

      const deleteCandidates: string[] = [];
      const recompileCandidates: string[] = [];
      for (const row of affectedRows) {
        const slug = String(row["page_slug"]);
        const others = this.conn
          .prepare(
            "SELECT COUNT(*) AS cnt FROM wiki_contributions WHERE tenant_id = ? AND page_slug = ? AND source_id != ?",
          )
          .get(ctx.tenant_id, slug, sourceId) as DbRow;
        if (Number(others["cnt"]) === 0) {
          deleteCandidates.push(slug);
        } else {
          recompileCandidates.push(slug);
        }
      }
      return {
        delete_candidates: deleteCandidates.sort(),
        recompile_candidates: recompileCandidates.sort(),
      };
    });
  }

  public async deleteRawSource(
    ctx: RequestContext,
    sourceId: string,
  ): Promise<{
    deleted: boolean;
    delete_candidates: string[];
    recompile_candidates: string[];
  }> {
    return this.lockFor(ctx.tenant_id).run(() =>
      this.globalLock.run(() =>
        this.runImmediateTx(() => {
          const row = this.conn
            .prepare("SELECT acl_roles FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?")
            .get(ctx.tenant_id, sourceId) as DbRow | undefined;
          if (!row || !canCtxAccessRawAcl(ctx, row["acl_roles"])) {
            return { deleted: false, delete_candidates: [], recompile_candidates: [] };
          }

          const affectedRows = this.conn
            .prepare("SELECT page_slug FROM wiki_contributions WHERE tenant_id = ? AND source_id = ?")
            .all(ctx.tenant_id, sourceId) as DbRow[];
          const deleteCandidates: string[] = [];
          const recompileCandidates: string[] = [];
          for (const affected of affectedRows) {
            const slug = String(affected["page_slug"]);
            const others = this.conn
              .prepare(
                "SELECT COUNT(*) AS cnt FROM wiki_contributions WHERE tenant_id = ? AND page_slug = ? AND source_id != ?",
              )
              .get(ctx.tenant_id, slug, sourceId) as DbRow;
            if (Number(others["cnt"]) === 0) {
              deleteCandidates.push(slug);
            } else {
              recompileCandidates.push(slug);
            }
          }

          this.conn
            .prepare("DELETE FROM wiki_contributions WHERE tenant_id = ? AND source_id = ?")
            .run(ctx.tenant_id, sourceId);
          this.conn
            .prepare("DELETE FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?")
            .run(ctx.tenant_id, sourceId);
          return {
            deleted: true,
            delete_candidates: deleteCandidates.sort(),
            recompile_candidates: recompileCandidates.sort(),
          };
        }),
      ),
    );
  }

  // ------------------------------------------------------------------
  // Compiled Wiki Pages, Links, Contributions & Revisions
  // ------------------------------------------------------------------
  public async savePage(
    page: WikiPageRecord,
    options: {
      expectedVersion?: number | null;
      reason?: string;
      authorId?: string;
      allowHumanOverride?: boolean;
      contributions?: readonly WikiContribution[] | null;
      callerCtx?: RequestContext | null;
    } = {},
  ): Promise<WikiPageRecord> {
    const fm = page.frontmatter;
    const expectedVersion = options.expectedVersion ?? null;
    const reason = options.reason ?? "compile";
    const authorId = options.authorId ?? "system";
    const allowHumanOverride = options.allowHumanOverride ?? false;
    const callerCtx = options.callerCtx ?? null;

    if (callerCtx !== null) {
      if (fm.tenant_id !== callerCtx.tenant_id || !callerCtx.canAccessRoles(new Set(fm.acl_roles))) {
        throw new TenantAccessDeniedError(
          `Caller lacks tenant/ACL permission to write wiki page '${fm.slug}'.`,
        );
      }
    }

    return this.lockFor(fm.tenant_id).run(() =>
      this.globalLock.run(() =>
        this.runImmediateTx(() => {
          const existingRow = this.conn
            .prepare(
              "SELECT version, markdown, locked_by_human, acl_roles FROM wiki_pages WHERE tenant_id = ? AND slug = ?",
            )
            .get(fm.tenant_id, fm.slug) as DbRow | undefined;

          let nextVersion: number;
          if (existingRow) {
            if (callerCtx !== null) {
              if (!canCtxAccessRawAcl(callerCtx, existingRow["acl_roles"])) {
                throw new TenantAccessDeniedError(
                  `Caller lacks ACL permission to overwrite existing wiki page '${fm.slug}'.`,
                );
              }
            }
            const curVer = Number(existingRow["version"]);
            if (expectedVersion !== null && curVer !== expectedVersion) {
              throw new OptimisticLockConflictError(
                `Wiki page '${fm.slug}' version mismatch: expected ${expectedVersion}, actual ${curVer}.`,
              );
            }
            const effectiveHumanOverride =
              allowHumanOverride && (callerCtx === null || callerCtx.acl_roles.has("admin"));
            if (Boolean(Number(existingRow["locked_by_human"])) && !effectiveHumanOverride) {
              throw new OptimisticLockConflictError(
                `Wiki page '${fm.slug}' is locked_by_human=true; human override required.`,
              );
            }
            nextVersion = curVer + 1;
          } else {
            if (expectedVersion !== null && expectedVersion !== 0) {
              throw new OptimisticLockConflictError(
                `Wiki page '${fm.slug}' does not exist yet (expected_version=${expectedVersion}).`,
              );
            }
            nextVersion = 1;
          }

          const now = new Date();
          const updatedFm = { ...fm, version: nextVersion, updated_at: now };
          const renderedMd = renderWikiMarkdown(updatedFm, page.body);
          if (existingRow) {
            const effectiveHumanOverride =
              allowHumanOverride && (callerCtx === null || callerCtx.acl_roles.has("admin"));
            assertHumanLockedBlocksIntact({
              slug: fm.slug,
              existingMarkdown: String(existingRow["markdown"]),
              candidateMarkdown: renderedMd,
              allowHumanOverride: effectiveHumanOverride,
            });
          }
          const finalPage = createWikiPageRecord({
            frontmatter: updatedFm,
            body: page.body,
            markdown: renderedMd,
          });

          this.conn
            .prepare(
              `
              INSERT INTO wiki_pages (
                  tenant_id, slug, page_id, title, page_type, summary, aliases, tags,
                  status, confidence, sources, acl_roles, locked_by_human, valid_from,
                  valid_to, git_commit_sha, version, body, markdown, human_locked_hashes,
                  source_sha256, line_count, created_at, updated_at, last_verified
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT (tenant_id, slug) DO UPDATE SET
                  title = excluded.title,
                  page_type = excluded.page_type,
                  summary = excluded.summary,
                  aliases = excluded.aliases,
                  tags = excluded.tags,
                  status = excluded.status,
                  confidence = excluded.confidence,
                  sources = excluded.sources,
                  acl_roles = excluded.acl_roles,
                  locked_by_human = excluded.locked_by_human,
                  valid_from = excluded.valid_from,
                  valid_to = excluded.valid_to,
                  git_commit_sha = excluded.git_commit_sha,
                  version = excluded.version,
                  body = excluded.body,
                  markdown = excluded.markdown,
                  human_locked_hashes = excluded.human_locked_hashes,
                  source_sha256 = excluded.source_sha256,
                  line_count = excluded.line_count,
                  updated_at = excluded.updated_at,
                  last_verified = excluded.last_verified
              `,
            )
            .run(
              updatedFm.tenant_id,
              updatedFm.slug,
              updatedFm.id,
              updatedFm.title,
              updatedFm.type,
              updatedFm.summary,
              JSON.stringify(updatedFm.aliases),
              JSON.stringify(updatedFm.tags),
              updatedFm.status,
              updatedFm.confidence,
              JSON.stringify(updatedFm.sources),
              JSON.stringify([...new Set(updatedFm.acl_roles)].sort()),
              updatedFm.locked_by_human ? 1 : 0,
              updatedFm.valid_from.toISOString(),
              updatedFm.valid_to ? updatedFm.valid_to.toISOString() : null,
              updatedFm.git_commit_sha,
              updatedFm.version,
              finalPage.body,
              finalPage.markdown,
              JSON.stringify(finalPage.human_locked_hashes),
              finalPage.source_sha256,
              finalPage.line_count,
              updatedFm.created_at.toISOString(),
              updatedFm.updated_at.toISOString(),
              updatedFm.last_verified.toISOString(),
            );

          this.conn
            .prepare("DELETE FROM wiki_pages_fts WHERE tenant_id = ? AND slug = ?")
            .run(updatedFm.tenant_id, updatedFm.slug);

          this.conn
            .prepare(
              `
              INSERT INTO wiki_pages_fts (tenant_id, slug, title_tokens, alias_tokens, body_tokens)
              VALUES (?, ?, ?, ?, ?)
              `,
            )
            .run(
              updatedFm.tenant_id,
              updatedFm.slug,
              buildCjkFtsTokens(`${updatedFm.title} ${updatedFm.summary}`),
              buildCjkFtsTokens([...updatedFm.aliases, ...updatedFm.tags].join(" ")),
              buildCjkFtsTokens(finalPage.body),
            );

          this.conn
            .prepare("DELETE FROM wiki_page_links WHERE tenant_id = ? AND source_slug = ?")
            .run(updatedFm.tenant_id, updatedFm.slug);

          const insertLinkStmt = this.conn.prepare(
            `
            INSERT OR IGNORE INTO wiki_page_links (tenant_id, source_slug, target_slug)
            VALUES (?, ?, ?)
            `,
          );
          for (const target of finalPage.wikilinks) {
            insertLinkStmt.run(updatedFm.tenant_id, updatedFm.slug, target);
          }

          if (options.contributions && options.contributions.length > 0) {
            const insertContribStmt = this.conn.prepare(
              `
              INSERT INTO wiki_contributions (tenant_id, source_id, page_slug, source_sha256, updated_at)
              VALUES (?, ?, ?, ?, ?)
              ON CONFLICT (tenant_id, source_id, page_slug) DO UPDATE SET
                  source_sha256 = excluded.source_sha256,
                  updated_at = excluded.updated_at
              `,
            );
            for (const contrib of options.contributions) {
              insertContribStmt.run(
                contrib.tenant_id,
                contrib.source_id,
                contrib.page_slug,
                contrib.source_sha256,
                contrib.updated_at.toISOString(),
              );
            }
          }

          const rev = createWikiPageRevision({
            tenant_id: updatedFm.tenant_id,
            slug: updatedFm.slug,
            version: updatedFm.version,
            markdown: finalPage.markdown,
            reason,
            author_id: authorId,
            created_at: now,
          });
          this.conn
            .prepare(
              `
              INSERT INTO wiki_page_revisions (
                  tenant_id, revision_id, slug, version, markdown, reason, author_id, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
              `,
            )
            .run(
              rev.tenant_id,
              rev.revision_id,
              rev.slug,
              rev.version,
              rev.markdown,
              rev.reason,
              rev.author_id,
              rev.created_at.toISOString(),
            );

          return finalPage;
        }),
      ),
    );
  }

  public async getPage(ctx: RequestContext, slug: string): Promise<WikiPageRecord | null> {
    return this.globalLock.run(() => {
      const row = this.conn
        .prepare("SELECT * FROM wiki_pages WHERE tenant_id = ? AND slug = ?")
        .get(ctx.tenant_id, slug) as DbRow | undefined;
      if (!row || !canCtxAccessRawAcl(ctx, row["acl_roles"])) {
        return null;
      }
      const linkRows = this.conn
        .prepare(
          "SELECT target_slug FROM wiki_page_links WHERE tenant_id = ? AND source_slug = ? ORDER BY target_slug",
        )
        .all(ctx.tenant_id, slug) as DbRow[];
      return SQLiteWikiStore.rowToPage(
        row,
        linkRows.map((r) => String(r["target_slug"])),
      );
    });
  }

  public async listPages(
    ctx: RequestContext,
    options: {
      pageType?: string | null;
      tag?: string | null;
      status?: string | null;
      domainPrefix?: string | null;
      limit?: number;
      offset?: number;
    } = {},
  ): Promise<WikiPageRecord[]> {
    const { limit, offset } = clampPagination(options, 2000, 5000);
    const allowedRoles = [...new Set([...ctx.acl_roles, "public"])].sort();
    const rolePlaceholders = allowedRoles.map(() => "?").join(", ");
    const clauses = [
      "tenant_id = ?",
      safeJsonAclPredicate("acl_roles", rolePlaceholders, ctx.acl_roles.has("admin")),
    ];
    const params: SQLInputValue[] = [ctx.tenant_id, ...allowedRoles];
    if (options.pageType != null) {
      clauses.push("page_type = ?");
      params.push(options.pageType);
    }
    if (options.status != null) {
      clauses.push("status = ?");
      params.push(options.status);
    }
    if (options.domainPrefix != null) {
      clauses.push("slug LIKE ? ESCAPE '\\'");
      params.push(`${escapeSqlLikePattern(options.domainPrefix.replace(/\/+$/, ""))}/%`);
    }
    if (options.tag != null) {
      clauses.push(
        "(CASE WHEN json_valid(tags) AND json_type(tags) = 'array' THEN EXISTS (SELECT 1 FROM json_each(tags) AS t WHERE t.value = ?) ELSE 0 END)",
      );
      params.push(options.tag);
    }
    params.push(limit, offset);

    const sql = `SELECT * FROM wiki_pages WHERE ${clauses.join(" AND ")} ORDER BY slug LIMIT ? OFFSET ?`;
    const rows = await this.globalLock.run(
      () => this.conn.prepare(sql).all(...params) as DbRow[],
    );

    const pages: WikiPageRecord[] = [];
    for (const r of rows) {
      if (!canCtxAccessRawAcl(ctx, r["acl_roles"])) {
        continue;
      }
      const page = SQLiteWikiStore.rowToPage(r);
      if (options.tag != null && !page.frontmatter.tags.includes(options.tag)) {
        continue;
      }
      pages.push(page);
    }
    return pages;
  }

  public async deletePage(ctx: RequestContext, slug: string): Promise<boolean> {
    return this.lockFor(ctx.tenant_id).run(() =>
      this.globalLock.run(() =>
        this.runImmediateTx(() => {
          const row = this.conn
            .prepare("SELECT acl_roles FROM wiki_pages WHERE tenant_id = ? AND slug = ?")
            .get(ctx.tenant_id, slug) as DbRow | undefined;
          if (!row || !canCtxAccessRawAcl(ctx, row["acl_roles"])) {
            return false;
          }
          this.conn
            .prepare("DELETE FROM wiki_pages_fts WHERE tenant_id = ? AND slug = ?")
            .run(ctx.tenant_id, slug);
          const res = this.conn
            .prepare("DELETE FROM wiki_pages WHERE tenant_id = ? AND slug = ?")
            .run(ctx.tenant_id, slug);
          return Number(res.changes) > 0;
        }),
      ),
    );
  }

  public async readPageLines(
    ctx: RequestContext,
    slug: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number } = {},
  ): Promise<[string, string | null]> {
    const page = await this.getPage(ctx, slug);
    if (!page) {
      return ["", null];
    }
    const lines = splitLines(page.markdown);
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
    return [formatted, nextLine !== null ? `${slug}:${nextLine}` : null];
  }

  public async getBacklinks(ctx: RequestContext, targetSlug: string): Promise<string[]> {
    const target = await this.getPage(ctx, targetSlug);
    if (!target) {
      return [];
    }
    const rows = await this.globalLock.run(
      () =>
        this.conn
          .prepare(
            `
            SELECT p.slug, p.acl_roles
            FROM wiki_page_links l
            JOIN wiki_pages p ON p.tenant_id = l.tenant_id AND p.slug = l.source_slug
            WHERE l.tenant_id = ? AND l.target_slug = ?
            ORDER BY p.slug
            `,
          )
          .all(ctx.tenant_id, targetSlug) as DbRow[],
    );
    return rows
      .filter((r) => canCtxAccessRawAcl(ctx, r["acl_roles"]))
      .map((r) => String(r["slug"]));
  }

  public async listRevisions(
    ctx: RequestContext,
    slug: string,
    options: { limit?: number; offset?: number } = {},
  ): Promise<WikiPageRevision[]> {
    const page = await this.getPage(ctx, slug);
    if (!page) {
      return [];
    }
    const { limit, offset } = clampPagination(options, 200, 1000);
    const rows = await this.globalLock.run(
      () =>
        this.conn
          .prepare(
            `
            SELECT * FROM wiki_page_revisions
            WHERE tenant_id = ? AND slug = ?
            ORDER BY version DESC
            LIMIT ? OFFSET ?
            `,
          )
          .all(ctx.tenant_id, slug, limit, offset) as DbRow[],
    );
    const out: WikiPageRevision[] = [];
    for (const r of rows) {
      const markdown = String(r["markdown"]);
      let revAclRoles: string[];
      try {
        const [revFm] = parseWikiMarkdown(markdown);
        revAclRoles = revFm.acl_roles;
      } catch {
        // Fail-closed: hide unparseable/corrupt revisions from non-admin callers
        if (!ctx.acl_roles.has("admin")) {
          continue;
        }
        revAclRoles = ["admin"];
      }
      if (!ctx.canAccessRoles(new Set(revAclRoles))) {
        continue;
      }
      out.push(
        createWikiPageRevision({
          revision_id: String(r["revision_id"]),
          tenant_id: String(r["tenant_id"]),
          slug: String(r["slug"]),
          version: Number(r["version"]),
          markdown,
          reason: String(r["reason"]),
          author_id: String(r["author_id"]),
          created_at: new Date(String(r["created_at"])),
        }),
      );
    }
    return out;
  }

  public async rollbackPage(
    ctx: RequestContext,
    slug: string,
    options: { targetVersion: number; authorId?: string | null; allowHumanOverride?: boolean },
  ): Promise<WikiPageRecord> {
    const revs = await this.listRevisions(ctx, slug);
    const chosen = revs.find((r) => r.version === options.targetVersion);
    if (!chosen) {
      throw new Error(`Revision v${options.targetVersion} not found for wiki page '${slug}'.`);
    }
    const [fm, body] = parseWikiMarkdown(chosen.markdown);
    const restored = createWikiPageRecord({ frontmatter: fm, body });
    const allowOverride = options.allowHumanOverride === true && ctx.acl_roles.has("admin");
    return this.savePage(restored, {
      reason: `rollback_to_v${options.targetVersion}`,
      authorId: options.authorId ?? ctx.user_id,
      allowHumanOverride: allowOverride,
      callerCtx: ctx,
    });
  }

  // ------------------------------------------------------------------
  // Zero-Vector CJK-Safe FTS5 Search (Tenant & ACL Pre-Filtered)
  // ------------------------------------------------------------------
  public async ftsSearch(
    ctx: RequestContext,
    query: string,
    options: { topK?: number; pageType?: string | null; tag?: string | null } = {},
  ): Promise<Array<[WikiPageRecord, number]>> {
    const topK = options.topK ?? 10;
    const matchExpr = buildFts5MatchQuery(query);
    if (!matchExpr) {
      return [];
    }

    const allowedRoles = [...new Set([...ctx.acl_roles, "public"])].sort();
    const rolePlaceholders = allowedRoles.map(() => "?").join(", ");
    const sqlClauses = [
      "f.tenant_id = ?",
      "wiki_pages_fts MATCH ?",
      safeJsonAclPredicate("p.acl_roles", rolePlaceholders, ctx.acl_roles.has("admin")),
    ];
    const sqlParams: SQLInputValue[] = [ctx.tenant_id, matchExpr, ...allowedRoles];
    if (options.pageType != null) {
      sqlClauses.push("p.page_type = ?");
      sqlParams.push(options.pageType);
    }
    if (options.tag != null) {
      sqlClauses.push(
        "(CASE WHEN json_valid(p.tags) AND json_type(p.tags) = 'array' THEN EXISTS (SELECT 1 FROM json_each(p.tags) AS t WHERE t.value = ?) ELSE 0 END)",
      );
      sqlParams.push(options.tag);
    }
    sqlParams.push(Math.max(topK * 4, 30));

    const rows = await this.globalLock.run(
      () =>
        this.conn
          .prepare(
            `
            SELECT p.*, bm25(wiki_pages_fts, 0.0, 0.0, 3.0, 2.5, 1.0) AS raw_bm25
            FROM wiki_pages_fts f
            JOIN wiki_pages p ON p.tenant_id = f.tenant_id AND p.slug = f.slug
            WHERE ${sqlClauses.join(" AND ")}
            ORDER BY raw_bm25 ASC
            LIMIT ?
            `,
          )
          .all(...sqlParams) as DbRow[],
    );

    const candidates: Array<[WikiPageRecord, number]> = [];
    for (const r of rows) {
      if (!canCtxAccessRawAcl(ctx, r["acl_roles"])) {
        continue;
      }
      const page = SQLiteWikiStore.rowToPage(r);
      const posScore = Math.abs(Number(r["raw_bm25"]));
      candidates.push([page, posScore]);
    }

    if (candidates.length === 0) {
      return [];
    }

    const qTokens = [...new Set(extractPrecisionTokens(query))];
    const pageTokenSets = candidates.map(([page]) =>
      new Set(
        extractPrecisionTokens(
          `${page.frontmatter.title} ${page.frontmatter.aliases.join(" ")} ${page.body}`,
        ),
      ),
    );
    const nDocs = candidates.length;
    const idf = new Map<string, number>();
    let totalIdf = 0;
    for (const tok of qTokens) {
      let df = 0;
      for (const pset of pageTokenSets) {
        if (pset.has(tok)) df += 1;
      }
      const val = 1.0 + nDocs / (1.0 + df);
      idf.set(tok, val);
      totalIdf += val;
    }
    if (totalIdf === 0) {
      totalIdf = 1.0;
    }

    const scored: Array<[WikiPageRecord, number]> = [];
    for (let i = 0; i < candidates.length; i += 1) {
      const [page, bm25Mag] = candidates[i]!;
      const pTokens = pageTokenSets[i]!;
      let matchedIdf = 0;
      for (const tok of qTokens) {
        if (pTokens.has(tok)) {
          matchedIdf += idf.get(tok) ?? 0;
        }
      }
      const idfCoverage = matchedIdf / totalIdf;
      const normBm25 = bm25Mag / (bm25Mag + 6.0);
      const combined = Math.min(1.0, 0.78 * idfCoverage + 0.22 * normBm25);
      scored.push([page, Number(combined.toFixed(6))]);
    }

    scored.sort((a, b) => b[1] - a[1]);
    return scored.slice(0, topK);
  }

  // ------------------------------------------------------------------
  // Dynamic ACL-Filtered `index.md`, `sub-index/<domain>.md`, `log.md`
  // ------------------------------------------------------------------
  public async renderIndexMd(
    ctx: RequestContext,
    subIndexThresholdOrOpts: number | { subIndexThreshold?: number } = 500,
  ): Promise<string> {
    const threshold =
      typeof subIndexThresholdOrOpts === "number"
        ? subIndexThresholdOrOpts
        : (subIndexThresholdOrOpts.subIndexThreshold ?? 500);
    const pages = await this.listPages(ctx, { limit: 5000 });
    return formatIndexMarkdown(
      ctx.tenant_id,
      pages.map((p) => ({
        slug: p.frontmatter.slug,
        title: p.frontmatter.title,
        type: p.frontmatter.type,
        summary: p.frontmatter.summary,
        aliases: p.frontmatter.aliases,
      })),
      threshold,
    );
  }

  public async renderSubIndexMd(ctx: RequestContext, domain: string): Promise<string> {
    const pages = await this.listPages(ctx, { domainPrefix: domain });
    const lines = [`# Sub-Index: \`${domain}\``, ""];
    for (const p of pages) {
      const summary = p.frontmatter.summary || p.frontmatter.title;
      lines.push(`- [[${p.frontmatter.slug}|${p.frontmatter.title}]]: ${summary.slice(0, 50)}`);
    }
    return `${lines.join("\n").trim()}\n`;
  }

  public async appendLog(entry: WikiLogEntry): Promise<WikiLogEntry> {
    await this.lockFor(entry.tenant_id).run(() =>
      this.globalLock.run(() => {
        this.conn
          .prepare(
            `
            INSERT INTO wiki_log_entries (
                tenant_id, entry_id, operation, summary, affected_slugs, acl_roles, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            `,
          )
          .run(
            entry.tenant_id,
            entry.entry_id,
            entry.operation,
            entry.summary,
            JSON.stringify(entry.affected_slugs),
            JSON.stringify([...new Set(entry.acl_roles)].sort()),
            entry.created_at.toISOString(),
          );
      }),
    );
    return entry;
  }

  public async listLogs(
    ctx: RequestContext,
    options: { limit?: number } = {},
  ): Promise<WikiLogEntry[]> {
    const rawLimit = options.limit ?? 50;
    const limit = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(500, Math.trunc(rawLimit)))
      : 50;
    const allowedRoles = [...new Set([...ctx.acl_roles, "public"])].sort();
    const rolePlaceholders = allowedRoles.map(() => "?").join(", ");
    const rows = await this.globalLock.run(
      () =>
        this.conn
          .prepare(
            `
            SELECT * FROM wiki_log_entries
            WHERE tenant_id = ?
              AND ${safeJsonAclPredicate("acl_roles", rolePlaceholders, ctx.acl_roles.has("admin"))}
            ORDER BY created_at DESC LIMIT ?
            `,
          )
          .all(ctx.tenant_id, ...allowedRoles, limit) as DbRow[],
    );
    const out: WikiLogEntry[] = [];
    for (const r of rows) {
      const roles = parseSafeAclRoles(r["acl_roles"]);
      if (roles === null || !ctx.canAccessRoles(new Set(roles))) {
        continue;
      }
      out.push(
        createWikiLogEntry({
          entry_id: String(r["entry_id"]),
          tenant_id: String(r["tenant_id"]),
          operation: String(r["operation"]) as WikiLogEntry["operation"],
          summary: String(r["summary"]),
          affected_slugs: parseSafeStringArray(r["affected_slugs"]),
          acl_roles: roles,
          created_at: new Date(String(r["created_at"])),
        }),
      );
    }
    return out;
  }

  public async renderLogMd(ctx: RequestContext, options: { limit?: number } = {}): Promise<string> {
    const logs = await this.listLogs(ctx, { limit: options.limit ?? 100 });
    const lines = ["# Wiki Changelog (`log.md`)", ""];
    for (const entry of logs) {
      const dateStr = formatUtcMinute(entry.created_at);
      const slugsStr = entry.affected_slugs.map((s) => `[[${s}]]`).join(", ");
      lines.push(`## [${dateStr}] ${entry.operation} | ${entry.summary}`);
      if (slugsStr) {
        lines.push(`- Affected: ${slugsStr}`);
      }
      lines.push("");
    }
    return `${lines.join("\n").trim()}\n`;
  }

  // ------------------------------------------------------------------
  // HITL Review Queue
  // ------------------------------------------------------------------
  public async createReview(item: WikiReviewItem): Promise<WikiReviewItem> {
    await this.lockFor(item.tenant_id).run(() =>
      this.globalLock.run(() => {
        this.conn
          .prepare(
            `
            INSERT INTO wiki_review_queue (
                tenant_id, review_id, kind, slug, severity, summary,
                diff_preview, status, acl_roles, created_at, resolved_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `,
          )
          .run(
            item.tenant_id,
            item.review_id,
            item.kind,
            item.slug,
            item.severity,
            item.summary,
            item.diff_preview,
            item.status,
            JSON.stringify([...new Set(item.acl_roles)].sort()),
            item.created_at.toISOString(),
            item.resolved_at ? item.resolved_at.toISOString() : null,
          );
      }),
    );
    return item;
  }

  public async listReviews(
    ctx: RequestContext,
    options: { status?: string | null; limit?: number; offset?: number } = { status: "open" },
  ): Promise<WikiReviewItem[]> {
    const { limit, offset } = clampPagination(options, 500, 2000);
    const allowedRoles = [...new Set([...ctx.acl_roles, "public"])].sort();
    const rolePlaceholders = allowedRoles.map(() => "?").join(", ");
    let sql =
      `SELECT * FROM wiki_review_queue WHERE tenant_id = ? ` +
      `AND ${safeJsonAclPredicate("acl_roles", rolePlaceholders, ctx.acl_roles.has("admin"))}`;
    const params: SQLInputValue[] = [ctx.tenant_id, ...allowedRoles];
    const status = options.status === undefined ? "open" : options.status;
    if (status !== null) {
      sql += " AND status = ?";
      params.push(status);
    }
    sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?";
    params.push(limit, offset);
    const rows = await this.globalLock.run(
      () => this.conn.prepare(sql).all(...params) as DbRow[],
    );
    const out: WikiReviewItem[] = [];
    for (const r of rows) {
      const roles = parseSafeAclRoles(r["acl_roles"]);
      if (roles === null || !ctx.canAccessRoles(new Set(roles))) {
        continue;
      }
      out.push(
        createWikiReviewItem({
          review_id: String(r["review_id"]),
          tenant_id: String(r["tenant_id"]),
          kind: String(r["kind"]) as WikiReviewItem["kind"],
          slug: String(r["slug"]),
          severity: String(r["severity"]) as WikiReviewItem["severity"],
          summary: String(r["summary"]),
          diff_preview: String(r["diff_preview"]),
          status: String(r["status"]) as WikiReviewItem["status"],
          acl_roles: roles,
          created_at: new Date(String(r["created_at"])),
          resolved_at: r["resolved_at"] ? new Date(String(r["resolved_at"])) : null,
        }),
      );
    }
    return out;
  }

  public async resolveReview(
    ctx: RequestContext,
    reviewId: string,
    options: { status?: string } = {},
  ): Promise<boolean> {
    const now = new Date().toISOString();
    const status = options.status ?? "resolved";
    return this.lockFor(ctx.tenant_id).run(() =>
      this.globalLock.run(() =>
        this.runImmediateTx(() => {
          const row = this.conn
            .prepare("SELECT acl_roles FROM wiki_review_queue WHERE tenant_id = ? AND review_id = ?")
            .get(ctx.tenant_id, reviewId) as DbRow | undefined;
          if (!row || !canCtxAccessRawAcl(ctx, row["acl_roles"])) {
            return false;
          }
          const res = this.conn
            .prepare(
              `
              UPDATE wiki_review_queue SET status = ?, resolved_at = ?
              WHERE tenant_id = ? AND review_id = ?
              `,
            )
            .run(status, now, ctx.tenant_id, reviewId);
          return Number(res.changes) > 0;
        }),
      ),
    );
  }
}
