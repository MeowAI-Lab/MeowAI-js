/**
 * Runnable Optional Module #4 (Track 0): Read-Only Deterministic SQL Guard & Executor.
 *
 * Implements StructuredSQLTrackProtocol with an 8-Check Static SQL Guard so
 * high-precision business facts (SKU prices, inventory quantities, warranty years)
 * NEVER go through lossy vector RAG and NEVER expose SQL injection or cross-tenant rows.
 */

import { DatabaseSync, type SQLInputValue } from "node:sqlite";

import type { RequestContext } from "../domain/context.js";
import { MeowRAGError } from "../domain/errors.js";
import type { StructuredSQLTrackProtocol } from "../domain/protocols.js";

export class SQLGuardViolationError extends MeowRAGError {
  public override readonly code = "SQL_GUARD_VIOLATION";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "SQL query rejected by read-only deterministic SQL security guard.",
      recoverableHint:
        "Write a single SELECT statement over allowed tables with explicit columns and LIMIT <= 100.",
    });
  }
}

const FORBIDDEN_KEYWORDS_RE =
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|COPY|GRANT|REVOKE|TRUNCATE|MERGE|CALL|EXEC|EXECUTE|INTO\s+OUTFILE)\b/i;
const FORBIDDEN_FUNCTIONS_RE =
  /\b(load_extension|pg_read_file|pg_ls_dir|pg_sleep|dblink|lo_import|lo_export|randomblob|zeroblob|sqlite_master|sqlite_schema|pg_catalog|information_schema)\b/i;
const TABLE_REF_RE = /\b(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_.]*)/gi;
const FROM_CLAUSE_RE =
  /\bFROM\s+([\s\S]*?)(?=\bWHERE\b|\bGROUP\b|\bHAVING\b|\bORDER\b|\bLIMIT\b|\bUNION\b|\bINTERSECT\b|\bEXCEPT\b|\)|$)/gi;
const QUOTED_IDENT_RE = /["`[]\s*[a-zA-Z_][a-zA-Z0-9_.]*\s*["`\]]/;
const LIMIT_RE = /\bLIMIT\s+(\d+)\b/i;
const SELECT_STAR_RE = /\bSELECT\s+(?:DISTINCT\s+)?(?:\w+\.)?\*/i;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class SafeReadOnlySQLTrack implements StructuredSQLTrackProtocol {
  private readonly allowedTables: Set<string>;
  private readonly maxLimit: number;
  private readonly conn: DatabaseSync;

  public constructor(
    options: {
      allowedTables?: Iterable<string>;
      maxLimit?: number;
      seedRows?: Iterable<Record<string, unknown>>;
    } = {},
  ) {
    this.allowedTables = new Set(
      [...(options.allowedTables ?? ["sku_catalog"])].map((t) => t.toLowerCase()),
    );
    this.maxLimit = options.maxLimit ?? 100;
    this.conn = new DatabaseSync(":memory:");
    this.initAndSeed(options.seedRows ?? []);
    // Lock SQLite connection to read-only mode AFTER seeding!
    this.conn.exec("PRAGMA query_only = ON;");
  }

  private initAndSeed(rows: Iterable<Record<string, unknown>>): void {
    this.conn.exec(`
      CREATE TABLE sku_catalog (
          tenant_id      TEXT NOT NULL,
          sku            TEXT NOT NULL,
          name           TEXT NOT NULL,
          category       TEXT NOT NULL,
          list_price_cny REAL NOT NULL,
          stock_qty      INTEGER NOT NULL,
          warranty_years INTEGER NOT NULL,
          PRIMARY KEY (tenant_id, sku)
      );
    `);
    const insert = this.conn.prepare(`
      INSERT INTO sku_catalog (
          tenant_id, sku, name, category, list_price_cny, stock_qty, warranty_years
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const row of rows) {
      insert.run(
        String(row["tenant_id"]),
        String(row["sku"]),
        String(row["name"]),
        String(row["category"]),
        Number(row["list_price_cny"]),
        Math.trunc(Number(row["stock_qty"])),
        Math.trunc(Number(row["warranty_years"])),
      );
    }
  }

  public close(): void {
    this.conn.close();
  }

  public async validateSql(sql: string): Promise<void> {
    const cleaned = sql.trim();
    if (!cleaned) {
      throw new SQLGuardViolationError("Check 1 failed: empty SQL.");
    }

    // Check 1: Single statement, no comments, no stacked queries
    if (cleaned.includes("--") || cleaned.includes("/*") || cleaned.includes("*/")) {
      throw new SQLGuardViolationError("Check 1 failed: SQL comments are forbidden.");
    }
    const strippedTrailing = cleaned.replace(/;+$/, "").trim();
    if (strippedTrailing.includes(";")) {
      throw new SQLGuardViolationError("Check 1 failed: stacked multi-statement SQL is forbidden.");
    }

    // Check 2: Strictly SELECT (or WITH ... SELECT)
    const upper = strippedTrailing.toUpperCase();
    if (!upper.startsWith("SELECT ") && !upper.startsWith("WITH ")) {
      throw new SQLGuardViolationError("Check 2 failed: only SELECT statements are permitted.");
    }

    // Check 3: No DDL/DML/admin keywords
    const kw = FORBIDDEN_KEYWORDS_RE.exec(strippedTrailing);
    if (kw) {
      throw new SQLGuardViolationError(
        `Check 3 failed: forbidden keyword ${JSON.stringify(kw[0])}.`,
      );
    }

    // Check 4: No dangerous functions or system catalogs
    const fn = FORBIDDEN_FUNCTIONS_RE.exec(strippedTrailing);
    if (fn) {
      throw new SQLGuardViolationError(
        `Check 4 failed: forbidden function/catalog ${JSON.stringify(fn[0])}.`,
      );
    }

    // Check 5: Table whitelist + forbid quoted identifiers & implicit comma joins
    if (QUOTED_IDENT_RE.test(strippedTrailing)) {
      throw new SQLGuardViolationError(
        "Check 5 failed: quoted table/column identifiers are forbidden in read-only SQL track.",
      );
    }
    for (const fromMatch of strippedTrailing.matchAll(FROM_CLAUSE_RE)) {
      const fromSegment = fromMatch[1] ?? "";
      let depth = 0;
      let topLevel = "";
      for (const ch of fromSegment) {
        if (ch === "(") {
          depth += 1;
        } else if (ch === ")") {
          depth = Math.max(0, depth - 1);
        } else if (depth === 0) {
          topLevel += ch;
        }
      }
      if (topLevel.includes(",")) {
        throw new SQLGuardViolationError(
          "Check 5 failed: implicit comma joins (FROM t1, t2) are forbidden; use explicit JOIN.",
        );
      }
    }

    const referenced: string[] = [];
    for (const m of strippedTrailing.matchAll(TABLE_REF_RE)) {
      if (m[1]) {
        referenced.push(m[1].toLowerCase());
      }
    }
    if (referenced.length === 0) {
      throw new SQLGuardViolationError("Check 5 failed: SELECT must reference an allowed table.");
    }
    for (const tbl of referenced) {
      if (!this.allowedTables.has(tbl)) {
        throw new SQLGuardViolationError(
          `Check 5 failed: table ${JSON.stringify(tbl)} is not in whitelist.`,
        );
      }
    }

    // Check 6: Forbid SELECT *
    if (SELECT_STAR_RE.test(strippedTrailing)) {
      throw new SQLGuardViolationError(
        "Check 6 failed: SELECT * is forbidden; name explicit columns.",
      );
    }

    // Check 7: Explicit LIMIT <= maxLimit
    const limMatch = LIMIT_RE.exec(strippedTrailing);
    if (!limMatch) {
      throw new SQLGuardViolationError(
        `Check 7 failed: explicit LIMIT (<= ${this.maxLimit}) is required.`,
      );
    }
    const limVal = Number(limMatch[1]);
    if (limVal <= 0 || limVal > this.maxLimit) {
      throw new SQLGuardViolationError(
        `Check 7 failed: LIMIT ${limVal} exceeds allowed range 1..${this.maxLimit}.`,
      );
    }

    // Check 8: Reject attempts to reference internal tenant parameter directly
    if (strippedTrailing.includes("_ctx_tenant_id")) {
      throw new SQLGuardViolationError("Check 8 failed: reserved tenant bind parameter referenced.");
    }
  }

  public async executeReadonly(
    ctx: RequestContext,
    sql: string,
    params?: Record<string, unknown> | null,
  ): Promise<Array<Record<string, unknown>>> {
    await this.validateSql(sql);
    const normalizedSql = sql.trim().replace(/;+$/, "").trim();

    // Check 8 runtime enforcement: rewrite EVERY table reference to a tenant-scoped subquery
    let scopedSql = normalizedSql;
    for (const tbl of this.allowedTables) {
      const re = new RegExp(
        `\\b(FROM|JOIN)\\s+${escapeRegExp(tbl)}\\b` +
          `(\\s+(?:AS\\s+)?(?!WHERE\\b|JOIN\\b|LEFT\\b|RIGHT\\b|INNER\\b|OUTER\\b|CROSS\\b|ON\\b|GROUP\\b|HAVING\\b|ORDER\\b|LIMIT\\b|UNION\\b)[a-zA-Z_][a-zA-Z0-9_]*)?`,
        "gi",
      );
      scopedSql = scopedSql.replace(re, (_full, kw: string, tail?: string) => {
        if (tail) {
          return `${kw} (SELECT * FROM ${tbl} WHERE tenant_id = :_ctx_tenant_id)${tail}`;
        }
        return `${kw} (SELECT * FROM ${tbl} WHERE tenant_id = :_ctx_tenant_id) AS ${tbl}`;
      });
    }

    const bindParams: Record<string, SQLInputValue> = {};
    if (params) {
      for (const [k, v] of Object.entries(params)) {
        const normalizedKey = k.replace(/^[:@$]/, "");
        if (normalizedKey === "_ctx_tenant_id") {
          throw new SQLGuardViolationError(
            "Check 8 failed: reserved tenant bind parameter '_ctx_tenant_id' cannot be supplied in params.",
          );
        }
        if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "bigint") {
          bindParams[k] = v;
        } else if (v instanceof Uint8Array) {
          bindParams[k] = v;
        } else if (typeof v === "boolean") {
          bindParams[k] = v ? 1 : 0;
        } else {
          bindParams[k] = String(v);
        }
      }
    }
    bindParams["_ctx_tenant_id"] = ctx.tenant_id;

    const stmt = this.conn.prepare(scopedSql);
    stmt.setAllowUnknownNamedParameters(true);
    const rows = stmt.all(bindParams) as Array<Record<string, unknown>>;
    return rows.map((r) => ({ ...r }));
  }
}
