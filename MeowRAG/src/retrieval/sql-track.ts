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
  /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM|REINDEX|COPY|GRANT|REVOKE|TRUNCATE|MERGE|CALL|EXEC|EXECUTE|EXPLAIN|VALUES|ANALYZE|SAVEPOINT|RELEASE|BEGIN|COMMIT|ROLLBACK|INTO\s+OUTFILE)\b/i;
const FORBIDDEN_COMPOUND_RE = /\b(WITH|UNION|INTERSECT|EXCEPT)\b/i;
const FORBIDDEN_FUNCTIONS_RE =
  /\b(load_extension|pg_read_file|pg_ls_dir|pg_sleep|dblink|lo_import|lo_export|randomblob|zeroblob|sqlite_master|sqlite_schema|sqlite_temp_master|sqlite_temp_schema|pg_catalog|information_schema|meow_active_tenant_id|_raw_sku_catalog|pragma_[a-z0-9_]+)\b/i;
const PAREN_TABLE_REF_RE = /\b(?:FROM|JOIN)\s*\(/i;
const TABLE_FUNC_REF_RE = /\b(?:FROM|JOIN)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(/i;
const TABLE_REF_TOKEN_RE = /\b(?:FROM|JOIN)\s+([^\s,;()]+)/gi;
const FROM_CLAUSE_RE =
  /\bFROM\s+([\s\S]*?)(?=\bWHERE\b|\bGROUP\b|\bHAVING\b|\bORDER\b|\bLIMIT\b|$)/gi;
const QUOTED_IDENT_CHAR_RE = /["`[\]]/;
const LIMIT_KEYWORD_RE = /\bLIMIT\b/gi;
const LIMIT_COMMA_RE = /\bLIMIT\s+[^,\s]+\s*,/i;
const OUTER_LIMIT_RE = /\bLIMIT\s+(\d+)(?:\s+OFFSET\s+\d+)?\s*$/i;
const SELECT_KEYWORD_RE = /\bSELECT\b/gi;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function rewriteTableRefsOutsideStringLiterals(
  sql: string,
  allowedTables: ReadonlySet<string>,
): string {
  const segments: Array<{ isLiteral: boolean; text: string }> = [];
  let buf = "";
  let inSingle = false;

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i]!;
    if (inSingle) {
      buf += ch;
      if (ch === "'") {
        if (i + 1 < sql.length && sql[i + 1] === "'") {
          buf += sql[i + 1]!;
          i += 1;
        } else {
          segments.push({ isLiteral: true, text: buf });
          buf = "";
          inSingle = false;
        }
      }
      continue;
    }
    if (ch === "'") {
      if (buf.length > 0) {
        segments.push({ isLiteral: false, text: buf });
      }
      buf = "'";
      inSingle = true;
      continue;
    }
    buf += ch;
  }
  if (buf.length > 0) {
    segments.push({ isLiteral: inSingle, text: buf });
  }

  const rewritten = segments.map((seg) => {
    if (seg.isLiteral) {
      return seg.text;
    }
    let out = seg.text;
    for (const tbl of allowedTables) {
      const re = new RegExp(
        `\\b(FROM|JOIN)\\s+${escapeRegExp(tbl)}\\b` +
          `(\\s+(?:AS\\s+)?(?!WHERE\\b|JOIN\\b|LEFT\\b|RIGHT\\b|INNER\\b|OUTER\\b|CROSS\\b|ON\\b|GROUP\\b|HAVING\\b|ORDER\\b|LIMIT\\b|UNION\\b)[a-zA-Z_][a-zA-Z0-9_]*)?`,
        "gi",
      );
      out = out.replace(re, (_full, kw: string, tail?: string) => {
        if (tail) {
          return `${kw} (SELECT * FROM ${tbl} WHERE tenant_id = :_ctx_tenant_id)${tail}`;
        }
        return `${kw} (SELECT * FROM ${tbl} WHERE tenant_id = :_ctx_tenant_id) AS ${tbl}`;
      });
    }
    return out;
  });

  return rewritten.join("");
}

function stripSingleQuotedLiterals(sql: string): string {
  let out = "";
  let inSingle = false;
  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i]!;
    if (inSingle) {
      if (ch === "'") {
        if (i + 1 < sql.length && sql[i + 1] === "'") {
          i += 1;
          continue;
        }
        inSingle = false;
        out += "''";
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    out += ch;
  }
  if (inSingle) {
    throw new SQLGuardViolationError("Check 1 failed: unterminated SQL string literal.");
  }
  return out;
}

function splitTopLevelCommas(segment: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of segment) {
    if (ch === "(") {
      depth += 1;
      current += ch;
    } else if (ch === ")") {
      depth = Math.max(0, depth - 1);
      current += ch;
    } else if (ch === "," && depth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts;
}

function hasWildcardProjection(unquotedSql: string): boolean {
  const fromIdx = unquotedSql.search(/\bFROM\b/i);
  const selectHeader = (fromIdx >= 0 ? unquotedSql.slice(0, fromIdx) : unquotedSql)
    .replace(/^\s*SELECT\b/i, "")
    .trim();
  const withoutQuantifier = selectHeader.replace(/^(?:DISTINCT|ALL)\b\s*/i, "");
  for (const rawItem of splitTopLevelCommas(withoutQuantifier)) {
    const item = rawItem.trim();
    if (!item) continue;
    const stripped = item.replace(/^(?:DISTINCT|ALL)\b\s*/i, "").trim();
    if (stripped === "*" || /^[a-zA-Z_][a-zA-Z0-9_]*\.\*$/.test(stripped)) {
      return true;
    }
  }
  return false;
}

export class SafeReadOnlySQLTrack implements StructuredSQLTrackProtocol {
  private readonly allowedTables: Set<string>;
  private readonly maxLimit: number;
  private readonly conn: DatabaseSync;
  private activeTenantId = "";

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
    this.conn.exec("PRAGMA busy_timeout = 5000;");
    this.conn.function("meow_active_tenant_id", { deterministic: false }, () => this.activeTenantId);
    this.initAndSeed(options.seedRows ?? []);
    // Lock SQLite connection to read-only mode AFTER seeding!
    this.conn.exec("PRAGMA query_only = ON;");
  }

  private initAndSeed(rows: Iterable<Record<string, unknown>>): void {
    this.conn.exec(`
      CREATE TABLE _raw_sku_catalog (
          tenant_id      TEXT NOT NULL,
          sku            TEXT NOT NULL,
          name           TEXT NOT NULL,
          category       TEXT NOT NULL,
          list_price_cny REAL NOT NULL,
          stock_qty      INTEGER NOT NULL,
          warranty_years INTEGER NOT NULL,
          PRIMARY KEY (tenant_id, sku)
      );
      CREATE VIEW sku_catalog AS
      SELECT tenant_id, sku, name, category, list_price_cny, stock_qty, warranty_years
      FROM _raw_sku_catalog
      WHERE tenant_id = meow_active_tenant_id();
    `);
    const insert = this.conn.prepare(`
      INSERT INTO _raw_sku_catalog (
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

  private static readonly RESERVED_SQL_IDENTIFIERS: ReadonlySet<string> = new Set([
    "select", "from", "where", "join", "inner", "left", "right", "outer", "cross", "on",
    "group", "order", "by", "having", "limit", "offset", "union", "intersect", "except",
    "insert", "update", "delete", "drop", "alter", "create", "table", "view", "index",
    "trigger", "pragma", "begin", "commit", "rollback", "transaction", "values", "into",
    "set", "as", "and", "or", "not", "null", "true", "false", "is", "in", "like", "case",
    "when", "then", "else", "end", "distinct", "all", "exists", "between", "default",
    "primary", "foreign", "key", "references", "unique", "check", "constraint", "with",
  ]);

  public registerReadonlyTable(
    tableName: string,
    columns: Readonly<Record<string, string>>,
    rows: ReadonlyArray<Record<string, unknown>>,
    options: { tenantId?: string | null } = {},
  ): void {
    const cleanName = tableName.trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]{0,62}$/.test(cleanName)) {
      throw new SQLGuardViolationError(`Invalid read-only table name: ${JSON.stringify(tableName)}`);
    }
    if (cleanName === "sku_catalog") {
      throw new SQLGuardViolationError(
        "Built-in shared table 'sku_catalog' cannot be dropped or overwritten via registerReadonlyTable.",
      );
    }
    if (SafeReadOnlySQLTrack.RESERVED_SQL_IDENTIFIERS.has(cleanName)) {
      throw new SQLGuardViolationError(
        `SQL reserved keyword cannot be used as table name: ${JSON.stringify(tableName)}`,
      );
    }
    const rawName = `_raw_${cleanName}`;
    const colEntries = Object.entries(columns);
    if (colEntries.length === 0) {
      throw new SQLGuardViolationError("At least one column must be specified.");
    }
    const colNames: string[] = [];
    const colDefs: string[] = [];
    for (const [rawCol, rawType] of colEntries) {
      const col = rawCol.trim().toLowerCase();
      if (!/^[a-z][a-z0-9_]{0,62}$/.test(col)) {
        throw new SQLGuardViolationError(`Invalid column identifier: ${JSON.stringify(rawCol)}`);
      }
      if (SafeReadOnlySQLTrack.RESERVED_SQL_IDENTIFIERS.has(col)) {
        throw new SQLGuardViolationError(
          `SQL reserved keyword cannot be used as column identifier: ${JSON.stringify(rawCol)}`,
        );
      }
      const sqlType = rawType.trim().toUpperCase();
      if (!["TEXT", "INTEGER", "REAL", "NUMERIC", "BLOB"].includes(sqlType)) {
        throw new SQLGuardViolationError(`Unsupported SQL column type: ${JSON.stringify(rawType)}`);
      }
      colNames.push(col);
      colDefs.push(`${col} ${sqlType}`);
    }
    if (!colNames.includes("tenant_id")) {
      colNames.unshift("tenant_id");
      colDefs.unshift("tenant_id TEXT NOT NULL");
    }

    const enforcedTenant = options.tenantId?.trim() || null;

    this.conn.exec("PRAGMA query_only = OFF;");
    try {
      this.conn.exec("BEGIN IMMEDIATE;");
      try {
        const existingCols = this.conn
          .prepare(`PRAGMA table_info(${rawName})`)
          .all() as Array<{ name?: string }>;
        if (existingCols.length === 0) {
          this.conn.exec(`CREATE TABLE ${rawName} (${colDefs.join(", ")});`);
          this.conn.exec(
            `CREATE VIEW IF NOT EXISTS ${cleanName} AS SELECT ${colNames.join(", ")} FROM ${rawName} WHERE tenant_id = meow_active_tenant_id();`,
          );
        } else {
          const existingSet = new Set(
            existingCols.map((c) => String(c.name ?? "").toLowerCase()).filter(Boolean),
          );
          for (const col of colNames) {
            if (!existingSet.has(col)) {
              throw new SQLGuardViolationError(
                `Incompatible schema for existing table '${cleanName}': missing column '${col}'.`,
              );
            }
          }
          // Replace ONLY the target tenant's rows (never DROP across tenants!)
          const tenantsToReplace = new Set<string>();
          if (enforcedTenant) {
            tenantsToReplace.add(enforcedTenant);
          } else {
            for (const row of rows) {
              const tid = String(row["tenant_id"] ?? "").trim();
              if (tid) tenantsToReplace.add(tid);
            }
          }
          const delStmt = this.conn.prepare(`DELETE FROM ${rawName} WHERE tenant_id = ?`);
          for (const tid of tenantsToReplace) {
            delStmt.run(tid);
          }
        }

        const placeholders = colNames.map(() => "?").join(", ");
        const insert = this.conn.prepare(
          `INSERT INTO ${rawName} (${colNames.join(", ")}) VALUES (${placeholders})`,
        );
        for (const row of rows) {
          const vals: SQLInputValue[] = colNames.map((c) => {
            if (c === "tenant_id" && enforcedTenant) {
              return enforcedTenant;
            }
            const v = row[c];
            if (v === undefined || v === null) return null;
            if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") return v;
            if (typeof v === "boolean") return v ? 1 : 0;
            if (v instanceof Uint8Array) return v;
            return String(v);
          });
          insert.run(...vals);
        }
        this.conn.exec("COMMIT;");
        this.allowedTables.add(cleanName);
      } catch (err) {
        try {
          this.conn.exec("ROLLBACK;");
        } catch {
          // ignore rollback error
        }
        throw err;
      }
    } finally {
      this.conn.exec("PRAGMA query_only = ON;");
    }
  }

  public [Symbol.dispose](): void {
    this.close();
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

    const unquoted = stripSingleQuotedLiterals(strippedTrailing);

    // Check 2: Strictly a single flat SELECT statement (block WITH CTEs, UNION/INTERSECT/EXCEPT, and subqueries)
    if (!/^SELECT\s+/i.test(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 2 failed: only single flat SELECT statements are permitted.",
      );
    }
    const compoundMatch = FORBIDDEN_COMPOUND_RE.exec(unquoted);
    if (compoundMatch) {
      throw new SQLGuardViolationError(
        `Check 2 failed: compound/CTE clause ${JSON.stringify(compoundMatch[0])} is forbidden.`,
      );
    }
    const selectMatches = [...unquoted.matchAll(SELECT_KEYWORD_RE)];
    if (selectMatches.length !== 1) {
      throw new SQLGuardViolationError(
        "Check 2 failed: subqueries / nested SELECT statements are forbidden.",
      );
    }

    // Check 3: No DDL/DML/admin keywords
    const kw = FORBIDDEN_KEYWORDS_RE.exec(unquoted);
    if (kw) {
      throw new SQLGuardViolationError(
        `Check 3 failed: forbidden keyword ${JSON.stringify(kw[0])}.`,
      );
    }

    // Check 4: No dangerous functions, system catalogs, or internal backing tables
    const fn = FORBIDDEN_FUNCTIONS_RE.exec(unquoted);
    if (fn) {
      throw new SQLGuardViolationError(
        `Check 4 failed: forbidden function/catalog ${JSON.stringify(fn[0])}.`,
      );
    }

    // Check 5: Table whitelist + forbid quoted identifiers, parenthesized table refs, table functions & comma joins
    if (QUOTED_IDENT_CHAR_RE.test(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 5 failed: quoted table/column identifiers are forbidden in read-only SQL track.",
      );
    }
    if (PAREN_TABLE_REF_RE.test(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 5 failed: parenthesized table references (FROM (/JOIN () are forbidden.",
      );
    }
    if (TABLE_FUNC_REF_RE.test(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 5 failed: table-valued functions in FROM/JOIN are forbidden.",
      );
    }
    for (const fromMatch of unquoted.matchAll(FROM_CLAUSE_RE)) {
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
    for (const m of unquoted.matchAll(TABLE_REF_TOKEN_RE)) {
      const rawToken = (m[1] ?? "").trim();
      if (!/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(rawToken)) {
        throw new SQLGuardViolationError(
          `Check 5 failed: invalid table reference ${JSON.stringify(rawToken)}.`,
        );
      }
      referenced.push(rawToken.toLowerCase());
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

    // Check 6: Forbid SELECT * / SELECT ALL * / SELECT ..., * / SELECT t.*
    if (hasWildcardProjection(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 6 failed: wildcard SELECT * projections are forbidden; name explicit columns.",
      );
    }

    // Check 7: Enforce exactly one outer trailing LIMIT <= maxLimit across ALL LIMIT clauses
    if (LIMIT_COMMA_RE.test(unquoted)) {
      throw new SQLGuardViolationError(
        "Check 7 failed: comma-separated LIMIT syntax is forbidden; use LIMIT <n> [OFFSET <m>].",
      );
    }
    const allLimitMatches = [...unquoted.matchAll(LIMIT_KEYWORD_RE)];
    if (allLimitMatches.length === 0) {
      throw new SQLGuardViolationError(
        `Check 7 failed: explicit outer LIMIT (<= ${this.maxLimit}) is required.`,
      );
    }
    if (allLimitMatches.length > 1) {
      throw new SQLGuardViolationError(
        "Check 7 failed: multiple LIMIT clauses are forbidden.",
      );
    }
    const outerLimMatch = OUTER_LIMIT_RE.exec(unquoted);
    if (!outerLimMatch) {
      throw new SQLGuardViolationError(
        `Check 7 failed: outer trailing integer LIMIT (1..${this.maxLimit}) is required.`,
      );
    }
    const limVal = Number(outerLimMatch[1]);
    if (!Number.isSafeInteger(limVal) || limVal <= 0 || limVal > this.maxLimit) {
      throw new SQLGuardViolationError(
        `Check 7 failed: LIMIT ${limVal} exceeds allowed range 1..${this.maxLimit}.`,
      );
    }

    // Check 8: Reject attempts to reference internal tenant parameter directly
    if (unquoted.includes("_ctx_tenant_id") || strippedTrailing.includes("_ctx_tenant_id")) {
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

    // Check 8 runtime enforcement (dual layer: tenant-scoped SQLite VIEW + string-literal-safe subquery rewrite)
    const scopedSql = rewriteTableRefsOutsideStringLiterals(normalizedSql, this.allowedTables);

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

    this.activeTenantId = ctx.tenant_id;
    try {
      const stmt = this.conn.prepare(scopedSql);
      stmt.setAllowUnknownNamedParameters(true);
      const rows = stmt.all(bindParams) as Array<Record<string, unknown>>;
      return rows.map((r) => ({ ...r }));
    } finally {
      this.activeTenantId = "";
    }
  }
}
