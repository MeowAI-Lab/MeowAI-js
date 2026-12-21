/**
 * Wave C-05: Lightweight `meow_schema_versions` Table & Startup Version Verification (SQLite & PG).
 *
 * Guards against silent schema drift or downgrade corruption when an older service binary starts
 * against a newer database (fail-closed `SchemaVersionMismatchError`).
 */

import type { DatabaseSync } from "node:sqlite";

import { utcNowIso } from "./crypto.js";

export const SQLITE_SCHEMA_VERSION_DDL = `
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT PRIMARY KEY,
    version     INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    applied_at  TEXT NOT NULL
);
`;

export const POSTGRES_SCHEMA_VERSION_DDL = `
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT PRIMARY KEY,
    version     INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
`;

export class SchemaVersionMismatchError extends Error {
  public readonly component: string;
  public readonly expected_version: number;
  public readonly actual_version: number;

  public constructor(params: {
    component: string;
    expectedVersion: number;
    actualVersion: number;
    message?: string;
  }) {
    super(
      params.message ??
        `SCHEMA_VERSION_MISMATCH:${params.component}: ` +
          `database is at v${params.actualVersion}, runtime expects v${params.expectedVersion}`,
    );
    this.name = "SchemaVersionMismatchError";
    this.component = params.component;
    this.expected_version = params.expectedVersion;
    this.actual_version = params.actualVersion;
  }
}

export interface SchemaVersionInfo {
  readonly component: string;
  readonly version: number;
  readonly description: string;
  readonly applied_at: string;
}

export interface PgAsyncCursorLike {
  execute?(sql: string, params?: readonly unknown[]): Promise<unknown>;
  fetchone?(): Promise<readonly unknown[] | Record<string, unknown> | null | undefined>;
  query?(
    sql: string,
    params?: readonly unknown[],
  ): Promise<{ rows: Array<Record<string, unknown>> }>;
}

export function ensureSqliteSchemaVersion(
  db: DatabaseSync,
  options: {
    component: string;
    expectedVersion: number;
    description?: string;
    allowUpgrade?: boolean;
  },
): SchemaVersionInfo {
  const { component, expectedVersion, description = "", allowUpgrade = true } = options;
  db.exec(SQLITE_SCHEMA_VERSION_DDL);
  const row = db
    .prepare("SELECT version, description, applied_at FROM meow_schema_versions WHERE component = ?")
    .get(component) as
    | { version: number | bigint; description: string | null; applied_at: string | null }
    | undefined;
  const nowIso = utcNowIso();

  if (!row) {
    db.prepare(
      `
      INSERT INTO meow_schema_versions (component, version, description, applied_at)
      VALUES (?, ?, ?, ?)
      `,
    ).run(component, Math.trunc(expectedVersion), description, nowIso);
    return {
      component,
      version: Math.trunc(expectedVersion),
      description,
      applied_at: nowIso,
    };
  }

  const actualVersion = Number(row.version);
  const actualDesc = String(row.description ?? "");
  const actualAt = String(row.applied_at ?? nowIso);

  if (actualVersion > expectedVersion) {
    throw new SchemaVersionMismatchError({
      component,
      expectedVersion,
      actualVersion,
      message:
        `SCHEMA_DOWNGRADE_FORBIDDEN:${component}: database schema v${actualVersion} ` +
        `is newer than runtime v${expectedVersion}; upgrade binary before starting.`,
    });
  }
  if (actualVersion < expectedVersion) {
    if (!allowUpgrade) {
      throw new SchemaVersionMismatchError({
        component,
        expectedVersion,
        actualVersion,
      });
    }
    db.prepare(
      `
      UPDATE meow_schema_versions
         SET version = ?, description = ?, applied_at = ?
       WHERE component = ?
      `,
    ).run(Math.trunc(expectedVersion), description || actualDesc, nowIso, component);
    return {
      component,
      version: Math.trunc(expectedVersion),
      description: description || actualDesc,
      applied_at: nowIso,
    };
  }

  return {
    component,
    version: actualVersion,
    description: actualDesc,
    applied_at: actualAt,
  };
}

export async function ensurePostgresSchemaVersion(
  cur: PgAsyncCursorLike,
  options: {
    component: string;
    expectedVersion: number;
    description?: string;
    allowUpgrade?: boolean;
  },
): Promise<SchemaVersionInfo> {
  const { component, expectedVersion, description = "", allowUpgrade = true } = options;
  const nowIso = utcNowIso();

  const runExec = async (sql: string, params?: readonly unknown[]): Promise<Array<Record<string, unknown>> | null> => {
    if (typeof cur.query === "function") {
      const res = await cur.query(sql, params ? [...params] : undefined);
      return res.rows;
    }
    if (typeof cur.execute === "function") {
      await cur.execute(sql, params);
      return null;
    }
    throw new TypeError("PostgreSQL client/cursor must provide `query` or `execute`.");
  };

  await runExec(POSTGRES_SCHEMA_VERSION_DDL);
  const selectRows = await runExec(
    "SELECT version, description, applied_at FROM meow_schema_versions WHERE component = $1",
    [component],
  );

  let rawRow: readonly unknown[] | Record<string, unknown> | null | undefined;
  if (selectRows !== null) {
    rawRow = selectRows[0] ?? null;
  } else if (typeof cur.fetchone === "function") {
    rawRow = await cur.fetchone();
  } else {
    rawRow = null;
  }

  if (rawRow == null) {
    await runExec(
      `
      INSERT INTO meow_schema_versions (component, version, description, applied_at)
      VALUES ($1, $2, $3, NOW())
      ON CONFLICT (component) DO NOTHING
      `,
      [component, Math.trunc(expectedVersion), description],
    );
    return {
      component,
      version: Math.trunc(expectedVersion),
      description,
      applied_at: nowIso,
    };
  }

  let actualVersion: number;
  let actualDesc: string;
  let actualAt: string;

  if (Array.isArray(rawRow)) {
    actualVersion = Number(rawRow[0]);
    actualDesc = String(rawRow[1] ?? "");
    actualAt = String(rawRow[2] ?? nowIso);
  } else {
    const obj = rawRow as Record<string, unknown>;
    actualVersion = Number(obj["version"]);
    actualDesc = String(obj["description"] ?? "");
    actualAt = String(obj["applied_at"] ?? nowIso);
  }

  if (actualVersion > expectedVersion) {
    throw new SchemaVersionMismatchError({
      component,
      expectedVersion,
      actualVersion,
      message:
        `SCHEMA_DOWNGRADE_FORBIDDEN:${component}: database schema v${actualVersion} ` +
        `is newer than runtime v${expectedVersion}; upgrade binary before starting.`,
    });
  }
  if (actualVersion < expectedVersion) {
    if (!allowUpgrade) {
      throw new SchemaVersionMismatchError({
        component,
        expectedVersion,
        actualVersion,
      });
    }
    await runExec(
      `
      UPDATE meow_schema_versions
         SET version = $1, description = $2, applied_at = NOW()
       WHERE component = $3
      `,
      [Math.trunc(expectedVersion), description || actualDesc, component],
    );
    return {
      component,
      version: Math.trunc(expectedVersion),
      description: description || actualDesc,
      applied_at: nowIso,
    };
  }

  return {
    component,
    version: actualVersion,
    description: actualDesc,
    applied_at: actualAt,
  };
}
