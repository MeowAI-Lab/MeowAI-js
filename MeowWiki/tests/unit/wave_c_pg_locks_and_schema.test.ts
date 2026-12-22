/**
 * Wave C (C-03 & C-05) Tests: Wiki Postgres `pg_advisory_xact_lock`, Optimistic Lock & Schema Version Check.
 */

import { SchemaVersionMismatchError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { OptimisticLockConflictError } from "../../src/domain/errors.js";
import { createWikiFrontmatter, createWikiPageRecord } from "../../src/wiki/models.js";
import {
  PostgresWikiStore,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/wiki/postgres-store.js";

function makeFakePool(selectRows: Array<Record<string, unknown>>) {
  const executed: Array<[string, readonly unknown[] | undefined]> = [];
  const queue = [...selectRows];

  const client: PgClientLike = {
    async query(sql: string, params?: readonly unknown[]) {
      executed.push([sql.trim(), params]);
      if (
        sql.includes("FROM wiki_pages WHERE tenant_id = $1 AND slug = $2 FOR UPDATE") ||
        sql.includes("SELECT version, description, applied_at FROM meow_schema_versions")
      ) {
        const next = queue.shift();
        return { rows: next ? [next] : [] };
      }
      return { rows: [] };
    },
    release() {},
  };

  const pool: PgPoolLike = {
    async connect() {
      return client;
    },
  };

  return { pool, executed };
}

function samplePage(version = 2) {
  const fm = createWikiFrontmatter({
    id: "pg_arch_1",
    slug: "architecture/overview",
    title: "System Architecture Overview",
    type: "concept",
    summary: "Canonical architecture invariants.",
    tenant_id: "tenant_a",
    version,
  });
  return createWikiPageRecord({
    frontmatter: fm,
    body: "Core service boundaries and storage isolation details.",
    markdown:
      "# System Architecture Overview\n\nCore service boundaries and storage isolation details.",
    source_sha256: "abc123def456",
    line_count: 3,
  });
}

describe("Wave C Postgres advisory lock, optimistic lock & schema version", () => {
  it("acquires pg_advisory_xact_lock before FOR UPDATE and fails closed on stale expectedVersion", async () => {
    const okHarness = makeFakePool([{ version: 1 }]);
    const storeOk = new PostgresWikiStore("postgresql://fake", { pool: okHarness.pool });
    await storeOk.upsertPage(samplePage(2), { expectedVersion: 1 });

    const sqls = okHarness.executed
      .map(([sql]) => sql)
      .filter((s) => s !== "BEGIN" && s !== "COMMIT");
    expect(sqls[0]).toContain("set_config('app.tenant_id'");
    expect(sqls[1]).toContain("set_config('app.acl_roles'");
    expect(sqls[2]).toContain("pg_advisory_xact_lock");
    expect(sqls[3]).toContain("FOR UPDATE");
    expect(sqls[4]).toContain("set_config('app.tenant_id'");
    expect(sqls[5]).toContain("set_config('app.acl_roles'");
    expect(sqls[6]).toContain("INSERT INTO wiki_pages");

    const conflictHarness = makeFakePool([{ version: 3 }]);
    const storeConflict = new PostgresWikiStore("postgresql://fake", {
      pool: conflictHarness.pool,
    });
    await expect(
      storeConflict.upsertPage(samplePage(2), { expectedVersion: 1 }),
    ).rejects.toThrow(OptimisticLockConflictError);

    const conflictSqls = conflictHarness.executed
      .map(([sql]) => sql)
      .filter((s) => s !== "BEGIN" && s !== "ROLLBACK");
    expect(conflictSqls[0]).toContain("set_config('app.tenant_id'");
    expect(conflictSqls[2]).toContain("pg_advisory_xact_lock");
    expect(conflictSqls.some((s) => s.includes("INSERT INTO wiki_pages"))).toBe(false);
  });

  it("initializes meow_schema_versions and fails closed against newer DB schema", async () => {
    const initHarness = makeFakePool([]);
    const storeInit = new PostgresWikiStore("postgresql://fake", { pool: initHarness.pool });
    await storeInit.ensureSchema();
    expect(initHarness.executed.some(([sql]) => sql.includes("meow_schema_versions"))).toBe(true);

    const futureHarness = makeFakePool([
      { version: 9, description: "future_schema", applied_at: "2028-01-01T00:00:00Z" },
    ]);
    const storeFuture = new PostgresWikiStore("postgresql://fake", { pool: futureHarness.pool });
    await expect(storeFuture.ensureSchema()).rejects.toThrow(SchemaVersionMismatchError);
  });
});
