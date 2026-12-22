/**
 * Wave 4 (P2) + Wave A (A-03): Contract tests for MeowWiki PostgresWikiStore DDL, NOT NULL columns & CJK FTS.
 */

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { createWikiFrontmatter, createWikiPageRecord } from "../../src/wiki/models.js";
import {
  PostgresWikiStore,
  loadPgWikiSchemaSql,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/wiki/postgres-store.js";

describe("PostgresWikiStore DDL, NOT NULL columns & CJK FTS", () => {
  it("enforces FORCE RLS, WITH CHECK and CJK FTS in canonical pg_schema.sql and fails closed when not opened", async () => {
    const schemaSql = await loadPgWikiSchemaSql();
    expect(schemaSql).toContain("ENABLE ROW LEVEL SECURITY");
    expect(schemaSql).toContain("FORCE ROW LEVEL SECURITY");
    expect(schemaSql).toContain("WITH CHECK");
    expect(schemaSql).toContain("app.tenant_id");
    expect(schemaSql).toContain("app.acl_roles");
    expect(schemaSql).toContain("search_tokens");
    expect(schemaSql).toContain("fts_tsv");

    const store = new PostgresWikiStore("postgresql://user:pass@localhost:5432/meowwiki");
    expect(() => store.requirePool()).toThrow(/not opened/);
  });

  it("populates all NOT NULL columns including CJK search_tokens and prefilters search queries", async () => {
    const executed: Array<[string, readonly unknown[] | undefined]> = [];

    const fakeClient: PgClientLike = {
      async query(sql: string, params?: readonly unknown[]) {
        executed.push([sql.trim(), params]);
        if (sql.includes("FROM wiki_pages")) {
          return {
            rows: [
              {
                slug: "entities/expense-policy",
                title: "报销制度",
                page_type: "entity",
                summary: "差旅报销标准",
                body: "差旅住宿标准上限",
                version: 1,
                status: "active",
                score: 0.92,
              },
            ],
          };
        }
        return { rows: [] };
      },
      release() {},
    };

    const fakePool: PgPoolLike = {
      async connect() {
        return fakeClient;
      },
      async end() {},
    };

    const store = new PostgresWikiStore("postgresql://fake", { pool: fakePool });
    await store.ensureSchema();

    const page = createWikiPageRecord({
      frontmatter: createWikiFrontmatter({
        slug: "entities/expense-policy",
        title: "报销制度",
        type: "entity",
        summary: "差旅报销标准",
        tenant_id: "tenant_a",
        acl_roles: ["public"],
      }),
      body: "员工差旅报销需在 15 天内提交发票。",
    });
    await store.upsertPage(page);

    const insertEntry = executed.find(([s]) => s.includes("INSERT INTO wiki_pages"));
    expect(insertEntry).toBeDefined();
    const [insertSql, insertParams] = insertEntry!;
    expect(insertSql).toContain("page_id");
    expect(insertSql).toContain("markdown");
    expect(insertSql).toContain("source_sha256");
    expect(insertSql).toContain("search_tokens");
    expect(insertParams).toBeDefined();
    expect(String(insertParams![19])).toContain("报销");
    expect(String(insertParams![19])).toContain("发票");

    const ctx = new RequestContext({
      tenant_id: "tenant_a",
      user_id: "u1",
      acl_roles: ["public"],
    });
    const hits = await store.searchPagesPrefiltered(ctx, "差旅报销发票");
    expect(hits).toHaveLength(1);
    const searchEntry = executed.find(
      ([s]) => s.includes("FROM wiki_pages") && s.includes("ts_rank_cd"),
    );
    expect(searchEntry).toBeDefined();
    expect(searchEntry![0]).toContain("plainto_tsquery('simple'");
    expect(String(searchEntry![1]![0])).toContain("差旅");
    expect(String(searchEntry![1]![0])).toContain("报销");

    await store.close();
  });
});
