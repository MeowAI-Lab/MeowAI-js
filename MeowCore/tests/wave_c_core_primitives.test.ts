/**
 * Wave C (C-01 & C-05) Core Tests: Shared CJK Compaction Summary & Schema Version Guards.
 * 1:1 port of `MeowAI-python/MeowCore/tests/test_wave_c_core_primitives.py`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  SchemaVersionMismatchError,
  buildStructuredCompactionSummary,
  ensurePostgresSchemaVersion,
  ensureSqliteSchemaVersion,
  estimateMessagesTokensCjk,
  type PgAsyncCursorLike,
} from "../src/index.js";

describe("Wave C Core Primitives (C-01 & C-05)", () => {
  it("C-01 estimates CJK tokens accurately and renders 5-section structured compaction summary XML", () => {
    const cnMsgs = [
      { role: "user", content: "请严格审查订单 ord_98765 与工单 tkt_2026 的合规审批状态" },
    ];
    const enMsgs = [{ role: "user", content: "Review order ord_98765 and ticket tkt_2026." }];
    expect(estimateMessagesTokensCjk(cnMsgs)).toBeGreaterThanOrEqual(25);
    expect(estimateMessagesTokensCjk(enMsgs)).toBeGreaterThanOrEqual(10);

    const transcript = [
      { role: "system", content: "You are an enterprise governance assistant." },
      {
        role: "user",
        content: "审查文档 doc_policy_42 与引用 [chunk://3]，必须禁止自动跳过 L2 审批。",
      },
      {
        role: "developer",
        content: "MUST enforce dual-authority signature for apr_1001",
        pinned: true,
      },
      {
        role: "assistant",
        content: "已检查 src/meowflow/transports/triggers.ts 与代码 ERR-402，建议挂起等待签批。",
        tool_calls: [
          {
            call_id: "call_audit_1",
            name: "kb_search",
            arguments: { doc_id: "doc_policy_42" },
          },
        ],
      },
    ];
    const summary = buildStructuredCompactionSummary(transcript);
    const xml = summary.renderXml();

    for (const tag of [
      "<original_question>",
      "<goal>",
      "<hard_constraints>",
      "<decisions>",
      "<artifacts>",
      "<exact_ids>",
    ]) {
      expect(xml).toContain(tag);
    }

    expect(summary.exact_ids).toContain("doc_policy_42");
    expect(summary.exact_ids).toContain("chunk://3");
    expect(summary.exact_ids).toContain("apr_1001");
    expect(summary.exact_ids).toContain("ERR-402");
    expect(summary.artifacts).toContain("src/meowflow/transports/triggers.ts");
    expect(summary.hard_constraints.some((c) => c.includes("PINNED_SAFETY"))).toBe(true);
  });

  it("C-05 initializes SQLite schema version, upgrades forward, and fails closed on downgrade", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-schema-"));
    const dbFile = path.join(tmpDir, "versioned.db");
    const db = new DatabaseSync(dbFile);
    try {
      const info1 = ensureSqliteSchemaVersion(db, {
        component: "test_store",
        expectedVersion: 1,
        description: "Initial v1",
      });
      expect(info1.version).toBe(1);

      const info2 = ensureSqliteSchemaVersion(db, {
        component: "test_store",
        expectedVersion: 2,
        description: "Added search_tokens",
        allowUpgrade: true,
      });
      expect(info2.version).toBe(2);

      let caught: SchemaVersionMismatchError | null = null;
      try {
        ensureSqliteSchemaVersion(db, {
          component: "test_store",
          expectedVersion: 1,
        });
      } catch (err) {
        caught = err as SchemaVersionMismatchError;
      }
      expect(caught).toBeInstanceOf(SchemaVersionMismatchError);
      expect(caught!.actual_version).toBe(2);
      expect(caught!.expected_version).toBe(1);
      expect(caught!.message).toContain("SCHEMA_DOWNGRADE_FORBIDDEN");
    } finally {
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("C-05 verifies async Postgres schema version fail-closed", async () => {
    const executed: Array<[string, readonly unknown[] | undefined]> = [];
    const curEmpty: PgAsyncCursorLike = {
      async execute(sql, params) {
        executed.push([sql, params]);
      },
      async fetchone() {
        return null;
      },
    };
    const info = await ensurePostgresSchemaVersion(curEmpty, {
      component: "meowrag_postgres",
      expectedVersion: 2,
      description: "v2",
    });
    expect(info.version).toBe(2);
    expect(executed.some(([sql]) => sql.includes("INSERT INTO meow_schema_versions"))).toBe(true);

    const curNewer: PgAsyncCursorLike = {
      async execute() {
        // noop
      },
      async fetchone() {
        return [5, "future", "2027-01-01T00:00:00Z"];
      },
    };
    await expect(
      ensurePostgresSchemaVersion(curNewer, {
        component: "meowrag_postgres",
        expectedVersion: 2,
      }),
    ).rejects.toThrow(SchemaVersionMismatchError);
  });
});
