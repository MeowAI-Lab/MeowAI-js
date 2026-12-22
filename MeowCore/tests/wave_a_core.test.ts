/**
 * Wave A unit tests for MeowCore: A-01 secrets, A-03 CJK search, A-04 guard, A-05 adapters/tools, A-06 store.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  SqliteTombstoneRecordStore,
  ToolArgumentValidator,
  assertSingleWorkerForSqlite,
  buildCjkSearchTokens,
  buildFts5MatchExpr,
  containsPlaintextCredential,
  estimateCjkAwareTokens,
  formatAssistantMessageWithReasoning,
  hasUnterminatedJsonString,
  normalizeFinishReason,
  repairToolJsonBounded,
  validateProductionSecret,
  type HttpTransportRequest,
} from "../src/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe("Wave A MeowCore invariants", () => {
  it("A-01 rejects .env.example defaults and low-entropy secrets in production", () => {
    const standaloneFallbackEnv = [
      "MEOW_HMAC_SECRET=replace-with-32-byte-random-hmac-secret-in-prod!!",
      "MEOWCONSOLE_SESSION_SECRET=replace-with-32-byte-random-session-secret-in-prod!!",
      "MEOWHUB_VAULT_MASTER_KEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ].join("\n");
    const envExample = path.resolve(__dirname, "..", "..", ".env.example");
    const envTemplateText = fs.existsSync(envExample)
      ? fs.readFileSync(envExample, "utf8")
      : standaloneFallbackEnv;
    const secretKeys = new Set([
      "MEOW_HMAC_SECRET",
      "MEOW_SESSION_SECRET",
      "MEOWCONSOLE_SESSION_SECRET",
      "MEOW_VAULT_MASTER_KEY_HEX",
      "MEOWHUB_VAULT_MASTER_KEY_HEX",
    ]);
    let found = 0;
    for (const line of envTemplateText.split(/\r?\n/)) {
      if (!line.includes("=") || line.trimStart().startsWith("#")) continue;
      const idx = line.indexOf("=");
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (secretKeys.has(k)) {
        found += 1;
        expect(() =>
          validateProductionSecret(v, { fieldName: k, environment: "production" }),
        ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      }
    }
    expect(found).toBeGreaterThanOrEqual(3);

    for (const weak of [
      "a".repeat(40),
      "abcd1234".repeat(5),
      "your-secret-value-9f8a7b6c5d4e3f2a1b0c9d8e",
      "prod-key-<insert-random-value-here>-123456",
    ]) {
      expect(() =>
        validateProductionSecret(weak, { fieldName: "hmac_secret", environment: "production" }),
      ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
    }

    expect(() =>
      validateProductionSecret("k9X!mP2$vL8#qR4@wT7^nB3&cZ6*fH1%yJ5", {
        fieldName: "hmac_secret",
        environment: "production",
      }),
    ).not.toThrow();
  });

  it("A-03 generates CJK search tokens, FTS5 MATCH expr, and CJK token estimates", () => {
    const toks = buildCjkSearchTokens("发票报销与差旅标准 ERR-SYS-402");
    expect(toks).toContain("发票");
    expect(toks).toContain("报销");
    expect(toks).toContain("差旅");
    expect(toks).toContain("err_sys_402");

    const expr = buildFts5MatchExpr("发票 报销 ERR-SYS-402");
    expect(expr).toContain('"发票"');
    expect(expr).toContain('"err_sys_402"');
    expect(estimateCjkAwareTokens("发票报销标准")).toBe(6);
    expect(estimateCjkAwareTokens("hello world test")).toBe(4);
  });

  it("A-04 rejects multi-worker SQLite fail-closed", () => {
    expect(() =>
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: "/tmp/app.db",
        env: { WEB_CONCURRENCY: "4" },
      }),
    ).toThrow(/FAIL_CLOSED_SQLITE_MULTI_WORKER/);

    expect(() =>
      assertSingleWorkerForSqlite({
        databaseUrl: "postgresql://pg/db",
        sqlitePath: "/tmp/app.db",
        env: { WEB_CONCURRENCY: "4" },
      }),
    ).not.toThrow();

    expect(() =>
      assertSingleWorkerForSqlite({
        databaseUrl: null,
        sqlitePath: "/tmp/app.db",
        workers: 1,
        env: { WEB_CONCURRENCY: "4" },
      }),
    ).not.toThrow();
  });

  it("A-05 preserves reasoning passback, stop reasons, bounded repair, and strict tool schema validation", async () => {
    const seenPayloads: Array<Record<string, unknown>> = [];
    const handler = (req: HttpTransportRequest): Response => {
      const body = JSON.parse(req.body) as Record<string, unknown>;
      seenPayloads.push(body);
      if (seenPayloads.length === 1) {
        return Response.json({
          model: "deepseek-reasoner",
          choices: [
            {
              finish_reason: "tool_calls",
              message: {
                role: "assistant",
                content: "",
                reasoning_content: "Step 1: check config.",
                thought_signature: "sig_xyz_123",
                tool_calls: [
                  {
                    id: "tc_1",
                    type: "function",
                    function: {
                      name: "read_file",
                      arguments: '{"path": "a.py",}',
                    },
                  },
                  {
                    id: "tc_2",
                    type: "function",
                    function: {
                      name: "write_file",
                      arguments: '{"content": "unterminated string...',
                    },
                  },
                ],
              },
            },
          ],
          usage: { prompt_tokens: 20, completion_tokens: 10 },
        });
      }
      return Response.json({
        model: "deepseek-reasoner",
        choices: [
          {
            finish_reason: "content_filter",
            message: { role: "assistant", content: "", refusal: "Policy blocked" },
          },
        ],
        usage: { prompt_tokens: 30, completion_tokens: 5 },
      });
    };

    const adapter = new OpenAICompatibleChatAdapter(
      new OpenAICompatibleConfig({
        baseUrl: "https://api.test/v1",
        apiKey: "k",
        model: "deepseek-reasoner",
      }),
      { transport: handler },
    );
    const r1 = await adapter.complete([{ role: "user", content: "check" }]);
    expect(r1.stop_reason).toBe("tool_calls");
    expect(r1.reasoning_blocks).toHaveLength(1);
    expect(r1.reasoning_blocks[0]!.text).toBe("Step 1: check config.");
    expect(r1.reasoning_blocks[0]!.signature).toBe("sig_xyz_123");
    expect(r1.tool_calls[0]!.arguments).toEqual({ path: "a.py" });
    expect(r1.tool_calls[0]!.repaired_json).toBe(true);
    expect(r1.tool_calls[1]!.malformed_json).toBe(true);
    expect(r1.tool_calls[1]!.arguments).toEqual({});

    const sameMsg = formatAssistantMessageWithReasoning(r1, { targetProvider: "openai_compat" });
    expect(sameMsg["reasoning_content"]).toBe("Step 1: check config.");
    expect(sameMsg["thought_signature"]).toBe("sig_xyz_123");
    const foreignMsg = formatAssistantMessageWithReasoning(r1, { targetProvider: "anthropic" });
    expect("reasoning_content" in foreignMsg).toBe(false);

    const r2 = await adapter.complete([{ role: "user", content: "check" }, sameMsg]);
    expect(r2.stop_reason).toBe("refusal");
    expect(r2.refusal).toBe("Policy blocked");
    expect(normalizeFinishReason("length")).toBe("max_tokens");
    expect(normalizeFinishReason("content_filter")).toBe("content_filter");

    expect(hasUnterminatedJsonString('{"a": "cut off')).toBe(true);
    expect(repairToolJsonBounded('{"a": "cut off')[0]).toBeNull();

    const schema = {
      type: "object",
      properties: { count: { type: "integer", minimum: 1 }, path: { type: "string" } },
      required: ["count", "path"],
      additionalProperties: false,
    };
    expect(ToolArgumentValidator.validate(schema, { count: true, path: "a.py" }).ok).toBe(false);
    expect(ToolArgumentValidator.validate(schema, { count: 1 }).ok).toBe(false);
    expect(
      ToolArgumentValidator.validate(schema, { count: 1, path: "a.py", extra: 1 }).ok,
    ).toBe(false);
    expect(
      ToolArgumentValidator.validate(schema, { _raw: '{"count": "unclosed' }).ok,
    ).toBe(false);
    const okRes = ToolArgumentValidator.validate(schema, { count: 3, path: "a.py" });
    expect(okRes.ok).toBe(true);
    expect(okRes.arguments).toEqual({ count: 3, path: "a.py" });
  });

  it("A-06 persists tombstones and dedup markers across SQLite WAL restarts", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowcore-tomb-"));
    const dbFile = path.join(tmpDir, "tombstones.db");
    try {
      expect(containsPlaintextCredential("token sk-1234567890abcdef123456")).toBe(true);
      expect(containsPlaintextCredential("user prefers concise Chinese replies")).toBe(false);

      const s1 = new SqliteTombstoneRecordStore(dbFile);
      try {
        s1.putRecord({
          record_id: "m1",
          tenant_id: "t1",
          owner_id: "u1",
          kind: "semantic",
          content: "prefer json",
          content_hash: "h1",
          valid_at_iso: "2026-12-21T00:00:00+00:00",
          invalid_at_iso: null,
          observed_at_iso: "2026-12-21T00:00:00+00:00",
          human_locked: true,
          confidence: 0.95,
          epoch_id: 1,
          metadata: {},
        });
        expect(s1.markDedupOnce({ namespace: "post_tool", markerId: "call_1" })).toBe(true);
        expect(s1.markDedupOnce({ namespace: "post_tool", markerId: "call_1" })).toBe(false);
        expect(
          s1.deleteAndTombstone({ tenantId: "t1", ownerId: "u1", recordId: "m1" }),
        ).toBe(true);
      } finally {
        s1.close();
      }

      const s2 = new SqliteTombstoneRecordStore(dbFile);
      try {
        expect(s2.getRecord("m1")).toBeNull();
        expect(s2.isTombstoned({ tenantId: "t1", ownerId: "u1", contentHash: "h1" })).toBe(true);
        expect(s2.hasDedupMarker({ namespace: "post_tool", markerId: "call_1" })).toBe(true);
      } finally {
        s2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
