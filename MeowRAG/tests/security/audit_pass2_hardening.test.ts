/**
 * Second-Pass Audit Regression Suite for MeowRAG:
 * Real non-bypassing security, governance, model fidelity, PG16/SQLite RLS, SQL track, ReDoS & parser fixes.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { OpenAICompatibleConfig, type HttpTransportHandler } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { BudgetBlockedError, TenantAccessDeniedError } from "../../src/domain/errors.js";
import {
  createChunk,
  createDocument,
  createLLMRequest,
  createMessage,
  createToolDefinition,
  type Chunk,
} from "../../src/domain/models.js";
import type { VectorIndex } from "../../src/domain/protocols.js";
import { RunBudgetController } from "../../src/gateway/budget.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { OpenAICompatibleRAGModel } from "../../src/gateway/openai-compat.js";
import { DEFAULT_SYSTEM_PROMPT } from "../../src/harness/loop.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import { materializePinnedResponse } from "../../src/ingestion/parsers/external-parsers.js";
import {
  HybridDocumentParser,
  adaptPdfParseModule,
  loadOptionalPdfParse,
} from "../../src/ingestion/parsers/hybrid-parser.js";
import { stripDocumentMetadata } from "../../src/ingestion/security.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { RemoteWikiHotBrainClient } from "../../src/integrations/wiki-client.js";
import { UnsafeRegexError, validateSafeRegex } from "../../src/retrieval/explorer.js";
import { SafeReadOnlySQLTrack } from "../../src/retrieval/sql-track.js";
import { ApprovalManager, RAGPinnedKeyRegistry } from "../../src/security/approval.js";
import { RuntimeControlPlane } from "../../src/security/kill-switch.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";
import {
  PostgresKnowledgeStore,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/storage/postgres/store.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";
import { createApp } from "../../src/transports/app.js";
import {
  BearerAuthVerifier,
  issueDevJwt,
  resolveRuntimeEnvironment,
} from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function verifyHs256Jwt(authHeader: string, secret: string): Record<string, unknown> {
  expect(authHeader.startsWith("Bearer ")).toBe(true);
  const token = authHeader.slice(7).trim();
  const [h, p, s] = token.split(".");
  expect(h && p && s).toBeTruthy();
  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${h}.${p}`, "utf8")
    .digest("base64url");
  expect(s).toBe(expectedSig);
  return JSON.parse(Buffer.from(p!, "base64url").toString("utf8")) as Record<string, unknown>;
}

describe("MeowRAG Second-Pass Audit Hardening", () => {
  it("1. Enforces strict prod env precedence, /mcp rate-limit before 401, K8s probes, /readyz 503, DEGRADED_READ_ONLY guards & early X-Meow-Run-Id/run_started SSE", async () => {
    // Production ALWAYS wins over MEOW_ENV=dev / MEOWRAG_ENV=dev
    expect(
      resolveRuntimeEnvironment({
        NODE_ENV: "production",
        MEOW_ENV: "dev",
        MEOWRAG_ENV: "dev",
      }),
    ).toBe("production");
    expect(
      () =>
        new BearerAuthVerifier({
          env: { NODE_ENV: "production", MEOW_ENV: "dev" },
        }),
    ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);

    const doc = createDocument({
      doc_id: "doc_ops_1",
      tenant_id: "t_p2",
      title: "Ops Spec",
      category: "ops",
      content: "# Ops Spec\nOPS-100 runs at 48V nominal with 3 years warranty.\n",
      acl_roles: ["public"],
    });
    const container = await ServiceContainer.createLocalOffline({
      initialDocuments: [doc],
      storageMode: "memory",
    });
    const metricsToken = "R8q!vN3mK7pW2xL5zT9yB4cD1fG6hJ0s";
    const strongJwtSecret = "S7p!kM2qV9xN4wL8zB3yC6dF1gH5jT0r";
    const app = createApp(container, {
      authVerifier: new BearerAuthVerifier({
        secret: strongJwtSecret,
        environment: "production",
      }),
      rateLimitRpm: 2,
      environment: "production",
      metricsBearerToken: metricsToken,
    });

    const userTok = issueDevJwt({
      tenantId: "t_p2",
      userId: "alice",
      aclRoles: ["public", "engineer"],
      secret: strongJwtSecret,
    });
    const adminTok = issueDevJwt({
      tenantId: "t_p2",
      userId: "admin_1",
      aclRoles: ["public", "admin"],
      secret: strongJwtSecret,
    });

    try {
      // 1a. /metrics protected in production
      expect(
        (await app.inject({ method: "GET", url: "/metrics", headers: { host: "localhost" } }))
          .statusCode,
      ).toBe(401);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/metrics",
            headers: { host: "localhost", authorization: "Bearer wrong" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/metrics",
            headers: { host: "localhost", authorization: `Bearer ${metricsToken}` },
          })
        ).statusCode,
      ).toBe(200);

      // 1b. Unauthenticated `/mcp` floods hit 429 BEFORE 401 once RPM is exceeded!
      for (let i = 0; i < 2; i += 1) {
        const res = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { host: "localhost", "content-type": "application/json" },
          payload: "{bad-json",
        });
        expect(res.statusCode).toBe(401);
        expect(res.headers["www-authenticate"]).toBeDefined();
      }
      const mcpFlooded = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost", "content-type": "application/json" },
        payload: "{bad-json",
      });
      expect(mcpFlooded.statusCode).toBe(429);

      // 1c. K8s Pod-IP probes succeed on GET /healthz & GET /readyz, rejected on API routes
      expect(
        (await app.inject({ method: "GET", url: "/healthz", headers: { host: "10.244.4.9:8000" } }))
          .statusCode,
      ).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/readyz", headers: { host: "10.244.4.9:8000" } }))
          .statusCode,
      ).toBe(200);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/query",
            headers: { host: "10.244.4.9:8000", authorization: `Bearer ${userTok}` },
            payload: { question: "OPS-100" },
          })
        ).statusCode,
      ).toBe(403);

      // 1d. POST /v1/query/stream emits X-Meow-Run-Id header & early run_started SSE event with { run_id }
      const streamRes = await app.inject({
        method: "POST",
        url: "/v1/query/stream",
        headers: { host: "localhost", authorization: `Bearer ${userTok}` },
        payload: { question: "OPS-100 nominal voltage?", session_id: "sess_s1" },
      });
      expect(streamRes.statusCode).toBe(200);
      const headerRunId = String(streamRes.headers["x-meow-run-id"] ?? "");
      expect(headerRunId.startsWith("run_")).toBe(true);
      const frames = streamRes.body.split("\n\n").filter((f) => f.includes("event: "));
      expect(frames[0]).toContain("event: run_started");
      expect(frames[0]).toContain(`"run_id":"${headerRunId}"`);
      // Exactly one run_started event (no duplicate replay)
      expect(frames.filter((f) => f.includes("event: run_started"))).toHaveLength(1);

      // 1e. DEGRADED_READ_ONLY: /readyz=200, fork=503, /v1/query & /v1/query/stream skip session writes
      const setRo = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "degraded_read_only", reason: "drill" },
      });
      expect(setRo.statusCode).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/readyz", headers: { host: "10.244.4.9:8000" } }))
          .statusCode,
      ).toBe(200);

      const forkRo = await app.inject({
        method: "POST",
        url: "/v1/sessions/sess_s1/fork",
        headers: { host: "localhost", authorization: `Bearer ${userTok}` },
        payload: { up_to_turn: 1 },
      });
      expect(forkRo.statusCode).toBe(503);

      const qRo = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers: { host: "localhost", authorization: `Bearer ${userTok}` },
        payload: { question: "OPS-100", session_id: "sess_ro_new" },
      });
      expect(qRo.statusCode).toBe(200);
      const userCtx = new RequestContext({
        tenant_id: "t_p2",
        user_id: "alice",
        acl_roles: ["public", "engineer"],
      });
      expect(container.sessions.getSession(userCtx, "sess_ro_new")).toBeNull();

      // 1f. GLOBAL_KILL: /readyz returns 503 AND /v1/runs/:id/{events,cancel,steer} return 503
      const setKill = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "global_kill", reason: "outage" },
      });
      expect(setKill.statusCode).toBe(200);
      const rzKill = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.4.9:8000" },
      });
      expect(rzKill.statusCode).toBe(503);
      expect(rzKill.json<Record<string, unknown>>()["ready"]).toBe(false);
      expect(rzKill.json<Record<string, unknown>>()["kill_switch"]).toBe("global_kill");

      expect(
        (
          await app.inject({
            method: "GET",
            url: `/v1/runs/${headerRunId}/events`,
            headers: { host: "localhost", authorization: `Bearer ${userTok}` },
          })
        ).statusCode,
      ).toBe(503);
      expect(
        (
          await app.inject({
            method: "POST",
            url: `/v1/runs/${headerRunId}/cancel`,
            headers: { host: "localhost", authorization: `Bearer ${userTok}` },
          })
        ).statusCode,
      ).toBe(503);
      expect(
        (
          await app.inject({
            method: "POST",
            url: `/v1/runs/${headerRunId}/steer`,
            headers: { host: "localhost", authorization: `Bearer ${userTok}` },
            payload: { instruction: "focus" },
          })
        ).statusCode,
      ).toBe(503);
    } finally {
      await app.close();
    }
  });

  it("2. OpenAICompatibleRAGModel preserves stop_reason/refusal/malformed_json fail-closed & prompts document [[doc_id#chunk_id|verbatim_quote]]", async () => {
    const cfg = new OpenAICompatibleConfig({ baseUrl: "https://llm.local/v1", apiKey: "k" });
    const req = createLLMRequest({
      model_id: "gpt-4o-mini",
      messages: [createMessage({ role: "user", content: "spec?" })],
      tools: [
        createToolDefinition({ name: "kb_search", description: "s", input_schema: { type: "object" } }),
      ],
    });

    // 2a. finish_reason: "length" -> status: "incomplete" -> RunBudgetController fails closed!
    const truncatedTransport: HttpTransportHandler = async () =>
      new Response(
        JSON.stringify({
          choices: [{ message: { role: "assistant", content: "Partial..." }, finish_reason: "length" }],
          usage: { prompt_tokens: 10, completion_tokens: 1024 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    const truncModel = new OpenAICompatibleRAGModel(cfg, { transport: truncatedTransport });
    const truncResp = await truncModel.generate(req);
    expect(truncResp.status).toBe("incomplete");
    expect(truncResp.stop_reason).toBe("max_tokens");
    const budget1 = new RunBudgetController({ limitUsd: "1.00" });
    await expect(budget1.executeGuarded(truncModel, req)).rejects.toThrow(BudgetBlockedError);
    expect(budget1.isBlocked).toBe(true);
    await truncModel.close();

    // 2b. Malformed tool call JSON -> status: "incomplete", tool_calls dropped (NEVER empty {}), budget locked!
    const malformedToolTransport: HttpTransportHandler = async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                role: "assistant",
                content: "",
                tool_calls: [
                  {
                    id: "call_bad",
                    type: "function",
                    function: { name: "kb_search", arguments: '{"query": "unterminated' },
                  },
                ],
              },
              finish_reason: "tool_calls",
            },
          ],
          usage: { prompt_tokens: 10, completion_tokens: 15 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    const badToolModel = new OpenAICompatibleRAGModel(cfg, { transport: malformedToolTransport });
    const badToolResp = await badToolModel.generate(req);
    expect(badToolResp.status).toBe("incomplete");
    expect(badToolResp.stop_reason).toBe("malformed_tool_call");
    expect(badToolResp.tool_calls).toEqual([]);
    const budget2 = new RunBudgetController({ limitUsd: "1.00" });
    await expect(budget2.executeGuarded(badToolModel, req)).rejects.toThrow(BudgetBlockedError);
    await badToolModel.close();

    // 2c. Model refusal -> status: "refusal", stop_reason: "refusal"
    const refusalTransport: HttpTransportHandler = async () =>
      new Response(
        JSON.stringify({
          choices: [
            {
              message: { role: "assistant", content: "", refusal: "I cannot comply with that request." },
              finish_reason: "stop",
            },
          ],
          usage: { prompt_tokens: 10, completion_tokens: 8 },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    const refusalModel = new OpenAICompatibleRAGModel(cfg, { transport: refusalTransport });
    const refusalResp = await refusalModel.generate(req);
    expect(refusalResp.status).toBe("refusal");
    expect(refusalResp.stop_reason).toBe("refusal");
    expect(refusalResp.content).toContain("cannot comply");
    await refusalModel.close();

    // 2d. System prompt & config/prompts/system_v1.md document [[doc_id#chunk_id|verbatim_quote]]
    expect(DEFAULT_SYSTEM_PROMPT).toContain("[[doc_id#chunk_id|verbatim_quote]]");
    const promptMd = fs.readFileSync(
      path.resolve(__dirname, "../../config/prompts/system_v1.md"),
      "utf8",
    );
    expect(promptMd).toContain("[[doc_id#chunk_id|verbatim_quote]]");
  });

  it("3. Hardens PG16 NULLIF/CHECK/upsertChunks/upsertDocument RLS, IngestionWorker callerCtx & SQLite malformed JSON ACLs", async () => {
    const schemaSql = fs.readFileSync(
      path.resolve(__dirname, "../../src/storage/postgres/schema.sql"),
      "utf8",
    );
    expect(schemaSql).toContain("NULLIF(current_setting('app.tenant_id', true), '')");
    expect((schemaSql.match(/CHECK \(tenant_id <> ''\)/g) ?? []).length).toBeGreaterThanOrEqual(6);

    // Realistic PG16 FORCE RLS simulator tracking app.tenant_id & app.acl_roles
    const pgDocs = new Map<string, { tenant_id: string; doc_id: string; acl_roles: string[] }>();
    const pgChunks = new Map<string, { tenant_id: string; chunk_id: string; doc_id: string; acl_roles: string[] }>();
    pgDocs.set("t1\0doc_secret", { tenant_id: "t1", doc_id: "doc_secret", acl_roles: ["finance"] });
    pgDocs.set("t1\0doc_shared", { tenant_id: "t1", doc_id: "doc_shared", acl_roles: ["public", "engineer"] });
    // Pre-existing mismatched-ACL stale chunk on doc_shared
    pgChunks.set("t1\0doc_shared::old_fin", {
      tenant_id: "t1",
      chunk_id: "doc_shared::old_fin",
      doc_id: "doc_shared",
      acl_roles: ["finance"],
    });

    let rlsTenant = "";
    let rlsRoles: string[] = [];
    const rlsVisible = (tenantId: string, aclRoles: string[]): boolean => {
      if (!rlsTenant || tenantId !== rlsTenant) return false;
      return (
        aclRoles.includes("public") ||
        rlsRoles.includes("admin") ||
        aclRoles.some((r) => rlsRoles.includes(r))
      );
    };

    const pgClient: PgClientLike = {
      async query(sql: string, params?: readonly unknown[]) {
        if (sql.includes("set_config('app.tenant_id'")) {
          rlsTenant = String(params?.[0] ?? "");
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("set_config('app.acl_roles'")) {
          rlsRoles = String(params?.[0] ?? "").split(",").filter(Boolean);
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("SELECT acl_roles FROM documents WHERE tenant_id = $1 AND doc_id = $2")) {
          const row = pgDocs.get(`${String(params?.[0])}\0${String(params?.[1])}`);
          if (row && rlsVisible(row.tenant_id, row.acl_roles)) {
            return { rows: [{ acl_roles: row.acl_roles }], rowCount: 1 };
          }
          return { rows: [], rowCount: 0 };
        }
        if (sql.includes("DELETE FROM chunks WHERE tenant_id = $1 AND doc_id = $2")) {
          let deleted = 0;
          for (const [k, ch] of [...pgChunks.entries()]) {
            if (
              ch.tenant_id === params?.[0] &&
              ch.doc_id === params?.[1] &&
              rlsVisible(ch.tenant_id, ch.acl_roles)
            ) {
              pgChunks.delete(k);
              deleted += 1;
            }
          }
          return { rows: [], rowCount: deleted };
        }
        if (sql.includes("INSERT INTO documents")) {
          pgDocs.set(`${String(params?.[0])}\0${String(params?.[1])}`, {
            tenant_id: String(params?.[0]),
            doc_id: String(params?.[1]),
            acl_roles: (params?.[5] as string[]) ?? ["public"],
          });
          return { rows: [], rowCount: 1 };
        }
        if (sql.includes("INSERT INTO chunks")) {
          pgChunks.set(`${String(params?.[0])}\0${String(params?.[1])}`, {
            tenant_id: String(params?.[0]),
            chunk_id: String(params?.[1]),
            doc_id: String(params?.[2]),
            acl_roles: (params?.[11] as string[]) ?? ["public"],
          });
          return { rows: [], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {},
    };
    const pgPool: PgPoolLike = { async connect() { return pgClient; }, async end() {} };
    const pgStore = new PostgresKnowledgeStore("postgresql://fake", { pool: pgPool });

    const engCtx = new RequestContext({
      tenant_id: "t1",
      user_id: "eng_1",
      acl_roles: ["public", "engineer"],
    });

    // 3a. upsertChunks rejects engineer updating chunks of a ["finance"] parent document!
    const rogueChunk = createChunk({
      chunk_id: "doc_secret::c1",
      doc_id: "doc_secret",
      tenant_id: "t1",
      content: "Poisoned public chunk on finance doc",
      acl_roles: ["public"],
    });
    await expect(
      pgStore.upsertChunks([rogueChunk], { callerCtx: engCtx }),
    ).rejects.toThrow(TenantAccessDeniedError);
    expect(pgChunks.has("t1\0doc_secret::c1")).toBe(false);

    // 3b. upsertDocument by non-admin engineer purges old mismatched-ACL chunk cleanly under FORCE RLS
    const updatedDoc = createDocument({
      doc_id: "doc_shared",
      tenant_id: "t1",
      title: "Shared Updated",
      content: "# Shared\nClean updated content.",
      acl_roles: ["public", "engineer"],
    });
    const newChunks = chunkMarkdownDocument(updatedDoc);
    await pgStore.upsertDocument(updatedDoc, newChunks, { callerCtx: engCtx });
    expect(pgChunks.has("t1\0doc_shared::old_fin")).toBe(false);
    expect(pgChunks.has(`t1\0${newChunks[0]!.chunk_id}`)).toBe(true);

    // 3c. IngestionWorker passes { callerCtx: job.caller_ctx } to separate vectorIndex.upsertChunks
    const docStore = new InMemoryKnowledgeStore();
    let receivedCallerCtx: RequestContext | null | undefined;
    const spyVectorIndex: VectorIndex = {
      async upsertChunks(_chunks: readonly Chunk[], opts?: { callerCtx?: RequestContext | null }) {
        receivedCallerCtx = opts?.callerCtx;
      },
      async deleteDocumentChunks() {
        return 0;
      },
      async searchHybrid() {
        return [];
      },
    };
    const queue = new TenantIsolatedTaskQueue();
    const worker = new IngestionWorker({
      queue,
      parser: new HybridDocumentParser(),
      embedding: new MockEmbeddingProvider(),
      docStore,
      vectorIndex: spyVectorIndex,
    });
    const job = createIngestionJob({
      tenant_id: "t1",
      doc_id: "doc_worker_ctx",
      title: "Worker Ctx",
      filename: "worker.md",
      raw_bytes: Buffer.from("# Worker\nPropagation check."),
      acl_roles: ["public"],
      caller_ctx: engCtx,
    });
    queue.enqueue(job);
    await worker.processJob(job.job_id);
    expect(receivedCallerCtx).toBe(engCtx);

    // 3d. SQLite malformed/non-array JSON acl_roles NEVER bypass ACL or crash tenant search/list
    const sqStore = new SQLiteKnowledgeStore(":memory:");
    const emb = new MockEmbeddingProvider();
    try {
      const goodDoc = createDocument({
        doc_id: "doc_good",
        tenant_id: "t_sq",
        title: "Healthy Doc",
        content: "# Healthy\nVerified safe_needle_token payload.",
        acl_roles: ["public"],
      });
      const goodChunks = chunkMarkdownDocument(goodDoc);
      const [goodVec] = await emb.embed([goodChunks[0]!.content], { role: "document" });
      await sqStore.upsertDocument(goodDoc, [{ ...goodChunks[0]!, embedding: goodVec! }]);

      // Inject malformed legacy rows directly into SQLite (object {}, null, invalid JSON)
      const db = (sqStore as unknown as { db: { prepare: (s: string) => { run: (...a: unknown[]) => void } } }).db;
      const nowIso = new Date().toISOString();
      for (const [idx, badAcl] of ["{}", "null", "not-json"].entries()) {
        const did = `doc_bad_${idx}`;
        const cid = `${did}::c0`;
        db.prepare(
          `INSERT INTO documents (tenant_id, doc_id, title, category, content, acl_roles, version, updated_at, content_hash, status, taint_level, metadata)
           VALUES (?, ?, ?, 'ops', 'safe_needle_token secret', ?, 1, ?, 'h', 'READY', 'TRUSTED', '{}')`,
        ).run("t_sq", did, `Bad ${idx}`, badAcl, nowIso);
        db.prepare(
          `INSERT INTO chunks (tenant_id, chunk_id, doc_id, title, section_path, content, index_text, search_tokens, start_line, end_line, page_no, acl_roles, updated_at, content_hash, embedding, taint_level, metadata)
           VALUES (?, ?, ?, 'Bad', '', 'safe_needle_token secret', '', 'safe_needle_token secret', 1, 1, NULL, ?, ?, 'h', ?, 'TRUSTED', '{}')`,
        ).run("t_sq", cid, did, badAcl, nowIso, JSON.stringify(goodVec!));
        db.prepare(
          "INSERT INTO chunks_fts (tenant_id, chunk_id, doc_id, search_tokens) VALUES (?, ?, ?, ?)",
        ).run("t_sq", cid, did, "safe_needle_token secret");
      }

      const sqCtx = new RequestContext({
        tenant_id: "t_sq",
        user_id: "pub_reader",
        acl_roles: ["public"],
      });
      expect((await sqStore.listDocuments(sqCtx)).map((d) => d.doc_id)).toEqual(["doc_good"]);
      expect(await sqStore.getDocument(sqCtx, "doc_bad_0")).toBeNull();
      const hits = await sqStore.searchHybrid(sqCtx, "safe_needle_token", goodVec!, { topK: 5 });
      expect(hits.map((h) => h.chunk.doc_id)).toEqual(["doc_good"]);
    } finally {
      sqStore.close();
    }
  });

  it("4. Fixes SQL string-literal table rewrite, ReDoS, 204/304 responses, pdf-parse v1/v2, PDF xref byte length, approval idempotency & wiki-client JWT priority", async () => {
    // 4a. sql-track string-literal-safe rewrite preserves FROM/JOIN inside '...' with '' escapes
    const track = new SafeReadOnlySQLTrack({
      seedRows: [
        {
          tenant_id: "t_sql",
          sku: "SKU-LIT-1",
          name: "copied FROM sku_catalog",
          category: "it's JOIN sku_catalog",
          list_price_cny: 120,
          stock_qty: 9,
          warranty_years: 3,
        },
        {
          tenant_id: "t_other",
          sku: "SKU-OTHER",
          name: "copied FROM sku_catalog",
          category: "it's JOIN sku_catalog",
          list_price_cny: 999,
          stock_qty: 1,
          warranty_years: 1,
        },
      ],
    });
    const sqlCtx = new RequestContext({ tenant_id: "t_sql", user_id: "u_sql" });
    try {
      const rows = await track.executeReadonly(
        sqlCtx,
        "SELECT sku, name, category FROM sku_catalog WHERE name = 'copied FROM sku_catalog' AND category = 'it''s JOIN sku_catalog' LIMIT 5",
      );
      expect(rows).toHaveLength(1);
      expect(rows[0]!["sku"]).toBe("SKU-LIT-1");
      expect(rows[0]!["name"]).toBe("copied FROM sku_catalog");
    } finally {
      track.close();
    }

    // 4b. validateSafeRegex ReDoS hardening
    for (const dangerous of [
      "((a)+)+b",
      "(a|aa)+",
      "(a{1,5})+",
      "(a+){1,5}",
      "((a)b)+",
      "(a?)+",
      "(?:a|ab)*",
      "(?=look)x",
      "(?<=look)x",
      "(\\w+)\\1",
      "(?<n>a)\\k<n>",
    ]) {
      expect(() => validateSafeRegex(dangerous), `Should reject: ${dangerous}`).toThrow(
        UnsafeRegexError,
      );
    }
    for (const safe of ["ERR-[A-Z0-9]+", "(ITEM-100|CTL-02)", "(?:foo|bar)\\s+\\d+"]) {
      expect(() => validateSafeRegex(safe), `Should allow: ${safe}`).not.toThrow();
    }

    // 4c. external-parsers materializePinnedResponse handles 204/205/304 null-body statuses cleanly
    for (const status of [204, 205, 304]) {
      const fakeUpstream = {
        status,
        statusText: "No Content",
        headers: new Headers({ "x-test": "1" }),
        body: null,
        async text() {
          return "";
        },
      } as unknown as Response;
      const mat = await materializePinnedResponse(fakeUpstream);
      expect(mat.status).toBe(status);
      expect(mat.body).toBeNull();
    }

    // 4d. hybrid-parser supports pdf-parse v2 (`PDFParse` class) AND v1 (`createRequire` pdf-parse/lib/pdf-parse.js bypassing index.js self-test!)
    let destroyedV2 = false;
    class FakePDFParseV2 {
      public readonly data: Buffer | Uint8Array;
      public constructor(opts: { data: Buffer | Uint8Array }) {
        this.data = opts.data;
      }
      public async getText() {
        return {
          total: 2,
          pages: [
            { num: 1, text: "Page 1 extracted by PDFParse v2 class with sufficient digital length." },
            { num: 2, text: "Page 2 extracted by PDFParse v2 class with sufficient digital length." },
          ],
        };
      }
      public async destroy() {
        destroyedV2 = true;
      }
    }
    const adaptedV2 = adaptPdfParseModule({ PDFParse: FakePDFParseV2 });
    expect(adaptedV2).not.toBeNull();
    const v2Parser = new HybridDocumentParser({ pdfParseImpl: adaptedV2 });
    const [v2Text, v2Meta] = await v2Parser.parseBytes(Buffer.from("%PDF-1.7\nbinary"), {
      filename: "manual.pdf",
      stripMetadata: false,
    });
    expect(v2Text).toContain("Page 1 extracted by PDFParse v2");
    expect(v2Text).toContain("Page 2 extracted by PDFParse v2");
    expect(v2Meta["digital_pages"]).toBe(2);
    expect(destroyedV2).toBe(true);

    // Real filesystem test for v1 `pdf-parse/lib/pdf-parse.js` bypassing broken `index.js`!
    const tmpPkgDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-pdfv1-"));
    try {
      fs.writeFileSync(path.join(tmpPkgDir, "package.json"), JSON.stringify({ name: "tmp-host" }));
      const modDir = path.join(tmpPkgDir, "node_modules", "pdf-parse");
      fs.mkdirSync(path.join(modDir, "lib"), { recursive: true });
      fs.writeFileSync(
        path.join(modDir, "package.json"),
        JSON.stringify({ name: "pdf-parse", version: "1.1.1", main: "index.js" }),
      );
      fs.writeFileSync(
        path.join(modDir, "index.js"),
        "throw new Error('ENOENT: ./test/data/05-versions-space.pdf self-test bug');\n",
      );
      fs.writeFileSync(
        path.join(modDir, "lib", "pdf-parse.js"),
        "module.exports = async function(buf) { return { text: 'Direct v1 lib parsed ' + buf.length + ' bytes', numpages: 1 }; };\n",
      );
      const loadedV1 = await loadOptionalPdfParse({ resolveFromDir: tmpPkgDir });
      expect(loadedV1).not.toBeNull();
      const v1Out = await loadedV1!(Buffer.from("%PDF-1.4\nhello"));
      expect(v1Out.text).toContain("Direct v1 lib parsed");
    } finally {
      fs.rmSync(tmpPkgDir, { recursive: true, force: true });
    }

    // 4e. stripDocumentMetadata preserves exact PDF byte length & xref byte offsets!
    const obj1 = "1 0 obj\n<< /Author (Confidential Engineer) /Creator (InternalSuite 2.0) >>\nendobj\n";
    const obj2 = "2 0 obj\n<< /Length 5 >>\nstream\nhello\nendstream\nendobj\n";
    const header = "%PDF-1.4\n";
    const obj2OffsetBefore = Buffer.byteLength(header + obj1, "latin1");
    const pdfBuf = Buffer.from(
      `${header}${obj1}${obj2}xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n${String(obj2OffsetBefore).padStart(10, "0")} 00000 n \nstartxref\n${Buffer.byteLength(header + obj1 + obj2, "latin1")}\n%%EOF`,
      "latin1",
    );
    const [strippedPdf, pdfInfo] = stripDocumentMetadata(pdfBuf, { filename: "design.pdf" });
    expect(pdfInfo.stripped).toBe(true);
    expect(strippedPdf.length).toBe(pdfBuf.length);
    expect(strippedPdf.includes(Buffer.from("Confidential Engineer"))).toBe(false);
    expect(strippedPdf.includes(Buffer.from("InternalSuite 2.0"))).toBe(false);
    expect(strippedPdf.indexOf("2 0 obj")).toBe(obj2OffsetBefore);

    // 4f. approval.ts scopes byIdempotency by (tenant, user, targetResourceId, payloadSha256, idempotencyKey)
    const am = new ApprovalManager({
      registry: new RAGPinnedKeyRegistry(),
      controlPlane: new RuntimeControlPlane(),
    });
    const uA = new RequestContext({ tenant_id: "t1", user_id: "alice" });
    const uB = new RequestContext({ tenant_id: "t1", user_id: "bob" });
    const tk1 = await am.createTicket(uA, {
      idempotencyKey: "k_same",
      targetResourceId: "doc_1",
      expectedVersion: 1,
      actionType: "update",
      payload: { body: "v1" },
    });
    const tk2 = await am.createTicket(uB, {
      idempotencyKey: "k_same",
      targetResourceId: "doc_1",
      expectedVersion: 1,
      actionType: "update",
      payload: { body: "v1" },
    });
    const tk3 = await am.createTicket(uA, {
      idempotencyKey: "k_same",
      targetResourceId: "doc_1",
      expectedVersion: 1,
      actionType: "update",
      payload: { body: "v2_different" },
    });
    const tk1Retry = await am.createTicket(uA, {
      idempotencyKey: "k_same",
      targetResourceId: "doc_1",
      expectedVersion: 1,
      actionType: "update",
      payload: { body: "v1" },
    });
    expect(tk1.ticket_id).toBe(tk1Retry.ticket_id);
    expect(tk1.ticket_id).not.toBe(tk2.ticket_id);
    expect(tk1.ticket_id).not.toBe(tk3.ticket_id);

    // 4g. RemoteWikiHotBrainClient prefers per-request wikiJwtSecret over static serviceToken & fails closed on static multi-tenant token
    const wikiSecret = "W9x!mP3qR7vL2nK5zT8yB4cD1fG6hJ0s";
    const wikiClient = new RemoteWikiHotBrainClient({
      wikiBaseUrl: "http://127.0.0.1:8020",
      wikiJwtSecret: wikiSecret,
      serviceToken: "static-should-not-win",
    });
    const hdrsA = wikiClient.buildAuthHeaders(
      new RequestContext({ tenant_id: "tenant_1", user_id: "u1", acl_roles: ["public", "finance"] }),
    );
    const hdrsB = wikiClient.buildAuthHeaders(
      new RequestContext({ tenant_id: "tenant_2", user_id: "u2", acl_roles: ["public"] }),
    );
    const claims1 = verifyHs256Jwt(hdrsA["Authorization"]!, wikiSecret);
    const claims2 = verifyHs256Jwt(hdrsB["Authorization"]!, wikiSecret);
    expect(claims1["tenant_id"]).toBe("tenant_1");
    expect(claims1["acl_roles"]).toEqual(["finance", "public"]);
    expect(claims2["tenant_id"]).toBe("tenant_2");
    expect(claims2["acl_roles"]).toEqual(["public"]);

    const unsafeStaticWiki = new RemoteWikiHotBrainClient({
      wikiBaseUrl: "http://127.0.0.1:8020",
      wikiJwtSecret: null,
      serviceToken: "shared-static-token",
    });
    expect(() => unsafeStaticWiki.buildAuthHeaders(uA)).toThrow(TenantAccessDeniedError);
  });
});
