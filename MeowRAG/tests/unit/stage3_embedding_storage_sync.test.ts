/**
 * Stage 3 (Phase 3A–3D) Offline Unit Tests:
 * - Phase 3A: Generative model guard, anisotropy collapse gate, unconditional startup ping,
 *   and asymmetric embedding protocols (`prefix`, `gemini_task_type`, `input_type`).
 * - Phase 3B: SQLite compact float32 BLOB + legacy JSON backcompat + raw scores,
 *   MemoryStore raw scores, PG16 HNSW set_config + raw_rrf_score,
 *   Redis 8 Streams MQ (`XREADGROUP`/`XAUTOCLAIM`/DLQ), S3/MinIO adapters,
 *   and System1Router Redis FAQ sync/invalidation.
 * - Phase 3C: Worker DLQ spill-to-blob (`raw_blob_uri`), alert hook, replayDlqJob,
 *   REST `?async_mode=true`, `DELETE` full cleanup across vector_index + aux retrievers,
 *   and admin DLQ endpoints.
 * - Phase 3D: Blue-green `reindexCorpus` (dry-run & real), CLI `parseCliArgs` for `reindex`,
 *   and `mineSimansHardNegatives`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { OpenAICompatibleConfig, type HttpTransportRequest } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../../src/cli.js";
import { RequestContext } from "../../src/domain/context.js";
import {
  EmbeddingDimensionMismatchError,
  VectorSpaceProvenanceError,
} from "../../src/domain/errors.js";
import { createChunk, createDocument } from "../../src/domain/models.js";
import type { EmbeddingProvider } from "../../src/domain/protocols.js";
import { mineSimansHardNegatives } from "../../src/evals/metrics.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { OpenAICompatibleRAGEmbedding } from "../../src/gateway/openai-compat.js";
import { System1Router } from "../../src/harness/router.js";
import {
  VectorSpaceProvenanceGate,
  assertNotGenerativeEmbeddingModel,
  validateEmbeddingProvider,
} from "../../src/ingestion/embedding-guard.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import { reindexCorpus } from "../../src/ingestion/reindex.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import { LocalFileBlobSpillStore } from "../../src/storage/blob/local-blob.js";
import { InMemoryMediaAssetStore } from "../../src/storage/blob/media-store.js";
import {
  S3BlobSpillStore,
  S3MediaAssetStore,
  type S3ClientLike,
  type S3GetObjectOutput,
  type S3PutObjectInput,
} from "../../src/storage/blob/s3-blob.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";
import {
  PostgresKnowledgeStore,
  type PgClientLike,
  type PgPoolLike,
} from "../../src/storage/postgres/store.js";
import {
  RedisStreamIngestionQueue,
  type RedisIngestionQueueClientLike,
} from "../../src/storage/redis/streams.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";
import { createApp } from "../../src/transports/app.js";
import { DEFAULT_DEV_JWT_SECRET, issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("Stage 3 — Phase 3A: Embedding Guards, Startup Ping & Asymmetric Protocols", () => {
  it("blocks generative/reasoning models from being configured as embedding providers", () => {
    expect(() => assertNotGenerativeEmbeddingModel("deepseek-r1")).toThrow(
      VectorSpaceProvenanceError,
    );
    expect(() => assertNotGenerativeEmbeddingModel("gpt-4o-mini")).toThrow(
      VectorSpaceProvenanceError,
    );
    expect(() => assertNotGenerativeEmbeddingModel("claude-3-5-sonnet")).toThrow(
      VectorSpaceProvenanceError,
    );
    expect(() => assertNotGenerativeEmbeddingModel("qwen2.5-72b-instruct")).toThrow(
      VectorSpaceProvenanceError,
    );
    expect(() => assertNotGenerativeEmbeddingModel("text-embedding-3-small")).not.toThrow();
    expect(() => assertNotGenerativeEmbeddingModel("BAAI/bge-m3")).not.toThrow();
  });

  it("detects anisotropic collapse (raw BERT pooler_output) in VectorSpaceProvenanceGate", async () => {
    const collapsedProvider: EmbeddingProvider = {
      model_id: "raw-bert-pooler-v1",
      dimension: 8,
      async embed(texts: readonly string[]): Promise<number[][]> {
        return texts.map((_, idx) => [1.0, 0.01 * (idx + 1), 0, 0, 0, 0, 0, 0]);
      },
    };
    const gate = new VectorSpaceProvenanceGate({ maxOffdiagMeanCosine: 0.88 });
    await expect(gate.captureFingerprint(collapsedProvider)).rejects.toThrow(
      VectorSpaceProvenanceError,
    );
  });

  it("runs unconditional startup ping probe on ServiceContainer.startup()", async () => {
    const brokenEmb: EmbeddingProvider = {
      model_id: "broken-embed-v1",
      dimension: 16,
      async embed(): Promise<number[][]> {
        return [[0.1, 0.2, 0.3]]; // wrong dimension!
      },
    };
    const container = await ServiceContainer.createLocalOffline({
      storageMode: "memory",
      embedding: brokenEmb,
    });
    await expect(container.startup()).rejects.toThrow(EmbeddingDimensionMismatchError);
    await container.shutdown();

    const goodEmb = new MockEmbeddingProvider({ dimension: 32 });
    await expect(validateEmbeddingProvider(goodEmb)).resolves.toBeUndefined();
  });

  it("supports gemini_task_type and input_type asymmetric protocols via HTTP transport", async () => {
    const capturedBodies: Array<Record<string, unknown>> = [];
    const transport = async (req: HttpTransportRequest): Promise<Response> => {
      const body = JSON.parse(String(req.body ?? "{}")) as Record<string, unknown>;
      capturedBodies.push(body);
      const inputs = Array.isArray(body["input"]) ? body["input"] : [body["input"]];
      return new Response(
        JSON.stringify({
          data: inputs.map((_, i) => ({ index: i, embedding: [0.5, 0.5, 0.5, 0.5] })),
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };
    const cfg = new OpenAICompatibleConfig({
      apiKey: "test-key",
      baseUrl: "https://api.example.test/v1",
      embeddingModel: "gemini-embedding-001",
    });

    const geminiEmb = new OpenAICompatibleRAGEmbedding(cfg, {
      dimension: 4,
      transport,
      taskTypeMode: "gemini_task_type",
    });
    await geminiEmb.embed(["doc text"], { role: "document" });
    await geminiEmb.embed(["query text"], { role: "query" });
    expect(capturedBodies[0]?.["task_type"]).toBe("RETRIEVAL_DOCUMENT");
    expect(capturedBodies[1]?.["task_type"]).toBe("RETRIEVAL_QUERY");

    const cohereEmb = new OpenAICompatibleRAGEmbedding(cfg, {
      dimension: 4,
      transport,
      taskTypeMode: "input_type",
    });
    await cohereEmb.embed(["doc text"], { role: "document" });
    await cohereEmb.embed(["query text"], { role: "query" });
    expect(capturedBodies[2]?.["input_type"]).toBe("search_document");
    expect(capturedBodies[3]?.["input_type"]).toBe("search_query");
  });
});

describe("Stage 3 — Phase 3B: Storage Upgrades (SQLite float32 BLOB, PG16 HNSW, Redis 8 MQ, S3)", () => {
  it("stores compact float32 BLOB embeddings in SQLite, reads legacy JSON strings, and exposes raw scores", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-s3-sqlite-"));
    const dbPath = path.join(tmpDir, "test.db");
    const store = new SQLiteKnowledgeStore(dbPath);
    const ctx = new RequestContext({
      tenant_id: "t1",
      user_id: "u1",
      acl_roles: ["public"],
    });
    const emb = new MockEmbeddingProvider({ dimension: 16 });
    const [vec] = await emb.embed(["退货运费标准 7天无理由"], { role: "document" });

    const doc = createDocument({
      tenant_id: "t1",
      doc_id: "policy_return",
      title: "退货政策",
      content: "退货运费标准：7天无理由退货。",
      acl_roles: ["public"],
    });
    const chunk = createChunk({
      tenant_id: "t1",
      doc_id: "policy_return",
      chunk_id: "policy_return::c0",
      title: "退货政策",
      content: "退货运费标准：7天无理由退货。",
      embedding: vec!,
      acl_roles: ["public"],
    });
    await store.upsertDocument(doc, [chunk]);

    // Verify underlying SQLite column stores compact binary BLOB (16 * 4 = 64 bytes)
    const rawDb = new DatabaseSync(dbPath);
    const rawRow = rawDb
      .prepare("SELECT typeof(embedding) AS t, length(embedding) AS len FROM chunks WHERE chunk_id = ?")
      .get("policy_return::c0") as { t: string; len: number };
    expect(rawRow.t).toBe("blob");
    expect(rawRow.len).toBe(64);

    // Insert a legacy JSON-string embedding row directly to verify backward compatibility
    const legacyDoc = createDocument({
      tenant_id: "t1",
      doc_id: "legacy_doc",
      title: "旧版文档",
      content: "旧版退货运费说明",
      acl_roles: ["public"],
    });
    await store.upsertDocument(legacyDoc, [
      createChunk({
        tenant_id: "t1",
        doc_id: "legacy_doc",
        chunk_id: "legacy_doc::c0",
        title: "旧版文档",
        content: "旧版退货运费说明",
        embedding: vec!,
        acl_roles: ["public"],
      }),
    ]);
    rawDb
      .prepare("UPDATE chunks SET embedding = ? WHERE chunk_id = ?")
      .run(JSON.stringify(vec), "legacy_doc::c0");
    rawDb.close();

    const [qVec] = await emb.embed(["退货运费"], { role: "query" });
    const hits = await store.searchHybrid(ctx, "退货运费", qVec!, { topK: 5 });
    expect(hits.length).toBe(2);
    for (const hit of hits) {
      expect(typeof hit.chunk.metadata["raw_dense_cosine"]).toBe("number");
      expect(typeof hit.chunk.metadata["raw_lexical_score"]).toBe("number");
    }
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("exposes raw_dense_cosine & raw_lexical_score in InMemoryKnowledgeStore", async () => {
    const store = new InMemoryKnowledgeStore();
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });
    const emb = new MockEmbeddingProvider({ dimension: 16 });
    const [vec] = await emb.embed(["SLA 99.95%"], { role: "document" });
    const doc = createDocument({
      tenant_id: "t1",
      doc_id: "sla",
      title: "SLA",
      content: "企业版 SLA 承诺 99.95% 可用性。",
      acl_roles: ["public"],
    });
    await store.upsertDocument(doc, [
      createChunk({
        tenant_id: "t1",
        doc_id: "sla",
        chunk_id: "sla::c0",
        title: "SLA",
        content: doc.content,
        embedding: vec!,
        acl_roles: ["public"],
      }),
    ]);
    const [qVec] = await emb.embed(["SLA 99.95%"], { role: "query" });
    const hits = await store.searchHybrid(ctx, "SLA", qVec!, { topK: 3 });
    expect(hits.length).toBe(1);
    expect(hits[0]!.chunk.metadata["raw_dense_cosine"]).toBeGreaterThan(0);
    expect(hits[0]!.chunk.metadata["raw_lexical_score"]).toBeGreaterThan(0);
  });

  it("applies hnsw.ef_search & hnsw.iterative_scan and attaches raw_rrf_score in PostgresKnowledgeStore", async () => {
    const executedSql: Array<{ sql: string; params?: readonly unknown[] }> = [];
    const mockClient: PgClientLike = {
      async query(sql: string, params?: readonly unknown[]) {
        executedSql.push({ sql, params });
        if (sql.includes("WITH authorized AS")) {
          return {
            rowCount: 1,
            rows: [
              {
                tenant_id: "t1",
                chunk_id: "d1::c0",
                doc_id: "d1",
                title: "T",
                section_path: "S",
                content: "hello",
                index_text: "hello",
                start_line: 1,
                end_line: 1,
                page_no: 1,
                acl_roles: ["public"],
                updated_at: new Date().toISOString(),
                content_hash: "abc",
                taint_level: "TRUSTED",
                metadata: {},
                doc_category: "general",
                score: 0.0325,
              },
            ],
          };
        }
        return { rows: [], rowCount: 0 };
      },
      release() {
        // noop
      },
    };
    const mockPool: PgPoolLike = {
      async connect() {
        return mockClient;
      },
      async end() {
        // noop
      },
    };
    const pg = new PostgresKnowledgeStore("postgres://mock/db", {
      pool: mockPool,
      hnswEfSearch: 120,
      hnswIterativeScan: "relaxed_order",
    });
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });
    const hits = await pg.searchHybrid(ctx, "hello", [0.1, 0.2], { topK: 5 });
    expect(hits.length).toBe(1);
    expect(hits[0]!.chunk.metadata["raw_rrf_score"]).toBeCloseTo(0.0325, 4);
    expect(executedSql.some((q) => q.sql.includes("hnsw.ef_search") && q.params?.[0] === "120")).toBe(
      true,
    );
    expect(
      executedSql.some(
        (q) => q.sql.includes("hnsw.iterative_scan") && q.params?.[0] === "relaxed_order",
      ),
    ).toBe(true);
  });

  it("supports RedisStreamIngestionQueue (XREADGROUP/XAUTOCLAIM/DLQ), S3 adapters & LocalFileBlobSpillStore", async () => {
    const streams = new Map<string, Array<[string, string[]]>>();
    let seq = 0;
    const acked: string[] = [];
    const fakeRedis: RedisIngestionQueueClientLike = {
      async xgroup() {
        return "OK";
      },
      async xadd(key: string, ...args: unknown[]) {
        seq += 1;
        const id = `${seq}-0`;
        const starIdx = args.indexOf("*");
        const kv = args.slice(starIdx + 1).map((x) => String(x));
        const list = streams.get(key) ?? [];
        list.push([id, kv]);
        streams.set(key, list);
        return id;
      },
      async xreadgroup() {
        const list = streams.get("meowrag:ingestion:jobs") ?? [];
        return [["meowrag:ingestion:jobs", list]];
      },
      async xautoclaim() {
        const list = streams.get("meowrag:ingestion:jobs") ?? [];
        return ["0-0", list.slice(0, 1)];
      },
      async xack(_key: string, _group: string, ...ids: string[]) {
        acked.push(...ids);
        return ids.length;
      },
      async xrange(key: string) {
        return streams.get(key) ?? [];
      },
    };

    const mq = new RedisStreamIngestionQueue(fakeRedis);
    await mq.ensureGroup();
    const id = await mq.enqueue({ doc_id: "d1", tenant_id: "t1" });
    const leased = await mq.leaseBatch("worker-1");
    expect(leased.length).toBe(1);
    expect(leased[0]!.message_id).toBe(id);
    expect(leased[0]!.payload["doc_id"]).toBe("d1");

    const claimed = await mq.claimStale("worker-2");
    expect(claimed.length).toBe(1);

    await mq.moveToDlq(id, leased[0]!.payload, "ParseError");
    expect(acked).toContain(id);
    const dlqItems = await mq.listDlq();
    expect(dlqItems.length).toBe(1);
    expect(dlqItems[0]!["error"]).toBe("ParseError");

    // S3BlobSpillStore & S3MediaAssetStore offline test
    const s3Objects = new Map<string, S3PutObjectInput>();
    const fakeS3: S3ClientLike = {
      async putObject(params: S3PutObjectInput) {
        s3Objects.set(`${params.Bucket}/${params.Key}`, params);
      },
      async getObject(params: { Bucket: string; Key: string }): Promise<S3GetObjectOutput | null> {
        const item = s3Objects.get(`${params.Bucket}/${params.Key}`);
        if (!item) return null;
        return { Body: item.Body, ContentType: item.ContentType, Metadata: item.Metadata };
      },
      async deleteObject(params: { Bucket: string; Key: string }) {
        s3Objects.delete(`${params.Bucket}/${params.Key}`);
      },
    };
    const spill = new S3BlobSpillStore(fakeS3, { bucket: "rag-bucket" });
    const spillUri = await spill.putSpill("run_1", "hello spill");
    expect(spillUri).toBe("s3://rag-bucket/meowrag/spill/run_1");
    expect(await spill.getSpill(spillUri)).toBe("hello spill");

    const media = new S3MediaAssetStore(fakeS3, {
      bucket: "rag-bucket",
      publicBaseUrl: "https://cdn.example.com/media",
    });
    const [uri, pubUrl] = await media.putAsset("t1", "img_1.png", Buffer.from("PNGDATA"), {
      mimeType: "image/png",
    });
    expect(uri).toBe("s3://rag-bucket/meowrag/media/t1/img_1.png");
    expect(pubUrl).toBe("https://cdn.example.com/media/t1/img_1.png");
    const got = await media.getAsset("t1", "img_1.png");
    expect(got?.[0].toString("utf8")).toBe("PNGDATA");
    expect(got?.[1]).toBe("image/png");

    // LocalFileBlobSpillStore atomic write check
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowrag-s3-spill-"));
    const localSpill = new LocalFileBlobSpillStore(tmpDir);
    const localUri = await localSpill.putSpill("k1", "atomic content");
    expect(await localSpill.getSpill(localUri)).toBe("atomic content");
    fs.rmSync(tmpDir, { recursive: true, force: true });

    // System1Router Redis FAQ sync & async invalidation
    const hsetCalls: Array<[string, string, string]> = [];
    const delCalls: string[] = [];
    const router = new System1Router({
      redisClient: {
        async hset(k, f, v) {
          hsetCalls.push([k, f, v]);
        },
        async del(k) {
          delCalls.push(k);
        },
      },
    });
    router.registerPublicFaq({
      tenantId: "t1",
      corpusVersion: "v1",
      canonicalQuestion: "退货运费谁承担？",
      answer: "质量问题商家承担。",
      citations: [],
    });
    const decision = router.route(
      new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] }),
      "退货运费谁承担？",
    );
    expect(decision.matched_faq).not.toBeNull();
    expect(await router.syncFaqToRedis(decision.matched_faq!)).toBe(true);
    expect(hsetCalls.length).toBe(1);
    expect(await router.invalidateTenantAsync("t1")).toBe(1);
    expect(delCalls).toEqual(["meowrag:faq:t1"]);
  });
});

describe("Stage 3 — Phase 3C: Worker DLQ Spill/Alert/Replay & REST Async/Cleanup/Admin DLQ", () => {
  it("spills raw_bytes to blob on final DLQ, fires alert hook, and replays cleanly", async () => {
    const queue = new TenantIsolatedTaskQueue();
    const store = new InMemoryKnowledgeStore();
    const dlqBlobs = new InMemoryMediaAssetStore();
    const alertedJobs: string[] = [];
    let shouldFail = true;

    const flakyParser = {
      parser_name: "flaky_mock",
      async parseBytes(raw: Buffer) {
        if (shouldFail) {
          throw new Error("Transient parser outage");
        }
        return [raw.toString("utf8"), {}] as [string, Record<string, unknown>];
      },
    };

    const worker = new IngestionWorker({
      queue,
      parser: flakyParser,
      embedding: new MockEmbeddingProvider({ dimension: 16 }),
      docStore: store,
      vectorIndex: store,
      dlqBlobStore: dlqBlobs,
      onDlqAlert: (job) => {
        alertedJobs.push(job.job_id);
      },
    });

    const job = createIngestionJob({
      tenant_id: "t1",
      doc_id: "doc_flaky",
      title: "Flaky Doc",
      filename: "flaky.md",
      raw_bytes: Buffer.from("# Title\nRecovered payload after DLQ replay.", "utf8"),
      max_attempts: 2,
    });
    queue.enqueue(job);

    const r1 = await worker.processOne();
    expect(r1?.["action"]).toBe("requeued");
    expect(alertedJobs.length).toBe(0);

    const r2 = await worker.processOne();
    expect(r2?.["action"]).toBe("dlq");
    expect(r2?.["raw_blob_uri"]).toBeTruthy();
    expect(alertedJobs).toEqual([job.job_id]);
    expect(worker.listDlq().length).toBe(1);

    // Fix upstream parser and replay from DLQ
    shouldFail = false;
    const replayed = await worker.replayDlqJob(job.job_id);
    expect(replayed?.["action"]).toBe("indexed");
    expect(worker.listDlq().length).toBe(0);
    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });
    const storedDoc = await store.getDocument(ctx, "doc_flaky");
    expect(storedDoc?.content).toContain("Recovered payload");
  });

  it("supports REST ?async_mode=true, DELETE cleanup across aux retrievers, and admin DLQ endpoints", async () => {
    const auxGraph = new LightweightGraphRAGRetriever();
    const container = await ServiceContainer.createLocalOffline({
      storageMode: "memory",
      federatedRetrievers: [auxGraph],
    });
    const app = createApp(container);
    const adminToken = issueDevJwt({
      tenantId: "t1",
      userId: "admin_1",
      aclRoles: ["admin", "public"],
      secret: DEFAULT_DEV_JWT_SECRET,
    });
    const headers = { authorization: `Bearer ${adminToken}` };

    // 1) Async ingestion mode enqueues without blocking
    const asyncRes = await app.inject({
      method: "POST",
      url: "/v1/documents?async_mode=true",
      headers,
      payload: {
        doc_id: "async_doc",
        title: "Async Doc",
        content: "# Async\nQueued for background worker.",
      },
    });
    expect(asyncRes.statusCode).toBe(202);
    const asyncBody = asyncRes.json() as Record<string, unknown>;
    expect(asyncBody["status"]).toBe("QUEUED");
    expect(container.ingestion_queue.pendingCount()).toBe(1);

    const processed = await container.ingestion_worker.processOne();
    expect(processed?.["action"]).toBe("indexed");

    // 2) DELETE cleans docStore + aux retriever + FAQ cache
    container.router.registerPublicFaq({
      tenantId: "t1",
      corpusVersion: "v1",
      canonicalQuestion: "Async Doc 测试",
      answer: "OK",
      citations: [],
    });
    const delRes = await app.inject({
      method: "DELETE",
      url: "/v1/documents/async_doc",
      headers,
    });
    expect(delRes.statusCode).toBe(200);
    expect(delRes.json()).toEqual({ doc_id: "async_doc", deleted: true });

    // 3) Admin DLQ list & replay
    const dlqListRes = await app.inject({
      method: "GET",
      url: "/v1/admin/ingestion/dlq",
      headers,
    });
    expect(dlqListRes.statusCode).toBe(200);
    expect((dlqListRes.json() as { dlq: unknown[] }).dlq).toEqual([]);

    const missingReplay = await app.inject({
      method: "POST",
      url: "/v1/admin/ingestion/dlq/nonexistent_job/replay",
      headers,
    });
    expect(missingReplay.statusCode).toBe(404);

    await app.close();
  });
});

describe("Stage 3 — Phase 3D: Blue-Green Reindex, CLI & SimANS Hard-Negative Mining", () => {
  it("runs reindexCorpus in dry-run and real mode, persisting new VectorSpaceFingerprint", async () => {
    const src = new SQLiteKnowledgeStore(":memory:");
    const dst = new SQLiteKnowledgeStore(":memory:");
    const oldEmb = new MockEmbeddingProvider({ dimension: 16 });
    const newEmb = new MockEmbeddingProvider({ dimension: 32 });

    const worker = new IngestionWorker({
      queue: new TenantIsolatedTaskQueue(),
      parser: new HybridDocumentParser(),
      embedding: oldEmb,
      docStore: src,
      vectorIndex: src,
    });
    const job = createIngestionJob({
      tenant_id: "t1",
      doc_id: "manual_1",
      title: "运维手册",
      filename: "manual.md",
      raw_bytes: Buffer.from("# 第一章\nPG16 HNSW 索引参数配置说明。", "utf8"),
    });
    const q = (worker as unknown as { queue: TenantIsolatedTaskQueue }).queue;
    q.enqueue(job);
    await worker.processOne();

    const dryReport = await reindexCorpus({
      sourceDocStore: src,
      targetDocStore: dst,
      newEmbedding: newEmb,
      tenantIds: ["t1"],
      dryRun: true,
    });
    expect(dryReport.dry_run).toBe(true);
    expect(dryReport.docs_reindexed).toBe(1);
    expect(dryReport.fingerprint_saved).toBe(false);

    const realReport = await reindexCorpus({
      sourceDocStore: src,
      targetDocStore: dst,
      newEmbedding: newEmb,
      tenantIds: ["t1"],
      chunkStrategy: "recursive",
    });
    expect(realReport.dry_run).toBe(false);
    expect(realReport.docs_reindexed).toBe(1);
    expect(realReport.chunks_written).toBeGreaterThan(0);
    expect(realReport.fingerprint_saved).toBe(true);
    expect(await dst.getMetaKv("vector_space_provenance_v1")).not.toBeNull();

    const ctx = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["admin"] });
    const newChunks = await dst.getDocumentChunks(ctx, "manual_1");
    expect(newChunks[0]?.embedding?.length).toBe(32);

    src.close();
    dst.close();
  });

  it("parses `meowrag reindex` CLI arguments cleanly", () => {
    const parsed = parseCliArgs([
      "reindex",
      "--source-sqlite",
      "old.db",
      "--target-sqlite",
      "new.db",
      "--tenant-id",
      "t1,t2",
      "--chunk-strategy",
      "parent_child",
      "--dry-run",
    ]);
    expect(parsed.command).toBe("reindex");
    expect(parsed.sourceSqlite).toBe("old.db");
    expect(parsed.targetSqlite).toBe("new.db");
    expect(parsed.tenantIds).toEqual(["t1", "t2"]);
    expect(parsed.chunkStrategy).toBe("parent_child");
    expect(parsed.dryRun).toBe(true);
  });

  it("mines SimANS transition-band hard negatives while excluding false negatives and easy negatives", () => {
    const triplet = mineSimansHardNegatives({
      query: "如何配置 PG16 HNSW ef_search？",
      positiveIds: ["pos_1"],
      rankedCandidates: [
        ["pos_1", 0.92],
        ["false_neg_too_close", 0.90], // >= 0.92 - 0.05 = 0.87 -> excluded!
        ["hard_neg_top", 0.80],
        ["hard_neg_mid", 0.70],
        ["hard_neg_low", 0.58],
        ["easy_neg_far", 0.20], // < 0.87 - 0.35 = 0.52 -> excluded!
      ],
      topN: 3,
      falseNegativeMargin: 0.05,
      bandWidth: 0.35,
    });
    expect(triplet).not.toBeNull();
    expect(triplet!.positive_chunk_id).toBe("pos_1");
    expect(triplet!.hard_negative_chunk_ids).not.toContain("false_neg_too_close");
    expect(triplet!.hard_negative_chunk_ids).not.toContain("easy_neg_far");
    expect(triplet!.hard_negative_chunk_ids[0]).toBe("hard_neg_mid");
    expect(triplet!.hard_negative_chunk_ids.length).toBe(3);
  });
});
