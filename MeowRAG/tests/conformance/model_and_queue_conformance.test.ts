/**
 * Conformance Suites 3 & 4: Model/Embedding/Reranker & Fair Ingestion Queue/Worker Contracts.
 */

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import {
  MockEmbeddingProvider,
  MockLLMProvider,
  MockRerankerProvider,
} from "../../src/gateway/mock-provider.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";

describe("Conformance: Model, Embedding, Reranker, Parser & Fair Queue", () => {
  it("verifies model, embedding, reranker, and parser protocols", async () => {
    const llm = new MockLLMProvider();
    const emb = new MockEmbeddingProvider();
    const rerank = new MockRerankerProvider();
    const parser = new HybridDocumentParser();

    expect(typeof llm.generate).toBe("function");
    expect(typeof emb.embed).toBe("function");
    expect(typeof rerank.rerank).toBe("function");
    expect(typeof parser.parseBytes).toBe("function");

    const docVecs = await emb.embed(["标准核心计算模块 36W"], { role: "document" });
    const qryVecs = await emb.embed(["标准核心计算模块 36W"], { role: "query" });
    expect(docVecs[0]?.length).toBe(emb.dimension);
    expect(qryVecs[0]?.length).toBe(emb.dimension);
    expect(emb.role_history).toEqual(["document", "query"]);
  });

  it("enforces WFQ tenant fairness, fencing tokens, SHA-256 skip, and DLQ", async () => {
    const queue = new TenantIsolatedTaskQueue();

    for (let i = 0; i < 3; i += 1) {
      queue.enqueue(
        createIngestionJob({
          tenant_id: "tenant_a",
          doc_id: `doc_a_${i}`,
          title: `A-${i}`,
          filename: `a_${i}.md`,
          raw_bytes: Buffer.from(`# A-${i}\n内容 ${i}`, "utf8"),
        }),
      );
    }
    queue.enqueue(
      createIngestionJob({
        tenant_id: "tenant_b",
        doc_id: "doc_b_0",
        title: "B-0",
        filename: "b_0.md",
        raw_bytes: Buffer.from("# B-0\n独立租户内容", "utf8"),
      }),
    );

    const first = queue.leaseNext();
    const second = queue.leaseNext();
    expect(first).not.toBeNull();
    expect(second).not.toBeNull();
    expect(first!.tenant_id).toBe("tenant_a");
    expect(second!.tenant_id).toBe("tenant_b");
    expect(second!.fencing_token).toBeGreaterThan(first!.fencing_token);
    queue.ack(first!.job_id);
    queue.ack(second!.job_id);

    const freshQ = new TenantIsolatedTaskQueue();
    const store = new InMemoryKnowledgeStore();
    const worker = new IngestionWorker({
      queue: freshQ,
      parser: new HybridDocumentParser(),
      embedding: new MockEmbeddingProvider(),
      docStore: store,
      vectorIndex: store,
    });

    const payload = Buffer.from("# 租户服务更新\n支持标准协议与异步回调。", "utf8");
    freshQ.enqueue(
      createIngestionJob({
        tenant_id: "tenant_default",
        doc_id: "doc_gw_new",
        title: "租户服务更新",
        filename: "gw.md",
        raw_bytes: payload,
      }),
    );
    const res1 = await worker.processOne();
    expect(res1).not.toBeNull();
    expect(res1!["action"]).toBe("indexed");
    expect(res1!["version"]).toBe(1);

    freshQ.enqueue(
      createIngestionJob({
        tenant_id: "tenant_default",
        doc_id: "doc_gw_new",
        title: "租户服务更新",
        filename: "gw.md",
        raw_bytes: payload,
      }),
    );
    const res2 = await worker.processOne();
    expect(res2).not.toBeNull();
    expect(res2!["action"]).toBe("skipped_unchanged");

    const ctx = new RequestContext({ tenant_id: "tenant_default", user_id: "u1" });
    const stored = await store.getDocument(ctx, "doc_gw_new");
    expect(stored).not.toBeNull();
    expect(stored!.version).toBe(1);

    freshQ.enqueue(
      createIngestionJob({
        tenant_id: "tenant_default",
        doc_id: "doc_empty_bad",
        title: "Empty",
        filename: "empty.txt",
        raw_bytes: Buffer.from("   ", "utf8"),
        max_attempts: 2,
      }),
    );
    const rFail1 = await worker.processOne();
    const rFail2 = await worker.processOne();
    expect(rFail1!["action"]).toBe("requeued");
    expect(rFail2!["action"]).toBe("dlq");
    expect(freshQ.dlq).toHaveLength(1);
    expect(freshQ.dlq[0]!.doc_id).toBe("doc_empty_bad");
  });
});
