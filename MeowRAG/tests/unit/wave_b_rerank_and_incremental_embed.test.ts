/**
 * Wave B (B-03) Tests: Rerank Timeout/Circuit-Breaker RRF Fallback & Chunk-Level Incremental Embedding.
 */

import { describe, expect, it } from "vitest";

import {
  createChunk,
  createRetrievedEvidence,
  type RetrievedEvidence,
} from "../../src/domain/models.js";
import type { RerankerProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { buildDocumentParserFromEnv } from "../../src/ingestion/parsers/external-parsers.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { SixStepRerankPipeline } from "../../src/retrieval/rerank.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";

class FailingReranker implements RerankerProvider {
  public readonly model_id = "failing-reranker";
  public calls = 0;
  private readonly mode: "error" | "timeout";

  public constructor(mode: "error" | "timeout" = "error") {
    this.mode = mode;
  }

  public async rerank(
    _query: string,
    _items: readonly RetrievedEvidence[],
    _options: { topK: number },
  ): Promise<RetrievedEvidence[]> {
    this.calls += 1;
    if (this.mode === "timeout") {
      await new Promise((r) => setTimeout(r, 400));
      return [];
    }
    throw new Error("Upstream reranker 503 unavailable");
  }
}

function makeEvidence(cid: string, content: string, score: number, preBoost?: number): RetrievedEvidence {
  const meta: Record<string, unknown> = {};
  if (preBoost !== undefined) {
    meta["pre_boost_score"] = preBoost;
  }
  return createRetrievedEvidence({
    chunk: createChunk({
      chunk_id: cid,
      doc_id: "doc_1",
      tenant_id: "tenant_a",
      section_path: "Section 1",
      content,
      index_text: content,
      metadata: meta,
    }),
    score,
    source_engine: "hybrid",
  });
}

class CountingEmbeddingProvider extends MockEmbeddingProvider {
  public readonly embeddedBatches: string[][] = [];

  public override async embed(
    texts: readonly string[],
    options: { role: "document" | "query" },
  ): Promise<number[][]> {
    this.embeddedBatches.push([...texts]);
    return super.embed(texts, options);
  }
}

describe("Wave B Rerank Degradation & Incremental Chunk Embedding", () => {
  it("falls back to RRF on rerank timeout, trips circuit breaker, and enforces pre_boost_score floor", async () => {
    const slow = new FailingReranker("timeout");
    const pipe = new SixStepRerankPipeline(slow, {
      scoreFloor: 0.25,
      rerankTimeoutSeconds: 0.05,
      circuitFailureThreshold: 2,
      circuitRecoverySeconds: 30.0,
    });
    const evGood = makeEvidence("c1", "Enterprise API timeout retry policy details.", 0.9, 0.8);
    const evLowPreboost = makeEvidence("c2", "Unrelated noisy footer text.", 0.85, 0.05);

    const out1 = await pipe.execute("API timeout policy", [[1.0, [evGood, evLowPreboost]]], {
      topK: 4,
    });
    expect(pipe.lastDegraded).toBe(true);
    expect(pipe.lastDegradedReason).toBe("rerank_fallback:TimeoutError");
    expect(out1.map((e) => e.chunk.chunk_id)).toEqual(["c1"]);
    expect(out1[0]!.chunk.metadata["rerank_degraded"]).toBe(true);
    expect(slow.calls).toBe(1);
    expect(pipe.circuitOpen).toBe(false);

    const out2 = await pipe.execute("API timeout policy", [[1.0, [evGood]]], { topK: 4 });
    expect(out2).toHaveLength(1);
    expect(slow.calls).toBe(2);
    expect(pipe.circuitOpen).toBe(true);

    const out3 = await pipe.execute("API timeout policy", [[1.0, [evGood]]], { topK: 4 });
    expect(out3).toHaveLength(1);
    expect(slow.calls).toBe(2);
    expect(pipe.lastDegradedReason).toBe("rerank_circuit_open");
  });

  it("re-embeds ONLY modified chunks and reuses unchanged chunk vectors on document update", async () => {
    const store = new InMemoryKnowledgeStore();
    const queue = new TenantIsolatedTaskQueue();
    const emb = new CountingEmbeddingProvider();
    const worker = new IngestionWorker({
      queue,
      parser: buildDocumentParserFromEnv(),
      embedding: emb,
      docStore: store,
      vectorIndex: store,
    });

    const v1Md =
      "# Service Runbook\n\n" +
      "## Section Alpha\n" +
      "Alpha section explains immutable architecture invariants and authentication boundaries.\n\n" +
      "## Section Beta\n" +
      "Beta section explains deployment rolling update windows and readiness probes.\n\n" +
      "## Section Gamma\n" +
      "Gamma section explains backup verification schedule version one.\n";

    queue.enqueue(
      createIngestionJob({
        tenant_id: "tenant_a",
        doc_id: "doc_runbook",
        title: "Service Runbook",
        filename: "runbook.md",
        raw_bytes: Buffer.from(v1Md, "utf8"),
      }),
    );
    const r1 = await worker.processOne();
    expect(r1).not.toBeNull();
    expect(r1!["action"]).toBe("indexed");
    const totalV1Chunks = Number(r1!["chunks"]);
    expect(totalV1Chunks).toBeGreaterThanOrEqual(3);
    expect(r1!["reused_chunk_embeddings"]).toBe(0);
    expect(r1!["embedded_chunks"]).toBe(totalV1Chunks);

    const v2Md = v1Md.replace(
      "version one.",
      "version two with automated checksum validation.",
    );
    queue.enqueue(
      createIngestionJob({
        tenant_id: "tenant_a",
        doc_id: "doc_runbook",
        title: "Service Runbook",
        filename: "runbook.md",
        raw_bytes: Buffer.from(v2Md, "utf8"),
      }),
    );
    const r2 = await worker.processOne();
    expect(r2).not.toBeNull();
    expect(r2!["action"]).toBe("indexed");
    expect(r2!["chunks"]).toBe(totalV1Chunks);
    expect(r2!["reused_chunk_embeddings"]).toBe(totalV1Chunks - 1);
    expect(r2!["embedded_chunks"]).toBe(1);
    const lastBatch = emb.embeddedBatches[emb.embeddedBatches.length - 1]!;
    expect(lastBatch).toHaveLength(1);
    expect(lastBatch[0]).toContain("checksum validation");
  });
});
