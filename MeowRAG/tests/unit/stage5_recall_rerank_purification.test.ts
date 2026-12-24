/**
 * Stage 5 (Phase 5A–5D) Offline Unit Tests:
 * Hybrid Recall, Reranking & Post-Retrieval Purification.
 */

import { OpenAICompatibleConfig, type HttpTransportRequest } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { RAGSettings } from "../../src/config.js";
import { RequestContext } from "../../src/domain/context.js";
import {
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type RetrievedEvidence,
} from "../../src/domain/models.js";
import type { RerankerProvider } from "../../src/domain/protocols.js";
import { MockRerankerProvider } from "../../src/gateway/mock-provider.js";
import { HttpRAGReranker } from "../../src/gateway/openai-compat.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import {
  ColBERTLateInteractionReranker,
  LearnedSparseRetriever,
  colbertMaxsimScore,
  sparseDotProduct,
  type SparseVectorProvider,
  type TokenVectorProvider,
} from "../../src/retrieval/advanced-scoring.js";
import { VerbatimCitationGate } from "../../src/retrieval/citation-gate.js";
import {
  compressEvidenceContext,
  deduplicateCandidates,
  extractRelevantSegments,
  mmrSelectHybrid,
} from "../../src/retrieval/post-retrieval.js";
import { ChunkHandleRegistry, parseFilterGroup } from "../../src/retrieval/query-intelligence.js";
import {
  SixStepRerankPipeline,
  applyRecencyDecay,
  longContextReorder,
} from "../../src/retrieval/rerank.js";

function makeEv(
  cid: string,
  content: string,
  options: {
    docId?: string;
    score?: number;
    startLine?: number;
    endLine?: number;
    updatedAt?: Date;
    embedding?: number[] | null;
    indexText?: string;
    metadata?: Record<string, unknown>;
  } = {},
): RetrievedEvidence {
  return createRetrievedEvidence({
    chunk: createChunk({
      chunk_id: cid,
      doc_id: options.docId ?? "doc_1",
      tenant_id: "t1",
      title: `Title ${options.docId ?? "doc_1"}`,
      section_path: "Sec 1",
      content,
      index_text: options.indexText ?? "",
      start_line: options.startLine ?? 1,
      end_line: options.endLine ?? 5,
      updated_at: options.updatedAt ?? new Date(),
      embedding: options.embedding ?? null,
      metadata: { ...(options.metadata ?? {}) },
    }),
    score: options.score ?? 0.85,
    source_engine: "hybrid",
  });
}

describe("Stage 5 — Phase 5A: Degraded Raw-Signal Floor, HttpRAGReranker Sigmoid & Negation Awareness", () => {
  it("enforces raw_dense_cosine/raw_lexical_score floor on degraded RRF fallback & HttpRAGReranker full-body + sigmoid", async () => {
    const brokenReranker: RerankerProvider = {
      model_id: "broken",
      async rerank() {
        throw new Error("503 down");
      },
    };
    const pipe = new SixStepRerankPipeline(brokenReranker, {
      scoreFloor: 0.3,
      enableLongContextReorder: false,
    });
    const evNoise = makeEv("c_noise", "completely irrelevant text", {
      score: 0.95,
      metadata: { raw_dense_cosine: 0.08, raw_lexical_score: 0.05 },
    });
    const evGood = makeEv("c_good", "relevant SLA documentation", {
      score: 0.8,
      metadata: { raw_dense_cosine: 0.72, raw_lexical_score: 0.4 },
    });
    const res = await pipe.executeWithMeta("SLA", [[1.0, [evNoise, evGood]]], { topK: 5 });
    expect(res.degraded).toBe(true);
    expect(res.items.map((e) => e.chunk.chunk_id)).toEqual(["c_good"]);

    // HttpRAGReranker sends full body (NOT just short index_text) and normalizes unbounded logits via sigmoid
    const capturedDocs: string[] = [];
    const transport = async (req: HttpTransportRequest): Promise<Response> => {
      const body = JSON.parse(String(req.body ?? "{}")) as { documents?: string[] };
      capturedDocs.push(...(body.documents ?? []));
      return new Response(
        JSON.stringify({
          results: [
            { index: 0, relevance_score: 4.2 },
            { index: 1, relevance_score: -3.5 },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };
    const cfg = new OpenAICompatibleConfig({
      apiKey: "test",
      baseUrl: "https://api.example.test/v1",
      rerankBaseUrl: "https://rerank.example.test/v1",
      rerankModel: "BAAI/bge-reranker-v2-m3",
    });
    const httpReranker = new HttpRAGReranker(cfg, { transport });
    const faqEv = makeEv("faq_1", "Q: 质保多久？\nA: 企业版硬件提供 5 年免费上门质保服务。", {
      indexText: "质保多久？",
    });
    const otherEv = makeEv("faq_2", "完全无关的办公地址说明。", { indexText: "地址" });
    const ranked = await httpReranker.rerank("企业版硬件质保几年？", [faqEv, otherEv], { topK: 2 });
    await httpReranker.close();
    expect(capturedDocs[0]).toContain("5 年免费上门质保服务");
    expect(ranked[0]!.score).toBeGreaterThan(0.9);
    expect(ranked[0]!.score).toBeLessThan(1.0);
    expect(ranked[1]!.score).toBeGreaterThan(0.0);
    expect(ranked[1]!.score).toBeLessThan(0.05);

    // applyRecencyDecay respects recency_exempt
    const now = new Date("2026-06-01T00:00:00Z");
    const oldDate = new Date("2020-01-01T00:00:00Z");
    const evExempt = makeEv("c_law", "民法典核心条款", {
      score: 0.9,
      updatedAt: oldDate,
      metadata: { recency_exempt: true },
    });
    const evStale = makeEv("c_old", "旧版临时通知", { score: 0.9, updatedAt: oldDate });
    const decayed = applyRecencyDecay([evExempt, evStale], { halfLifeDays: 365, now });
    expect(decayed[0]!.chunk.chunk_id).toBe("c_law");
    expect(decayed[0]!.score).toBe(0.9);
    expect(decayed[1]!.score).toBeLessThan(0.75);

    // MockRerankerProvider negation polarity awareness
    const mockRr = new MockRerankerProvider();
    const evPro = makeEv("c_pro", "晚上喝咖啡的好处和优点：可以提神醒脑，非常推荐。", { score: 0.85 });
    const evWarn = makeEv("c_warn", "为什么晚上不能喝咖啡：咖啡因会抑制褪黑素分泌导致失眠风险。", {
      score: 0.8,
    });
    const negRanked = await mockRr.rerank("为什么不能晚上喝咖啡？", [evPro, evWarn], { topK: 2 });
    expect(negRanked[0]!.chunk.chunk_id).toBe("c_warn");
  });
});

describe("Stage 5 — Phase 5B: Full 6-Step Post-Retrieval Purification (Dedup, Vector MMR, RSE, Verbatim Compression)", () => {
  it("runs pre-dedup (with numeric-fact guard), vector MMR + per-doc cap, RSE stitching & citation-safe compression", async () => {
    // 1. Pre-rerank dedup collapses exact duplicates while protecting differing numbers (99.95% vs 99.99%)
    const ts = new Date("2026-05-01T00:00:00Z");
    const cA1 = makeEv("c1", "Enterprise SLA guarantees 99.95% uptime across regions.", {
      docId: "d1",
      score: 0.95,
      updatedAt: ts,
    });
    const cA2 = makeEv("c2", "Enterprise SLA guarantees 99.95% uptime across regions.", {
      docId: "d2",
      score: 0.9,
      updatedAt: ts,
    });
    const cNum = makeEv("c_num", "Enterprise SLA guarantees 99.99% uptime across regions.", {
      docId: "d4",
      score: 0.88,
      updatedAt: ts,
    });
    const cB = makeEv("c3", "Disaster recovery RPO is strictly under 5 minutes.", {
      docId: "d3",
      score: 0.85,
      updatedAt: ts,
    });
    const deduped = deduplicateCandidates([cA1, cA2, cNum, cB], { similarityThreshold: 0.92 });
    expect(deduped.map((e) => e.chunk.chunk_id)).toEqual(["c1", "c_num", "c3"]);

    // 2. Hybrid vector+lexical MMR + maxChunksPerDoc
    const vSame = [1, 0, 0, 0];
    const vDiff = [0, 1, 0, 0];
    const m1 = makeEv("m1", "alpha beta gamma", { docId: "d_same", score: 0.95, embedding: vSame });
    const m2 = makeEv("m2", "paraphrased totally different words", {
      docId: "d_same",
      score: 0.93,
      embedding: vSame,
    });
    const m3 = makeEv("m3", "distinct orthogonal topic", {
      docId: "d_other",
      score: 0.88,
      embedding: vDiff,
    });
    const mmrOut = mmrSelectHybrid([m1, m2, m3], {
      topK: 2,
      lambdaMult: 0.6,
      maxChunksPerDoc: 1,
    });
    expect(mmrOut.map((e) => e.chunk.chunk_id)).toEqual(["m1", "m3"]);

    // 3. RSE contiguous segment stitching
    const s1 = makeEv("d1::c1", "第1条 合同标的与交付周期为 30 个工作日。", {
      docId: "contract_1",
      score: 0.88,
      startLine: 1,
      endLine: 4,
      updatedAt: ts,
    });
    const s2 = makeEv("d1::c2", "第2条 逾期交付违约金按每日万分之五计算。", {
      docId: "contract_1",
      score: 0.91,
      startLine: 5,
      endLine: 9,
      updatedAt: ts,
    });
    const s3 = makeEv("d1::c3", "第3条 不可抗力情形需在 48 小时内书面通知。", {
      docId: "contract_1",
      score: 0.78,
      startLine: 10,
      endLine: 14,
      updatedAt: ts,
    });
    const sFar = makeEv("d1::c9", "附录：联系地址与邮编。", {
      docId: "contract_1",
      score: 0.45,
      startLine: 80,
      endLine: 85,
      updatedAt: ts,
    });
    const rseOut = extractRelevantSegments([s1, s2, s3, sFar], { topK: 2, maxGapLines: 4 });
    expect(rseOut[0]!.chunk.metadata["rse_stitched"]).toBe(true);
    expect(rseOut[0]!.chunk.start_line).toBe(1);
    expect(rseOut[0]!.chunk.end_line).toBe(14);
    expect(rseOut[0]!.chunk.content).toContain("30 个工作日");
    expect(rseOut[0]!.chunk.content).toContain("每日万分之五");
    expect(rseOut[0]!.chunk.content).toContain("48 小时内书面通知");

    // 4. Citation-safe extractive contextual compression + VerbatimCitationGate integration
    const longChunk = makeEv(
      "long_1",
      [
        "背景介绍：本公司成立于 2010 年，总部位于上海。",
        "园区共有三栋办公楼及员工餐厅。",
        "核心规则：SKU-KB-003 故障码 ERR-NET-504 需在 15 分钟内切换至备用网关节点。",
        "企业年度团建通常安排在秋季举行。",
        "补充说明：切换后必须核对 BGP 路由收敛日志并回报值班群。",
        "访客停车需提前在前台登记车牌号码。",
      ].join("\n"),
      { docId: "ops_manual", score: 0.92, updatedAt: ts },
    );
    const compOut = compressEvidenceContext("SKU-KB-003 ERR-NET-504 怎么处理？", [longChunk], {
      triggerTokens: 10,
      targetRatio: 0.4,
      minSentencesPerChunk: 2,
    });
    const compressedText = String(compOut[0]!.chunk.metadata["compressed_content"] ?? "");
    expect(compressedText).toContain("ERR-NET-504");
    expect(compressedText.length).toBeLessThan(longChunk.chunk.content.length);

    const reg = new ChunkHandleRegistry({ previewChars: 2000 });
    const rendered = reg.formatSearchItem(compOut[0]!);
    expect(rendered["context_compressed"]).toBe(true);
    expect(rendered["content"]).toBe(compressedText);
    expect(rendered["full_chars"]).toBe(longChunk.chunk.content.length);

    const gate = new VerbatimCitationGate();
    const verified = gate.verify({
      answer: "请尽快切换备用网关。",
      citations: [
        {
          doc_id: "ops_manual",
          chunk_id: "long_1",
          verbatim_quote: "SKU-KB-003 故障码 ERR-NET-504 需在 15 分钟内切换至备用网关节点。",
          page_no: null,
          line_range: null,
        },
      ],
      evidencePool: new Map([["long_1", compOut[0]!]]),
    });
    expect(verified.length).toBe(1);

    // 5. Full SixStepRerankPipeline with pre-dedup + RSE + compression + LongContextReorder
    const seenCounts: number[] = [];
    const baseMock = new MockRerankerProvider();
    const countingReranker: RerankerProvider = {
      model_id: "counting-mock",
      async rerank(q, items, opts) {
        seenCounts.push(items.length);
        return baseMock.rerank(q, items, opts);
      },
    };
    const fullPipe = new SixStepRerankPipeline(countingReranker, {
      rerankCandidatePool: 15,
      enablePreRerankDedup: true,
      refinementMode: "rse",
      enableContextualCompression: true,
      compressionTriggerTokens: 10,
      scoreFloor: 0.05,
      enableLongContextReorder: true,
    });
    const dupS1 = createRetrievedEvidence({
      chunk: { ...s1.chunk, chunk_id: "d1::c1_dup" },
      score: s1.score,
      source_engine: s1.source_engine,
    });
    const finalItems = await fullPipe.execute(
      "合同交付周期与违约金",
      [[1.0, [s1, dupS1, s2, s3, longChunk]]],
      { topK: 3 },
    );
    expect(seenCounts).toEqual([4]);
    expect(finalItems.length).toBeGreaterThanOrEqual(1);
    expect(longContextReorder([s1, s2, s3, sFar]).map((e) => e.chunk.chunk_id)).toEqual([
      "d1::c1",
      "d1::c3",
      "d1::c9",
      "d1::c2",
    ]);
  });
});

describe("Stage 5 — Phase 5C & 5D: SPLADE Learned Sparse, ColBERT MaxSim & Config", () => {
  it("supports LearnedSparseRetriever (with Pre-Filtering), ColBERT MaxSim reranker & Stage 5 RAGSettings", async () => {
    const mockSparse: SparseVectorProvider = {
      model_id: "mock-splade-bge-m3",
      async encodeSparse(texts) {
        return texts.map((txt) => {
          const weights: Record<string, number> = {};
          const low = txt.toLowerCase();
          if (low.includes("sku-kb-003")) weights["sku-kb-003"] = 3.2;
          if (low.includes("退货") || low.includes("refund")) {
            weights["refund"] = 2.0;
            weights["policy"] = 1.1;
          }
          if (low.includes("机密")) weights["sku-kb-003"] = 5.0;
          return weights;
        });
      },
    };
    expect(sparseDotProduct({ a: 2, b: 1 }, { a: 3, c: 4 })).toBeCloseTo(6.0, 5);

    const sparseRet = new LearnedSparseRetriever(mockSparse);
    const ctxAdmin = new RequestContext({ tenant_id: "t1", user_id: "adm", acl_roles: ["admin"] });
    const ctxPub = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });

    const docPub = createDocument({
      doc_id: "doc_pub",
      tenant_id: "t1",
      title: "SKU-KB-003 退货政策",
      category: "support",
      content: "# 政策\nSKU-KB-003 支持 7 天退货。",
      acl_roles: ["public"],
    });
    const docSec = createDocument({
      doc_id: "doc_sec",
      tenant_id: "t1",
      title: "SKU-KB-003 机密成本",
      category: "finance",
      content: "# 机密\nSKU-KB-003 机密采购成本价。",
      acl_roles: ["finance"],
    });
    await sparseRet.indexDocument(ctxAdmin, docPub, chunkMarkdownDocument(docPub));
    await sparseRet.indexDocument(ctxAdmin, docSec, chunkMarkdownDocument(docSec));

    const pubHits = await sparseRet.retrieve(ctxPub, "SKU-KB-003 退货", {
      topK: 5,
      category: "support",
      metadataFilter: parseFilterGroup({
        predicates: [{ field: "doc_id", op: "eq", value: "doc_pub" }],
      }),
    });
    expect(pubHits.map((h) => h.chunk.doc_id)).toEqual(["doc_pub"]);
    expect(Number(pubHits[0]!.chunk.metadata["raw_sparse_score"])).toBeGreaterThan(0);

    // ColBERT MaxSim
    expect(
      colbertMaxsimScore(
        [
          [1, 0],
          [0, 1],
        ],
        [
          [1, 0],
          [0, 1],
        ],
      ),
    ).toBe(1.0);
    expect(
      colbertMaxsimScore(
        [
          [1, 0],
          [0, 1],
        ],
        [
          [1, 0],
          [1, 0],
        ],
      ),
    ).toBeCloseTo(0.5, 5);

    const mockTokenEnc: TokenVectorProvider = {
      model_id: "mock-colbert-v2",
      async encodeTokens(texts) {
        return texts.map((txt) => {
          const toks: number[][] = [];
          const low = txt.toLowerCase();
          if (low.includes("hnsw")) toks.push([1, 0, 0]);
          if (low.includes("pgvector")) toks.push([0, 1, 0]);
          if (toks.length === 0) toks.push([0, 0, 1]);
          return toks;
        });
      },
    };
    const colbertRr = new ColBERTLateInteractionReranker(mockTokenEnc);
    const evPart = makeEv("c_part", "HNSW index basics", { score: 0.9 });
    const evBoth = makeEv("c_both", "HNSW tuning for pgvector 16", { score: 0.6 });
    const evMiss = makeEv("c_miss", "unrelated HR guidelines", { score: 0.95 });
    const cbOut = await colbertRr.rerank("HNSW pgvector", [evPart, evBoth, evMiss], { topK: 3 });
    expect(cbOut.map((e) => e.chunk.chunk_id)).toEqual(["c_both", "c_part", "c_miss"]);
    expect(cbOut[0]!.score).toBe(1.0);
    expect(cbOut[1]!.score).toBeCloseTo(0.5, 5);

    const settings = new RAGSettings({
      rerank_candidate_pool: 20,
      post_retrieval_refinement: "rse",
      enable_pre_rerank_dedup: true,
      enable_contextual_compression: true,
      compression_trigger_tokens: 8000,
      max_chunks_per_doc: 2,
    });
    expect(settings.rerank_candidate_pool).toBe(20);
    expect(settings.post_retrieval_refinement).toBe("rse");
    expect(settings.max_chunks_per_doc).toBe(2);
  });
});
