/**
 * Offline unit & integration tests for Stage 2 (Phase 2A-2D): chunking & index enrichment.
 */

import { OpenAICompatibleConfig } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { DEFAULT_TENANT_ID, seedDocuments } from "../../src/data/seeding.js";
import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import { VectorSpaceProvenanceError } from "../../src/domain/errors.js";
import {
  LLMResponse,
  QueryRequestSchema,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type Chunk,
  type Document,
  type LLMRequest,
} from "../../src/domain/models.js";
import type { EmbeddingProvider, ModelProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider, MockRerankerProvider } from "../../src/gateway/mock-provider.js";
import { OpenAICompatibleRAGEmbedding } from "../../src/gateway/openai-compat.js";
import { AgenticRAGHarness } from "../../src/harness/loop.js";
import { chunkMarkdownDocument } from "../../src/ingestion/chunking.js";
import { VectorSpaceProvenanceGate } from "../../src/ingestion/embedding-guard.js";
import {
  CompositeChunkEnricher,
  ContextualRetrievalEnricher,
  Q2PMultiVectorEnricher,
  SummaryIndexingEnricher,
} from "../../src/ingestion/enricher.js";
import {
  chunkParentChild,
  chunkSentenceWindow,
  expandRetrievedContext,
} from "../../src/ingestion/hierarchical-chunker.js";
import { HybridDocumentParser } from "../../src/ingestion/parsers/hybrid-parser.js";
import { CoherenceSegmentMerger, SemanticChunker } from "../../src/ingestion/semantic-chunker.js";
import { ingestCatalogRows } from "../../src/ingestion/tabular-ingestor.js";
import {
  IngestionWorker,
  TenantIsolatedTaskQueue,
  createIngestionJob,
} from "../../src/ingestion/worker.js";
import { VerbatimCitationGate } from "../../src/retrieval/citation-gate.js";
import { FilterGroupSchema } from "../../src/retrieval/query-intelligence.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import { PageIndexTreeRetriever } from "../../src/storage/adapters/page-index.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../../src/storage/memory-store.js";
import { buildPgOrTsquery } from "../../src/storage/postgres/store.js";
import { SQLiteKnowledgeStore } from "../../src/storage/sqlite-store.js";

describe("Stage 2 (Phase 2A-2D): Chunking & Index Enrichment", () => {
  it("2A: uses index_text in seeding & memory lexical search and pushes down metadataFilter", async () => {
    const store = new InMemoryKnowledgeStore();
    const seenEmbedInputs: string[] = [];
    const base = new MockEmbeddingProvider({ dimension: 32 });
    const spyEmbedder: EmbeddingProvider = {
      model_id: base.model_id,
      dimension: base.dimension,
      embed: async (texts, opts) => {
        if (opts.role === "document") seenEmbedInputs.push(...texts);
        return base.embed(texts, opts);
      },
    };

    const doc = createDocument({
      doc_id: "doc_seed_idx",
      tenant_id: DEFAULT_TENANT_ID,
      title: "售后退换货总则",
      content: "## 运费承担\n质量问题由卖方全额承担往返运费。",
    });
    await seedDocuments({ docStore: store, vectorIndex: store, embedding: spyEmbedder, documents: [doc] });
    expect(seenEmbedInputs.length).toBeGreaterThan(0);
    expect(seenEmbedInputs[0]).toContain("[上下文路径:");

    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u1",
      acl_roles: ["public"],
    });
    await ingestCatalogRows({
      ctx,
      docId: "doc_cat_push",
      title: "价格目录",
      rows: [
        { sku: "SKU-A", name: "网关A", price: "199", region: "cn" },
        { sku: "SKU-B", name: "网关B", price: "999", region: "us" },
      ],
      docStore: store,
      vectorIndex: store,
      embedding: base,
      scalarCols: ["price", "region"],
    });
    const flt = FilterGroupSchema.parse({
      logic: "AND",
      predicates: [{ field: "attr.price", op: "lte", value: 300 }],
    });
    const hits = await store.searchHybrid(ctx, "网关", null, { topK: 5, metadataFilter: flt });
    expect(hits.length).toBe(1);
    expect(hits[0]!.chunk.content).toContain("SKU-A");
  });

  it("2A: pushes down SQLite metadataFilter and supports full_authorized dense scan for older docs", async () => {
    const store = new SQLiteKnowledgeStore(":memory:", {
      maxDenseScan: 50,
      denseScanMode: "full_authorized",
    });
    const embedder = new MockEmbeddingProvider({ dimension: 32 });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u1",
      acl_roles: ["public"],
    });

    try {
      const now = Date.now();
      const oldDoc = createDocument({
        doc_id: "doc_oldest",
        tenant_id: DEFAULT_TENANT_ID,
        title: "历史架构",
        content: "超低功耗休眠协议核心指标",
        updated_at: new Date(now - 300 * 86_400_000),
      });
      const oldVec = (await embedder.embed(["超低功耗休眠协议核心指标"], { role: "document" }))[0]!;
      const oldChunk = createChunk({
        chunk_id: "doc_oldest::c1",
        doc_id: "doc_oldest",
        tenant_id: DEFAULT_TENANT_ID,
        title: oldDoc.title,
        content: oldDoc.content,
        index_text: oldDoc.content,
        updated_at: oldDoc.updated_at,
        embedding: oldVec,
        metadata: { attrs: { tier: "gold", price: 120 } },
      });
      await store.upsertDocument(oldDoc, [oldChunk]);

      for (let i = 0; i < 55; i += 1) {
        const d = createDocument({
          doc_id: `doc_recent_${String(i).padStart(2, "0")}`,
          tenant_id: DEFAULT_TENANT_ID,
          title: `日常公告 ${i}`,
          content: `普通办公通知编号 ${i}`,
          updated_at: new Date(now - i * 60_000),
        });
        const v = (await embedder.embed([d.content], { role: "document" }))[0]!;
        const ch = createChunk({
          chunk_id: `${d.doc_id}::c1`,
          doc_id: d.doc_id,
          tenant_id: DEFAULT_TENANT_ID,
          title: d.title,
          content: d.content,
          index_text: d.content,
          updated_at: d.updated_at,
          embedding: v,
          metadata: { attrs: { tier: "silver", price: 800 } },
        });
        await store.upsertDocument(d, [ch]);
      }

      const flt = FilterGroupSchema.parse({
        logic: "AND",
        predicates: [{ field: "attr.price", op: "lte", value: 200 }],
      });
      const hits = await store.searchHybrid(ctx, "zzz_no_lexical_hit", oldVec, {
        topK: 3,
        metadataFilter: flt,
      });
      expect(hits.length).toBe(1);
      expect(hits[0]!.chunk.doc_id).toBe("doc_oldest");
    } finally {
      store.close();
    }
  });

  it("2A: builds safe PG OR tsquery, enforces asymmetric embedding prefixes/batching and bilingual query-role provenance", async () => {
    const expr = buildPgOrTsquery("请问一下 ERR-SYS-402 怎么排查？'; DROP TABLE chunks;--");
    expect(expr).toContain(" | ");
    expect(expr).toContain("err_sys_402");
    expect(expr).not.toContain("'");
    expect(expr).not.toContain(";");

    const capturedBatches: string[][] = [];
    const cfg = new OpenAICompatibleConfig({
      apiKey: "test-key",
      baseUrl: "https://api.example.test/v1",
      embeddingModel: "bge-m3-test",
    });
    const emb = new OpenAICompatibleRAGEmbedding(cfg, {
      dimension: 4,
      queryInstruction: "Query: ",
      documentInstruction: "Doc: ",
      batchSize: 2,
      maxInputChars: 64,
      transport: async (req) => {
        const body = JSON.parse(String(req.body ?? "{}")) as { input: string[] };
        capturedBatches.push(body.input);
        return new Response(
          JSON.stringify({
            data: body.input.map((_, i) => ({ index: i, embedding: [0.25, 0.25, 0.25, 0.25] })),
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    try {
      const longQ = `third query ${"x".repeat(100)}`;
      const vecsQ = await emb.embed(["hello world", "second query", longQ], { role: "query" });
      const vecsD = await emb.embed(["doc body"], { role: "document" });
      expect(vecsQ.length).toBe(3);
      expect(vecsD.length).toBe(1);
      expect(capturedBatches.map((b) => b.length)).toEqual([2, 1, 1]);
      expect(capturedBatches[0]![0]).toBe("Query: hello world");
      expect(capturedBatches[1]![0]!.length).toBe(64);
      expect(capturedBatches[2]![0]).toBe("Doc: doc body");
    } finally {
      await emb.close();
    }

    const base = new MockEmbeddingProvider({ dimension: 32 });
    const gate = new VectorSpaceProvenanceGate();
    const baseline = await gate.captureFingerprint(base);
    expect(baseline.query_probe_vectors?.length).toBe(8);

    const driftedQueryEmbedder: EmbeddingProvider = {
      model_id: base.model_id,
      dimension: base.dimension,
      embed: async (texts, opts) => {
        const vecs = await base.embed(texts, opts);
        return opts.role === "query" ? vecs.map((v) => v.map((x) => -x)) : vecs;
      },
    };
    await expect(gate.verifyCompatible(driftedQueryEmbedder, baseline)).rejects.toThrow(
      VectorSpaceProvenanceError,
    );
  });

  it("2A: splits code by top-level declarations with overlap=0, protects LaTeX, and supports prose overlap & cross-page", () => {
    const doc = createDocument({
      doc_id: "doc_ast_latex",
      tenant_id: DEFAULT_TENANT_ID,
      title: "算法与公式说明",
      content: [
        "## 1. TypeScript 代码",
        "```ts",
        "export function alpha(firstValue: number, secondValue: number): number {",
        "  const intermediateSum = firstValue + secondValue + 100;",
        "  const normalizedResult = intermediateSum * 2;",
        "  return normalizedResult;",
        "}",
        "",
        "export function beta(inputMetric: number, scaleFactor: number): number {",
        "  const scaledOutput = inputMetric * scaleFactor + 42;",
        "  const adjustedValue = scaledOutput - 1;",
        "  return adjustedValue;",
        "}",
        "```",
        "",
        "## 2. 数学公式",
        "$$",
        "\\mathcal{L}(\\theta) = \\sum_{i=1}^{N} (y_i - f_\\theta(x_i))^2",
        "$$",
        "",
        "## 3. 中文长段落",
        "<!-- page:1 -->",
        "第一段说明企业多租户架构的核心设计原则，包含严格的租户隔离机制，以及完整的审计追踪能力。",
        "",
        "<!-- page:2 -->",
        "第二段继续阐述在跨页文档场景下如何避免自然段被硬性截断，从而保持语义完整性。",
      ].join("\n"),
    });

    const chunks = chunkMarkdownDocument(doc, {
      maxTokens: 70,
      overlapTokens: 12,
      splitOnPageBoundary: false,
    });
    const codeChunks = chunks.filter((c) => c.content.includes("```ts"));
    expect(codeChunks.length).toBe(2);
    expect(codeChunks[0]!.content).toContain("function alpha");
    expect(codeChunks[0]!.content).not.toContain("function beta");
    expect(codeChunks[1]!.content).toContain("function beta");
    expect(codeChunks[1]!.content).not.toContain("function alpha");

    const latexChunks = chunks.filter((c) => c.content.includes("\\mathcal{L}"));
    expect(latexChunks.length).toBe(1);
    expect((latexChunks[0]!.content.match(/\$\$/g) ?? []).length).toBe(2);
  });

  it("2B: supports Parent-Child, Sentence-Window, and auto-expansion inside AgenticRAGHarness", async () => {
    const longContract = createDocument({
      doc_id: "doc_contract",
      tenant_id: DEFAULT_TENANT_ID,
      title: "服务合同条款",
      content:
        "# 服务合同条款\n\n" +
        "## 1. 违约赔偿与免责\n" +
        "甲方须在收到正式书面验收单后三十个工作日内支付全部合同款项。" +
        "若甲方逾期付款超过十五日，每日需按应付未付金额的万分之五支付违约金。" +
        "因不可抗力（如地震、台风、政府管制）导致履约延迟的，双方均不承担违约责任。" +
        "任何一方主张不可抗力免责，必须在事件发生后七十二小时内书面通知对方并提供官方证明文件。",
    });

    const pcChunks = chunkParentChild(longContract, {
      parentMaxTokens: 300,
      childMaxTokens: 50,
      childOverlapTokens: 8,
    });
    const bodyChildren = pcChunks.filter((c) => c.parent_chunk_id === "doc_contract::p002");
    expect(bodyChildren.length).toBeGreaterThanOrEqual(2);

    const folded = expandRetrievedContext([
      createRetrievedEvidence({ chunk: bodyChildren[0]!, score: 0.72 }),
      createRetrievedEvidence({ chunk: bodyChildren[1]!, score: 0.91 }),
    ]);
    expect(folded.length).toBe(1);
    expect(folded[0]!.score).toBe(0.91);
    expect(folded[0]!.chunk.chunk_id).toBe("doc_contract::p002");
    expect(folded[0]!.chunk.content).toContain("七十二小时内书面通知对方");

    const swChunks = chunkSentenceWindow(longContract, { windowSentences: 1 });
    expect(swChunks.length).toBeGreaterThanOrEqual(3);
    const expandedSw = expandRetrievedContext([
      createRetrievedEvidence({ chunk: swChunks[1]!, score: 0.88 }),
    ]);
    expect(expandedSw[0]!.chunk.content.length).toBeGreaterThan(swChunks[1]!.content.length);

    // End-to-end inside AgenticRAGHarness
    const store = new InMemoryKnowledgeStore();
    const queue = new TenantIsolatedTaskQueue();
    const embedder = new MockEmbeddingProvider({ dimension: 32 });
    const worker = new IngestionWorker({
      queue,
      parser: new HybridDocumentParser(),
      embedding: embedder,
      docStore: store,
      vectorIndex: store,
      chunkStrategy: "parent_child",
      chunkMaxTokens: 300,
    });
    const job = createIngestionJob({
      tenant_id: DEFAULT_TENANT_ID,
      doc_id: longContract.doc_id,
      title: longContract.title,
      filename: "contract.md",
      raw_bytes: Buffer.from(longContract.content, "utf8"),
    });
    queue.enqueue(job);
    const res = await worker.processJob(job.job_id);
    expect(res?.action).toBe("indexed");

    let turns = 0;
    const model: ModelProvider = {
      model_id: "mock-pc",
      generate: async (req: LLMRequest) => {
        turns += 1;
        if (turns === 1) {
          return new LLMResponse({
            tool_calls: [{ call_id: "tc1", name: "kb_search", arguments: { query: "逾期付款违约金" } }],
            model_id: "mock-pc",
          });
        }
        const toolMsg = [...req.messages].reverse().find((m) => m.role === "tool");
        const parsed = JSON.parse(toolMsg?.content ?? "{}") as {
          items: Array<{ doc_id: string; chunk_id: string }>;
        };
        const first = parsed.items[0]!;
        return new LLMResponse({
          content: "逾期付款每日按万分之五支付违约金，不可抗力需在七十二小时内书面通知。",
          citations: [
            {
              doc_id: first.doc_id,
              chunk_id: first.chunk_id,
              verbatim_quote: "必须在事件发生后七十二小时内书面通知对方",
            },
          ],
          model_id: "mock-pc",
        });
      },
    };

    const harness = new AgenticRAGHarness({
      llm: model,
      embedding: embedder,
      reranker: new MockRerankerProvider(),
      docStore: store,
      vectorIndex: store,
      spillStore: new InMemoryBlobSpillStore(),
      eventStore: new InMemoryEventStore(),
    });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_pc",
      acl_roles: ["public"],
    });
    const resp = await runWithRequestContext(ctx, () =>
      harness.run(QueryRequestSchema.parse({ question: "逾期付款怎么算违约金？", mode: "deep" })),
    );
    expect(resp.refused).toBe(false);
    expect(resp.citations[0]?.chunk_id).toContain("::p");
  });

  it("2C: runs Contextual Retrieval (Prompt Cache), Summary Indexing, Q2P Multi-Vector & aux rebuild", async () => {
    const capturedCacheKeys: Array<string | null> = [];
    const enrichModel: ModelProvider = {
      model_id: "mock-cheap-enricher",
      generate: async (req: LLMRequest) => {
        capturedCacheKeys.push(req.prompt_cache_key);
        expect(req.messages[0]?.pinned).toBe(true);
        return new LLMResponse({
          content: "该切片出自《边缘网关手册》，描述 GW-03 网关的供电与节点上限规范。",
          model_id: "mock-cheap-enricher",
        });
      },
    };

    const enricher = new CompositeChunkEnricher([
      new ContextualRetrievalEnricher(enrichModel),
      new SummaryIndexingEnricher({
        summarizer: async (_d: Document, ch: Chunk) => `摘要：GW-03 规范（${ch.content.length}字）`,
      }),
      new Q2PMultiVectorEnricher({
        questionGenerator: async () => ["GW-03 最多能挂载多少个节点？", "GW-03 支持哪些供电方式？"],
        maxQuestions: 2,
      }),
    ]);

    const store = new InMemoryKnowledgeStore();
    const queue = new TenantIsolatedTaskQueue();
    const embedder = new MockEmbeddingProvider({ dimension: 32 });
    const tree = new PageIndexTreeRetriever();
    const graph = new LightweightGraphRAGRetriever();

    const worker = new IngestionWorker({
      queue,
      parser: new HybridDocumentParser(),
      embedding: embedder,
      docStore: store,
      vectorIndex: store,
      enricher,
      auxIndexers: [tree, graph],
    });

    const docText = "## 1. GW-03 规格\n单台 GW-03 支持 PoE 或 DC 24V 供电，兼容 PROTO-2 总线，最多挂载 200 个节点。";
    const job = createIngestionJob({
      tenant_id: DEFAULT_TENANT_ID,
      doc_id: "doc_gw03",
      title: "边缘网关手册",
      filename: "gw03.md",
      raw_bytes: Buffer.from(docText, "utf8"),
    });
    queue.enqueue(job);
    const res = await worker.processJob(job.job_id);
    expect(res?.action).toBe("indexed");
    expect(res?.chunks).toBe(3);
    expect(capturedCacheKeys.every((k) => k?.startsWith("ctx_ret:doc_gw03:"))).toBe(true);

    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_c",
      acl_roles: ["public"],
    });
    const stored = await store.getDocumentChunks(ctx, "doc_gw03");
    const parentCh = stored.find((c) => c.parent_chunk_id === null)!;
    const q2pChildren = stored.filter((c) => c.parent_chunk_id === parentCh.chunk_id);
    expect(q2pChildren.length).toBe(2);
    expect(parentCh.index_text).toContain("[摘要:");
    expect(parentCh.content).not.toContain("[文档语境:");

    const folded = expandRetrievedContext([
      createRetrievedEvidence({ chunk: q2pChildren[0]!, score: 0.95 }),
    ]);
    expect(folded[0]!.chunk.chunk_id).toBe(parentCh.chunk_id);
    const gate = new VerbatimCitationGate();
    const verified = gate.verify({
      answer: "GW-03 最多挂载 200 个节点。",
      citations: [
        { doc_id: "doc_gw03", chunk_id: parentCh.chunk_id, verbatim_quote: "最多挂载 200 个节点" },
      ],
      evidencePool: new Map([[folded[0]!.chunk.chunk_id, folded[0]!]]),
    });
    expect(verified.length).toBe(1);

    expect((await tree.retrieve(ctx, "GW-03 供电")).length).toBeGreaterThanOrEqual(1);
    expect((await graph.retrieve(ctx, "GW-03")).length).toBeGreaterThanOrEqual(1);

    const freshTree = new PageIndexTreeRetriever();
    const freshGraph = new LightweightGraphRAGRetriever();
    expect(await freshTree.rebuildFromStore(store, ctx)).toBe(1);
    expect(await freshGraph.rebuildFromStore(store, ctx)).toBe(1);

    // Cross-role GraphRAG community buckets preserve ACL isolation
    const ctxAdmin = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "admin",
      acl_roles: ["public", "finance", "hr"],
    });
    const dFin = createDocument({
      doc_id: "doc_fin",
      tenant_id: DEFAULT_TENANT_ID,
      title: "财务规范",
      content: "ITEM-100 财务底价与毛利审批规范。",
      acl_roles: ["finance"],
    });
    const dHr = createDocument({
      doc_id: "doc_hr",
      tenant_id: DEFAULT_TENANT_ID,
      title: "人事规范",
      content: "ITEM-100 研发团队绩效考核规范。",
      acl_roles: ["hr"],
    });
    await freshGraph.indexDocument(ctxAdmin, dFin, chunkMarkdownDocument(dFin));
    await freshGraph.indexDocument(ctxAdmin, dHr, chunkMarkdownDocument(dHr));

    const ctxFin = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_fin",
      acl_roles: ["finance"],
    });
    const finComms = await freshGraph.globalSearch(ctxFin, "ITEM-100 规范");
    expect(finComms.length).toBeGreaterThanOrEqual(1);
    expect(finComms.every((c) => c.summary.includes("财务底价") && !c.summary.includes("绩效考核"))).toBe(
      true,
    );
  });

  it("2D: splits headingless transcript at semantic valleys and merges coherent short fragments", async () => {
    const topicEmbedder: EmbeddingProvider = {
      model_id: "mock-topic",
      dimension: 3,
      embed: async (texts) =>
        texts.map((t) => {
          if (t.includes("咖啡") || t.includes("烘焙")) return [1, 0, 0];
          if (t.includes("数据库") || t.includes("索引")) return [0, 1, 0];
          return [0, 0, 1];
        }),
    };

    const transcript = createDocument({
      doc_id: "doc_interview",
      tenant_id: DEFAULT_TENANT_ID,
      title: "访谈逐字稿",
      content:
        "我们今天先聊精品咖啡豆的产地与风味差异。" +
        "浅度烘焙的咖啡通常带有明亮的柑橘与花香调性。" +
        "接下来切换到后端数据库架构话题。" +
        "在高并发场景下合理的数据库索引能显著降低查询延迟。",
    });
    const sem = new SemanticChunker(topicEmbedder, {
      minTokens: 16,
      maxTokens: 200,
      breakpointPercentile: 35.0,
    });
    const semChunks = await sem.chunkDocument(transcript);
    expect(semChunks.length).toBe(2);
    expect(semChunks[0]!.content).toContain("咖啡");
    expect(semChunks[0]!.content).not.toContain("数据库");
    expect(semChunks[1]!.content).toContain("数据库");
    expect(semChunks.every((c) => transcript.content.includes(c.content))).toBe(true);

    const merger = new CoherenceSegmentMerger(
      {
        scoreCoherence: async (a, b) => (a.includes("咖啡") && b.includes("烘焙") ? 0.9 : 0.1),
      },
      { minTokens: 40, maxTokens: 200, coherenceThreshold: 0.65 },
    );
    const frags = [
      createChunk({
        chunk_id: "d::1",
        doc_id: "d",
        tenant_id: DEFAULT_TENANT_ID,
        section_path: "S",
        content: "精品咖啡产地介绍。",
      }),
      createChunk({
        chunk_id: "d::2",
        doc_id: "d",
        tenant_id: DEFAULT_TENANT_ID,
        section_path: "S",
        content: "浅度烘焙凸显花香。",
      }),
      createChunk({
        chunk_id: "d::3",
        doc_id: "d",
        tenant_id: DEFAULT_TENANT_ID,
        section_path: "S",
        content: "完全无关的数据库段落。",
      }),
    ];
    const merged = await merger.mergeChunks(frags);
    expect(merged.length).toBe(2);
    expect(merged[0]!.metadata["nsp_merged"]).toBe(true);
    expect(merged[0]!.content).toContain("浅度烘焙凸显花香");
  });
});
