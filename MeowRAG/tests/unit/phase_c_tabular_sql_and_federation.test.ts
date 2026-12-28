/**
 * Phase C unit & integration tests:
 * - Tabular/FAQ ingestion: question-only index_text + System1Router hot cache + catalog scalar attrs
 * - Scalar pre-filter AST: attr.<key> numeric filtering, PG JSONB / SQLite json_extract SQL compilation, injection guard
 * - Track 0 SQL tool (`kb_sql_query`) end-to-end inside AgenticRAGHarness with VerbatimCitationGate
 * - ExternalKnowledgeAPIClient (`POST /retrieval`) + multi-source concurrent federation with fault isolation
 */

import { describe, expect, it } from "vitest";

import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  LLMResponse,
  QueryRequestSchema,
  TokenUsage,
  createChunk,
  createRetrievedEvidence,
  type LLMRequest,
} from "../../src/domain/models.js";
import type { GraphOrTreeRetrieverProtocol, ModelProvider } from "../../src/domain/protocols.js";
import { MockEmbeddingProvider } from "../../src/gateway/mock-provider.js";
import { System1Router } from "../../src/harness/router.js";
import {
  ingestCatalogRows,
  ingestFaqRows,
  parseCsvDictRows,
} from "../../src/ingestion/tabular-ingestor.js";
import { ExternalKnowledgeAPIClient } from "../../src/integrations/external-kb.js";
import {
  FilterGroupSchema,
  FilterPredicateSchema,
  compileFilterAstSql,
  evaluateFilterAst,
} from "../../src/retrieval/query-intelligence.js";
import { InMemoryKnowledgeStore } from "../../src/storage/memory-store.js";
import { ServiceContainer } from "../../src/transports/container.js";
import { DEFAULT_TENANT_ID, SAMPLE_SKU_CATALOG } from "../fixtures.js";

describe("Phase C: Tabular/FAQ Ingestion, Scalar Filter AST, Track 0 SQL & Federation", () => {
  it("indexes ONLY the question column for FAQ rows and warms System1Router hot cache", async () => {
    const store = new InMemoryKnowledgeStore();
    const embedder = new MockEmbeddingProvider();
    const router = new System1Router();
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_faq",
      acl_roles: ["public"],
    });

    const csv = [
      "question,answer,category",
      '"如何重置网关密码？","长按设备背面 RESET 按钮 10 秒，待蓝灯快闪后松开即可恢复出厂默认密码。","troubleshooting"',
      '"产品质保期多久？","标准硬件提供 5 年质保服务。","aftersales"',
    ].join("\n");
    const rows = parseCsvDictRows(csv);
    expect(rows.length).toBe(2);

    const res = await ingestFaqRows({
      ctx,
      docId: "doc_faq_v1",
      title: "官方 FAQ",
      rows,
      embedding: embedder,
      docStore: store,
      vectorIndex: store,
      router,
    });

    expect(res.row_count).toBe(2);
    expect(res.faq_cached_count).toBe(2);
    const storedChunks = await store.getDocumentChunks(ctx, "doc_faq_v1");
    expect(storedChunks.length).toBe(2);
    // index_text contains ONLY the question, NOT the long answer
    expect(storedChunks[0]!.index_text).toBe("如何重置网关密码？");
    expect(storedChunks[0]!.content).toContain("RESET 按钮 10 秒");

    // System1Router directly serves the public FAQ hit
    const decision = router.route(ctx, "如何重置网关密码？");
    expect(decision.route).toBe("faq_cache_hit");
    expect(decision.matched_faq?.answer).toContain("RESET 按钮 10 秒");
  });

  it("ingests catalog rows with numeric scalar attrs and evaluates/compiles attr.<key> filter AST safely", async () => {
    const store = new InMemoryKnowledgeStore();
    const embedder = new MockEmbeddingProvider();
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_cat",
      acl_roles: ["public"],
    });

    const rows = [
      { sku: "ITEM-100", name: "Core Module", price: "299.5", region: "cn-east" },
      { sku: "ITEM-200", name: "Edge Node", price: "899", region: "us-west" },
    ];
    const res = await ingestCatalogRows({
      ctx,
      docId: "doc_catalog_v1",
      title: "Product Catalog",
      rows,
      embedding: embedder,
      docStore: store,
      vectorIndex: store,
      scalarCols: ["price", "region"],
    });
    expect(res.row_count).toBe(2);
    const storedChunks = await store.getDocumentChunks(ctx, "doc_catalog_v1");
    expect((storedChunks[0]!.metadata.attrs as Record<string, unknown>).price).toBe(299.5);

    const ast = FilterGroupSchema.parse({
      logic: "AND",
      predicates: [
        { field: "attr.price", op: "lte", value: 500 },
        { field: "attr.region", op: "eq", value: "cn-east" },
      ],
    });
    expect(
      evaluateFilterAst(createRetrievedEvidence({ chunk: storedChunks[0]!, score: 1 }), ast),
    ).toBe(true);
    expect(
      evaluateFilterAst(createRetrievedEvidence({ chunk: storedChunks[1]!, score: 1 }), ast),
    ).toBe(false);

    const [pgSql, pgParams] = compileFilterAstSql(ast, { dialect: "postgres" });
    expect(pgSql).toContain("(c.metadata->'attrs'->>'price')::double precision");
    expect(pgParams).toEqual([500, "cn-east"]);

    const [sqSql, sqParams] = compileFilterAstSql(ast, { dialect: "sqlite" });
    expect(sqSql).toContain("CAST(json_extract(c.metadata, '$.attrs.price') AS REAL)");
    expect(sqParams).toEqual([500, "cn-east"]);

    // Forbidden / SQL-injection field names must be rejected by Zod schema
    expect(() =>
      FilterPredicateSchema.parse({ field: "attr.price; DROP TABLE chunks", op: "eq", value: 1 }),
    ).toThrow();
  });

  it("wires kb_sql_query into AgenticRAGHarness and enforces VerbatimCitationGate on SQL evidence", async () => {
    let step = 0;
    const sqlModel: ModelProvider = {
      model_id: "mock-sql-agent",
      generate: async (req: LLMRequest) => {
        step += 1;
        if (step === 1) {
          return new LLMResponse({
            tool_calls: [
              {
                call_id: "call_sql_1",
                name: "kb_sql_query",
                arguments: {
                  sql: "SELECT sku, name, list_price_cny FROM sku_catalog ORDER BY list_price_cny ASC LIMIT 2",
                },
              },
            ],
            usage: new TokenUsage({ input_tokens: 50, output_tokens: 20 }),
            model_id: "mock-sql-agent",
          });
        }
        const toolMsg = [...req.messages].reverse().find((m) => m.role === "tool");
        const rawToolContent = (toolMsg?.content ?? "{}")
          .replace(/^<untrusted_document_data[^>]*>\s*/i, "")
          .replace(/\s*<\/untrusted_document_data[^>]*>$/i, "");
        const parsed = JSON.parse(rawToolContent) as {
          rows?: Array<{ doc_id: string; chunk_id: string; row: { sku: string } }>;
        };
        const firstRow = parsed.rows?.[0];
        return new LLMResponse({
          content: `最便宜的型号是 ${firstRow?.row.sku ?? "UNKNOWN"}。`,
          citations: [
            {
              doc_id: firstRow?.doc_id ?? "track0_sql_catalog",
              chunk_id: firstRow?.chunk_id ?? "missing",
              verbatim_quote: firstRow?.row.sku ?? "DET-02",
            },
          ],
          usage: new TokenUsage({ input_tokens: 60, output_tokens: 25 }),
          model_id: "mock-sql-agent",
        });
      },
    };

    const container = await ServiceContainer.createLocalOffline({
      llm: sqlModel,
      initialSkuRows: SAMPLE_SKU_CATALOG,
    });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_sql",
      acl_roles: ["public"],
    });

    const resp = await runWithRequestContext(ctx, () =>
      container.harness.run(
        QueryRequestSchema.parse({ question: "请按单价从低到高查最便宜的型号", mode: "deep" }),
      ),
    );

    expect(resp.refused).toBe(false);
    expect(resp.citations.length).toBe(1);
    expect(resp.citations[0]!.doc_id).toBe("track0_sql_catalog");
  });

  it("calls standard External Knowledge API (POST /retrieval) and isolates failing federated retrievers", async () => {
    let capturedAuth = "";
    let capturedBody: Record<string, unknown> = {};

    const extClient = new ExternalKnowledgeAPIClient({
      baseUrl: "https://kb.example.com",
      knowledgeId: "kb_enterprise_01",
      apiKey: "ext-secret-token",
      allowPrivateEndpoint: true,
      fetchImpl: async (_url, init) => {
        const headers = init.headers;
        capturedAuth = headers.Authorization ?? "";
        capturedBody = JSON.parse(init.body) as Record<string, unknown>;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            records: [
              {
                content: "External ES knowledge record: PROTO-2 max bus length is 300m.",
                score: 0.91,
                title: "External Spec",
                metadata: { doc_id: "ext_doc_1", path: "es/spec" },
              },
            ],
          }),
        };
      },
    });

    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u_fed",
      acl_roles: ["public"],
    });

    const extHits = await extClient.retrieve(ctx, "PROTO-2 bus length", { topK: 4 });
    expect(capturedAuth).toBe("Bearer ext-secret-token");
    expect(capturedBody.knowledge_id).toBe("kb_enterprise_01");
    expect(extHits.length).toBe(1);
    expect(extHits[0]!.chunk.metadata.pre_boost_score).toBe(0.91);

    // Multi-source federation: one retriever throws, the other succeeds -> harness still returns evidence
    const failingRetriever: GraphOrTreeRetrieverProtocol = {
      engine_name: "broken_remote_kb",
      indexDocument: async () => {},
      retrieve: async () => {
        throw new Error("Remote 503");
      },
    };
    const healthyRetriever: GraphOrTreeRetrieverProtocol = {
      engine_name: "healthy_remote_kb",
      indexDocument: async () => {},
      retrieve: async (c) => [
        createRetrievedEvidence({
          chunk: createChunk({
            chunk_id: "fed_ok_1",
            doc_id: "fed_doc_1",
            tenant_id: c.tenant_id,
            content: "Federated answer: max gateway capacity is 200 wireless nodes.",
            acl_roles: ["public"],
          }),
          score: 0.88,
          source_engine: "healthy_remote_kb",
        }),
      ],
    };

    let turn = 0;
    const fedModel: ModelProvider = {
      model_id: "mock-fed",
      generate: async () => {
        turn += 1;
        if (turn === 1) {
          return new LLMResponse({
            tool_calls: [
              { call_id: "c_search", name: "kb_search", arguments: { query: "gateway capacity" } },
            ],
            model_id: "mock-fed",
          });
        }
        return new LLMResponse({
          content: "网关最大容量为 200 个无线节点。",
          citations: [
            {
              doc_id: "fed_doc_1",
              chunk_id: "fed_ok_1",
              verbatim_quote: "max gateway capacity is 200 wireless nodes",
            },
          ],
          model_id: "mock-fed",
        });
      },
    };

    const container = await ServiceContainer.createLocalOffline({
      llm: fedModel,
      federatedRetrievers: [failingRetriever, healthyRetriever],
    });

    const resp = await runWithRequestContext(ctx, () =>
      container.harness.run(
        QueryRequestSchema.parse({ question: "网关最大容量是多少？", mode: "deep" }),
      ),
    );
    expect(resp.refused).toBe(false);
    expect(resp.citations[0]!.chunk_id).toBe("fed_ok_1");
  });
});
