/**
 * Stage 8 (Phase 8A-8E) Offline Unit & Integration Tests:
 * - Phase 8A: Standalone pure-algorithm OkapiBM25Index + GraphRAG path pruner & kb_graph_global tool.
 * - Phase 8B: Text2SQL SchemaFormulaRegistry + zero-eval ChainOfTableExecutor + multi-table SQL track.
 * - Phase 8C: CRAGController + SelfRAGReflector + dual-trigger ActiveFLARERetriever + TCRAGExecutionStack.
 * - Phase 8D: Loose-coupled RemoteOntologyClient (protocol + pre_boost_score + fail-closed action validation).
 * - Phase 8E: Offline RAFT SFT & Search-R1 RL trajectory builders + JSONL export.
 */

import { describe, expect, it } from "vitest";

import { DEFAULT_TENANT_ID } from "../../src/data/seeding.js";
import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import {
  LLMResponse,
  QueryRequestSchema,
  TokenUsage,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type LLMRequest,
} from "../../src/domain/models.js";
import {
  MockEmbeddingProvider,
  MockLLMProvider,
  MockRerankerProvider,
} from "../../src/gateway/mock-provider.js";
import {
  ActiveFLARERetriever,
  CRAGController,
  SelfRAGReflector,
  TCRAGExecutionStack,
} from "../../src/harness/agentic-paradigms.js";
import { AgenticRAGHarness } from "../../src/harness/loop.js";
import {
  buildRaftDataset,
  buildSearchR1Trajectories,
  exportJsonlRecords,
} from "../../src/evals/training-export.js";
import { RemoteOntologyClient } from "../../src/integrations/ontology-client.js";
import type { RunTraceRecord } from "../../src/observability/flywheel.js";
import { createOptionalPluginRegistry } from "../../src/plugins.js";
import { OkapiBM25Index } from "../../src/retrieval/bm25.js";
import { SafeReadOnlySQLTrack } from "../../src/retrieval/sql-track.js";
import {
  ChainOfTableExecutor,
  SchemaFormulaRegistry,
} from "../../src/retrieval/text2sql-rag.js";
import { LightweightGraphRAGRetriever } from "../../src/storage/adapters/graph-rag.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../../src/storage/memory-store.js";

describe("Stage 8: BM25, GraphRAG Pruning, Text2SQL, Agentic Paradigms, RemoteOntology & Training Export", () => {
  it("Phase 8A: OkapiBM25Index ACL pre-filtering + GraphRAG path pruning + kb_graph_global tool", async () => {
    const bm25 = new OkapiBM25Index();
    const ch1 = createChunk({
      chunk_id: "d1::c1",
      doc_id: "d1",
      tenant_id: "tenant_a",
      title: "Fault Guide",
      content: "ERR-SYS-402 总线电压异常请检查供电模块。",
      acl_roles: ["engineer"],
      metadata: { category: "ops" },
    });
    const ch2 = createChunk({
      chunk_id: "d2::c1",
      doc_id: "d2",
      tenant_id: "tenant_a",
      title: "General Notice",
      content: "公司常规行政通知与考勤说明。".repeat(20),
      acl_roles: ["public"],
      metadata: { category: "hr" },
    });
    const chOther = createChunk({
      chunk_id: "d3::c1",
      doc_id: "d3",
      tenant_id: "tenant_b",
      title: "Other Tenant",
      content: "ERR-SYS-402 另一租户绝密内容",
      acl_roles: ["public"],
    });
    bm25.upsertChunks([ch1, ch2, chOther]);

    const engCtx = new RequestContext({
      tenant_id: "tenant_a",
      user_id: "u1",
      acl_roles: ["engineer", "public"],
    });
    const pubCtx = new RequestContext({
      tenant_id: "tenant_a",
      user_id: "u2",
      acl_roles: ["public"],
    });

    const hitsEng = bm25.search(engCtx, "ERR-SYS-402 供电模块", { topK: 5 });
    expect(hitsEng.length).toBeGreaterThanOrEqual(1);
    expect(hitsEng[0]?.chunk.chunk_id).toBe("d1::c1");
    expect(hitsEng.every((h) => h.chunk.tenant_id === "tenant_a")).toBe(true);

    const hitsPub = bm25.search(pubCtx, "ERR-SYS-402 供电模块", { topK: 5 });
    expect(hitsPub.every((h) => h.chunk.chunk_id !== "d1::c1")).toBe(true);

    expect(bm25.removeDocument("tenant_a", "d1")).toBe(1);
    expect(bm25.search(engCtx, "ERR-SYS-402", { topK: 5 })).toEqual([]);

    // GraphRAG path pruner & kb_graph_global inside AgenticRAGHarness
    const graph = new LightweightGraphRAGRetriever({ maxNeighborsPerHop: 2 });
    const doc = createDocument({
      doc_id: "doc_g1",
      tenant_id: DEFAULT_TENANT_ID,
      title: "System Topology",
      content: "核心控制器 CTL-02 通过 PROTO-CAN 连接传感器 ERR-SYS-402 与 MOD-A1、MOD-A2、MOD-A3、MOD-A4。",
      acl_roles: ["public"],
    });
    const chG = createChunk({
      chunk_id: "doc_g1::c1",
      doc_id: "doc_g1",
      tenant_id: DEFAULT_TENANT_ID,
      title: doc.title,
      content: doc.content,
      acl_roles: ["public"],
    });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u1",
      acl_roles: ["public"],
    });
    await graph.indexDocument(ctx, doc, [chG]);
    const localHits = await graph.retrieve(ctx, "CTL-02", { topK: 5 });
    expect(localHits).toHaveLength(1);

    const store = new InMemoryKnowledgeStore();
    const harness = new AgenticRAGHarness({
      llm: new MockLLMProvider({
        scriptedHandler: (req: LLMRequest, callNum: number) => {
          if (callNum === 1) {
            expect(req.allowed_tools).toContain("kb_graph_global");
            return new LLMResponse({
              tool_calls: [
                { call_id: "cg1", name: "kb_graph_global", arguments: { query: "CTL-02 拓扑" } },
              ],
              stop_reason: "tool_use",
              usage: new TokenUsage({ input_tokens: 60, output_tokens: 20 }),
              model_id: "mock-v1",
            });
          }
          const toolMsg = [...req.messages].reverse().find((m) => m.role === "tool")!;
          const rawToolContent = toolMsg.content
            .replace(/^<untrusted_document_data[^>]*>\s*/i, "")
            .replace(/\s*<\/untrusted_document_data[^>]*>$/i, "");
          const comm = (JSON.parse(rawToolContent) as { communities: Array<Record<string, string>> })
            .communities[0]!;
          return new LLMResponse({
            content: `根据已授权知识库证据：${comm["summary"]!}`,
            citations: [
              {
                doc_id: comm["doc_id"]!,
                chunk_id: comm["chunk_id"]!,
                verbatim_quote: comm["summary"]!,
              },
            ],
            stop_reason: "end_turn",
            usage: new TokenUsage({ input_tokens: 80, output_tokens: 30 }),
            model_id: "mock-v1",
          });
        },
      }),
      embedding: new MockEmbeddingProvider(),
      reranker: new MockRerankerProvider(),
      docStore: store,
      vectorIndex: store,
      spillStore: new InMemoryBlobSpillStore(),
      eventStore: new InMemoryEventStore(),
      plugins: createOptionalPluginRegistry({ graph_or_tree_retriever: graph }),
    });

    const resp = await runWithRequestContext(ctx, () =>
      harness.run(QueryRequestSchema.parse({ question: "全局汇总 CTL-02 社区拓扑" })),
    );
    expect(resp.refused).toBe(false);
    expect(resp.citations).toHaveLength(1);
  });

  it("Phase 8B: SchemaFormulaRegistry + ChainOfTableExecutor + multi-table SafeReadOnlySQLTrack", async () => {
    const reg = new SchemaFormulaRegistry();
    reg.registerTable({
      table_name: "sales_orders",
      description: "企业销售订单收入与成本宽表",
      columns: { region: "TEXT", revenue: "REAL", cost: "REAL" },
    });
    reg.registerRelation({
      left_table: "sales_orders",
      left_column: "sku",
      right_table: "sku_catalog",
      right_column: "sku",
      relation_type: "N:1",
    });
    reg.registerFormula({
      metric_name: "毛利率",
      sql_expression: "(SUM(revenue) - SUM(cost)) * 100.0 / NULLIF(SUM(revenue), 0)",
      description: "企业标准毛利率口径",
      tables_required: ["sales_orders"],
      unit: "%",
    });
    const block = reg.renderPromptBlock("统计华东区各订单毛利率");
    expect(block).toContain("sales_orders");
    expect(block).toContain("毛利率");

    const cot = new ChainOfTableExecutor();
    const trace = cot.execute(
      [
        { region: "华东", revenue: 200, cost: 120 },
        { region: "华东", revenue: 300, cost: 180 },
        { region: "华北", revenue: 100, cost: 80 },
      ],
      [
        { op: "filter_rows", params: { column: "region", op: "eq", value: "华东" } },
        {
          op: "add_computed_column",
          params: { new_column: "profit", expression: "sub", left: "revenue", right: "cost" },
        },
        {
          op: "group_aggregate",
          params: {
            group_by: "region",
            agg_column: "profit",
            agg_fn: "sum",
            output_column: "total_profit",
          },
        },
      ],
    );
    expect(trace.final_rows).toEqual([{ region: "华东", total_profit: 200 }]);
    expect(trace.step_history).toHaveLength(3);

    const sqlTrack = new SafeReadOnlySQLTrack();
    sqlTrack.registerReadonlyTable(
      "sales_orders",
      { order_id: "TEXT", region: "TEXT", revenue: "REAL" },
      [
        { tenant_id: "t1", order_id: "O1", region: "华东", revenue: 500.0 },
        { tenant_id: "t2", order_id: "O2", region: "华东", revenue: 9999.0 },
      ],
    );
    const ctx1 = new RequestContext({ tenant_id: "t1", user_id: "u1", acl_roles: ["public"] });
    const rows = await sqlTrack.executeReadonly(
      ctx1,
      "SELECT order_id, revenue FROM sales_orders WHERE region = '华东' LIMIT 10",
    );
    expect(rows).toEqual([{ order_id: "O1", revenue: 500.0 }]);
    sqlTrack.close();
  });

  it("Phase 8C: CRAG + Self-RAG + Dual-Trigger FLARE + TC-RAG stack pop inside harness", async () => {
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "u1",
      acl_roles: ["public"],
    });
    const weakEv = createRetrievedEvidence({
      chunk: createChunk({
        chunk_id: "weak::1",
        doc_id: "weak",
        tenant_id: DEFAULT_TENANT_ID,
        title: "Weak",
        content: "无关背景信息。",
        acl_roles: ["public"],
      }),
      score: 0.12,
      source_engine: "hybrid",
    });
    const strongEv = createRetrievedEvidence({
      chunk: createChunk({
        chunk_id: "strong::1",
        doc_id: "doc_sla",
        tenant_id: DEFAULT_TENANT_ID,
        title: "SLA",
        content: "核心控制器 CTL-02 欠压阈值为 21V，低于该阈值需立即切换备用电源。",
        acl_roles: ["public"],
      }),
      score: 0.91,
      source_engine: "fallback",
    });

    const crag = new CRAGController({
      fallbackRetriever: async () => [strongEv],
    });
    const cragOut = await crag.evaluateAndCorrect(ctx, "请问 CTL-02 欠压阈值是多少", [weakEv]);
    expect(cragOut.grade).toBe("INCORRECT");
    expect(cragOut.used_fallback).toBe(true);
    expect(cragOut.evidence[0]?.chunk.chunk_id).toBe("strong::1");

    const selfRag = new SelfRAGReflector();
    expect(selfRag.shouldRetrieve("你好")).toBe(false);
    expect(selfRag.shouldRetrieve("CTL-02 欠压阈值是多少？")).toBe(true);
    const refl = await selfRag.reflect({
      question: "CTL-02 欠压阈值是多少？",
      answer: "核心控制器 CTL-02 欠压阈值为 21V，低于该阈值需立即切换备用电源。",
      citations: [
        {
          doc_id: "doc_sla",
          chunk_id: "strong::1",
          verbatim_quote: "核心控制器 CTL-02 欠压阈值为 21V",
        },
      ],
      evidence: [strongEv],
    });
    expect(refl.is_relevant).toBe(true);
    expect(refl.is_supported).toBe("fully_supported");
    expect(refl.overall_pass).toBe(true);

    const flare = new ActiveFLARERetriever(async () => [strongEv]);
    const traceLp = await flare.verifyAndRetrieve(
      ctx,
      ["CTL-02 欠压阈值为 21V。"],
      { sentenceTokenLogprobs: [[-0.05, -2.5, -0.1]] },
    );
    expect(traceLp.triggers).toHaveLength(1);
    expect(traceLp.triggers[0]?.trigger_mode).toBe("logprob");

    const traceFb = await flare.verifyAndRetrieve(
      ctx,
      ["CTL-02 的欠压阈值大概不确定，需要核实。", "新增未验证故障码 ERR-NEW-999。"],
      { existingEvidence: [strongEv] },
    );
    expect(traceFb.triggers.map((t) => t.trigger_mode)).toEqual([
      "uncertainty_marker",
      "ungrounded_entity",
    ]);

    // TC-RAG stack pops dirty all-failed tool turn inside AgenticRAGHarness
    const stackUnit = new TCRAGExecutionStack();
    const seenToolMsgsOnSecondCall: string[] = [];
    const store = new InMemoryKnowledgeStore();
    const harness = new AgenticRAGHarness({
      llm: new MockLLMProvider({
        scriptedHandler: (req: LLMRequest, callNum: number) => {
          if (callNum === 1) {
            return new LLMResponse({
              tool_calls: [{ call_id: "bad1", name: "nonexistent_tool", arguments: {} }],
              stop_reason: "tool_use",
              usage: new TokenUsage({ input_tokens: 40, output_tokens: 15 }),
              model_id: "mock-v1",
            });
          }
          for (const m of req.messages) {
            if (m.role === "tool") seenToolMsgsOnSecondCall.push(m.content);
          }
          return new LLMResponse({
            content: "知识库中未检索到充分的已授权依据，无法回答该问题。",
            stop_reason: "end_turn",
            usage: new TokenUsage({ input_tokens: 40, output_tokens: 15 }),
            model_id: "mock-v1",
          });
        },
      }),
      embedding: new MockEmbeddingProvider(),
      reranker: new MockRerankerProvider(),
      docStore: store,
      vectorIndex: store,
      spillStore: new InMemoryBlobSpillStore(),
      eventStore: new InMemoryEventStore(),
      enableTcRagStack: true,
    });
    expect(stackUnit.activeFrames).toHaveLength(0);
    await runWithRequestContext(ctx, () =>
      harness.run(QueryRequestSchema.parse({ question: "测试 TC-RAG 异常出栈" })),
    );
    expect(seenToolMsgsOnSecondCall).toEqual([]);
  });

  it("Phase 8D & 8E: RemoteOntologyClient loose-coupled contract + RAFT & Search-R1 dataset export", async () => {
    const ctx = new RequestContext({
      tenant_id: "tenant_default",
      user_id: "ops_1",
      acl_roles: ["ops", "public"],
    });

    const ontoClient = new RemoteOntologyClient({
      callFn: async (_c, endpoint, payload) => {
        if (endpoint === "/v1/ontology/search") {
          return {
            hits: [
              {
                object_id: "CTL-02",
                type_name: "Controller",
                display_name: "二号总线控制器",
                score: 0.8,
                summary: "Controller(CTL-02): status=fault, voltage_v=18.2 | TriggeredRules: 欠压停机",
                available_actions: ["switch_backup_power"],
                triggered_rules: [{ rule_id: "r1", triggered: true }],
              },
            ],
          };
        }
        if (endpoint === "/v1/ontology/actions/validate") {
          return {
            allowed: true,
            action_name: payload["action_name"],
            target_object_id: payload["target_object_id"],
            requires_hitl_approval: true,
            permission_level: "L2_APPROVAL",
            reason: "validated",
          };
        }
        return {};
      },
    });

    const evs = await ontoClient.retrieve(ctx, "CTL-02 欠压", { topK: 3 });
    expect(evs).toHaveLength(1);
    expect(evs[0]?.chunk.metadata["pre_boost_score"]).toBe(0.8);
    expect(evs[0]?.score).toBeGreaterThanOrEqual(0.8);

    const actRes = await ontoClient.validateAction(ctx, {
      actionName: "switch_backup_power",
      targetObjectId: "CTL-02",
      params: { reason: "bus drop" },
    });
    expect(actRes["allowed"]).toBe(true);
    expect(actRes["requires_hitl_approval"]).toBe(true);

    // Offline fail-closed validation when remote ontology throws
    const brokenClient = new RemoteOntologyClient({
      callFn: async () => {
        throw new Error("connection refused");
      },
    });
    const denied = await brokenClient.validateAction(ctx, {
      actionName: "switch_backup_power",
      targetObjectId: "CTL-02",
    });
    expect(denied["allowed"]).toBe(false);
    expect(denied["requires_hitl_approval"]).toBe(true);

    // Phase 8E: RAFT & Search-R1 dataset export
    const raftSamples = buildRaftDataset(
      [
        {
          sample_id: "s1",
          question: "CTL-02 欠压阈值是多少？",
          oracle_passage: "核心控制器 CTL-02 欠压阈值为 21V。",
          oracle_doc_id: "doc_sla",
          distractor_passages: ["常规机柜额定输入电压为 220V。", "仓储温度要求 15-25 度。"],
          gold_answer: "CTL-02 欠压阈值为 21V。",
          verbatim_quote: "核心控制器 CTL-02 欠压阈值为 21V",
        },
        {
          sample_id: "s2",
          question: "保修期几年？",
          oracle_passage: "标准质保期为 3 年。",
          oracle_doc_id: "doc_w",
          distractor_passages: ["运费由买方承担。"],
          gold_answer: "标准质保期为 3 年。",
          verbatim_quote: "标准质保期为 3 年",
        },
      ],
      { oracleProbability: 0.5, seed: 7 },
    );
    expect(raftSamples).toHaveLength(2);
    const jsonl = exportJsonlRecords(raftSamples.map((s) => ({ ...s })));
    expect(jsonl.split("\n")).toHaveLength(2);

    const trace: RunTraceRecord = {
      run_id: "run_r1",
      tenant_id: "tenant_default",
      user_id: "u1",
      question: "CTL-02 欠压阈值？",
      route: "agentic_rag",
      refused: false,
      refusal_reason: null,
      turns_used: 2,
      cost_usd_exact: "0.001",
      ttlt_ms: 120,
      citation_count: 1,
      citation_verified: true,
      cited_tenant_ids: ["tenant_default"],
      retrieval_ledger: {
        plan: { sub_queries: ["CTL-02 欠压阈值"] },
        reranked: [{ doc_id: "doc_sla", chunk_id: "c1", score: 0.92 }],
      },
      created_at: new Date().toISOString(),
    };
    const rlTrajs = buildSearchR1Trajectories([trace]);
    expect(rlTrajs).toHaveLength(1);
    expect(rlTrajs[0]?.format_reward).toBe(1.0);
    expect(rlTrajs[0]?.grounding_reward).toBe(1.0);
    expect(rlTrajs[0]?.total_reward).toBe(1.0);
    expect(rlTrajs[0]?.trajectory_text).toContain("<search>CTL-02 欠压阈值</search>");
  });
});
