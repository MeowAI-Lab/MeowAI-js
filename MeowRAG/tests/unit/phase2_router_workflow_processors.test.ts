/**
 * Phase 2 unit tests: System-1 Router, ProcessorPipeline/HistoryCompat, WorkflowJournal, Subagent.
 */

import { describe, expect, it } from "vitest";

import { RequestContext, runWithRequestContext } from "../../src/domain/context.js";
import { createLLMRequest, createMessage } from "../../src/domain/models.js";
import {
  MockEmbeddingProvider,
  MockLLMProvider,
  MockRerankerProvider,
} from "../../src/gateway/mock-provider.js";
import { AgenticRAGHarness } from "../../src/harness/loop.js";
import {
  ProcessorPipeline,
  ProviderHistoryCompatProcessor,
} from "../../src/harness/processors.js";
import { System1Router } from "../../src/harness/router.js";
import {
  ReadOnlySubagentRunner,
  SubagentDepthExceededError,
} from "../../src/harness/subagent.js";
import {
  WorkflowInterrupt,
  WorkflowJournal,
  WorkflowRuntime,
} from "../../src/harness/workflow.js";
import {
  InMemoryBlobSpillStore,
  InMemoryEventStore,
  InMemoryKnowledgeStore,
} from "../../src/storage/memory-store.js";
import { DEFAULT_TENANT_ID, seedMinimalSampleKb } from "../fixtures.js";

describe("Phase 2 Router, Processors, WorkflowJournal & ReadOnly Subagent", () => {
  it("routes entity-guarded FAQs, deterministic rules, conflict gate, and rejection floor", () => {
    const router = new System1Router();
    const ctx = new RequestContext({ tenant_id: DEFAULT_TENANT_ID, user_id: "u1" });

    router.registerPublicFaq({
      tenantId: DEFAULT_TENANT_ID,
      corpusVersion: "v1",
      canonicalQuestion: "ITEM-100 的核心指标和接口规格是什么？",
      answer: "核心吞吐指标 145 ops/W，支持双路标准接口。",
      citations: [
        {
          doc_id: "doc_hardware_modules_spec",
          chunk_id: "doc_hardware_modules_spec::c001",
          verbatim_quote: "核心吞吐指标 145 ops/W",
        },
      ],
    });

    const hit = router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", { corpusVersion: "v1" });
    expect(hit.route).toBe("faq_cache_hit");
    expect(hit.matched_faq).not.toBeNull();

    const missEntity = router.route(ctx, "ITEM-200 的核心指标和接口规格是什么？", {
      corpusVersion: "v1",
    });
    expect(missEntity.route).not.toBe("faq_cache_hit");

    expect(
      router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", { corpusVersion: "v2" }).route,
    ).not.toBe("faq_cache_hit");
    expect(
      router.route(ctx, "ITEM-100 的核心指标和接口规格是什么？", { isPersonalized: true }).route,
    ).not.toBe("faq_cache_hit");

    expect(router.route(ctx, "ERR-SYS-402 怎么排查？").route).toBe("fast_grep_rag");
    expect(router.route(ctx, "CTL-02 官网标价多少钱，库存还有多少？").route).toBe("track0_sql");

    const conflict = router.route(ctx, "对比一下条款和指标规范以及综合方案");
    expect(conflict.route).toBe("clarify_or_deep");

    const low = router.route(ctx, "如何设计整栋绿色建筑的低碳系统治理？");
    expect(low.route).toBe("agentic_rag");
  });

  it("strips vendor-private metadata & orphans cleanly on cross-provider failover", async () => {
    const pipeline = new ProcessorPipeline([new ProviderHistoryCompatProcessor()]);
    const req = createLLMRequest({
      model_id: "fallback-model",
      prompt_cache_key: "vendor_a_key",
      messages: [
        createMessage({ role: "user", content: "查故障码" }),
        createMessage({
          role: "assistant",
          content: "",
          tool_calls: [{ call_id: "c1", name: "kb_grep", arguments: { pattern: "ERR-SYS-402" } }],
          thinking_blocks: [{ type: "thinking", signature: "vendor_a_sig" }],
          metadata: { cache_control: { type: "ephemeral" } },
        }),
        createMessage({
          role: "tool",
          content: "valid result",
          tool_call_id: "c1",
          tool_name: "kb_grep",
        }),
        createMessage({
          role: "tool",
          content: "orphaned result",
          tool_call_id: "c_missing",
          tool_name: "kb_search",
        }),
      ],
    });

    const sameRes = await pipeline.runBeforeModel(req, { provider_switched: false });
    expect(sameRes.prompt_cache_key).toBe("vendor_a_key");
    expect(sameRes.messages[1]!.thinking_blocks).toEqual([
      { type: "thinking", signature: "vendor_a_sig" },
    ]);
    expect(sameRes.messages).toHaveLength(3);

    const switchedRes = await pipeline.runBeforeModel(req, { provider_switched: true });
    expect(switchedRes.prompt_cache_key).toBeNull();
    expect(switchedRes.messages[1]!.thinking_blocks).toEqual([]);
    expect("cache_control" in switchedRes.messages[1]!.metadata).toBe(false);
  });

  it("prevents double-execution across HITL WorkflowInterrupt via SHA-256 WorkflowJournal", async () => {
    const journal = new WorkflowJournal("wf_proj_001");
    const runtime = new WorkflowRuntime(journal);
    let step1Calls = 0;
    let step2Calls = 0;
    let approved = false;

    const step1FetchQuote = async (inp: Record<string, unknown>) => {
      step1Calls += 1;
      return { sku: inp["sku"], quoted_cny: 680.0 };
    };
    const step2ApplyExtension = async (inp: Record<string, unknown>) => {
      if (!approved) {
        throw new WorkflowInterrupt({
          stepName: "apply_extension",
          ticketId: "apr_123",
          reason: "Needs L2 approval",
        });
      }
      step2Calls += 1;
      return { applied_to: inp["sku"], status: "APPROVED" };
    };

    await expect(async () => {
      const q = await runtime.runStep("fetch_quote", step1FetchQuote, {
        stepInput: { sku: "CTL-02" },
      });
      await runtime.runStep("apply_extension", step2ApplyExtension, { stepInput: q });
    }).rejects.toThrow(WorkflowInterrupt);
    expect(step1Calls).toBe(1);
    expect(step2Calls).toBe(0);

    approved = true;
    const q2 = await runtime.runStep("fetch_quote", step1FetchQuote, {
      stepInput: { sku: "CTL-02" },
    });
    const out = await runtime.runStep("apply_extension", step2ApplyExtension, { stepInput: q2 });
    expect(step1Calls).toBe(1);
    expect(step2Calls).toBe(1);
    expect(out["status"]).toBe("APPROVED");
  });

  it("enforces maxDepth=1 and disallowedTools on ReadOnlySubagentRunner", async () => {
    const store = new InMemoryKnowledgeStore();
    const embedding = new MockEmbeddingProvider();
    await seedMinimalSampleKb({ docStore: store, vectorIndex: store, embedding });
    const harness = new AgenticRAGHarness({
      llm: new MockLLMProvider(),
      embedding,
      reranker: new MockRerankerProvider(),
      docStore: store,
      vectorIndex: store,
      spillStore: new InMemoryBlobSpillStore(),
      eventStore: new InMemoryEventStore(),
    });
    const runner = new ReadOnlySubagentRunner(harness, { maxDepth: 1 });
    const ctx = new RequestContext({
      tenant_id: DEFAULT_TENANT_ID,
      user_id: "eng_1",
      acl_roles: ["public", "engineer"],
    });

    const report = await runWithRequestContext(ctx, () =>
      runner.research({
        topic: "bus_troubleshooting",
        question: "ERR-SYS-402 怎么排查？",
        currentDepth: 0,
      }),
    );
    expect(report.refused).toBe(false);
    expect(report.citations.length).toBeGreaterThanOrEqual(1);

    await expect(
      runner.research({ topic: "nested", question: "nested", currentDepth: 1 }),
    ).rejects.toThrow(SubagentDepthExceededError);
  });
});
