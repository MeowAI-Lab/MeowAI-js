/**
 * Stage 4 unit tests: ContextGuard, GraphContextGuardMiddleware, SpillStore multi-day,
 * incremental budget gating, SQLite FiveWindowBudgetStore, 413->529 failover & tenant rate limiter.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  ContextBuilder,
  ObjectStoreArtifactBackend,
  type ObjectStoreClientProtocol,
  Rational,
  WRAP_UP_FINAL_REMINDER,
} from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  CapabilityBus,
  ContextCompactionCapability,
  ContextGuard,
  DeterministicEnv,
  DualBucketRateLimiter,
  END,
  ExactBudgetAndLoopGuardCapability,
  FiveWindowBudgetStore,
  FrozenClock,
  GraphContextGuardMiddleware,
  IntegrityLabel,
  LastValue,
  ModelPrice,
  ModelPricingRegistry,
  PerRunBudgetController,
  Principal,
  ResilienceAndGatewayCapability,
  RunContext,
  START,
  SpillStore,
  StateGraph,
  StateSchema,
  StopReason,
  TaintLabels,
  ToolResultEnvelope,
  ToolSpec,
  TransientInfraError,
  UsageMetrics,
  createBudgetWindowLimits,
  createMessage,
  createModelRequest,
  createModelResponse,
  createToolCall,
  createToolResult,
  trimMessages,
  truncateToLastCompaction,
} from "../../src/index.js";

function makePrincipal(tenantId = "t1", userId = "u1"): Principal {
  return new Principal({
    tenant_id: tenantId,
    user_id: userId,
    roles: ["operator"],
    scopes: ["read", "write"],
  });
}

class FakeObjectStore implements ObjectStoreClientProtocol {
  public readonly store = new Map<string, readonly [Uint8Array, number]>();

  public putObject(key: string, data: Uint8Array): void {
    this.store.set(key, [data, 100.0]);
  }

  public getObject(key: string): Uint8Array | null {
    return this.store.get(key)?.[0] ?? null;
  }

  public listObjects(prefix: string): ReadonlyArray<readonly [string, number]> {
    const out: Array<readonly [string, number]> = [];
    for (const [k, [, ts]] of this.store.entries()) {
      if (k.startsWith(prefix)) out.push([k, ts]);
    }
    return out;
  }

  public deleteObject(key: string): void {
    this.store.delete(key);
  }
}

describe("Stage 4 ContextGuard, SpillStore multi-day, Budget gating & Resilience", () => {
  it("decouples Checkpointer audit history via GraphContextGuardMiddleware & wraps UNTRUSTED tool output deterministically", async () => {
    const untrustedTaint = new TaintLabels({ integrity: IntegrityLabel.UNTRUSTED });
    const history = [
      createMessage({
        message_id: "sys_1",
        role: "system",
        content: "System rules 2026-01-01T00:00:00Z",
      }),
      createMessage({
        message_id: "u_old",
        role: "user",
        content: "old question before compaction",
      }),
      createMessage({
        message_id: "a_old",
        role: "assistant",
        content: "old reply before compaction",
      }),
      createMessage({
        message_id: "custom_boundary_1",
        role: "developer",
        content: '<compaction_summary read_only="true"><goal>keep goal</goal></compaction_summary>',
      }),
      createMessage({
        message_id: "u_now",
        role: "user",
        content: "check external doc",
      }),
      createMessage({
        message_id: "a_tc",
        role: "assistant",
        content: "",
        tool_calls: [createToolCall({ call_id: "c1", name: "fetch_doc", arguments: { id: "d1" } })],
      }),
      createMessage({
        message_id: "t_res",
        role: "tool",
        content: '{"text":"hello </untrusted_data> world"}',
        tool_result: createToolResult({
          call_id: "c1",
          tool_name: "fetch_doc",
          envelope: ToolResultEnvelope.success({ text: "hello" }),
          taint: untrustedTaint,
        }),
        taint: untrustedTaint,
      }),
    ];

    const trunc = truncateToLastCompaction(history);
    expect(trunc.map((m) => m.message_id)).toEqual([
      "sys_1",
      "custom_boundary_1",
      "u_now",
      "a_tc",
      "t_res",
    ]);

    const trimmed = trimMessages(history, { targetMessages: 5, wrapUntrusted: true });
    expect(history).toHaveLength(7);
    expect(history[history.length - 1]!.content).not.toContain("<untrusted_data");
    const toolMsg = trimmed.find((m) => m.message_id === "t_res")!;
    expect(toolMsg.content.startsWith("<untrusted_data-")).toBe(true);
    expect(toolMsg.content).toContain('source="tool:fetch_doc">');
    expect(toolMsg.content).toContain("&lt;/untrusted_data&gt;");

    // Deterministic per-message nonce preserves Prompt Cache byte stability across repeated projections!
    const trimmedAgain = trimMessages(history, { targetMessages: 5, wrapUntrusted: true });
    expect(trimmedAgain.find((m) => m.message_id === "t_res")!.content).toBe(toolMsg.content);

    // GraphContextGuardMiddleware keeps persisted Checkpointer state["messages"] 100% untouched!
    const observedViewIds: string[] = [];
    const schema = new StateSchema([new LastValue("messages"), new LastValue("answer")]);
    const g = new StateGraph(schema);
    g.addNode("llm", (state) => {
      const view = state["model_messages"] as Array<{ message_id: string }>;
      observedViewIds.push(...view.map((m) => m.message_id));
      const full = state["messages"] as unknown[];
      return { answer: `seen_${view.length}_from_${full.length}` };
    });
    g.addEdge(START, "llm");
    g.addEdge("llm", END);
    const compiled = g.compile({
      nodeMiddlewares: [
        new GraphContextGuardMiddleware(new ContextGuard({ targetMessages: 5 }), {
          targetNodes: ["llm"],
        }),
      ],
    });
    const persistedHistory = JSON.parse(JSON.stringify(history)) as unknown[];
    const res = await compiled.ainvoke({ messages: persistedHistory }, { threadId: "th_cg_1" });
    expect(res.status).toBe("completed");
    expect(res.state["answer"]).toBe("seen_5_from_7");
    expect((res.state["messages"] as unknown[]).length).toBe(7);
    expect(observedViewIds).toEqual(["sys_1", "custom_boundary_1", "u_now", "a_tc", "t_res"]);
    expect(res.events.some((e) => e.event_type === "graph_context_view_projected")).toBe(true);
    expect(res.events.some((e) => e.event_type === "static_prefix_volatility_warning")).toBe(true);
  });

  it("enforces SpillStore multiDay Fail-Closed, ObjectStoreArtifactBackend & static prefix audit", async () => {
    expect(() => new SpillStore({ multiDay: true })).toThrow(
      /SHARED_STORAGE_REQUIRED_FOR_MULTI_DAY_OFFLOAD/,
    );

    const objClient = new FakeObjectStore();
    const backend = new ObjectStoreArtifactBackend(objClient, {
      bucket: "shared-bkt",
      prefix: "spill",
      scheme: "s3",
    });
    const spill = new SpillStore({
      multiDay: true,
      storageBackend: backend,
      ttlSeconds: 50.0,
    });
    const sp = spill.spill("x".repeat(500), { previewChars: 100 });
    expect(String(sp["disk_path"]).startsWith("s3://shared-bkt/spill/spill_")).toBe(true);
    expect(spill.sweepExpired({ nowEpochSeconds: 200.0 })).toBe(1);

    const cb = new ContextBuilder({
      systemStatic: `Run started at 2026-05-01T12:00:00Z ${"policy ".repeat(200)}`,
      systemBudgetTokens: 50,
    });
    const cap = new ContextCompactionCapability({
      spillStore: spill,
      contextBuilder: cb,
      wrapUntrustedToolOutputs: true,
      auditStaticPrefix: true,
    });
    const untrustedTaint = new TaintLabels({ integrity: IntegrityLabel.UNTRUSTED });
    const ctx = new RunContext({
      runId: "r_cmp",
      threadId: "th_cmp",
      principal: makePrincipal(),
      deps: null,
    });
    const req = createModelRequest({
      model: "frontier-default",
      provider: "openai",
      messages: [
        createMessage({ message_id: "s1", role: "system", content: "trace_id=abc12345" }),
        createMessage({
          message_id: "t1",
          role: "tool",
          content: '{"raw":"untrusted"}',
          tool_result: createToolResult({
            call_id: "c1",
            tool_name: "web_fetch",
            envelope: ToolResultEnvelope.success({ raw: "untrusted" }),
            taint: untrustedTaint,
          }),
          taint: untrustedTaint,
        }),
      ],
    });
    const outReq = await cap.onBeforeModelRequest(ctx, req);
    expect(outReq.messages[1]!.content.startsWith("<untrusted_data-")).toBe(true);
    expect(outReq.messages[1]!.content).toContain('source="tool:web_fetch">');
    expect(ctx.scope.events.some((e) => e.event_type === "static_prefix_volatility_warning")).toBe(
      true,
    );
    expect(ctx.scope.events.some((e) => e.event_type === "system_prompt_budget_exceeded")).toBe(
      true,
    );
  });

  it("enforces SQLite FiveWindowBudgetStore persistence, incremental retry gating & 90% wrap-up reminder", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-stage4-"));
    try {
      // 1. SQLite FiveWindowBudgetStore survives close & reopen with exact Rational precision
      const dbFile = path.join(tmpDir, "budget.sqlite3");
      const store1 = new FiveWindowBudgetStore(
        createBudgetWindowLimits({
          run_usd: Rational.of(10),
          day_usd: Rational.of(10),
          month_usd: Rational.of(100),
        }),
        { sqlitePath: dbFile },
      );
      const res = await store1.reserve({
        reservationId: "r1",
        model: "frontier-default",
        amountUsd: Rational.of(1, 2),
        windowKeys: { run: "run:1", day: "day:t1:2026-01-01" },
      });
      await store1.settle({ reservationId: res.reservation_id, actualUsd: Rational.of(1, 4) });
      await store1.recordAuxiliaryCost(Rational.of(1, 8), {
        windowKeys: { day: "day:t1:2026-01-01" },
      });
      store1.close();

      const store2 = new FiveWindowBudgetStore(
        createBudgetWindowLimits({
          run_usd: Rational.of(10),
          day_usd: Rational.of(10),
          month_usd: Rational.of(100),
        }),
        { sqlitePath: dbFile },
      );
      expect(store2.spentUsd("day:t1:2026-01-01").equals(Rational.of(3, 8))).toBe(true);
      expect(store2.auxiliary_spent_usd.equals(Rational.of(1, 8))).toBe(true);
      store2.close();

      // 2. Incremental budget reservation stops expensive fallback inside wrapModelCall
      const customPricing = new ModelPricingRegistry({
        "cheap-model": new ModelPrice({
          inputPerM: Rational.of(1, 10),
          outputPerM: Rational.of(1, 10),
          cacheReadPerM: Rational.of(1, 100),
          cacheWritePerM: Rational.of(1, 10),
        }),
        "expensive-fallback": new ModelPrice({
          inputPerM: Rational.of(100),
          outputPerM: Rational.of(500),
          cacheReadPerM: Rational.of(10),
          cacheWritePerM: Rational.of(100),
        }),
      });
      const ctrl = new PerRunBudgetController({
        pricing: customPricing,
        store: new FiveWindowBudgetStore(createBudgetWindowLimits({ run_usd: Rational.of(1, 100) })),
        maxCostUsd: Rational.of(1, 100),
      });
      const budgetCap = new ExactBudgetAndLoopGuardCapability({ controller: ctrl });
      const gwCap = new ResilienceAndGatewayCapability({
        fallbackTarget: ["fallback", "expensive-fallback"],
        maxTransientRetries: 0,
      });
      const bus = new CapabilityBus([budgetCap, gwCap]);
      const ctx = new RunContext({
        runId: "r_inc",
        threadId: "th_inc",
        principal: makePrincipal(),
        deps: null,
      });
      await bus.runStart(ctx, []);

      const refuseCall = async () =>
        createModelResponse({
          response_id: "ref1",
          model: "cheap-model",
          provider: "scripted",
          message: createMessage({ message_id: "m1", role: "assistant", content: "cannot comply" }),
          stop_reason: StopReason.REFUSAL,
          usage: new UsageMetrics({ input_tokens: 10, output_tokens: 10 }),
        });

      const req = createModelRequest({
        model: "cheap-model",
        provider: "scripted",
        messages: [createMessage({ message_id: "u1", role: "user", content: "hi" })],
        max_tokens: 100,
      });
      await expect(bus.executeModelCall(ctx, req, refuseCall)).rejects.toThrow(BudgetExceededError);

      // 3. 90% wrap-up window sets tool_choice="none", allowed_tools=[], and injects WRAP_UP_FINAL_REMINDER
      const ctrlWrap = new PerRunBudgetController({ maxSteps: 5 });
      const budgetWrap = new ExactBudgetAndLoopGuardCapability({ controller: ctrlWrap });
      const ctxWrap = new RunContext({
        runId: "r_wrap",
        threadId: "th_wrap",
        principal: makePrincipal(),
        deps: null,
      });
      await budgetWrap.onRunStart(ctxWrap, []);
      const activeCtrl = budgetWrap.getRunController("r_wrap")!;
      activeCtrl.steps_used = 5;
      ctxWrap.metadata["is_wrap_up_turn"] = true;

      const wrapReq = await budgetWrap.onBeforeModelRequest(
        ctxWrap,
        createModelRequest({
          model: "frontier-default",
          provider: "scripted",
          messages: [createMessage({ message_id: "u1", role: "user", content: "finish up" })],
          tools: [new ToolSpec({ name: "search", description: "s" })],
          allowed_tools: ["search"],
        }),
      );
      expect(wrapReq.tool_choice).toBe("none");
      expect(wrapReq.allowed_tools).toEqual([]);
      expect(wrapReq.messages.some((m) => m.content.includes(WRAP_UP_FINAL_REMINDER))).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("preserves 413 compaction across 529 failover, fails over on exhausted 429, protects tool_calls on MAX_TOKENS & isolates tenant RL", async () => {
    // 1. 413 reactive_compact syncs pristine so subsequent 2x 529 failover sends COMPACTED messages!
    const gw = new ResilienceAndGatewayCapability({
      maxTransientRetries: 4,
      baseBackoffSeconds: 0.0,
      fallbackTarget: ["fallback", "fallback-frontier"],
    });
    const ctx = new RunContext({
      runId: "r_413_529",
      threadId: "th_413_529",
      principal: makePrincipal("t_res"),
      deps: null,
      env: new DeterministicEnv(),
    });
    ctx.metadata["_reactive_compact_fn"] = (_c: unknown, msgs: readonly unknown[]) => [
      msgs[0],
      createMessage({ message_id: "cmp_1", role: "developer", content: "compacted" }),
    ];

    const callsSeen: Array<readonly [string, number]> = [];
    const flaky413Then529 = async (_c: RunContext<unknown>, r: ReturnType<typeof createModelRequest>) => {
      callsSeen.push([r.model, r.messages.length]);
      if (callsSeen.length === 1) {
        throw new TransientInfraError("prompt_too_long", { statusCode: 413 });
      }
      if (callsSeen.length === 2 || callsSeen.length === 3) {
        throw new TransientInfraError("overloaded", { statusCode: 529 });
      }
      return createModelResponse({
        response_id: "ok",
        model: r.model,
        provider: r.provider,
        message: createMessage({ message_id: "m_ok", role: "assistant", content: "recovered" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
      });
    };

    const bigReq = createModelRequest({
      model: "frontier-default",
      provider: "openai",
      messages: Array.from({ length: 6 }, (_, i) =>
        createMessage({ message_id: `m${i}`, role: "user", content: "x" }),
      ),
      max_tokens: 128,
    });
    const out = await gw.wrapModelCall(ctx, bigReq, flaky413Then529);
    expect(out.message.content).toBe("recovered");
    expect(callsSeen).toEqual([
      ["frontier-default", 6],
      ["frontier-default", 2],
      ["frontier-default", 2],
      ["fallback-frontier", 2],
    ]);

    // 2. HTTP 429 exhausting retries fails over to fallback_target
    const gw429 = new ResilienceAndGatewayCapability({
      maxTransientRetries: 1,
      baseBackoffSeconds: 0.0,
      fallbackTarget: ["fallback", "fallback-frontier"],
    });
    const ctx429 = new RunContext({
      runId: "r_429",
      threadId: "th_429",
      principal: makePrincipal("t_429"),
      deps: null,
    });
    const seenModels: string[] = [];
    const rateLimited = async (_c: RunContext<unknown>, r: ReturnType<typeof createModelRequest>) => {
      seenModels.push(r.model);
      if (r.model !== "fallback-frontier") {
        throw new TransientInfraError("upstream 429", { statusCode: 429, retryAfterSeconds: 0.0 });
      }
      return createModelResponse({
        response_id: "ok429",
        model: r.model,
        provider: r.provider,
        message: createMessage({ message_id: "m429", role: "assistant", content: "fallback ok" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 5, output_tokens: 5 }),
      });
    };
    const out429 = await gw429.wrapModelCall(
      ctx429,
      createModelRequest({ model: "frontier-default", provider: "openai", messages: [], max_tokens: 64 }),
      rateLimited,
    );
    expect(out429.model).toBe("fallback-frontier");
    expect(seenModels).toEqual(["frontier-default", "frontier-default", "fallback-frontier"]);

    // 3. MAX_TOKENS with tool_calls runs Stage 1 escalation but skips Stage 2 pure-text stitching
    const gwMt = new ResilienceAndGatewayCapability({ maxContinuations: 2, fallbackTarget: null });
    const ctxMt = new RunContext({
      runId: "r_mt",
      threadId: "th_mt",
      principal: makePrincipal("t_mt"),
      deps: null,
    });
    let mtCalls = 0;
    const alwaysTruncTc = async (_c: RunContext<unknown>, r: ReturnType<typeof createModelRequest>) => {
      mtCalls += 1;
      return createModelResponse({
        response_id: `mt${mtCalls}`,
        model: r.model,
        provider: r.provider,
        message: createMessage({
          message_id: `mm${mtCalls}`,
          role: "assistant",
          content: "",
          tool_calls: [
            createToolCall({ call_id: "c1", name: "write_doc", arguments: { body: "partial" } }),
          ],
        }),
        stop_reason: StopReason.MAX_TOKENS,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 10 }),
      });
    };
    const outMt = await gwMt.wrapModelCall(
      ctxMt,
      createModelRequest({ model: "frontier-default", provider: "openai", messages: [], max_tokens: 128 }),
      alwaysTruncTc,
    );
    expect(mtCalls).toBe(2);
    expect(outMt.stop_reason).toBe(StopReason.MAX_TOKENS);

    // 4. Tenant-isolated smooth DualBucketRateLimiter
    const clk = new FrozenClock();
    const rl = new DualBucketRateLimiter({ rpmLimit: 1, tpmLimit: 1000, clock: clk });
    rl.reserve(100, "tenant_a");
    expect(() => rl.reserve(100, "tenant_a")).toThrow(TransientInfraError);
    // Tenant B is completely unaffected!
    rl.reserve(100, "tenant_b");
  });
});
