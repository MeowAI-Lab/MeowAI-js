/**
 * Phase 2 unit & integration tests: CapabilityBus, Context Compaction, Exact USD Budget, Gateway & Bounded AgentLoop.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BaseCapability,
  BoundedAgentLoop,
  BudgetExceededError,
  CapabilityBus,
  CircuitOpenError,
  ContextCompactionCapability,
  DegradationLevel,
  DeterministicEnv,
  DoomLoopDetector,
  DualBucketRateLimiter,
  END,
  ExactBudgetAndLoopGuardCapability,
  FiveWindowBudgetStore,
  FrozenClock,
  HookTimeoutError,
  LastValue,
  LoopDetectedError,
  type Message,
  ModelPricingRegistry,
  ModelSlot,
  ModelSlotRegistry,
  PerRunBudgetController,
  Principal,
  ResilienceAndGatewayCapability,
  RunContext,
  START,
  ScriptedLLM,
  ScriptedTool,
  SeededIdGen,
  SeededRng,
  SevenTierModelRouter,
  StateGraph,
  StateSchema,
  StopReason,
  TerminalBusinessError,
  ToolCircuitBreaker,
  ToolResultEnvelope,
  ToolSpec,
  TransientInfraError,
  UnpricedModelError,
  UsageMetrics,
  buildProviderCacheHints,
  createBudgetWindowLimits,
  createMessage,
  createModelRequest,
  createModelResponse,
  createModelSlotEntry,
  createReasoningBlock,
  createResolvedRunOptions,
  createStopGateDecision,
  createToolCall,
  createToolResult,
  encodeToonRows,
  hasUnterminatedString,
  projectToolPairClosure,
  resolveCapabilityOrder,
  safeJsonRepair,
  stripProviderSpecificStateForFallback,
  truncateToLastCompaction,
} from "../../src/index.js";

function makeCtx(
  options: {
    maxSteps?: number;
    wrapUpOnLimit?: boolean;
    stopHookBlockCap?: number;
    clock?: FrozenClock | null;
  } = {},
): RunContext<Record<string, unknown>> {
  const env = options.clock
    ? new DeterministicEnv({
        clock: options.clock,
        idGen: new SeededIdGen("p2"),
        rng: new SeededRng(42),
      })
    : DeterministicEnv.deterministic({ namespace: "p2" });
  return new RunContext({
    runId: "run_p2",
    threadId: "th_p2",
    principal: new Principal({
      tenant_id: "tenant_default",
      user_id: "eng_1",
      roles: ["engineer"],
    }),
    deps: { env: "test" },
    options: createResolvedRunOptions({
      model: "frontier-default",
      max_steps: options.maxSteps ?? 5,
      max_tokens: 512,
      wrap_up_on_limit: options.wrapUpOnLimit ?? true,
      stop_hook_block_cap: options.stopHookBlockCap ?? 2,
    }),
    env,
  });
}

describe("Phase 2 CapabilityBus & core Harness slots", () => {
  it("resolves topological sort, duplicate merge, cycles, and hook timeout isolation", async () => {
    class CapA extends BaseCapability {
      public override readonly capability_id = "cap_a";
      public override readonly runs_before = ["cap_b"] as const;
    }
    class CapB extends BaseCapability {
      public override readonly capability_id = "cap_b";
      public override readonly runs_before = ["cap_c"] as const;
    }
    class CapC extends BaseCapability {
      public override readonly capability_id = "cap_c";
    }

    const bus = new CapabilityBus([new CapC(), new CapA(), new CapB(), new CapC()]);
    expect(bus.capability_ids).toEqual(["cap_a", "cap_b", "cap_c"]);

    class CycleX extends BaseCapability {
      public override readonly capability_id = "x";
      public override readonly runs_before = ["y"] as const;
    }
    class CycleY extends BaseCapability {
      public override readonly capability_id = "y";
      public override readonly runs_before = ["x"] as const;
    }
    expect(() => resolveCapabilityOrder([new CycleX(), new CycleY()])).toThrow(
      /Cyclic capability ordering/,
    );

    class SlowHookCap extends BaseCapability {
      public override readonly capability_id = "slow";
      public override hook_timeout_seconds = 0.02;
      public override on_failure: "block" | "warn" = "block";

      public override async onRunStart(
        _ctx: RunContext<unknown>,
        messages: Message[],
      ): Promise<Message[]> {
        await new Promise((r) => setTimeout(r, 200));
        return messages;
      }
    }

    const slowBus = new CapabilityBus([new SlowHookCap()]);
    await expect(slowBus.runStart(makeCtx(), [])).rejects.toThrow(HookTimeoutError);
  });

  it("enforces ContextCompaction BFS tool-pair closure, SpillStore, cache hints & TOON", async () => {
    const toon = encodeToonRows([
      { item: "ITEM-1", v: 36 },
      { item: "ITEM-2", v: 30 },
    ]);
    expect(toon).toBe("item|v\nITEM-1|36\nITEM-2|30");

    const msgs = [
      createMessage({
        message_id: "s0",
        role: "system",
        content: "Pinned system policy",
        pinned: true,
      }),
      createMessage({
        message_id: "u0",
        role: "user",
        content: "Original enterprise question",
      }),
      createMessage({
        message_id: "a1",
        role: "assistant",
        tool_calls: [createToolCall({ call_id: "c1", name: "lookup", arguments: {} })],
      }),
      createMessage({
        message_id: "t1",
        role: "tool",
        content: "result 1",
        tool_result: createToolResult({
          call_id: "c1",
          tool_name: "lookup",
          envelope: ToolResultEnvelope.success({ v: 1 }),
        }),
      }),
      createMessage({
        message_id: "a2",
        role: "assistant",
        tool_calls: [createToolCall({ call_id: "c2", name: "lookup", arguments: {} })],
      }),
      createMessage({
        message_id: "t2",
        role: "tool",
        content: "result 2",
        tool_result: createToolResult({
          call_id: "c2",
          tool_name: "lookup",
          envelope: ToolResultEnvelope.success({ v: 2 }),
        }),
      }),
      createMessage({ message_id: "u_last", role: "user", content: "Final follow-up" }),
    ];

    const bedrockHints = buildProviderCacheHints({ provider: "bedrock", messages: msgs });
    expect(bedrockHints["cache_point_indices"]).toContain(5);

    const projected = projectToolPairClosure(msgs, { targetCount: 5 });
    const callIds = new Set(projected.flatMap((m) => m.tool_calls.map((tc) => tc.call_id)));
    const resultIds = new Set(
      projected.filter((m) => m.tool_result !== null).map((m) => m.tool_result!.call_id),
    );
    expect(callIds).toEqual(resultIds);
    expect(projected.some((m) => m.message_id === "u0")).toBe(true);
    expect(projected.some((m) => m.message_id === "u_last")).toBe(true);

    const ctx = makeCtx();
    const comp = new ContextCompactionCapability({
      maxSingleToolChars: 120,
      contextTokenWatermark: 50,
    });
    const compacted = comp.compactHistoryNonDestructive({ ctx, messages: msgs });
    const summary = compacted.find((m) => m.message_id.startsWith("compact_summary_"))!;
    expect(summary.content).toContain(
      "<original_question>Original enterprise question</original_question>",
    );

    const truncated = truncateToLastCompaction([...msgs.slice(0, 4), summary, msgs[msgs.length - 1]!]);
    expect(truncated[0]!.role).toBe("system");
    expect(truncated.some((m) => m.message_id === summary.message_id)).toBe(true);
    expect(truncated).toHaveLength(3);

    const tool = new ScriptedTool(
      new ToolSpec({ name: "big_read", description: "Returns big payload" }),
      [ToolResultEnvelope.success({ blob: "Z".repeat(500) })],
    );
    const bus = new CapabilityBus([comp]);
    const llm = new ScriptedLLM(
      [
        createModelResponse({
          response_id: "r1",
          model: "frontier-default",
          provider: "anthropic",
          message: createMessage({
            message_id: "m1",
            role: "assistant",
            tool_calls: [createToolCall({ call_id: "c_big", name: "big_read", arguments: {} })],
          }),
          stop_reason: StopReason.TOOL_USE,
          usage: new UsageMetrics({ input_tokens: 100, output_tokens: 20, cache_read_tokens: 900 }),
        }),
        createModelResponse({
          response_id: "r2",
          model: "frontier-default",
          provider: "anthropic",
          message: createMessage({ message_id: "m2", role: "assistant", content: "Done." }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 800, output_tokens: 20, cache_read_tokens: 100 }),
        }),
      ],
      { providerName: "anthropic" },
    );
    const loop = new BoundedAgentLoop({ llm, tools: [tool], bus });
    const outcome = await loop.arun({ userInput: "Read huge spec", ctx });
    expect(outcome.stop_reason).toBe(StopReason.COMPLETED);
    const spilledEvts = outcome.events.filter((e) => e.event_type === "tool_result_spilled");
    expect(spilledEvts).toHaveLength(1);
    const digest = String(spilledEvts[0]!.payload["sha256"]);
    expect(comp.spill_store.readRange(digest)).toContain("ZZZZ");
    expect(comp.cache_health.alerts).toHaveLength(1);

    const emojiSpill = comp.spill_store.spill("😀😀", { previewChars: 1 });
    expect(emojiSpill["total_chars"]).toBe(2);
    expect(emojiSpill["preview"]).toBe("😀");
  });

  it("enforces exact Rational USD budget, no reasoning double-count, fail-closed lock & Doom-Loop", async () => {
    const registry = ModelPricingRegistry.default();
    expect(() => registry.get("mystery-unpriced-model")).toThrow(UnpricedModelError);

    const price = registry.get("frontier-default");
    const usage = new UsageMetrics({
      input_tokens: 1_000_000,
      output_tokens: 1_000_000,
      reasoning_tokens: 800_000,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
    });
    expect(price.calculateCost(usage).equals(Rational.of(18, 1))).toBe(true);

    const store = new FiveWindowBudgetStore(
      createBudgetWindowLimits({ run_usd: Rational.of(1, 100) }),
    );
    const controller = new PerRunBudgetController({
      pricing: registry,
      store,
      maxCostUsd: Rational.of(1, 100),
      maxSteps: 5,
    });
    const budgetCap = new ExactBudgetAndLoopGuardCapability({ controller });
    const ctx = makeCtx();
    const llm = new ScriptedLLM([new Error("network drop mid-billing")]);
    const loop = new BoundedAgentLoop({ llm, bus: new CapabilityBus([budgetCap]) });

    await expect(loop.arun({ userInput: "hello", ctx })).rejects.toThrow(/network drop/);

    expect(controller.blocked).toBe(true);
    expect(controller.locked_hold_usd.gt(Rational.ZERO)).toBe(true);
    expect(store.heldUsd(`run:${ctx.run_id}`).equals(controller.locked_hold_usd)).toBe(true);
    expect(() => controller.check4dLimits()).toThrow(BudgetExceededError);
    await expect(
      store.reserve({
        reservationId: "res_bad_win",
        model: "frontier-default",
        amountUsd: Rational.of(1, 1000),
        windowKeys: { unknown_window: "u:1" },
      }),
    ).rejects.toThrow(/Unknown budget window/);

    const detector = new DoomLoopDetector();
    expect(
      detector.observeToolCall({ toolName: "search", arguments: { q: "x" }, isError: false }),
    ).toBeNull();
    expect(
      detector.observeToolCall({ toolName: "search", arguments: { q: "x" }, isError: false }),
    ).toBeNull();
    expect(
      detector.observeToolCall({ toolName: "search", arguments: { q: "x" }, isError: false }),
    ).not.toBeNull();
    expect(
      detector.observeToolCall({ toolName: "search", arguments: { q: "x" }, isError: false }),
    ).not.toBeNull();
    expect(() =>
      detector.observeToolCall({ toolName: "search", arguments: { q: "x" }, isError: false }),
    ).toThrow(LoopDetectedError);
  });

  it("enforces Gateway failover, 5 model slots, safe JSON repair, 7-tier router & circuit breaker", async () => {
    const slots = new ModelSlotRegistry();
    expect(() =>
      slots.bind(
        createModelSlotEntry({
          slot: ModelSlot.EMBEDDING,
          provider: "deepseek",
          model: "deepseek-r1",
          is_reasoning_model: true,
        }),
      ),
    ).toThrow(/Cannot bind reasoning model/);
    slots.bind(
      createModelSlotEntry({ slot: ModelSlot.EMBEDDING, provider: "bge", model: "bge-m3" }),
    );
    expect(slots.get(ModelSlot.EMBEDDING).model).toBe("bge-m3");

    expect(hasUnterminatedString('{"path": "a.py", "content": "half written')).toBe(true);
    expect(() => safeJsonRepair('{"path": "a.py", "content": "half written')).toThrow(
      /unterminated string/,
    );
    expect(safeJsonRepair('```json\n{"formula": "\\alpha"}\n```')).toEqual({
      formula: "\\alpha",
    });

    const router = new SevenTierModelRouter();
    const ambiguous = router.route({
      query: "Need special discount",
      classifierScores: [
        ["approve", 0.52],
        ["reject", 0.45],
      ],
    });
    expect(ambiguous.requires_human_review).toBe(true);
    const degraded = router.route({
      query: "anything",
      degradationLevel: DegradationLevel.L1_SMALL,
    });
    expect(degraded.target_model).toBe("small-default");
    expect(router.route({ query: "status ok" }).tier).toBe("regex_rule");
    expect(router.route({ query: "status状态" }).tier).not.toBe("regex_rule");
    expect(() => createResolvedRunOptions({ temperature: 2.5 })).toThrow(/temperature/);
    expect(() => createResolvedRunOptions({ temperature: -0.1 })).toThrow(/temperature/);

    const origReq = createModelRequest({
      model: "frontier-default",
      provider: "anthropic",
      messages: [
        createMessage({
          message_id: "m_r",
          role: "assistant",
          content: "thinking",
          reasoning_blocks: [
            createReasoningBlock({
              provider: "anthropic",
              text: "...",
              signature: "sig_123",
            }),
          ],
        }),
      ],
      provider_options: { cache_control: { type: "ephemeral" }, custom_tag: "keep" },
    });
    const cleaned = stripProviderSpecificStateForFallback(origReq, {
      targetProvider: "openai",
      targetModel: "fallback-frontier",
    });
    expect("cache_control" in cleaned.provider_options).toBe(false);
    expect(cleaned.provider_options["custom_tag"]).toBe("keep");
    expect(cleaned.messages[0]!.reasoning_blocks).toEqual([]);

    const clock = new FrozenClock();
    const gateway = new ResilienceAndGatewayCapability({
      maxTransientRetries: 3,
      baseBackoffSeconds: 0.0,
      fallbackTarget: ["openai", "fallback-frontier"],
      rateLimiter: new DualBucketRateLimiter({ clock }),
      circuitBreaker: new ToolCircuitBreaker({
        failureThreshold: 3,
        cooldownSeconds: 300.0,
        clock,
      }),
      rng: new SeededRng(7),
    });
    const ctx = makeCtx({ clock });
    const llm = new ScriptedLLM(
      [
        new TransientInfraError("overloaded 1", { statusCode: 529 }),
        new TransientInfraError("overloaded 2", { statusCode: 529 }),
        createModelResponse({
          response_id: "r_fb",
          model: "fallback-frontier",
          provider: "openai",
          message: createMessage({
            message_id: "m_fb",
            role: "assistant",
            content: "Recovered on fallback",
          }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 50, output_tokens: 10 }),
        }),
      ],
      { providerName: "anthropic" },
    );
    const comp = new ContextCompactionCapability();
    const bus = new CapabilityBus([comp, gateway]);
    const loop = new BoundedAgentLoop({ llm, bus });
    const outcome = await loop.arun({ userInput: "Check enterprise SLA", ctx });
    expect(outcome.stop_reason).toBe(StopReason.COMPLETED);
    expect(outcome.final_message?.content).toBe("Recovered on fallback");
    const lastCall = llm.recorded_calls[llm.recorded_calls.length - 1]!;
    expect(lastCall.model).toBe("fallback-frontier");
    expect(
      "cache_breakpoints" in (lastCall.metadata["provider_options"] as Record<string, unknown>),
    ).toBe(false);

    const termLlm = new ScriptedLLM([new TerminalBusinessError("Out of stock")]);
    const termLoop = new BoundedAgentLoop({ llm: termLlm, bus: new CapabilityBus([gateway]) });
    await expect(
      termLoop.arun({ userInput: "buy", ctx: makeCtx({ clock }) }),
    ).rejects.toThrow(TerminalBusinessError);
    expect(termLlm.recorded_calls).toHaveLength(1);

    const cb = gateway.circuit_breaker;
    expect(cb.recordFailure("erp_lookup")).toBe(false);
    expect(cb.recordFailure("erp_lookup")).toBe(false);
    expect(cb.recordFailure("erp_lookup")).toBe(true);
    expect(() => cb.assertClosed("erp_lookup")).toThrow(CircuitOpenError);
    clock.advance(301.0);
    cb.assertClosed("erp_lookup");
  });

  it("enforces BoundedAgentLoop steer, stop-gate cap, wrap-up & outer StateGraph mounting", async () => {
    class AlwaysVetoStopGate extends BaseCapability {
      public override readonly capability_id = "strict_verifier";
      public override async onStopGate() {
        return createStopGateDecision({ action: "continue", nudge_message: "Run tests again" });
      }
    }

    const vetoLlm = new ScriptedLLM(
      Array.from({ length: 5 }, (_, i) =>
        createModelResponse({
          response_id: `r${i}`,
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: `m${i}`, role: "assistant", content: `draft ${i}` }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
        }),
      ),
    );
    const vetoLoop = new BoundedAgentLoop({
      llm: vetoLlm,
      bus: new CapabilityBus([new AlwaysVetoStopGate()]),
    });
    const vetoRes = await vetoLoop.arun({
      userInput: "Fix bug",
      ctx: makeCtx({ maxSteps: 5, stopHookBlockCap: 2 }),
    });
    expect(vetoRes.stop_reason).toBe(StopReason.LOOP_DETECTED);
    expect(vetoRes.metadata["stop_gate_status"]).toBe("limit");

    const ctx = makeCtx({ maxSteps: 1, wrapUpOnLimit: true });
    ctx.scope.enqueueSteer("Focus only on PROTO-2 modules");
    const tool = new ScriptedTool(
      new ToolSpec({ name: "search_kb", description: "Search enterprise KB" }),
    );
    const steerLlm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "c1", name: "search_kb", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 30, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "r2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m2",
          role: "assistant",
          content: "PROTO-2 summary.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 40, output_tokens: 10 }),
      }),
    ]);
    const steerLoop = new BoundedAgentLoop({ llm: steerLlm, tools: [tool] });
    const wrapOutcome = await steerLoop.arun({ userInput: "Check enterprise", ctx });
    expect(wrapOutcome.stop_reason).toBe(StopReason.BUDGET_EXCEEDED);
    expect(wrapOutcome.final_message?.content).toBe("PROTO-2 summary.");
    expect(steerLlm.recorded_calls[steerLlm.recorded_calls.length - 1]!.tool_choice).toBe("none");
    expect(steerLlm.recorded_calls[0]!.messages.some((m) => m.content.includes("PROTO-2"))).toBe(
      true,
    );

    const gLlm = new ScriptedLLM([
      createModelResponse({
        response_id: "rg1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "mg1",
          role: "assistant",
          content: "Approved recommendation",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 8 }),
      }),
    ]);
    const inner = new BoundedAgentLoop({ llm: gLlm });
    const schema = new StateSchema([
      new LastValue("query", ""),
      new LastValue("agent_answer", ""),
      new LastValue("agent_stop_reason", ""),
    ]);
    const g = new StateGraph(schema);
    g.addNode(
      "agent_node",
      inner.asGraphNode({
        principal: ctx.principal,
        options: createResolvedRunOptions({ max_steps: 3 }),
      }),
    );
    g.addEdge(START, "agent_node").addEdge("agent_node", END);
    const compiled = g.compile({ env: DeterministicEnv.deterministic({ namespace: "mount" }) });
    const gRes = await compiled.ainvoke(
      { query: "Recommend hardware_module" },
      { threadId: "g_t1" },
    );
    expect(gRes.status).toBe("completed");
    expect(gRes.state["agent_answer"]).toBe("Approved recommendation");
  });
});
