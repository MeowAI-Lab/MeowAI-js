/**
 * H2 tests: Layered Compaction, Prompt Cache Monitor, Exact Rational USD Budget, DoomLoop & Resilience.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  CircuitOpenError,
  ContextCompactionEngine,
  DoomLoopDetector,
  FrozenClock,
  GatewayResilienceEngine,
  LoopDetectedError,
  ModelPricingRegistry,
  ModelSlot,
  ModelSlotRegistry,
  PerRunBudgetController,
  SeededRng,
  SevenTierRouter,
  StopReason,
  TerminalBusinessError,
  ToolCircuitBreaker,
  ToolResultEnvelope,
  TransientInfraError,
  UnpricedModelError,
  UsageMetrics,
  buildProviderCacheHints,
  cleanForCrossProviderFallback,
  createBudgetWindowLimits,
  createMessage,
  createModelResponse,
  createReasoningBlock,
  createToolCall,
  createToolResult,
  encodeToonRows,
  hasUnterminatedString,
  projectToolPairClosure,
  safeJsonRepair,
  truncateToLastCompaction,
} from "../../src/index.js";

describe("H2 compaction, prompt cache monitor, rational budget & gateway resilience", () => {
  it("supports TOON, BFS tool-pair closure, SpillStore, cache hit-rate monitor & non-destructive compaction", () => {
    expect(encodeToonRows([{ a: 1, b: 2 }])).toBe("a|b\n1|2");

    const msgs = [
      createMessage({
        message_id: "s0",
        role: "system",
        content: "Pinned safety rules",
        pinned: true,
      }),
      createMessage({ message_id: "u0", role: "user", content: "Fix PROTO-2 clamp" }),
      createMessage({
        message_id: "a1",
        role: "assistant",
        tool_calls: [createToolCall({ call_id: "c1", name: "read", arguments: {} })],
      }),
      createMessage({
        message_id: "t1",
        role: "tool",
        content: "data 1",
        tool_result: createToolResult({
          call_id: "c1",
          tool_name: "read",
          envelope: ToolResultEnvelope.success({ v: 1 }),
        }),
      }),
      createMessage({
        message_id: "a2",
        role: "assistant",
        tool_calls: [createToolCall({ call_id: "c2", name: "read", arguments: {} })],
      }),
      createMessage({
        message_id: "t2",
        role: "tool",
        content: "data 2",
        tool_result: createToolResult({
          call_id: "c2",
          tool_name: "read",
          envelope: ToolResultEnvelope.success({ v: 2 }),
        }),
      }),
      createMessage({ message_id: "u_last", role: "user", content: "Continue" }),
    ];

    const bedrockHints = buildProviderCacheHints({ provider: "bedrock", messages: msgs });
    expect(bedrockHints["cache_point_indices"]).toContain(5);

    const projected = projectToolPairClosure(msgs, { targetCount: 5 });
    const callIds = new Set(projected.flatMap((m) => m.tool_calls.map((tc) => tc.call_id)));
    const resultIds = new Set(
      projected.filter((m) => m.tool_result !== null).map((m) => m.tool_result!.call_id),
    );
    expect(callIds).toEqual(resultIds);

    const eng = new ContextCompactionEngine({ maxSingleToolChars: 50 });
    const spilled = eng.spillToolResultIfOversized(
      createToolResult({
        call_id: "c_big",
        tool_name: "grep",
        envelope: ToolResultEnvelope.success({ blob: "X".repeat(200) }),
      }),
    );
    expect(spilled.envelope.data as Record<string, unknown>).toHaveProperty("sha256");

    // Prefix stability & cache hit-rate drop detection
    expect(
      eng.cache_monitor.checkPrefix({ systemText: "sys_v1", sortedToolNames: ["a", "b"] }),
    ).toBe(false);
    expect(
      eng.cache_monitor.checkPrefix({ systemText: "sys_v2", sortedToolNames: ["a", "b"] }),
    ).toBe(true);
    eng.calibrateAfterResponse(
      100,
      new UsageMetrics({ input_tokens: 100, output_tokens: 10, cache_read_tokens: 900 }),
    );
    const alert = eng.calibrateAfterResponse(
      100,
      new UsageMetrics({ input_tokens: 800, output_tokens: 10, cache_read_tokens: 100 }),
    );
    expect(alert).not.toBeNull();
    expect(alert!["kind"]).toBe("cache_hit_drop");

    const compacted = eng.compactHistorySidecar(msgs, { summaryId: "s1" });
    const summary = compacted.find((m) => m.message_id.startsWith("compact_summary_"))!;
    expect(summary.content).toContain("<original_question>Fix PROTO-2 clamp</original_question>");
    expect(truncateToLastCompaction([...msgs.slice(0, 4), summary, msgs[msgs.length - 1]!])).toHaveLength(
      3,
    );
  });

  it("enforces exact Rational budget, Fail-Closed hold, DoomLoop, JSON repair, 7-tier router & 2x529 failover", async () => {
    const reg = ModelPricingRegistry.default();
    expect(() => reg.get("unknown-model")).toThrow(UnpricedModelError);

    // Reasoning tokens MUST NOT be double-counted!
    const cost = reg.get("frontier-default").calculateCost(
      new UsageMetrics({
        input_tokens: 1_000_000,
        output_tokens: 1_000_000,
        reasoning_tokens: 700_000,
      }),
    );
    expect(cost.equals(Rational.of(18, 1))).toBe(true);

    const ctrl = new PerRunBudgetController({
      pricing: reg,
      limits: createBudgetWindowLimits({ run_usd: Rational.of(1, 100) }),
    });
    const res = await ctrl.reserve({
      reservationId: "r1",
      model: "frontier-default",
      estimatedInputTokens: 100,
      maxOutputTokens: 100,
      windowKeys: { run: "run:1" },
    });
    await ctrl.blockFailClosed(res, "timeout");
    expect(ctrl.blocked).toBe(true);
    expect(ctrl.locked_hold_usd.equals(res.reserved_usd)).toBe(true);
    expect(() => ctrl.check4d()).toThrow(BudgetExceededError);

    const dl = new DoomLoopDetector();
    dl.observeTool({ toolName: "read", arguments: { p: "a" }, isError: false });
    dl.observeTool({ toolName: "read", arguments: { p: "a" }, isError: false });
    expect(
      dl.observeTool({ toolName: "read", arguments: { p: "a" }, isError: false }),
    ).not.toBeNull();
    dl.observeTool({ toolName: "read", arguments: { p: "a" }, isError: false });
    expect(() =>
      dl.observeTool({ toolName: "read", arguments: { p: "a" }, isError: false }),
    ).toThrow(LoopDetectedError);

    // 5 model slots + safe JSON repair + 7-tier router + cross-provider fallback + circuit breaker
    const slots = new ModelSlotRegistry();
    expect(() =>
      slots.bind(ModelSlot.EMBEDDING, "ds", "r1", { isReasoning: true }),
    ).toThrow(/EMBEDDING/);
    expect(hasUnterminatedString('{"a": "cut')).toBe(true);
    expect(() => safeJsonRepair('{"a": "cut')).toThrow(/unterminated/);
    expect(safeJsonRepair('{"expr": "\\alpha"}')).toEqual({ expr: "\\alpha" });

    const [model, review] = new SevenTierRouter().route({
      query: "x",
      classifierScores: [
        ["a", 0.52],
        ["b", 0.45],
      ],
    });
    expect(model).toBe("frontier-default");
    expect(review).toBe(true);

    const mRb = createMessage({
      message_id: "m1",
      role: "assistant",
      content: "hi",
      reasoning_blocks: [createReasoningBlock({ provider: "anthropic", signature: "sig" })],
    });
    const [cMsgs, cOpts] = cleanForCrossProviderFallback({
      messages: [mRb],
      providerOptions: { cache_control: { type: "ephemeral" }, keep: 1 },
      targetProvider: "openai",
    });
    expect("cache_control" in cOpts).toBe(false);
    expect(cOpts["keep"]).toBe(1);
    expect(cMsgs[0]!.reasoning_blocks).toEqual([]);

    // 2x 529 triggers failover; TerminalBusinessError never retried
    const gw = new GatewayResilienceEngine({ rng: new SeededRng(1) });
    const seenModels: string[] = [];
    const out = await gw.executeWithRecovery({
      model: "frontier-default",
      messages: [mRb],
      providerOptions: { cache_control: true },
      maxTokens: 256,
      callFn: async (m) => {
        seenModels.push(m);
        if (seenModels.length <= 2) {
          throw new TransientInfraError("overloaded", { statusCode: 529 });
        }
        return createModelResponse({
          response_id: "ok",
          model: m,
          provider: "openai",
          message: createMessage({ message_id: "okm", role: "assistant", content: "ok" }),
          stop_reason: StopReason.COMPLETED,
        });
      },
    });
    expect(out.model).toBe("fallback-frontier");

    await expect(
      gw.executeWithRecovery({
        model: "frontier-default",
        messages: [],
        providerOptions: {},
        maxTokens: 100,
        callFn: async () => {
          throw new TerminalBusinessError("OOS");
        },
      }),
    ).rejects.toThrow(TerminalBusinessError);

    const clk = new FrozenClock();
    const cb = new ToolCircuitBreaker({ threshold: 3, cooldownSeconds: 300.0, clock: clk });
    cb.record("erp", { failed: true });
    cb.record("erp", { failed: true });
    expect(cb.record("erp", { failed: true })).toBe(true);
    expect(() => cb.assertClosed("erp")).toThrow(CircuitOpenError);
    clk.advance(301.0);
    cb.assertClosed("erp");
  });
});
