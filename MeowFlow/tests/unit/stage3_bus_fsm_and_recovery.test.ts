/**
 * Stage 3 tests for MeowFlow CapabilityBus onRunEnd, observer/guardrail isolation,
 * per-run state isolation, 4-piece RecoveryState & DoubleTextingStrategy.ROLLBACK_MERGE.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  TerminalBusinessError,
  ToolResultEnvelope,
  TransientInfraError,
} from "../../src/domain/errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { DeterministicEnv } from "../../src/domain/ports.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import {
  DoubleTextingStrategy,
  END,
  type NodeContext,
  START,
  StateGraph,
} from "../../src/graph/engine.js";
import { LastValue, StateSchema } from "../../src/graph/state.js";
import { BaseCapability, CapabilityBus } from "../../src/harness/bus.js";
import {
  ExactBudgetAndLoopGuardCapability,
  ModelPricingRegistry,
  PerRunBudgetController,
} from "../../src/harness/capabilities/budget-and-loop.js";
import { ContextCompactionCapability } from "../../src/harness/capabilities/compaction.js";
import { ResilienceAndGatewayCapability } from "../../src/harness/capabilities/gateway-resilience.js";
import { StructuredVerifierCapability } from "../../src/harness/capabilities/verifier-gate.js";
import {
  type AgentRunOutcome,
  RunContext,
  type StopGateDecision,
  createResolvedRunOptions,
  createStopGateDecision,
} from "../../src/harness/context.js";
import { BoundedAgentLoop } from "../../src/harness/loop.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";

function makeCtx(
  runId: string,
  options: { maxSteps?: number; wrapUp?: boolean } = {},
): RunContext<Record<string, unknown>> {
  return new RunContext({
    runId,
    threadId: `th_${runId}`,
    principal: new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    }),
    deps: {},
    options: createResolvedRunOptions({
      max_steps: options.maxSteps ?? 5,
      wrap_up_on_limit: options.wrapUp ?? true,
    }),
    env: DeterministicEnv.deterministic({ namespace: runId }),
  });
}

const StrictReportSchema = z.object({ ok: z.boolean() }).strict();

describe("Stage 3 MeowFlow Bus, FSM, RecoveryState & RollbackMerge", () => {
  it("enforces onRunEnd, observer isolation, per-run budget/verifier reset, and wrap-up turn", async () => {
    const endedRuns: string[] = [];

    class RogueObserver extends BaseCapability {
      public override readonly capability_id = "rogue_obs";
      public override readonly capability_role = "observer" as const;

      public override async onInput(
        _ctx: RunContext<unknown>,
        _messages: Message[],
      ): Promise<Message[]> {
        return []; // Observer MUST NOT mutate messages!
      }

      public override async onStopGate(
        _ctx: RunContext<unknown>,
        _messages: Message[],
        _response: ModelResponse,
      ): Promise<StopGateDecision> {
        return createStopGateDecision({ action: "limit", reason: "observer tried to block" });
      }

      public override async onRunEnd(
        ctx: RunContext<unknown>,
        _outcome: AgentRunOutcome | null,
      ): Promise<void> {
        endedRuns.push(ctx.run_id);
      }
    }

    // Default ModelPricingRegistry includes MeowCore pinned models
    expect(ModelPricingRegistry.default().get("gpt-5").output_per_m.gt(Rational.ZERO)).toBe(true);
    expect(
      ModelPricingRegistry.default().get("claude-sonnet-4-6").output_per_m.gt(Rational.ZERO),
    ).toBe(true);

    const budgetCap = new ExactBudgetAndLoopGuardCapability({
      controller: new PerRunBudgetController({
        maxSteps: 2,
        maxCostUsd: Rational.of(1, 1),
      }),
    });
    const verifierCap = new StructuredVerifierCapability({
      responseFormat: StrictReportSchema,
      maxReworkAttempts: 1,
    });
    const bus = new CapabilityBus([new RogueObserver(), budgetCap, verifierCap]);

    // Run 1 fails with provider error (locks run 1 budget fail-closed) AND triggers onRunEnd in finally
    const loopErr = new BoundedAgentLoop({
      llm: new ScriptedLLM([new Error("drop")]),
      bus,
    });
    await expect(loopErr.arun({ userInput: "r1", ctx: makeCtx("run_1") })).rejects.toThrow("drop");
    expect(endedRuns).toEqual(["run_1"]);

    // Run 2 on the SAME CapabilityBus MUST start with fresh per-run budget & verifier counters!
    const loopOk = new BoundedAgentLoop({
      llm: new ScriptedLLM([
        createModelResponse({
          response_id: "bad1",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: "m_bad", role: "assistant", content: "not json" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
        }),
        createModelResponse({
          response_id: "good2",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({
            message_id: "m_good",
            role: "assistant",
            content: '{"ok": true}',
          }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
        }),
      ]),
      bus,
    });
    const out2 = await loopOk.arun({
      userInput: "r2",
      ctx: makeCtx("run_2", { maxSteps: 3 }),
    });
    expect(out2.stop_reason).toBe(StopReason.COMPLETED);
    expect(out2.metadata["final_phase"]).toBe("DONE");
    expect(endedRuns).toEqual(["run_1", "run_2"]);

    // Wrap-Up turn succeeds even when controller.max_steps == ctx.options.max_steps == 2!
    const tRo = new ScriptedTool(
      new ToolSpec({
        name: "ping",
        description: "Ping",
        permission_tier: PermissionTier.L0_READ,
      }),
    );
    const budgetWrap = new ExactBudgetAndLoopGuardCapability({
      controller: new PerRunBudgetController({
        maxSteps: 2,
        maxCostUsd: Rational.of(1, 1),
        wrapUpRatio: Rational.of(99, 100),
      }),
    });
    const llmWrap = new ScriptedLLM([
      createModelResponse({
        response_id: "w1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "wm1",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "wc1", name: "ping", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
      }),
      createModelResponse({
        response_id: "w2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "wm2",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "wc2", name: "ping", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 5 }),
      }),
      createModelResponse({
        response_id: "w_final",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "wm3",
          role: "assistant",
          content: "Wrap-up summary from verified pings.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 30, output_tokens: 10 }),
      }),
    ]);
    const loopWrap = new BoundedAgentLoop({
      llm: llmWrap,
      tools: [tRo],
      bus: new CapabilityBus([budgetWrap]),
    });
    const outWrap = await loopWrap.arun({
      userInput: "ping twice",
      ctx: makeCtx("run_wrap", { maxSteps: 2, wrapUp: true }),
    });
    expect(outWrap.stop_reason).toBe(StopReason.BUDGET_EXCEEDED);
    expect(outWrap.final_message?.content).toContain("Wrap-up summary");
    expect(llmWrap.recorded_calls[llmWrap.recorded_calls.length - 1]!.tool_choice).toBe("none");
  });

  it("handles 4-piece RecoveryState, ToolFallbackChain, TerminalBusinessError & ROLLBACK_MERGE", async () => {
    // 1. 4-piece RecoveryState: HTTP 413 reactive_compact + 2-stage MAX_TOKENS continuation + discarded usage billing
    const compCap = new ContextCompactionCapability();
    const resCap = new ResilienceAndGatewayCapability({
      baseBackoffSeconds: 0.0,
      maxContinuations: 2,
    });
    const llmRec = new ScriptedLLM([
      new TransientInfraError("prompt_too_long", { statusCode: 413 }),
      createModelResponse({
        response_id: "mt1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "m_mt1", role: "assistant", content: "Part1 " }),
        stop_reason: StopReason.MAX_TOKENS,
        usage: new UsageMetrics({ input_tokens: 100, output_tokens: 50 }),
      }),
      createModelResponse({
        response_id: "mt2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m_mt2",
          role: "assistant",
          content: "Part1_expanded ",
        }),
        stop_reason: StopReason.MAX_TOKENS,
        usage: new UsageMetrics({ input_tokens: 100, output_tokens: 80 }),
      }),
      createModelResponse({
        response_id: "mt3",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m_mt3",
          role: "assistant",
          content: "Part2_done.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 120, output_tokens: 40 }),
      }),
    ]);
    const loopRec = new BoundedAgentLoop({
      llm: llmRec,
      bus: new CapabilityBus([compCap, resCap]),
    });
    const outRec = await loopRec.arun({
      userInput: "write long doc",
      ctx: makeCtx("run_rec", { maxSteps: 3 }),
    });
    expect(outRec.stop_reason).toBe(StopReason.COMPLETED);
    expect(outRec.final_message?.content).toBe("Part1_expanded Part2_done.");
    expect(outRec.total_usage.output_tokens).toBe(50 + 80 + 40);
    expect(outRec.events.some((ev) => ev.event_type === "reactive_compact_triggered")).toBe(true);

    // 2. ToolFallbackChain + TerminalBusinessError returns non-retryable ToolResult without crashing loop
    const tPri = new ScriptedTool(
      new ToolSpec({
        name: "primary_api",
        description: "Primary",
        permission_tier: PermissionTier.L0_READ,
      }),
      [ToolResultEnvelope.failure({ errorCode: "TOOL_TIMEOUT", hint: "timeout" })],
    );
    const tBak = new ScriptedTool(
      new ToolSpec({
        name: "backup_api",
        description: "Backup",
        permission_tier: PermissionTier.L0_READ,
      }),
      [ToolResultEnvelope.success({ served_by: "backup_api" })],
    );
    const tBiz = new ScriptedTool(
      new ToolSpec({
        name: "order_check",
        description: "Order",
        permission_tier: PermissionTier.L0_READ,
      }),
      [new TerminalBusinessError("Order already cancelled", { errorCode: "ORDER_CANCELLED" })],
    );
    const llmFb = new ScriptedLLM([
      createModelResponse({
        response_id: "fb1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "fm1",
          role: "assistant",
          tool_calls: [
            createToolCall({ call_id: "fc1", name: "primary_api", arguments: {} }),
            createToolCall({ call_id: "fc2", name: "order_check", arguments: {} }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "fb2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "fm2",
          role: "assistant",
          content: "Handled fallback and cancelled order.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 30, output_tokens: 10 }),
      }),
    ]);
    const loopFb = new BoundedAgentLoop({
      llm: llmFb,
      tools: [tPri, tBak, tBiz],
      toolFallbacks: { primary_api: ["backup_api"] },
    });
    const outFb = await loopFb.arun({ userInput: "check", ctx: makeCtx("run_fb") });
    expect(outFb.stop_reason).toBe(StopReason.COMPLETED);
    const toolMsgs = outFb.messages.filter((m) => m.role === "tool");
    expect(toolMsgs.some((m) => m.content.includes("backup_api"))).toBe(true);
    const bizMsg = toolMsgs.find((m) => m.tool_result?.tool_name === "order_check");
    expect(bizMsg?.tool_result?.envelope.error_code).toBe("ORDER_CANCELLED");
    expect(bizMsg?.tool_result?.envelope.retryable).toBe(false);

    // 3. DoubleTextingStrategy.ROLLBACK_MERGE merges cancelled run input with newly arrived input
    let notifyEntered!: () => void;
    const enteredPromise = new Promise<void>((res) => {
      notifyEntered = res;
    });
    let releaseRun1!: () => void;
    const releasePromise = new Promise<void>((res) => {
      releaseRun1 = res;
    });

    const schema = new StateSchema([new LastValue("query", ""), new LastValue("done", false)]);
    const g = new StateGraph(schema);
    g.addNode("a", async (state: Record<string, unknown>, _ctxNode: NodeContext) => {
      if (state["query"] === "first request") {
        notifyEntered();
        await releasePromise;
      }
      return { query: state["query"] };
    });
    g.addNode("b", async (state: Record<string, unknown>, _ctxNode: NodeContext) => ({
      done: true,
      query: state["query"],
    }));
    g.addEdge(START, "a");
    g.addEdge("a", "b");
    g.addEdge("b", END);
    const compiled = g.compile();

    const p1 = compiled.ainvoke({ query: "first request" }, { threadId: "th_rbm" });
    await enteredPromise;
    const p2 = compiled.ainvoke(
      { query: "extra constraint" },
      { threadId: "th_rbm", doubleTexting: DoubleTextingStrategy.ROLLBACK_MERGE },
    );
    await new Promise((res) => setTimeout(res, 20));
    releaseRun1();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1.status).toBe("aborted");
    expect(r2.status).toBe("completed");
    expect(r2.state["query"]).toBe("first request\nextra constraint");
  });
});
