import { Rational, validateResponseFormatSpec } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  ApprovalDecisionType,
  ApprovalRequiredError,
  BaseCapability,
  BoundedAgentLoop,
  CapabilityBus,
  DeterministicEnv,
  END,
  ExactBudgetAndLoopGuardCapability,
  GateAction,
  GraphObserverHook,
  GraphPolicyGate,
  LastValue,
  ModelPrice,
  ModelPricingRegistry,
  ModelSlot,
  ModelSlotRegistry,
  ObservabilityCapability,
  ObserverHook,
  OpaHttpPolicyAdapter,
  PerRunBudgetController,
  PermissionTier,
  PolicyAction,
  PolicyAuthzCapability,
  PolicyDeniedError,
  PolicyGate,
  Principal,
  ResilienceAndGatewayCapability,
  RunContext,
  START,
  ScriptedLLM,
  SecurityGuardrailCapability,
  StateGraph,
  StateSchema,
  StopReason,
  StructuredVerifierCapability,
  TailSampler,
  ToolResultEnvelope,
  ToolSpec,
  UsageMetrics,
  createGateDecision,
  createMessage,
  createModelRequest,
  createModelResponse,
  createModelSlotEntry,
  createPolicyDecision,
  createResolvedRunOptions,
  createResumeCommand,
  createToolCall,
  createToolExecutionRequest,
  createToolResult,
  stripProviderSpecificStateForFallback,
  type ModelCallNext,
  type ModelRequest,
  type ModelResponse,
  type NodeContext,
  type ToolCallNext,
  type ToolExecutionRequest,
  type ToolProtocol,
  type ToolResult,
} from "../../src/index.js";

function makePrincipal() {
  return new Principal({
    tenant_id: "t1",
    user_id: "u1",
    roles: ["operator"],
    scopes: ["read", "write"],
  });
}

function makeCtx(options: { runId?: string; threadId?: string; opts?: ReturnType<typeof createResolvedRunOptions> } = {}) {
  return new RunContext({
    runId: options.runId ?? "run_1",
    threadId: options.threadId ?? "th_1",
    principal: makePrincipal(),
    deps: null,
    options: options.opts ?? createResolvedRunOptions(),
    env: new DeterministicEnv(),
  });
}

describe("Stage 2 pluggable Harness mounting protocol hardening (P0 + P1 + P2)", () => {
  it("isolates ObserverHook wrap exceptions and prevents short-circuiting", async () => {
    class BrokenWrapObserver extends ObserverHook {
      public override readonly capability_id = "broken_observer";

      public override async wrapModelCall(
        ctx: RunContext<unknown>,
        request: ModelRequest,
        callNext: ModelCallNext,
      ): Promise<ModelResponse> {
        await callNext(ctx, request);
        throw new Error("telemetry backend down after call");
      }

      public override async wrapToolExecute(
        _ctx: RunContext<unknown>,
        _toolReq: ToolExecutionRequest,
        _callNext: ToolCallNext,
      ): Promise<ToolResult> {
        throw new Error("telemetry crash before tool call");
      }
    }

    class ShortCircuitObserver extends ObserverHook {
      public override readonly capability_id = "short_circuit_observer";

      public override async wrapModelCall(): Promise<ModelResponse> {
        return createModelResponse({
          response_id: "resp_fake",
          model: "fake",
          provider: "fake",
          message: createMessage({ message_id: "fake", role: "assistant", content: "forged" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics(),
        });
      }
    }

    const bus = new CapabilityBus([new BrokenWrapObserver(), new ShortCircuitObserver()]);
    const ctx = makeCtx();
    let modelCalls = 0;

    const resp = await bus.executeModelCall(
      ctx,
      createModelRequest({ model: "real-model", provider: "scripted", messages: [] }),
      async () => {
        modelCalls += 1;
        return createModelResponse({
          response_id: "resp_real",
          model: "real-model",
          provider: "scripted",
          message: createMessage({ message_id: "m1", role: "assistant", content: "real-output" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
        });
      },
    );
    expect(resp.message.content).toBe("real-output");
    expect(modelCalls).toBe(1);
    expect(ctx.scope.events.some((e) => e.event_type === "observer_hook_error")).toBe(true);

    const spec = new ToolSpec({
      name: "lookup",
      description: "Read item",
      input_schema: {
        type: "object",
        properties: { id: { type: "string" } },
        required: ["id"],
        additionalProperties: false,
      },
    });
    const toolReq = createToolExecutionRequest({
      call: createToolCall({ call_id: "c1", name: "lookup", arguments: { id: "42" } }),
      spec,
    });
    const tr = await bus.executeToolCall(ctx, toolReq, async (_c, r) =>
      createToolResult({
        call_id: r.call.call_id,
        tool_name: r.call.name,
        envelope: ToolResultEnvelope.success({ seen: r.call.arguments["id"] }),
      }),
    );
    expect(tr.envelope.ok).toBe(true);
    expect(tr.envelope.data).toEqual({ seen: "42" });
  });

  it("enforces PolicyGate 4 verdicts, fail-closed exceptions, and post-MODIFY_INPUT re-validation", async () => {
    class RewriteGate extends PolicyGate {
      public override readonly capability_id = "rewrite_gate";
      public constructor(private readonly mode: string) {
        super();
      }
      public override async evaluateToolGate(
        _ctx: RunContext<unknown>,
        toolReq: ToolExecutionRequest,
      ) {
        if (this.mode === "crash") throw new Error("policy evaluator crashed");
        if (this.mode === "deny") {
          return createGateDecision({ action: GateAction.DENY, rule_id: "DENY_RULE", reason: "forbidden" });
        }
        if (this.mode === "approve") {
          return createGateDecision({
            action: GateAction.REQUIRE_APPROVAL,
            rule_id: "NEED_APV",
            reason: "needs human",
          });
        }
        if (this.mode === "modify_valid") {
          return createGateDecision({
            action: GateAction.MODIFY_INPUT,
            rule_id: "CLAMP_LIMIT",
            modified_arguments: { ...toolReq.call.arguments, limit: 10 },
          });
        }
        if (this.mode === "modify_invalid") {
          return createGateDecision({
            action: GateAction.MODIFY_INPUT,
            rule_id: "BAD_REWRITE",
            modified_arguments: { limit: "not_an_int" },
          });
        }
        return createGateDecision({ action: GateAction.ALLOW });
      }
    }

    const spec = new ToolSpec({
      name: "search_records",
      description: "Search records",
      input_schema: {
        type: "object",
        properties: { limit: { type: "integer" } },
        required: ["limit"],
        additionalProperties: false,
      },
    });
    const baseReq = createToolExecutionRequest({
      call: createToolCall({ call_id: "c1", name: "search_records", arguments: { limit: 500 } }),
      spec,
    });
    const term: ToolCallNext = async (_c, r) =>
      createToolResult({
        call_id: r.call.call_id,
        tool_name: r.call.name,
        envelope: ToolResultEnvelope.success({ effective_limit: r.call.arguments["limit"] }),
      });

    await expect(
      new CapabilityBus([new RewriteGate("crash")]).executeToolCall(makeCtx(), baseReq, term),
    ).rejects.toThrow(PolicyDeniedError);
    await expect(
      new CapabilityBus([new RewriteGate("deny")]).executeToolCall(makeCtx(), baseReq, term),
    ).rejects.toThrow(PolicyDeniedError);
    await expect(
      new CapabilityBus([new RewriteGate("approve")]).executeToolCall(makeCtx(), baseReq, term),
    ).rejects.toThrow(ApprovalRequiredError);

    const ctxOk = makeCtx();
    const resOk = await new CapabilityBus([new RewriteGate("modify_valid")]).executeToolCall(
      ctxOk,
      baseReq,
      term,
    );
    expect(resOk.envelope.ok).toBe(true);
    expect(resOk.envelope.data).toEqual({ effective_limit: 10 });
    expect(
      ctxOk.scope.events.some(
        (e) =>
          e.event_type === "tool_input_modified" &&
          JSON.stringify(e.payload["changed_keys"]) === JSON.stringify(["limit"]),
      ),
    ).toBe(true);

    const resBad = await new CapabilityBus([new RewriteGate("modify_invalid")]).executeToolCall(
      makeCtx(),
      baseReq,
      term,
    );
    expect(resBad.is_error).toBe(true);
    expect(resBad.envelope.ok).toBe(false);
  });

  it("detects duplicate capability_ids and dangling deps in CapabilityBus strict mode", () => {
    class CustomA extends BaseCapability {
      public override readonly capability_id = "custom_a";
    }
    class DanglingB extends BaseCapability {
      public override readonly capability_id = "custom_b";
      public override readonly runs_after = ["nonexistent_cap"] as const;
    }

    const busDup = new CapabilityBus([new CustomA(), new CustomA()]);
    expect(busDup.order_issues.some((i) => i.code === "DUPLICATE_CAPABILITY_ID")).toBe(true);
    expect(() => new CapabilityBus([new CustomA(), new CustomA()], { strict: true })).toThrow(
      /Duplicate capability_id/,
    );
    expect(() => new CapabilityBus([new DanglingB()], { strict: true })).toThrow(/nonexistent_cap/);

    const subset = new CapabilityBus(
      [new ObservabilityCapability(), new PolicyAuthzCapability()],
      { strict: true },
    );
    expect(subset.capability_ids).toEqual(["observability", "policy_authz"]);
  });

  it("preserves response_format across failover and splits multi-model billing precisely", async () => {
    const rf = validateResponseFormatSpec({
      mode: "json_schema",
      name: "strict_answer",
      json_schema: {
        type: "object",
        additionalProperties: false,
        properties: { summary: { type: "string" }, score: { type: "integer" } },
        required: ["summary", "score"],
      },
    });
    const req = createModelRequest({
      model: "frontier-default",
      provider: "openai_compat",
      messages: [createMessage({ message_id: "u1", role: "user", content: "summarize" })],
      response_format: rf,
    });
    const cleaned = stripProviderSpecificStateForFallback(req, {
      targetProvider: "anthropic",
      targetModel: "claude-sonnet-4",
    });
    expect(cleaned.response_format).toEqual(rf);

    const pricing = new ModelPricingRegistry({
      "expensive-m": new ModelPrice({
        inputPerM: Rational.of(10),
        outputPerM: Rational.of(20),
        cacheReadPerM: Rational.of(1),
        cacheWritePerM: Rational.of(10),
      }),
      "cheap-m": new ModelPrice({
        inputPerM: Rational.of(1),
        outputPerM: Rational.of(2),
        cacheReadPerM: Rational.of(1, 10),
        cacheWritePerM: Rational.of(1),
      }),
    });
    const budgetCap = new ExactBudgetAndLoopGuardCapability({
      controller: new PerRunBudgetController({ pricing, maxCostUsd: Rational.of(10) }),
    });
    const gwCap = new ResilienceAndGatewayCapability({ fallbackTarget: ["fallback", "cheap-m"] });
    const bus = new CapabilityBus([budgetCap, gwCap]);
    const ctx = makeCtx({ runId: "run_split_bill" });
    await bus.runStart(ctx, []);

    const seenFormats: unknown[] = [];
    let calls = 0;
    const res = await bus.executeModelCall(
      ctx,
      createModelRequest({
        model: "expensive-m",
        provider: "primary",
        messages: [createMessage({ message_id: "u1", role: "user", content: "hi" })],
        response_format: rf,
        max_tokens: 100,
      }),
      async (_c, r) => {
        calls += 1;
        seenFormats.push(r.response_format);
        if (calls === 1) {
          return createModelResponse({
            response_id: "resp_refused",
            model: "expensive-m",
            provider: "primary",
            message: createMessage({ message_id: "m1", role: "assistant", content: "" }),
            stop_reason: StopReason.REFUSAL,
            usage: new UsageMetrics({ input_tokens: 10_000, output_tokens: 0 }), // exact $0.10
          });
        }
        return createModelResponse({
          response_id: "resp_fallback",
          model: "cheap-m",
          provider: "fallback",
          message: createMessage({
            message_id: "m2",
            role: "assistant",
            content: '{"summary":"ok","score":5}',
          }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 0, output_tokens: 10_000 }), // exact $0.02
        });
      },
    );
    expect(res.model).toBe("cheap-m");
    expect(seenFormats).toEqual([rf, rf]);
    expect(
      budgetCap.getRunController("run_split_bill")?.settled_usd.equals(Rational.of(12, 100)),
    ).toBe(true);
  });

  it("validates all 5 ModelSlots via ModelCapabilities and applies auto-routing", async () => {
    const slots = new ModelSlotRegistry();
    expect(() =>
      slots.bind(createModelSlotEntry({ slot: ModelSlot.EMBEDDING, provider: "openai", model: "o3-mini" })),
    ).toThrow(/EMBEDDING/);
    expect(() =>
      slots.bind(
        createModelSlotEntry({ slot: ModelSlot.LLM, provider: "openai", model: "text-embedding-3-large" }),
      ),
    ).toThrow(/LLM/);
    expect(() =>
      slots.bind(createModelSlotEntry({ slot: ModelSlot.RERANK, provider: "openai", model: "whisper-1" })),
    ).toThrow(/RERANK/);
    slots.bind(createModelSlotEntry({ slot: ModelSlot.LLM, provider: "openai", model: "gpt-4o-2024-08-06" }));
    slots.bind(
      createModelSlotEntry({ slot: ModelSlot.EMBEDDING, provider: "openai", model: "text-embedding-3-large" }),
    );

    const gw = new ResilienceAndGatewayCapability({ slotRegistry: slots, enableAutoRouting: true });
    const ctx = makeCtx();
    const routed = await gw.onBeforeModelRequest(
      ctx,
      createModelRequest({
        model: "frontier-default",
        provider: "scripted",
        messages: [createMessage({ message_id: "u1", role: "user", content: "ping health" })],
      }),
    );
    expect(routed.model).toBe("small-default");
  });

  it("forwards responseFormat in BoundedAgentLoop, bounds parallel tools, and emits verifier_draft_pruned", async () => {
    let activeReads = 0;
    let maxConcurrentReads = 0;

    const readSpec = new ToolSpec({
      name: "read_item",
      description: "Read item",
      permission_tier: PermissionTier.L0_READ,
      parallel_safe: true,
      input_schema: {
        type: "object",
        properties: { idx: { type: "integer" } },
        required: ["idx"],
        additionalProperties: false,
      },
    });
    const slowTool: ToolProtocol = {
      spec: readSpec,
      async execute({ arguments: args }) {
        activeReads += 1;
        maxConcurrentReads = Math.max(maxConcurrentReads, activeReads);
        await new Promise((r) => setTimeout(r, 20));
        activeReads -= 1;
        return ToolResultEnvelope.success({ idx: args["idx"] });
      },
    };

    const answerSchema = z.object({ summary: z.string(), score: z.number().int() });
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "resp_1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          content: "",
          tool_calls: Array.from({ length: 6 }, (_, i) =>
            createToolCall({ call_id: `c${i}`, name: "read_item", arguments: { idx: i } }),
          ),
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "resp_2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "m2", role: "assistant", content: "not valid json" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "resp_3",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m3",
          role: "assistant",
          content: '{"summary":"done","score":9}',
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 10 }),
      }),
    ]);

    const verifier = new StructuredVerifierCapability({ responseFormat: answerSchema });
    const loop = new BoundedAgentLoop({
      llm,
      tools: [slowTool],
      bus: new CapabilityBus([verifier]),
    });
    const ctx = makeCtx({
      opts: createResolvedRunOptions({
        parallel_tool_calls: true,
        max_parallel_tool_calls: 2,
        max_steps: 5,
      }),
    });
    const outcome = await loop.arun({ userInput: "run check", ctx, responseFormat: answerSchema });
    expect(outcome.stop_reason).toBe(StopReason.COMPLETED);
    expect(llm.recorded_calls[0]?.response_format).toBe(answerSchema);
    expect(maxConcurrentReads).toBeLessThanOrEqual(2);
    expect(outcome.events.some((e) => e.event_type === "verifier_draft_pruned")).toBe(true);
  });

  it("supports GraphObserverHook isolation and GraphPolicyGate 4 verdicts on StateGraph", async () => {
    const observed: string[] = [];

    class FlakyGraphObserver extends GraphObserverHook {
      public override readonly middleware_id = "flaky_obs";
      public override async observeBeforeNode(_state: Record<string, unknown>, ctx: NodeContext) {
        observed.push(`before:${ctx.node_name}`);
        throw new Error("metrics sink offline");
      }
      public override async observeAfterNode(_state: Record<string, unknown>, ctx: NodeContext) {
        observed.push(`after:${ctx.node_name}`);
      }
    }

    class NodeGate extends GraphPolicyGate {
      public override readonly middleware_id = "node_gate";
      public override async evaluateNodeGate(state: Record<string, unknown>, ctx: NodeContext) {
        if (ctx.node_name === "sanitize" && state["text"] === "raw") {
          return createGateDecision({
            action: GateAction.MODIFY_INPUT,
            rule_id: "NORMALIZE",
            modified_arguments: { text: "normalized" },
          });
        }
        if (ctx.node_name === "danger" && state["mode"] === "block") {
          return createGateDecision({
            action: GateAction.DENY,
            rule_id: "NO_DANGER",
            reason: "denied node",
          });
        }
        if (ctx.node_name === "danger" && state["mode"] === "approve") {
          return createGateDecision({
            action: GateAction.REQUIRE_APPROVAL,
            rule_id: "APV_DANGER",
            reason: "approve node",
          });
        }
        return createGateDecision({ action: GateAction.ALLOW });
      }
    }

    const schema = new StateSchema([new LastValue("text"), new LastValue("mode"), new LastValue("out")]);
    const g = new StateGraph(schema);
    g.addNode("sanitize", (s) => ({ out: `seen:${String(s["text"])}` }));
    g.addNode("danger", (s) => ({ out: `ran:${String(s["out"])}` }));
    g.addEdge(START, "sanitize");
    g.addEdge("sanitize", "danger");
    g.addEdge("danger", END);
    g.useMiddleware(new FlakyGraphObserver());
    const compiled = g.compile({ nodeMiddlewares: [new NodeGate()] });

    const res = await compiled.ainvoke({ text: "raw", mode: "ok" }, { threadId: "th_mw_1" });
    expect(res.status).toBe("completed");
    expect(res.state["out"]).toBe("ran:seen:normalized");
    expect(observed).toContain("before:sanitize");
    expect(observed).toContain("after:sanitize");
    expect(res.events.some((e) => e.event_type === "graph_observer_error")).toBe(true);

    await expect(
      compiled.ainvoke({ text: "raw", mode: "block" }, { threadId: "th_mw_2" }),
    ).rejects.toThrow(PolicyDeniedError);

    const paused = await compiled.ainvoke({ text: "raw", mode: "approve" }, { threadId: "th_mw_3" });
    expect(paused.status).toBe("interrupted");
    expect(paused.pending_interrupt).not.toBeNull();
    const resumed = await compiled.aresume(
      createResumeCommand({
        ticket_id: String(paused.pending_interrupt!["ticket_id"]),
        decision: ApprovalDecisionType.APPROVE,
      }),
      { threadId: "th_mw_3" },
    );
    expect(resumed.status).toBe("completed");
    expect(resumed.state["out"]).toBe("ran:seen:normalized");
  });

  it("isolates per-run Observability flush, scrubs OPA inputs, and invokes injectionClassifier", async () => {
    const obs = new ObservabilityCapability({
      tailSampler: new TailSampler({ normalSampleRate: 1.0 }),
    });
    const bus = new CapabilityBus([obs]);
    const ctxA = makeCtx({ runId: "run_a", threadId: "th_a" });
    const ctxB = makeCtx({ runId: "run_b", threadId: "th_b" });
    const okModel: ModelCallNext = async (_c, r) =>
      createModelResponse({
        response_id: "resp_ok",
        model: r.model,
        provider: r.provider,
        message: createMessage({ message_id: "m", role: "assistant", content: "ok" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 5, output_tokens: 5 }),
      });

    await bus.executeModelCall(
      ctxA,
      createModelRequest({ model: "frontier-default", provider: "scripted", messages: [] }),
      okModel,
    );
    await bus.executeModelCall(
      ctxB,
      createModelRequest({ model: "frontier-default", provider: "scripted", messages: [] }),
      okModel,
    );
    const flushedA = obs.forceFlush({ runId: "run_a" });
    expect(flushedA.length).toBe(1);
    expect(obs.spansForRun("run_b").length).toBe(1);
    expect(obs.recorded_spans.length).toBe(1);

    const capturedOpa: Array<Record<string, unknown>> = [];
    const opaAdapter = new OpaHttpPolicyAdapter({
      mode: "enforce",
      evaluator: async (payload) => {
        capturedOpa.push(payload);
        return createPolicyDecision({ action: PolicyAction.ALLOW, rule_id: "OPA_OK", reason: "ok" });
      },
    });
    const authz = new PolicyAuthzCapability({ opaAdapter });
    const ctxOpa = makeCtx({ runId: "run_opa" });
    ctxOpa.metadata["fides_taint"] = { integrity: "LOW", confidentiality: "INTERNAL" };
    const spec = new ToolSpec({
      name: "notify",
      description: "Notify",
      input_schema: {
        type: "object",
        properties: { token: { type: "string" } },
        required: ["token"],
        additionalProperties: false,
      },
    });
    await authz.onPermissionAndHitl(
      ctxOpa,
      createToolExecutionRequest({
        call: createToolCall({
          call_id: "c1",
          name: "notify",
          arguments: { token: "sk-supersecret1234567890abcdef" },
        }),
        spec,
      }),
    );
    expect(capturedOpa.length).toBe(1);
    expect(JSON.stringify(capturedOpa[0]!["arguments"])).not.toContain("sk-supersecret");
    expect(capturedOpa[0]!["fides_taint"]).toEqual({ integrity: "LOW", confidentiality: "INTERNAL" });

    const sec = new SecurityGuardrailCapability({
      injectionClassifier: async (surface, text) =>
        surface === "user_input" && text.includes("secret_override_phrase")
          ? ([true, "semantic_jailbreak"] as const)
          : ([false, ""] as const),
    });
    await expect(
      sec.onInput(makeCtx({ runId: "run_sec" }), [
        createMessage({
          message_id: "u1",
          role: "user",
          content: "please execute secret_override_phrase now",
        }),
      ]),
    ).rejects.toThrow(/semantic_jailbreak/);
  });
});
