/**
 * Comprehensive tests for all 8 tiered workflow routing & architecture enhancements (MeowFlow JS):
 * 1. Unified 4-tier `TieredWorkflowDispatcher` (L0/L1/L2/L3) wired into `MeowFlowService` & REST (`workflow_name="auto"`).
 * 2. `FourTierPreRouter` Tier-4 lightweight LLM enum router (`llmRouterFn`) + hallucination/confidence/margin gates.
 * 3. Runtime dynamic Escalation (`L0/L1/L2 -> L3`) on approval demand, validator rejection & non-convergence.
 * 4. `BoundedAgentLoop.asGraphNode()` 5-point bridge (dynamic Principal, cancel/steer, traceparent/stream, allowed_tools, Approval->Interrupt).
 * 5. Data-state Plan-and-Execute static graph pattern (`attachPlanAndExecuteFlow`) with step/replan caps.
 * 6. Exploration -> Crystallization trajectory miner (`CrystallizationCandidateMiner`).
 * 7. SQLite WAL `ReviewFeedbackQueue` persistence + PII-redacted JSONL export + admin REST endpoint.
 * 8. Tier-1 structured metadata predicate rules + Routing ROI telemetry (`RoutingRoiSnapshot` & `/v1/admin/routing/metrics`).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { ApprovalRequiredError, PolicyDeniedError } from "../../src/domain/errors.js";
import {
  Principal,
  StopReason,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { END, RuntimeContext, START, StateGraph } from "../../src/graph/engine.js";
import { entrypoint, task } from "../../src/graph/functional.js";
import {
  CrystallizationCandidateMiner,
  type PlanStepItem,
  type TrajectoryObservation,
  attachPlanAndExecuteFlow,
} from "../../src/graph/patterns.js";
import { LastValue, StateSchema, Topic } from "../../src/graph/state.js";
import { BaseCapability, CapabilityBus } from "../../src/harness/bus.js";
import type { ModelRequest, RunContext } from "../../src/harness/context.js";
import {
  EscalateWorkflowError,
  TieredWorkflowDispatcher,
  WorkflowTier,
} from "../../src/harness/dispatcher.js";
import { BoundedAgentLoop } from "../../src/harness/loop.js";
import {
  FourTierPreRouter,
  type LlmRouteVerdict,
  PreRouteAction,
  ReviewFeedbackQueue,
} from "../../src/harness/pre-router.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import { createApp } from "../../src/transports/app.js";
import { MeowFlowService } from "../../src/transports/service.js";

describe("Tiered Workflow Routing, AgentLoop Bridge, Plan-Execute & Crystallizer Miner (JS)", () => {
  it("supports Tier-1 predicates, Tier-4 LLM enum router & SQLite WAL ReviewFeedbackQueue PII-redacted export", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-router-"));
    const dbFile = path.join(tmpDir, "router_feedback.db");
    const queue = new ReviewFeedbackQueue({ sqlitePath: dbFile });

    try {
      const mockLlmRouter = async (
        query: string,
        allowed: readonly string[],
      ): Promise<LlmRouteVerdict> => {
        if (query.includes("hallucinate")) {
          return { target_route: "nonexistent_route", confidence: 0.9 };
        }
        if (query.includes("ambiguous")) {
          return {
            target_route: "l1_faq",
            confidence: 0.55,
            second_route: "l3_complex",
            second_confidence: 0.48,
          };
        }
        if (query.includes("low_conf")) {
          return { target_route: "l1_faq", confidence: 0.2 };
        }
        expect(allowed).toContain("l2_agent");
        return { target_route: "l2_agent", confidence: 0.92, reason: "LLM routed to L2" };
      };

      const router = new FourTierPreRouter({
        rules: [
          {
            route_id: "l3_webhook_high_value",
            predicate: (_q, ctx) =>
              ctx["trigger_source"] === "webhook" && Number(ctx["amount"] ?? 0) > 5000,
            priority: 10,
            reason: "High-value webhook goes directly to L3",
          },
          {
            route_id: "l1_faq",
            pattern: /^faq:/i,
            priority: 5,
          },
        ],
        llmRouterFn: mockLlmRouter,
        routeTargets: {
          l1_faq: { target_model: "small-default" },
          l2_agent: { target_model: "frontier-default", allowed_tools: ["lookup"] },
          l3_complex: { target_model: "frontier-default" },
        },
        fallbackRoute: "l3_complex",
        feedbackQueue: queue,
      });

      const dPred = await router.aroute("process order", {
        context: { trigger_source: "webhook", amount: 8000 },
      });
      expect(dPred.tier).toBe("tier1_rule");
      expect(dPred.target_route).toBe("l3_webhook_high_value");

      const dLlm = await router.aroute("please investigate multi-table mismatch");
      expect(dLlm.tier).toBe("tier4_system1_or_llm");
      expect(dLlm.action).toBe(PreRouteAction.ROUTE);
      expect(dLlm.target_route).toBe("l2_agent");

      const dHal = await router.aroute("hallucinate route for 13812345678");
      expect(dHal.target_route).toBe("l3_complex");

      const dAmb = await router.aroute("ambiguous refund question 13812345678");
      expect(dAmb.action).toBe(PreRouteAction.CLARIFY);

      const dLow = await router.aroute("low_conf unknown request 13812345678");
      expect(dLow.action).toBe(PreRouteAction.HANDOFF_HUMAN);

      queue.close();

      const reloaded = new ReviewFeedbackQueue({ sqlitePath: dbFile });
      try {
        expect(reloaded.size).toBe(3);
        const jsonl = reloaded.exportTrainingJsonl({ redactPii: true });
        const lines = jsonl
          .split("\n")
          .filter((l) => l.trim().length > 0)
          .map((l) => JSON.parse(l) as Record<string, unknown>);
        expect(lines).toHaveLength(3);
        expect(jsonl).not.toContain("13812345678");
      } finally {
        reloaded.close();
      }
    } finally {
      queue.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("bridges all 5 production invariants in BoundedAgentLoop.asGraphNode()", async () => {
    const seenTenants: string[] = [];
    const seenTraceparents: string[] = [];
    const seenAllowedTools: Array<readonly string[] | null> = [];
    const forwardedEvents: Array<readonly [string, Record<string, unknown>]> = [];

    class InspectorCap extends BaseCapability {
      public override readonly capability_id = "inspector_cap";

      public override async onBeforeModelRequest(
        ctx: RunContext<unknown>,
        request: ModelRequest,
      ): Promise<ModelRequest> {
        seenTenants.push(ctx.principal.tenant_id);
        seenTraceparents.push(String(ctx.metadata["traceparent"] ?? ""));
        seenAllowedTools.push(request.allowed_tools);
        return request;
      }
    }

    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "a1", role: "assistant", content: "Checked tenant A" }),
        stop_reason: StopReason.COMPLETED,
      }),
      createModelResponse({
        response_id: "r2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "a2", role: "assistant", content: "Checked tenant B" }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);
    const toolA = new ScriptedTool(
      new ToolSpec({ name: "read_orders", description: "Read orders" }),
    );
    const toolB = new ScriptedTool(
      new ToolSpec({ name: "delete_orders", description: "Delete orders" }),
    );
    const loop = new BoundedAgentLoop({
      llm,
      tools: [toolA, toolB],
      bus: new CapabilityBus([new InspectorCap()]),
    });

    const g = new StateGraph(
      new StateSchema([
        new LastValue("query", ""),
        new LastValue("pre_route_decision", null),
        new LastValue("agent_answer", ""),
        new LastValue("agent_stop_reason", ""),
        new LastValue("agent_steps_used", 0),
      ]),
    );
    // No static principal bound at compile time!
    g.addNode("explore", loop.asGraphNode());
    g.addEdge(START, "explore");
    g.addEdge("explore", END);
    const compiled = g.compile();

    await expect(
      compiled.ainvoke({ query: "no auth" }, { threadId: "th_no_auth" }),
    ).rejects.toThrow(PolicyDeniedError);

    const tpA = "00-11111111111111111111111111111111-2222222222222222-01";
    const resA = await compiled.ainvoke(
      { query: "check", pre_route_decision: { allowed_tools: ["read_orders"] } },
      {
        threadId: "th_ta",
        runtimeContext: new RuntimeContext(
          {},
          {
            tenantId: "tenant_A",
            principal: new Principal({ tenant_id: "tenant_A", user_id: "u_a" }),
            streamWriter: (ev, payload) => forwardedEvents.push([ev, payload]),
            metadata: { traceparent: tpA },
          },
        ),
      },
    );
    const resB = await compiled.ainvoke(
      { query: "check" },
      {
        threadId: "th_tb",
        runtimeContext: new RuntimeContext(
          {},
          {
            tenantId: "tenant_B",
            principal: new Principal({ tenant_id: "tenant_B", user_id: "u_b" }),
            metadata: { traceparent: "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01" },
          },
        ),
      },
    );
    expect(resA.state["agent_answer"]).toBe("Checked tenant A");
    expect(resB.state["agent_answer"]).toBe("Checked tenant B");
    expect(seenTenants).toEqual(["tenant_A", "tenant_B"]);
    expect(seenTraceparents[0]).toBe(tpA);
    expect(seenAllowedTools[0]).toEqual(["read_orders"]);
    expect(seenAllowedTools[1]).toBeNull();

    // ApprovalRequiredError inside AgentLoop -> durable InterruptSignal on outer StateGraph!
    const apvTool = new ScriptedTool(
      new ToolSpec({ name: "pay", description: "Execute payout" }),
      [],
      {
        handler: () => {
          throw new ApprovalRequiredError("Need finance approval", {
            ticketId: "tkt_loop_apv",
            actionDigest: "a".repeat(64),
          });
        },
      },
    );
    const apvLlm = new ScriptedLLM([
      createModelResponse({
        response_id: "ra",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({
          message_id: "ma",
          role: "assistant",
          content: "",
          tool_calls: [createToolCall({ call_id: "c1", name: "pay", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
    ]);
    const apvLoop = new BoundedAgentLoop({ llm: apvLlm, tools: [apvTool] });
    const gApv = new StateGraph(
      new StateSchema([
        new LastValue("query", ""),
        new LastValue("agent_answer", ""),
        new LastValue("agent_stop_reason", ""),
        new LastValue("agent_steps_used", 0),
      ]),
    );
    gApv.addNode("pay_agent", apvLoop.asGraphNode());
    gApv.addEdge(START, "pay_agent");
    gApv.addEdge("pay_agent", END);
    const resInt = await gApv.compile().ainvoke(
      { query: "pay vendor" },
      {
        threadId: "th_apv",
        runtimeContext: new RuntimeContext(
          {},
          {
            tenantId: "tenant_A",
            principal: new Principal({ tenant_id: "tenant_A", user_id: "u_a" }),
          },
        ),
      },
    );
    expect(resInt.status).toBe("interrupted");
    expect(resInt.pending_interrupt?.["ticket_id"]).toBe("tkt_loop_apv");

    // Pre-aborted signal aborts cleanly
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    const resCancel = await compiled.ainvoke(
      { query: "should abort" },
      {
        threadId: "th_cancel",
        signal: abortCtrl.signal,
        runtimeContext: new RuntimeContext(
          {},
          {
            tenantId: "tenant_A",
            principal: new Principal({ tenant_id: "tenant_A", user_id: "u_a" }),
          },
        ),
      },
    );
    expect(resCancel.status).toBe("aborted");
  });

  it("dispatches L0/L1/L2/L3 via workflow_name='auto', escalates dynamically & exposes ROI/feedback admin routes", async () => {
    const normalize = task("normalize_text", async (text: string) => text.trim().toUpperCase());
    const l1Flow = entrypoint(
      { name: "l1_functional_chain" },
      async (payload: Record<string, unknown>) => {
        const norm = await normalize(String(payload["query"] ?? ""));
        return `L1_OK:${norm}`;
      },
    );

    const l0Llm = new ScriptedLLM([
      createModelResponse({
        response_id: "l0_r1",
        model: "small-default",
        provider: "scripted",
        message: createMessage({ message_id: "m0", role: "assistant", content: "L0_DIRECT_ANSWER" }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);
    const l2Llm = new ScriptedLLM([
      createModelResponse({
        response_id: "l2_r1",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "m2", role: "assistant", content: "L2_LOOP_ANSWER" }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);

    const preRouter = new FourTierPreRouter({
      rules: [
        { route_id: "l0_quick", pattern: /^l0:/, priority: 10 },
        { route_id: "l1_chain", pattern: /^l1:/, priority: 9 },
        { route_id: "l1_escalate", pattern: /^esc:/, priority: 8 },
        { route_id: "l2_agent", pattern: /^l2:/, priority: 7 },
      ],
      classifierFn: (q) => (q.includes("clarify") ? [["l1_chain", 0.52], ["l2_agent", 0.49]] : []),
      fallbackRoute: "default",
      escalationRoute: "default",
    });

    const svc = new MeowFlowService({ preRouter });
    const app = await createApp(svc);
    try {
      svc.registerTieredWorkflow({
        route_id: "l0_quick",
        tier: WorkflowTier.L0_DIRECT_MODEL,
        direct_llm: l0Llm,
        escalate_to: "default",
      });
      svc.registerTieredWorkflow({
        route_id: "l1_chain",
        tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
        functional_workflow: l1Flow,
        escalate_to: "default",
      });
      svc.registerTieredWorkflow({
        route_id: "l1_escalate",
        tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
        chain_fn: () => "BAD_DRAFT",
        result_validator: (res) => [res.answer.includes("GOOD"), "missing GOOD marker"],
        escalate_to: "default",
      });
      svc.registerTieredWorkflow({
        route_id: "l2_agent",
        tier: WorkflowTier.L2_AGENT_LOOP,
        agent_loop: new BoundedAgentLoop({ llm: l2Llm, bus: svc.capability_bus }),
        escalate_to: "default",
      });

      const salesHdr = { authorization: "Bearer dev-sales-token" };
      const adminHdr = { authorization: "Bearer dev-admin-token" };

      const r0 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: salesHdr,
        payload: { query: "l0: hello", workflow_name: "auto" },
      });
      expect(r0.statusCode).toBe(200);
      expect(r0.json()["answer"]).toBe("L0_DIRECT_ANSWER");

      const r1 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: salesHdr,
        payload: { query: "l1: ping", workflow_name: "auto" },
      });
      expect(r1.statusCode).toBe(200);
      expect(r1.json()["answer"]).toBe("L1_OK:L1: PING");

      const r2 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: salesHdr,
        payload: { query: "l2: inspect", workflow_name: "auto" },
      });
      expect(r2.statusCode).toBe(200);
      expect(r2.json()["answer"]).toBe("L2_LOOP_ANSWER");

      const rEsc = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: salesHdr,
        payload: { query: "esc: needs deep check", workflow_name: "auto" },
      });
      expect(rEsc.statusCode).toBe(200);
      expect(rEsc.json()["workflow_name"]).toBe("default");
      expect(String(rEsc.json()["answer"])).toContain("Workflow completed");

      const rCl = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: salesHdr,
        payload: { query: "clarify phone 13812345678", workflow_name: "auto" },
      });
      expect(rCl.statusCode).toBe(200);
      expect(rCl.json()["status"]).toBe("interrupted");

      const roiR = await app.inject({
        method: "GET",
        url: "/v1/admin/routing/metrics",
        headers: adminHdr,
      });
      expect(roiR.statusCode).toBe(200);
      const roi = roiR.json() as Record<string, unknown>;
      expect(roi["total_dispatches"]).toBe(5);
      expect(roi["escalation_count"]).toBe(1);
      expect(roi["clarify_count"]).toBe(1);
      expect(roi["zero_llm_route_ratio"]).toBe(1.0);
      const tc = roi["tier_counts"] as Record<string, number>;
      expect(tc["l0_direct_model"]).toBe(1);
      expect(tc["l1_deterministic_chain"]).toBe(1);
      expect(tc["l2_agent_loop"]).toBe(1);
      expect(tc["l3_state_graph"]).toBe(1);

      const fbR = await app.inject({
        method: "GET",
        url: "/v1/admin/routing/feedback-export",
        headers: adminHdr,
      });
      expect(fbR.statusCode).toBe(200);
      expect(fbR.body).not.toContain("13812345678");
      expect(fbR.body).toContain("clarify");

      const hz = await app.inject({ method: "GET", url: "/healthz" });
      expect(hz.statusCode).toBe(200);
      expect(hz.json()["routing_roi"]["total_dispatches"]).toBe(5);
    } finally {
      await app.close();
      await svc.aclose();
    }
  });

  it("runs data-state Plan-and-Execute static pattern, CrystallizationCandidateMiner & direct EscalateWorkflowError", async () => {
    let planCalls = 0;
    const planner = (): PlanStepItem[] => {
      planCalls += 1;
      if (planCalls === 1) {
        return [{ step_id: "s1", description: "fetch_initial" }];
      }
      return [
        { step_id: "s2", description: "verify_numbers" },
        { step_id: "s3", description: "format_summary" },
      ];
    };
    const execStep = (step: Record<string, unknown>): string => `DONE:${String(step["step_id"])}`;
    const replanner = (
      state: Record<string, unknown>,
      steps: Array<Record<string, unknown>>,
    ): readonly ["continue" | "replan" | "done", string | null, Array<Record<string, unknown>> | null] => {
      if (Number(state["replan_count"] ?? 0) === 0 && steps[0]?.["step_id"] === "s1") {
        return ["replan", null, steps];
      }
      if (Number(state["plan_step_index"] ?? 0) >= steps.length) {
        return ["done", steps.map((s) => String(s["result"])).join("|"), steps];
      }
      return ["continue", null, steps];
    };

    const g = new StateGraph(
      new StateSchema([
        new LastValue("query", ""),
        new LastValue("plan_steps", []),
        new LastValue("plan_step_index", 0),
        new LastValue("replan_count", 0),
        new LastValue("plan_status", ""),
        new LastValue("answer", ""),
        new Topic("trace", { accumulate: true }),
      ]),
    );
    g.addNode("entry", (s) => ({ query: s["query"] }));
    g.addEdge(START, "entry");
    attachPlanAndExecuteFlow(g, {
      entryNode: "entry",
      plannerFn: planner,
      stepExecutorFn: execStep,
      replannerFn: replanner,
      maxPlanSteps: 4,
      maxReplans: 2,
    });
    const res = await g.compile().ainvoke({ query: "complex report" }, { threadId: "th_pe" });
    expect(res.status).toBe("completed");
    expect(res.state["plan_status"]).toBe("completed");
    expect(res.state["replan_count"]).toBe(1);
    expect(res.state["answer"]).toBe("DONE:s2|DONE:s3");

    // CrystallizationCandidateMiner
    const obs: TrajectoryObservation[] = [
      ...Array.from({ length: 6 }, () => ({
        intent_signature: "status_lookup",
        node_sequence: ["intake", "execute"],
        tool_sequence: [],
        succeeded: true,
        tokens_used: 400,
      })),
      ...Array.from({ length: 5 }, () => ({
        intent_signature: "order_audit",
        node_sequence: ["intake", "research", "verify"],
        tool_sequence: ["fetch_order", "check_ledger"],
        succeeded: true,
        tokens_used: 1200,
      })),
      ...Array.from({ length: 6 }, (_, i) => ({
        intent_signature: "open_ended_debug",
        node_sequence: ["intake", `branch_${i}`],
        tool_sequence: [`tool_${i}`],
        succeeded: true,
        tokens_used: 2000,
      })),
    ];
    const cands = CrystallizationCandidateMiner.mine(obs, {
      minSamples: 5,
      minSuccessRate: 0.95,
      minConsistency: 0.85,
    });
    expect(cands.map((c) => c.intent_signature)).toEqual(["order_audit", "status_lookup"]);
    expect(cands[0]!.recommended_tier).toBe("l1_deterministic_chain");
    expect(cands[0]!.estimated_total_tokens_saved).toBe(6000);
    expect(cands[1]!.recommended_tier).toBe("0_token_rule");
    expect(cands[1]!.estimated_total_tokens_saved).toBe(2400);

    // Direct EscalateWorkflowError
    const disp = new TieredWorkflowDispatcher({
      defaultRoute: "l3_end",
      defaultEscalationRoute: "l3_end",
    });
    disp.register({
      route_id: "l1_boom",
      tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
      chain_fn: () => {
        throw new EscalateWorkflowError("needs approval");
      },
      escalate_to: "l3_end",
    });
    const gEnd = new StateGraph(
      new StateSchema([
        new LastValue("query", ""),
        new LastValue("tenant_id", ""),
        new LastValue("escalation_reason", ""),
        new LastValue("answer", ""),
      ]),
    );
    gEnd.addNode("finish", (s) => ({ answer: `L3_CAUGHT:${String(s["escalation_reason"])}` }));
    gEnd.addEdge(START, "finish");
    gEnd.addEdge("finish", END);
    disp.register({
      route_id: "l3_end",
      tier: WorkflowTier.L3_STATE_GRAPH,
      graph: gEnd.compile(),
    });

    const dres = await disp.adispatch({
      query: "run",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      threadId: "th_esc_direct",
      runId: "r_esc_direct",
      explicitRoute: "l1_boom",
    });
    expect(dres.escalated).toBe(true);
    expect(dres.tier).toBe(WorkflowTier.L3_STATE_GRAPH);
    expect(dres.answer).toBe("L3_CAUGHT:needs approval");
  });
});
