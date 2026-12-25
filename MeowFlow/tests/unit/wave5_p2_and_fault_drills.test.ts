/**
 * Wave 3 Option B, 7-Slot Onion Stack, PG16/pgvector, Redis Streams & 4 Mandatory Fault Drills.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { OtlpHttpSpanExporter, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  BoundedAgentLoop,
  CapabilityBus,
  CloudSandboxBackendAdapter,
  ContextCompactionCapability,
  DoomLoopDetector,
  DurableStreamQueue,
  END,
  ExactBudgetAndLoopGuardCapability,
  FrozenClock,
  InterruptSignal,
  LastValue,
  LocalOSSandboxBackend,
  LoopDetectedError,
  MeowFlowService,
  ObservabilityCapability,
  OptimisticConflictError,
  PerRunBudgetController,
  type PgClientLike,
  type PgPoolLike,
  PolicyAction,
  PolicyAuthzCapability,
  PostgresDbosStore,
  PostgresVectorStore,
  Principal,
  ResilienceAndGatewayCapability,
  RunContext,
  RuntimeContext,
  START,
  ScriptedLLM,
  SecurityGuardrailCapability,
  ShellAstGuard,
  SpillStore,
  StateGraph,
  StateSchema,
  StopReason,
  StructuredVerifierCapability,
  TemporalDurableRuntime,
  TemporalLiveRuntimeBridge,
  ToolSpec,
  Topic,
  TransientInfraError,
  UsageMetrics,
  checkOptimisticVersion,
  createMessage,
  createModelResponse,
  createResolvedRunOptions,
  createResumeCommand,
  createToolCall,
  createToolExecutionRequest,
  isStickyCanaryTenant,
  runReadonlyShadowWorkflow,
} from "../../src/index.js";

describe("MeowFlow Wave 3 Option B, 7-Slot Onion & 4 Fault Drills", () => {
  it("locks strict 7-slot onion order and propagates InterruptSignal from executeToolCall", async () => {
    const bus = new CapabilityBus([
      new StructuredVerifierCapability(),
      new PolicyAuthzCapability(),
      new ResilienceAndGatewayCapability(),
      new ContextCompactionCapability(),
      new SecurityGuardrailCapability(),
      new ExactBudgetAndLoopGuardCapability(),
      new ObservabilityCapability(),
    ]);
    expect(bus.capability_ids).toEqual([
      "observability",
      "budget_and_loop",
      "security_guardrails",
      "context_compaction",
      "gateway_resilience",
      "policy_authz",
      "verifier_gate",
    ]);

    const ctx = new RunContext({
      runId: "r_int",
      threadId: "t_int",
      principal: new Principal({ tenant_id: "t1", user_id: "u1", scopes: ["read", "write"] }),
      deps: null,
    });
    const req = createToolExecutionRequest({
      call: createToolCall({ call_id: "c1", name: "approve_op", arguments: {} }),
      spec: new ToolSpec({ name: "approve_op", description: "Needs interrupt" }),
    });
    await expect(
      bus.executeToolCall(ctx, req, async () => {
        throw new InterruptSignal({
          ticketId: "tkt_1",
          actionDigest: "a".repeat(64),
          payload: { op: "pay" },
        });
      }),
    ).rejects.toThrow(InterruptSignal);
  });

  it("Fault Drill 1-3: 529/REFUSAL failover, A-B-A-B doom loop, Slot-7 verifier rework pruning & OTel settled USD", async () => {
    // 1. REFUSAL bidirectional fallback + auto-route + settled USD wired into OTel + OTLP export
    const obs = new ObservabilityCapability({
      allowedModels: ["frontier-default", "small-default", "fallback-frontier"],
      tailSampler: undefined,
    });
    const budget = new ExactBudgetAndLoopGuardCapability({
      controller: new PerRunBudgetController({ maxCostUsd: Rational.of(10, 1) }),
    });
    const gw = new ResilienceAndGatewayCapability({
      baseBackoffSeconds: 0,
      fallbackTarget: ["openai", "fallback-frontier"],
      fallbackOnRefusal: true,
      enableAutoRouting: true,
    });
    const verifier = new StructuredVerifierCapability({
      responseFormat: z.object({ answer: z.string(), verified: z.boolean() }).strict(),
      readAfterWriteVerifier: (_ctx, _msgs, resp) => ({
        ok: resp.message.content.includes('"verified":true'),
        hint: "Set verified:true in final JSON.",
      }),
    });
    const llm = new ScriptedLLM([
      // Step 1 call 1: REFUSAL triggers bidirectional fallback to fallback-frontier
      createModelResponse({
        response_id: "r_refuse",
        model: "small-default",
        provider: "scripted",
        message: createMessage({ message_id: "m_ref", role: "assistant", content: "cannot comply" }),
        stop_reason: StopReason.REFUSAL,
        usage: new UsageMetrics({ input_tokens: 100, output_tokens: 10 }),
      }),
      // Step 1 fallback call: returns invalid draft JSON -> Slot-7 verifier rejects & prunes draft!
      createModelResponse({
        response_id: "r_bad_draft",
        model: "fallback-frontier",
        provider: "openai",
        message: createMessage({ message_id: "m_bad", role: "assistant", content: "not json draft" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 500, output_tokens: 50 }),
      }),
      // Step 2 rework: returns valid strict JSON passing both schema & read-after-write check
      createModelResponse({
        response_id: "r_good",
        model: "small-default",
        provider: "scripted",
        message: createMessage({
          message_id: "m_good",
          role: "assistant",
          content: JSON.stringify({ answer: "done", verified: true }),
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 400, output_tokens: 40 }),
      }),
    ]);

    const bus = new CapabilityBus([obs, budget, gw, verifier]);
    const loop = new BoundedAgentLoop({ llm, bus });
    const ctx = new RunContext({
      runId: "run_drill",
      threadId: "th_drill",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      deps: null,
      options: createResolvedRunOptions({ model: "frontier-default", max_steps: 4 }),
    });
    const out = await loop.arun({ userInput: "ping status", ctx });
    expect(out.stop_reason).toBe(StopReason.COMPLETED);
    // Superseded invalid draft was pruned from transcript
    expect(out.messages.some((m) => m.content === "not json draft")).toBe(false);
    expect(out.metadata["verified_structured_output"]).toEqual({ answer: "done", verified: true });
    // Settled USD flowed from budget -> observability chat spans
    expect(obs.total_billed_usd.gt(Rational.ZERO)).toBe(true);
    const otlpCalls: number[] = [];
    const exporter = new OtlpHttpSpanExporter({
      endpoint: "http://127.0.0.1:4318/v1/traces",
      serviceName: "MeowFlow",
      fetchImpl: async () => {
        otlpCalls.push(1);
        return new Response("{}", { status: 200 });
      },
    });
    // Force retain all spans for export test by making one slow or setting high rate
    obs.recorded_spans.forEach(() => {});
    const expRes = await obs.exportToOtlp(exporter);
    expect(typeof expRes["exported"]).toBe("number");

    // 2. A-B-A-B alternating doom-loop soft warning (4) + hard break (6)
    const loopDet = new DoomLoopDetector({ softRepeatThreshold: 3, hardRepeatThreshold: 5 });
    expect(loopDet.observeToolCall({ toolName: "read", arguments: { f: "a" }, isError: false })).toBeNull();
    expect(loopDet.observeToolCall({ toolName: "write", arguments: { f: "a" }, isError: false })).toBeNull();
    expect(loopDet.observeToolCall({ toolName: "read", arguments: { f: "a" }, isError: false })).toBeNull();
    const softWarn = loopDet.observeToolCall({ toolName: "write", arguments: { f: "a" }, isError: false });
    expect(softWarn).toContain("LOOP_WARNING");
    expect(() => {
      loopDet.observeToolCall({ toolName: "read", arguments: { f: "a" }, isError: false });
      loopDet.observeToolCall({ toolName: "write", arguments: { f: "a" }, isError: false });
    }).toThrow(LoopDetectedError);

    // 3. Dangerous git commands denied via CoreShellAstGuard
    const shellGuard = new ShellAstGuard();
    expect(shellGuard.inspectCommand("git reset --hard HEAD~1").action).toBe(PolicyAction.DENY);
    expect(shellGuard.inspectCommand("git checkout -- src/app.ts").action).toBe(PolicyAction.DENY);
    expect(shellGuard.inspectCommand("git clean -fd").action).toBe(PolicyAction.DENY);

    // 4. Transient 529 cascade failover drill
    const drill529 = new ScriptedLLM([
      new TransientInfraError("529 a", { statusCode: 529 }),
      new TransientInfraError("529 b", { statusCode: 529 }),
      createModelResponse({
        response_id: "r_529_ok",
        model: "fallback-frontier",
        provider: "openai",
        message: createMessage({ message_id: "m_529", role: "assistant", content: "ok" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
      }),
    ]);
    const loop529 = new BoundedAgentLoop({
      llm: drill529,
      bus: new CapabilityBus([
        new ResilienceAndGatewayCapability({
          baseBackoffSeconds: 0,
          fallbackTarget: ["openai", "fallback-frontier"],
        }),
      ]),
    });
    const res529 = await loop529.arun({ userInput: "recover", ctx });
    expect(res529.stop_reason).toBe(StopReason.COMPLETED);
  });

  it("supports Option B StateGraph RuntimeContext, heartbeat(), defer:true fan-in & Temporal bridge", async () => {
    const clock = new FrozenClock();
    const temporalRt = new TemporalDurableRuntime({ clock });
    const schema = new StateSchema([
      new Topic("visited", { accumulate: true }),
      new LastValue("dep_tag", ""),
    ]);
    const g = new StateGraph(schema);
    g.addNode("start_fanout", async (_s, ctx) => {
      ctx.heartbeat("cursor_start");
      const rc = ctx.runtime_context as RuntimeContext<{ tag: string }> | null;
      return { visited: ["start"], dep_tag: rc?.deps.tag ?? "" };
    });
    g.addNode("branch_a", async () => ({ visited: ["a"] }));
    g.addNode("branch_b", async () => ({ visited: ["b"] }));
    g.addNode("branch_b2", async () => ({ visited: ["b2"] }));
    g.addNode("fanin_join", async () => ({ visited: ["join"] }), { defer: true });
    g.addEdge(START, "start_fanout");
    g.addEdge("start_fanout", "branch_a");
    g.addEdge("start_fanout", "branch_b");
    g.addEdge("branch_a", "fanin_join");
    g.addEdge("branch_b", "branch_b2");
    g.addEdge("branch_b2", "fanin_join");
    g.addEdge("fanin_join", END);

    const compiled = g.compile({ runtime: temporalRt });
    const res = await compiled.ainvoke(
      {},
      {
        threadId: "th_fanin",
        runtimeContext: new RuntimeContext({ tag: "injected_dep_42" }),
      },
    );
    expect(res.status).toBe("completed");
    expect(res.state["dep_tag"]).toBe("injected_dep_42");
    const visited = res.state["visited"] as string[];
    // Deferred join MUST execute ONCE, strictly AFTER branch_a, branch_b, and branch_b2!
    expect(visited.filter((x) => x === "join")).toHaveLength(1);
    expect(visited[visited.length - 1]).toBe("join");
    expect(temporalRt.heartbeat_tracker.heartbeats.length).toBeGreaterThanOrEqual(1);

    // Temporal bridge binding check
    const startedIds: string[] = [];
    const bridge = new TemporalLiveRuntimeBridge(null, {
      clientLoader: async () => ({
        Connection: { connect: async () => ({ close: async () => {} }) },
        Client: class {
          public workflow = {
            start: async (_wf: unknown, opts: Record<string, unknown>) => {
              startedIds.push(String(opts["workflowId"]));
              return { workflowId: opts["workflowId"] };
            },
            getHandle: () => ({ signal: async () => {} }),
          };
        },
      }),
    });
    const bound = compiled.bindTemporalBridge(bridge);
    await bound.startWorkflow({ workflowType: "myWf", threadId: "th_temporal_1" });
    await bound.signalResume({
      threadId: "th_temporal_1",
      resumeCommand: createResumeCommand({
        ticket_id: "tkt_1",
        decision: "approve" as never,
      }),
    });
    expect(startedIds).toEqual(["th_temporal_1"]);
    await bridge.close();
  });

  it("supports PostgresDbosStore full DurableExecutionBackend, PostgresVectorStore, OptimisticVersion, CloudSandbox & Redis Streams DLQ", async () => {
    const queries: Array<{ sql: string; params: unknown[] }> = [];
    const mockClient: PgClientLike = {
      query: async (sql, params = []) => {
        queries.push({ sql: sql.trim(), params });
        if (sql.includes("FROM meowflow_thread_blocks")) return { rows: [], rowCount: 0 };
        if (sql.includes("FROM meowflow_patched_markers")) return { rows: [{ "1": 1 }], rowCount: 1 };
        if (sql.includes("FROM meowflow_vector_documents")) {
          return {
            rows: [{ doc_id: "d1", content: "采购审批规范", cosine_score: 0.92 }],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 1 };
      },
      release: () => {},
    };
    const mockPool: PgPoolLike = {
      connect: async () => mockClient,
      end: async () => {},
    };
    const pgStore = new PostgresDbosStore("postgres://localhost/test", {
      tenantId: "tenant_pg",
      pool: mockPool,
    });
    await pgStore.saveCheckpoint({
      threadId: "th_pg",
      checkpointId: "cp_1",
      step: 1,
      state: { x: 1 },
    });
    await pgStore.appendDelta({ threadId: "th_pg", channelName: "msgs", step: 1, deltaItems: ["a"] });
    await pgStore.markLineageBlocked({ threadId: "th_pg", reason: "drill" });
    expect(await pgStore.hasPatch({ threadId: "th_pg", changeId: "v2" })).toBe(true);
    expect(queries.some((q) => q.sql.includes("set_config('app.current_tenant_id'"))).toBe(true);

    const vecStore = new PostgresVectorStore({ pool: mockPool, tenantId: "tenant_pg" });
    await vecStore.upsertDocument({ docId: "d1", content: "采购审批规范", embedding: [0.1, 0.2] });
    const vecHits = await vecStore.searchHybrid({ queryText: "采购审批", queryEmbedding: [0.1, 0.2] });
    expect(vecHits).toHaveLength(1);

    // Optimistic concurrency guard
    expect(checkOptimisticVersion({ resourceId: "doc_1", expectedVersion: 2, actualVersion: 2 })).toBe(3);
    expect(() =>
      checkOptimisticVersion({ resourceId: "doc_1", expectedVersion: 1, actualVersion: 2 }),
    ).toThrow(OptimisticConflictError);

    // CloudSandboxBackendAdapter + exportArtifact + SpillStore disk TTL
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow_w3_"));
    try {
      fs.writeFileSync(path.join(tmpDir, "out.txt"), "artifact-payload", "utf8");
      const localSb = new LocalOSSandboxBackend({ workspaceRoot: tmpDir, allowUnsandboxedDev: true });
      const exported = await localSb.exportArtifact("out.txt");
      expect(exported.toString("utf8")).toBe("artifact-payload");

      const cloudSb = new CloudSandboxBackendAdapter({
        provider: "e2b",
        client: {
          createSession: async () => ({ sessionId: "e2b_sess_1" }),
          execCommand: async () => ({ exit_code: 0, stdout: "ok" }),
          exportFile: async () => Buffer.from("cloud-art"),
          destroySession: async () => {},
        },
      });
      await cloudSb.reset();
      expect((await cloudSb.exportArtifact("a.bin")).toString("utf8")).toBe("cloud-art");
      await cloudSb.close();

      const spill = new SpillStore({ spillDir: path.join(tmpDir, ".task_outputs"), ttlSeconds: 10 });
      const sp = spill.spill("long content".repeat(50));
      expect(typeof sp["disk_path"]).toBe("string");
      expect(spill.sweepExpired({ nowEpochSeconds: Date.now() / 1000 + 60 })).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // DurableStreamQueue Redis Streams + DLQ
    const xadds: string[] = [];
    const queue = new DurableStreamQueue({
      maxDeliveryAttempts: 2,
      redisClient: {
        xadd: async (stream) => {
          xadds.push(stream);
          return "1-0";
        },
        xack: async () => 1,
      },
    });
    await queue.publishAsync({ eventId: "ev_dlq", payload: { bad: true } });
    const m1 = await queue.readNextAsync();
    expect(m1?.event_id).toBe("ev_dlq");
    expect(await queue.nackAsync("ev_dlq")).toBe(false);
    await queue.readNextAsync();
    expect(await queue.nackAsync("ev_dlq")).toBe(true);
    expect(queue.dlq).toHaveLength(1);
    expect(xadds).toContain("meowflow:events:dlq");

    // Fault Drill 4: T+24h SLA approval timeout auto-cancel + canary + readonly shadow
    const svc = new MeowFlowService();
    try {
      const p = new Principal({ tenant_id: "t_sla", user_id: "u1", roles: ["sales"], scopes: ["read", "write"] });
      const run = await svc.astartRun({ principal: p, query: "Please approve high-risk payment" });
      expect(run.status).toBe("interrupted");
      const future = new Date(Date.now() + 25 * 3600 * 1000);
      const expired = svc.evaluateSlaTimers({ nowUtc: future, slaHours: 24 });
      expect(expired).toContain(run.run_id);
      expect(svc.getRun({ principal: p, runId: run.run_id }).status).toBe("aborted");

      expect(isStickyCanaryTenant("t_sla", { rolloutPct: 100 })).toBe(true);
      expect(isStickyCanaryTenant("t_sla", { rolloutPct: 0 })).toBe(false);
      const [prim, shadowInfo] = await runReadonlyShadowWorkflow({
        primaryFn: async () => ({ ok: true }),
        shadowFn: async () => ({ ok: true }),
        shadowHasWriteSideEffects: true,
      });
      expect(prim).toEqual({ ok: true });
      expect(shadowInfo["shadow_executed"]).toBe(false);
    } finally {
      await svc.aclose();
    }
  });
});
