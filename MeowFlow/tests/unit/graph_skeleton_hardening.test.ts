/**
 * Comprehensive unit tests for MeowFlow core skeleton P0 fixes, P1 primitives & P2 persistence/patterns.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  ApprovalDecisionType,
  ApprovalIndeterminateError,
  BinaryOperatorAggregate,
  BlobOffloadStore,
  Command,
  DeltaChannel,
  DeterministicEnv,
  END,
  EffectLedger,
  FileSystemBlobStore,
  FrozenClock,
  GenerationFence,
  IdempotencyOutbox,
  InMemoryNodeCache,
  LastValue,
  MeowFlowError,
  MeowFlowService,
  MessageLogChannel,
  NodeCachePolicy,
  type NodeContext,
  NodeRetryPolicy,
  NodeTimeoutPolicy,
  Overwrite,
  PostgresDbosStore,
  Principal,
  RemoveItem,
  RuntimeContext,
  SQLiteBlobStore,
  SQLiteCheckpointer,
  START,
  Send,
  StateGraph,
  StateSchema,
  TerminalBusinessError,
  Topic,
  TransientInfraError,
  WorkflowBlockedError,
  attachSenderRoutedExecutor,
  attachSlotCollectionGate,
  createResumeCommand,
  entrypoint,
  pgAdvisoryLockKey,
  tagSender,
  task,
} from "../../src/index.js";

describe("MeowFlow Core Skeleton Hardening (P0 + P1 + P2)", () => {
  it("B1: PendingWriteRecord crash recovery decodes Overwrite & RemoveItem cleanly (including DeltaChannel)", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "b1" });
    const rt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const schema = new StateSchema([
        new BinaryOperatorAggregate<number>("total", (a, b) => a + b, () => 10),
        new MessageLogChannel("messages"),
        new DeltaChannel("log", { snapshotFrequency: 2 }),
      ]);
      let failB = true;
      let aCalls = 0;

      const g = new StateGraph(schema);
      g.addNode("branch_a", () => {
        aCalls += 1;
        return {
          total: new Overwrite(999),
          messages: [new RemoveItem("m_old"), { id: "m_new", text: "fresh" }],
          log: [new RemoveItem("d1"), { id: "d2", text: "kept" }],
        };
      });
      g.addNode("branch_b", () => {
        if (failB) {
          failB = false;
          throw new Error("simulated worker crash in branch_b");
        }
        return { messages: [{ id: "m_b", text: "from_b" }] };
      });
      g.addEdge(START, "branch_a").addEdge(START, "branch_b");
      g.addEdge("branch_a", END).addEdge("branch_b", END);
      const compiled = g.compile({ runtime: rt, env });

      await expect(
        compiled.ainvoke(
          {
            messages: [{ id: "m_old", text: "stale" }],
            log: [{ id: "d1", text: "drop_me" }],
          },
          { threadId: "th_b1" },
        ),
      ).rejects.toThrow("simulated worker crash");
      expect(aCalls).toBe(1);

      const recovered = await compiled.ainvoke({}, { threadId: "th_b1" });
      expect(recovered.status).toBe("completed");
      expect(aCalls).toBe(1);
      expect(recovered.state["total"]).toBe(999);
      const msgs = recovered.state["messages"] as Array<{ id: string }>;
      expect(msgs.map((m) => m.id)).toEqual(["m_new", "m_b"]);
      const logs = recovered.state["log"] as Array<{ id: string }>;
      expect(logs.map((d) => d.id)).toEqual(["d2"]);
    } finally {
      rt.close();
    }
  });

  it("B2: parallel multi-interrupt resumes only matching ticket(s) per branch (single & batch)", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "b2" });
    const schema = new StateSchema([
      new Topic("decisions", { accumulate: true }),
      new LastValue("finalized", false),
    ]);
    const runs = { a: 0, b: 0 };

    const g = new StateGraph(schema);
    g.addNode("gate_a", (_s, ctx: NodeContext) => {
      runs.a += 1;
      const cmd = ctx.interrupt({ gate: "A" });
      return { decisions: [`A:${cmd.decision}`] };
    });
    g.addNode("gate_b", (_s, ctx: NodeContext) => {
      runs.b += 1;
      const cmd = ctx.interrupt({ gate: "B" });
      return { decisions: [`B:${cmd.decision}`] };
    });
    g.addNode("finalize", () => ({ finalized: true }));
    g.addEdge(START, "gate_a").addEdge(START, "gate_b");
    g.addEdge(["gate_a", "gate_b"], "finalize");
    g.addEdge("finalize", END);
    const compiled = g.compile({ env });

    const r1 = await compiled.ainvoke({}, { threadId: "th_b2" });
    expect(r1.status).toBe("interrupted");
    const ints = r1.pending_interrupt!["all_interrupts"] as Array<Record<string, unknown>>;
    expect(ints).toHaveLength(2);
    const ticketA = String(ints.find((i) => i["node_name"] === "gate_a")!["ticket_id"]);
    const ticketB = String(ints.find((i) => i["node_name"] === "gate_b")!["ticket_id"]);

    const r2 = await compiled.aresume(
      createResumeCommand({ ticket_id: ticketA, decision: ApprovalDecisionType.APPROVE }),
      { threadId: "th_b2" },
    );
    expect(r2.status).toBe("interrupted");
    expect(r2.state["decisions"]).toEqual(["A:approve"]);
    expect(r2.state["finalized"]).toBe(false);
    expect(runs).toEqual({ a: 2, b: 1 });

    const r3 = await compiled.aresume(
      createResumeCommand({ ticket_id: ticketB, decision: ApprovalDecisionType.REJECT }),
      { threadId: "th_b2" },
    );
    expect(r3.status).toBe("completed");
    expect(r3.state["decisions"]).toEqual(["A:approve", "B:reject"]);
    expect(r3.state["finalized"]).toBe(true);

    // Batch resume resolves both tickets in one call
    const b1 = await compiled.ainvoke({}, { threadId: "th_b2_batch" });
    const bInts = b1.pending_interrupt!["all_interrupts"] as Array<Record<string, unknown>>;
    const bTA = String(bInts.find((i) => i["node_name"] === "gate_a")!["ticket_id"]);
    const bTB = String(bInts.find((i) => i["node_name"] === "gate_b")!["ticket_id"]);
    const b2 = await compiled.aresume(
      [
        createResumeCommand({ ticket_id: bTA, decision: ApprovalDecisionType.APPROVE }),
        createResumeCommand({ ticket_id: bTB, decision: ApprovalDecisionType.REJECT }),
      ],
      { threadId: "th_b2_batch" },
    );
    expect(b2.status).toBe("completed");
    expect([...(b2.state["decisions"] as string[])].sort()).toEqual(["A:approve", "B:reject"]);
    expect(b2.state["finalized"]).toBe(true);
  });

  it("B3: deferred_queue (defer: true) persists across interrupt and resume", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "b3" });
    const schema = new StateSchema([new Topic("trace", { accumulate: true })]);

    const g = new StateGraph(schema);
    g.addNode("short", () => ({ trace: ["short"] }));
    g.addNode("long_1", () => ({ trace: ["long_1"] }));
    g.addNode("long_gate", (_s, ctx: NodeContext) => {
      const cmd = ctx.interrupt({ confirm: "long" });
      return { trace: [`long_gate:${cmd.decision}`] };
    });
    g.addNode("agg", (s) => ({ trace: [`agg:${(s["trace"] as unknown[]).length}`] }), {
      defer: true,
    });
    g.addEdge(START, "short").addEdge(START, "long_1");
    g.addEdge("short", "agg");
    g.addEdge("long_1", "long_gate");
    g.addEdge("long_gate", "agg");
    g.addEdge("agg", END);
    const compiled = g.compile({ env });

    const r1 = await compiled.ainvoke({}, { threadId: "th_b3" });
    expect(r1.status).toBe("interrupted");
    expect(r1.state["trace"]).not.toContain("agg:2");

    const r2 = await compiled.aresume(
      createResumeCommand({
        ticket_id: String(r1.pending_interrupt!["ticket_id"]),
        decision: ApprovalDecisionType.APPROVE,
      }),
      { threadId: "th_b3" },
    );
    expect(r2.status).toBe("completed");
    expect(r2.state["trace"]).toEqual(["short", "long_1", "long_gate:approve", "agg:3"]);
  });

  it("B4: RuntimeContext propagates through Subgraph, atimeTravel & MeowFlowService named workflows", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "b4" });
    const streamed: Array<[string, Record<string, unknown>]> = [];

    const childSchema = new StateSchema([new LastValue("seen_tenant", "")]);
    const cg = new StateGraph(childSchema);
    cg.addNode("child_node", (_s, ctx) => {
      expect(ctx.runtime_context).not.toBeNull();
      return {
        seen_tenant: `child:${ctx.runtime_context!.tenant_id}:${String(ctx.runtime_context!.deps)}`,
      };
    });
    cg.addEdge(START, "child_node").addEdge("child_node", END);
    const childCompiled = cg.compile({ env });

    const parentSchema = new StateSchema([
      new LastValue("seen_tenant", ""),
      new LastValue("step2_tenant", ""),
    ]);
    const pg = new StateGraph(parentSchema);
    pg.addSubgraph("sub", childCompiled);
    pg.addNode("step2", (_s, ctx) => {
      expect(ctx.runtime_context).not.toBeNull();
      return { step2_tenant: `p2:${ctx.runtime_context!.tenant_id}` };
    });
    pg.addEdge(START, "sub").addEdge("sub", "step2").addEdge("step2", END);
    const parentCompiled = pg.compile({ env });

    const rtCtx = new RuntimeContext("db_pool_ref", {
      tenantId: "tenant_xyz",
      streamWriter: (et, pl) => {
        streamed.push([et, pl]);
      },
    });
    const res = await parentCompiled.ainvoke({}, { threadId: "th_b4", runtimeContext: rtCtx });
    expect(res.state["seen_tenant"]).toBe("child:tenant_xyz:db_pool_ref");
    expect(res.state["step2_tenant"]).toBe("p2:tenant_xyz");
    expect(streamed.some(([et]) => et === "node_started")).toBe(true);

    const hist = await parentCompiled.runtime.listHistory({ threadId: "th_b4" });
    const step1Cp = hist.find((c) => c.step === 1)!;
    const ttRes = await parentCompiled.atimeTravel({
      threadId: "th_b4",
      checkpointId: step1Cp.checkpoint_id,
      runtimeContext: new RuntimeContext({}, { tenantId: "tenant_replay" }),
    });
    expect(ttRes.state["step2_tenant"]).toBe("p2:tenant_replay");

    const svc = new MeowFlowService({ env: DeterministicEnv.deterministic({ namespace: "b4svc" }) });
    const customSchema = new StateSchema([
      new LastValue("query", ""),
      new LastValue("answer", ""),
      new Topic("trace", { accumulate: true }),
    ]);
    const customG = new StateGraph(customSchema);
    customG.addNode("custom_gate", (s, ctx) => {
      expect(ctx.runtime_context).not.toBeNull();
      const cmd = ctx.interrupt({ custom: s["query"], tenant: ctx.runtime_context!.tenant_id });
      return {
        answer: `custom_resumed:${cmd.decision}:${ctx.runtime_context!.tenant_id}`,
        trace: ["custom_gate"],
      };
    });
    customG.addEdge(START, "custom_gate").addEdge("custom_gate", END);
    svc.registerWorkflow("custom_wf", customG.compile({ env: svc.env }));

    const user = new Principal({
      tenant_id: "t_custom",
      user_id: "req_1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const approver = new Principal({
      tenant_id: "t_custom",
      user_id: "adm_1",
      roles: ["admin"],
      scopes: ["read", "write"],
    });
    const r1 = await svc.astartRun({ principal: user, query: "hello", workflowName: "custom_wf" });
    expect(r1.status).toBe("interrupted");
    const r2 = await svc.aresumeRun({
      principal: approver,
      runId: r1.run_id,
      ticketId: String(r1.pending_interrupt!["ticket_id"]),
      decision: "approve",
    });
    expect(r2.status).toBe("completed");
    expect(r2.answer).toBe("custom_resumed:approve:t_custom");
  });

  it("B5: ctx.patched() distinguishes legacy history replay from brand-new executions", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "b5" });
    const rt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const schema = new StateSchema([new LastValue("branch", "")]);

      const g1 = new StateGraph(schema);
      g1.addNode("s1", () => ({ branch: "v1_step1" }));
      g1.addNode("s2", () => ({ branch: "legacy_path" }));
      g1.addEdge(START, "s1").addEdge("s1", "s2").addEdge("s2", END);
      await g1.compile({ runtime: rt, env }).ainvoke({}, { threadId: "old_thread" });

      const g2 = new StateGraph(schema);
      g2.addNode("s1", () => ({ branch: "v1_step1" }));
      g2.addNode("s2", async (_s, ctx) => {
        if (await ctx.patched("v2_logic")) {
          return { branch: "new_v2_path" };
        }
        return { branch: "legacy_path" };
      });
      g2.addEdge(START, "s1").addEdge("s1", "s2").addEdge("s2", END);
      const c2 = g2.compile({ runtime: rt, env });

      const hist = await rt.listHistory({ threadId: "old_thread" });
      const step0Cp = hist.find((c) => c.step === 0)!;
      const replayedOld = await c2.atimeTravel({
        threadId: "old_thread",
        checkpointId: step0Cp.checkpoint_id,
      });
      expect(replayedOld.state["branch"]).toBe("legacy_path");
      expect(await rt.hasPatch({ threadId: "old_thread", changeId: "v2_logic" })).toBe(false);

      const freshNew = await c2.ainvoke({}, { threadId: "new_thread" });
      expect(freshNew.state["branch"]).toBe("new_v2_path");
      expect(await rt.hasPatch({ threadId: "new_thread", changeId: "v2_logic" })).toBe(true);

      const newHist = await rt.listHistory({ threadId: "new_thread" });
      const newStep0 = newHist.find((c) => c.step === 0)!;
      const replayedNew = await c2.atimeTravel({
        threadId: "new_thread",
        checkpointId: newStep0.checkpoint_id,
      });
      expect(replayedNew.state["branch"]).toBe("new_v2_path");
    } finally {
      rt.close();
    }
  });

  it("B6: PostgresDbosStore uses tenant-scoped advisory locks and atomic copyThread SQL", () => {
    expect(pgAdvisoryLockKey("same_thread", "tenant_a")).not.toBe(
      pgAdvisoryLockKey("same_thread", "tenant_b"),
    );
    const copySrc = PostgresDbosStore.prototype.copyThread.toString();
    expect(copySrc).toContain("meowflow_delta_logs");
    expect(copySrc).toContain("meowflow_patched_markers");
    expect(copySrc).toContain("pg_advisory_xact_lock");
  });

  it("M1: Command({ graph: Command.PARENT }) jumps from subgraph to parent node", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "m1" });
    const childSchema = new StateSchema([
      new LastValue("sub_secret", ""),
      new LastValue("shared", ""),
    ]);
    const cg = new StateGraph(childSchema);
    cg.addNode(
      "escalate",
      () =>
        new Command({
          update: { shared: "from_child", parent_flag: true },
          goto: "parent_escalation",
          graph: Command.PARENT,
        }),
    );
    cg.addEdge(START, "escalate").addEdge("escalate", END);
    const childCompiled = cg.compile({ env });

    const parentSchema = new StateSchema([
      new LastValue("shared", ""),
      new LastValue("parent_flag", false),
      new Topic("visited", { accumulate: true }),
    ]);
    const pg = new StateGraph(parentSchema);
    pg.addSubgraph("sub", childCompiled);
    pg.addNode("normal_next", () => ({ visited: ["normal_next"] }));
    pg.addNode("parent_escalation", (s) => ({
      visited: [`escalated:${String(s["shared"])}:${String(s["parent_flag"])}`],
    }));
    pg.addEdge(START, "sub")
      .addEdge("sub", "normal_next")
      .addEdge("normal_next", END)
      .addEdge("parent_escalation", END);

    const res = await pg.compile({ env }).ainvoke({}, { threadId: "th_m1" });
    expect(res.status).toBe("completed");
    expect(res.state["visited"]).toEqual(["escalated:from_child:true"]);
    expect("sub_secret" in res.state).toBe(false);

    await expect(childCompiled.ainvoke({}, { threadId: "th_m1_root" })).rejects.toThrow(
      MeowFlowError,
    );
  });

  it("M2: multi-source join edge addEdge(['fast', 'slow_2'], 'agg') waits across asymmetric depths", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "m2" });
    const schema = new StateSchema([new Topic("trace", { accumulate: true })]);
    const g = new StateGraph(schema);
    g.addNode("fast", () => ({ trace: ["fast"] }));
    g.addNode("slow_1", () => ({ trace: ["slow_1"] }));
    g.addNode("slow_2", () => ({ trace: ["slow_2"] }));
    g.addNode("agg", (s) => ({ trace: [`agg_count=${(s["trace"] as unknown[]).length}`] }));
    g.addEdge(START, "fast").addEdge(START, "slow_1");
    g.addEdge("slow_1", "slow_2");
    g.addEdge(["fast", "slow_2"], "agg");
    g.addEdge("agg", END);

    expect(g.validate()).toEqual([]);
    const res = await g.compile({ env, strictValidation: true }).ainvoke({}, { threadId: "th_m2" });
    expect(res.status).toBe("completed");
    expect(res.state["trace"]).toEqual(["fast", "slow_1", "slow_2", "agg_count=3"]);
  });

  it("M3: Subgraph supports 3 checkpointer modes & default shared-key state isolation", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "m3" });
    const childSchema = new StateSchema([
      new LastValue("shared", ""),
      new LastValue("private_only", "secret"),
    ]);
    const cg = new StateGraph(childSchema);
    cg.addNode("work", (s) => ({
      shared: `${String(s["shared"])}_processed`,
      private_only: "must_not_leak",
    }));
    cg.addEdge(START, "work").addEdge("work", END);

    const parentRt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    const isoRt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const childCompiled = cg.compile({ runtime: isoRt, env });
      const pSchema = new StateSchema([new LastValue("shared", "")]);
      const pg = new StateGraph(pSchema);
      pg.addSubgraph("sub", childCompiled, { checkpointer: null });
      pg.addEdge(START, "sub").addEdge("sub", END);

      const rInherit = await pg
        .compile({ runtime: parentRt, env })
        .ainvoke({ shared: "hi" }, { threadId: "p_inherit" });
      expect(rInherit.state).toEqual({ shared: "hi_processed" });
      const subHist = await parentRt.listHistory({ threadId: "p_inherit::sub::sub::step0:sub" });
      expect(subHist.length).toBeGreaterThanOrEqual(1);

      // checkpointer: false rejects interrupt()
      const icg = new StateGraph(new StateSchema([new LastValue("shared", "")]));
      icg.addNode("gate", (_s, ctx) => {
        ctx.interrupt({ ask: true });
        return {};
      });
      icg.addEdge(START, "gate").addEdge("gate", END);
      const pgDis = new StateGraph(pSchema);
      pgDis.addSubgraph("sub_dis", icg.compile({ env }), { checkpointer: false });
      pgDis.addEdge(START, "sub_dis").addEdge("sub_dis", END);
      await expect(pgDis.compile({ env }).ainvoke({}, { threadId: "p_dis" })).rejects.toThrow(
        WorkflowBlockedError,
      );
    } finally {
      parentRt.close();
      isoRt.close();
    }
  });

  it("M4 & B7: lint, maxConcurrency, exponential+jitter retry, timeout, keyFn+TTL cache & heartbeat lease renewal", async () => {
    // 1. Static lint
    const lg = new StateGraph(new StateSchema([new LastValue("x", 0)]));
    lg.addNode("a", (s) => s)
      .addNode("b", (s) => s)
      .addNode("orphan", (s) => s);
    lg.addEdge(START, "a").addEdge(START, "b").addEdge("a", "b");
    const codes = new Set(lg.validate().map((i) => i.code));
    expect(codes.has("UNREACHABLE_NODE")).toBe(true);
    expect(codes.has("DEAD_END_NODE")).toBe(true);
    expect(codes.has("MULTI_IN_WITHOUT_JOIN_OR_DEFER")).toBe(true);
    expect(() => lg.compile({ strictValidation: true })).toThrow("UNREACHABLE_NODE");

    // 2. maxConcurrency cap on Send fan-out
    let activeCount = 0;
    let maxObserved = 0;
    const cg = new StateGraph(
      new StateSchema([
        new BinaryOperatorAggregate<number[]>("done", (a, b) => [...a, ...b], () => []),
      ]),
    );
    cg.addNode(
      "fan",
      () => new Command({ goto: [0, 1, 2, 3, 4, 5].map((i) => new Send("work", { i })) }),
    );
    cg.addNode("work", async (_s, ctx) => {
      activeCount += 1;
      maxObserved = Math.max(maxObserved, activeCount);
      await new Promise((r) => setTimeout(r, 15));
      activeCount -= 1;
      return { done: [Number(ctx.send_payload?.["i"] ?? -1)] };
    });
    cg.addEdge(START, "fan").addEdge("work", END);
    const concRes = await cg.compile({ maxConcurrency: 2 }).ainvoke({}, { threadId: "th_conc" });
    expect([...(concRes.state["done"] as number[])].sort()).toEqual([0, 1, 2, 3, 4, 5]);
    expect(maxObserved).toBeLessThanOrEqual(2);

    // 3. NodeRetryPolicy: retries TransientInfraError only; never retries TerminalBusinessError
    const env = DeterministicEnv.deterministic({ namespace: "b7", seed: 7 });
    const retryPolicy = new NodeRetryPolicy({
      maxAttempts: 3,
      backoffSeconds: 1.0,
      exponentialBase: 2.0,
      jitter: true,
    });
    const d1 = retryPolicy.computeDelay(1, env.rng);
    const d2 = retryPolicy.computeDelay(2, env.rng);
    expect(d1).toBeGreaterThanOrEqual(0);
    expect(d1).toBeLessThanOrEqual(1.0);
    expect(d2).toBeGreaterThanOrEqual(0);
    expect(d2).toBeLessThanOrEqual(2.0);

    let flakyCalls = 0;
    const fg = new StateGraph(new StateSchema([new LastValue("v", 0)]));
    fg.addNode(
      "flaky",
      () => {
        flakyCalls += 1;
        if (flakyCalls === 1) throw new TransientInfraError("blip", { statusCode: 503 });
        return { v: 42 };
      },
      { retryPolicy: new NodeRetryPolicy({ maxAttempts: 3, backoffSeconds: 0.0 }) },
    );
    fg.addEdge(START, "flaky").addEdge("flaky", END);
    const fRes = await fg.compile({ env }).ainvoke({}, { threadId: "th_flaky" });
    expect(fRes.state["v"]).toBe(42);
    expect(flakyCalls).toBe(2);

    let termCalls = 0;
    const tg = new StateGraph(new StateSchema([new LastValue("v", 0)]));
    tg.addNode(
      "biz",
      () => {
        termCalls += 1;
        throw new TerminalBusinessError("insufficient balance");
      },
      { retryPolicy: new NodeRetryPolicy({ maxAttempts: 3, backoffSeconds: 0.0 }) },
    );
    tg.addEdge(START, "biz").addEdge("biz", END);
    await expect(tg.compile({ env }).ainvoke({}, { threadId: "th_term" })).rejects.toThrow(
      TerminalBusinessError,
    );
    expect(termCalls).toBe(1);

    // 4. NodeTimeoutPolicy
    const sg = new StateGraph(new StateSchema([new LastValue("v", 0)]));
    sg.addNode(
      "slow",
      async () => {
        await new Promise((r) => setTimeout(r, 120));
        return { v: 1 };
      },
      { timeoutPolicy: new NodeTimeoutPolicy({ timeoutSeconds: 0.02 }) },
    );
    sg.addEdge(START, "slow").addEdge("slow", END);
    await expect(sg.compile().ainvoke({}, { threadId: "th_to" })).rejects.toThrow("timed out");

    // 5. NodeCachePolicy with keyFn + ClockPort TTL expiry
    const clock = new FrozenClock();
    const cacheEnv = new DeterministicEnv({ clock });
    let cacheCalls = 0;
    const cacheG = new StateGraph(
      new StateSchema([new LastValue("x", 0), new LastValue("noise", ""), new LastValue("out", 0)]),
    );
    cacheG.addNode(
      "calc",
      (s) => {
        cacheCalls += 1;
        return { out: Number(s["x"]) * 3 };
      },
      {
        cachePolicy: new NodeCachePolicy({
          enabled: true,
          keyFn: (s) => ({ x: s["x"] }),
          ttlSeconds: 10.0,
          backend: new InMemoryNodeCache(),
        }),
      },
    );
    cacheG.addEdge(START, "calc").addEdge("calc", END);
    const cacheCompiled = cacheG.compile({ env: cacheEnv });
    await cacheCompiled.ainvoke({ x: 4, noise: "a" }, { threadId: "c1" });
    await cacheCompiled.ainvoke({ x: 4, noise: "b" }, { threadId: "c2" });
    expect(cacheCalls).toBe(1);
    clock.advance(12.0);
    await cacheCompiled.ainvoke({ x: 4, noise: "c" }, { threadId: "c3" });
    expect(cacheCalls).toBe(2);

    // 6. heartbeat() renews GenerationFence lease
    const hbClock = new FrozenClock();
    const hbEnv = new DeterministicEnv({ clock: hbClock });
    const hbFence = new GenerationFence({ clock: hbClock, leaseTtlSeconds: 10.0 });
    const hbg = new StateGraph(new StateSchema([new LastValue("v", 0)]));
    hbg.addNode("s1", (_s, ctx) => {
      hbClock.advance(8.0);
      ctx.heartbeat("cursor_1");
      hbClock.advance(6.0);
      return { v: 1 };
    });
    hbg.addNode("s2", () => ({ v: 2 }));
    hbg.addEdge(START, "s1").addEdge("s1", "s2").addEdge("s2", END);
    const hbRes = await hbg
      .compile({ env: hbEnv, generationFence: hbFence })
      .ainvoke({}, { threadId: "th_hb" });
    expect(hbRes.state["v"]).toBe(2);
  });

  it("P2: persistent FileSystem/SQLite BlobStores and SQLite fencing survive restarts", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-js-p2-"));
    try {
      // FileSystemBlobStore + recursive nested offload
      const blobDir = path.join(tmpDir, "blobs");
      const fsOff1 = new BlobOffloadStore({
        thresholdBytes: 32,
        backend: new FileSystemBlobStore(blobDir),
        recursive: true,
      });
      const nested = { meta: "ok", items: [{ body: "Z".repeat(100) }] };
      const offloaded = fsOff1.maybeOffload(nested) as {
        items: Array<{ body: Record<string, unknown> }>;
      };
      expect(offloaded.items[0]!.body["__meowflow_offload__"]).toBe(true);

      const fsOff2 = new BlobOffloadStore({
        thresholdBytes: 32,
        backend: new FileSystemBlobStore(blobDir),
        recursive: true,
      });
      expect(fsOff2.rehydrate(offloaded)).toEqual(nested);

      // SQLiteBlobStore
      const blobDb = path.join(tmpDir, "blobs.sqlite3");
      const sq1 = new SQLiteBlobStore(blobDb);
      const off2 = new BlobOffloadStore({ thresholdBytes: 32, backend: sq1 }).maybeOffload([
        "A".repeat(80),
      ]);
      sq1.close();
      const sq2 = new SQLiteBlobStore(blobDb);
      expect(new BlobOffloadStore({ thresholdBytes: 32, backend: sq2 }).rehydrate(off2)).toEqual([
        "A".repeat(80),
      ]);
      sq2.close();

      // Persistent EffectLedger / IdempotencyOutbox / GenerationFence
      const fenceDb = path.join(tmpDir, "fencing.sqlite3");
      const clock = new FrozenClock();

      const led1 = new EffectLedger({ clock, sqlitePath: fenceDb });
      led1.beginEffect({
        effectId: "e_1",
        runId: "r_1",
        threadId: "th_persist",
        step: 1,
        toolName: "charge",
        idempotencyKey: "k_1",
        arguments: { amt: 50 },
      });
      led1.close();

      const led2 = new EffectLedger({ clock, sqlitePath: fenceDb });
      expect(() => led2.assertSafeToAdvance("th_persist")).toThrow(ApprovalIndeterminateError);
      led2.markCommitted("e_1");
      led2.assertSafeToAdvance("th_persist");
      led2.close();

      let sideEffectCalls = 0;
      const ob1 = new IdempotencyOutbox({ clock, sqlitePath: fenceDb });
      const [r1, dup1] = await ob1.executeOnce({
        idempotencyKey: "ik_1",
        actionDigest: "d_1",
        fn: () => {
          sideEffectCalls += 1;
          return { tx: "ok" };
        },
      });
      expect(r1).toEqual({ tx: "ok" });
      expect(dup1).toBe(false);
      ob1.close();

      const ob2 = new IdempotencyOutbox({ clock, sqlitePath: fenceDb });
      const [r2, dup2] = await ob2.executeOnce({
        idempotencyKey: "ik_1",
        actionDigest: "d_1",
        fn: () => {
          sideEffectCalls += 1;
          return { tx: "ok" };
        },
      });
      expect(r2).toEqual({ tx: "ok" });
      expect(dup2).toBe(true);
      expect(sideEffectCalls).toBe(1);
      ob2.close();

      const gf1 = new GenerationFence({ clock, leaseTtlSeconds: 30.0, sqlitePath: fenceDb });
      const g1 = gf1.acquire({ threadId: "th_lease_p", ownerId: "worker_a" });
      const gf2 = new GenerationFence({ clock, leaseTtlSeconds: 30.0, sqlitePath: fenceDb });
      expect(() => gf2.acquire({ threadId: "th_lease_p", ownerId: "worker_b" })).toThrow(
        WorkflowBlockedError,
      );
      gf1.release({ threadId: "th_lease_p", ownerId: "worker_a", generation: g1 });
      const g2 = gf2.acquire({ threadId: "th_lease_p", ownerId: "worker_b" });
      expect(g2).toBe(g1 + 1);
      gf1.close();
      gf2.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P2: functional entrypoint() + task() memoizes completed tasks across HITL interrupt/resume", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "func" });
    const rt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const taskRuns = { fetch: 0, commit: 0 };
      const fetchItem = task("fetch_item", async (x: number) => {
        taskRuns.fetch += 1;
        return x * 10;
      });
      const commitItems = task("commit_items", (total: number) => {
        taskRuns.commit += 1;
        return `committed:${total}`;
      });

      const batchFlow = entrypoint(
        { name: "batch_flow", runtime: rt, env },
        async (items: number[], ctx) => {
          let acc = 0;
          for (const it of items) {
            if (it > 0) acc += await fetchItem(it);
          }
          const decision = ctx.interrupt({ total: acc });
          if (decision.decision !== ApprovalDecisionType.APPROVE) {
            return { status: "rejected", total: acc };
          }
          const receipt = await commitItems(acc);
          return { status: "ok", receipt };
        },
      );

      const paused = await batchFlow.ainvoke([1, -2, 3], { threadId: "func_t1" });
      expect(paused.status).toBe("interrupted");
      expect(taskRuns).toEqual({ fetch: 2, commit: 0 });

      const resumed = await batchFlow.aresume(
        createResumeCommand({
          ticket_id: String(paused.pending_interrupt!["ticket_id"]),
          decision: ApprovalDecisionType.APPROVE,
        }),
        { threadId: "func_t1" },
      );
      expect(resumed.status).toBe("completed");
      expect(resumed.value).toEqual({ status: "ok", receipt: "committed:40" });
      expect(taskRuns).toEqual({ fetch: 2, commit: 1 });
    } finally {
      rt.close();
    }
  });

  it("P2: domain-neutral graph patterns (sender-routed executor & slot-collection FSM)", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "pat" });

    // Pattern 1: multi-expert shared executor with sender return routing
    const g1 = new StateGraph(
      new StateSchema([
        new LastValue("sender", ""),
        new LastValue("tool_calls_done", 0),
        new Topic("trace", { accumulate: true }),
      ]),
    );
    g1.addNode(
      "alpha",
      tagSender("alpha", (s) =>
        s["tool_calls_done"] === 0
          ? new Command({ update: { trace: ["alpha_ask"] }, goto: "shared_exec" })
          : new Command({ update: { trace: ["alpha_done"] }, goto: END }),
      ),
    );
    g1.addNode(
      "beta",
      tagSender("beta", (s) =>
        s["tool_calls_done"] === 0
          ? new Command({ update: { trace: ["beta_ask"] }, goto: "shared_exec" })
          : new Command({ update: { trace: ["beta_done"] }, goto: END }),
      ),
    );
    g1.addNode("shared_exec", (s) => ({
      tool_calls_done: Number(s["tool_calls_done"]) + 1,
      trace: [`exec_for:${String(s["sender"])}`],
    }));
    g1.addEdge(START, "beta");
    attachSenderRoutedExecutor(g1, {
      expertNodes: ["alpha", "beta"],
      executorNode: "shared_exec",
    });
    const res1 = await g1.compile({ env }).ainvoke({}, { threadId: "pat_sender_1" });
    expect(res1.state["trace"]).toEqual(["beta_ask", "exec_for:beta", "beta_done"]);

    // Pattern 2: slot-collection FSM pruning elicitation noise via Overwrite
    const g2 = new StateGraph(
      new StateSchema([
        new MessageLogChannel("messages"),
        new LastValue("slots", {}),
        new LastValue("requirement_summary", null),
        new LastValue("generated", ""),
      ]),
    );
    g2.addNode("collector", (s) => ({
      messages: [{ id: `m_${(s["messages"] as unknown[]).length}`, text: "clarification noise" }],
      slots: { ...(s["slots"] as Record<string, unknown>) },
    }));
    g2.addNode("generator", (s) => ({
      generated: `spec:${String((s["requirement_summary"] as Record<string, unknown>)["goal"])}:msgs=${(s["messages"] as unknown[]).length}`,
    }));
    g2.addEdge(START, "collector");
    attachSlotCollectionGate(g2, {
      collectorNode: "collector",
      targetNode: "generator",
      readyPredicate: (s) => Boolean((s["slots"] as Record<string, unknown>)["goal"]),
      summaryProjector: (s) => ({ goal: (s["slots"] as Record<string, unknown>)["goal"] }),
    });
    g2.addEdge("generator", END);
    const c2 = g2.compile({ env });

    const t1 = await c2.ainvoke({ slots: {} }, { threadId: "pat_slot_1" });
    expect(t1.state["generated"]).toBe("");
    expect((t1.state["messages"] as unknown[]).length).toBe(1);

    const t2 = await c2.ainvoke({ slots: { goal: "build_report" } }, { threadId: "pat_slot_1" });
    expect(t2.state["requirement_summary"]).toEqual({ goal: "build_report" });
    expect(t2.state["messages"]).toEqual([]);
    expect(t2.state["generated"]).toBe("spec:build_report:msgs=0");
  });
});
