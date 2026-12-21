/**
 * Phase 1 unit tests: State Channels, Pregel Graph, HITL, Crash Recovery, Fencing, Saga & SLA.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  AnyValue,
  ApprovalIndeterminateError,
  BinaryOperatorAggregate,
  BlobOffloadStore,
  ChannelConflictError,
  Command,
  DBOSPostgresRuntime,
  DBOS_PG16_SCHEMA_SQL,
  DeltaChannel,
  DeterministicEnv,
  DoubleTextingStrategy,
  END,
  EffectLedger,
  EphemeralValue,
  FrozenClock,
  GenerationFence,
  IdempotencyOutbox,
  LastValue,
  MessageLogChannel,
  NamedBarrierValue,
  type NodeContext,
  Overwrite,
  RemoveItem,
  SQLiteCheckpointer,
  START,
  SagaOrchestrator,
  Send,
  SlaAction,
  SlaTimerEvaluator,
  StateGraph,
  StateSchema,
  TemporalDurableRuntime,
  Topic,
  UntrackedValue,
  WorkflowJournal,
  ZeroSideEffectGateViolationError,
  journalEntryKey,
  pgAdvisoryLockKey,
  step,
  workflow,
} from "../../src/index.js";

function makeDeferredEvent(): { set: () => void; wait: () => Promise<void> } {
  let done = false;
  const waiters: Array<() => void> = [];
  return {
    set() {
      done = true;
      for (const w of waiters.splice(0)) w();
    },
    wait() {
      return done ? Promise.resolve() : new Promise<void>((r) => waiters.push(r));
    },
  };
}

describe("Phase 1 graph engine, channels & fencing", () => {
  it("supports all 9 channel types and SHA-256 blob offload", () => {
    const offload = new BlobOffloadStore({ thresholdBytes: 64 });
    const schema = new StateSchema(
      [
        new LastValue("status", "init"),
        new AnyValue("hint", ""),
        new BinaryOperatorAggregate<number>("total", (a, b) => a + b, () => 0),
        new EphemeralValue("flash", null),
        new UntrackedValue("secret_handle", "volatile"),
        new Topic("events", { accumulate: true }),
        new NamedBarrierValue("fan_in", ["branch_a", "branch_b"]),
        new MessageLogChannel("messages"),
        new DeltaChannel("audit_log", { snapshotFrequency: 2 }),
      ],
      { offloadStore: offload },
    );
    let st = schema.initialState();

    expect(() => schema.applyWrites(st, { status: ["a", "b"] })).toThrow(ChannelConflictError);

    st = schema.applyWrites(st, {
      status: ["running"],
      hint: ["h1", "h2"],
      total: [10, 25],
      flash: ["once"],
      secret_handle: ["ephemeral_token"],
      events: ["e1", "e2"],
      fan_in: ["branch_a"],
      messages: [
        { id: "m1", text: "hello" },
        { id: "m2", text: "remove me" },
      ],
      audit_log: ["a1"],
    });
    expect(st["status"]).toBe("running");
    expect(st["hint"]).toBe("h2");
    expect(st["total"]).toBe(35);
    expect((st["fan_in"] as { ready: boolean }).ready).toBe(false);

    st = schema.applyWrites(st, {
      total: [new Overwrite(100)],
      fan_in: ["branch_b"],
      messages: [new RemoveItem("m2"), { id: "m1", text: "updated" }],
      hint: ["X".repeat(120)],
    });
    expect(st["total"]).toBe(100);
    expect((st["fan_in"] as { ready: boolean }).ready).toBe(true);
    expect(st["messages"]).toEqual([{ id: "m1", text: "updated" }]);

    const persisted = schema.serializeForCheckpoint(st);
    expect("secret_handle" in persisted).toBe(false);
    expect((persisted["hint"] as Record<string, unknown>)["__meowflow_offload__"]).toBe(true);
    const restored = schema.restoreFromCheckpoint(persisted);
    expect(restored["hint"]).toBe("X".repeat(120));

    const afterStep = schema.finalizeSuperstep(st);
    expect(afterStep["flash"]).toBeNull();
    expect((afterStep["fan_in"] as { ready: boolean }).ready).toBe(false);

    // Channel Overwrite accepts Set/iterables & BlobOffloadStore uses code-point preview slicing
    const overwritten = schema.applyWrites(afterStep, {
      events: [new Overwrite(new Set(["e_set_1", "e_set_2"]))],
      fan_in: [new Overwrite(new Set(["branch_a", "branch_b"]))],
    });
    expect(overwritten["events"]).toEqual(["e_set_1", "e_set_2"]);
    expect((overwritten["fan_in"] as { ready: boolean }).ready).toBe(true);

    const emojiPayload = "🚀".repeat(300);
    const offloaded = offload.maybeOffload(emojiPayload) as Record<string, unknown>;
    expect(Array.from(String(offloaded["preview"])).length).toBe(256);
    expect(String(offloaded["preview"]).includes("\uFFFD")).toBe(false);
  });

  it("runs functional workflow/step, Send fan-out, and isolated Subgraph", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "fanout" });
    const wfSchema = new StateSchema([new LastValue("val", 1)]);
    const doubleStep = step("double", (state) => ({ val: Number(state["val"]) * 2 }));
    const addTenStep = step("add_ten", (state) => ({ val: Number(state["val"]) + 10 }));
    const subCompiled = workflow([doubleStep, addTenStep], { schema: wfSchema, env });

    const parentSchema = new StateSchema([
      new LastValue("skus", []),
      new BinaryOperatorAggregate<unknown[]>("scores", (a, b) => [...a, ...b], () => []),
      new LastValue("sub_output", 0),
    ]);

    const dispatcher = (state: Record<string, unknown>) => {
      const skus = state["skus"] as string[];
      return new Command({
        goto: skus.map((sku) => new Send("score_sku", { sku }, `exec_${sku}`)),
      });
    };

    const scoreSku = (_state: Record<string, unknown>, ctx: NodeContext) => {
      expect(ctx.send_payload).not.toBeNull();
      const sku = String(ctx.send_payload!["sku"]);
      ctx.emitEvent("scored", { sku });
      return { scores: [{ executor_id: ctx.task_id, sku }] };
    };

    const parent = new StateGraph(parentSchema);
    parent.addNode("dispatcher", dispatcher);
    parent.addNode("score_sku", scoreSku);
    parent.addSubgraph("calc_sub", subCompiled, {
      inputMapper: (s) => ({ val: (s["scores"] as unknown[]).length }),
      outputMapper: (_s, sub) => ({ sub_output: sub["val"] }),
    });
    parent.addEdge(START, "dispatcher");
    parent.addEdge("score_sku", "calc_sub");
    parent.addEdge("calc_sub", END);
    const compiled = parent.compile({ env });

    const res = await compiled.ainvoke(
      { skus: ["ITEM-100", "ITEM-200"] },
      { threadId: "parent_1" },
    );
    expect(res.status).toBe("completed");
    const scores = res.state["scores"] as Array<{ executor_id: string; sku: string }>;
    expect(scores).toHaveLength(2);
    expect(new Set(scores.map((s) => s.executor_id))).toEqual(
      new Set(["exec_ITEM-100", "exec_ITEM-200"]),
    );

    const scoredEvts = res.events.filter((e) => e.event_type === "scored");
    expect(new Set(scoredEvts.map((e) => String(e.payload["executor_id"])))).toEqual(
      new Set(["exec_ITEM-100", "exec_ITEM-200"]),
    );
    expect(res.state["sub_output"]).toBe(14);
  });

  it("forbids side effects before interrupt() in a gate node", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "gate" });
    const schema = new StateSchema([new LastValue("x", 0)]);

    const badGateNode = (state: Record<string, unknown>, ctx: NodeContext) => {
      ctx.recordSideEffect({
        toolName: "charge_card",
        idempotencyKey: "idem_bad_1",
        arguments: { amount: 100 },
      });
      ctx.interrupt({ confirm: true });
      return state;
    };

    const g = new StateGraph(schema);
    g.addNode("bad_gate", badGateNode);
    g.addEdge(START, "bad_gate");
    g.addEdge("bad_gate", END);
    const compiled = g.compile({ env });

    await expect(compiled.ainvoke({}, { threadId: "bad_t1" })).rejects.toThrow(
      ZeroSideEffectGateViolationError,
    );
  });

  it("skips completed parallel branch via putWrites on mid-superstep crash recovery", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "crash" });
    const runtime = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      let branchARuns = 0;
      let branchBRuns = 0;
      let failBOnce = true;

      const schema = new StateSchema([
        new BinaryOperatorAggregate<string[]>("done", (a, b) => [...a, ...b], () => []),
      ]);
      const branchA = () => {
        branchARuns += 1;
        return { done: ["A"] };
      };
      const branchB = () => {
        branchBRuns += 1;
        if (failBOnce) {
          failBOnce = false;
          throw new Error("transient worker crash in branch B");
        }
        return { done: ["B"] };
      };

      const g = new StateGraph(schema);
      g.addNode("branch_a", branchA);
      g.addNode("branch_b", branchB);
      g.addEdge(START, "branch_a");
      g.addEdge(START, "branch_b");
      g.addEdge("branch_a", END);
      g.addEdge("branch_b", END);
      const compiled = g.compile({ runtime, env });

      await expect(compiled.ainvoke({}, { threadId: "crash_t1" })).rejects.toThrow(
        /transient worker crash/,
      );
      expect(branchARuns).toBe(1);
      expect(branchBRuns).toBe(1);

      const recovered = await compiled.ainvoke({}, { threadId: "crash_t1" });
      expect(recovered.status).toBe("completed");
      expect([...(recovered.state["done"] as string[])].sort()).toEqual(["A", "B"]);
      expect(branchARuns).toBe(1);
      expect(branchBRuns).toBe(2);
    } finally {
      runtime.close();
    }
  });

  it("supports time-travel, delta channel reconstruction & topology drift rejection", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "tt" });
    const runtime = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const schema = new StateSchema([
        new LastValue("step_n", 0),
        new DeltaChannel("trail", { snapshotFrequency: 2 }),
      ]);
      const n1 = (s: Record<string, unknown>) => ({
        step_n: Number(s["step_n"]) + 1,
        trail: ["n1"],
      });
      const n2 = (s: Record<string, unknown>) => ({
        step_n: Number(s["step_n"]) + 1,
        trail: ["n2"],
      });
      const n3 = (s: Record<string, unknown>) => ({
        step_n: Number(s["step_n"]) + 1,
        trail: ["n3"],
      });

      const g = new StateGraph(schema);
      g.addNode("n1", n1).addNode("n2", n2).addNode("n3", n3);
      g.addEdge(START, "n1").addEdge("n1", "n2").addEdge("n2", "n3").addEdge("n3", END);
      const compiled = g.compile({ runtime, env });

      const res = await compiled.ainvoke({}, { threadId: "tt_1" });
      expect(res.state["trail"]).toEqual(["n1", "n2", "n3"]);

      const history = await runtime.listHistory({ threadId: "tt_1" });
      const step1Cp = history.find((cp) => cp.step === 1)!;
      expect((step1Cp.state["trail"] as Record<string, unknown>)["__delta_ref__"]).toBe(true);

      const replayed = await compiled.atimeTravel({
        threadId: "tt_1",
        checkpointId: step1Cp.checkpoint_id,
        statePatch: { step_n: 10 },
      });
      expect(replayed.status).toBe("completed");
      expect(replayed.state["step_n"]).toBe(12);
      expect(replayed.state["trail"]).toEqual(["n1", "n2", "n3"]);

      const drifted = new StateGraph(schema);
      drifted.addNode("n1", n1).addNode("n_changed", n2);
      drifted.addEdge(START, "n1").addEdge("n1", "n_changed").addEdge("n_changed", END);
      const driftedCompiled = drifted.compile({ runtime, env });

      await expect(
        driftedCompiled.atimeTravel({
          threadId: "tt_1",
          checkpointId: step1Cp.checkpoint_id,
        }),
      ).rejects.toThrow(/topology drifted/);
    } finally {
      runtime.close();
    }
  });

  it("enforces DoubleTextingStrategy REJECT and ENQUEUE", async () => {
    const env = DeterministicEnv.deterministic({ namespace: "dt" });
    const entered = makeDeferredEvent();
    const release = makeDeferredEvent();
    const schema = new StateSchema([
      new BinaryOperatorAggregate<string[]>("runs", (a, b) => [...a, ...b], () => []),
    ]);

    const slowNode = async (_state: Record<string, unknown>, ctx: NodeContext) => {
      entered.set();
      await release.wait();
      return { runs: [ctx.run_id] };
    };

    const g = new StateGraph(schema);
    g.addNode("slow", slowNode);
    g.addEdge(START, "slow").addEdge("slow", END);
    const compiled = g.compile({ env });

    const firstTask = compiled.ainvoke({}, { threadId: "dt_1" });
    await entered.wait();

    await expect(
      compiled.ainvoke({}, { threadId: "dt_1", doubleTexting: DoubleTextingStrategy.REJECT }),
    ).rejects.toThrow(/Double texting rejected/);

    const enqueuedTask = compiled.ainvoke(
      {},
      { threadId: "dt_1", doubleTexting: DoubleTextingStrategy.ENQUEUE },
    );
    release.set();

    const r1 = await firstTask;
    const r2 = await enqueuedTask;
    expect(r1.state["runs"]).toHaveLength(1);
    expect(r2.state["runs"]).toHaveLength(2);
  });

  it("verifies EffectLedger, Outbox, LIFO Saga, GenerationFence, SLA, WorkflowJournal, DBOS & Temporal", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-p1-"));
    try {
      const clock = new FrozenClock();

      // 1. EffectLedger
      const ledger = new EffectLedger({ clock });
      const rec = ledger.beginEffect({
        effectId: "eff_1",
        runId: "run_1",
        threadId: "th_1",
        step: 2,
        toolName: "commit_order",
        idempotencyKey: "idem_1",
        arguments: { qty: 100 },
      });
      expect(() => ledger.assertSafeToAdvance("th_1")).toThrow(ApprovalIndeterminateError);
      ledger.markCommitted(rec.effect_id, { resultSummary: { order_id: "ORD-1" } });
      ledger.assertSafeToAdvance("th_1");

      // 2. IdempotencyOutbox
      const outbox = new IdempotencyOutbox({ clock });
      let calls = 0;
      const commit = () => {
        calls += 1;
        return { order_id: "ORD-1", calls };
      };
      const [res1, dup1] = await outbox.executeOnce({
        idempotencyKey: "k1",
        actionDigest: "d1",
        fn: commit,
      });
      const [res2, dup2] = await outbox.executeOnce({
        idempotencyKey: "k1",
        actionDigest: "d1",
        fn: commit,
      });
      expect(dup1).toBe(false);
      expect(dup2).toBe(true);
      expect(res1).toEqual(res2);
      expect(calls).toBe(1);
      await expect(
        outbox.executeOnce({
          idempotencyKey: "k1",
          actionDigest: "d_tampered",
          fn: commit,
        }),
      ).rejects.toThrow(/conflicting payload digest/);

      // 3. LIFO SagaOrchestrator + reconciliation queue
      const saga = new SagaOrchestrator({ runId: "run_saga", clock });
      const order: string[] = [];
      saga.register("reserve_stock", (key) => {
        order.push(`comp:${key}`);
      });
      saga.register("lock_discount", () => {
        throw new Error("ERP timeout");
      });
      saga.register("create_invoice", (key) => {
        order.push(`comp:${key}`);
      });
      const compensated = await saga.compensateAll();
      expect(compensated).toEqual(["create_invoice", "reserve_stock"]);
      expect(order).toEqual([
        "comp:run_saga:comp_create_invoice",
        "comp:run_saga:comp_reserve_stock",
      ]);
      expect(saga.reconciliation_queue).toHaveLength(1);
      expect(saga.reconciliation_queue[0]!.step_name).toBe("lock_discount");

      // 4. GenerationFence
      const fence = new GenerationFence({ clock, leaseTtlSeconds: 10.0 });
      const g1 = fence.acquire({ threadId: "th_1", ownerId: "pod_a" });
      expect(() => fence.acquire({ threadId: "th_1", ownerId: "pod_b" })).toThrow(
        /actively owned/,
      );
      clock.advance(11.0);
      const g2 = fence.acquire({ threadId: "th_1", ownerId: "pod_b" });
      expect(g2).toBe(g1 + 1);
      expect(() =>
        fence.assertValid({ threadId: "th_1", ownerId: "pod_a", generation: g1 }),
      ).toThrow(/Stale generation fence/);

      // 5. SLA Timers
      const slaClock = new FrozenClock();
      const sla = new SlaTimerEvaluator({ clock: slaClock });
      sla.registerTicket("tkt_1");
      expect(sla.evaluate("tkt_1")).toBe(SlaAction.NONE);
      slaClock.advance(4 * 3600);
      expect(sla.evaluate("tkt_1")).toBe(SlaAction.REMIND);
      expect(sla.evaluate("tkt_1")).toBe(SlaAction.NONE);
      slaClock.advance(8 * 3600);
      expect(sla.evaluate("tkt_1")).toBe(SlaAction.ESCALATE);
      slaClock.advance(12 * 3600);
      expect(sla.evaluate("tkt_1")).toBe(SlaAction.FAIL_CLOSED_CANCEL);

      // 6. WorkflowJournal
      const keyA = journalEntryKey({
        kind: "activity",
        label: "fetch_item",
        payload: { item_id: "ITEM-100" },
      });
      const keyB = journalEntryKey({
        kind: "activity",
        label: "fetch_item",
        payload: { item_id: "ITEM-100" },
      });
      expect(keyA).toBe(keyB);
      expect(keyA).toHaveLength(64);

      const j1 = new WorkflowJournal(path.join(tmpDir, "journals"), "run_j1");
      const j2 = new WorkflowJournal(path.join(tmpDir, "journals"), "run_j1");
      j1.acquireExclusiveLock();
      try {
        expect(() => j2.acquireExclusiveLock()).toThrow(/Concurrent resume blocked/);
        j1.appendResult({ key: keyA, result: { price: 260 } });
        j1.writeAtomicSnapshot({ step: 3, done: true });
      } finally {
        j1.releaseExclusiveLock();
      }
      expect(j2.loadEntries()).toEqual({ [keyA]: { price: 260 } });
      expect(j2.readSnapshot()).toEqual({ step: 3, done: true });

      // 7. DBOS PG16 & Temporal Signals/Heartbeats
      expect(DBOS_PG16_SCHEMA_SQL).toContain("ENABLE ROW LEVEL SECURITY");
      expect(pgAdvisoryLockKey("th_1")).toBe(pgAdvisoryLockKey("th_1"));
      const dbos = new DBOSPostgresRuntime({ clock });
      expect(dbos.schema_sql).toContain("meowflow_outbox_idempotency");

      const temporal = new TemporalDurableRuntime({ clock });
      temporal.heartbeat_tracker.heartbeat("act_1", "page_42");
      expect(temporal.heartbeat_tracker.latestCursor("act_1")).toBe("page_42");
      await temporal.deliverSignal({
        threadId: "th_1",
        signalName: "hitl_approved",
        payload: { approver: "alice" },
      });
      const sigs = await temporal.drainSignals({ threadId: "th_1" });
      expect(sigs).toHaveLength(1);
      expect(sigs[0]!["signal_name"]).toBe("hitl_approved");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
