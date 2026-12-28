/**
 * Wave 1 Tests for MeowFlow: 6 Graph/Fencing Correctness Bugs + Real StateGraph REST Service.
 */

import { describe, expect, it } from "vitest";

import {
  ApprovalDecisionType,
  Command,
  DeterministicEnv,
  DoubleTextingStrategy,
  END,
  FrozenClock,
  GenerationFence,
  IdempotencyOutbox,
  InterruptSignal,
  LastValue,
  type NodeContext,
  SQLiteCheckpointer,
  START,
  Send,
  StateGraph,
  StateSchema,
  Topic,
  WorkflowBlockedError,
  createResumeCommand,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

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

describe("Wave 1 Graph/Fencing fixes & real StateGraph REST service", () => {
  it("FLOW-01: parallel interrupt preserves sibling writes", async () => {
    const schema = new StateSchema([
      new Topic("log", { accumulate: true }),
      new LastValue("done", false),
    ]);
    const g = new StateGraph(schema);

    g.addNode("branch_ok", () => ({ log: ["sibling_written"] }));
    g.addNode("branch_gate", (_state, ctx: NodeContext) => {
      if (ctx.resume_command === null) {
        throw new InterruptSignal({
          ticketId: "tkt_par_1",
          actionDigest: "dig_1",
          payload: { k: "v" },
        });
      }
      return { log: [`gate_${ctx.resume_command.decision}`] };
    });
    g.addNode("finalize", (state) => ({
      done: true,
      log: [`final_count=${(state["log"] as unknown[]).length}`],
    }));

    g.addEdge(START, "branch_ok");
    g.addEdge(START, "branch_gate");
    g.addEdge("branch_ok", "finalize");
    g.addEdge("branch_gate", "finalize");
    g.addEdge("finalize", END);

    const compiled = g.compile({ env: DeterministicEnv.deterministic({ namespace: "flow01" }) });
    const r1 = await compiled.ainvoke({}, { threadId: "th_par_1" });
    expect(r1.status).toBe("interrupted");
    expect(r1.state["log"]).toContain("sibling_written");

    const r2 = await compiled.aresume(
      createResumeCommand({
        ticket_id: "tkt_par_1",
        decision: ApprovalDecisionType.APPROVE,
        approver_id: "adm",
      }),
      { threadId: "th_par_1" },
    );
    expect(r2.status).toBe("completed");
    expect(r2.state["log"]).toContain("sibling_written");
    expect(r2.state["log"]).toContain("gate_approve");
    expect(r2.state["done"]).toBe(true);
  });

  it("FLOW-02: crash recovery preserves Send payloads and cached gotos", async () => {
    const schema = new StateSchema([
      new Topic("items", { accumulate: true }),
      new LastValue("stage", ""),
    ]);
    const g = new StateGraph(schema);
    let crashArmed = true;

    g.addNode("fan_out", () => {
      return new Command({
        update: { stage: "fanned" },
        goto: [
          new Send("worker", { item: "A" }, "send_A"),
          new Send("worker", { item: "B" }, "send_B"),
        ],
      });
    });
    g.addNode("worker", (_state, ctx: NodeContext) => {
      expect(ctx.send_payload).not.toBeNull();
      const item = String(ctx.send_payload!["item"]);
      if (item === "B" && crashArmed) {
        crashArmed = false;
        throw new Error("Simulated crash on branch B");
      }
      return new Command({ update: { items: [item] }, goto: "sink" });
    });
    g.addNode("sink", (state) => ({
      stage: `sink:${[...(state["items"] as string[])].sort().join(",")}`,
    }));
    g.addEdge(START, "fan_out");
    g.addEdge("sink", END);

    const env = DeterministicEnv.deterministic({ namespace: "flow02" });
    const rt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    try {
      const compiled = g.compile({ runtime: rt, env });
      await expect(compiled.ainvoke({}, { threadId: "th_send_1" })).rejects.toThrow(
        /Simulated crash/,
      );

      const recovered = await compiled.ainvoke({}, { threadId: "th_send_1" });
      expect(recovered.status).toBe("completed");
      expect([...(recovered.state["items"] as string[])].sort()).toEqual(["A", "B"]);
      expect(recovered.state["stage"]).toBe("sink:A,B");
    } finally {
      rt.close();
    }
  });

  it("FLOW-03: subgraph interrupt propagates to parent and resumes cleanly", async () => {
    const childSchema = new StateSchema([
      new LastValue("val", ""),
      new LastValue("child_done", false),
    ]);
    const cg = new StateGraph(childSchema);
    cg.addNode("child_gate", (state, ctx: NodeContext) => {
      if (ctx.resume_command === null) {
        throw new InterruptSignal({
          ticketId: "tkt_sub_1",
          actionDigest: "sub_dig",
          payload: { v: state["val"] },
        });
      }
      return {
        child_done: true,
        val: `${String(state["val"])}:${ctx.resume_command.decision}`,
      };
    });
    cg.addEdge(START, "child_gate");
    cg.addEdge("child_gate", END);
    const env = DeterministicEnv.deterministic({ namespace: "flow03" });
    const childCompiled = cg.compile({ env });

    const parentSchema = new StateSchema([
      new LastValue("input_val", ""),
      new LastValue("output_val", ""),
    ]);
    const pg = new StateGraph(parentSchema);
    pg.addSubgraph("nested", childCompiled, {
      inputMapper: (s) => ({ val: s["input_val"] }),
      outputMapper: (_p, c) => ({ output_val: c["val"] }),
    });
    pg.addEdge(START, "nested");
    pg.addEdge("nested", END);
    const parentCompiled = pg.compile({ env });

    const r1 = await parentCompiled.ainvoke(
      { input_val: "hello" },
      { threadId: "th_sub_parent" },
    );
    expect(r1.status).toBe("interrupted");
    expect(r1.pending_interrupt?.["ticket_id"]).toBe("tkt_sub_1");

    const r2 = await parentCompiled.aresume(
      createResumeCommand({
        ticket_id: "tkt_sub_1",
        decision: ApprovalDecisionType.APPROVE,
        approver_id: "adm",
      }),
      { threadId: "th_sub_parent" },
    );
    expect(r2.status).toBe("completed");
    expect(r2.state["output_val"]).toBe("hello:approve");
  });

  it("FLOW-05/06/A-05: atomic double-texting REJECT, fence lease expiry & concurrent outbox lock", async () => {
    const schema = new StateSchema([new LastValue("val", "")]);
    const g = new StateGraph(schema);
    const started = makeDeferredEvent();
    const release = makeDeferredEvent();
    g.addNode("slow", async (state) => {
      started.set();
      await release.wait();
      return { val: `ok:${String(state["val"])}` };
    });
    g.addEdge(START, "slow");
    g.addEdge("slow", END);
    const compiled = g.compile({ env: DeterministicEnv.deterministic({ namespace: "flow05" }) });

    const t1 = compiled.ainvoke(
      { val: "1" },
      { threadId: "th_race", doubleTexting: DoubleTextingStrategy.REJECT },
    );
    await started.wait();
    await expect(
      compiled.ainvoke(
        { val: "2" },
        { threadId: "th_race", doubleTexting: DoubleTextingStrategy.REJECT },
      ),
    ).rejects.toThrow(WorkflowBlockedError);
    release.set();
    const res1 = await t1;
    expect(res1.state["val"]).toBe("ok:1");

    const clock = new FrozenClock();
    const fence = new GenerationFence({ clock, leaseTtlSeconds: 10.0 });
    const gen = fence.acquire({ threadId: "th_lease", ownerId: "w1" });
    fence.assertValid({ threadId: "th_lease", ownerId: "w1", generation: gen });
    clock.advance(15.0);
    expect(() =>
      fence.assertValid({ threadId: "th_lease", ownerId: "w1", generation: gen }),
    ).toThrow(/Expired generation lease/);

    const outbox = new IdempotencyOutbox({ clock });
    let count = 0;
    const slowSideEffect = async () => {
      count += 1;
      await new Promise((r) => setTimeout(r, 50));
      return { order_id: "ord_1" };
    };
    const [rA, rB] = await Promise.all([
      outbox.executeOnce({ idempotencyKey: "k1", actionDigest: "d1", fn: slowSideEffect }),
      outbox.executeOnce({ idempotencyKey: "k1", actionDigest: "d1", fn: slowSideEffect }),
    ]);
    expect(count).toBe(1);
    expect(new Set([rA[1], rB[1]])).toEqual(new Set([false, true]));
  });

  it("W1-03: REST /v1/runs drives real StateGraph and HITL /resume", async () => {
    const app = createApp();
    const headers = { authorization: "Bearer dev-sales-token" };
    try {
      const r1 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { query: "summarize status" },
      });
      expect(r1.statusCode).toBe(200);
      const d1 = r1.json();
      expect(d1["status"]).toBe("completed");
      expect(d1["checkpoint_id"]).not.toBeNull();
      expect(d1["executed_nodes"]).toContain("intake");
      expect(d1["executed_nodes"]).toContain("execute:local");

      const r2 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { query: "请发起审批更新配置" },
      });
      expect(r2.statusCode).toBe(200);
      const d2 = r2.json();
      expect(d2["status"]).toBe("interrupted");
      const ticketId = String(d2["pending_interrupt"]["ticket_id"]);

      const r3 = await app.inject({
        method: "POST",
        url: `/v1/runs/${String(d2["run_id"])}/resume`,
        headers,
        payload: { ticket_id: ticketId, decision: "approved", reason: "LGTM" },
      });
      expect(r3.statusCode).toBe(200);
      const d3 = r3.json();
      expect(d3["status"]).toBe("completed");
      expect(d3["executed_nodes"]).toContain("approval_gate:approve");
    } finally {
      await app.close();
    }
  });
});
