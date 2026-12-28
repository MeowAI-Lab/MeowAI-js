/**
 * Cross-engine DurableExecutionBackend conformance suite (SQLite / DBOS-PG / Temporal).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  ApprovalDecisionType,
  DBOSPostgresRuntime,
  DeltaChannel,
  DeterministicEnv,
  type DurableExecutionBackend,
  END,
  LastValue,
  type NodeContext,
  SQLiteCheckpointer,
  START,
  StateGraph,
  StateSchema,
  TemporalDurableRuntime,
  WorkflowBlockedError,
  createCheckpointRecord,
  createPendingWriteRecord,
  createResumeCommand,
} from "../../src/index.js";

const BACKEND_KINDS = ["sqlite_memory", "sqlite_file", "dbos_postgres", "temporal"] as const;

function makeBackend(kind: (typeof BACKEND_KINDS)[number]): {
  backend: DurableExecutionBackend;
  cleanup: () => void;
} {
  const env = DeterministicEnv.deterministic({ namespace: "contract" });
  if (kind === "sqlite_memory") {
    const backend = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    return { backend, cleanup: () => backend.close() };
  }
  if (kind === "sqlite_file") {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-contract-"));
    const backend = new SQLiteCheckpointer(path.join(tmpDir, "checkpoints.sqlite3"), {
      clock: env.clock,
    });
    return {
      backend,
      cleanup: () => {
        backend.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      },
    };
  }
  if (kind === "dbos_postgres") {
    return { backend: new DBOSPostgresRuntime({ clock: env.clock }), cleanup: () => undefined };
  }
  return { backend: new TemporalDurableRuntime({ clock: env.clock }), cleanup: () => undefined };
}

describe.each(BACKEND_KINDS)("DurableExecutionBackend contract (%s)", (kind) => {
  it("supports checkpoint CRUD, pending writes, delta logs, and patches", async () => {
    const { backend, cleanup } = makeBackend(kind);
    try {
      const env = DeterministicEnv.deterministic({ namespace: "c1" });
      const cp1 = createCheckpointRecord({
        thread_id: "t1",
        checkpoint_id: "cp_01",
        parent_checkpoint_id: null,
        step: 0,
        state: { count: 1 },
        next_nodes: ["step_b"],
        topology_hash: "topo_abc",
        generation: 1,
        created_at_utc: env.clock.nowUtc(),
      });
      const cp2 = createCheckpointRecord({
        thread_id: "t1",
        checkpoint_id: "cp_02",
        parent_checkpoint_id: "cp_01",
        step: 1,
        state: { count: 2 },
        next_nodes: [],
        topology_hash: "topo_abc",
        generation: 1,
        created_at_utc: env.clock.nowUtc(),
      });
      await backend.saveCheckpointRecord(cp1);
      await backend.saveCheckpointRecord(cp2);

      const latest = await backend.loadLatestRecord({ threadId: "t1" });
      expect(latest?.checkpoint_id).toBe("cp_02");
      const history = await backend.listHistory({ threadId: "t1" });
      expect(history.map((c) => c.checkpoint_id)).toEqual(["cp_01", "cp_02"]);

      await backend.putWrites(
        createPendingWriteRecord({
          thread_id: "t1",
          checkpoint_id: "cp_01",
          task_id: "task_a",
          node_name: "branch_a",
          writes: { out: "ok" },
          created_at_utc: env.clock.nowUtc(),
        }),
      );
      const writes = await backend.loadWrites({ threadId: "t1", checkpointId: "cp_01" });
      expect(writes).toHaveLength(1);
      expect(writes[0]!.writes).toEqual({ out: "ok" });

      await backend.appendDelta({
        threadId: "t1",
        channelName: "events",
        step: 1,
        deltaItems: ["e1"],
      });
      await backend.appendDelta({
        threadId: "t1",
        channelName: "events",
        step: 2,
        deltaItems: ["e2"],
      });
      const deltas = await backend.loadDeltas({
        threadId: "t1",
        channelName: "events",
        afterStep: 1,
      });
      expect(deltas).toEqual([[2, ["e2"]]]);

      expect(await backend.hasPatch({ threadId: "t1", changeId: "v2_tax" })).toBe(false);
      expect(await backend.recordPatch({ threadId: "t1", changeId: "v2_tax" })).toBe(true);
      expect(await backend.recordPatch({ threadId: "t1", changeId: "v2_tax" })).toBe(false);
      expect(await backend.hasPatch({ threadId: "t1", changeId: "v2_tax" })).toBe(true);
    } finally {
      cleanup();
    }
  });

  it("supports copyThread fork and blocked lineage guard", async () => {
    const { backend, cleanup } = makeBackend(kind);
    try {
      const env = DeterministicEnv.deterministic({ namespace: "c2" });
      for (let idx = 1; idx <= 3; idx += 1) {
        await backend.saveCheckpointRecord(
          createCheckpointRecord({
            thread_id: "src",
            checkpoint_id: `cp_${idx}`,
            parent_checkpoint_id: idx > 1 ? `cp_${idx - 1}` : null,
            step: idx,
            state: { step_val: idx },
            topology_hash: "topo_1",
            created_at_utc: env.clock.nowUtc(),
          }),
        );
      }

      const forkedTip = await backend.copyThread({
        sourceThreadId: "src",
        targetThreadId: "fork_at_2",
        upToCheckpointId: "cp_2",
      });
      const forkHistory = await backend.listHistory({ threadId: "fork_at_2" });
      expect(forkHistory).toHaveLength(2);
      expect(forkHistory[forkHistory.length - 1]!.checkpoint_id).toBe(forkedTip);
      expect(forkHistory[forkHistory.length - 1]!.state).toEqual({ step_val: 2 });

      await backend.markLineageBlocked({
        threadId: "src",
        reason: "uncertain external charge",
      });
      const [blocked, reason] = await backend.isLineageBlocked({ threadId: "src" });
      expect(blocked).toBe(true);
      expect(reason).toContain("uncertain");
      await expect(
        backend.copyThread({ sourceThreadId: "src", targetThreadId: "should_fail" }),
      ).rejects.toThrow(WorkflowBlockedError);
    } finally {
      cleanup();
    }
  });

  it("maintains StateGraph interrupt/resume parity across all backends", async () => {
    const { backend, cleanup } = makeBackend(kind);
    try {
      const env = DeterministicEnv.deterministic({ namespace: "c3" });
      const schema = new StateSchema([
        new LastValue("price", 210),
        new LastValue("approved", false),
        new DeltaChannel("log", { snapshotFrequency: 2 }),
      ]);

      const prepare = (state: Record<string, unknown>, _ctx: NodeContext) => ({
        log: [`prepared:${String(state["price"])}`],
      });

      const approvalGate = (state: Record<string, unknown>, ctx: NodeContext) => {
        const cmd = ctx.interrupt({ price: state["price"] });
        if (cmd.decision === ApprovalDecisionType.EDIT && cmd.edited_arguments) {
          const newPrice = Number(cmd.edited_arguments["price"]);
          return { price: newPrice, approved: true, log: [`edited:${newPrice}`] };
        }
        return {
          approved: cmd.decision === ApprovalDecisionType.APPROVE,
          log: ["approved"],
        };
      };

      const commit = (state: Record<string, unknown>, _ctx: NodeContext) => ({
        log: [`committed:${String(state["price"])}:${String(state["approved"])}`],
      });

      const graph = new StateGraph(schema);
      graph.addNode("prepare", prepare);
      graph.addNode("approval_gate", approvalGate);
      graph.addNode("commit", commit);
      graph.addEdge(START, "prepare");
      graph.addEdge("prepare", "approval_gate");
      graph.addEdge("approval_gate", "commit");
      graph.addEdge("commit", END);
      const compiled = graph.compile({ runtime: backend, env });

      const paused = await compiled.ainvoke({ price: 210 }, { threadId: "workflow_t1" });
      expect(paused.status).toBe("interrupted");
      expect(paused.pending_interrupt).not.toBeNull();
      const ticketId = String(paused.pending_interrupt!["ticket_id"]);

      const resumed = await compiled.aresume(
        createResumeCommand({
          ticket_id: ticketId,
          decision: ApprovalDecisionType.EDIT,
          approver_id: "sales_director",
          edited_arguments: { price: 225 },
        }),
        { threadId: "workflow_t1" },
      );
      expect(resumed.status).toBe("completed");
      expect(resumed.state["price"]).toBe(225);
      expect(resumed.state["approved"]).toBe(true);
      expect(resumed.state["log"]).toEqual([
        "prepared:210",
        "edited:225",
        "committed:225:true",
      ]);
    } finally {
      cleanup();
    }
  });

  it("maintains join-edge, deferred queue & patched() parity across all backends", async () => {
    const { backend, cleanup } = makeBackend(kind);
    try {
      const env = DeterministicEnv.deterministic({ namespace: "c4" });
      const schema = new StateSchema([
        new LastValue("branch", ""),
        new LastValue("joined", false),
      ]);
      const g = new StateGraph(schema);
      g.addNode("left", async (_s, ctx) => {
        const flag = await ctx.patched("contract_v2");
        return { branch: `v2=${String(flag)}` };
      });
      g.addNode("right", (_s, ctx) => {
        const cmd = ctx.interrupt({ gate: "right" });
        return { branch: `right:${cmd.decision}` };
      });
      g.addNode("join_node", () => ({ joined: true }), { defer: true });
      g.addEdge(START, "left").addEdge(START, "right");
      g.addEdge(["left", "right"], "join_node");
      g.addEdge("join_node", END);
      const compiled = g.compile({ runtime: backend, env });

      const paused = await compiled.ainvoke({}, { threadId: "contract_join_1" });
      expect(paused.status).toBe("interrupted");
      expect(paused.state["joined"]).toBe(false);

      const resumed = await compiled.aresume(
        createResumeCommand({
          ticket_id: String(paused.pending_interrupt!["ticket_id"]),
          decision: ApprovalDecisionType.APPROVE,
        }),
        { threadId: "contract_join_1" },
      );
      expect(resumed.status).toBe("completed");
      expect(resumed.state["joined"]).toBe(true);
      expect(
        await backend.hasPatch({ threadId: "contract_join_1", changeId: "contract_v2" }),
      ).toBe(true);
    } finally {
      cleanup();
    }
  });
});
