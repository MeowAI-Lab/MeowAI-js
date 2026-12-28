/**
 * Stage 6 Tests (MeowFlow):
 * - L1 TodoWriteTool (<=20 items, single in_progress, <todo_recap> & 3-turn stale <reminder> in BoundedAgentLoop)
 * - L2 Persistent TaskDag (.tasks/ disk persistence + 2-phase batch create + cycle check + reload)
 * - L4 StructuredVerifierCapability + BoundedAgentLoop (GoalStopEvaluator 7 states, block_cap=8 decoupled from stop_hook_block_cap=3, same-failure cap=3, <reflection_lessons> draft pruning)
 * - Option A Pre-Write Auto Checkpoint in BoundedAgentLoop + WorkspaceCheckpointer TTL/LRU + FourModeRewindController
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { GoalStopEvaluator, GoalStopStatus } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import { ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  PermissionTier,
  Principal,
  StopReason,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { CapabilityBus } from "../../src/harness/bus.js";
import { StructuredVerifierCapability } from "../../src/harness/capabilities/verifier-gate.js";
import { RunContext, createResolvedRunOptions } from "../../src/harness/context.js";
import { TaskDag } from "../../src/harness/extensions/multi-agent-slot.js";
import { BoundedAgentLoop } from "../../src/harness/loop.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import { TodoWriteTool, WriteFileTool } from "../../src/workspace/aci-tools.js";
import {
  FourModeRewindController,
  LocalWorkspaceFilesystem,
  WorkspaceCheckpointer,
} from "../../src/workspace/fs-local.js";

function principal(): Principal {
  return new Principal({
    tenant_id: "t_s6",
    user_id: "u_s6",
    roles: ["engineer"],
    scopes: ["read", "write"],
  });
}

describe("Stage 6 MeowFlow Planning L1-L4, Verifier Goal/Anti-Inflation & Rewind", () => {
  it("enforces L1 TodoWriteTool & injects <todo_recap> and 3-turn stale <reminder> in BoundedAgentLoop", async () => {
    const todo = new TodoWriteTool();
    const bad = await todo.execute({
      arguments: {
        todos: [
          { id: "1", content: "A", status: "in_progress" },
          { id: "2", content: "B", status: "in_progress" },
        ],
      },
      principal: principal(),
    });
    expect(bad.ok).toBe(false);
    expect(bad.error_code).toBe("TODO_SINGLE_IN_PROGRESS_VIOLATION");

    await todo.execute({
      arguments: { todos: [{ id: "1", content: "Run diagnostics", status: "in_progress" }] },
      principal: principal(),
    });

    const ping = new ScriptedTool(
      new ToolSpec({
        name: "ping",
        description: "Ping",
        permission_tier: PermissionTier.L0_READ,
      }),
      [
        ToolResultEnvelope.success({ ok: 1 }),
        ToolResultEnvelope.success({ ok: 2 }),
        ToolResultEnvelope.success({ ok: 3 }),
      ],
    );
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        model: "m",
        provider: "scripted",
        message: createMessage({
          message_id: "a1",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "c1", name: "ping", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
      createModelResponse({
        response_id: "r2",
        model: "m",
        provider: "scripted",
        message: createMessage({
          message_id: "a2",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "c2", name: "ping", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
      createModelResponse({
        response_id: "r3",
        model: "m",
        provider: "scripted",
        message: createMessage({
          message_id: "a3",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "c3", name: "ping", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
      }),
      createModelResponse({
        response_id: "r4",
        model: "m",
        provider: "scripted",
        message: createMessage({ message_id: "a4", role: "assistant", content: "Completed." }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);

    const loop = new BoundedAgentLoop({ llm, tools: [todo, ping] });
    const ctx = new RunContext({
      runId: "run_todo",
      threadId: "th_todo",
      principal: principal(),
      deps: null,
      options: createResolvedRunOptions({ max_steps: 6 }),
    });
    const out = await loop.arun({ userInput: "diagnose", ctx });
    expect(out.stop_reason).toBe(StopReason.COMPLETED);
    expect(
      llm.recorded_calls[0]?.messages.some((m) => m.content.includes("<todo_recap>")),
    ).toBe(true);
    expect(out.messages.some((m) => m.content.includes("<reminder>"))).toBe(true);
    expect(out.events.some((e) => e.event_type === "todo_stale_reminder_injected")).toBe(true);
  });

  it("supports L2 persistent TaskDag (.tasks/) with 2-phase batch create, cycle detection & reload", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s6_dag_"));
    try {
      const tasksDir = path.join(tmp, ".tasks");
      const dag = new TaskDag({ tasksDir });
      dag.createBatch([
        { task_id: "n1", title: "Step 1" },
        { task_id: "n2", title: "Step 2" },
        { task_id: "n3", title: "Step 3" },
      ]);
      dag.wireDependencies([
        ["n2", "n1"],
        ["n3", "n2"],
      ]);
      expect(() => dag.addDependency({ taskId: "n1", blockedById: "n3" })).toThrow(
        /creates a cycle/,
      );
      expect(dag.claimNextReady({ owner: "agent-a" })?.task_id).toBe("n1");
      expect(dag.completeTask("n1")).toEqual(["n2"]);

      const reloaded = new TaskDag({ tasksDir });
      expect(reloaded.readyTasks().map((t) => t.task_id)).toEqual(["n2"]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports L4 GoalStopEvaluator (7 states, decoupled block_cap=8, same-error cap=3 & <reflection_lessons> pruning)", async () => {
    // 1. Goal BLOCK -> rework with draft pruning & <reflection_lessons> -> ACHIEVED
    let judgeTurn = 0;
    const goalEval = new GoalStopEvaluator({
      rubric: "Provide verified count",
      judgeFn: () => {
        judgeTurn += 1;
        if (judgeTurn === 1) {
          return [GoalStopStatus.BLOCK, "Missing verification count", "Include exact count"];
        }
        return [GoalStopStatus.ACHIEVED, "Verified count present", ""];
      },
    });
    const bus = new CapabilityBus([new StructuredVerifierCapability({ goalEvaluator: goalEval })]);
    const loop = new BoundedAgentLoop({
      llm: new ScriptedLLM([
        createModelResponse({
          response_id: "g1",
          model: "m",
          provider: "scripted",
          message: createMessage({ message_id: "mg1", role: "assistant", content: "Draft 1" }),
          stop_reason: StopReason.COMPLETED,
        }),
        createModelResponse({
          response_id: "g2",
          model: "m",
          provider: "scripted",
          message: createMessage({
            message_id: "mg2",
            role: "assistant",
            content: "Verified count: 42",
          }),
          stop_reason: StopReason.COMPLETED,
        }),
      ]),
      bus,
    });
    const ctx = new RunContext({
      runId: "run_goal_ok",
      threadId: "th_goal",
      principal: principal(),
      deps: null,
      options: createResolvedRunOptions({ max_steps: 5 }),
    });
    const out = await loop.arun({ userInput: "count", ctx });
    expect(out.stop_reason).toBe(StopReason.COMPLETED);
    expect(out.metadata["goal_status"]).toBe("achieved");
    // Superseded unverified draft "Draft 1" pruned
    expect(out.messages.some((m) => m.content === "Draft 1")).toBe(false);
    expect(out.messages.some((m) => m.content.includes("<reflection_lessons>"))).toBe(true);

    // 2. Goal DEFER -> StopReason.REQUIRES_ACTION
    const deferBus = new CapabilityBus([
      new StructuredVerifierCapability({
        goalEvaluator: new GoalStopEvaluator({
          rubric: "Needs signoff",
          judgeFn: () => [GoalStopStatus.DEFER, "Pending human review", ""],
        }),
      }),
    ]);
    const deferLoop = new BoundedAgentLoop({
      llm: new ScriptedLLM([
        createModelResponse({
          response_id: "gd1",
          model: "m",
          provider: "scripted",
          message: createMessage({ message_id: "mgd1", role: "assistant", content: "Ready" }),
          stop_reason: StopReason.COMPLETED,
        }),
      ]),
      bus: deferBus,
    });
    const deferOut = await deferLoop.arun({
      userInput: "deploy",
      ctx: new RunContext({
        runId: "run_defer",
        threadId: "th_defer",
        principal: principal(),
        deps: null,
      }),
    });
    expect(deferOut.stop_reason).toBe(StopReason.REQUIRES_ACTION);
    expect(deferOut.metadata["goal_status"]).toBe("defer");

    // 3. Option A decoupling: goal block_cap=8 runs past stop_hook_block_cap=3 when violations differ, then hits LIMIT at 8
    let stepN = 0;
    const cap8Goal = new GoalStopEvaluator({
      rubric: "Distinct criteria",
      blockCap: 8,
      judgeFn: () => {
        stepN += 1;
        return [GoalStopStatus.BLOCK, `Distinct unmet criterion #${stepN}`, "Fix it"];
      },
    });
    const cap8Bus = new CapabilityBus([
      new StructuredVerifierCapability({ goalEvaluator: cap8Goal, maxSameFailure: 3 }),
    ]);
    const cap8Resps = Array.from({ length: 10 }, (_, idx) =>
      createModelResponse({
        response_id: `c8_${idx}`,
        model: "m",
        provider: "scripted",
        message: createMessage({ message_id: `mc8_${idx}`, role: "assistant", content: `Try ${idx}` }),
        stop_reason: StopReason.COMPLETED,
      }),
    );
    const cap8Loop = new BoundedAgentLoop({ llm: new ScriptedLLM(cap8Resps), bus: cap8Bus });
    const cap8Out = await cap8Loop.arun({
      userInput: "run goal",
      ctx: new RunContext({
        runId: "run_cap8",
        threadId: "th_cap8",
        principal: principal(),
        deps: null,
        options: createResolvedRunOptions({ max_steps: 12, stop_hook_block_cap: 3 }),
      }),
    });
    expect(cap8Out.stop_reason).toBe(StopReason.LOOP_DETECTED);
    expect(cap8Out.metadata["goal_status"]).toBe("limit");
    expect(cap8Out.steps_used).toBe(8);

    // 4. Same-error cap (maxSameFailure=3) halts repeated identical schema failure
    const schemaBus = new CapabilityBus([
      new StructuredVerifierCapability({
        responseFormat: z.object({ total: z.number() }),
        maxReworkAttempts: 5,
        maxSameFailure: 3,
      }),
    ]);
    const badSchemaResps = Array.from({ length: 5 }, (_, idx) =>
      createModelResponse({
        response_id: `sc_${idx}`,
        model: "m",
        provider: "scripted",
        message: createMessage({ message_id: `msc_${idx}`, role: "assistant", content: "{}" }),
        stop_reason: StopReason.COMPLETED,
      }),
    );
    const schemaLoop = new BoundedAgentLoop({
      llm: new ScriptedLLM(badSchemaResps),
      bus: schemaBus,
    });
    const schemaOut = await schemaLoop.arun({
      userInput: "return total",
      ctx: new RunContext({
        runId: "run_sc",
        threadId: "th_sc",
        principal: principal(),
        deps: null,
        options: createResolvedRunOptions({ max_steps: 8 }),
      }),
    });
    expect(schemaOut.stop_reason).toBe(StopReason.LOOP_DETECTED);
    expect(schemaOut.steps_used).toBe(3);
  });

  it("captures Option A pre-write auto checkpoints in BoundedAgentLoop, enforces TTL/LRU & supports FourModeRewindController", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s6_rw_"));
    try {
      const wsFs = new LocalWorkspaceFilesystem(tmp);
      const cp = new WorkspaceCheckpointer(tmp, { maxSnapshots: 4, ttlSeconds: 120 });
      const writeTool = new WriteFileTool(wsFs);

      const loop = new BoundedAgentLoop({
        llm: new ScriptedLLM([
          createModelResponse({
            response_id: "w1",
            model: "m",
            provider: "scripted",
            message: createMessage({
              message_id: "mw1",
              role: "assistant",
              tool_calls: [
                createToolCall({
                  call_id: "cw1",
                  name: "write_file",
                  arguments: { path: "note.txt", content: "created\n" },
                }),
              ],
            }),
            stop_reason: StopReason.TOOL_USE,
          }),
          createModelResponse({
            response_id: "w2",
            model: "m",
            provider: "scripted",
            message: createMessage({ message_id: "mw2", role: "assistant", content: "Saved." }),
            stop_reason: StopReason.COMPLETED,
          }),
        ]),
        tools: [writeTool],
        checkpointer: cp,
        autoCheckpointBeforeWrite: true,
      });

      const ctx = new RunContext({
        runId: "run_auto_cp",
        threadId: "th_cp",
        principal: principal(),
        deps: null,
      });
      const out = await loop.arun({ userInput: "write note.txt", ctx });
      expect(out.stop_reason).toBe(StopReason.COMPLETED);
      expect(fs.existsSync(path.join(tmp, "note.txt"))).toBe(true);
      expect(out.events.some((e) => e.event_type === "workspace_checkpoint_captured")).toBe(true);
      const savedCp = cp.listCheckpoints()[0]!;
      expect(savedCp.reason).toBe("pre_write_auto");
      expect(savedCp.message_id).toBe("mw1");

      // Rewind `both` restores workspace (removes note.txt) & truncates conversation with orphan repair
      const ctrl = new FourModeRewindController({ checkpointer: cp });
      const rewoundBoth = await ctrl.rewind({
        mode: "both",
        messages: out.messages,
        upToMessageId: "mw1",
        checkpointId: savedCp.checkpoint_id,
      });
      expect(rewoundBoth.code_restored).toBe(true);
      expect(rewoundBoth.conversation_rewound).toBe(true);
      expect(rewoundBoth.receipt["redo_supported"]).toBe(false);
      expect(rewoundBoth.receipt["git_commit_recommended"]).toBe(true);
      expect(fs.existsSync(path.join(tmp, "note.txt"))).toBe(false);
      expect(rewoundBoth.messages.some((m) => m.tool_result?.call_id === "cw1")).toBe(true);

      // Rewind `summarize_from_here` injects summary
      const rewoundSum = await ctrl.rewind({
        mode: "summarize_from_here",
        messages: out.messages,
        upToMessageIndex: 1,
      });
      expect(rewoundSum.summary_injected).toBe(true);
      expect(rewoundSum.messages.some((m) => m.content.includes("<rewind_summary"))).toBe(true);

      // TTL expiration removes stale snapshots
      const expired = cp.pruneExpired({ nowEpochSeconds: savedCp.created_at_epoch + 999 });
      expect(expired).toContain(savedCp.checkpoint_id);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
