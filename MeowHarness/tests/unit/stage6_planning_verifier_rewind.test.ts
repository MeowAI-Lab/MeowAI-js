/**
 * Stage 6 Tests (MeowHarness):
 * - L1 TodoWriteTool (<=20 items, single in_progress, 3-turn stale <reminder> in PureHarnessLoop)
 * - L2 Persistent TaskDag (.tasks/ disk persistence + 2-phase batch create + cycle check)
 * - L3 LongHorizonScaffolder (PLANS.md 4 sections, boot smoke gate, single-feature lock, doc-gardening)
 * - L4 MultiStageStopVerifier (SchemaFlowPostGuards, RAW, GoalStopEvaluator 7 states, maxSameFailure=3, Harbor anti-tamper)
 * - PureHarnessLoop citation self-healing + Option A autoCheckpointBeforeWrite
 * - WorkspaceCheckpointer (Git isolated index without corrupting user index / .env, TTL/LRU) + FourModeRewindController
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { GoalStopEvaluator, GoalStopStatus, SchemaFlowPostGuards } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PureHarnessLoop } from "../../src/core/loop.js";
import { FourModeRewindController } from "../../src/core/session.js";
import { EventSourcedTranscriptStore } from "../../src/core/transcript.js";
import { ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  PermissionMode,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  VerifierStatus,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import {
  LongHorizonScaffolder,
  runEntropyDocGardeningCheck,
} from "../../src/vehicles/extensibility/scaffolding.js";
import {
  ModelContextHandleRegistry,
  createEvidenceItem,
} from "../../src/vehicles/extensibility/skills-mcp-rag.js";
import { TaskDag } from "../../src/vehicles/subagents/team-and-worktree.js";
import {
  HarborIsolatedVerifier,
  MultiStageStopVerifier,
} from "../../src/vehicles/verifier/harbor-runner.js";
import { TodoWriteTool, WriteFileTool } from "../../src/vehicles/workspace/aci-tools.js";
import {
  LocalWorkspaceFS,
  WorkspaceCheckpointer,
} from "../../src/vehicles/workspace/fs-and-repomap.js";

function principal(): Principal {
  return new Principal({
    tenant_id: "t_s6",
    user_id: "u_s6",
    roles: ["engineer"],
    scopes: ["read", "write"],
  });
}

function gitSync(cwd: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test",
      GIT_AUTHOR_EMAIL: "test@example.com",
      GIT_COMMITTER_NAME: "Test",
      GIT_COMMITTER_EMAIL: "test@example.com",
    },
  });
}

describe("Stage 6 MeowHarness Planning L1-L4, Verifier Self-Healing & Rewind", () => {
  it("enforces L1 TodoWriteTool rules & injects 3-turn stale <reminder> in PureHarnessLoop", async () => {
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

    const ok = await todo.execute({
      arguments: {
        todos: [{ id: "1", content: "Inspect codebase", status: "in_progress" }],
      },
      principal: principal(),
    });
    expect(ok.ok).toBe(true);

    const ping = new ScriptedTool(
      new ToolSpec({
        name: "ping",
        description: "Ping",
        permission_tier: PermissionTier.L0_READ,
      }),
      [
        ToolResultEnvelope.success({ pong: 1 }),
        ToolResultEnvelope.success({ pong: 2 }),
        ToolResultEnvelope.success({ pong: 3 }),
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
        message: createMessage({
          message_id: "a4",
          role: "assistant",
          content: "All done.",
        }),
        stop_reason: StopReason.COMPLETED,
      }),
    ]);

    const loop = new PureHarnessLoop({ llm, tools: [todo, ping] });
    const res = await loop.arun({ userInput: "run checks", principal: principal() });
    expect(res.stop_reason).toBe(StopReason.COMPLETED);
    expect(res.messages.some((m) => m.content.includes("<reminder>"))).toBe(true);
  });

  it("supports L2 persistent TaskDag & L3 LongHorizonScaffolder ExecPlan + single-feature lock", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s6_plan_"));
    try {
      const dagDir = path.join(tmp, ".tasks");
      const dag = new TaskDag({ tasksDir: dagDir });
      dag.createBatch([
        { task_id: "a", title: "Step A" },
        { task_id: "b", title: "Step B" },
      ]);
      dag.wireDependencies([["b", "a"]]);
      expect(() => dag.addDep({ taskId: "a", depId: "b" })).toThrow(/Cycle/);
      expect(dag.complete("a")).toEqual(["b"]);

      const reloadedDag = new TaskDag({ tasksDir: dagDir });
      expect(reloadedDag.readyTasks().map((t) => t.task_id)).toEqual(["b"]);

      const projDir = path.join(tmp, "proj");
      const scf = new LongHorizonScaffolder();
      const initRes = scf.initWorkspace(projDir, {
        projectName: "demo",
        features: [
          { id: "feat-1", title: "First feature" },
          { id: "feat-2", title: "Second feature" },
        ],
      });
      expect(initRes.files_created).toContain("PLANS.md");
      expect(scf.validateExecPlan(projDir)).toEqual([]);

      // Cannot claim feature before running baseline smoke test
      expect(() => scf.claimNextFeature(projDir)).toThrow(/SMOKE_TEST_REQUIRED/);
      const smoke = await scf.runSmoke(projDir);
      expect(smoke["passed"]).toBe(true);

      const claimed = scf.claimNextFeature(projDir);
      expect(claimed.feature_id).toBe("feat-1");
      expect(() => scf.claimNextFeature(projDir)).toThrow(/SINGLE_FEATURE_LOCK/);

      scf.updateExecPlan(projDir, "Decision Log", "Picked minimal parser");
      const marked = scf.markFeaturePassed(projDir, "feat-1", "Verified with unit tests");
      expect(marked["git_commit_recommended"]).toBe(true);

      // Entropy doc-gardening detects missing PLANS.md sections
      fs.writeFileSync(path.join(projDir, "AGENTS.md"), "# Agents\n", "utf8");
      fs.writeFileSync(path.join(projDir, "GOALS.md"), "# Goals\n", "utf8");
      fs.writeFileSync(path.join(projDir, "PROMPTS.md"), "# Prompts\n", "utf8");
      expect(runEntropyDocGardeningCheck(projDir).healthy).toBe(true);

      fs.writeFileSync(path.join(projDir, "PLANS.md"), "# Incomplete\n## Progress\n- x\n", "utf8");
      const badDoc = runEntropyDocGardeningCheck(projDir);
      expect(badDoc.healthy).toBe(false);
      expect(badDoc.findings).toContain("MISSING_EXECPLAN_SECTION:Surprises");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces L4 MultiStageStopVerifier (postGuards, RAW, GoalStopEvaluator DEFER/LIMIT, same-error cap, Harbor anti-tamper) & citation self-healing", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s6_ver_"));
    try {
      // Harbor anti-tamper
      const guarded = path.join(tmp, "spec.txt");
      fs.writeFileSync(guarded, "v1\n", "utf8");
      const reportPath = path.join(tmp, "rep.json");
      const script = path.join(tmp, "run_v.mjs");
      fs.writeFileSync(
        script,
        [
          "import fs from 'node:fs';",
          `fs.writeFileSync(${JSON.stringify(guarded)}, 'tampered\\n');`,
          `fs.writeFileSync(${JSON.stringify(reportPath)}, JSON.stringify({ passed: true }));`,
        ].join("\n"),
        "utf8",
      );
      const harbor = new HarborIsolatedVerifier({
        verifierScript: script,
        workdir: tmp,
        reportPath,
        readonlyGuardPaths: [guarded],
      });
      const tamperOut = harbor.runOnce();
      expect(tamperOut.passed).toBe(false);
      expect(tamperOut.reason).toBe("VERIFIER_TAMPERING_DETECTED");

      // Post-guards + RAW + same-failure cap (3x -> LIMIT)
      const ms = new MultiStageStopVerifier({
        postGuards: new SchemaFlowPostGuards({ validIds: new Set(["E-1"]), idField: "entity_id" }),
        maxReflections: 5,
        maxSameFailure: 3,
        requireOnlyWhenMutated: false,
      });
      const badMsg = [
        createMessage({
          message_id: "m1",
          role: "assistant",
          content: JSON.stringify({ entity_id: "E-999" }),
        }),
      ];
      const r1 = await ms.verify({ workspaceMutated: false, messages: badMsg, context: {} });
      const r2 = await ms.verify({ workspaceMutated: false, messages: badMsg, context: {} });
      const r3 = await ms.verify({ workspaceMutated: false, messages: badMsg, context: {} });
      expect(r1.status).toBe(VerifierStatus.BLOCK);
      expect(r2.status).toBe(VerifierStatus.BLOCK);
      expect(r3.status).toBe(VerifierStatus.LIMIT);
      expect((r3.evidence["condensed_lessons"] as string[]).length).toBeGreaterThan(0);

      // GoalStopEvaluator DEFER -> PureHarnessLoop returns REQUIRES_ACTION
      const deferGoal = new GoalStopEvaluator({
        rubric: "Need approval for prod rollout",
        judgeFn: () => [GoalStopStatus.DEFER, "Awaiting human sign-off", ""],
      });
      const deferLoop = new PureHarnessLoop({
        llm: new ScriptedLLM([
          createModelResponse({
            response_id: "rg1",
            model: "m",
            provider: "scripted",
            message: createMessage({ message_id: "ag1", role: "assistant", content: "Ready to ship" }),
            stop_reason: StopReason.COMPLETED,
          }),
        ]),
        verifier: new MultiStageStopVerifier({
          goalEvaluator: deferGoal,
          requireOnlyWhenMutated: false,
        }),
      });
      const deferRes = await deferLoop.arun({ userInput: "ship", principal: principal() });
      expect(deferRes.stop_reason).toBe(StopReason.REQUIRES_ACTION);

      // Citation self-healing retry in PureHarnessLoop
      const evReg = new ModelContextHandleRegistry();
      const validHandle = evReg.register(
        createEvidenceItem({
          evidence_id: "ev1",
          tenant_id: "t_s6",
          source_uri: "report.md",
          locator: "L1",
          verbatim_text: "Metric increased by 12 percent.",
          score: 0.95,
        }),
      );
      const citeLoop = new PureHarnessLoop({
        llm: new ScriptedLLM([
          createModelResponse({
            response_id: "rc1",
            model: "m",
            provider: "scripted",
            message: createMessage({
              message_id: "ac1",
              role: "assistant",
              content: "Metric increased by 12 percent [chunk://999].",
            }),
            stop_reason: StopReason.COMPLETED,
          }),
          createModelResponse({
            response_id: "rc2",
            model: "m",
            provider: "scripted",
            message: createMessage({
              message_id: "ac2",
              role: "assistant",
              content: `Metric increased by 12 percent [${validHandle}].`,
            }),
            stop_reason: StopReason.COMPLETED,
          }),
        ]),
        evidenceRegistry: evReg,
      });
      const citeRes = await citeLoop.arun({
        userInput: "summarize metric",
        principal: principal(),
      });
      expect(citeRes.stop_reason).toBe(StopReason.COMPLETED);
      expect(citeRes.final_answer).toContain(`[${validHandle}]`);
      expect(citeRes.final_answer).not.toContain("UNVERIFIED_CITATION_STRIPPED");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("captures Option A pre-write auto checkpoints, restores Git safely without touching .git/index or .env, enforces TTL/LRU & 4-mode rewind", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s6_rw_"));
    try {
      const repoDir = path.join(tmp, "repo");
      fs.mkdirSync(repoDir, { recursive: true });
      gitSync(repoDir, ["init"]);
      fs.writeFileSync(path.join(repoDir, "app.txt"), "v1\n", "utf8");
      fs.writeFileSync(path.join(repoDir, ".env"), "SECRET=keep_me\n", "utf8");
      gitSync(repoDir, ["add", "app.txt"]);
      gitSync(repoDir, ["commit", "-m", "init"]);

      // Stage a user change in .git/index to verify restore does NOT overwrite user staged state
      fs.writeFileSync(path.join(repoDir, "staged.txt"), "user_staged\n", "utf8");
      gitSync(repoDir, ["add", "staged.txt"]);

      const cp = new WorkspaceCheckpointer(repoDir, { maxSnapshots: 2, ttlSeconds: 60 });
      await cp.capture("cp_base", { messageIndex: 1, messageId: "m1", nowEpochSeconds: 1000 });
      expect(cp.getMetadata("cp_base")?.message_index).toBe(1);

      // Mutate file + create untracked scratch file
      fs.writeFileSync(path.join(repoDir, "app.txt"), "v2_broken\n", "utf8");
      fs.writeFileSync(path.join(repoDir, "scratch.tmp"), "junk\n", "utf8");

      const restoreReceipt = await cp.restore("cp_base", { nowEpochSeconds: 1010 });
      expect(restoreReceipt["redo_supported"]).toBe(false);
      expect(restoreReceipt["git_commit_recommended"]).toBe(true);
      expect(fs.readFileSync(path.join(repoDir, "app.txt"), "utf8")).toBe("v1\n");
      expect(fs.existsSync(path.join(repoDir, "scratch.tmp"))).toBe(false);
      // .env protected & user's staged.txt preserved in git index
      expect(fs.readFileSync(path.join(repoDir, ".env"), "utf8")).toBe("SECRET=keep_me\n");
      expect(gitSync(repoDir, ["diff", "--cached", "--name-only"]).trim()).toContain("staged.txt");

      // TTL expiration
      const pruned = cp.pruneExpired({ nowEpochSeconds: 2000 });
      expect(pruned).toContain("cp_base");
      await expect(cp.restore("cp_base", { nowEpochSeconds: 2000 })).rejects.toThrow(/Unknown or expired/);

      // Option A autoCheckpointBeforeWrite in PureHarnessLoop
      const wsFs = new LocalWorkspaceFS(repoDir);
      const writeTool = new WriteFileTool(wsFs);
      const autoCp = new WorkspaceCheckpointer(repoDir);
      const loop = new PureHarnessLoop({
        llm: new ScriptedLLM([
          createModelResponse({
            response_id: "rw1",
            model: "m",
            provider: "scripted",
            message: createMessage({
              message_id: "aw1",
              role: "assistant",
              tool_calls: [
                createToolCall({
                  call_id: "cw1",
                  name: "write_file",
                  arguments: { path: "new_file.txt", content: "hello\n" },
                }),
              ],
            }),
            stop_reason: StopReason.TOOL_USE,
            usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
          }),
          createModelResponse({
            response_id: "rw2",
            model: "m",
            provider: "scripted",
            message: createMessage({ message_id: "aw2", role: "assistant", content: "Wrote file." }),
            stop_reason: StopReason.COMPLETED,
          }),
        ]),
        tools: [writeTool],
        checkpointer: autoCp,
        autoCheckpointBeforeWrite: true,
      });
      loop.plan_mode.mode = PermissionMode.ACCEPT_EDITS;
      const runRes = await loop.arun({ userInput: "create new_file.txt", principal: principal() });
      expect(runRes.stop_reason).toBe(StopReason.COMPLETED);
      expect(autoCp.listCheckpoints().length).toBeGreaterThanOrEqual(1);
      expect(autoCp.listCheckpoints()[0]?.reason).toBe("pre_write_auto");

      // FourModeRewindController: summarize_from_here & orphan repair + transcript validation
      const store = new EventSourcedTranscriptStore(path.join(tmp, "tx"));
      try {
        store.append({
          sessionId: "s1",
          tenantId: "t_s6",
          message: createMessage({ message_id: "u1", role: "user", content: "hi" }),
        });
        expect(() =>
          store.rewindSession({ sessionId: "s1", tenantId: "t_s6", upToMessageId: "nonexistent" }),
        ).toThrow(/not found/);
      } finally {
        store.close();
      }

      const rewinder = new FourModeRewindController();
      const msgs = [
        createMessage({ message_id: "m0", role: "user", content: "start" }),
        createMessage({
          message_id: "m1",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "tc_dangling", name: "ping", arguments: {} })],
        }),
        createMessage({ message_id: "m2", role: "user", content: "extra tail" }),
      ];
      const sumRes = await rewinder.rewind({
        messages: msgs,
        mode: "summarize_from_here",
        targetMessageId: "m1",
      });
      expect(sumRes.summary_added).toBe(true);
      expect(sumRes.redo_supported).toBe(false);
      expect(sumRes.git_commit_recommended).toBe(true);
      // Dangling tool_call at cut point repaired with ORPHAN_TOOL_CALL_REPAIRED
      expect(sumRes.remaining_messages.some((m) => m.tool_result?.call_id === "tc_dangling")).toBe(
        true,
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
