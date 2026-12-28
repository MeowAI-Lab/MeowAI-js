/**
 * Stage 6 Foundation Tests (MeowCore):
 * - L1 TodoChecklistManager (<=20 items, single in_progress, 3-turn stale <reminder>)
 * - L2 PersistentTaskDag (.tasks/ persistence, 2-phase batch create + cycle check)
 * - L3 ExecPlanDocument (PLANS.md 4 dynamic sections) & LongHorizonFeatureLedger (smoke + single-feature lock)
 * - L4 GoalStopEvaluator (7 states, tool-free verification, 128-bit nonce, block_cap=8)
 * - ReflectionLessonLedger (same-failure cap + concise lessons)
 * - runIsolatedScriptVerifier (zero-secret env + SHA-256 readonlyGuardPaths anti-tampering)
 * - buildRewindBoundaryNotice (honest /rewind vs git commit contract)
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  EXEC_PLAN_REQUIRED_SECTIONS,
  ExecPlanDocument,
  GoalStopEvaluator,
  GoalStopStatus,
  LongHorizonFeatureLedger,
  PersistentTaskDag,
  ReflectionLessonLedger,
  TodoChecklistManager,
  TodoValidationError,
  buildNonceGoalPrompt,
  buildRewindBoundaryNotice,
  runIsolatedScriptVerifier,
} from "../src/index.js";

describe("Stage 6 MeowCore planning kit, isolated verifier anti-tamper & rewind contract", () => {
  it("enforces L1 TodoChecklistManager <=20 items, single in_progress & 3-turn stale reminder", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mc_s6_todo_"));
    try {
      const persistPath = path.join(tmp, "todos.json");
      const mgr = new TodoChecklistManager({ persistPath });

      // >20 items rejected
      const tooMany = Array.from({ length: 21 }, (_, i) => ({
        id: `t${i}`,
        content: `Step ${i}`,
        status: "pending",
      }));
      expect(() => mgr.replaceAll(tooMany)).toThrow(TodoValidationError);

      // >1 in_progress rejected
      try {
        mgr.replaceAll([
          { id: "a", content: "One", status: "in_progress" },
          { id: "b", content: "Two", status: "in_progress" },
        ]);
        expect.unreachable("Expected TODO_SINGLE_IN_PROGRESS_VIOLATION");
      } catch (err) {
        expect(err).toBeInstanceOf(TodoValidationError);
        expect((err as TodoValidationError).error_code).toBe("TODO_SINGLE_IN_PROGRESS_VIOLATION");
      }

      // Valid replacement persists and renders recap
      const items = mgr.replaceAll([
        { id: "a", content: "Inspect module", status: "completed" },
        { id: "b", content: "Patch logic", status: "in_progress" },
        { id: "c", content: "Run tests", status: "pending" },
      ]);
      expect(items).toHaveLength(3);
      expect(mgr.renderRecap()).toContain("<todo_recap>");

      // Reload from disk preserves items
      const reloaded = new TodoChecklistManager({ persistPath });
      expect(reloaded.items).toHaveLength(3);

      // 3 consecutive non-todo tool turns trigger <reminder> then reset counter
      expect(mgr.recordToolTurn({ updatedTodo: false })).toBe(1);
      expect(mgr.consumeStaleReminder()).toBeNull();
      expect(mgr.recordToolTurn({ updatedTodo: false })).toBe(2);
      expect(mgr.consumeStaleReminder()).toBeNull();
      expect(mgr.recordToolTurn({ updatedTodo: false })).toBe(3);
      const rem = mgr.consumeStaleReminder();
      expect(rem).toContain("<reminder>");
      expect(rem).toContain("3 consecutive tool turns");
      expect(mgr.consumeStaleReminder()).toBeNull();
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("supports L2 PersistentTaskDag .tasks/ persistence, 2-phase batch create, cycle detection & reload", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mc_s6_dag_"));
    try {
      const tasksDir = path.join(tmp, ".tasks");
      const dag = new PersistentTaskDag({ tasksDir });
      dag.createBatch([
        { task_id: "t1", title: "Parse schema" },
        { task_id: "t2", title: "Generate code" },
        { task_id: "t3", title: "Run verification" },
      ]);
      dag.wireDependencies([
        ["t2", "t1"],
        ["t3", "t2"],
      ]);

      // Self-dependency & transitive cycles rejected
      expect(() => dag.addDependency({ taskId: "t1", depId: "t1" })).toThrow(/creates a cycle/);
      expect(() => dag.addDependency({ taskId: "t1", depId: "t3" })).toThrow(/creates a cycle/);

      expect(dag.readyTasks().map((t) => t.task_id)).toEqual(["t1"]);
      const claimed = dag.claimNextReady({ owner: "worker-1" });
      expect(claimed?.task_id).toBe("t1");
      expect(claimed?.status).toBe("in_progress");

      const unblocked = dag.complete("t1");
      expect(unblocked).toEqual(["t2"]);

      // Disk persistence across fresh instance
      expect(fs.existsSync(path.join(tasksDir, "dag.json"))).toBe(true);
      const dag2 = new PersistentTaskDag({ tasksDir });
      expect(dag2.get("t1").status).toBe("completed");
      expect(dag2.readyTasks().map((t) => t.task_id)).toEqual(["t2"]);

      dag2.fail("t2", { reason: "timeout" });
      expect(dag2.get("t2").failure_reason).toBe("timeout");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("enforces L3 ExecPlanDocument 4 sections & LongHorizonFeatureLedger smoke + single-feature lock", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mc_s6_exec_"));
    try {
      const plansPath = path.join(tmp, "PLANS.md");
      const doc = new ExecPlanDocument(plansPath);
      doc.initialize({ title: "Demo Plan", goal: "Ship clean features" });
      expect(EXEC_PLAN_REQUIRED_SECTIONS).toEqual([
        "Progress",
        "Surprises",
        "Decision Log",
        "Outcomes",
      ]);
      expect(doc.validateSections()).toEqual([]);

      doc.appendEntry("Surprises", "Found edge case in parser", {
        timestampIso: "2026-01-01T00:00:00Z",
      });
      expect(doc.readSection("Surprises")).toContain("Found edge case in parser");

      // Missing section detected
      fs.writeFileSync(plansPath, "# Broken Plan\n\n## Progress\n- ok\n", "utf8");
      const missing = doc.validateSections();
      expect(missing).toContain("MISSING_EXECPLAN_SECTION:Surprises");
      expect(missing).toContain("MISSING_EXECPLAN_SECTION:Decision Log");
      expect(missing).toContain("MISSING_EXECPLAN_SECTION:Outcomes");

      // LongHorizonFeatureLedger enforces boot smoke test & single active feature
      const ledger = new LongHorizonFeatureLedger(path.join(tmp, "features.json"));
      ledger.writeFeatures([
        { feature_id: "f1", title: "Feature 1", status: "pending", passed: false, notes: "" },
        { feature_id: "f2", title: "Feature 2", status: "pending", passed: false, notes: "" },
      ]);
      expect(() => ledger.claimSingleFeature({ bootSmokePassed: false })).toThrow(
        /SMOKE_TEST_REQUIRED/,
      );
      const c1 = ledger.claimSingleFeature({ bootSmokePassed: true });
      expect(c1.feature_id).toBe("f1");
      expect(c1.status).toBe("in_progress");

      expect(() => ledger.claimSingleFeature({ bootSmokePassed: true })).toThrow(
        /SINGLE_FEATURE_LOCK/,
      );
      const done = ledger.completeFeature("f1", { note: "All unit tests pass", gitCommitted: false });
      expect(done["passed"]).toBe(true);
      expect(done["git_commit_recommended"]).toBe(true);
      expect(done["remaining_pending"]).toBe(1);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("drives L4 GoalStopEvaluator across all 7 states, zero tools, 128-bit nonce & block_cap=8", async () => {
    const [nonce, prompt] = buildNonceGoalPrompt({
      rubric: "Check tests pass",
      transcript: "Agent ran tests",
    });
    expect(nonce).toHaveLength(32);
    expect(prompt).toContain(`<goal_rubric-${nonce}>`);
    expect(prompt).toContain(`<agent_transcript-${nonce}>`);

    let observedToolsLen = -1;
    let calls = 0;
    const evaluator = new GoalStopEvaluator({
      rubric: "All acceptance checks verified.",
      judgeFn: (_p, tools) => {
        observedToolsLen = tools.length;
        calls += 1;
        return [GoalStopStatus.BLOCK, `Criterion #${calls} missing`, "Provide evidence"];
      },
    });
    expect(evaluator.block_cap).toBe(8);

    // 7 consecutive BLOCKs, 8th transitions to LIMIT + handoff_to_human=true (never fake success)
    for (let i = 1; i <= 7; i += 1) {
      const dec = await evaluator.evaluate({ transcript: `Attempt ${i}` });
      expect(dec.status).toBe(GoalStopStatus.BLOCK);
      expect(dec.passed).toBe(false);
      expect(dec.handoff_to_human).toBe(false);
      expect(dec.tool_free_verified).toBe(true);
      expect(observedToolsLen).toBe(0);
    }
    const capped = await evaluator.evaluate({ transcript: "Attempt 8" });
    expect(capped.status).toBe(GoalStopStatus.LIMIT);
    expect(capped.passed).toBe(false);
    expect(capped.handoff_to_human).toBe(true);

    // Explicit checks for ALLOW, ACHIEVED, DEFER, FAILED, ERROR (exception)
    for (const [st, expPassed, expHandoff] of [
      [GoalStopStatus.ALLOW, true, false],
      [GoalStopStatus.ACHIEVED, true, false],
      [GoalStopStatus.DEFER, false, true],
      [GoalStopStatus.FAILED, false, true],
    ] as const) {
      const ev = new GoalStopEvaluator({
        rubric: "r",
        judgeFn: () => [st, `status=${st}`, ""],
      });
      const res = await ev.evaluate({ transcript: "t" });
      expect(res.status).toBe(st);
      expect(res.passed).toBe(expPassed);
      expect(res.handoff_to_human).toBe(expHandoff);
    }

    const failingEv = new GoalStopEvaluator({
      rubric: "r",
      judgeFn: () => {
        throw new Error("judge backend timeout");
      },
    });
    const errRes = await failingEv.evaluate({ transcript: "t" });
    expect(errRes.status).toBe(GoalStopStatus.ERROR);
    expect(errRes.passed).toBe(false);
    expect(errRes.handoff_to_human).toBe(true);
  });

  it("caps repeated failures in ReflectionLessonLedger, blocks secret leak & test tampering in runIsolatedScriptVerifier & builds honest rewind notice", () => {
    const ledger = new ReflectionLessonLedger({ maxSameFailure: 3, maxLessons: 2 });
    const r1 = ledger.recordFailure({ stage: "lint", violation: "Missing semicolon", fix: "Add ;" });
    const r2 = ledger.recordFailure({ stage: "lint", violation: "Missing semicolon", fix: "Add ;" });
    const r3 = ledger.recordFailure({ stage: "lint", violation: "Missing semicolon", fix: "Add ;" });
    expect(r1.cap_reached).toBe(false);
    expect(r2.cap_reached).toBe(false);
    expect(r3.cap_reached).toBe(true);
    expect(r3.same_failure_streak).toBe(3);
    expect(ledger.renderLessonsBlock()).toContain("<reflection_lessons>");

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mc_s6_ver_"));
    const prevSecret = process.env["MEOW_HOST_TEST_SECRET"];
    process.env["MEOW_HOST_TEST_SECRET"] = "super-secret-value";
    try {
      const lockedTest = path.join(tmp, "locked_spec.txt");
      fs.writeFileSync(lockedTest, "original_assertions_v1\n", "utf8");
      const reportPath = path.join(tmp, "report.json");

      // Script that checks secret is NOT inherited and does NOT tamper
      const cleanScript = path.join(tmp, "verify_clean.mjs");
      fs.writeFileSync(
        cleanScript,
        [
          "import fs from 'node:fs';",
          "const leaked = Boolean(process.env.MEOW_HOST_TEST_SECRET);",
          `fs.writeFileSync(${JSON.stringify(reportPath)}, JSON.stringify({ passed: !leaked, leaked }));`,
        ].join("\n"),
        "utf8",
      );
      const cleanOut = runIsolatedScriptVerifier(cleanScript, {
        workdir: tmp,
        reportPath,
        readonlyGuardPaths: [lockedTest],
      });
      expect(cleanOut.passed).toBe(true);
      expect(cleanOut.report?.["leaked"]).toBe(false);

      // Script that tampers with a readonly guarded test file -> fail-closed VERIFIER_TAMPERING_DETECTED
      const tamperScript = path.join(tmp, "verify_tamper.mjs");
      fs.writeFileSync(
        tamperScript,
        [
          "import fs from 'node:fs';",
          `fs.writeFileSync(${JSON.stringify(lockedTest)}, 'hacked_to_pass\\n');`,
          `fs.writeFileSync(${JSON.stringify(reportPath)}, JSON.stringify({ passed: true }));`,
        ].join("\n"),
        "utf8",
      );
      const tamperOut = runIsolatedScriptVerifier(tamperScript, {
        workdir: tmp,
        reportPath,
        readonlyGuardPaths: [lockedTest],
      });
      expect(tamperOut.passed).toBe(false);
      expect(tamperOut.reason).toBe("VERIFIER_TAMPERING_DETECTED");
    } finally {
      if (prevSecret === undefined) {
        delete process.env["MEOW_HOST_TEST_SECRET"];
      } else {
        process.env["MEOW_HOST_TEST_SECRET"] = prevSecret;
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }

    const notice = buildRewindBoundaryNotice({ checkpointId: "cp1", mode: "both" });
    expect(notice["redo_supported"]).toBe(false);
    expect(notice["git_commit_recommended"]).toBe(true);
    expect(notice["untracked_side_effects"]).toEqual([
      "bash_external_commands",
      "database_mutations",
      "external_api_calls",
    ]);
  });
});
