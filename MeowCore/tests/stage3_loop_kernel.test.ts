/**
 * Stage 3 tests for @meowai/core 5-state micro-FSM, error triage, tool fallback chain & Skip-and-Report batch.
 */

import { describe, expect, it } from "vitest";

import {
  AgentTurnStateMachine,
  ErrorTriageKind,
  InvalidTurnTransitionError,
  ToolFallbackChain,
  TurnPhase,
  classifyErrorTriage,
  repairToolCallPairingMessages,
  runBatchSkipAndReport,
  validateToolCallPairing,
} from "../src/index.js";

describe("Stage 3 @meowai/core loop kernel primitives", () => {
  it("enforces 5-state micro-FSM transitions, approval guard, plan lock & monotonic revision stale check", () => {
    const fsm = new AgentTurnStateMachine({ planModeLocked: true });
    expect(fsm.phase).toBe(TurnPhase.PLANNING);
    expect(fsm.revision).toBe(1);

    expect(() =>
      fsm.transition(TurnPhase.ACTING, { reason: "write_attempt", isWriteAction: true }),
    ).toThrow(InvalidTurnTransitionError);

    fsm.transition(TurnPhase.ACTING, { reason: "read_lookup", isWriteAction: false });
    fsm.transition(TurnPhase.WAITING_APPROVAL, { reason: "l2_gate" });

    expect(() =>
      fsm.transition(TurnPhase.ACTING, { reason: "bypass", approvalGranted: false }),
    ).toThrow(/approvalGranted=true/);

    fsm.setPlanModeLocked(false);
    fsm.transition(TurnPhase.ACTING, {
      reason: "approved_write",
      approvalGranted: true,
      isWriteAction: true,
    });
    fsm.transition(TurnPhase.DONE, { reason: "completed" });
    expect(fsm.is_terminal).toBe(true);
    expect(fsm.phase_history).toEqual(["PLANNING", "ACTING", "WAITING_APPROVAL", "ACTING", "DONE"]);

    expect(() => fsm.transition(TurnPhase.PLANNING, { reason: "resurrect" })).toThrow(
      InvalidTurnTransitionError,
    );

    const r1 = fsm.revision;
    const r2 = fsm.bumpRevision();
    expect(r2).toBe(r1 + 1);
    expect(fsm.isStale(r1)).toBe(true);
    expect(fsm.isStale(r2)).toBe(false);
  });

  it("classifies 3-way (+ terminal business) error triage and repairs orphan tool_calls", () => {
    expect(classifyErrorTriage({ statusCode: 429 })).toBe(ErrorTriageKind.TRANSIENT_INFRA);
    expect(classifyErrorTriage({ statusCode: 503 })).toBe(ErrorTriageKind.TRANSIENT_INFRA);
    expect(classifyErrorTriage({ errorCode: "CIRCUIT_OPEN" })).toBe(
      ErrorTriageKind.TRANSIENT_INFRA,
    );
    expect(classifyErrorTriage({ errorCode: "INSUFFICIENT_BALANCE" })).toBe(
      ErrorTriageKind.TERMINAL_BUSINESS_NO_RETRY,
    );
    expect(classifyErrorTriage({ errorCode: "OUT_OF_STOCK" })).toBe(
      ErrorTriageKind.TERMINAL_BUSINESS_NO_RETRY,
    );
    expect(classifyErrorTriage({ errorCode: "CUSTOM_ERR", retryable: false })).toBe(
      ErrorTriageKind.TERMINAL_BUSINESS_NO_RETRY,
    );
    expect(classifyErrorTriage({ statusCode: 401 })).toBe(ErrorTriageKind.FATAL_ABORT);
    expect(classifyErrorTriage({ errorCode: "BUDGET_EXCEEDED" })).toBe(ErrorTriageKind.FATAL_ABORT);
    expect(classifyErrorTriage({ errorCode: "INVALID_ARGUMENTS" })).toBe(
      ErrorTriageKind.TOOL_PARAM_RETRYABLE,
    );

    const broken: Array<Record<string, unknown>> = [
      { role: "user", content: "check" },
      { role: "assistant", content: "", tool_calls: [{ id: "c1", name: "read_file" }] },
    ];
    expect(validateToolCallPairing(broken as never).valid).toBe(false);
    const repaired = repairToolCallPairingMessages(broken);
    expect(validateToolCallPairing(repaired as never).valid).toBe(true);
  });

  it("routes ToolFallbackChain ONLY on transient/timeout/circuit faults (never terminal business)", async () => {
    const chain = new ToolFallbackChain({ search_primary: ["search_backup", "search_cache"] });
    const seen: string[] = [];
    const out = await chain.execute(
      "search_primary",
      async (name) => {
        seen.push(name);
        if (name === "search_primary") {
          return { ok: false, error_code: "TOOL_TIMEOUT", retryable: true };
        }
        return { ok: true, error_code: null, retryable: null, source: name };
      },
      {
        isResultOk: (r) => r.ok,
        getErrorCode: (r) => r.error_code,
      },
    );
    expect(out.used_fallback).toBe(true);
    expect(out.tool_name).toBe("search_backup");
    expect(seen).toEqual(["search_primary", "search_backup"]);

    const seenBiz: string[] = [];
    const outBiz = await chain.execute(
      "search_primary",
      async (name) => {
        seenBiz.push(name);
        return { ok: false, error_code: "INSUFFICIENT_BALANCE", retryable: false };
      },
      {
        isResultOk: (r) => r.ok,
        getErrorCode: (r) => r.error_code,
        getRetryable: (r) => r.retryable,
      },
    );
    expect(outBiz.used_fallback).toBe(false);
    expect(seenBiz).toEqual(["search_primary"]);
  });

  it("runs Skip-and-Report batch isolating poisoned items and stopping on fatal errors", async () => {
    let flakySeen = 0;
    const report = await runBatchSkipAndReport(
      [
        { id: "a", kind: "ok" },
        { id: "b", kind: "poison" },
        { id: "c", kind: "flaky" },
      ],
      async (item) => {
        if (item.kind === "flaky") {
          flakySeen += 1;
          if (flakySeen === 1) {
            const err = new Error("503") as Error & { error_code: string; status_code: number };
            err.error_code = "TRANSIENT_INFRA";
            err.status_code = 503;
            throw err;
          }
          return { id: item.id, recovered: true };
        }
        if (item.kind === "poison") {
          const err = new Error("out of stock") as Error & {
            error_code: string;
            retryable: boolean;
          };
          err.error_code = "OUT_OF_STOCK";
          err.retryable = false;
          throw err;
        }
        return { id: item.id, ok: true };
      },
      {
        itemIdFn: (_i, x) => x.id,
        maxTransientRetries: 1,
      },
    );
    expect(report.total).toBe(3);
    expect(report.succeeded).toBe(2);
    expect(report.skipped_failed).toBe(1);
    expect(report.aborted_on_fatal).toBe(false);
    expect(report.skipped_failures[0]?.item_id).toBe("b");
    expect(report.skipped_failures[0]?.triage).toBe(ErrorTriageKind.TERMINAL_BUSINESS_NO_RETRY);

    const fatalReport = await runBatchSkipAndReport(
      [0, 1, 2],
      async (item) => {
        if (item === 0) {
          const err = new Error("budget hit") as Error & { error_code: string };
          err.error_code = "BUDGET_EXCEEDED";
          throw err;
        }
        return item;
      },
      { maxConcurrency: 1, abortOnFatal: true },
    );
    expect(fatalReport.aborted_on_fatal).toBe(true);
    expect(fatalReport.fatal_error).toContain("BUDGET_EXCEEDED");
  });
});
