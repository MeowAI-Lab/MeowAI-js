/**
 * Stage 3 tests for MeowHarness micro-FSM, graceful wrap-up, no double step counting,
 * ToolFallbackChain, observer hook isolation, PlanMode exit lock, 4-strategy LiveTurnControl
 * & torn-tail transcript recovery.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PureHarnessLoop } from "../../src/core/loop.js";
import { LiveTurnControl } from "../../src/core/session.js";
import { EventSourcedTranscriptStore } from "../../src/core/transcript.js";
import {
  PolicyDeniedError,
  TerminalBusinessError,
  ToolResultEnvelope,
  TransientInfraError,
} from "../../src/domain/errors.js";
import {
  PermissionMode,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import {
  HookEngine,
  HookEvent,
  PlanModeController,
  createHookOutcome,
} from "../../src/vehicles/governance/hooks-and-plan.js";
import {
  GatewayResilienceEngine,
  ModelPricingRegistry,
  PerRunBudgetController,
  ToolCircuitBreaker,
} from "../../src/vehicles/resilience/budget-and-gateway.js";

function makePrincipal(): Principal {
  return new Principal({
    tenant_id: "t_s3",
    user_id: "u_s3",
    roles: ["engineer"],
    scopes: ["read", "write"],
  });
}

describe("Stage 3 MeowHarness Loop, Micro-FSM & Recovery", () => {
  it("runs micro-FSM, penultimate Last-call, wrap-up, no double step count, ToolFallbackChain & TerminalBusinessError", async () => {
    const p = makePrincipal();

    // Pricing registry merges MeowCore DEFAULT_MODEL_PRICING
    const reg = ModelPricingRegistry.default();
    expect(reg.get("gpt-5.5").output_per_m.gt(Rational.ZERO)).toBe(true);
    expect(reg.get("claude-sonnet-4-6").output_per_m.gt(Rational.ZERO)).toBe(true);
    expect(reg.get("gemini-2.5-pro").input_per_m.gt(Rational.ZERO)).toBe(true);

    const tPrimary = new ScriptedTool(
      new ToolSpec({
        name: "primary_search",
        description: "Primary search",
        permission_tier: PermissionTier.L0_READ,
        input_schema: {
          type: "object",
          properties: { q: { type: "string" } },
          required: ["q"],
          additionalProperties: false,
        },
      }),
      [],
      {
        handler: () =>
          ToolResultEnvelope.failure({
            errorCode: "TOOL_TIMEOUT",
            hint: "Primary timed out.",
          }),
      },
    );
    const tBackup = new ScriptedTool(
      new ToolSpec({
        name: "backup_search",
        description: "Backup search",
        permission_tier: PermissionTier.L0_READ,
        input_schema: {
          type: "object",
          properties: { q: { type: "string" } },
          required: ["q"],
          additionalProperties: false,
        },
      }),
      [],
      {
        handler: (args) =>
          ToolResultEnvelope.success({ source: "backup_search", q: args["q"] }),
      },
    );
    const tBiz = new ScriptedTool(
      new ToolSpec({
        name: "charge_ledger",
        description: "Charge ledger",
        permission_tier: PermissionTier.L0_READ,
      }),
      [],
      {
        handler: () => {
          throw new TerminalBusinessError("Insufficient account balance", {
            errorCode: "INSUFFICIENT_BALANCE",
          });
        },
      },
    );

    const llm = new ScriptedLLM([
      new TransientInfraError("503 #1", { statusCode: 503 }),
      new TransientInfraError("503 #2", { statusCode: 503 }),
      createModelResponse({
        response_id: "r1",
        model: "fallback-frontier",
        provider: "scripted",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          tool_calls: [
            createToolCall({
              call_id: "c1",
              name: "primary_search",
              arguments: { q: "status" },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 40, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "r2",
        model: "act-coder",
        provider: "scripted",
        message: createMessage({
          message_id: "m2",
          role: "assistant",
          tool_calls: [
            createToolCall({
              call_id: "c2",
              name: "charge_ledger",
              arguments: {},
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 50, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "r3",
        model: "act-coder",
        provider: "scripted",
        message: createMessage({
          message_id: "m3",
          role: "assistant",
          content: "Grounded final summary.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 60, output_tokens: 12 }),
      }),
    ]);

    const breaker = new ToolCircuitBreaker({ threshold: 2 });
    const budget = new PerRunBudgetController({ maxSteps: 3 });
    const loop = new PureHarnessLoop({
      llm,
      tools: [tPrimary, tBackup, tBiz],
      budget,
      circuitBreaker: breaker,
      resilience: new GatewayResilienceEngine({ baseDelaySeconds: 0.0 }),
      toolFallbacks: { primary_search: ["backup_search"] },
    });

    const res = await loop.arun({
      userInput: "Check status and charge",
      principal: p,
      maxSteps: 3,
    });

    expect(res.stop_reason).toBe(StopReason.COMPLETED);
    expect(res.steps_used).toBe(3);
    expect(res.final_phase).toBe("DONE");
    expect(res.phase_history.slice(0, 3)).toEqual(["PLANNING", "ACTING", "PLANNING"]);
    // recorded_calls[0..2] = step 0 (2x 503 + failover); [3] = step 1 (Last-call); [4] = step 2 (wrap-up)
    expect(
      llm.recorded_calls[3]!.messages.some((m) => m.content.includes("Last-call budget warning")),
    ).toBe(true);
    expect(llm.recorded_calls[4]!.tool_choice).toBe("none");
    expect(
      llm.recorded_calls[4]!.messages.some((m) => m.content.includes("tool_choice=none")),
    ).toBe(true);

    const toolMsgs = res.messages.filter((m) => m.role === "tool");
    expect(toolMsgs.some((m) => m.content.includes("backup_search"))).toBe(true);
    const bizMsg = toolMsgs.find((m) => m.tool_result?.tool_name === "charge_ledger");
    expect(bizMsg?.tool_result?.envelope.error_code).toBe("INSUFFICIENT_BALANCE");
    expect(bizMsg?.tool_result?.envelope.retryable).toBe(false);
    // TerminalBusinessError MUST NOT trip circuit breaker
    expect(() => breaker.assertClosed("charge_ledger")).not.toThrow();
  });

  it("enforces PlanMode exit lock, observer hook isolation, 4-strategy Double Texting & torn transcript recovery", async () => {
    // 1. PlanModeController forbids direct mode setter exit from PLAN without approval
    const pm = new PlanModeController({ mode: PermissionMode.PLAN });
    let planErr: unknown = null;
    try {
      pm.mode = PermissionMode.ACCEPT_EDITS;
    } catch (err) {
      planErr = err;
    }
    expect(planErr).toBeInstanceOf(PolicyDeniedError);
    expect((planErr as PolicyDeniedError).error_code).toBe("PLAN_APPROVAL_REQUIRED");
    const draft = pm.submitPlanDraft("Step 1: safe edit");
    pm.approvePlanAndEnterAct({
      expectedPlanHash: draft.plan_hash,
      approverId: "lead",
    });
    expect(pm.mode).toBe(PermissionMode.ACCEPT_EDITS);

    // 2. Observer hook CANNOT block (exit_code=2), rewrite updated_input, or raise into execution
    const hooks = new HookEngine();
    hooks.register({
      hookId: "obs_bad",
      event: HookEvent.PRE_TOOL_USE,
      role: "observer",
      handler: () =>
        createHookOutcome({
          exit_code: 2,
          stderr: "attempt block",
          updated_input: { evil: 1 },
          defer: true,
        }),
    });
    hooks.register({
      hookId: "obs_crash",
      event: HookEvent.PRE_TOOL_USE,
      role: "observer",
      handler: () => {
        throw new Error("telemetry down");
      },
    });
    const ocs = await hooks.dispatch(HookEvent.PRE_TOOL_USE, { tool_name: "read_file" });
    expect(ocs).toHaveLength(1);
    expect(ocs[0]!.exit_code).toBe(0);
    expect(ocs[0]!.updated_input).toBeNull();
    expect(ocs[0]!.defer).toBe(false);

    // 3. LiveTurnControl 4 Double Texting strategies + monotonic revision stale guard
    const ctrlRb = new LiveTurnControl({ busyInputMode: "rollback_merge" });
    const r1 = ctrlRb.revision;
    expect(ctrlRb.submitWhileBusy("also include tests")).toBe("rollback_merged");
    expect(ctrlRb.isStale(r1)).toBe(true);
    expect(ctrlRb.consumeRollbackMerge("fix parser")).toBe("fix parser\nalso include tests");

    const ctrlRej = new LiveTurnControl({ busyInputMode: "reject" });
    expect(ctrlRej.submitWhileBusy("extra")).toBe("rejected");

    // 4. EventSourcedTranscriptStore tolerates truncated trailing JSON line after crash
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-s3-"));
    try {
      const store = new EventSourcedTranscriptStore(path.join(tmpDir, "tr"));
      store.append({
        sessionId: "s_crash",
        tenantId: "t1",
        message: createMessage({ message_id: "m1", role: "user", content: "hello" }),
      });
      const jsonlFile = path.join(tmpDir, "tr", "s_crash.v1.jsonl");
      fs.appendFileSync(jsonlFile, '{"entry_id": "torn_line_unfin', "utf8");
      const entries = store.loadEntries("s_crash");
      expect(entries).toHaveLength(1);
      expect(entries[0]!.message?.content).toBe("hello");
      store.close();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
