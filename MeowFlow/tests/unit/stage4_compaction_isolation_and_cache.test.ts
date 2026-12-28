/**
 * Stage 4 tests for MeowFlow ContextCompactionCapability per-run isolation,
 * anti-recursive summary, unseen/error fidelity, 'wx' archive, sharded cache key & memory guard.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { TerminalBusinessError, ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolResult,
} from "../../src/domain/models.js";
import { DeterministicEnv } from "../../src/domain/ports.js";
import { CapabilityBus } from "../../src/harness/bus.js";
import { ContextCompactionCapability } from "../../src/harness/capabilities/compaction.js";
import { RunContext, createResolvedRunOptions } from "../../src/harness/context.js";
import { DualTimelineMemoryStore } from "../../src/harness/extensions/memory-slot.js";
import { BoundedAgentLoop } from "../../src/harness/loop.js";
import { ScriptedLLM } from "../../src/testing/scripted.js";

function makeCtx(runId: string): RunContext<Record<string, unknown>> {
  return new RunContext({
    runId,
    threadId: `th_${runId}`,
    principal: new Principal({
      tenant_id: "t_s4",
      user_id: "u_s4",
      roles: ["engineer"],
      scopes: ["read", "write"],
    }),
    deps: {},
    options: createResolvedRunOptions({ max_steps: 4 }),
    env: DeterministicEnv.deterministic({ namespace: runId }),
  });
}

describe("Stage 4 MeowFlow ContextCompactionCapability Isolation & Cache Engine", () => {
  it("isolates per-run state on shared CapabilityBus, emits sharded cache key, prevents recursive summary & guards memory boundary", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf_s4_"));
    const archiveDir = path.join(tmpDir, ".transcripts");
    try {
      const comp = new ContextCompactionCapability({
        contextTokenWatermark: 500,
        snipTriggerMessages: 8,
        snipTargetMessages: 4,
        keepRecentResults: 1,
        transcriptsArchiveDir: archiveDir,
      });
      const bus = new CapabilityBus([comp]);

      // Run 1 reports massive full_context_tokens=9000 (far above 500 watermark)
      const llm1 = new ScriptedLLM([
        createModelResponse({
          response_id: "r1",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: "m1", role: "assistant", content: "Run 1 done" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 9000, output_tokens: 10 }),
        }),
      ]);
      const out1 = await new BoundedAgentLoop({ llm: llm1, bus }).arun({
        userInput: "long run",
        ctx: makeCtx("run_1"),
      });
      expect(out1.stop_reason).toBe(StopReason.COMPLETED);
      const opts1 = llm1.recorded_calls[0]!.metadata["provider_options"] as Record<string, unknown>;
      expect(String(opts1["prompt_cache_key"])).toMatch(/^pck_/);

      // Run 2 on the SAME CapabilityBus MUST NOT inherit Run 1's 9000 full_context_tokens!
      const llm2 = new ScriptedLLM([
        createModelResponse({
          response_id: "r2",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: "m2", role: "assistant", content: "Run 2 done" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 30, output_tokens: 5 }),
        }),
      ]);
      const out2 = await new BoundedAgentLoop({ llm: llm2, bus }).arun({
        userInput: "short fresh run",
        ctx: makeCtx("run_2"),
        priorMessages: [
          createMessage({ message_id: "p1", role: "user", content: "prev 1" }),
          createMessage({ message_id: "p2", role: "assistant", content: "prev 2" }),
          createMessage({ message_id: "p3", role: "user", content: "prev 3" }),
          createMessage({ message_id: "p4", role: "assistant", content: "prev 4" }),
        ],
      });
      expect(out2.stop_reason).toBe(StopReason.COMPLETED);
      expect(out2.events.some((ev) => ev.event_type === "context_history_compacted")).toBe(false);

      // Anti-recursive summary + exclusive 'wx' archiving
      const c = makeCtx("run_cmp");
      const mList = [
        createMessage({
          message_id: "sys",
          role: "system",
          content: "NEVER leak secrets",
          pinned: true,
        }),
        createMessage({
          message_id: "compact_summary_old",
          role: "developer",
          content:
            '<original_question>Initial Goal</original_question><compaction_summary read_only="true"></compaction_summary>',
        }),
        createMessage({ message_id: "u_new", role: "user", content: "Next step on ord_777" }),
      ];
      const compacted = comp.compactHistoryNonDestructive({ ctx: c, messages: mList });
      const summaryMsg = compacted.find((m) => m.message_id.startsWith("compact_summary_"))!;
      expect(summaryMsg.content).toContain("<original_question>Initial Goal</original_question>");
      expect(summaryMsg.content).toContain("NEVER leak secrets");
      expect(summaryMsg.content).toContain("ord_777");
      const archived = fs
        .readdirSync(archiveDir)
        .filter((f) => f.startsWith("transcript_run_cmp_") && f.endsWith(".jsonl"));
      expect(archived.length).toBe(1);

      // microCompactToolResults protects unseen results & preserves error envelopes
      const errEnv = ToolResultEnvelope.failure({
        errorCode: "OUT_OF_STOCK",
        hint: `sold out ${"z".repeat(240)}`,
        retryable: false,
      });
      const mErr = createMessage({
        message_id: "t_err",
        role: "tool",
        content: JSON.stringify(errEnv.toJSON()),
        tool_result: createToolResult({
          call_id: "call_err",
          tool_name: "inv",
          envelope: errEnv,
          is_error: true,
        }),
      });
      const okEnv = ToolResultEnvelope.success({ v: "a".repeat(260) });
      const mOk = createMessage({
        message_id: "t_ok",
        role: "tool",
        content: JSON.stringify(okEnv.toJSON()),
        tool_result: createToolResult({
          call_id: "call_ok",
          tool_name: "inv",
          envelope: okEnv,
          is_error: false,
        }),
      });
      const mUnseen = createMessage({
        message_id: "t_unseen",
        role: "tool",
        content: JSON.stringify(okEnv.toJSON()),
        tool_result: createToolResult({
          call_id: "call_new",
          tool_name: "inv",
          envelope: okEnv,
          is_error: false,
        }),
      });
      const folded = comp.microCompactToolResults([mErr, mOk, mUnseen], {
        seenToolCallIds: new Set(["call_err", "call_ok"]),
      });
      expect(folded[0]!.tool_result?.is_error).toBe(true);
      expect(folded[0]!.tool_result?.envelope.ok).toBe(false);
      expect(folded[0]!.tool_result?.envelope.retryable).toBe(false);
      expect(folded[2]!.content).toBe(mUnseen.content);

      // Memory boundary guard blocks compaction summary persistence
      const mem = new DualTimelineMemoryStore();
      try {
        let caught: unknown = null;
        try {
          mem.upsert({
            principal: c.principal,
            memoryId: "m1",
            content: '<persisted-output sha256="abc">',
          });
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(TerminalBusinessError);
        expect((caught as TerminalBusinessError).error_code).toBe(
          "MEMORY_EPHEMERAL_ARTIFACT_FORBIDDEN",
        );
      } finally {
        mem.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
