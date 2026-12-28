/**
 * Stage 4 tests for MeowHarness ContextBuilder wiring, unseen/error micro-compact,
 * snip 'wx' archive, Sawtooth Option A, VisualContextWindow, CJK RepoMap & Memory guard.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { ContextBuilder } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PureHarnessLoop } from "../../src/core/loop.js";
import { TerminalBusinessError, ToolResultEnvelope } from "../../src/domain/errors.js";
import {
  type Message,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
  createToolResult,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { VisualContextWindow } from "../../src/surfaces/browser-slot.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";
import { ContextCompactionEngine } from "../../src/vehicles/context/compaction.js";
import { DualTimelineMemoryStore } from "../../src/vehicles/extensibility/skills-mcp-rag.js";
import { TodoWriteTool } from "../../src/vehicles/workspace/aci-tools.js";

function principal(): Principal {
  return new Principal({
    tenant_id: "t_s4",
    user_id: "u_s4",
    roles: ["engineer"],
    scopes: ["read", "write"],
  });
}

describe("Stage 4 MeowHarness Context Engineering, Compaction & Cache Engine", () => {
  it("protects unseen tool results, preserves error envelopes, gates Sawtooth Option A, archives snip 'wx' & enforces 50KB byte spill", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh_s4_"));
    const archiveDir = path.join(tmpDir, ".transcripts");
    try {
      const eng = new ContextCompactionEngine({
        keepRecentResults: 1,
        contextTokenWatermark: 1000,
        sawtoothClearEvery: 2,
        sawtoothHighWatermarkRatio: 0.8,
        sawtoothLowWatermarkRatio: 0.4,
        snipTriggerMessages: 8,
        snipTargetMessages: 4,
        transcriptsArchiveDir: archiveDir,
      });

      const makeToolMsg = (cid: string, ok: boolean): Message => {
        const env = ok
          ? ToolResultEnvelope.success({ payload: "x".repeat(300) })
          : ToolResultEnvelope.failure({
              errorCode: "INSUFFICIENT_BALANCE",
              hint: `no funds ${"y".repeat(260)}`,
              retryable: false,
            });
        return createMessage({
          message_id: `tr_${cid}`,
          role: "tool",
          content: JSON.stringify(env.toJSON()),
          tool_result: createToolResult({
            call_id: cid,
            tool_name: "t1",
            envelope: env,
            is_error: !ok,
          }),
        });
      };

      const mErrSeen = makeToolMsg("c1", false);
      const mOkSeen = makeToolMsg("c2", true);
      const mUnseen1 = makeToolMsg("c3", true);
      const mUnseen2 = makeToolMsg("c4", true);

      // Only c1 and c2 were seen by the model; c3 and c4 are unseen and MUST NOT be compacted!
      const compacted = eng.microCompact([mErrSeen, mOkSeen, mUnseen1, mUnseen2], {
        seenToolCallIds: new Set(["c1", "c2"]),
      });
      expect(compacted[0]!.content.startsWith("[micro-compacted")).toBe(true);
      expect(compacted[0]!.tool_result?.is_error).toBe(true);
      expect(compacted[0]!.tool_result?.envelope.ok).toBe(false);
      expect(compacted[0]!.tool_result?.envelope.error_code).toBe("INSUFFICIENT_BALANCE");
      expect(compacted[0]!.tool_result?.envelope.retryable).toBe(false);
      expect(compacted[2]!.content).toBe(mUnseen1.content);
      expect(compacted[3]!.content).toBe(mUnseen2.content);

      // Option A Sawtooth: low token context at step=2 MUST NOT prematurely micro-compact
      const msgsLow = [
        createMessage({ message_id: "sys", role: "system", content: "L1", pinned: true }),
        createMessage({ message_id: "u1", role: "user", content: "hi" }),
        mErrSeen,
        mOkSeen,
      ];
      const outLow = eng.prepareMessages({
        messages: msgsLow,
        step: 2,
        sortedToolNames: ["t1"],
        summaryId: "low",
        seenToolCallIds: new Set(["c1", "c2"]),
      });
      expect(outLow[2]!.content).toBe(mErrSeen.content);

      // snip_compact archives evicted turns in exclusive 'wx' mode
      const manyMsgs = [
        createMessage({ message_id: "sys", role: "system", content: "L1", pinned: true }),
        ...Array.from({ length: 10 }, (_, i) =>
          createMessage({ message_id: `u_${i}`, role: "user", content: `turn ${i}` }),
        ),
      ];
      const snipped = eng.prepareMessages({
        messages: manyMsgs,
        step: 1,
        sortedToolNames: [],
        summaryId: "s_snip",
      });
      expect(snipped.length).toBeLessThan(manyMsgs.length);
      const archived = fs
        .readdirSync(archiveDir)
        .filter((f) => f.startsWith("transcript_snip_s_snip_") && f.endsWith(".jsonl"));
      expect(archived.length).toBe(1);

      // 50KB byte threshold spills 20K Chinese chars (<30K chars)
      const cnBig = createToolResult({
        call_id: "c_cn",
        tool_name: "read_file",
        envelope: ToolResultEnvelope.success({ text: "汉".repeat(20_000) }),
      });
      const spilled = eng.spillToolResultIfOversized(cnBig);
      expect(spilled.envelope.truncated).toBe(true);
      expect(JSON.stringify(spilled.envelope.data)).toContain("persisted_output");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("wires ContextBuilder, sharded prompt_cache_key, todo_recap tail, VisualContextWindow & Memory boundary guard", async () => {
    const p = principal();
    const cb = new ContextBuilder({
      systemStatic: "Static harness rules.",
      l1SafetyRedlines: ["NEVER bypass approval."],
      sharedHandbook: "Enterprise static handbook.",
    });
    const todoTool = new TodoWriteTool();
    const pingTool = new ScriptedTool(
      new ToolSpec({
        name: "ping",
        description: "Ping",
        permission_tier: PermissionTier.L0_READ,
      }),
    );
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        model: "act-coder",
        provider: "scripted",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          tool_calls: [
            createToolCall({
              call_id: "c1",
              name: "todo_write",
              arguments: {
                todos: [{ id: "t1", content: "verify cache", status: "in_progress" }],
              },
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
        message: createMessage({ message_id: "m2", role: "assistant", content: "Done." }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 50, output_tokens: 8 }),
      }),
    ]);

    const loop = new PureHarnessLoop({
      llm,
      tools: [todoTool, pingTool],
      contextBuilder: cb,
    });
    const res = await loop.arun({ userInput: "Run task", principal: p });
    expect(res.stop_reason).toBe(StopReason.COMPLETED);

    const opts0 = llm.recorded_calls[0]!.metadata["provider_options"] as Record<string, unknown>;
    expect(String(opts0["prompt_cache_key"])).toMatch(/^pck_/);
    expect(opts0["shared_handbook"]).toBe("Enterprise static handbook.");

    const call1Msgs = llm.recorded_calls[1]!.messages;
    expect(call1Msgs.slice(-2).some((m) => m.content.includes("<todo_recap>"))).toBe(true);
    expect(loop.compaction.cache_monitor.prefix_breaks).toBe(0);

    // VisualContextWindow: AXTree preferred, <=2 raw frames, dedup & evicted text summary
    const vcw = new VisualContextWindow({ maxRawFrames: 2 });
    const oAx = vcw.ingest({
      frameId: "f0",
      url: "https://a.test",
      summary: "form page",
      axTreeLines: ["button: Submit"],
      imageBytes: new Uint8Array(64).fill(1),
    });
    expect(oAx).not.toBeNull();
    expect(oAx!.has_raw_image).toBe(false);

    const bytes1 = Uint8Array.from({ length: 256 }, (_, i) => i);
    const bytes2 = Uint8Array.from({ length: 256 }, (_, i) => 255 - i);
    const bytes3 = Uint8Array.from({ length: 256 }, (_, i) => (i * 7) % 256);

    const f1 = vcw.ingest({
      frameId: "f1",
      url: "https://a.test/1",
      summary: "chart 1",
      imageBytes: bytes1,
      requireVisual: true,
    });
    expect(f1?.has_raw_image).toBe(true);
    expect(
      vcw.ingest({
        frameId: "f1_dup",
        url: "https://a.test/1",
        summary: "chart 1",
        imageBytes: bytes1,
        requireVisual: true,
      }),
    ).toBeNull();
    expect(vcw.deduped_frames_count).toBe(1);

    const f2 = vcw.ingest({
      frameId: "f2",
      url: "https://a.test/2",
      summary: "chart 2",
      imageBytes: bytes2,
      requireVisual: true,
    });
    const f3 = vcw.ingest({
      frameId: "f3",
      url: "https://a.test/3",
      summary: "chart 3",
      imageBytes: bytes3,
      requireVisual: true,
    });
    expect(f2).not.toBeNull();
    expect(f3).not.toBeNull();
    expect(vcw.active_raw_frames.map((f) => f.frame_id)).toEqual(["f2", "f3"]);
    expect(vcw.evicted_frame_summaries.some((s) => s.includes("[f1]"))).toBe(true);

    // Memory boundary guard rejects compaction summaries / spill pointers
    const mem = new DualTimelineMemoryStore();
    try {
      let caught: unknown = null;
      try {
        mem.upsert({
          principal: p,
          memoryId: "m_bad",
          content: '<compaction_summary read_only="true">x</compaction_summary>',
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
  });
});
