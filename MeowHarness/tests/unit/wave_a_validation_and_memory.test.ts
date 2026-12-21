/**
 * Wave A unit tests for MeowHarness: A-05 tool schema validation + A-06 durable memory & hook tombstones.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  DualTimelineMemoryStore,
  ErrPreviouslyForgotten,
  GovernancePolicyEngine,
  HookEngine,
  HookEvent,
  PermissionMode,
  PermissionTier,
  PlanModeController,
  Principal,
  PureHarnessLoop,
  ScriptedLLM,
  ScriptedTool,
  TerminalBusinessError,
  ToolResultEnvelope,
  ToolSpec,
  createHookOutcome,
  createToolCall,
} from "../../src/index.js";

describe("Wave A validation & SQLite WAL memory/hook tombstones", () => {
  it("A-05: rejects invalid tool args with zero side effects and accepts valid args", async () => {
    let sideEffects = 0;
    const strictTool = new ScriptedTool(
      new ToolSpec({
        name: "write_note",
        description: "Write a note with exact integer count.",
        input_schema: {
          type: "object",
          properties: {
            title: { type: "string" },
            count: { type: "integer", minimum: 1 },
          },
          required: ["title", "count"],
          additionalProperties: false,
        },
        permission_tier: PermissionTier.L0_READ,
      }),
      [],
      {
        handler: () => {
          sideEffects += 1;
          return ToolResultEnvelope.success({ executed: true });
        },
      },
    );

    const loop = new PureHarnessLoop({
      llm: new ScriptedLLM([]),
      tools: [strictTool],
      planMode: new PlanModeController({ mode: PermissionMode.DEFAULT }),
      policy: new GovernancePolicyEngine(),
    });
    const principal = new Principal({ tenant_id: "t1", user_id: "u1" });

    const badPayloads: Array<Record<string, unknown>> = [
      { title: "ok", count: true },
      { title: "missing_count" },
      { title: "ok", count: 2, extra: "forbid" },
      { _raw: '{"title": "cut off string...' },
    ];
    for (const badArgs of badPayloads) {
      const tr = await loop.executeGovernedTool(
        createToolCall({ call_id: "c_bad", name: "write_note", arguments: badArgs }),
        strictTool,
        principal,
      );
      expect(tr.is_error).toBe(true);
      expect(tr.envelope.error_code).toBe("INVALID_ARGUMENTS");
    }
    expect(sideEffects).toBe(0);

    const okTr = await loop.executeGovernedTool(
      createToolCall({
        call_id: "c_ok",
        name: "write_note",
        arguments: { title: "ok", count: 2 },
      }),
      strictTool,
      principal,
    );
    expect(okTr.is_error).toBe(false);
    expect(sideEffects).toBe(1);
  });

  it("A-06: persists memory records, RTBF tombstones, and HookEngine POST_TOOL_USE dedup across restarts", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-wa-"));
    try {
      const dbFile = path.join(tmpDir, "harness_mem.db");
      const principal = new Principal({ tenant_id: "t1", user_id: "u1" });

      const mem1 = new DualTimelineMemoryStore({ sqlitePath: dbFile });
      try {
        expect(() =>
          mem1.upsert({
            principal,
            memoryId: "sec",
            content: "key is sk-1234567890abcdef123456",
          }),
        ).toThrow(TerminalBusinessError);
        const rec = mem1.upsert({
          principal,
          memoryId: "m_keep",
          content: "User prefers concise bullet summaries.",
          humanLocked: true,
        });
        expect(rec).not.toBeNull();
        mem1.upsert({
          principal,
          memoryId: "m_forget",
          content: "Old address 42 Elm St.",
        });
        expect(mem1.forget({ principal, memoryId: "m_forget" })).toBe(true);
      } finally {
        mem1.close();
      }

      const mem2 = new DualTimelineMemoryStore({ sqlitePath: dbFile });
      try {
        const recalled = mem2.recall({ principal });
        expect(recalled.map((r) => r.memory_id)).toEqual(["m_keep"]);
        expect(recalled[0]!.human_locked).toBe(true);
        expect(() =>
          mem2.upsert({
            principal,
            memoryId: "m_new",
            content: "Old address 42 Elm St.",
          }),
        ).toThrow(ErrPreviouslyForgotten);
      } finally {
        mem2.close();
      }

      // Durable HookEngine POST_TOOL_USE tombstone across restarts
      const hookDb = path.join(tmpDir, "hooks.db");
      const fires: string[] = [];

      const h1 = new HookEngine({ sqlitePath: hookDb });
      h1.register({
        hookId: "audit",
        event: HookEvent.POST_TOOL_USE,
        handler: () => {
          fires.push("h1");
          return createHookOutcome({ exit_code: 0 });
        },
      });
      await h1.dispatch(HookEvent.POST_TOOL_USE, { tool: "edit" }, { dedupCallId: "call_99" });
      h1.close();
      expect(fires).toEqual(["h1"]);

      const h2 = new HookEngine({ sqlitePath: hookDb });
      h2.register({
        hookId: "audit",
        event: HookEvent.POST_TOOL_USE,
        handler: () => {
          fires.push("h2");
          return createHookOutcome({ exit_code: 0 });
        },
      });
      await h2.dispatch(HookEvent.POST_TOOL_USE, { tool: "edit" }, { dedupCallId: "call_99" });
      h2.close();
      expect(fires).toEqual(["h1"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
