/**
 * Wave A unit tests for MeowFlow: A-05 CapabilityBus schema validation + A-06 durable DualTimelineMemoryStore.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  CapabilityBus,
  DualTimelineMemoryStore,
  ErrPreviouslyForgotten,
  PermissionTier,
  Principal,
  RunContext,
  TerminalBusinessError,
  ToolResultEnvelope,
  ToolSpec,
  createToolCall,
  createToolExecutionRequest,
  createToolResult,
} from "../../src/index.js";

describe("Wave A validation & durable memory store", () => {
  it("A-05: CapabilityBus rejects invalid tool arguments before execution", async () => {
    const bus = new CapabilityBus();
    const spec = new ToolSpec({
      name: "lookup_item",
      description: "Look up item by exact code and limit.",
      input_schema: {
        type: "object",
        properties: {
          code: { type: "string" },
          limit: { type: "integer", minimum: 1 },
        },
        required: ["code", "limit"],
        additionalProperties: false,
      },
      permission_tier: PermissionTier.L0_READ,
    });
    const ctx = new RunContext({
      runId: "r1",
      threadId: "th1",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      deps: {},
    });
    let executed = 0;

    const terminal = async () => {
      executed += 1;
      return createToolResult({
        call_id: "c1",
        tool_name: "lookup_item",
        envelope: ToolResultEnvelope.success({ ok: true }),
      });
    };

    const badReq = createToolExecutionRequest({
      call: createToolCall({
        call_id: "c_bad",
        name: "lookup_item",
        arguments: { code: "X-1", limit: true },
      }),
      spec,
    });
    const res = await bus.executeToolCall(ctx, badReq, terminal);
    expect(res.is_error).toBe(true);
    expect(res.envelope.error_code).toBe("INVALID_ARGUMENTS");
    expect(executed).toBe(0);

    const okReq = createToolExecutionRequest({
      call: createToolCall({
        call_id: "c_ok",
        name: "lookup_item",
        arguments: { code: "X-1", limit: 5 },
      }),
      spec,
    });
    const okRes = await bus.executeToolCall(ctx, okReq, terminal);
    expect(okRes.is_error).toBe(false);
    expect(executed).toBe(1);
  });

  it("A-06: DualTimelineMemoryStore persists records & RTBF tombstones across restarts", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-wa-"));
    const dbFile = path.join(tmpDir, "flow_mem.db");
    const principal = new Principal({ tenant_id: "t1", user_id: "u1" });

    try {
      const m1 = new DualTimelineMemoryStore({ sqlitePath: dbFile });
      try {
        expect(() =>
          m1.upsert({
            principal,
            memoryId: "bad",
            content: "secret AKIA1234567890ABCDEF",
          }),
        ).toThrow(TerminalBusinessError);
        m1.upsert({
          principal,
          memoryId: "pref_1",
          content: "Always attach summary table.",
          humanLocked: true,
        });
        m1.upsert({
          principal,
          memoryId: "drop_1",
          content: "Temporary legacy note.",
        });
        expect(m1.forget({ principal, memoryId: "drop_1" })).toBe(true);
      } finally {
        m1.close();
      }

      const m2 = new DualTimelineMemoryStore({ sqlitePath: dbFile });
      try {
        const recalled = m2.recall({ principal });
        expect(recalled.map((r) => r.memory_id)).toEqual(["pref_1"]);
        expect(() =>
          m2.upsert({
            principal,
            memoryId: "drop_2",
            content: "Temporary legacy note.",
          }),
        ).toThrow(ErrPreviouslyForgotten);
      } finally {
        m2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
