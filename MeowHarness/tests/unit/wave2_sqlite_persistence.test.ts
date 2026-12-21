/**
 * Wave 2 (W2-02): Disk SQLite WAL restart-survival tests for MeowHarness.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  ConfidentialityLabel,
  IntegrityLabel,
  MeowHarnessService,
  PermissionMode,
  Principal,
  TaintLabels,
  ToolResultEnvelope,
  createMessage,
  createReasoningBlock,
  createToolCall,
  createToolResult,
  deserializeSessionView,
  serializeSessionView,
} from "../../src/index.js";

describe("Wave 2 SQLite WAL restart survival for MeowHarnessService", () => {
  it("persists sessions, runs, and SSE event log across full service restart", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-w2-"));
    const dbFile = path.join(tmpDir, "harness_state", "meowharness.db");
    const principal = new Principal({
      tenant_id: "tenant_persist",
      user_id: "eng_1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });

    try {
      let runId: string;
      let sessionId: string;
      const svc1 = new MeowHarnessService({ sqlitePath: dbFile });
      try {
        const rv = await svc1.astartRun({
          principal,
          prompt: "Check workspace diagnostics",
          mode: PermissionMode.PLAN,
        });
        expect(rv.status).toBe("completed");
        runId = rv.run_id;
        sessionId = rv.session_id;
        svc1.steer({ principal, runId, text: "Focus on readiness" });
      } finally {
        svc1.close();
      }

      const svc2 = new MeowHarnessService({ sqlitePath: dbFile });
      try {
        const sessions = svc2.listSessions({ principal });
        expect(sessions).toHaveLength(1);
        expect(sessions[0]!.session_id).toBe(sessionId);
        const events = svc2.eventsAfter({ principal, runId, lastSeq: 0 });
        expect(events.some((e) => e.event_type === "completed")).toBe(true);
        expect(events.some((e) => e.event_type === "steer")).toBe(true);
      } finally {
        svc2.close();
      }

      // Session serialization preserves taint, tool_calls, tool_result, and reasoning_blocks
      const richRaw = serializeSessionView({
        session_id: "sess_rich",
        tenant_id: "tenant_persist",
        user_id: "eng_1",
        title: "Rich session",
        mode: PermissionMode.PLAN,
        tags: ["audit"],
        messages: [
          createMessage({
            message_id: "m_asst",
            role: "assistant",
            content: "calling tool",
            reasoning_blocks: [
              createReasoningBlock({ provider: "openai", text: "step 1", signature: "sig_1" }),
            ],
            tool_calls: [
              createToolCall({ call_id: "tc_1", name: "workspace_status", arguments: { topic: "ok" } }),
            ],
            taint: new TaintLabels({
              integrity: IntegrityLabel.UNTRUSTED,
              confidentiality: ConfidentialityLabel.INTERNAL,
              source: "external_input",
            }),
          }),
          createMessage({
            message_id: "m_tool",
            role: "tool",
            content: '{"ok":true}',
            tool_result: createToolResult({
              call_id: "tc_1",
              tool_name: "workspace_status",
              envelope: ToolResultEnvelope.success({ status: "ready" }),
              is_error: false,
            }),
          }),
        ],
      });
      const restored = deserializeSessionView(richRaw);
      expect(restored.messages).toHaveLength(2);
      expect(restored.messages[0]!.taint.integrity).toBe(IntegrityLabel.UNTRUSTED);
      expect(restored.messages[0]!.taint.confidentiality).toBe(ConfidentialityLabel.INTERNAL);
      expect(restored.messages[0]!.reasoning_blocks[0]?.signature).toBe("sig_1");
      expect(restored.messages[0]!.tool_calls[0]?.call_id).toBe("tc_1");
      expect(restored.messages[1]!.tool_result?.call_id).toBe("tc_1");
      expect(restored.messages[1]!.tool_result?.envelope.ok).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
