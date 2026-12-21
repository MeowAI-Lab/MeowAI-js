/**
 * Wave 2 (W2-02): Disk SQLite WAL restart-survival & cross-restart HITL resume for MeowFlow.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DatabaseSync } from "node:sqlite";

import { describe, expect, it } from "vitest";

import {
  MeowFlowService,
  Principal,
  TaintLabels,
  ToolResultEnvelope,
  createMessage,
  createToolResult,
} from "../../src/index.js";

describe("Wave 2 SQLite WAL persistence across restarts", () => {
  it("persists interrupted StateGraph run, checkpoint, session & events and resumes after restart", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-w2-"));
    const dbFile = path.join(tmpDir, "flow_state", "meowflow.db");
    const principal = new Principal({
      tenant_id: "tenant_persist",
      user_id: "alice",
      roles: ["sales"],
      scopes: ["read", "write"],
    });

    try {
      const svc1 = new MeowFlowService({ sqlitePath: dbFile });
      let run1Id: string;
      let ticketId: string;
      try {
        const run1 = await svc1.astartRun({
          principal,
          query: "Please submit change that requires_approval for Q4 release",
        });
        expect(run1.status).toBe("interrupted");
        expect(run1.pending_interrupt).not.toBeNull();
        run1Id = run1.run_id;
        ticketId = String(run1.pending_interrupt!["ticket_id"]);
      } finally {
        svc1.close();
      }

      // Inject a tool-role message directly into SQLite to verify rehydration of TaintLabels & ToolResultEnvelope
      const db = new DatabaseSync(dbFile);
      try {
        const row = db.prepare("SELECT session_id, payload FROM svc_sessions LIMIT 1").get() as {
          session_id: string;
          payload: string;
        };
        const sessObj = JSON.parse(row.payload) as { messages: unknown[] };
        sessObj.messages.push(
          createMessage({
            message_id: "msg_tool_rehydrate",
            role: "tool",
            content: "tool payload",
            tool_result: createToolResult({
              call_id: "c_rehydrate",
              tool_name: "lookup",
              envelope: ToolResultEnvelope.success({ ok: true }),
            }),
          }),
        );
        db.prepare("UPDATE svc_sessions SET payload = ? WHERE session_id = ?").run(
          JSON.stringify(sessObj),
          row.session_id,
        );
      } finally {
        db.close();
      }

      const svc2 = new MeowFlowService({ sqlitePath: dbFile });
      try {
        const loadedRun = svc2.getRun({ principal, runId: run1Id });
        expect(loadedRun.status).toBe("interrupted");
        const eventsBefore = svc2.getEventsAfter({
          principal,
          runId: run1Id,
          lastEventId: 0,
        });
        expect(eventsBefore.some((e) => e.event_type === "interrupt_required")).toBe(true);

        const resumed = await svc2.aresumeRun({
          principal,
          runId: run1Id,
          ticketId,
          decision: "approved",
          reason: "Approved after server restart",
        });
        expect(resumed.status).toBe("completed");
        expect(resumed.answer.includes("approved") || resumed.answer.includes("approve")).toBe(
          true,
        );

        const sessions = svc2.listSessions({ principal });
        expect(sessions).toHaveLength(1);
        expect(sessions[0]!.messages).toHaveLength(3);
        const toolMsg = sessions[0]!.messages.find((m) => m.message_id === "msg_tool_rehydrate")!;
        expect(toolMsg.taint).toBeInstanceOf(TaintLabels);
        expect(toolMsg.taint.join(new TaintLabels())).toBeInstanceOf(TaintLabels);
        expect(toolMsg.tool_result?.envelope).toBeInstanceOf(ToolResultEnvelope);
        expect(toolMsg.tool_result?.taint).toBeInstanceOf(TaintLabels);
      } finally {
        svc2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
