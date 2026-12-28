/**
 * Wave C (C-06) Tests: End-to-End 4th HITL Decision `respond` Skipping Tool Execution in MeowFlow.
 */

import { describe, expect, it } from "vitest";

import { createApp } from "../../src/server-entry.js";

describe("Wave C (C-06) 4th HITL decision `respond`", () => {
  it("skips execution and returns human answer directly on `respond`, failing closed on blank response", async () => {
    const app = createApp();
    const auth = { authorization: "Bearer dev-sales-token" };
    try {
      const start = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: auth,
        payload: { query: "Please initiate requires_approval deployment ticket" },
      });
      expect(start.statusCode).toBe(200);
      const runData = start.json();
      expect(runData["status"]).toBe("interrupted");
      const runId = String(runData["run_id"]);
      const ticketId = String(runData["pending_interrupt"]["ticket_id"]);

      const emptyResp = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId}/resume`,
        headers: auth,
        payload: { ticket_id: ticketId, decision: "respond", response_text: "   " },
      });
      expect(emptyResp.statusCode).toBe(403);

      const okResp = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId}/resume`,
        headers: auth,
        payload: {
          ticket_id: ticketId,
          decision: "respond",
          response_text: "Operator verified manually: no automated mutation required.",
        },
      });
      expect(okResp.statusCode).toBe(200);
      const resumed = okResp.json();
      expect(resumed["status"]).toBe("completed");
      expect(resumed["answer"]).toBe(
        "Operator verified manually: no automated mutation required.",
      );
      expect(resumed["executed_nodes"]).toContain("approval_gate:respond");
      expect(resumed["executed_nodes"]).toContain("execute:human_responded_skipped_tool");
    } finally {
      await app.close();
    }
  });
});
