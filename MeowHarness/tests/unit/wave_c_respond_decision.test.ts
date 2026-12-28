/**
 * Wave C (C-06) Tests: End-to-End 4th HITL Decision `respond` Skipping Tool Execution in MeowHarness.
 */

import { describe, expect, it } from "vitest";

import {
  DeterministicLocalHarnessLLM,
  MeowHarnessService,
  PermissionMode,
  PermissionTier,
  Principal,
  PureHarnessLoop,
  ScriptedLLM,
  StopReason,
  type ToolProtocol,
  ToolResultEnvelope,
  ToolSpec,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

class CountingRiskyTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "deploy_release",
    description: "High-risk production release mutation",
    permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
    mutates_workspace: true,
    input_schema: {
      type: "object",
      properties: { release_id: { type: "string" } },
      required: ["release_id"],
      additionalProperties: false,
    },
  });

  public side_effect_calls = 0;

  public async execute(): Promise<ToolResultEnvelope> {
    this.side_effect_calls += 1;
    return ToolResultEnvelope.success({ deployed: true });
  }
}

describe("Wave C (C-06) 4th HITL decision respond skipping tool execution", () => {
  it("executeGovernedTool with humanResponseOverride returns human reply and invokes tool 0 times", async () => {
    const loop = new PureHarnessLoop({ llm: new DeterministicLocalHarnessLLM() });
    const tool = new CountingRiskyTool();
    const principal = new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const call = createToolCall({
      call_id: "c_resp_1",
      name: "deploy_release",
      arguments: { release_id: "rel_1" },
    });

    const tr = await loop.executeGovernedTool(call, tool, principal, "tool", null, {
      humanResponseOverride: "Human operator handled release out-of-band; skip tool.",
    });
    expect(tr.is_error).toBe(false);
    expect(tool.side_effect_calls).toBe(0);
    const data = tr.envelope.data as Record<string, unknown>;
    expect(data["responded_by_human"]).toBe(true);
    expect(data["tool_executed"]).toBe(false);
    expect(String(data["response_text"])).toContain("skip tool");
  });

  it("POST /v1/runs/{run_id}/resume verifies pending ticket, rejects empty text/mismatches/replays, and updates run answer", async () => {
    const riskyTool = new CountingRiskyTool();
    const makeApprovalResponse = () =>
      createModelResponse({
        response_id: "r_apv",
        model: "act-coder",
        provider: "scripted",
        message: createMessage({
          message_id: "m_apv",
          role: "assistant",
          tool_calls: [
            createToolCall({
              call_id: "tc_rel",
              name: "deploy_release",
              arguments: { release_id: "rel_1" },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
      });
    const svc = new MeowHarnessService({
      llm: new ScriptedLLM([makeApprovalResponse(), makeApprovalResponse()]),
      tools: [riskyTool],
    });
    const app = createApp(svc);
    const auth = { authorization: "Bearer dev-eng-token" };
    try {
      const start1 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { prompt: "Deploy release 1", mode: PermissionMode.DEFAULT },
        headers: auth,
      });
      expect(start1.statusCode).toBe(200);
      const body1 = start1.json() as Record<string, unknown>;
      expect(body1["status"]).toBe("requires_action");
      const runId1 = String(body1["run_id"]);
      const ticketId1 = String(body1["pending_ticket_id"]);
      const actionDigest1 = String(body1["pending_action_digest"]);
      expect(ticketId1).toBe("apv_deploy_release");
      expect(actionDigest1).toMatch(/^[0-9a-f]{64}$/);
      expect(riskyTool.side_effect_calls).toBe(0);

      // Missing action_digest MUST be rejected fail-closed (403)
      const missingDigest = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId1}/resume`,
        payload: {
          ticket_id: ticketId1,
          decision: "respond",
          response_text: "Missing digest",
        },
        headers: auth,
      });
      expect(missingDigest.statusCode).toBe(403);

      // Wrong ticket_id MUST be rejected fail-closed (403)
      const wrongTicket = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId1}/resume`,
        payload: {
          ticket_id: "forged_ticket",
          decision: "respond",
          response_text: "Forged reply",
          action_digest: actionDigest1,
        },
        headers: auth,
      });
      expect(wrongTicket.statusCode).toBe(403);

      // Empty response_text + empty reason MUST be rejected (403)
      const bad = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId1}/resume`,
        payload: {
          ticket_id: ticketId1,
          decision: "respond",
          response_text: "",
          action_digest: actionDigest1,
        },
        headers: auth,
      });
      expect(bad.statusCode).toBe(403);

      // Empty response_text="" MUST fall back to non-empty reason and consume ticket
      const fallbackReason = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId1}/resume`,
        payload: {
          ticket_id: ticketId1,
          decision: "respond",
          response_text: "",
          reason: "Operator answered directly via reason fallback.",
          action_digest: actionDigest1,
        },
        headers: auth,
      });
      expect(fallbackReason.statusCode).toBe(200);
      expect(fallbackReason.json()["answer"]).toBe(
        "Operator answered directly via reason fallback.",
      );
      expect(fallbackReason.json()["final_output"]).toBe(
        "Operator answered directly via reason fallback.",
      );
      expect(fallbackReason.json()["ticket_id"]).toBe(ticketId1);

      // Replaying the already-completed run MUST be rejected with 409 Conflict
      const replay = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId1}/resume`,
        payload: {
          ticket_id: ticketId1,
          decision: "respond",
          response_text: "Second replay attempt",
          action_digest: actionDigest1,
        },
        headers: auth,
      });
      expect(replay.statusCode).toBe(409);

      // Second paused run resolved directly with response_text
      const start2 = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { prompt: "Deploy release 2", mode: PermissionMode.DEFAULT },
        headers: auth,
      });
      expect(start2.statusCode).toBe(200);
      const body2 = start2.json() as Record<string, unknown>;
      const runId2 = String(body2["run_id"]);
      const ticketId2 = String(body2["pending_ticket_id"]);
      const actionDigest2 = String(body2["pending_action_digest"]);

      const ok = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId2}/resume`,
        payload: {
          ticket_id: ticketId2,
          decision: "respond",
          response_text: "Direct human response bypassing high-risk tool.",
          action_digest: actionDigest2,
        },
        headers: auth,
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()["answer"]).toBe("Direct human response bypassing high-risk tool.");
      expect(ok.json()["final_output"]).toBe("Direct human response bypassing high-risk tool.");
      expect(riskyTool.side_effect_calls).toBe(0);
    } finally {
      await app.close();
    }
  });
});
