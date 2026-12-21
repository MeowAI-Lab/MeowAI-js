/**
 * Wave C (C-06) Tests: End-to-End 4th HITL Decision `respond` Skipping Tool Execution in MeowHarness.
 */

import { describe, expect, it } from "vitest";

import {
  DeterministicLocalHarnessLLM,
  PermissionTier,
  Principal,
  PureHarnessLoop,
  type ToolProtocol,
  ToolResultEnvelope,
  ToolSpec,
  createApp,
  createToolCall,
} from "../../src/index.js";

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

  it("POST /v1/runs/{run_id}/resume accepts respond, rejects empty text, and updates run answer", async () => {
    const app = createApp();
    const auth = { authorization: "Bearer dev-eng-token" };
    try {
      const start = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { prompt: "Inspect workspace" },
        headers: auth,
      });
      expect(start.statusCode).toBe(200);
      const runId = String(start.json()["run_id"]);

      const bad = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId}/resume`,
        payload: { ticket_id: "tkt_1", decision: "respond", response_text: "" },
        headers: auth,
      });
      expect(bad.statusCode).toBe(403);

      // Empty response_text="" MUST fall back to non-empty reason
      const fallbackReason = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId}/resume`,
        payload: {
          ticket_id: "tkt_fallback",
          decision: "respond",
          response_text: "",
          reason: "Operator answered directly via reason fallback.",
        },
        headers: auth,
      });
      expect(fallbackReason.statusCode).toBe(200);
      expect(fallbackReason.json()["answer"]).toBe(
        "Operator answered directly via reason fallback.",
      );

      const ok = await app.inject({
        method: "POST",
        url: `/v1/runs/${runId}/resume`,
        payload: {
          ticket_id: "tkt_1",
          decision: "respond",
          response_text: "Direct human response bypassing high-risk tool.",
        },
        headers: auth,
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()["answer"]).toBe("Direct human response bypassing high-risk tool.");
    } finally {
      await app.close();
    }
  });
});
