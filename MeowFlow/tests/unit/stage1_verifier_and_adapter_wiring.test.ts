/**
 * Stage 1 regression tests for MeowFlow StructuredVerifierCapability (bool-as-number + SchemaFlow) & ToolSpec.
 */

import { SchemaFlowPostGuards } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  Principal,
  RunContext,
  StopReason,
  StructuredVerifierCapability,
  ToolSpec,
  createMessage,
  createModelResponse,
} from "../../src/index.js";

describe("Stage 1 MeowFlow StructuredVerifierCapability & ToolSpec linting", () => {
  it("delegates strict ToolSpec schema validation to @meowai/core", () => {
    expect(
      () =>
        new ToolSpec({
          name: "bad_nested",
          description: "Invalid nested schema",
          input_schema: {
            type: "object",
            additionalProperties: false,
            required: ["payload"],
            properties: {
              payload: {
                type: "object",
                properties: { x: { type: "string" } },
                required: ["x"],
              },
            },
          },
        }),
    ).toThrow(/additionalProperties/);
  });

  it("blocks bool-as-number, enforces SchemaFlowPostGuards, and strips <think> before Zod validation", async () => {
    const verdictSchema = z
      .object({
        evidence: z.string(),
        order_id: z.number().int(),
        approved: z.boolean(),
      })
      .strict();

    const cap = new StructuredVerifierCapability({
      responseFormat: verdictSchema,
      strictNumericFields: new Set(["order_id"]),
      postGuards: new SchemaFlowPostGuards({
        validIds: new Set(["102"]),
        idField: "order_id",
        sourceCorpus: "Verified ledger entry ORD-102 settled.",
        evidenceField: "evidence",
      }),
      maxReworkAttempts: 3,
    });
    const ctx = new RunContext({
      runId: "run_v1",
      threadId: "th_v1",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      deps: null,
    });

    const respBool = createModelResponse({
      response_id: "r1",
      model: "gpt-4o-mini",
      provider: "openai_compat",
      message: createMessage({
        message_id: "m1",
        role: "assistant",
        content: '{"evidence": "ORD-102 settled", "order_id": true, "approved": true}',
      }),
      stop_reason: StopReason.COMPLETED,
    });
    const dec1 = await cap.onStopGate(ctx, [], respBool);
    expect(dec1.action).toBe("continue");
    expect(dec1.reason).toBe("verifier_rework:schema");

    const respUngrounded = createModelResponse({
      response_id: "r2",
      model: "gpt-4o-mini",
      provider: "openai_compat",
      message: createMessage({
        message_id: "m2",
        role: "assistant",
        content: '{"evidence": "hallucinated quote", "order_id": 999, "approved": true}',
      }),
      stop_reason: StopReason.COMPLETED,
    });
    const dec2 = await cap.onStopGate(ctx, [], respUngrounded);
    expect(dec2.action).toBe("continue");
    expect(dec2.nudge_message).toContain("UNGROUNDED_QUOTE");

    const respOk = createModelResponse({
      response_id: "r3",
      model: "gpt-4o-mini",
      provider: "openai_compat",
      message: createMessage({
        message_id: "m3",
        role: "assistant",
        content: '<think>checking ledger</think>{"evidence": "ORD-102 settled", "order_id": 102, "approved": false}',
      }),
      stop_reason: StopReason.COMPLETED,
    });
    const dec3 = await cap.onStopGate(ctx, [], respOk);
    expect(dec3.action).toBe("allow");
    expect(ctx.metadata["verified_structured_output"]).toEqual({
      evidence: "ORD-102 settled",
      order_id: 102,
      approved: false,
    });
  });
});
