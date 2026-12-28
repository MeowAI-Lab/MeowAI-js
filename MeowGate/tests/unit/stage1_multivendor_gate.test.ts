/**
 * Stage 1 regression tests for MeowGate multi-vendor transport, LARK CFG wire payloads & opt-in literal fallback.
 */

import { type HttpTransportRequest, VendorAdapterConfig } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  OpenAICompatibleGateTransport,
  ProviderName,
  SchemaValidationError,
  ScriptedGateway,
  ServiceTier,
  StopReason,
  StructuredOutputPipeline,
  buildProviderWirePayload,
  createRawModelResponse,
} from "../../src/index.js";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const decisionContract = {
  name: "DecisionOut",
  zodSchema: z.object({ evidence: z.string(), verdict: z.string() }).strict(),
  jsonSchema: {
    type: "object",
    properties: { evidence: { type: "string" }, verdict: { type: "string" } },
    required: ["evidence", "verdict"],
    additionalProperties: false,
  },
};

describe("Stage 1 MeowGate multi-vendor transport, LARK CFG & opt-in literal fallback", () => {
  it("blocks deprecated Assistant Prefill and emits clean LARK CFG wire payloads without marker keys", () => {
    expect(() =>
      buildProviderWirePayload({
        provider: ProviderName.OPENAI,
        model: "gpt-4o-mini",
        schema: decisionContract.jsonSchema,
        schemaName: "DecisionOut",
        maxTokens: 64,
        messages: [
          { role: "user", content: "classify" },
          { role: "assistant", content: "{" },
        ],
      }),
    ).toThrow(SchemaValidationError);

    const wire = buildProviderWirePayload({
      provider: ProviderName.OPENAI,
      model: "gpt-5-mini",
      schema: decisionContract.jsonSchema,
      schemaName: "DecisionOut",
      maxTokens: 128,
      temperature: 0.0,
      textVerbosity: "low",
      grammar: 'start: "SELECT " /[a-z]+/',
    });
    expect("assistant_prefill_disabled" in wire).toBe(false);
    const textObj = wire["text"] as Record<string, unknown>;
    expect(textObj["verbosity"]).toBe("low");
    expect(textObj["format"]).toEqual({
      type: "grammar",
      syntax: "lark",
      definition: 'start: "SELECT " /[a-z]+/',
    });
  });

  it("routes multi-vendor requests via OpenAICompatibleGateTransport while preserving service_tier & cache keys", async () => {
    const seen: Array<[string, Record<string, unknown>]> = [];
    const transport = new OpenAICompatibleGateTransport(
      new VendorAdapterConfig({
        provider: "openai_compat",
        baseUrl: "https://api.test/v1",
        apiKey: "k",
        model: "gpt-4o-mini",
      }),
      {
        transport: (req: HttpTransportRequest) => {
          const body = JSON.parse(req.body) as Record<string, unknown>;
          seen.push([req.path, body]);
          if (req.path.endsWith("/messages")) {
            return jsonResp({
              model: "claude-sonnet-4-20250514",
              stop_reason: "refusal",
              content: [{ type: "text", text: "Refused" }],
              usage: { input_tokens: 10, output_tokens: 3 },
            });
          }
          return jsonResp({
            model: "gpt-4o-mini",
            choices: [
              {
                finish_reason: "stop",
                message: { role: "assistant", content: '{"evidence":"e","verdict":"ok"}' },
              },
            ],
            usage: { prompt_tokens: 20, completion_tokens: 8 },
          });
        },
      },
    );

    try {
      const rOai = await transport.invoke({
        provider: ProviderName.OPENAI,
        model: "gpt-4o-mini",
        systemPrompt: "sys",
        userPrompt: "usr",
        jsonSchema: decisionContract.jsonSchema,
        serviceTier: ServiceTier.FLEX,
        providerOptions: { prompt_cache_key: "pck_gate_1", tools: [{ name: "forbidden" }] },
        toolFree: true,
      });
      expect(rOai.stop_reason).toBe(StopReason.COMPLETED);
      expect(seen[0]![1]["service_tier"]).toBe("flex");
      expect(seen[0]![1]["prompt_cache_key"]).toBe("pck_gate_1");
      expect("tools" in seen[0]![1]).toBe(false);

      const rAnt = await transport.invoke({
        provider: ProviderName.ANTHROPIC,
        model: "claude-sonnet-4-20250514",
        systemPrompt: "sys",
        userPrompt: "usr",
        jsonSchema: decisionContract.jsonSchema,
      });
      expect(seen[1]![0].endsWith("/messages")).toBe(true);
      expect(rAnt.stop_reason).toBe(StopReason.REFUSAL);
    } finally {
      await transport.aclose();
    }
  });

  it("enables single-quoted literal fallback ONLY in prompted_repair mode (Option A)", async () => {
    const singleQuoted = "{'evidence': 'matched rule', 'verdict': 'approve'}";

    const gwStrict = new ScriptedGateway([
      createRawModelResponse({ response_id: "s1", provider: ProviderName.OPENAI, model: "fast-mini", text: singleQuoted }),
      createRawModelResponse({ response_id: "s2", provider: ProviderName.OPENAI, model: "fast-mini", text: singleQuoted }),
    ]);
    const pipeStrict = new StructuredOutputPipeline(gwStrict, { maxRepairRetries: 1 });
    await expect(
      pipeStrict.extractTyped({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
        contract: decisionContract,
      }),
    ).rejects.toThrow(SchemaValidationError);

    const gwLocal = new ScriptedGateway([
      createRawModelResponse({ response_id: "l1", provider: ProviderName.LOCAL, model: "qwen-7b", text: singleQuoted }),
    ]);
    const pipeLocal = new StructuredOutputPipeline(gwLocal, { maxRepairRetries: 1 });
    const res = await pipeLocal.extractTyped({
      provider: ProviderName.LOCAL,
      model: "qwen-7b",
      systemPrompt: "s",
      userPrompt: "u",
      contract: decisionContract,
    });
    expect(res.mode_used).toBe("prompted_repair");
    expect(res.parsed.verdict).toBe("approve");
  });
});
