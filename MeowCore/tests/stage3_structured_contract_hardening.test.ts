import { describe, expect, it } from "vitest";

import {
  JsonSchemaTransformer,
  OpenAIChatAdapter,
  StructuredContractError,
  VendorAdapterConfig,
  lintAbstentionCapableSchema,
  repairInvalidJsonEscapes,
  safeJsonParseAndRepair,
  validateFieldOrdering,
} from "../src/index.js";

describe("Stage-3 MeowCore structured contract hardening & shared-prefill n multi-sampling", () => {
  it("repairs \\unit and \\\\\\alpha escapes, auto-wraps optional anyOf null, checks recursive ordering & abstention lint", () => {
    const raw = '{"formula": "\\unit{m} + \\\\\\alpha + \\u0041", "ok": true,}';
    const rep = repairInvalidJsonEscapes(raw);
    expect(rep).toContain("\\u0041");
    const [parsed, wasRepaired] = safeJsonParseAndRepair(raw);
    expect(wasRepaired).toBe(true);
    const obj = parsed as Record<string, unknown>;
    expect(String(obj["formula"]).endsWith("A")).toBe(true);
    expect(String(obj["formula"])).toContain("\\unit");

    const rawSchema: Record<string, unknown> = {
      type: "object",
      properties: {
        id: { type: "string" },
        nickname: { type: "string" },
      },
      required: ["id"],
    };
    const strictSchema = JsonSchemaTransformer.transform(rawSchema, { provider: "openai" });
    expect(new Set(strictSchema["required"] as string[])).toEqual(new Set(["id", "nickname"]));
    const nickSchema = (strictSchema["properties"] as Record<string, Record<string, unknown>>)["nickname"]!;
    expect(Array.isArray(nickSchema["anyOf"])).toBe(true);

    const deep = { type: "object", properties: { a: { type: "object", properties: { b: { type: "string" } } } } };
    expect(() =>
      JsonSchemaTransformer.transform(deep, { provider: "openai", maxDepth: 1, strictBudget: true }),
    ).toThrow(StructuredContractError);

    const nestedOrderSchema: Record<string, unknown> = {
      type: "object",
      properties: {
        evidence: { type: "string" },
        items: {
          type: "array",
          items: {
            type: "object",
            properties: { verdict: { type: "string" }, evidence: { type: "string" } },
          },
        },
        verdict: { type: "string" },
      },
    };
    expect(validateFieldOrdering(nestedOrderSchema, { recursive: false })).toEqual([]);
    expect(validateFieldOrdering(nestedOrderSchema, { recursive: true }).length).toBe(1);

    expect(lintAbstentionCapableSchema(strictSchema, { fields: ["nickname"] })).toEqual([]);
    expect(lintAbstentionCapableSchema(strictSchema, { fields: ["id"] }).length).toBe(1);
  });

  it("forwards n > 1 for shared-prefill sampling, blocks temperature <= 0, and collects all candidate_texts", async () => {
    const captured: Array<Record<string, unknown>> = [];
    const adapter = new OpenAIChatAdapter(
      new VendorAdapterConfig({
        provider: "openai_compat",
        baseUrl: "https://api.example.invalid/v1",
        apiKey: "test-key",
        model: "gpt-4o-mini-2024-07-18",
      }),
      {
        transport: async (req) => {
          captured.push(JSON.parse(String(req.body ?? "{}")) as Record<string, unknown>);
          return new Response(
            JSON.stringify({
              id: "chatcmpl_multi",
              model: "gpt-4o-mini-2024-07-18",
              choices: [
                { index: 0, message: { role: "assistant", content: '{"v": 1}' }, finish_reason: "stop" },
                { index: 1, message: { role: "assistant", content: '{"v": 2}' }, finish_reason: "stop" },
                { index: 2, message: { role: "assistant", content: '{"v": 1}' }, finish_reason: "stop" },
              ],
              usage: { prompt_tokens: 100, completion_tokens: 30 },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        },
      },
    );

    try {
      await expect(
        adapter.completeUnified({
          messages: [{ role: "user", content: "extract" }],
          temperature: 0.0,
          n: 3,
        }),
      ).rejects.toThrow("MULTI_SAMPLE_ZERO_TEMPERATURE_FORBIDDEN");

      const res = await adapter.completeUnified({
        messages: [{ role: "user", content: "extract" }],
        temperature: 0.7,
        n: 3,
      });
      expect(captured[0]!["n"]).toBe(3);
      expect(res.content).toBe('{"v": 1}');
      expect(res.candidate_texts).toEqual(['{"v": 1}', '{"v": 2}', '{"v": 1}']);
    } finally {
      await adapter.aclose();
    }
  });
});
