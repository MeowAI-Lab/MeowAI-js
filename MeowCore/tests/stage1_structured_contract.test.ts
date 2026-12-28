/**
 * Stage 1 tests for structured output 3-layer defense, ToolArgumentValidator combinators & zero-eval literal safety.
 */

import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  JsonSchemaTransformer,
  SchemaFlowPostGuards,
  StructuredContractError,
  ToolArgumentValidator,
  TruncatedStructuredOutputError,
  lintNoAssistantPrefill,
  lintStrictSchema,
  normalizeToolArguments,
  safeJsonParseAndRepair,
  stripThinkAndHarmonyChannels,
  validateResponseFormatSpec,
  validateTypedPayload,
} from "../src/index.js";

describe("Stage 1 Structured Output 3-Layer Defense & Channel Isolation", () => {
  it("validates anyOf, oneOf, allOf, pattern, format, array constraints & truncated tool call markers", () => {
    const strictSchema: Record<string, unknown> = {
      type: "object",
      additionalProperties: false,
      required: ["note", "code", "due_date", "tags", "step_val", "choice"],
      properties: {
        note: { anyOf: [{ type: "string", minLength: 2 }, { type: "null" }] },
        code: { type: "string", pattern: "^[A-Z]{3}-\\d{3}$" },
        due_date: { type: "string", format: "date" },
        tags: { type: "array", minItems: 1, maxItems: 3, uniqueItems: true, items: { type: "string" } },
        step_val: { type: "integer", minimum: 0, multipleOf: 5 },
        choice: { oneOf: [{ type: "integer", maximum: 10 }, { type: "string", const: "auto" }] },
      },
    };
    expect(lintStrictSchema(strictSchema)).toEqual([]);

    const ok = ToolArgumentValidator.validate(strictSchema, {
      note: null,
      code: "ORD-102",
      due_date: "2026-12-25",
      tags: ["urgent"],
      step_val: 15,
      choice: "auto",
    });
    expect(ok.ok).toBe(true);

    const badAnyOf = ToolArgumentValidator.validate(strictSchema, {
      note: true,
      code: "ORD-102",
      due_date: "2026-12-25",
      tags: ["urgent"],
      step_val: 15,
      choice: 5,
    });
    expect(badAnyOf.ok).toBe(false);
    expect(badAnyOf.violations.some((v) => v.includes("anyOf"))).toBe(true);

    const badConstraints = ToolArgumentValidator.validate(strictSchema, {
      note: "ok",
      code: "bad-code",
      due_date: "not-a-date",
      tags: ["dup", "dup"],
      step_val: 7,
      choice: 99,
    });
    expect(badConstraints.ok).toBe(false);
    const joined = badConstraints.violations.join(" | ");
    expect(joined).toContain("pattern");
    expect(joined).toContain("format");
    expect(joined).toContain("uniqueItems");
    expect(joined).toContain("multiple of");
    expect(joined).toContain("oneOf");

    const trunc = ToolArgumentValidator.validate(strictSchema, {
      _raw: '{"code": "ORD-102"',
      _truncated: true,
    });
    expect(trunc.ok).toBe(false);
    expect((trunc.hint ?? "").toLowerCase()).toContain("truncated");
  });

  it("keeps single-quoted literal fallback opt-in (Option A) and strictly blocks any code/expression", () => {
    const singleQuoted = "{'order_id': 'ORD-1', 'count': 3, 'ok': True, 'meta': None}";

    expect(() => safeJsonParseAndRepair(singleQuoted)).toThrow(StructuredContractError);

    const [parsed, repaired] = safeJsonParseAndRepair(singleQuoted, {
      allowSingleQuotedLiteralFallback: true,
    });
    expect(repaired).toBe(true);
    expect(parsed).toEqual({ order_id: "ORD-1", count: 3, ok: true, meta: null });

    for (const malicious of [
      "process.exit(1)",
      "{'a': (() => 1)()}",
      "{'a': globalThis}",
      "{'a': NaN}",
    ]) {
      expect(() =>
        safeJsonParseAndRepair(malicious, { allowSingleQuotedLiteralFallback: true }),
      ).toThrow(StructuredContractError);
    }

    expect(() =>
      safeJsonParseAndRepair('{"a": "half', { allowSingleQuotedLiteralFallback: true }),
    ).toThrow(TruncatedStructuredOutputError);
  });

  it("rejects nested bool-as-number recursively and isolates Harmony/think channels", () => {
    const orderSchema = z.object({
      order_id: z.string(),
      items: z.array(z.object({ qty: z.number().int(), price: z.number() })),
      approved: z.boolean(),
    });
    const orderJsonSchema = {
      type: "object",
      properties: {
        order_id: { type: "string" },
        items: {
          type: "array",
          items: {
            type: "object",
            properties: { qty: { type: "integer" }, price: { type: "number" } },
          },
        },
        approved: { type: "boolean" },
      },
    };
    expect(() =>
      validateTypedPayload(
        { order_id: "ORD-1", items: [{ qty: true, price: 10.5 }], approved: true },
        { name: "ParentOrder", zodSchema: orderSchema, jsonSchema: orderJsonSchema },
      ),
    ).toThrow(/got boolean/);

    const valid = validateTypedPayload(
      { order_id: "ORD-1", items: [{ qty: 2, price: 0 }], approved: false },
      { name: "ParentOrder", zodSchema: orderSchema, jsonSchema: orderJsonSchema },
    );
    expect(valid.approved).toBe(false);

    const split = stripThinkAndHarmonyChannels(
      "<|start|>assistant<|channel|>analysis<|message|>do not show<|end|>" +
        "<|start|>assistant<|channel|>commentary<|message|>tool hint<|end|>" +
        "<|start|>assistant<|channel|>final<|message|>Clean answer<|return|>",
    );
    expect(split.visible_text).toBe("Clean answer");
    expect(split.leaked_analysis_stripped).toBe(true);
    expect(split.analysis_blocks).toEqual(["do not show"]);
    expect(split.commentary_blocks).toEqual(["tool hint"]);
  });

  it("validates anti-prefill linter, LARK CFG ResponseFormatSpec, JsonSchemaTransformer & SchemaFlowPostGuards", () => {
    expect(
      lintNoAssistantPrefill([
        { role: "user", content: "hi" },
        { role: "assistant", content: "{" },
      ]).length,
    ).toBeGreaterThan(0);
    expect(
      lintNoAssistantPrefill([
        { role: "user", content: "hi" },
        { role: "assistant", content: "ckpt", pause_turn_continuation: true },
      ]),
    ).toEqual([]);

    const spec = validateResponseFormatSpec({
      mode: "lark_cfg",
      name: "sql",
      grammar: 'start: "SELECT " /[a-z_]+/',
    });
    expect(spec.mode).toBe("lark_cfg");
    expect(() => validateResponseFormatSpec({ mode: "lark_cfg", grammar: "" })).toThrow(
      StructuredContractError,
    );

    const raw = {
      type: "object",
      oneOf: [{ type: "object" }],
      properties: { item: { oneOf: [{ type: "string" }, { type: "null" }] } },
      additionalProperties: false,
    };
    const ant = JsonSchemaTransformer.transform(raw, { provider: "anthropic" });
    expect("oneOf" in ant).toBe(false);
    const gem = JsonSchemaTransformer.transform(raw, { provider: "gemini" });
    expect("additionalProperties" in gem).toBe(false);
    expect("anyOf" in ((gem["properties"] as Record<string, Record<string, unknown>>)["item"]!)).toBe(true);

    expect(normalizeToolArguments('{"k": 1}')).toEqual({ k: 1 });
    expect(normalizeToolArguments({ k: 1 })).toEqual({ k: 1 });

    const guards = new SchemaFlowPostGuards({
      validIds: new Set(["ORD-1"]),
      idField: "order_id",
      sourceCorpus: "Contract states ORD-1 delivered.",
      evidenceField: "evidence",
    });
    expect(guards.check({ order_id: "ORD-999", evidence: "fabricated" })).toHaveLength(2);
  });
});
