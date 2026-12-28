import { describe, expect, it } from "vitest";

import {
  createModelAdapter,
  createModelCapabilities,
  lintStrictSchema,
  ModelCapabilityRegistry,
  OpenAICompatibleConfig,
  resolveModelCapabilities,
  sanitizeModelParameters,
  UNSUPPORTED_STRICT_SCHEMA_KEYWORDS,
} from "../src/index.js";

describe("Stage 2 ModelCapabilities matrix & strict JSON Schema 4-rule lint", () => {
  it("resolves built-in capabilities across OpenAI, Anthropic, Gemini, DeepSeek & 5 slots", () => {
    const o3 = resolveModelCapabilities("openai_compat", "o3-mini");
    expect(o3.is_reasoning_model).toBe(true);
    expect(o3.supports_temperature).toBe(false);
    expect(o3.supports_top_p).toBe(false);
    expect(o3.supports_seed).toBe(false);
    expect(o3.max_tokens_wire_key).toBe("max_completion_tokens");
    expect(o3.min_reasoning_max_tokens).toBe(4096);

    const gpt5Resp = resolveModelCapabilities("openai_responses", "gpt-5");
    expect(gpt5Resp.is_reasoning_model).toBe(true);
    expect(gpt5Resp.supports_temperature).toBe(false);
    expect(gpt5Resp.supports_top_p).toBe(true);
    expect(gpt5Resp.supports_text_verbosity).toBe(true);
    expect(gpt5Resp.supports_lark_cfg).toBe(true);
    expect(gpt5Resp.reasoning_passback_mode).toBe("openai_encrypted_content");
    expect(gpt5Resp.max_tokens_wire_key).toBe("max_output_tokens");

    const claude = resolveModelCapabilities("anthropic", "claude-sonnet-4-20250514");
    expect(claude.supports_temperature).toBe(true);
    expect(claude.reasoning_passback_mode).toBe("anthropic_thinking_signature");

    const gem = resolveModelCapabilities("gemini", "gemini-2.5-pro");
    expect(gem.reasoning_passback_mode).toBe("gemini_thought_signature");
    expect(gem.max_tokens_wire_key).toBe("maxOutputTokens");

    const r1 = resolveModelCapabilities("openai_compat", "deepseek-r1-distill-qwen-32b");
    expect(r1.strips_inline_think_tags).toBe(true);
    expect(r1.reasoning_passback_mode).toBe("reasoning_content");

    expect(resolveModelCapabilities("openai_compat", "text-embedding-3-large").slot).toBe("embedding");
    expect(resolveModelCapabilities("openai_compat", "bge-reranker-v2").slot).toBe("rerank");
    expect(resolveModelCapabilities("openai_compat", "gpt-4o-mini-transcribe").slot).toBe("stt");
    expect(resolveModelCapabilities("openai_compat", "gpt-4o-mini-tts").slot).toBe("tts");
  });

  it("supports custom ModelCapabilityRegistry and sanitizeModelParameters integration", () => {
    const reg = new ModelCapabilityRegistry();
    reg.register(
      createModelCapabilities({
        model_pattern: "custom-reasoner-*",
        provider_family: "openai_compat",
        is_reasoning_model: true,
        supports_temperature: false,
        supports_top_p: false,
        supports_seed: false,
        min_reasoning_max_tokens: 8192,
        max_tokens_wire_key: "max_completion_tokens",
      }),
    );
    const caps = resolveModelCapabilities("openai_compat", "custom-reasoner-v1", reg);
    const sanitized = sanitizeModelParameters({
      provider: "openai_compat",
      model: "custom-reasoner-v1",
      temperature: 0.3,
      topP: 0.8,
      seed: 42,
      maxTokens: 1024,
      enforceReasoningMinTokens: true,
      capabilities: caps,
    });
    expect(sanitized.stripped_params).toContain("temperature");
    expect(sanitized.stripped_params).toContain("top_p");
    expect(sanitized.stripped_params).toContain("seed");
    expect(sanitized.wire_params["max_completion_tokens"]).toBe(8192);

    const adapter = createModelAdapter(
      "anthropic",
      new OpenAICompatibleConfig({ baseUrl: "https://example.invalid", apiKey: "k", model: "claude-sonnet-4" }),
    ) as unknown as { capabilitiesFor: () => { reasoning_passback_mode: string } };
    expect(adapter.capabilitiesFor().reasoning_passback_mode).toBe("anthropic_thinking_signature");

    expect(() => reg.register({ model_pattern: "   " })).toThrow(/non-empty/);
  });

  it("enforces all 4 Strict JSON Schema hard rules in lintStrictSchema", () => {
    expect(UNSUPPORTED_STRICT_SCHEMA_KEYWORDS.has("patternProperties")).toBe(true);

    const arrErrs = lintStrictSchema({ type: "array", items: { type: "string" } });
    expect(arrErrs.some((e) => e.includes("root schema must declare type='object'"))).toBe(true);

    const rootAnyOf = lintStrictSchema({
      type: "object",
      additionalProperties: false,
      properties: {},
      required: [],
      anyOf: [{ type: "object", additionalProperties: false, properties: {}, required: [] }],
    });
    expect(rootAnyOf.some((e) => e.includes("must not use top-level 'anyOf'"))).toBe(true);

    const kwSchema = {
      type: "object",
      additionalProperties: false,
      properties: { x: { type: "string" } },
      required: ["x"],
      patternProperties: { "^s_": { type: "string" } },
    };
    expect(lintStrictSchema(kwSchema).some((e) => e.includes("patternProperties"))).toBe(true);
    expect(lintStrictSchema(kwSchema, { forbidUnsupportedKeywords: false })).toEqual([]);

    expect(
      lintStrictSchema({
        type: "object",
        additionalProperties: false,
        properties: {
          id: { type: "string" },
          note: { anyOf: [{ type: "string" }, { type: "null" }] },
        },
        required: ["id", "note"],
      }),
    ).toEqual([]);
    expect(lintStrictSchema({ type: "string" }, { enforceRootObject: false })).toEqual([]);
  });
});
