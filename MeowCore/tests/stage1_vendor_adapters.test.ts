/**
 * Stage 1 offline contract tests for multi-vendor Model Adapters, reasoning redlines, channels & streaming.
 */

import { describe, expect, it } from "vitest";

import {
  AnthropicMessagesAdapter,
  GeminiGenerateContentAdapter,
  type HttpTransportRequest,
  OpenAIChatAdapter,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  OpenAIResponsesAdapter,
  StreamingToolCallAssembler,
  VendorAdapterConfig,
  cleanMessagesForFallback,
  cleanOptionsForFallback,
  createModelAdapter,
  formatAssistantMessageWithReasoning,
  normalizeFinishReason,
  sanitizeModelParameters,
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Stage 1 Multi-Vendor Model Adapters & Reasoning Parameter Redlines", () => {
  it("enforces GPT-5 / o-series parameter redlines and strict repetition_penalty guard", () => {
    const san = sanitizeModelParameters({
      provider: "openai_compat",
      model: "gpt-5-mini",
      maxTokens: 8,
      temperature: 0.2,
      seed: 123,
      repetitionPenalty: 1.25,
      textVerbosity: "low",
      strictStructuredOrCode: true,
    });
    expect("temperature" in san.wire_params).toBe(false);
    expect("seed" in san.wire_params).toBe(false);
    expect("repetition_penalty" in san.wire_params).toBe(false);
    expect("max_tokens" in san.wire_params).toBe(false);
    expect(san.wire_params["max_completion_tokens"]).toBe(16);
    expect(san.wire_params["verbosity"]).toBe("low");
    expect(san.warnings.some((w) => w.includes("REASONING_MAX_TOKENS_BELOW_4096"))).toBe(true);

    const sanO3 = sanitizeModelParameters({
      provider: "openai_responses",
      model: "o3-mini",
      maxTokens: 512,
      temperature: 0.0,
      topP: 0.9,
      seed: 7,
      enforceReasoningMinTokens: true,
    });
    expect("temperature" in sanO3.wire_params).toBe(false);
    expect("top_p" in sanO3.wire_params).toBe(false);
    expect("seed" in sanO3.wire_params).toBe(false);
    expect(sanO3.wire_params["max_output_tokens"]).toBe(4096);

    expect(() =>
      sanitizeModelParameters({
        provider: "openai_compat",
        model: "gpt-4o-mini",
        repetitionPenalty: 1.3,
        strictStructuredOrCode: true,
        strictReject: true,
      }),
    ).toThrow(/HIGH_REPETITION_PENALTY_FORBIDDEN/);
  });

  it("refuses auto-closing truncated tool JSON on finish_reason=length and strips Harmony/think channels", async () => {
    const captured: Array<Record<string, unknown>> = [];
    const transport = (req: HttpTransportRequest): Response => {
      const body = JSON.parse(req.body) as Record<string, unknown>;
      captured.push(body);
      if (captured.length === 1) {
        return jsonResponse({
          model: "gpt-5",
          choices: [
            {
              finish_reason: "length",
              message: {
                role: "assistant",
                content: "",
                tool_calls: [
                  {
                    id: "call_trunc_1",
                    type: "function",
                    function: { name: "apply_patch", arguments: '{"path": "prod.yaml"' },
                  },
                ],
              },
            },
          ],
          usage: { prompt_tokens: 50, completion_tokens: 16 },
        });
      }
      return jsonResponse({
        model: "deepseek-r1-vllm",
        choices: [
          {
            finish_reason: "stop",
            message: {
              role: "assistant",
              content:
                '<|start|>assistant<|channel|>analysis<|message|>secret scratchpad<|end|>' +
                '<|start|>assistant<|channel|>final<|message|><think>hidden chain</think>{"ok": true}<|return|>',
            },
          },
        ],
        usage: { prompt_tokens: 40, completion_tokens: 30 },
      });
    };

    const cfg = new OpenAICompatibleConfig({
      baseUrl: "https://api.test/v1",
      apiKey: "k",
      model: "gpt-5",
      selfHostedProfile: {
        engine: "vllm",
        chat_template_id: "deepseek-r1-v1",
        eos_tokens: ["<|return|>"],
        stop_token_ids: [151645],
      },
    });
    const adapter = new OpenAICompatibleChatAdapter(cfg, { transport });
    try {
      const r1 = await adapter.complete([{ role: "user", content: "patch" }], {
        model: "gpt-5",
        temperature: 0.0,
        seed: 99,
        maxTokens: 10,
        repetitionPenalty: 1.3,
        responseFormat: { mode: "lark_cfg", grammar: 'start: "SELECT " /[a-z]+/' },
      });
      expect("temperature" in captured[0]!).toBe(false);
      expect("seed" in captured[0]!).toBe(false);
      expect("repetition_penalty" in captured[0]!).toBe(false);
      expect(captured[0]!["max_completion_tokens"]).toBe(16);
      expect(String(captured[0]!["guided_grammar"])).toContain("start:");
      expect(captured[0]!["stop"]).toEqual(["<|return|>"]);
      expect(captured[0]!["stop_token_ids"]).toEqual([151645]);
      // D1 FIX: finish_reason=length MUST NOT auto-close `}`!
      expect(r1.stop_reason).toBe("max_tokens");
      expect(r1.tool_calls[0]?.malformed_json).toBe(true);
      expect(r1.tool_calls[0]?.truncated).toBe(true);
      expect(r1.tool_calls[0]?.arguments).toEqual({});

      const r2 = await adapter.complete([{ role: "user", content: "hi" }], {
        model: "deepseek-r1-vllm",
      });
      expect(r2.content).toBe('{"ok": true}');
      expect(r2.content).not.toContain("secret scratchpad");
      expect(r2.content).not.toContain("hidden chain");
      const kinds = new Set(r2.reasoning_blocks.map((rb) => rb.kind));
      expect(kinds.has("analysis")).toBe(true);
      expect(kinds.has("thinking")).toBe(true);
    } finally {
      await adapter.aclose();
    }
  });

  it("supports OpenAI Responses API (store=false, encrypted reasoning, flat tools, incomplete)", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const transport = (req: HttpTransportRequest): Response => {
      expect(req.path).toBe("/v1/responses");
      const body = JSON.parse(req.body) as Record<string, unknown>;
      seen.push(body);
      if (seen.length === 1) {
        return jsonResponse({
          model: "gpt-5",
          status: "completed",
          output: [
            {
              type: "reasoning",
              id: "rs_1",
              encrypted_content: "enc_blob_abc123",
              summary: [{ type: "summary_text", text: "Checked schema" }],
            },
            {
              type: "function_call",
              call_id: "fc_1",
              name: "lookup_order",
              arguments: '{"order_id": "ORD-1"}',
            },
          ],
          usage: {
            input_tokens: 100,
            output_tokens: 40,
            input_tokens_details: { cached_tokens: 20 },
            output_tokens_details: { reasoning_tokens: 15 },
          },
        });
      }
      return jsonResponse({
        model: "gpt-5",
        status: "incomplete",
        incomplete_details: { reason: "max_output_tokens" },
        output: [
          {
            type: "function_call",
            call_id: "fc_cut",
            name: "write_file",
            arguments: '{"path": "x.py"',
          },
        ],
        usage: { input_tokens: 120, output_tokens: 16 },
      });
    };

    const adapter = new OpenAIResponsesAdapter(
      new VendorAdapterConfig({
        provider: "openai_responses",
        baseUrl: "https://api.test/v1",
        apiKey: "k",
        model: "gpt-5",
        storeResponses: false,
      }),
      { transport },
    );
    try {
      const r1 = await adapter.completeUnified({
        messages: [
          { role: "system", content: "Be precise." },
          { role: "user", content: "Check ORD-1" },
        ],
        tools: [
          {
            name: "lookup_order",
            description: "Lookup order",
            input_schema: {
              type: "object",
              properties: { order_id: { type: "string" } },
              required: ["order_id"],
              additionalProperties: false,
            },
          },
        ],
        response_format: {
          mode: "json_schema",
          name: "OrderOut",
          json_schema: {
            type: "object",
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
            additionalProperties: false,
          },
        },
        text_verbosity: "medium",
        temperature: 0.3,
        seed: 42,
        max_tokens: 12,
        provider_options: { prompt_cache_key: "pck_1" },
      });
      expect(seen[0]!["store"]).toBe(false);
      expect(seen[0]!["include"]).toEqual(["reasoning.encrypted_content"]);
      expect((seen[0]!["text"] as Record<string, unknown>)["verbosity"]).toBe("medium");
      expect(seen[0]!["max_output_tokens"]).toBe(16);
      expect("temperature" in seen[0]!).toBe(false);
      expect(r1.stop_reason).toBe("tool_calls");
      expect(r1.reasoning_blocks[0]?.encrypted_content).toBe("enc_blob_abc123");
      expect(r1.tool_calls[0]?.arguments).toEqual({ order_id: "ORD-1" });

      const r2 = await adapter.completeUnified({
        messages: [
          { role: "user", content: "Check ORD-1" },
          {
            role: "assistant",
            content: "",
            reasoning_blocks: r1.reasoning_blocks,
            tool_calls: r1.tool_calls,
          },
          { role: "tool", content: '{"status": "paid"}', tool_call_id: "fc_1", tool_name: "lookup_order" },
        ],
        max_tokens: 16,
      });
      const inputItems = seen[1]!["input"] as Array<Record<string, unknown>>;
      expect(inputItems.some((it) => it["encrypted_content"] === "enc_blob_abc123")).toBe(true);
      expect(inputItems.some((it) => it["type"] === "function_call_output" && it["call_id"] === "fc_1")).toBe(true);
      expect(r2.stop_reason).toBe("max_tokens");
      expect(r2.tool_calls[0]?.malformed_json).toBe(true);
      expect(r2.tool_calls[0]?.truncated).toBe(true);
    } finally {
      await adapter.aclose();
    }
  });

  it("supports Anthropic Messages API (dict input, is_error, verbatim thinking/redacted_thinking, pause_turn & HTTP 200 refusal)", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const transport = (req: HttpTransportRequest): Response => {
      expect(req.path).toBe("/v1/messages");
      expect(req.headers["x-api-key"]).toBe("ant-key");
      expect(req.headers["anthropic-version"]).toBe("2023-06-01");
      const body = JSON.parse(req.body) as Record<string, unknown>;
      seen.push(body);
      if (seen.length === 1) {
        return jsonResponse({
          model: "claude-sonnet-4-20250514",
          stop_reason: "tool_use",
          content: [
            { type: "thinking", thinking: "Plan step 1", signature: "sig_a1" },
            { type: "redacted_thinking", data: "opaque_redacted_bytes" },
            { type: "tool_use", id: "toolu_1", name: "run_sql", input: { limit: 5 } },
          ],
          usage: { input_tokens: 80, output_tokens: 25, cache_read_input_tokens: 10 },
        });
      }
      if (seen.length === 2) {
        return jsonResponse({
          model: "claude-sonnet-4-20250514",
          stop_reason: "pause_turn",
          content: [{ type: "text", text: "Checkpoint reached." }],
          usage: { input_tokens: 90, output_tokens: 10 },
        });
      }
      return jsonResponse({
        model: "claude-sonnet-4-20250514",
        stop_reason: "refusal",
        content: [{ type: "text", text: "I cannot assist with that." }],
        usage: { input_tokens: 20, output_tokens: 8 },
      });
    };

    const adapter = new AnthropicMessagesAdapter(
      new VendorAdapterConfig({
        provider: "anthropic",
        baseUrl: "https://api.anthropic.com/v1",
        apiKey: "ant-key",
        model: "claude-sonnet-4-20250514",
      }),
      { transport },
    );
    try {
      const r1 = await adapter.completeUnified({
        messages: [
          { role: "system", content: "Strict rules." },
          { role: "user", content: "Query rows" },
        ],
        tools: [
          {
            name: "run_sql",
            description: "Read-only query",
            input_schema: {
              type: "object",
              properties: { limit: { type: "integer" } },
              required: ["limit"],
              additionalProperties: false,
            },
          },
        ],
        response_format: {
          mode: "json_schema",
          name: "Out",
          json_schema: {
            type: "object",
            oneOf: [{ type: "object" }],
            properties: { ok: { type: "boolean" } },
            required: ["ok"],
            additionalProperties: false,
          },
        },
        provider_options: { cache_control: { type: "ephemeral" } },
      });
      const outCfg = seen[0]!["output_config"] as Record<string, Record<string, Record<string, unknown>>>;
      expect("oneOf" in outCfg["format"]!["schema"]!).toBe(false);
      expect(r1.stop_reason).toBe("tool_calls");
      expect(r1.tool_calls[0]?.arguments).toEqual({ limit: 5 });
      expect(r1.reasoning_blocks).toHaveLength(2);
      expect(r1.reasoning_blocks[0]?.signature).toBe("sig_a1");
      expect(r1.reasoning_blocks[1]?.kind).toBe("redacted_thinking");

      const r2 = await adapter.completeUnified({
        messages: [
          { role: "user", content: "Query rows" },
          {
            role: "assistant",
            content: "",
            reasoning_blocks: r1.reasoning_blocks,
            tool_calls: r1.tool_calls,
          },
          { role: "tool", content: "Permission denied", tool_call_id: "toolu_1", tool_name: "run_sql", is_error: true },
        ],
      });
      const wireMsgs2 = seen[1]!["messages"] as Array<Record<string, unknown>>;
      const asstBlocks = wireMsgs2[1]!["content"] as Array<Record<string, unknown>>;
      expect(asstBlocks[0]).toEqual({ type: "thinking", thinking: "Plan step 1", signature: "sig_a1" });
      expect(asstBlocks[1]).toEqual({ type: "redacted_thinking", data: "opaque_redacted_bytes" });
      const toolResMsg = wireMsgs2[2]!;
      expect(toolResMsg["role"]).toBe("user");
      expect((toolResMsg["content"] as Array<Record<string, unknown>>)[0]!["is_error"]).toBe(true);
      expect(r2.stop_reason).toBe("pause_turn");

      const r3 = await adapter.completeUnified({
        messages: [
          { role: "user", content: "Continue" },
          {
            role: "assistant",
            content: r2.content,
            raw_assistant_blocks: r2.raw_assistant_blocks,
            pause_turn_continuation: true,
          },
        ],
      });
      expect(r3.stop_reason).toBe("refusal");
      expect(r3.refusal).not.toBeNull();
      expect(r3.content).toBe("");
      expect(r3.tool_calls).toEqual([]);
    } finally {
      await adapter.aclose();
    }
  });

  it("supports Gemini GenerateContent API (thoughtSignature passback without duplicating functionCall & SAFETY)", async () => {
    const seen: Array<Record<string, unknown>> = [];
    const transport = (req: HttpTransportRequest): Response => {
      expect(req.headers["x-goog-api-key"]).toBe("gem-key");
      expect(req.url).not.toContain("key=");
      const body = JSON.parse(req.body) as Record<string, unknown>;
      seen.push(body);
      if (seen.length === 1) {
        return jsonResponse({
          candidates: [
            {
              finishReason: "STOP",
              content: {
                role: "model",
                parts: [
                  { thought: true, text: "Need lookup", thoughtSignature: "tsig_001" },
                  { functionCall: { name: "fetch_doc", args: { id: "D1" } }, thoughtSignature: "tsig_fc_1" },
                ],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 40, candidatesTokenCount: 12, thoughtsTokenCount: 8 },
        });
      }
      return jsonResponse({
        candidates: [{ finishReason: "SAFETY", content: { role: "model", parts: [] } }],
        usageMetadata: { promptTokenCount: 45, candidatesTokenCount: 0 },
      });
    };

    const adapter = new GeminiGenerateContentAdapter(
      new VendorAdapterConfig({
        provider: "gemini",
        baseUrl: "https://generativelanguage.googleapis.com/v1beta",
        apiKey: "gem-key",
        model: "gemini-2.5-flash",
      }),
      { transport },
    );
    try {
      const r1 = await adapter.completeUnified({
        messages: [
          { role: "system", content: "System guidance" },
          { role: "user", content: "Get D1" },
        ],
        tools: [
          {
            name: "fetch_doc",
            description: "Fetch document",
            input_schema: {
              type: "object",
              properties: { id: { type: "string" } },
              required: ["id"],
              additionalProperties: false,
            },
          },
        ],
      });
      const toolsArr = seen[0]!["tools"] as Array<Record<string, Array<Record<string, Record<string, unknown>>>>>;
      expect("additionalProperties" in toolsArr[0]!["functionDeclarations"]![0]!["parameters"]!).toBe(false);
      expect(r1.stop_reason).toBe("tool_calls");
      expect(r1.tool_calls[0]?.arguments).toEqual({ id: "D1" });
      expect(r1.reasoning_tokens).toBe(8);
      expect(r1.completion_tokens).toBe(20);

      const r2 = await adapter.completeUnified({
        messages: [
          { role: "user", content: "Get D1" },
          { role: "assistant", content: "", reasoning_blocks: r1.reasoning_blocks, tool_calls: r1.tool_calls },
          { role: "tool", content: '{"doc": "ok"}', tool_call_id: "gem_call_1", tool_name: "fetch_doc" },
        ],
      });
      const contents = seen[1]!["contents"] as Array<Record<string, unknown>>;
      const modelParts = contents[1]!["parts"] as Array<Record<string, unknown>>;
      const fcParts = modelParts.filter((p) => "functionCall" in p);
      expect(fcParts).toHaveLength(1);
      expect(fcParts[0]!["thoughtSignature"]).toBe("tsig_fc_1");
      expect(r2.stop_reason).toBe("content_filter");
    } finally {
      await adapter.aclose();
    }
  });

  it("assembles streaming tool calls safely and blocks execution on length-truncated frames", () => {
    const asm = new StreamingToolCallAssembler();
    const ev1 = asm.feedChunk({ choices: [{ delta: { content: "Working..." } }] });
    expect(ev1[0]?.kind).toBe("text_delta");
    expect(
      asm.feedChunk({
        choices: [{ delta: { tool_calls: [{ index: 0, id: "c1", function: { name: "edit", arguments: '{"path":' } }] } }],
      }),
    ).toEqual([]);
    expect(
      asm.feedChunk({
        choices: [{ finish_reason: "tool_calls", delta: { tool_calls: [{ index: 0, function: { arguments: '"a.py"}' } }] } }],
      }),
    ).toEqual([]);
    const doneEvs = asm.finalize();
    expect(doneEvs[0]?.kind).toBe("tool_calls_ready");
    expect(doneEvs[0]?.tool_calls?.[0]?.arguments).toEqual({ path: "a.py" });

    const asm2 = new StreamingToolCallAssembler();
    asm2.feedChunk({
      choices: [{ delta: { tool_calls: [{ index: 0, id: "c2", function: { name: "edit", arguments: '{"path": "a.py"' } }] } }],
    });
    asm2.feedChunk({ choices: [{ finish_reason: "length", delta: {} }] });
    const truncEvs = asm2.finalize();
    expect(truncEvs[0]?.kind).toBe("tool_calls_truncated");
    expect(truncEvs[0]?.tool_calls?.[0]?.truncated).toBe(true);
    expect(truncEvs[0]?.tool_calls?.[0]?.arguments).toEqual({});
  });

  it("normalizes all 6 stop reasons, instantiates all 4 adapters, and cleans fallback state", () => {
    expect(normalizeFinishReason("end_turn")).toBe("stop");
    expect(normalizeFinishReason("tool_use")).toBe("tool_calls");
    expect(normalizeFinishReason("pause_turn")).toBe("pause_turn");
    expect(normalizeFinishReason("requires_action")).toBe("requires_action");
    expect(normalizeFinishReason("incomplete")).toBe("max_tokens");
    expect(normalizeFinishReason("SAFETY")).toBe("content_filter");
    expect(normalizeFinishReason("refusal")).toBe("refusal");

    expect(createModelAdapter("openai_compat", new OpenAICompatibleConfig())).toBeInstanceOf(OpenAIChatAdapter);
    expect(
      createModelAdapter("openai_responses", new VendorAdapterConfig({ provider: "openai_responses" })),
    ).toBeInstanceOf(OpenAIResponsesAdapter);
    expect(
      createModelAdapter("anthropic", new VendorAdapterConfig({ provider: "anthropic" })),
    ).toBeInstanceOf(AnthropicMessagesAdapter);
    expect(
      createModelAdapter("gemini", new VendorAdapterConfig({ provider: "gemini" })),
    ).toBeInstanceOf(GeminiGenerateContentAdapter);

    const [cleanOpts] = cleanOptionsForFallback({ verbosity: "low", encrypted_content: "x", keep: 1 });
    expect(cleanOpts).toEqual({ keep: 1 });

    const cleanMsgs = cleanMessagesForFallback(
      [
        {
          role: "assistant",
          content: "",
          encrypted_content: "enc",
          raw_assistant_blocks: [{ type: "redacted_thinking" }],
          reasoning_blocks: [
            { provider: "anthropic", redacted: true },
            { provider: "openai_responses", redacted: false, text: "ok" },
          ],
          tool_calls: [
            { id: "c1", truncated: true },
            { id: "c2", truncated: false },
          ],
        },
      ],
      "openai_responses",
    );
    expect("encrypted_content" in cleanMsgs[0]!).toBe(false);
    expect((cleanMsgs[0]!["reasoning_blocks"] as unknown[]).length).toBe(1);
    expect((cleanMsgs[0]!["tool_calls"] as Array<Record<string, unknown>>).map((t) => t["id"])).toEqual(["c2"]);

    const sameMsg = formatAssistantMessageWithReasoning(
      {
        content: "done",
        provider: "anthropic",
        model: "claude",
        finish_reason: "pause_turn",
        stop_reason: "pause_turn",
        refusal: null,
        prompt_tokens: 1,
        completion_tokens: 1,
        cached_tokens: 0,
        reasoning_tokens: 0,
        raw_response: {},
        tool_calls: [],
        reasoning_blocks: [
          { provider: "anthropic", kind: "thinking", text: "t1", signature: "s1" },
          { provider: "anthropic", kind: "redacted_thinking", text: "", signature: null, encrypted_content: "enc1", redacted: true },
        ],
      },
      { targetProvider: "anthropic" },
    );
    expect((sameMsg["reasoning_blocks"] as unknown[]).length).toBe(2);
    expect(sameMsg["pause_turn_continuation"]).toBe(true);
  });
});
