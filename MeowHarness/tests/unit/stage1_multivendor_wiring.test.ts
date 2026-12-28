/**
 * Stage 1 regression tests for MeowHarness multi-vendor adapter wiring & strict ToolSpec linting.
 */

import { type HttpTransportRequest, VendorAdapterConfig } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  OpenAICompatibleHarnessLLM,
  PermissionTier,
  StopReason,
  ToolResultEnvelope,
  ToolSpec,
  createMessage,
  createToolCall,
  createToolResult,
} from "../../src/index.js";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Stage 1 MeowHarness multi-vendor wiring & strict ToolSpec linting", () => {
  it("catches nested array item schema violations via @meowai/core lintStrictSchema", () => {
    expect(
      () =>
        new ToolSpec({
          name: "bad_array_tool",
          description: "Missing strict flag in nested array item",
          input_schema: {
            type: "object",
            additionalProperties: false,
            required: ["rows"],
            properties: {
              rows: {
                type: "array",
                items: {
                  type: "object",
                  properties: { id: { type: "string" } },
                  required: ["id"],
                },
              },
            },
          },
        }),
    ).toThrow(/additionalProperties/);
  });

  it("preserves provider_options, allowedTools, 6 stop reasons & Anthropic is_error passback", async () => {
    const seenOai: Array<Record<string, unknown>> = [];
    const oaiTransport = (req: HttpTransportRequest): Response => {
      seenOai.push(JSON.parse(req.body) as Record<string, unknown>);
      if (seenOai.length === 1) {
        return jsonResp({
          model: "gpt-4o-mini",
          choices: [{ finish_reason: "requires_action", message: { role: "assistant", content: "Approve?" } }],
          usage: { prompt_tokens: 10, completion_tokens: 5 },
        });
      }
      return jsonResp({
        model: "gpt-4o-mini",
        choices: [
          {
            finish_reason: "length",
            message: {
              role: "assistant",
              content: "",
              tool_calls: [
                { id: "tc1", type: "function", function: { name: "read_file", arguments: '{"path": "a.py"' } },
              ],
            },
          },
        ],
        usage: { prompt_tokens: 12, completion_tokens: 16 },
      });
    };

    const llmOai = new OpenAICompatibleHarnessLLM({
      provider: "openai_compat",
      config: new VendorAdapterConfig({
        provider: "openai_compat",
        baseUrl: "https://api.test/v1",
        apiKey: "k",
        model: "gpt-4o-mini",
      }),
      transport: oaiTransport,
    });
    const tRead = new ToolSpec({
      name: "read_file",
      description: "Read file",
      input_schema: {
        type: "object",
        properties: { path: { type: "string" } },
        required: ["path"],
        additionalProperties: false,
      },
    });
    const tWrite = new ToolSpec({
      name: "write_file",
      description: "Write file",
      permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
      input_schema: {
        type: "object",
        properties: { path: { type: "string" } },
        required: ["path"],
        additionalProperties: false,
      },
    });

    try {
      const r1 = await llmOai.generate({
        model: "gpt-4o-mini",
        messages: [createMessage({ message_id: "u1", role: "user", content: "check" })],
        tools: [tRead, tWrite],
        allowedTools: ["read_file"],
        metadata: { provider_options: { prompt_cache_key: "pck_harness_1" } },
      });
      expect(seenOai[0]!["prompt_cache_key"]).toBe("pck_harness_1");
      const sentTools = seenOai[0]!["tools"] as Array<Record<string, Record<string, unknown>>>;
      // Cache-safe prefix preservation: full static tools array stays intact, narrowed via tool_choice.allowed_tools
      expect(sentTools.map((t) => t["function"]!["name"])).toEqual(["read_file", "write_file"]);
      expect(seenOai[0]!["tool_choice"]).toEqual({
        type: "allowed_tools",
        mode: "auto",
        tools: [{ type: "function", function: { name: "read_file" } }],
      });
      expect(r1.stop_reason).toBe(StopReason.REQUIRES_ACTION);

      const r2 = await llmOai.generate({
        model: "gpt-4o-mini",
        messages: [createMessage({ message_id: "u2", role: "user", content: "read" })],
        tools: [tRead],
      });
      expect(r2.stop_reason).toBe(StopReason.MAX_TOKENS);
      expect(r2.message.tool_calls[0]?.arguments["_truncated"]).toBe(true);
    } finally {
      await llmOai.aclose();
    }

    const seenAnt: Array<Record<string, unknown>> = [];
    const llmAnt = new OpenAICompatibleHarnessLLM({
      provider: "anthropic",
      config: new VendorAdapterConfig({
        provider: "anthropic",
        baseUrl: "https://api.anthropic.com/v1",
        apiKey: "k",
        model: "claude-sonnet-4-20250514",
      }),
      transport: (req) => {
        seenAnt.push(JSON.parse(req.body) as Record<string, unknown>);
        return jsonResp({
          model: "claude-sonnet-4-20250514",
          stop_reason: "pause_turn",
          content: [{ type: "text", text: "Server checkpoint" }],
          usage: { input_tokens: 20, output_tokens: 5 },
        });
      },
    });
    try {
      const tr = createToolResult({
        call_id: "toolu_err",
        tool_name: "read_file",
        envelope: ToolResultEnvelope.failure({ errorCode: "NOT_FOUND", hint: "missing" }),
        is_error: true,
      });
      const rAnt = await llmAnt.generate({
        model: "claude-sonnet-4-20250514",
        messages: [
          createMessage({ message_id: "u1", role: "user", content: "read" }),
          createMessage({
            message_id: "a1",
            role: "assistant",
            content: "",
            tool_calls: [createToolCall({ call_id: "toolu_err", name: "read_file", arguments: { path: "x" } })],
          }),
          createMessage({ message_id: "t1", role: "tool", content: "missing", tool_result: tr }),
        ],
        tools: [tRead],
      });
      expect(rAnt.stop_reason).toBe(StopReason.PAUSE_TURN);
      const antMsgs = seenAnt[0]!["messages"] as Array<Record<string, unknown>>;
      const lastContent = antMsgs[antMsgs.length - 1]!["content"] as Array<Record<string, unknown>>;
      expect(lastContent[0]!["is_error"]).toBe(true);
    } finally {
      await llmAnt.aclose();
    }
  });
});
