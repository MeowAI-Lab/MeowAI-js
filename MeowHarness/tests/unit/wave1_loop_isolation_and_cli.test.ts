/**
 * Wave 1 Tests for MeowHarness: Per-Run Isolation, Paired Tool Errors, Real Loop Service & CLI Flags.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  PermissionTier,
  Principal,
  PureHarnessLoop,
  ScriptedLLM,
  ScriptedTool,
  StopReason,
  ToolResultEnvelope,
  ToolSpec,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/index.js";
import { parseCliArgs } from "../../src/cli.js";
import { createApp } from "../../src/server-entry.js";

function parseRat(raw: string): Rational {
  if (raw.includes("/")) {
    const [n, d] = raw.split("/");
    return Rational.of(BigInt(n!), BigInt(d!));
  }
  return Rational.fromString(raw);
}

describe("Wave 1 MeowHarness loop isolation, paired tool errors & real loop service", () => {
  it("LOOP-01: enforces per-run budget & FIDES isolation across sequential/concurrent tenants", async () => {
    const readTool = new ScriptedTool(
      new ToolSpec({
        name: "read_ext",
        description: "Read external",
        permission_tier: PermissionTier.L0_READ,
      }),
      [],
      {
        handler: (_args, p) => ToolResultEnvelope.success({ data: `for:${p.tenant_id}` }),
      },
    );
    const egressTool = new ScriptedTool(
      new ToolSpec({
        name: "http_post",
        description: "Outbound post",
        permission_tier: PermissionTier.L0_READ,
      }),
      [],
      {
        handler: () => ToolResultEnvelope.success({ posted: true }),
      },
    );
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          content: "",
          tool_calls: [createToolCall({ call_id: "c1", name: "read_ext", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 100, output_tokens: 20 }),
      }),
      createModelResponse({
        response_id: "r2",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({ message_id: "m2", role: "assistant", content: "Tenant A done" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 100, output_tokens: 20 }),
      }),
      createModelResponse({
        response_id: "r3",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({ message_id: "m3", role: "assistant", content: "Tenant B done" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 50, output_tokens: 10 }),
      }),
    ]);

    const loop = new PureHarnessLoop({ llm, tools: [readTool, egressTool] });
    const pA = new Principal({
      tenant_id: "tenant_a",
      user_id: "u_a",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const pB = new Principal({
      tenant_id: "tenant_b",
      user_id: "u_b",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });

    const resA = await loop.arun({ userInput: "Task A", principal: pA, sessionId: "s_a" });
    const resB = await loop.arun({ userInput: "Task B", principal: pB, sessionId: "s_b" });

    const spendA = parseRat(resA.exact_usd_spent);
    const spendB = parseRat(resB.exact_usd_spent);
    expect(spendA.gt(Rational.ZERO)).toBe(true);
    expect(spendB.gt(Rational.ZERO)).toBe(true);
    expect(spendB.lt(spendA)).toBe(true);
    expect(loop.fides.current_taint.integrity).toBe("trusted");
  });

  it("LOOP-02: governed tool denial returns paired error ToolResult without crashing", async () => {
    const l3Tool = new ScriptedTool(
      new ToolSpec({
        name: "drop_db",
        description: "L3 forbidden",
        permission_tier: PermissionTier.L3_FORBIDDEN,
      }),
    );
    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r_call",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({
          message_id: "m_call",
          role: "assistant",
          content: "Attempting forbidden action",
          tool_calls: [createToolCall({ call_id: "tc_bad_1", name: "drop_db", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 50, output_tokens: 15 }),
      }),
      createModelResponse({
        response_id: "r_rec",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({
          message_id: "m_recover",
          role: "assistant",
          content: "Understood, action was denied by policy.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 60, output_tokens: 20 }),
      }),
    ]);

    const loop = new PureHarnessLoop({ llm, tools: [l3Tool] });
    const p = new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });
    const res = await loop.arun({
      userInput: "Clean database",
      principal: p,
      sessionId: "s_pair",
    });

    expect(res.stop_reason).toBe(StopReason.COMPLETED);
    const toolMsgs = res.messages.filter((m) => m.role === "tool");
    expect(toolMsgs).toHaveLength(1);
    expect(toolMsgs[0]!.tool_result?.call_id).toBe("tc_bad_1");
    expect(toolMsgs[0]!.tool_result?.is_error).toBe(true);
  });

  it("W1-04: service drives real 2-step PureHarnessLoop and CLI accepts --host/--port & positional args", async () => {
    const parsedFlags = parseCliArgs(["serve", "--host", "127.0.0.1", "--port", "8090"]);
    expect(parsedFlags.optHost).toBe("127.0.0.1");
    expect(parsedFlags.optPort).toBe(8090);

    const parsedPos = parseCliArgs(["serve", "0.0.0.0", "8091"]);
    expect(parsedPos.posHost).toBe("0.0.0.0");
    expect(parsedPos.posPort).toBe(8091);

    // --flag=value splitting, missing value rejection & invalid positional port rejection
    const parsedEq = parseCliArgs([
      "serve",
      "--host=0.0.0.0",
      "--port=8092",
      "--sqlite-path=/tmp/eq=db.sqlite",
    ]);
    expect(parsedEq.optHost).toBe("0.0.0.0");
    expect(parsedEq.optPort).toBe(8092);
    expect(parsedEq.sqlitePath).toBe("/tmp/eq=db.sqlite");
    expect(parseCliArgs(["run", "--prompt=a=b", "--output-format=text"]).prompt).toBe("a=b");
    expect(parseCliArgs(["info"]).command).toBe("info");
    expect(
      parseCliArgs(["mcp-stdio", "--sqlite-path=/tmp/mcp.db"]).sqlitePath,
    ).toBe("/tmp/mcp.db");
    const parsedRunShort = parseCliArgs([
      "run",
      "-p",
      "short prompt",
      "--permission-mode",
      "plan",
    ]);
    expect(parsedRunShort.prompt).toBe("short prompt");
    expect(parsedRunShort.permissionMode).toBe("plan");
    expect(() => parseCliArgs(["serve", "--host"])).toThrow(/Missing value/);
    expect(() => parseCliArgs(["serve", "0.0.0.0", "notaport"])).toThrow(/Invalid port/);
    expect(() => parseCliArgs(["run", "--bogus-flag"])).toThrow(/Unknown run option/);

    // Hallucinated prototype tool name ("toString") must return paired UNKNOWN_TOOL without crashing
    const protoLlm = new ScriptedLLM([
      createModelResponse({
        response_id: "r_proto",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({
          message_id: "m_proto",
          role: "assistant",
          tool_calls: [createToolCall({ call_id: "tc_proto", name: "toString", arguments: {} })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "r_proto_end",
        provider: "anthropic",
        model: "claude-4-sonnet",
        message: createMessage({
          message_id: "m_proto_end",
          role: "assistant",
          content: "Handled unknown tool safely.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 25, output_tokens: 10 }),
      }),
    ]);
    const protoLoop = new PureHarnessLoop({ llm: protoLlm, tools: [] });
    const protoRes = await protoLoop.arun({
      userInput: "test proto",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      sessionId: "s_proto",
    });
    expect(protoRes.stop_reason).toBe(StopReason.COMPLETED);
    const protoToolMsg = protoRes.messages.find((m) => m.role === "tool");
    expect(protoToolMsg?.tool_result?.envelope.error_code).toBe("UNKNOWN_TOOL");

    const app = createApp();
    try {
      const headers = { authorization: "Bearer dev-eng-token" };
      const r = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { prompt: "check harness status" },
        headers,
      });
      expect(r.statusCode).toBe(200);
      const body = r.json() as Record<string, unknown>;
      expect(body["status"]).toBe("completed");
      expect(Number(body["steps_used"])).toBeGreaterThanOrEqual(2);
      expect(String(body["answer"])).not.toContain("[MeowHarness:");

      const stream = await app.inject({
        method: "GET",
        url: `/v1/runs/${String(body["run_id"])}/stream`,
        headers,
      });
      expect(stream.statusCode).toBe(200);
      expect(stream.body).toContain("event: tool_executed");
    } finally {
      await app.close();
    }
  });
});
