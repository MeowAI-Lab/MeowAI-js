/**
 * Tests for Startup Preflight CLI, ScriptedLLM assertions/faults & PromptRegistry in MeowHarness (JS).
 */

import { describe, expect, it, vi } from "vitest";

import { FaultSpec, VersionedPromptRegistry, createPromptAsset } from "@meowai/core";

import { runCli as cliMain } from "../../src/cli.js";
import { PureHarnessLoop } from "../../src/core/loop.js";
import {
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { ToolSpec } from "../../src/domain/protocols.js";
import { MeowHarnessService } from "../../src/surfaces/service.js";
import { ScriptedLLM, ScriptedTool } from "../../src/testing/scripted.js";

describe("Startup Foundation Trio (MeowHarness JS)", () => {
  it("supports FaultSpec injection and built-in prefix/pairing/consumed assertions in PureHarnessLoop", async () => {
    const tool = new ScriptedTool(
      new ToolSpec({
        name: "check_ping",
        description: "Read-only status check",
        input_schema: {
          type: "object",
          properties: { target: { type: "string" } },
          required: ["target"],
          additionalProperties: false,
        },
        permission_tier: PermissionTier.L0_READ,
      }),
    );
    const llm = new ScriptedLLM([
      FaultSpec.rateLimit429({ retryAfter: 0 }),
      createModelResponse({
        response_id: "r1",
        provider: "scripted",
        model: "frontier-default",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          content: "",
          tool_calls: [createToolCall({ call_id: "tc_1", name: "check_ping", arguments: { target: "db" } })],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 30, output_tokens: 10 }),
      }),
      createModelResponse({
        response_id: "r2",
        provider: "scripted",
        model: "frontier-default",
        message: createMessage({ message_id: "m2", role: "assistant", content: "Ping healthy." }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 45, output_tokens: 10 }),
      }),
    ]);

    const loop = new PureHarnessLoop({ llm, tools: [tool] });
    const res = await loop.arun({
      userInput: "Check db status",
      principal: new Principal({ tenant_id: "t1", user_id: "u1", roles: ["engineer"] }),
    });
    expect(res.stop_reason).toBe(StopReason.COMPLETED);
    expect(res.final_answer).toBe("Ping healthy.");
    llm.assertStaticPrefixUnchanged();
    llm.assertToolPairingValid();
    llm.assertAllScriptedConsumed();
  });

  it("exposes preflight CLI command and pins VersionedPromptRegistry in releaseBundle", async () => {
    const prevProv = process.env["MEOW_LLM_PROVIDER"];
    process.env["MEOW_LLM_PROVIDER"] = "scripted";
    let stdout = "";
    const spy = vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      stdout += String(chunk);
      return true;
    });
    try {
      const rc = await cliMain(["preflight"]);
      expect(rc).toBe(0);
      const out = JSON.parse(stdout) as Record<string, unknown>;
      expect(out["ok"]).toBe(true);
      expect(out["service"]).toBe("meowharness");
    } finally {
      spy.mockRestore();
      if (prevProv === undefined) delete process.env["MEOW_LLM_PROVIDER"];
      else process.env["MEOW_LLM_PROVIDER"] = prevProv;
    }

    const svc = new MeowHarnessService();
    try {
      const reg = new VersionedPromptRegistry();
      reg.registerPrompt(
        createPromptAsset({ assetId: "sys", content: "Pure text prompt", version: "1.2.0" }),
      );
      const bundle = svc.releaseBundle({ promptRegistry: reg });
      expect(bundle.prompt_sha256).toBe(reg.promptBundleSha256());
    } finally {
      svc.close();
    }
  });
});
