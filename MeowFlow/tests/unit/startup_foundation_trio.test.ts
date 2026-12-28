/**
 * Tests for Startup Preflight CLI, ScriptedLLM assertions/faults & PromptRegistry in MeowFlow (JS).
 */

import { describe, expect, it, vi } from "vitest";

import { FaultSpec, VersionedPromptRegistry, createPromptAsset } from "@meowai/core";

import { main as cliMain } from "../../src/cli.js";
import { TransientInfraError } from "../../src/domain/errors.js";
import {
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
} from "../../src/domain/models.js";
import { ScriptedLLM } from "../../src/testing/scripted.js";
import { MeowFlowService } from "../../src/transports/service.js";

describe("Startup Foundation Trio (MeowFlow JS)", () => {
  it("supports FaultSpec injection and built-in assertions on ScriptedLLM", async () => {
    const llm = new ScriptedLLM([
      FaultSpec.overloaded529(),
      FaultSpec.maxTokensTruncation({ partialContent: "partial..." }),
      createModelResponse({
        response_id: "r3",
        provider: "scripted",
        model: "frontier-default",
        message: createMessage({ message_id: "m3", role: "assistant", content: "complete" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 8 }),
      }),
    ]);

    const sysMsg = createMessage({ message_id: "s1", role: "system", content: "Immutable system prompt" });
    const usrMsg = createMessage({ message_id: "u1", role: "user", content: "hello" });

    await expect(
      llm.generate({ model: "frontier-default", messages: [sysMsg, usrMsg] }),
    ).rejects.toBeInstanceOf(TransientInfraError);

    const trunc = await llm.generate({ model: "frontier-default", messages: [sysMsg, usrMsg] });
    expect(trunc.stop_reason).toBe(StopReason.MAX_TOKENS);

    const done = await llm.generate({ model: "frontier-default", messages: [sysMsg, usrMsg] });
    expect(done.stop_reason).toBe(StopReason.COMPLETED);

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
      expect(out["service"]).toBe("meowflow");
    } finally {
      spy.mockRestore();
      if (prevProv === undefined) delete process.env["MEOW_LLM_PROVIDER"];
      else process.env["MEOW_LLM_PROVIDER"] = prevProv;
    }

    const svc = new MeowFlowService();
    try {
      const reg = new VersionedPromptRegistry();
      reg.registerPrompt(
        createPromptAsset({ assetId: "flow_sys", content: "Flow prompt", version: "2.0.0" }),
      );
      const bundle = svc.releaseBundle({ promptRegistry: reg });
      expect(bundle.prompt_sha256).toBe(reg.promptBundleSha256());
    } finally {
      svc.close();
    }
  });
});
