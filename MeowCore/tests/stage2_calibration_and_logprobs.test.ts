import { describe, expect, it } from "vitest";

import {
  CoreTemperatureScaler,
  OpenAIChatAdapter,
  VendorAdapterConfig,
  logsumexpPair,
  softmaxLogprobs,
} from "../src/index.js";

describe("Stage-2 MeowCore calibration and dynamic top_logprobs", () => {
  it("prevents RLHF sharpening by default and reduces ECE on overconfident heldout sets", () => {
    const heldout: Array<readonly [Record<string, number>, string]> = [
      [{ billing: 0.95, debug: 0.05 }, "billing"],
      [{ billing: 0.95, debug: 0.05 }, "debug"],
      [{ billing: 0.92, debug: 0.08 }, "billing"],
      [{ billing: 0.92, debug: 0.08 }, "debug"],
    ];
    const scaler = new CoreTemperatureScaler();
    const report = scaler.fitLabeled(heldout);
    expect(report.best_temperature).toBeGreaterThan(1.0);
    expect(report.nll_after).toBeLessThan(report.nll_before);
    expect(report.ece_after).toBeLessThan(report.ece_before);
    expect(report.sample_count).toBe(4);

    // Underconfident data: default keeps T >= 1.0, allowSharpening permits T < 1.0
    const underconfident: Array<readonly [Record<string, number>, string]> = [
      [{ a: 0.55, b: 0.45 }, "a"],
      [{ a: 0.56, b: 0.44 }, "a"],
      [{ a: 0.54, b: 0.46 }, "a"],
    ];
    const sDef = new CoreTemperatureScaler();
    expect(sDef.fitLabeled(underconfident).best_temperature).toBeGreaterThanOrEqual(1.0);
    const sSharp = new CoreTemperatureScaler();
    expect(
      sSharp.fitLabeled(underconfident, { allowSharpening: true }).best_temperature,
    ).toBeLessThan(1.0);

    const merged = logsumexpPair(Math.log(0.4), Math.log(0.25));
    expect(Math.exp(merged)).toBeCloseTo(0.65, 5);
    const probs = softmaxLogprobs({ A: Math.log(0.8), B: Math.log(0.2) });
    expect(probs["A"]).toBeCloseTo(0.8, 5);
  });

  it("forwards dynamic top_logprobs > 5 and clamps to OpenAI ceiling 20", async () => {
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
              id: "chatcmpl_lp",
              model: "gpt-4o-mini-2024-07-18",
              choices: [
                {
                  index: 0,
                  message: { role: "assistant", content: "A" },
                  finish_reason: "stop",
                },
              ],
              usage: { prompt_tokens: 20, completion_tokens: 1 },
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        },
      },
    );

    try {
      await adapter.completeUnified({
        messages: [{ role: "user", content: "classify" }],
        request_logprobs: true,
        top_logprobs: 12,
      });
      await adapter.completeUnified({
        messages: [{ role: "user", content: "classify" }],
        request_logprobs: true,
        top_logprobs: 50,
      });
      await adapter.completeUnified({
        messages: [{ role: "user", content: "classify" }],
        request_logprobs: true,
        provider_options: { top_logprobs: 9 },
      });
    } finally {
      await adapter.aclose();
    }

    expect(captured[0]!["logprobs"]).toBe(true);
    expect(captured[0]!["top_logprobs"]).toBe(12);
    expect(captured[1]!["top_logprobs"]).toBe(20);
    expect(captured[2]!["top_logprobs"]).toBe(9);
  });
});
