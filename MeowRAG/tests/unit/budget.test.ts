/**
 * Unit tests for Per-Run Rational Fail-Closed Hard Budget Controller (Ch 17 / Ch 22).
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { BudgetBlockedError, BudgetExceededError } from "../../src/domain/errors.js";
import {
  LLMResponse,
  TokenUsage,
  createLLMRequest,
  createMessage,
  type LLMRequest,
} from "../../src/domain/models.js";
import { DEFAULT_MOCK_PRICING, RunBudgetController } from "../../src/gateway/budget.js";
import { MockLLMProvider } from "../../src/gateway/mock-provider.js";

describe("Per-Run Rational Hard Budget Controller", () => {
  it("computes exact pricing and never double-counts reasoning_tokens", () => {
    const usageWithReasoning = new TokenUsage({
      input_tokens: 1_000,
      cache_read_input_tokens: 2_000,
      output_tokens: 500,
      reasoning_tokens: 400,
    });
    const usageWithoutReasoning = new TokenUsage({
      input_tokens: 1_000,
      cache_read_input_tokens: 2_000,
      output_tokens: 500,
      reasoning_tokens: 0,
    });
    const costA = DEFAULT_MOCK_PRICING.actualCost(usageWithReasoning);
    const costB = DEFAULT_MOCK_PRICING.actualCost(usageWithoutReasoning);
    expect(costA.equals(costB)).toBe(true);
    expect(costA.equals(Rational.fromString("0.0111"))).toBe(true);
    expect(usageWithReasoning.totalContextTokens).toBe(3_000);
  });

  it("enforces worst-case pre-reservation, hard limit, and exact settlement refund", async () => {
    const budget = new RunBudgetController({ limitUsd: "0.02" });
    const res = await budget.reserve({
      modelId: "mock-rag-v1",
      estimatedInputTokens: 500,
      maxOutputTokens: 1_000,
    });
    expect(res.amount.equals(Rational.fromString("0.0165"))).toBe(true);
    expect(budget.reserved.equals(Rational.fromString("0.0165"))).toBe(true);
    expect(budget.remaining.equals(Rational.fromString("0.0035"))).toBe(true);

    await expect(
      budget.reserve({
        modelId: "mock-rag-v1",
        estimatedInputTokens: 500,
        maxOutputTokens: 1_000,
      }),
    ).rejects.toThrow(BudgetExceededError);

    const actual = await budget.settle(
      res,
      new TokenUsage({ input_tokens: 200, output_tokens: 100, reasoning_tokens: 40 }),
    );
    expect(actual.equals(Rational.fromString("0.0021"))).toBe(true);
    expect(budget.reserved.equals(Rational.ZERO)).toBe(true);
    expect(budget.spent.equals(Rational.fromString("0.0021"))).toBe(true);
  });

  it("locks permanently without refund on upstream exception (Fail-Closed)", async () => {
    const budget = new RunBudgetController({ limitUsd: "0.10" });
    const boomHandler = (_req: LLMRequest, _n: number): LLMResponse => {
      throw new Error("upstream provider timed out");
    };
    const provider = new MockLLMProvider({ scriptedHandler: boomHandler });
    const req = createLLMRequest({
      model_id: "mock-rag-v1",
      messages: [createMessage({ role: "user", content: "测试超时" })],
      max_output_tokens: 1000,
    });

    await expect(budget.executeGuarded(provider, req)).rejects.toThrow("upstream provider timed out");
    expect(budget.isBlocked).toBe(true);
    expect(budget.reserved.equals(Rational.ZERO)).toBe(true);
    expect(budget.spent.gt(Rational.ZERO)).toBe(true);

    await expect(budget.executeGuarded(new MockLLMProvider(), req)).rejects.toThrow(
      BudgetBlockedError,
    );
  });

  it("locks permanently without refund on non-completed status", async () => {
    const budget = new RunBudgetController({ limitUsd: "0.10" });
    const incompleteHandler = (_req: LLMRequest, _n: number): LLMResponse =>
      new LLMResponse({ content: "partial...", status: "incomplete", model_id: "mock-rag-v1" });
    const req = createLLMRequest({
      model_id: "mock-rag-v1",
      messages: [createMessage({ role: "user", content: "测试未完成响应" })],
      max_output_tokens: 512,
    });

    await expect(
      budget.executeGuarded(new MockLLMProvider({ scriptedHandler: incompleteHandler }), req),
    ).rejects.toThrow(BudgetBlockedError);

    expect(budget.isBlocked).toBe(true);
    expect(budget.spent.gt(Rational.ZERO)).toBe(true);
  });
});
