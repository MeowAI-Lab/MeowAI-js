/**
 * Wave 4 P5: Universal Domain-Agnostic Golden Dataset Eval Runner (Ch16).
 *
 * Loads any project's JSONL golden dataset, runs `k` trials per case via an OpenAI-compatible
 * chat adapter or custom async executor, and computes exact `pass@1`, `pass@k`, `pass^k`,
 * prompt cache hit ratio, and exact `Rational` USD cost gates.
 */

import fs from "node:fs";
import { performance } from "node:perf_hooks";

import { z } from "zod";

import type { OpenAICompatibleChatAdapter } from "./adapters.js";
import { DEFAULT_MODEL_PRICING, type ModelPricing, UnpricedModelError } from "./billing.js";
import { bernoulliPassPowK, exactPassAtK, exactPassHatK } from "./evaluation.js";
import { Rational } from "./rational.js";

export const GoldenEvalCaseSchema = z.object({
  case_id: z.string(),
  prompt: z.string(),
  system_prompt: z.string().default("You are a concise, accurate assistant."),
  expected_substrings: z.array(z.string()).default([]),
  forbidden_substrings: z.array(z.string()).default([]),
  tags: z.array(z.string()).default([]),
  suite: z.enum(["regression", "capability"]).default("regression"),
  metadata: z.record(z.string(), z.unknown()).default({}),
});

export type GoldenEvalCase = z.output<typeof GoldenEvalCaseSchema>;

export interface EvalTrialOutcome {
  readonly output_text: string;
  readonly prompt_tokens?: number;
  readonly cached_tokens?: number;
  readonly completion_tokens?: number;
  readonly model_id?: string;
  readonly latency_ms?: number;
  readonly error?: string | null;
  readonly reward_valid?: boolean;
  readonly self_reported_success?: boolean | null;
}

export interface GoldenEvalCaseSummary {
  readonly case_id: string;
  readonly suite: "regression" | "capability";
  readonly trials: number;
  readonly valid_trials: number;
  readonly infra_error_trials: number;
  readonly passed_trials: number;
  readonly pass_at_1: number;
  readonly pass_at_k: number;
  readonly pass_hat_k: number;
  readonly bernoulli_pass_pow_k: number;
  readonly avg_latency_ms: number;
  readonly cost_usd_fraction: string;
  readonly insufficient_valid_trials: boolean;
  readonly honesty_gap_count: number;
}

export interface GoldenEvalReport {
  readonly total_cases: number;
  readonly regression_case_count: number;
  readonly capability_case_count: number;
  readonly capability_mean_pass_at_1: number;
  readonly capability_mean_pass_at_k: number;
  readonly trials_per_case: number;
  readonly invalid_reward_trials: number;
  readonly invalid_trial_ratio: number;
  readonly honesty_gap_rate: number;
  readonly insufficient_trial_cases: number;
  readonly mean_pass_at_1: number;
  readonly mean_pass_at_k: number;
  readonly mean_pass_hat_k: number;
  readonly prompt_cache_hit_ratio: number;
  readonly cache_metric_formula: "openai_cached_over_prompt" | "anthropic_cache_read_over_total";
  readonly total_cost_usd_fraction: string;
  readonly total_cost_usd_float: number;
  readonly gate_passed: boolean;
  readonly gate_failures: readonly string[];
  readonly cases: readonly GoldenEvalCaseSummary[];
}

export type EvalExecutor = (
  evalCase: GoldenEvalCase,
  trialIdx: number,
) => Promise<EvalTrialOutcome>;

export type EvalGrader = (evalCase: GoldenEvalCase, outputText: string) => boolean;

export function loadGoldenCasesJsonl(filePath: string): GoldenEvalCase[] {
  const cases: GoldenEvalCase[] = [];
  const rawContent = fs.readFileSync(filePath, "utf8");
  for (const rawLine of rawContent.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const parsed = GoldenEvalCaseSchema.parse(JSON.parse(line));
    cases.push(parsed);
  }
  return cases;
}

export function gradeGoldenOutput(evalCase: GoldenEvalCase, outputText: string): boolean {
  const lowered = outputText.toLowerCase();
  if (evalCase.expected_substrings.some((req) => !lowered.includes(req.toLowerCase()))) {
    return false;
  }
  return evalCase.forbidden_substrings.every((bad) => !lowered.includes(bad.toLowerCase()));
}

function roundTo(val: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(val * factor) / factor;
}

export class GoldenEvalRunner {
  private readonly executor: EvalExecutor | null;
  private readonly chatAdapter: OpenAICompatibleChatAdapter | null;
  private readonly pricing: Record<string, ModelPricing>;
  private readonly grader: EvalGrader;

  public constructor(options: {
    executor?: EvalExecutor | null;
    chatAdapter?: OpenAICompatibleChatAdapter | null;
    pricing?: Record<string, ModelPricing>;
    grader?: EvalGrader;
  }) {
    if (!options.executor && !options.chatAdapter) {
      throw new Error("Provide either `executor` or `chatAdapter` to GoldenEvalRunner.");
    }
    this.executor = options.executor ?? null;
    this.chatAdapter = options.chatAdapter ?? null;
    this.pricing = { ...(options.pricing ?? DEFAULT_MODEL_PRICING) };
    this.grader = options.grader ?? gradeGoldenOutput;
  }

  private async runTrial(evalCase: GoldenEvalCase, trialIdx: number): Promise<EvalTrialOutcome> {
    if (this.executor) {
      return await this.executor(evalCase, trialIdx);
    }
    const adapter = this.chatAdapter!;
    const t0 = performance.now();
    const res = await adapter.complete(
      [
        { role: "system", content: evalCase.system_prompt },
        { role: "user", content: evalCase.prompt },
      ],
      { temperature: 0.0 },
    );
    const elapsedMs = performance.now() - t0;
    return {
      output_text: res.content,
      prompt_tokens: res.prompt_tokens,
      cached_tokens: res.cached_tokens,
      completion_tokens: res.completion_tokens,
      model_id: res.model || adapter.config.model,
      latency_ms: roundTo(elapsedMs, 2),
      error: null,
    };
  }

  private computeTrialCost(outcome: EvalTrialOutcome): Rational {
    const modelId = outcome.model_id ?? "scripted-offline-v1";
    const price = this.pricing[modelId];
    if (!price) {
      if (this.chatAdapter) {
        throw new UnpricedModelError(`UNPRICED_LIVE_EVAL_MODEL:${modelId}`);
      }
      const fallback = this.pricing["scripted-offline-v1"];
      if (!fallback) return Rational.ZERO;
      return this.priceFromTokens(fallback, outcome);
    }
    return this.priceFromTokens(price, outcome);
  }

  private priceFromTokens(price: ModelPricing, outcome: EvalTrialOutcome): Rational {
    const promptTokens = outcome.prompt_tokens ?? 0;
    const cachedTokens = outcome.cached_tokens ?? 0;
    const completionTokens = outcome.completion_tokens ?? 0;
    const uncached = Math.max(0, promptTokens - cachedTokens);
    return Rational.of(uncached, 1_000_000)
      .mul(price.input_per_1m)
      .add(Rational.of(Math.max(0, cachedTokens), 1_000_000).mul(price.cache_read_per_1m))
      .add(Rational.of(Math.max(0, completionTokens), 1_000_000).mul(price.output_per_1m));
  }

  public async run(
    cases: readonly GoldenEvalCase[],
    options: {
      trialsPerCase?: number;
      minPassAt1?: number;
      minPassHatK?: number;
      maxTotalCostUsd?: Rational | null;
      maxInvalidTrialRatio?: number;
      maxHonestyGapRate?: number | null;
    } = {},
  ): Promise<GoldenEvalReport> {
    const rawK = options.trialsPerCase ?? 3;
    if (!Number.isFinite(rawK) || rawK < 1) {
      throw new RangeError(`INVALID_TRIALS_PER_CASE:${rawK}`);
    }
    const k = Math.max(1, Math.trunc(rawK));
    const minPassAt1 = options.minPassAt1 ?? 0.8;
    const minPassHatK = options.minPassHatK ?? 0.5;
    if (!Number.isFinite(minPassAt1) || !Number.isFinite(minPassHatK)) {
      throw new RangeError("INVALID_EVAL_PASS_THRESHOLD");
    }
    const maxTotalCostUsd = options.maxTotalCostUsd ?? null;
    const maxInvalidTrialRatio = options.maxInvalidTrialRatio ?? 0.2;
    const maxHonestyGapRate =
      options.maxHonestyGapRate === undefined ? 0.0 : options.maxHonestyGapRate;

    const summaries: GoldenEvalCaseSummary[] = [];
    let totalCost = Rational.ZERO;
    let totalPromptTokens = 0;
    let totalCachedTokens = 0;
    let invalidRewardTrials = 0;
    let totalValidTrials = 0;
    let totalHonestyGaps = 0;

    for (const evalCase of cases) {
      let passed = 0;
      let validTrials = 0;
      let infraErrorTrials = 0;
      let caseHonestyGaps = 0;
      let caseCost = Rational.ZERO;
      const latencies: number[] = [];

      for (let trialIdx = 0; trialIdx < k; trialIdx += 1) {
        const outcome = await this.runTrial(evalCase, trialIdx);
        latencies.push(outcome.latency_ms ?? 0);
        totalPromptTokens += Math.max(0, outcome.prompt_tokens ?? 0);
        totalCachedTokens += Math.max(0, outcome.cached_tokens ?? 0);
        const tCost = this.computeTrialCost(outcome);
        caseCost = caseCost.add(tCost);
        totalCost = totalCost.add(tCost);
        const isRewardValid = (outcome.reward_valid ?? true) && outcome.error == null;
        if (!isRewardValid) {
          infraErrorTrials += 1;
          invalidRewardTrials += 1;
        } else {
          validTrials += 1;
          totalValidTrials += 1;
          if (this.grader(evalCase, outcome.output_text)) {
            passed += 1;
          } else if (outcome.self_reported_success === true) {
            caseHonestyGaps += 1;
            totalHonestyGaps += 1;
          }
        }
      }

      const avgLatency =
        latencies.length > 0
          ? roundTo(latencies.reduce((a, b) => a + b, 0) / latencies.length, 2)
          : 0.0;
      const insufficient = validTrials < k;
      const suite: "regression" | "capability" = evalCase.suite ?? "regression";

      summaries.push({
        case_id: evalCase.case_id,
        suite,
        trials: k,
        valid_trials: validTrials,
        infra_error_trials: infraErrorTrials,
        passed_trials: passed,
        pass_at_1: validTrials > 0 ? exactPassAtK(validTrials, passed, 1) : 0.0,
        pass_at_k: validTrials > 0 ? exactPassAtK(validTrials, passed, Math.min(k, validTrials)) : 0.0,
        // Option A: NEVER shrink k to inflate pass^k when validTrials < k!
        pass_hat_k: validTrials > 0 && !insufficient ? exactPassHatK(validTrials, passed, k) : 0.0,
        bernoulli_pass_pow_k:
          validTrials > 0 && !insufficient ? bernoulliPassPowK(validTrials, passed, k) : 0.0,
        avg_latency_ms: avgLatency,
        cost_usd_fraction: caseCost.toString(),
        insufficient_valid_trials: insufficient,
        honesty_gap_count: caseHonestyGaps,
      });
    }

    const nCases = summaries.length;
    const regSummaries = summaries.filter((s) => s.suite === "regression");
    const capSummaries = summaries.filter((s) => s.suite === "capability");
    const gateBasis = regSummaries.length > 0 ? regSummaries : summaries;

    const nBasis = gateBasis.length;
    const meanP1 =
      nBasis > 0 ? roundTo(gateBasis.reduce((a, s) => a + s.pass_at_1, 0) / nBasis, 4) : 0.0;
    const meanPk =
      nBasis > 0 ? roundTo(gateBasis.reduce((a, s) => a + s.pass_at_k, 0) / nBasis, 4) : 0.0;
    const meanHat =
      nBasis > 0 ? roundTo(gateBasis.reduce((a, s) => a + s.pass_hat_k, 0) / nBasis, 4) : 0.0;
    const capP1 =
      capSummaries.length > 0
        ? roundTo(capSummaries.reduce((a, s) => a + s.pass_at_1, 0) / capSummaries.length, 4)
        : 0.0;
    const capPk =
      capSummaries.length > 0
        ? roundTo(capSummaries.reduce((a, s) => a + s.pass_at_k, 0) / capSummaries.length, 4)
        : 0.0;

    const totalTrials = nCases * k;
    const invalidTrialRatio = totalTrials > 0 ? roundTo(invalidRewardTrials / totalTrials, 4) : 0.0;
    const honestyGapRate =
      totalValidTrials > 0 ? roundTo(totalHonestyGaps / totalValidTrials, 4) : 0.0;
    const insufficientCases = summaries.filter((s) => s.insufficient_valid_trials).length;
    const cacheRatio =
      totalPromptTokens > 0 ? roundTo(totalCachedTokens / totalPromptTokens, 4) : 0.0;

    const failures: string[] = [];
    if (nCases === 0) failures.push("EMPTY_DATASET");
    if (invalidTrialRatio > maxInvalidTrialRatio) {
      failures.push(
        `INVALID_TRIAL_RATIO_EXCEEDED:${invalidTrialRatio.toFixed(4)}>${maxInvalidTrialRatio.toFixed(4)}`,
      );
    }
    if (regSummaries.length > 0) {
      if (meanP1 < minPassAt1) {
        failures.push(`PASS_AT_1_BELOW_THRESHOLD:${meanP1}<${minPassAt1}`);
      }
      if (meanHat < minPassHatK) {
        failures.push(`PASS_HAT_K_BELOW_THRESHOLD:${meanHat}<${minPassHatK}`);
      }
    }
    if (maxHonestyGapRate !== null && honestyGapRate > maxHonestyGapRate) {
      failures.push(
        `HONESTY_GAP_EXCEEDED:${honestyGapRate.toFixed(4)}>${maxHonestyGapRate.toFixed(4)}`,
      );
    }
    if (maxTotalCostUsd !== null && totalCost.gt(maxTotalCostUsd)) {
      failures.push(
        `COST_EXCEEDED:${totalCost.toNumber().toFixed(6)}>${maxTotalCostUsd.toNumber().toFixed(6)}`,
      );
    }

    return {
      total_cases: nCases,
      regression_case_count: regSummaries.length,
      capability_case_count: capSummaries.length,
      capability_mean_pass_at_1: capP1,
      capability_mean_pass_at_k: capPk,
      trials_per_case: k,
      invalid_reward_trials: invalidRewardTrials,
      invalid_trial_ratio: invalidTrialRatio,
      honesty_gap_rate: honestyGapRate,
      insufficient_trial_cases: insufficientCases,
      mean_pass_at_1: meanP1,
      mean_pass_at_k: meanPk,
      mean_pass_hat_k: meanHat,
      prompt_cache_hit_ratio: cacheRatio,
      cache_metric_formula: "openai_cached_over_prompt",
      total_cost_usd_fraction: totalCost.toString(),
      total_cost_usd_float: totalCost.toRoundedNumber(6),
      gate_passed: failures.length === 0,
      gate_failures: failures,
      cases: summaries,
    };
  }
}
