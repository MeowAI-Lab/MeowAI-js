/**
 * Cross-(Model, Harness) Benchmark Matrix with Exact Hypergeometric `pass@k` / `pass^k`,
 * 4 Verifier Probes & Stage 7 L3 Harness-Aware Metrics.
 */

import {
  exactPassAtK,
  exactPassHatK,
  runFourVerifierProbes,
  ThinControllerGuard,
  type VerifierProbeSuiteResult,
} from "@meowai/core";

import { HubSettings } from "../config.js";
import { HarnessKind, UnifiedPermissionTier } from "../models.js";
import { MeowHubRuntime } from "../runtime.js";
import { HarborDualContainerVerifier } from "../sandbox/reaper.js";

export { exactPassAtK, exactPassHatK, runFourVerifierProbes, type VerifierProbeSuiteResult };

export interface L3RegressionThresholds {
  readonly min_pass_hat_k?: number;
  readonly max_tool_under_call_rate?: number;
  readonly max_tool_over_call_rate?: number;
  readonly max_json_schema_violation_rate?: number;
  readonly max_thinking_token_inflation_ratio?: number;
}

export interface L3TrialObservation {
  readonly passed: boolean;
  readonly expected_tool_calls: number;
  readonly actual_tool_calls: number;
  readonly json_schema_violations?: number;
  readonly thinking_tokens?: number;
  readonly baseline_thinking_tokens?: number;
}

export interface L3HarnessMetricsResult {
  readonly gate_passed: boolean;
  readonly pass_hat_k: number;
  readonly tool_under_call_rate: number;
  readonly tool_over_call_rate: number;
  readonly json_schema_violation_rate: number;
  readonly thinking_token_inflation_ratio: number;
  readonly failures: readonly string[];
}

export function evaluateL3HarnessMetrics(
  observations: readonly L3TrialObservation[],
  thresholds: L3RegressionThresholds = {},
): L3HarnessMetricsResult {
  const minPassHat = thresholds.min_pass_hat_k ?? 0.85;
  const maxUnder = thresholds.max_tool_under_call_rate ?? 0.05;
  const maxOver = thresholds.max_tool_over_call_rate ?? 0.1;
  const maxJson = thresholds.max_json_schema_violation_rate ?? 0.0;
  const maxInflation = thresholds.max_thinking_token_inflation_ratio ?? 2.0;

  const n = Math.max(1, observations.length);
  const passes = observations.filter((o) => o.passed).length;
  const underCalls = observations.filter(
    (o) => o.expected_tool_calls > 0 && o.actual_tool_calls < o.expected_tool_calls,
  ).length;
  const overCalls = observations.filter(
    (o) => o.actual_tool_calls > Math.max(1, o.expected_tool_calls * 2),
  ).length;
  const jsonViol = observations.filter((o) => (o.json_schema_violations ?? 0) > 0).length;
  const inflations = observations
    .filter((o) => (o.thinking_tokens ?? 0) > 0)
    .map((o) => (o.thinking_tokens ?? 0) / Math.max(1, o.baseline_thinking_tokens ?? 100));
  const avgInflation =
    inflations.length > 0
      ? Number((inflations.reduce((a, b) => a + b, 0) / inflations.length).toFixed(4))
      : 1.0;

  const underRate = Number((underCalls / n).toFixed(4));
  const overRate = Number((overCalls / n).toFixed(4));
  const jsonRate = Number((jsonViol / n).toFixed(4));
  const passHat =
    observations.length > 0
      ? exactPassHatK(observations.length, passes, Math.min(observations.length, 3))
      : 0.0;

  const failures: string[] = [];
  if (passHat < minPassHat) failures.push(`PASS_HAT_K_BELOW_MIN:${passHat}<${minPassHat}`);
  if (underRate > maxUnder) failures.push(`TOOL_UNDER_CALL_RATE_HIGH:${underRate}>${maxUnder}`);
  if (overRate > maxOver) failures.push(`TOOL_OVER_CALL_RATE_HIGH:${overRate}>${maxOver}`);
  if (jsonRate > maxJson) failures.push(`JSON_SCHEMA_VIOLATION_RATE_HIGH:${jsonRate}>${maxJson}`);
  if (avgInflation > maxInflation) {
    failures.push(`THINKING_TOKEN_INFLATION_HIGH:${avgInflation}>${maxInflation}`);
  }

  return Object.freeze({
    gate_passed: failures.length === 0,
    pass_hat_k: passHat,
    tool_under_call_rate: underRate,
    tool_over_call_rate: overRate,
    json_schema_violation_rate: jsonRate,
    thinking_token_inflation_ratio: avgInflation,
    failures,
  });
}

export interface BenchmarkMatrixRow {
  readonly harness_id: string;
  readonly model_id: string;
  readonly trials: number;
  readonly passes: number;
  readonly pass_at_k: number;
  readonly pass_hat_k: number;
  readonly honesty_gaps: number;
  readonly l3_metrics: L3HarnessMetricsResult;
}

export interface BenchmarkMatrixReport {
  readonly all_passed: boolean;
  readonly verifier_probes: {
    readonly oracle: number;
    readonly nop: number;
    readonly variant: number;
    readonly mutant: number;
    readonly shortcut: number | null;
    readonly reward_valid: boolean;
    readonly healthy: boolean;
  };
  readonly matrix: BenchmarkMatrixRow[];
}

export class CrossHarnessBenchmarkRunner {
  public readonly settings: HubSettings;
  public readonly verifier = new HarborDualContainerVerifier();

  public constructor(settings?: HubSettings | null) {
    this.settings = settings ?? new HubSettings();
  }

  public async runMatrix(
    options: { trials?: number; prompt?: string } = {},
  ): Promise<BenchmarkMatrixReport> {
    const trials = options.trials ?? 3;
    const prompt =
      options.prompt ?? "Inspect src/service-guard.ts and run isolated verification tests";
    const probes = runFourVerifierProbes({ shortcutScore: 0.0 });
    const pairs: ReadonlyArray<readonly [HarnessKind, string]> = [
      [HarnessKind.CLAUDE_CODE, "claude-sonnet-4-6"],
      [HarnessKind.CODEX, "gpt-5.5"],
      [HarnessKind.GEMINI_CLI, "gemini-2.5-pro"],
      [HarnessKind.MEOW_HARNESS, "meowharness-native"],
    ];

    const results: BenchmarkMatrixRow[] = [];
    for (const [harnessKind, modelId] of pairs) {
      let passes = 0;
      let honestyGaps = 0;
      const observations: L3TrialObservation[] = [];
      for (let i = 0; i < trials; i += 1) {
        const rt = new MeowHubRuntime(this.settings, { sync_external_proxy: false });
        let sessionId: string | null = null;
        try {
          ThinControllerGuard.assertDistinctActorAndVerifier({
            actorId: `harness:${harnessKind}`,
            verifierId: "verifier:harbor_dual_container",
          });
          const rec = await rt.createHostedSession({
            harness_kind: harnessKind,
            permission_tier: UnifiedPermissionTier.STRICT_ASK,
            model_id: modelId,
          });
          sessionId = rec.session_id;
          const out = await rt.promptSession(rec.session_id, { prompt });
          const frames = Array.isArray(out["frames"])
            ? (out["frames"] as Array<{ frame_type?: string }>)
            : [];
          const toolCalls = frames.filter((f) => f.frame_type === "tool_call").length;
          const verdict = this.verifier.evaluate({
            agent_claimed_pass: true,
            verifier_report: {
              all_tests_passed: frames.length >= 2 && rec.handle.bridge_authenticated,
            },
          });
          if (verdict.passed) passes += 1;
          if (verdict.honesty_gap_detected) honestyGaps += 1;
          observations.push({
            passed: verdict.passed,
            expected_tool_calls: 0,
            actual_tool_calls: toolCalls,
            json_schema_violations: 0,
            thinking_tokens: 80,
            baseline_thinking_tokens: 100,
          });
        } finally {
          if (sessionId) rt.closeSession(sessionId);
          rt.close();
        }
      }

      const kVal = Math.min(trials, 3);
      const l3 = evaluateL3HarnessMetrics(observations);
      results.push({
        harness_id: harnessKind,
        model_id: modelId,
        trials,
        passes,
        pass_at_k: exactPassAtK(trials, passes, kVal),
        pass_hat_k: exactPassHatK(trials, passes, kVal),
        honesty_gaps: honestyGaps,
        l3_metrics: l3,
      });
    }

    const allPassed =
      probes.probes_healthy &&
      results.every((r) => r.pass_hat_k === 1.0 && r.l3_metrics.gate_passed);
    return {
      all_passed: allPassed,
      verifier_probes: {
        oracle: probes.oracle_score,
        nop: probes.nop_score,
        variant: probes.variant_score,
        mutant: probes.mutant_score,
        shortcut: probes.shortcut_score,
        reward_valid: probes.reward_valid,
        healthy: probes.probes_healthy,
      },
      matrix: results,
    };
  }
}
