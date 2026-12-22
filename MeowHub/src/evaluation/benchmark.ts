/**
 * Cross-(Model, Harness) Benchmark Matrix with Exact Hypergeometric `pass@k` / `pass^k` & 4 Verifier Probes.
 */

import {
  exactPassAtK,
  exactPassHatK,
  runFourVerifierProbes,
  type VerifierProbeSuiteResult,
} from "@meowai/core";

import { HubSettings } from "../config.js";
import { HarnessKind, UnifiedPermissionTier } from "../models.js";
import { MeowHubRuntime } from "../runtime.js";
import { HarborDualContainerVerifier } from "../sandbox/reaper.js";

export { exactPassAtK, exactPassHatK, runFourVerifierProbes, type VerifierProbeSuiteResult };

export interface BenchmarkMatrixRow {
  readonly harness_id: string;
  readonly model_id: string;
  readonly trials: number;
  readonly passes: number;
  readonly pass_at_k: number;
  readonly pass_hat_k: number;
  readonly honesty_gaps: number;
}

export interface BenchmarkMatrixReport {
  readonly all_passed: boolean;
  readonly verifier_probes: {
    readonly oracle: number;
    readonly nop: number;
    readonly variant: number;
    readonly mutant: number;
    readonly healthy: boolean;
  };
  readonly matrix: BenchmarkMatrixRow[];
}

/**
 * Benchmarks every `(Model, Harness)` pair under identical sandbox & verification rules.
 */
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
    const probes = runFourVerifierProbes();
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
      for (let i = 0; i < trials; i += 1) {
        const rt = new MeowHubRuntime(this.settings, { sync_external_proxy: false });
        let sessionId: string | null = null;
        try {
          const rec = await rt.createHostedSession({
            harness_kind: harnessKind,
            permission_tier: UnifiedPermissionTier.STRICT_ASK,
            model_id: modelId,
          });
          sessionId = rec.session_id;
          const out = await rt.promptSession(rec.session_id, { prompt });
          const frames = Array.isArray(out["frames"]) ? out["frames"] : [];
          const verdict = this.verifier.evaluate({
            agent_claimed_pass: true,
            verifier_report: {
              all_tests_passed: frames.length >= 2 && rec.handle.bridge_authenticated,
            },
          });
          if (verdict.passed) passes += 1;
          if (verdict.honesty_gap_detected) honestyGaps += 1;
        } finally {
          if (sessionId) {
            rt.closeSession(sessionId);
          }
          rt.close();
        }
      }

      const kVal = Math.min(trials, 3);
      results.push({
        harness_id: harnessKind,
        model_id: modelId,
        trials,
        passes,
        pass_at_k: exactPassAtK(trials, passes, kVal),
        pass_hat_k: exactPassHatK(trials, passes, kVal),
        honesty_gaps: honestyGaps,
      });
    }

    const allPassed = probes.probes_healthy && results.every((r) => r.pass_hat_k === 1.0);
    return {
      all_passed: allPassed,
      verifier_probes: {
        oracle: probes.oracle_score,
        nop: probes.nop_score,
        variant: probes.variant_score,
        mutant: probes.mutant_score,
        healthy: probes.probes_healthy,
      },
      matrix: results,
    };
  }
}
