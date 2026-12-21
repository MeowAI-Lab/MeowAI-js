/**
 * Macro Evals Failure Trace Clustering & 4-Layer Root-Cause Feedback Loop (Ch 16 / Ch 17).
 */

import {
  classifyFailureRootCause,
  evaluateKeepRevertRatchet,
  type RootCauseLayer,
} from "./metrics.js";

export interface RankedRootCause {
  layer: RootCauseLayer;
  count: number;
  impact_score: number;
  sample_runs: string[];
}

export interface MacroFailureSummary {
  total_failures: number;
  ranked_root_causes: RankedRootCause[];
}

export function summarizeMacroFailures(
  failedTraces: readonly Record<string, unknown>[],
): MacroFailureSummary {
  const counts = new Map<RootCauseLayer, number>();
  const examples = new Map<RootCauseLayer, string[]>();

  for (const trace of failedTraces) {
    const layer = classifyFailureRootCause(trace);
    counts.set(layer, (counts.get(layer) ?? 0) + 1);
    const list = examples.get(layer) ?? [];
    if (list.length < 3) {
      list.push(String(trace["run_id"] ?? "unknown"));
    }
    examples.set(layer, list);
  }

  const total = Math.max(1, failedTraces.length);
  const ranked: RankedRootCause[] = [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([layer, count]) => ({
      layer,
      count,
      impact_score: Number((count / total).toFixed(4)),
      sample_runs: examples.get(layer) ?? [],
    }));

  return {
    total_failures: failedTraces.length,
    ranked_root_causes: ranked,
  };
}

export { evaluateKeepRevertRatchet };
