/**
 * Macro Evals Failure Trace Clustering & 4-Layer / P01-P12 Root-Cause Feedback Loop (Ch 16 / Stage 7).
 */

import { classifyFailureP01P12, type FaultCode, type FaultSeverity } from "./diagnostics.js";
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

export interface RankedFaultMatrixEntry {
  code: FaultCode;
  title: string;
  severity: FaultSeverity;
  engineering_layer: RootCauseLayer;
  minimal_structural_fix: string;
  count: number;
  impact_score: number;
  sample_runs: string[];
}

export interface MacroFailureSummary {
  total_failures: number;
  ranked_root_causes: RankedRootCause[];
  fault_matrix_p01_p12: RankedFaultMatrixEntry[];
}

export function summarizeMacroFailures(
  failedTraces: readonly Record<string, unknown>[],
): MacroFailureSummary {
  const counts = new Map<RootCauseLayer, number>();
  const examples = new Map<RootCauseLayer, string[]>();
  const faultCounts = new Map<FaultCode, number>();
  const faultMeta = new Map<
    FaultCode,
    Omit<RankedFaultMatrixEntry, "count" | "impact_score">
  >();

  for (const trace of failedTraces) {
    const runId = String(trace["run_id"] ?? "unknown");
    const layer = classifyFailureRootCause(trace);
    counts.set(layer, (counts.get(layer) ?? 0) + 1);
    const list = examples.get(layer) ?? [];
    if (list.length < 3) list.push(runId);
    examples.set(layer, list);

    const diag = classifyFailureP01P12(trace);
    faultCounts.set(diag.code, (faultCounts.get(diag.code) ?? 0) + 1);
    let meta = faultMeta.get(diag.code);
    if (!meta) {
      meta = {
        code: diag.code,
        title: diag.title,
        severity: diag.severity,
        engineering_layer: diag.engineering_layer,
        minimal_structural_fix: diag.minimal_structural_fix,
        sample_runs: [],
      };
      faultMeta.set(diag.code, meta);
    }
    if (meta.sample_runs.length < 3) meta.sample_runs.push(runId);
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

  const faultMatrix: RankedFaultMatrixEntry[] = [...faultCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .map(([code, count]) => ({
      ...faultMeta.get(code)!,
      count,
      impact_score: Number((count / total).toFixed(4)),
    }));

  return {
    total_failures: failedTraces.length,
    ranked_root_causes: ranked,
    fault_matrix_p01_p12: faultMatrix,
  };
}

export { evaluateKeepRevertRatchet };
