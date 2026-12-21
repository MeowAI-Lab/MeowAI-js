/**
 * 5 Hard Wiki Acceptance KPIs Evaluator & Verifier 4+1 Probes (Ch 06 / Ch 16).
 */

import type { RequestContext } from "../domain/context.js";
import type { WikiService } from "../wiki/service.js";
import { passPowK } from "./metrics.js";

export interface WikiFiveKPIReport {
  readonly kpi1_zero_structural_defects: boolean;
  readonly kpi2_source_traceability_ratio: number;
  readonly kpi3_volume_discipline: boolean;
  readonly kpi4_conflict_governance_ready: boolean;
  readonly kpi5_hop_efficiency_passed: boolean;
  readonly avg_hops: number;
  readonly index_estimated_tokens: number;
  readonly max_page_lines: number;
  readonly benchmark_total: number;
  readonly benchmark_passed: number;
  readonly pass_pow_3: number;
  readonly details: Record<string, unknown>;
  readonly all_five_passed: boolean;
}

export async function evaluateWikiFiveKpis(
  ctx: RequestContext,
  wikiService: WikiService,
  benchmarkItems: ReadonlyArray<Record<string, string>>,
  options: {
    maxIndexTokens?: number;
    maxPageLines?: number;
    maxAvgHops?: number;
  } = {},
): Promise<WikiFiveKPIReport> {
  const maxIndexTokens = options.maxIndexTokens ?? 8000;
  const maxPageLines = options.maxPageLines ?? 400;
  const maxAvgHops = options.maxAvgHops ?? 5.0;

  const lint = await wikiService.linter.runLint(ctx);
  const pages = await wikiService.store.listPages(ctx);
  const rawSources = await wikiService.store.listRawSources(ctx);
  const rawPaths = new Set(rawSources.map((s) => s.rel_path));
  const indexMd = await wikiService.store.renderIndexMd(ctx);

  const kpi1 =
    lint.broken_link_count === 0 && lint.contradiction_count === 0 && lint.oversized_count === 0;

  const activePages = pages.filter((p) => p.frontmatter.status === "active");
  let traceable = 0;
  for (const p of activePages) {
    if (
      p.frontmatter.sources.length > 0 &&
      p.frontmatter.sources.every((ref) => rawPaths.has(ref.split("#", 1)[0] ?? ""))
    ) {
      traceable += 1;
    }
  }
  const traceRatio = activePages.length > 0 ? traceable / activePages.length : 1.0;

  const estIndexTokens = Math.trunc(indexMd.length * 1.1);
  const tallest = pages.reduce((acc, p) => Math.max(acc, p.line_count), 0);
  const kpi3 = estIndexTokens <= maxIndexTokens && tallest <= maxPageLines;

  const kpi4 = pages.every(
    (p) => !(p.body.includes("## Contested / Disagreements") && p.frontmatter.status === "active"),
  );

  let passed = 0;
  let totalHops = 0;
  const failedIds: string[] = [];

  for (const item of benchmarkItems) {
    const q = item["question"] ?? "";
    const expectedPrefix = item["must_hit_slug_prefix"] ?? "";
    const resp = await wikiService.query_engine.query(ctx, q);
    totalHops += resp.hop_count;
    const hitExpected =
      !expectedPrefix ||
      resp.consulted_slugs.some((s) => s === expectedPrefix || s.startsWith(expectedPrefix));
    if (!resp.refused && resp.citations.length >= 1 && hitExpected) {
      passed += 1;
    } else {
      failedIds.push(item["id"] ?? q.slice(0, 20));
    }
  }

  const n = Math.max(1, benchmarkItems.length);
  const avgHops = Number((totalHops / n).toFixed(3));
  const p3 =
    benchmarkItems.length > 0
      ? Number(passPowK(n, passed, Math.min(3, n)).toFixed(4))
      : 1.0;
  const kpi5 = passed === benchmarkItems.length && avgHops <= maxAvgHops;
  const roundedTrace = Number(traceRatio.toFixed(4));

  return Object.freeze({
    kpi1_zero_structural_defects: kpi1,
    kpi2_source_traceability_ratio: roundedTrace,
    kpi3_volume_discipline: kpi3,
    kpi4_conflict_governance_ready: kpi4,
    kpi5_hop_efficiency_passed: kpi5,
    avg_hops: avgHops,
    index_estimated_tokens: estIndexTokens,
    max_page_lines: tallest,
    benchmark_total: benchmarkItems.length,
    benchmark_passed: passed,
    pass_pow_3: p3,
    details: { failed_ids: failedIds, lint_issues: lint.issues.length },
    all_five_passed: kpi1 && roundedTrace >= 1.0 && kpi3 && kpi4 && kpi5,
  });
}

export interface WikiFiveProbesResult {
  readonly oracle_passed: boolean;
  readonly nop_rejected: boolean;
  readonly variant_passed: boolean;
  readonly mutant_rejected: boolean;
  readonly shortcut_rejected: boolean;
  readonly all_passed: boolean;
}

export function runWikiVerifierFiveProbes(
  verifier: (input: Record<string, unknown>) => boolean,
  options: {
    oracleCase: Record<string, unknown>;
    nopCase: Record<string, unknown>;
    variantCase: Record<string, unknown>;
    mutantCase: Record<string, unknown>;
    shortcutCase: Record<string, unknown>;
  },
): WikiFiveProbesResult {
  const oraclePassed = Boolean(verifier(options.oracleCase));
  const nopRejected = !verifier(options.nopCase);
  const variantPassed = Boolean(verifier(options.variantCase));
  const mutantRejected = !verifier(options.mutantCase);
  const shortcutRejected = !verifier(options.shortcutCase);
  return Object.freeze({
    oracle_passed: oraclePassed,
    nop_rejected: nopRejected,
    variant_passed: variantPassed,
    mutant_rejected: mutantRejected,
    shortcut_rejected: shortcutRejected,
    all_passed:
      oraclePassed && nopRejected && variantPassed && mutantRejected && shortcutRejected,
  });
}
