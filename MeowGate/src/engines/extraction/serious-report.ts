/**
 * Stage-3 Dual-Track Serious Numerical Report Engine (Locked Objective Track + Audited Citation Narrative Track).
 */

import { Rational } from "@meowai/core";

import { sha256Hex } from "../../domain/ports.js";

const NARRATIVE_NUMBER_SOURCE =
  "(?:(?<![A-Za-z0-9_])|(?<=(?:USD|CNY|RMB|EUR|GBP|JPY|HKD)))(-?\\d{1,3}(?:,\\d{3})*(?:\\.\\d+)?|-?\\d+(?:\\.\\d+)?)(?:([eE][+-]?\\d+))?(%|(?:[KMBTkmbtxX]|ms|bps|pp)(?![A-Za-z0-9_]))?(?![A-Za-z0-9_])";
const EXPLICIT_YEAR_PREFIX_RE =
  /(?:^|[\s(])(?:FY\s*|Q[1-4]\s+|in\s+|year\s+|fiscal\s+year\s+|calendar\s+year\s+|since\s+|through\s+|for\s+|from\s+|to\s+|©\s*)$/i;

const MAGNITUDE_MULTIPLIERS: Readonly<Record<string, Rational>> = Object.freeze({
  k: Rational.of(1_000n, 1n),
  m: Rational.of(1_000_000n, 1n),
  b: Rational.of(1_000_000_000n, 1n),
  t: Rational.of(1_000_000_000_000n, 1n),
});

function formatExactRational(r: Rational): string {
  if (r.denominator === 1n) return r.numerator.toString();
  let d = r.denominator;
  let twos = 0;
  let fives = 0;
  while (d % 2n === 0n) {
    d /= 2n;
    twos += 1;
  }
  while (d % 5n === 0n) {
    d /= 5n;
    fives += 1;
  }
  if (d === 1n) {
    const scale = Math.max(twos, fives);
    const neg = r.numerator < 0n;
    const absNum = neg ? -r.numerator : r.numerator;
    const scaled = (absNum * 10n ** BigInt(scale)) / r.denominator;
    const raw = scaled.toString().padStart(scale + 1, "0");
    const intPart = raw.slice(0, raw.length - scale);
    const fracPart = raw.slice(raw.length - scale).replace(/0+$/, "");
    return `${neg ? "-" : ""}${fracPart ? `${intPart}.${fracPart}` : intPart}`;
  }
  return r.toString();
}

function parseScientificRational(mantissaStr: string, expStr: string | undefined): Rational {
  const base = Rational.fromString(mantissaStr.replaceAll(",", ""));
  if (!expStr) return base;
  const exp = Number.parseInt(expStr.slice(1), 10);
  if (!Number.isSafeInteger(exp) || Math.abs(exp) > 100) {
    throw new RangeError(`Unsupported exponent: ${expStr}`);
  }
  const factor = 10n ** BigInt(Math.abs(exp));
  return exp >= 0 ? base.mul(Rational.of(factor, 1n)) : base.div(Rational.of(factor, 1n));
}

function isPercentUnit(unit?: string): boolean {
  if (!unit) return false;
  const u = unit.trim().toLowerCase();
  return u === "%" || u === "percent" || u === "pct" || u === "percentage";
}

export interface LockedMetric {
  readonly metric_id: string;
  readonly label: string;
  readonly value: string; // Exact decimal string
  readonly unit?: string;
  readonly formula_expr?: string;
  readonly source_ref?: string;
}

export interface LockedFactTable {
  readonly report_id: string;
  readonly metrics: readonly LockedMetric[];
  readonly fact_table_sha256: string;
  readonly audit_passed: boolean;
  readonly reconciliation_errors: readonly string[];
  metricMap(): Map<string, LockedMetric>;
  toReadonlyPromptBlock(): string;
}

export interface FormulaAssertion {
  readonly assertion_id: string;
  readonly target_metric_id: string;
  readonly expected_fn: (metrics: ReadonlyMap<string, Rational>) => Rational;
  readonly description?: string;
}

export interface CitationAnchor {
  readonly chunk_id: string;
  readonly quote: string;
}

export interface NarrativeClaim {
  readonly text: string;
  readonly citations?: readonly CitationAnchor[];
  readonly referenced_metric_ids?: readonly string[];
}

export interface DualTrackReport {
  readonly report_id: string;
  readonly status: "published" | "blocked_objective_audit" | "blocked_narrative_audit";
  readonly locked_fact_table: LockedFactTable;
  readonly claims: readonly NarrativeClaim[];
  readonly violations: readonly string[];
  readonly llm_calls_used: number;
}

export type NarrativeGeneratorFn = (
  lockedTable: LockedFactTable,
  sourceChunks: Readonly<Record<string, string>>,
) => Promise<readonly NarrativeClaim[]>;

function absRational(r: Rational): Rational {
  return r.numerator < 0n ? Rational.of(-r.numerator, r.denominator) : r;
}

export class ObjectiveTrackEngine {
  public static buildLockedFactTable(options: {
    reportId: string;
    metrics: readonly LockedMetric[];
    formulaAssertions?: readonly FormulaAssertion[];
    tolerance?: Rational;
  }): LockedFactTable {
    const valMap = new Map<string, Rational>();
    const errors: string[] = [];
    for (const m of options.metrics) {
      if (valMap.has(m.metric_id)) {
        errors.push(`DUPLICATE_METRIC_ID:${m.metric_id}`);
      }
      try {
        valMap.set(m.metric_id, Rational.fromString(m.value.replaceAll(",", "").trim()));
      } catch {
        errors.push(`NON_FINITE_METRIC:${m.metric_id}`);
      }
    }

    const tol = options.tolerance ?? Rational.of(1, 100);
    for (const assertion of options.formulaAssertions ?? []) {
      const observed = valMap.get(assertion.target_metric_id);
      if (!observed) {
        errors.push(`MISSING_TARGET_METRIC[${assertion.assertion_id}]: ${assertion.target_metric_id}`);
        continue;
      }
      try {
        const expected = assertion.expected_fn(valMap);
        if (absRational(expected.sub(observed)).gt(tol)) {
          errors.push(
            `FORMULA_RECONCILIATION_MISMATCH[${assertion.assertion_id}]: ${assertion.target_metric_id}=${formatExactRational(observed)} != expected(${formatExactRational(expected)})`,
          );
        }
      } catch (err) {
        errors.push(
          `FORMULA_EVAL_ERROR[${assertion.assertion_id}]: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }

    const digest = sha256Hex({
      report_id: options.reportId,
      metrics: options.metrics.map((m) => ({
        metric_id: m.metric_id,
        label: m.label,
        value: m.value,
        unit: m.unit ?? "",
        formula_expr: m.formula_expr ?? "",
      })),
    });

    const frozenMetrics = Object.freeze(options.metrics.map((m) => Object.freeze({ ...m })));
    return Object.freeze({
      report_id: options.reportId,
      metrics: frozenMetrics,
      fact_table_sha256: digest,
      audit_passed: errors.length === 0,
      reconciliation_errors: Object.freeze(errors),
      metricMap: () => new Map(frozenMetrics.map((m) => [m.metric_id, m])),
      toReadonlyPromptBlock: () => {
        const lines = [
          `### READ-ONLY LOCKED FACT TABLE (report_id=${options.reportId}, sha256=${digest.slice(0, 16)})`,
          "STRICT INVARIANT: Never recalculate, round differently, or alter ANY figure below.",
          "| metric_id | label | locked_value | unit | formula |",
          "| :--- | :--- | :--- | :--- | :--- |",
        ];
        for (const m of frozenMetrics) {
          lines.push(
            `| \`${m.metric_id}\` | ${m.label} | \`${m.value}\` | ${m.unit || "-"} | ${m.formula_expr || "-"} |`,
          );
        }
        return lines.join("\n");
      },
    });
  }
}

interface LockedValueEntry {
  readonly value: Rational;
  readonly isPercentUnit: boolean;
}

function matchesLockedValue(
  observed: Rational,
  isPercent: boolean,
  lockedValues: readonly LockedValueEntry[],
  tolerance: Rational,
): boolean {
  const ratioTol = tolerance.div(Rational.of(100));
  for (const lv of lockedValues) {
    if (isPercent) {
      if (lv.isPercentUnit) {
        // Locked metric is stored in percentage points (e.g. value="5", unit="%")
        if (absRational(observed.sub(lv.value)).lte(tolerance)) return true;
      } else {
        // Locked metric is stored as a decimal ratio (e.g. value="0.05"):
        // strictly compare observed/100 against lv with scaled tolerance (no 100x bypass!)
        if (absRational(observed.div(Rational.of(100)).sub(lv.value)).lte(ratioTol)) return true;
      }
    } else if (absRational(observed.sub(lv.value)).lte(tolerance)) {
      return true;
    }
  }
  return false;
}

export function verifyNarrativeNumbers(
  claims: readonly NarrativeClaim[],
  lockedTable: LockedFactTable,
  options: {
    sourceChunks?: Readonly<Record<string, string>> | null;
    requireCitations?: boolean;
    tolerance?: Rational;
    allowedLiteralNumbers?: readonly Rational[];
    minCitationQuoteLength?: number;
  } = {},
): string[] {
  const violations: string[] = [];
  const metricMap = lockedTable.metricMap();
  const requireCitations = options.requireCitations ?? true;
  const tol = options.tolerance ?? Rational.of(1, 100);
  const minQuoteLen = Math.max(1, options.minCitationQuoteLength ?? 4);
  const allowed: LockedValueEntry[] = (options.allowedLiteralNumbers ?? []).map((value) => ({
    value,
    isPercentUnit: false,
  }));

  const toEntry = (m: LockedMetric): LockedValueEntry | null => {
    try {
      return {
        value: Rational.fromString(m.value.replaceAll(",", "").trim()),
        isPercentUnit: isPercentUnit(m.unit),
      };
    } catch {
      return null;
    }
  };
  const allLockedVals: LockedValueEntry[] = [
    ...lockedTable.metrics.map(toEntry).filter((r): r is LockedValueEntry => r !== null),
    ...allowed,
  ];

  claims.forEach((claim, idx) => {
    const refs = claim.referenced_metric_ids ?? [];
    for (const mid of refs) {
      if (!metricMap.has(mid)) {
        violations.push(`UNKNOWN_METRIC_REF[claim_${idx}]: '${mid}' not in LockedFactTable.`);
      }
    }

    const cites = claim.citations ?? [];
    if (requireCitations) {
      if (cites.length === 0) {
        violations.push(`MISSING_CITATION_ANCHOR[claim_${idx}]: narrative claim requires verbatim citation.`);
      } else if (!options.sourceChunks || Object.keys(options.sourceChunks).length === 0) {
        violations.push(
          `MISSING_SOURCE_CHUNKS[claim_${idx}]: sourceChunks required to verify verbatim citations.`,
        );
      } else {
        cites.forEach((cite, cIdx) => {
          const src = options.sourceChunks![cite.chunk_id];
          const quote = cite.quote.trim();
          if (src === undefined || quote.length < minQuoteLen || !src.includes(quote)) {
            violations.push(
              `UNGROUNDED_CITATION[claim_${idx}.cite_${cIdx}]: quote not found verbatim in '${cite.chunk_id}'.`,
            );
          }
        });
      }
    }

    const scopedVals: LockedValueEntry[] =
      refs.length > 0
        ? [
            ...refs
              .map((mid) => metricMap.get(mid))
              .filter((m): m is LockedMetric => m !== undefined)
              .map(toEntry)
              .filter((r): r is LockedValueEntry => r !== null),
            ...allowed,
          ]
        : allLockedVals;

    // Fresh local RegExp instance per call — eliminates module-level mutable /g lastIndex state.
    const numberRe = new RegExp(NARRATIVE_NUMBER_SOURCE, "g");
    let m: RegExpExecArray | null;
    while ((m = numberRe.exec(claim.text)) !== null) {
      const rawNum = m[1]!;
      const expPart = m[2];
      const suffix = m[3] ?? "";
      const pct = suffix === "%";
      const prefixWin = claim.text.slice(Math.max(0, m.index - 20), m.index);
      const afterChar = claim.text.slice(m.index + m[0].length, m.index + m[0].length + 1);
      if (
        !pct &&
        !expPart &&
        !suffix &&
        rawNum.length === 4 &&
        (rawNum.startsWith("19") || rawNum.startsWith("20")) &&
        (EXPLICIT_YEAR_PREFIX_RE.test(prefixWin) || afterChar === "年")
      ) {
        continue;
      }
      let numVal: Rational;
      try {
        numVal = parseScientificRational(rawNum, expPart);
      } catch {
        continue;
      }
      const magMult = suffix.length === 1 ? MAGNITUDE_MULTIPLIERS[suffix.toLowerCase()] : undefined;
      if (magMult) {
        numVal = numVal.mul(magMult);
      }
      if (!matchesLockedValue(numVal, pct, scopedVals, tol)) {
        violations.push(
          `NUMBER_MUTATION_OR_UNGROUNDED[claim_${idx}]: observed '${rawNum}${expPart ?? ""}${suffix}' does not match locked objective metrics.`,
        );
      }
    }
  });
  return violations;
}

export class DualTrackSeriousReportEngine {
  public async generateReport(options: {
    reportId: string;
    metrics: readonly LockedMetric[];
    sourceChunks: Readonly<Record<string, string>>;
    narrativeGenerator: NarrativeGeneratorFn;
    formulaAssertions?: readonly FormulaAssertion[];
    requireCitations?: boolean;
    tolerance?: Rational;
    allowedLiteralNumbers?: readonly Rational[];
  }): Promise<DualTrackReport> {
    const lockedTable = ObjectiveTrackEngine.buildLockedFactTable({
      reportId: options.reportId,
      metrics: options.metrics,
      formulaAssertions: options.formulaAssertions,
      tolerance: options.tolerance,
    });
    if (!lockedTable.audit_passed) {
      return Object.freeze({
        report_id: options.reportId,
        status: "blocked_objective_audit" as const,
        locked_fact_table: lockedTable,
        claims: Object.freeze([]),
        violations: lockedTable.reconciliation_errors,
        llm_calls_used: 0,
      });
    }

    const claims = Object.freeze([...(await options.narrativeGenerator(lockedTable, options.sourceChunks))]);
    const auditErrs = verifyNarrativeNumbers(claims, lockedTable, {
      sourceChunks: options.sourceChunks,
      requireCitations: options.requireCitations ?? true,
      tolerance: options.tolerance,
      allowedLiteralNumbers: options.allowedLiteralNumbers,
    });
    if (auditErrs.length > 0) {
      return Object.freeze({
        report_id: options.reportId,
        status: "blocked_narrative_audit" as const,
        locked_fact_table: lockedTable,
        claims,
        violations: Object.freeze(auditErrs),
        llm_calls_used: 1,
      });
    }
    return Object.freeze({
      report_id: options.reportId,
      status: "published" as const,
      locked_fact_table: lockedTable,
      claims,
      violations: Object.freeze([]),
      llm_calls_used: 1,
    });
  }
}
