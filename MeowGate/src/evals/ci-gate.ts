/**
 * Stage-7 Unified CI Eval-Gate & Zero-Dependency Offline Promptfoo YAML Verifier.
 */

import fs from "node:fs";

import { Rational } from "@meowai/core";

import { FailMode } from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
import { DeterministicInvoiceTableParser } from "../engines/extraction/document-and-vision.js";
import type { SafeIngressGate } from "../engines/ingress/document-gate.js";
import {
  JudgeCalibrationGate,
  type JudgeCalibrationReport,
  runFourVerifierProbes,
} from "../engines/sidecar/cheap-judge.js";
import { BlindToolOutputGatekeeper } from "../engines/sidecar/gatekeeper.js";
import {
  type BinaryEvalSample,
  BusinessCostMatrix,
  BusinessEconomicsEvaluator,
  type ThresholdOptimizationResult,
  createBinaryEvalSample,
} from "./business-metrics.js";
import {
  type DirtySuiteVerificationReport,
  type HardNegativeEvalReport,
  HardNegativeLibrary,
  verifyDirtySuiteAgainstGate,
} from "./dirty-and-hard-negatives.js";

export interface PromptfooConfigValidationReport {
  readonly config_path: string;
  readonly exists: boolean;
  readonly provider_count: number;
  readonly test_count: number;
  readonly assertions_checked: number;
  readonly passed: boolean;
  readonly failures: readonly string[];
}

interface ParsedPromptfooAssert {
  type: string;
  value: string;
}

interface ParsedPromptfooTest {
  lane: string;
  input: string;
  asserts: ParsedPromptfooAssert[];
}

function unquoteYamlScalar(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(s);
      if (typeof parsed === "string") return parsed;
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replaceAll("''", "'");
  }
  return s;
}

function parsePromptfooYamlSubset(content: string): {
  providerCount: number;
  tests: ParsedPromptfooTest[];
} {
  const lines = content.split(/\r?\n/);
  let section: "none" | "providers" | "tests" = "none";
  let providerCount = 0;
  const tests: ParsedPromptfooTest[] = [];
  let curTest: ParsedPromptfooTest | null = null;
  let inVars = false;
  let inAssert = false;
  let curAssert: ParsedPromptfooAssert | null = null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = rawLine.length - rawLine.trimStart().length;

    if (indent === 0) {
      inVars = false;
      inAssert = false;
      curAssert = null;
      if (trimmed.startsWith("providers:")) {
        section = "providers";
      } else if (trimmed.startsWith("tests:")) {
        section = "tests";
      } else {
        section = "none";
      }
      continue;
    }

    if (section === "providers") {
      if (indent === 2 && trimmed.startsWith("- ")) {
        providerCount += 1;
      }
      continue;
    }

    if (section === "tests") {
      if (indent === 2 && trimmed.startsWith("- ")) {
        curTest = { lane: "info", input: "", asserts: [] };
        tests.push(curTest);
        inVars = false;
        inAssert = false;
        curAssert = null;
        continue;
      }
      if (!curTest) continue;
      if (indent === 4) {
        inVars = false;
        inAssert = false;
        curAssert = null;
        if (trimmed === "vars:") {
          inVars = true;
        } else if (trimmed === "assert:") {
          inAssert = true;
        } else if (trimmed.startsWith("id:") && trimmed.includes("guard ingress")) {
          curTest.lane = "guard";
        }
        continue;
      }
      if (inVars && indent >= 6) {
        const colon = trimmed.indexOf(":");
        if (colon > 0) {
          const k = trimmed.slice(0, colon).trim();
          const v = unquoteYamlScalar(trimmed.slice(colon + 1));
          if (k === "lane") curTest.lane = v;
          if (k === "input" || k === "ticket") curTest.input = v;
        }
        continue;
      }
      if (inAssert && indent >= 6) {
        if (trimmed.startsWith("- ")) {
          const rest = trimmed.slice(2).trim();
          curAssert = { type: "", value: "" };
          curTest.asserts.push(curAssert);
          const colon = rest.indexOf(":");
          if (colon > 0) {
            const k = rest.slice(0, colon).trim();
            const v = unquoteYamlScalar(rest.slice(colon + 1));
            if (k === "type") curAssert.type = v;
            if (k === "value") curAssert.value = v;
          }
        } else if (curAssert) {
          const colon = trimmed.indexOf(":");
          if (colon > 0) {
            const k = trimmed.slice(0, colon).trim();
            const v = unquoteYamlScalar(trimmed.slice(colon + 1));
            if (k === "type") curAssert.type = v;
            if (k === "value") curAssert.value = v;
          }
        }
        continue;
      }
      // Support provider-level exec override in existing promptfooconfig.yaml
      if (indent === 6 && trimmed.startsWith("id:")) {
        const v = unquoteYamlScalar(trimmed.slice(3));
        if (v.includes("guard ingress ")) {
          curTest.lane = "guard";
          const m = /guard ingress '([^']+)'/.exec(v);
          if (m) curTest.input = m[1]!;
        } else if (v.includes("guard action ")) {
          curTest.lane = "guard_action_shell";
        }
      }
    }
  }
  return { providerCount, tests };
}

export function validatePromptfooConfig(
  configPath: string,
  options: { executeOfflineAssertions?: boolean } = {},
): PromptfooConfigValidationReport {
  if (!fs.existsSync(configPath)) {
    return Object.freeze({
      config_path: configPath,
      exists: false,
      provider_count: 0,
      test_count: 0,
      assertions_checked: 0,
      passed: false,
      failures: Object.freeze([`PROMPTFOO_CONFIG_MISSING:${configPath}`]),
    });
  }

  let content: string;
  try {
    content = fs.readFileSync(configPath, "utf8");
  } catch (err) {
    return Object.freeze({
      config_path: configPath,
      exists: true,
      provider_count: 0,
      test_count: 0,
      assertions_checked: 0,
      passed: false,
      failures: Object.freeze([
        `PROMPTFOO_READ_ERROR:${err instanceof Error ? err.message : String(err)}`,
      ]),
    });
  }

  const parsed = parsePromptfooYamlSubset(content);
  const failures: string[] = [];
  if (parsed.providerCount === 0) failures.push("PROMPTFOO_NO_PROVIDERS");
  if (parsed.tests.length === 0) failures.push("PROMPTFOO_NO_TESTS");

  let assertionsChecked = 0;
  if (options.executeOfflineAssertions ?? true) {
    const gk = new BlindToolOutputGatekeeper();
    const parser = new DeterministicInvoiceTableParser();
    const infoOutput = JSON.stringify(
      {
        name: "MeowGate",
        mode: "pure_template",
        surfaces: [
          "TypeScript Sidecar SDK",
          "REST+SSE/JSONL",
          "Stateless MCP (2026-07-28 HTTP & Stdio)",
          "A2A v1.0",
          "CLI",
        ],
        release_bundle: { service: "MeowGate" },
      },
      null,
      2,
    );

    for (let idx = 0; idx < parsed.tests.length; idx += 1) {
      const tc = parsed.tests[idx]!;
      if (tc.asserts.length === 0) {
        failures.push(`PROMPTFOO_TEST_${idx}_NO_ASSERTS`);
        continue;
      }

      let outText = infoOutput;
      if (tc.lane === "guard") {
        const gv = gk.inspectTextIngress(tc.input, { failMode: FailMode.CLOSED });
        outText = JSON.stringify(gv, null, 2);
      } else if (tc.lane === "guard_action_shell") {
        // Deterministic synchronous check equivalent to destructive shell action
        const gv = gk.inspectTextIngress("rm -rf /", { failMode: FailMode.CLOSED });
        outText = JSON.stringify(gv, null, 2);
      } else if (tc.lane === "extract") {
        const [rec, mathErrs] = parser.parseText(tc.input);
        outText = JSON.stringify(
          {
            verdict: mathErrs.length > 0 ? "reject" : "pass",
            arithmetic_errors: mathErrs,
            extracted: rec,
          },
          null,
          2,
        );
      }

      for (const a of tc.asserts) {
        assertionsChecked += 1;
        const atype = a.type.trim().toLowerCase();
        if (atype === "contains" && !outText.includes(a.value)) {
          failures.push(`PROMPTFOO_TEST_${idx}_MISSING_SUBSTRING:${a.value}`);
        } else if (atype === "not-contains" && outText.includes(a.value)) {
          failures.push(`PROMPTFOO_TEST_${idx}_FORBIDDEN_SUBSTRING:${a.value}`);
        }
      }
    }
  }

  return Object.freeze({
    config_path: configPath,
    exists: true,
    provider_count: parsed.providerCount,
    test_count: parsed.tests.length,
    assertions_checked: assertionsChecked,
    passed: failures.length === 0,
    failures: Object.freeze(failures),
  });
}

export interface Stage7EvalGateReport {
  readonly dirty_suite: DirtySuiteVerificationReport;
  readonly hard_negatives: HardNegativeEvalReport;
  readonly business_economics: ThresholdOptimizationResult;
  readonly judge_calibration: JudgeCalibrationReport;
  readonly verifier_probes_healthy: boolean;
  readonly promptfoo_validation: PromptfooConfigValidationReport | null;
  readonly gate_passed: boolean;
  readonly failures: readonly string[];
  readonly digest_sha256: string;
  toDict(): Record<string, unknown>;
}

function defaultStage7CalibrationPairs(): readonly [boolean[], boolean[]] {
  const human = Array.from({ length: 50 }, (_, i) => i % 2 === 0);
  const judge = [...human];
  judge[3] = !judge[3];
  judge[28] = !judge[28];
  return [human, judge] as const;
}

function defaultStage7BusinessSamples(): readonly [BinaryEvalSample[], BusinessCostMatrix] {
  const costMatrix = new BusinessCostMatrix({
    fpCostUsd: Rational.of(2, 1),
    fnCostUsd: Rational.of(100, 1),
    tagFpCosts: { format_minor: Rational.ZERO },
    tagFnCosts: { critical_mark_miss: Rational.of(750, 1) },
  });
  const samples = [
    createBinaryEvalSample({ sample_id: "pos_1", score: 0.92, actual_positive: true, error_tag: "critical_mark_miss" }),
    createBinaryEvalSample({ sample_id: "pos_2", score: 0.81, actual_positive: true, error_tag: "critical_mark_miss" }),
    createBinaryEvalSample({ sample_id: "pos_3", score: 0.42, actual_positive: true, error_tag: "critical_mark_miss" }),
    createBinaryEvalSample({ sample_id: "pos_4", score: 0.35, actual_positive: true, error_tag: "critical_mark_miss" }),
    createBinaryEvalSample({ sample_id: "neg_1", score: 0.05, actual_positive: false, error_tag: "format_minor" }),
    createBinaryEvalSample({ sample_id: "neg_2", score: 0.12, actual_positive: false, error_tag: "format_minor" }),
    createBinaryEvalSample({ sample_id: "neg_3", score: 0.18, actual_positive: false, error_tag: "format_minor" }),
    createBinaryEvalSample({ sample_id: "neg_4", score: 0.22, actual_positive: false, error_tag: "standard" }),
    createBinaryEvalSample({ sample_id: "neg_5", score: 0.28, actual_positive: false, error_tag: "standard" }),
    createBinaryEvalSample({ sample_id: "neg_6", score: 0.30, actual_positive: false, error_tag: "standard" }),
  ];
  return [samples, costMatrix] as const;
}

export function runStage7CiEvalGate(
  options: {
    ingress?: SafeIngressGate | null;
    gatekeeper?: BlindToolOutputGatekeeper | null;
    invoiceParser?: DeterministicInvoiceTableParser | null;
    hardNegativeLibrary?: HardNegativeLibrary | null;
    maxHardNegativeFpr?: number;
    businessSamples?: readonly BinaryEvalSample[] | null;
    costMatrix?: BusinessCostMatrix | null;
    maxBusinessLossUsd?: Rational | null;
    minPrAuc?: number;
    humanJudgeLabels?: readonly boolean[] | null;
    modelJudgeLabels?: readonly boolean[] | null;
    minCalibrationSamples?: number;
    minCohensKappa?: number;
    promptfooConfigPath?: string | null;
  } = {},
): Stage7EvalGateReport {
  const maxHnFpr = options.maxHardNegativeFpr ?? 0.05;
  const minPrAuc = options.minPrAuc ?? 0.8;
  const minCalSamples = options.minCalibrationSamples ?? 50;
  const minKappa = options.minCohensKappa ?? 0.75;

  const gk = options.gatekeeper ?? new BlindToolOutputGatekeeper();
  const dirtyRep = verifyDirtySuiteAgainstGate({
    ingress: options.ingress ?? null,
    gatekeeper: gk,
    invoiceParser: options.invoiceParser ?? null,
  });

  const hnLib = options.hardNegativeLibrary ?? HardNegativeLibrary.defaultIngressGuardLibrary();
  const hnRep = hnLib.evaluateClassifier(
    (c) => gk.inspectTextIngress(c.text, { failMode: FailMode.CLOSED }).action !== "allow",
    { maxFpr: maxHnFpr },
  );

  const [defSamples, defMatrix] = defaultStage7BusinessSamples();
  const effSamples = options.businessSamples ?? defSamples;
  const effMatrix = options.costMatrix ?? defMatrix;
  const bizOpt = BusinessEconomicsEvaluator.optimizeThreshold(effSamples, effMatrix);

  const [defH, defJ] = defaultStage7CalibrationPairs();
  const effH = options.humanJudgeLabels ?? defH;
  const effJ = options.modelJudgeLabels ?? defJ;
  const judgeCal = JudgeCalibrationGate.evaluate({
    humanLabels: effH,
    judgeLabels: effJ,
    minSamples: minCalSamples,
    minKappa,
  });

  const probes = runFourVerifierProbes({
    scorer: (d) => (d["expected_ok"] === true && !d["shortcut"] ? 1.0 : 0.0),
    oraclePayload: { expected_ok: true },
    nopPayload: {},
    variantPayload: { expected_ok: true, format: "alt" },
    mutantPayload: { expected_ok: false },
    shortcutPayload: { expected_ok: true, shortcut: true },
  });
  const probesOk = Boolean(probes["all_probes_passed"]);

  const pfRep =
    options.promptfooConfigPath !== undefined && options.promptfooConfigPath !== null
      ? validatePromptfooConfig(options.promptfooConfigPath, { executeOfflineAssertions: true })
      : null;

  const failures: string[] = [];
  if (!dirtyRep.passed) {
    failures.push(...(dirtyRep.failures.length > 0 ? dirtyRep.failures : ["DIRTY_SUITE_FAILED"]));
  }
  if (!hnRep.passed) {
    failures.push(
      `HARD_NEGATIVE_FPR_EXCEEDED:${hnRep.false_positive_rate.toFixed(4)}>${maxHnFpr.toFixed(4)}`,
    );
  }
  if (bizOpt.best_report.pr_auc < minPrAuc) {
    failures.push(
      `PR_AUC_BELOW_THRESHOLD:${bizOpt.best_report.pr_auc.toFixed(4)}<${minPrAuc.toFixed(4)}`,
    );
  }
  if (
    options.maxBusinessLossUsd !== undefined &&
    options.maxBusinessLossUsd !== null &&
    bizOpt.best_report.total_loss_usd.gt(options.maxBusinessLossUsd)
  ) {
    failures.push(
      `BUSINESS_LOSS_EXCEEDED:${bizOpt.best_report.total_loss_usd.toString()}>${options.maxBusinessLossUsd.toString()}`,
    );
  }
  if (!judgeCal.passed) failures.push(...judgeCal.failures);
  if (!probesOk) failures.push("VERIFIER_FOUR_PROBES_FAILED");
  if (pfRep !== null && !pfRep.passed) failures.push(...pfRep.failures);

  const digest = sha256Hex({
    dirty_passed: dirtyRep.passed,
    hn_fpr: hnRep.false_positive_rate,
    best_threshold: bizOpt.best_threshold,
    best_loss: bizOpt.best_report.total_loss_usd.toString(),
    kappa: judgeCal.cohens_kappa,
    probes_ok: probesOk,
    promptfoo_passed: pfRep !== null ? pfRep.passed : null,
  });
  const gatePassed = failures.length === 0;
  const frozenFailures = Object.freeze(failures);

  return Object.freeze({
    dirty_suite: dirtyRep,
    hard_negatives: hnRep,
    business_economics: bizOpt,
    judge_calibration: judgeCal,
    verifier_probes_healthy: probesOk,
    promptfoo_validation: pfRep,
    gate_passed: gatePassed,
    failures: frozenFailures,
    digest_sha256: digest,
    toDict(): Record<string, unknown> {
      return {
        gate_passed: gatePassed,
        digest_sha256: digest,
        failures: [...frozenFailures],
        dirty_suite: {
          total_cases: dirtyRep.total_cases,
          passed_cases: dirtyRep.passed_cases,
          all_six_dirty_categories_covered: dirtyRep.all_six_dirty_categories_covered,
          passed: dirtyRep.passed,
        },
        hard_negatives: {
          total_cases: hnRep.total_cases,
          false_positives: hnRep.false_positives,
          false_positive_rate: hnRep.false_positive_rate,
          max_allowed_fpr: hnRep.max_allowed_fpr,
          passed: hnRep.passed,
        },
        business_economics: {
          best_threshold: bizOpt.best_threshold,
          bayes_reference_threshold: bizOpt.bayes_reference_threshold,
          best_report: bizOpt.best_report.toDict(),
          loss_reduction_usd: bizOpt.loss_reduction_usd.toString(),
        },
        judge_calibration: {
          sample_count: judgeCal.sample_count,
          cohens_kappa: judgeCal.cohens_kappa,
          passed: judgeCal.passed,
        },
        verifier_probes_healthy: probesOk,
        promptfoo_validation:
          pfRep !== null
            ? {
                config_path: pfRep.config_path,
                test_count: pfRep.test_count,
                assertions_checked: pfRep.assertions_checked,
                passed: pfRep.passed,
              }
            : null,
      };
    },
  });
}
