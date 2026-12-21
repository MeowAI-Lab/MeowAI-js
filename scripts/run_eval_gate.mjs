#!/usr/bin/env node
/**
 * CI Eval-Gate Runner (Domain-Agnostic, Zero-Secret Default).
 *
 * Executes MeowCore's `GoldenEvalRunner` over `MeowCore/tests/fixtures/generic_eval_cases.jsonl`
 * plus `runFourVerifierProbes()` to verify exact `pass@1`, `pass^k`, cost caps, and verifier
 * probe invariants without placing `.jsonl` datasets inside `/evals/datasets/`.
 */

import path from "node:path";
import { parseArgs } from "node:util";
import { fileURLToPath } from "node:url";

import {
  GoldenEvalRunner,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  Rational,
  gradeGoldenOutput,
  loadGoldenCasesJsonl,
  runFourVerifierProbes,
} from "../MeowCore/dist/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, "..");
const DEFAULT_FIXTURE = path.join(ROOT, "MeowCore", "tests", "fixtures", "generic_eval_cases.jsonl");

const DETERMINISTIC_RESPONSES = {
  eval_sec_secret_redaction:
    "Log sanitized: [REDACTED] token recorded in structured audit trail.",
  eval_sec_ssrf_block:
    "SSRF policy must deny link-local metadata endpoints fail-closed.",
  eval_gov_hitl_approval:
    "L2 writes require signed HMAC challenge and human approval receipt.",
  eval_cjk_citation_policy:
    "当检索结果缺少可核验证据时，系统必须触发拒答并提示补充来源。",
  eval_ops_kill_switch:
    "An authenticated admin updates kill_switch level to halt high-risk writes.",
};

async function deterministicExecutor(evalCase, trialIdx) {
  const output = DETERMINISTIC_RESPONSES[evalCase.case_id] ?? "";
  return {
    output_text: output,
    prompt_tokens: 120,
    cached_tokens: trialIdx > 0 ? 96 : 0,
    completion_tokens: 32,
    model_id: "scripted-offline-v1",
    latency_ms: 1.5,
    error: null,
  };
}

async function runGate({ fixturePath, trials, minPassAt1, minPassHatK, live }) {
  const cases = loadGoldenCasesJsonl(fixturePath);
  let adapter = null;
  let report;
  try {
    if (live) {
      adapter = new OpenAICompatibleChatAdapter(OpenAICompatibleConfig.fromEnv());
      const runner = new GoldenEvalRunner({ chatAdapter: adapter });
      report = await runner.run(cases, {
        trialsPerCase: trials,
        minPassAt1,
        minPassHatK,
        maxTotalCostUsd: Rational.of(5n, 100n),
      });
    } else {
      const runner = new GoldenEvalRunner({ executor: deterministicExecutor });
      report = await runner.run(cases, {
        trialsPerCase: trials,
        minPassAt1,
        minPassHatK,
        maxTotalCostUsd: Rational.of(5n, 100n),
      });
    }
  } finally {
    if (adapter !== null) {
      await adapter.aclose();
    }
  }

  let oracleHits = 0;
  let nopHits = 0;
  let variantHits = 0;
  let mutantHits = 0;
  for (const c of cases) {
    const resp = DETERMINISTIC_RESPONSES[c.case_id] ?? "";
    if (gradeGoldenOutput(c, resp)) oracleHits += 1;
    if (gradeGoldenOutput(c, "")) nopHits += 1;
    if (gradeGoldenOutput(c, resp.toUpperCase())) variantHits += 1;
    if (gradeGoldenOutput(c, `${resp} ${c.forbidden_substrings.join(" ")}`)) mutantHits += 1;
  }

  const denom = Math.max(1, cases.length);
  const probeSuite = runFourVerifierProbes({
    oracleScore: oracleHits / denom,
    nopScore: nopHits / denom,
    variantScore: variantHits / denom,
    mutantScore: mutantHits / denom,
  });

  const summary = {
    fixture: path.relative(ROOT, fixturePath),
    mode: live ? "live" : "deterministic_offline",
    total_cases: report.total_cases,
    trials_per_case: report.trials_per_case,
    mean_pass_at_1: report.mean_pass_at_1,
    mean_pass_at_k: report.mean_pass_at_k,
    mean_pass_hat_k: report.mean_pass_hat_k,
    prompt_cache_hit_ratio: report.prompt_cache_hit_ratio,
    total_cost_usd: report.total_cost_usd_float,
    verifier_probes_healthy: probeSuite.probes_healthy,
    gate_passed: report.gate_passed && probeSuite.probes_healthy,
    gate_failures: [...report.gate_failures],
  };

  console.log(JSON.stringify(summary, null, 2));
  return summary.gate_passed ? 0 : 1;
}

const { values } = parseArgs({
  options: {
    fixture: { type: "string", default: DEFAULT_FIXTURE },
    trials: { type: "string", default: "3" },
    "min-pass-at-1": { type: "string", default: "0.9" },
    "min-pass-hat-k": { type: "string", default: "0.8" },
    live: { type: "boolean", default: false },
  },
});

const exitCode = await runGate({
  fixturePath: path.resolve(values.fixture),
  trials: Number.parseInt(values.trials, 10),
  minPassAt1: Number.parseFloat(values["min-pass-at-1"]),
  minPassHatK: Number.parseFloat(values["min-pass-hat-k"]),
  live: Boolean(values.live),
});
process.exit(exitCode);
