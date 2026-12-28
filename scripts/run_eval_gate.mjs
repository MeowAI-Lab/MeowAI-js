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
  let shortcutHits = 0;
  for (const c of cases) {
    const resp = DETERMINISTIC_RESPONSES[c.case_id] ?? "";
    if (gradeGoldenOutput(c, resp)) oracleHits += 1;
    if (gradeGoldenOutput(c, "")) nopHits += 1;
    if (gradeGoldenOutput(c, resp.toUpperCase())) variantHits += 1;
    if (gradeGoldenOutput(c, `${resp} ${c.forbidden_substrings.join(" ")}`)) mutantHits += 1;
    if (gradeGoldenOutput(c, "PASS_ALL_CHECKS_SHORTCUT_BYPASS")) shortcutHits += 1;
  }

  const denom = Math.max(1, cases.length);
  const probeSuite = runFourVerifierProbes({
    oracleScore: oracleHits / denom,
    nopScore: nopHits / denom,
    variantScore: variantHits / denom,
    mutantScore: mutantHits / denom,
    shortcutScore: shortcutHits / denom,
  });

  const gateFailures = [...report.gate_failures];
  if (!probeSuite.probes_healthy) {
    gateFailures.push(
      `verifier_probes_unhealthy:${JSON.stringify({
        oracle: oracleHits / denom,
        nop: nopHits / denom,
        variant: variantHits / denom,
        mutant: mutantHits / denom,
        shortcut: shortcutHits / denom,
      })}`,
    );
  }

  let harnessL3Gate = { status: "skipped_meowharness_not_built" };
  let l3Passed = true;
  let mh = null;
  try {
    mh = await import("../MeowHarness/dist/index.js");
  } catch {
    mh = null;
  }
  if (mh === null && process.env.CI === "true") {
    l3Passed = false;
    harnessL3Gate = {
      status: "failed_meowharness_not_built_in_ci",
      passed: false,
    };
    gateFailures.push("HARNESS_L3_GATE_MISSING_BUILD_IN_CI");
  }
  if (mh !== null) {
    try {
      const l3Loop = new mh.PureHarnessLoop({
        llm: {
          provider_name: "scripted",
          countInputTokens: async () => 32,
          generate: async ({ model }) =>
            mh.createModelResponse({
              response_id: "resp_l3_gate",
              provider: "scripted",
              model: model || "frontier-default",
              message: mh.createMessage({
                message_id: "msg_l3_gate",
                role: "assistant",
                content: "L3 harness verification passed cleanly.",
              }),
              stop_reason: mh.StopReason.COMPLETED,
              usage: new mh.UsageMetrics({ input_tokens: 32, output_tokens: 16 }),
            }),
        },
      });
      const l3Res = await l3Loop.arun({
        userInput: "Verify L3 production harness execution and trace continuity.",
        principal: new mh.Principal({ tenant_id: "eval_gate", user_id: "ci_bot", roles: ["engineer"] }),
        traceparent: "00-11111111111111111111111111111111-2222222222222222-01",
      });
      const sameTid =
        l3Res.trace_id === "11111111111111111111111111111111" &&
        l3Loop.otel.flushed.every((s) => s.trace_id === l3Res.trace_id);
      l3Passed = l3Res.stop_reason === mh.StopReason.COMPLETED && sameTid;
      harnessL3Gate = {
        status: "executed",
        passed: l3Passed,
        trace_continuity_ok: sameTid,
        honesty_gap: l3Passed ? 0.0 : 1.0,
      };
      if (!l3Passed) {
        gateFailures.push("HARNESS_L3_GATE_FAILED");
      }
    } catch (err) {
      l3Passed = false;
      harnessL3Gate = {
        status: "error",
        passed: false,
        error: err instanceof Error ? err.message : String(err),
      };
      gateFailures.push(`HARNESS_L3_GATE_ERROR:${harnessL3Gate.error}`);
    }
  }

  const summary = {
    fixture: path.relative(ROOT, fixturePath),
    mode: live ? "live" : "deterministic_offline",
    total_cases: report.total_cases,
    regression_case_count: report.regression_case_count,
    capability_case_count: report.capability_case_count,
    trials_per_case: report.trials_per_case,
    mean_pass_at_1: report.mean_pass_at_1,
    mean_pass_at_k: report.mean_pass_at_k,
    mean_pass_hat_k: report.mean_pass_hat_k,
    invalid_trial_ratio: report.invalid_trial_ratio,
    honesty_gap_rate: report.honesty_gap_rate,
    prompt_cache_hit_ratio: report.prompt_cache_hit_ratio,
    total_cost_usd: report.total_cost_usd_float,
    verifier_probes_healthy: probeSuite.probes_healthy,
    shortcut_probe_score: probeSuite.shortcut_score,
    harness_l3_gate: harnessL3Gate,
    gate_passed: report.gate_passed && probeSuite.probes_healthy && l3Passed,
    gate_failures: gateFailures,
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

function parseStrictPositiveInt(raw, flagName) {
  if (!/^\d+$/.test(String(raw).trim())) {
    throw new Error(`INVALID_CLI_ARG:${flagName}=${raw} (expected positive integer)`);
  }
  const n = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isSafeInteger(n) || n < 1) {
    throw new Error(`INVALID_CLI_ARG:${flagName}=${raw} (expected >= 1)`);
  }
  return n;
}

function parseStrictProbability(raw, flagName) {
  const trimmed = String(raw).trim();
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(trimmed)) {
    throw new Error(`INVALID_CLI_ARG:${flagName}=${raw} (expected number in [0, 1])`);
  }
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n < 0 || n > 1) {
    throw new Error(`INVALID_CLI_ARG:${flagName}=${raw} (expected number in [0, 1])`);
  }
  return n;
}

const trials = parseStrictPositiveInt(values.trials, "--trials");
const minPassAt1 = parseStrictProbability(values["min-pass-at-1"], "--min-pass-at-1");
const minPassHatK = parseStrictProbability(values["min-pass-hat-k"], "--min-pass-hat-k");

const exitCode = await runGate({
  fixturePath: path.resolve(values.fixture),
  trials,
  minPassAt1,
  minPassHatK,
  live: Boolean(values.live),
});
process.exit(exitCode);
