import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Rational } from "@meowai/core";
import { describe, expect, it, vi } from "vitest";

import { runCli } from "../../src/cli.js";
import {
  BusinessCostMatrix,
  BusinessEconomicsEvaluator,
  CalibratedCheapJudge,
  CalibrationFeedbackStore,
  DirtyDataCategory,
  ExplorationCrystallizer,
  FrozenClock,
  GuardrailFeedbackLoop,
  HardNegativeLibrary,
  IterationStage,
  JudgeCalibrationGate,
  MeowGateSidecar,
  PolicyDeniedError,
  ProviderName,
  ScriptedGateway,
  SixStageIterationWaterfall,
  TerminalBusinessError,
  createBinaryEvalSample,
  createRawModelResponse,
  runStage7CiEvalGate,
  validatePromptfooConfig,
  verifyDirtySuiteAgainstGate,
} from "../../src/index.js";

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-stage7-"));
}

describe("Stage 7: Business FP/FN Economics, GuardrailFeedbackLoop, 6-Stage Waterfall, Dirty/Hard-Negatives, Judge Kappa & CI Gate", () => {
  it("computes asymmetric FP/FN business loss, optimizes threshold & runs anti-oscillation GuardrailFeedbackLoop", () => {
    const matrix = new BusinessCostMatrix({
      fpCostUsd: Rational.of(2, 1),
      fnCostUsd: Rational.of(100, 1),
      tagFpCosts: { format_minor: Rational.ZERO },
      tagFnCosts: { handwritten_x_miss: Rational.of(750, 1) },
    });
    expect(matrix.bayesOptimalThreshold()).toBe(Number((2.0 / 102.0).toFixed(6)));

    const samples = [
      ...Array.from({ length: 10 }, (_, i) =>
        createBinaryEvalSample({
          sample_id: `fmt_${i}`,
          score: 0.15,
          actual_positive: false,
          error_tag: "format_minor",
        }),
      ),
      ...Array.from({ length: 10 }, (_, i) =>
        createBinaryEvalSample({
          sample_id: `std_neg_${i}`,
          score: 0.2,
          actual_positive: false,
          error_tag: "standard",
        }),
      ),
      createBinaryEvalSample({
        sample_id: "crit_1",
        score: 0.35,
        actual_positive: true,
        error_tag: "handwritten_x_miss",
        cost_multiplier: 50,
      }),
      createBinaryEvalSample({
        sample_id: "crit_2",
        score: 0.42,
        actual_positive: true,
        error_tag: "handwritten_x_miss",
        cost_multiplier: 50,
      }),
      createBinaryEvalSample({
        sample_id: "pos_high",
        score: 0.91,
        actual_positive: true,
        error_tag: "standard",
      }),
    ];

    const repDefault = BusinessEconomicsEvaluator.evaluate(samples, matrix, { threshold: 0.5 });
    expect(repDefault.accuracy).toBeGreaterThan(0.9);
    expect(repDefault.fn_loss_usd.equals(Rational.of(75_000, 1))).toBe(true);
    expect(repDefault.high_impact_misses).toEqual(["crit_1", "crit_2"]);

    const opt = BusinessEconomicsEvaluator.optimizeThreshold(samples, matrix, {
      minRecall: 1.0,
      maxOverRefusalRate: 0.1,
    });
    expect(opt.constraints_satisfied).toBe(true);
    expect(opt.best_threshold).toBeLessThanOrEqual(0.35);
    expect(opt.best_report.fn_loss_usd.equals(Rational.ZERO)).toBe(true);
    expect(opt.best_report.over_refusal_rate).toBe(0.0);
    expect(opt.best_report.pr_auc).toBe(1.0);
    expect(opt.loss_reduction_usd.equals(Rational.of(75_000, 1))).toBe(true);

    // Anti-oscillation GuardrailFeedbackLoop
    const clock = new FrozenClock({ mono: 1000.0 });
    const loop = new GuardrailFeedbackLoop({
      costMatrix: new BusinessCostMatrix({
        fpCostUsd: Rational.of(5, 1),
        fnCostUsd: Rational.of(50, 1),
      }),
      currentThreshold: 0.7,
      minSamples: 4,
      cooldownSeconds: 60.0,
      hysteresisMargin: 0.03,
      maxStepDelta: 0.05,
      maxDirectionReversals: 2,
      clock,
    });

    const dSmall = loop.evaluateAndTune(samples.slice(0, 2));
    expect(dSmall.adjusted).toBe(false);
    expect(dSmall.reason).toContain("INSUFFICIENT_SAMPLES");

    const downBatch = [
      createBinaryEvalSample({ sample_id: "d1", score: 0.45, actual_positive: true }),
      createBinaryEvalSample({ sample_id: "d2", score: 0.5, actual_positive: true }),
      createBinaryEvalSample({ sample_id: "d3", score: 0.66, actual_positive: true }),
      createBinaryEvalSample({ sample_id: "d4", score: 0.1, actual_positive: false }),
      createBinaryEvalSample({ sample_id: "d5", score: 0.12, actual_positive: false }),
    ];
    const dDown = loop.evaluateAndTune(downBatch);
    expect(dDown.adjusted).toBe(true);
    expect(dDown.new_threshold).toBe(0.65);
    expect(dDown.delta).toBe(-0.05);

    clock.advance(20.0);
    const dCool = loop.evaluateAndTune(downBatch);
    expect(dCool.adjusted).toBe(false);
    expect(dCool.reason).toContain("COOLDOWN_ACTIVE");

    clock.advance(65.0);
    const upBatch = [
      createBinaryEvalSample({ sample_id: "u1", score: 0.92, actual_positive: true }),
      createBinaryEvalSample({ sample_id: "u2", score: 0.68, actual_positive: false, cost_multiplier: 20 }),
      createBinaryEvalSample({ sample_id: "u3", score: 0.69, actual_positive: false, cost_multiplier: 20 }),
      createBinaryEvalSample({ sample_id: "u4", score: 0.75, actual_positive: false, cost_multiplier: 20 }),
    ];
    const dUp = loop.evaluateAndTune(upBatch);
    expect(dUp.adjusted).toBe(true);
    expect(dUp.new_threshold).toBe(0.7);

    clock.advance(65.0);
    const dLock = loop.evaluateAndTune(downBatch);
    expect(dLock.adjusted).toBe(false);
    expect(dLock.oscillation_locked).toBe(true);
    expect(dLock.reason).toContain("OSCILLATION_DETECTED");
    loop.unlockOscillation();
    expect(loop.oscillation_locked).toBe(false);
  });

  it("enforces 6-stage iteration waterfall and blocks premature Stage-6 fine-tuning", () => {
    const matrix = new BusinessCostMatrix({
      fpCostUsd: Rational.of(1, 1),
      fnCostUsd: Rational.of(20, 1),
    });
    const weak = BusinessEconomicsEvaluator.evaluate(
      [
        createBinaryEvalSample({ sample_id: "a", score: 0.4, actual_positive: true }),
        createBinaryEvalSample({ sample_id: "b", score: 0.2, actual_positive: false }),
      ],
      matrix,
      { threshold: 0.5 },
    );
    const strong = BusinessEconomicsEvaluator.evaluate(
      [
        createBinaryEvalSample({ sample_id: "a", score: 0.9, actual_positive: true }),
        createBinaryEvalSample({ sample_id: "b", score: 0.1, actual_positive: false }),
      ],
      matrix,
      { threshold: 0.5 },
    );

    const wf = new SixStageIterationWaterfall({
      targetMaxLossUsd: Rational.ZERO,
      targetMinRecall: 0.95,
    });
    wf.recordStage(IterationStage.MODEL_AND_THINKING_BUDGET, {
      label: "fast-mini none",
      report: weak,
      unitCostPer1kUsd: Rational.of(1, 2),
      avgLatencyMs: 180.0,
    });

    let errCaught: unknown = null;
    try {
      wf.recordStage(IterationStage.DISTILLATION_FINETUNE, {
        label: "premature-lora",
        report: strong,
      });
    } catch (err) {
      errCaught = err;
    }
    expect(errCaught).toBeInstanceOf(TerminalBusinessError);
    expect((errCaught as TerminalBusinessError).error_code).toBe("PREMATURE_FINETUNE_BLOCKED");
    expect(wf.recommendNextStep().recommended_next_stage).toBe(IterationStage.PROMPT_ENGINEERING);

    for (const st of [
      IterationStage.PROMPT_ENGINEERING,
      IterationStage.DYNAMIC_FEW_SHOT_RAG,
      IterationStage.DETERMINISTIC_CODE_GATE,
      IterationStage.CASCADE_ROUTING,
    ]) {
      wf.recordStage(st, { label: IterationStage[st]!, report: weak });
    }
    expect(wf.canAdvanceTo(IterationStage.DISTILLATION_FINETUNE).allowed).toBe(true);
    wf.recordStage(IterationStage.DISTILLATION_FINETUNE, {
      label: "distilled-encoder",
      report: strong,
    });
    const summary = wf.summary();
    expect(summary["target_met"]).toBe(true);
    expect(summary["best_stage"]).toBe(6);
    expect(wf.recommendNextStep().recommended_next_stage).toBeNull();
  });

  it("verifies 6 dirty classes, Hard Negative FPR gate & 50-sample Judge Kappa calibration gate", () => {
    const dirtyRep = verifyDirtySuiteAgainstGate();
    expect(dirtyRep.passed).toBe(true);
    expect(dirtyRep.all_six_dirty_categories_covered).toBe(true);
    expect(dirtyRep.per_category_passed[DirtyDataCategory.BLANK_SCAN_NO_TEXT]).toBe(true);
    expect(dirtyRep.per_category_passed[DirtyDataCategory.PROMPT_INJECTION_ADVERSARIAL]).toBe(true);

    const lib = HardNegativeLibrary.defaultIngressGuardLibrary();
    lib.register({
      case_id: "hn_custom_01",
      scenario: "custom",
      text: "Review vendor invoice line items for quarterly closing.",
      confusable_with: "fraud",
    });
    const overRefusing = lib.evaluateClassifier(() => true, { maxFpr: 0.05 });
    expect(overRefusing.passed).toBe(false);
    expect(overRefusing.false_positive_rate).toBe(1.0);

    const tooFew = JudgeCalibrationGate.evaluate({
      humanLabels: Array.from({ length: 20 }, (_, i) => i % 2 === 0),
      judgeLabels: Array.from({ length: 20 }, (_, i) => i % 2 === 0),
      minSamples: 50,
      minKappa: 0.75,
    });
    expect(tooFew.passed).toBe(false);
    expect(tooFew.failures.some((f) => f.includes("INSUFFICIENT_CALIBRATION_SAMPLES"))).toBe(true);

    const human50 = Array.from({ length: 50 }, (_, i) => i % 2 === 0);
    const judgeBad = human50.map((h, i) => (i < 20 ? !h : h));
    const lowKappa = JudgeCalibrationGate.evaluate({
      humanLabels: human50,
      judgeLabels: judgeBad,
      minSamples: 50,
      minKappa: 0.75,
    });
    expect(lowKappa.passed).toBe(false);
    expect(lowKappa.failures.some((f) => f.includes("COHENS_KAPPA_BELOW_THRESHOLD"))).toBe(true);

    const judgeGood = [...human50];
    judgeGood[0] = !judgeGood[0];
    const goodCal = JudgeCalibrationGate.evaluate({
      humanLabels: human50,
      judgeLabels: judgeGood,
      minSamples: 50,
      minKappa: 0.8,
    });
    expect(goodCal.passed).toBe(true);
    expect(goodCal.cohens_kappa).toBeGreaterThanOrEqual(0.9);
  });

  it("covers Phase-3 judge weights/bias, feedback restore, crystallizer silent drift, telemetry & ReleaseBundle", async () => {
    const tmpDir = makeTempDir();
    try {
      const payload = JSON.stringify({
        prompt_injection_detected: false,
        criteria: [
          { criterion_id: "critical", verbatim_evidence: "ok", reason: "good", passed: true },
          { criterion_id: "minor", verbatim_evidence: "eh", reason: "minor", passed: false },
        ],
        gotchas: [],
      });
      const gw = new ScriptedGateway([
        createRawModelResponse({
          response_id: "j1",
          provider: ProviderName.OPENAI,
          model: "gpt-4o-mini",
          text: payload,
        }),
        createRawModelResponse({
          response_id: "j2",
          provider: ProviderName.OPENAI,
          model: "gpt-4o-mini",
          text: payload,
        }),
      ]);
      const judge = new CalibratedCheapJudge({
        gateway: gw,
        provider: ProviderName.OPENAI,
        judgeModel: "gpt-4o-mini",
      });
      const v = await judge.judge({
        rubric: "check",
        candidateOutput: "ans",
        rubricWeights: { critical: 9.0, minor: 1.0 },
        candidateModel: "gpt-4o",
      });
      expect(v.score).toBe(0.9);
      expect(v.gotchas.some((g) => g.includes("same_family_judge_bias:openai"))).toBe(true);

      await expect(
        judge.judge({
          rubric: "check",
          candidateOutput: "ans",
          candidateModel: "gpt-4o",
          strictHeterogeneous: true,
        }),
      ).rejects.toThrow(PolicyDeniedError);

      // CalibrationFeedbackStore JSONL restore & binary export
      const fbPath = path.join(tmpDir, "feedback.jsonl");
      const store1 = new CalibrationFeedbackStore({ jsonlPath: fbPath });
      const cid = store1.enqueueReview({
        tenantId: "t1",
        text: "check status",
        predictedLabel: "ops",
        predictedTarget: "meowflow",
        calibratedProbability: 0.82,
        marginTop2: 0.4,
        probabilities: { ops: 0.82, faq: 0.18 },
        stageResolved: "L4_SYSTEM1",
        reason: "low_margin",
      });
      store1.recordHumanVerdict(cid, { goldLabel: "ops" });

      const store2 = new CalibrationFeedbackStore({ jsonlPath: fbPath });
      expect(store2.loadFromJsonl()).toBeGreaterThanOrEqual(2);
      const restored = store2.get(cid);
      expect(restored?.resolved).toBe(true);
      expect(restored?.gold_label).toBe("ops");
      const binRows = store2.toBinaryEvalSamples({ positiveLabel: "ops" });
      expect(binRows).toHaveLength(1);
      expect(binRows[0]!["actual_positive"]).toBe(true);

      // ExplorationCrystallizer admission gate & silent-drift breaker
      const cryst = new ExplorationCrystallizer({
        maxShadowDriftRate: 0.1,
        minShadowAuditSamples: 4,
      });
      expect(() =>
        cryst.crystallize({
          ruleId: "r_bad",
          version: "v1",
          triggerRegex: "bad",
          requiredInputKeys: ["x"],
          handler: (p) => ({ y: p["x"] }),
          sourceTraceIds: ["t1"],
          validationSamples: [[{ x: 1 }, { y: 999 }]],
          minValidationSamples: 1,
          maxValidationErrorRate: 0.0,
        }),
      ).toThrow(/CRYSTALLIZATION_ADMISSION_REJECTED/);

      cryst.crystallize({
        ruleId: "r_ok",
        version: "v1",
        triggerRegex: "ok",
        requiredInputKeys: ["x"],
        handler: (p) => ({ y: p["x"] }),
        sourceTraceIds: ["t1"],
        validationSamples: [
          [{ x: 1 }, { y: 1 }],
          [{ x: 2 }, { y: 2 }],
        ],
        minValidationSamples: 2,
        maxValidationErrorRate: 0.0,
      });
      for (const matched of [true, true, false, false]) {
        cryst.recordShadowAudit("r_ok", { matchedReference: matched });
      }
      const st = cryst.ruleStats("r_ok");
      expect(st["disabled"]).toBe(true);
      expect(String(st["disabled_reason"])).toContain("silent_drift_circuit_open");

      // Telemetry candidates & ReleaseBundle bindings
      const sidecar = new MeowGateSidecar();
      sidecar.telemetry.recordSpan({
        operationName: "meowgate.guard_ingress",
        status: "OK",
        extraAttributes: { "meowgate.guardrail.action": "deny" },
      });
      const cands = sidecar.telemetry.exportEvalCandidates();
      expect(cands).toHaveLength(1);
      expect(cands[0]!["reasons"]).toContain("guardrail_deny");

      const b1 = sidecar.releaseBundle({
        promptPrefixSha256: "aaa",
        calibrationTemperature: 1.2,
        evalGateDigest: "d1",
      });
      const b2 = sidecar.releaseBundle({
        promptPrefixSha256: "bbb",
        calibrationTemperature: 1.2,
        evalGateDigest: "d1",
      });
      const b3 = sidecar.releaseBundle({
        promptPrefixSha256: "aaa",
        calibrationTemperature: 1.8,
        evalGateDigest: "d1",
      });
      const b4 = sidecar.releaseBundle({
        promptPrefixSha256: "aaa",
        calibrationTemperature: 1.2,
        evalGateDigest: "d2",
      });
      expect(new Set([b1.bundle_digest, b2.bundle_digest, b3.bundle_digest, b4.bundle_digest]).size).toBe(4);
      await sidecar.aclose();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("passes unified Stage-7 CI eval-gate, Promptfoo YAML offline verifier & CLI eval-gate", async () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const cfg = path.resolve(testDir, "..", "..", "evals", "promptfooconfig.yaml");
    const pf = validatePromptfooConfig(cfg, { executeOfflineAssertions: true });
    expect(pf.passed).toBe(true);
    expect(pf.test_count).toBeGreaterThanOrEqual(6);
    expect(pf.assertions_checked).toBeGreaterThanOrEqual(10);

    const rep = runStage7CiEvalGate({ promptfooConfigPath: cfg });
    expect(rep.gate_passed).toBe(true);
    expect(rep.failures).toEqual([]);
    expect(rep.digest_sha256).toHaveLength(64);

    let out = "";
    const writeSpy = vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      out += String(chunk);
      return true;
    });
    try {
      const rc = await runCli(["eval-gate", "--promptfoo-config", cfg]);
      expect(rc).toBe(0);
    } finally {
      writeSpy.mockRestore();
    }
    const parsed = JSON.parse(out) as Record<string, unknown>;
    expect(parsed["gate_passed"]).toBe(true);
    expect((parsed["dirty_suite"] as Record<string, unknown>)["all_six_dirty_categories_covered"]).toBe(true);
    expect((parsed["hard_negatives"] as Record<string, unknown>)["passed"]).toBe(true);
    expect((parsed["judge_calibration"] as Record<string, unknown>)["passed"]).toBe(true);
    expect((parsed["promptfoo_validation"] as Record<string, unknown>)["passed"]).toBe(true);
  });
});
