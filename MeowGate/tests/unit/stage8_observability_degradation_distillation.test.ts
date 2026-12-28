import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { DegradationLevel, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  AutoencoderAnomalyDetector,
  BatchDualGuard,
  type BatchItemRequest,
  DistillationDatasetBuilder,
  DualTrackBatchEngine,
  EarlyDegradationMonitor,
  FrozenClock,
  FrozenEvalLeakageGuard,
  GracefulDegradationController,
  HeterogeneousShadowMonitor,
  MeowGateSidecar,
  PolicyDeniedError,
  SpotCapacityAdvisor,
  TerminalBusinessError,
  buildOutputFirstSynthesisPlan,
  createBatchItemRequest,
  validateDistillationServingSpec,
  validateLocalZeroEgressEndpoint,
} from "../../src/index.js";

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-stage8-"));
}

describe("Stage 8: Early Degradation & Drift, 4-Tier Graceful Degradation, Anti-Evasion, Batch Dual Guard & Distillation Redlines", () => {
  it("tracks single-span decision telemetry and alerts on all 4 early degradation signals", async () => {
    const mon = new EarlyDegradationMonitor({
      windowSize: 100,
      minSamplesForAlerts: 20,
      confidenceDropThreshold: 0.08,
      psiAlertThreshold: 0.2,
      maxAbstentionRate: 0.15,
      maxJsonFailureRate: 0.01,
    });
    mon.setBaseline({
      meanConfidence: 0.92,
      labelDistribution: { auth: 0.5, billing: 0.5 },
      abstentionRate: 0.02,
    });

    for (let i = 0; i < 25; i += 1) {
      mon.recordEvent({
        label: i % 2 === 0 ? "auth" : "billing",
        confidence: 0.91,
        abstained: false,
        jsonValid: true,
        latencyMs: 40.0,
      });
    }
    const okRep = mon.snapshot();
    expect(okRep.healthy).toBe(true);
    expect(okRep.alerts).toEqual([]);

    const mon2 = new EarlyDegradationMonitor({ minSamplesForAlerts: 20, maxJsonFailureRate: 0.01 });
    mon2.setBaseline({
      meanConfidence: 0.92,
      labelDistribution: { auth: 0.5, billing: 0.5 },
      abstentionRate: 0.02,
    });
    for (let i = 0; i < 40; i += 1) {
      mon2.recordEvent({
        label: i < 30 ? "unknown_new" : "auth",
        confidence: 0.72,
        abstained: i < 10,
        jsonValid: i >= 2,
        latencyMs: 120.0,
      });
    }
    const badRep = mon2.snapshot();
    expect(badRep.healthy).toBe(false);
    expect(badRep.alerts.some((a) => a.includes("CONFIDENCE_MEAN_DROP"))).toBe(true);
    expect(badRep.alerts.some((a) => a.includes("CONCEPT_DRIFT_PSI"))).toBe(true);
    expect(badRep.alerts.some((a) => a.includes("ABSTENTION_OR_HITL_SPIKE"))).toBe(true);
    expect(badRep.alerts.some((a) => a.includes("JSON_VALIDATION_FAILURE_RATE_EXCEEDED"))).toBe(true);

    const sidecar = new MeowGateSidecar();
    const [rec] = sidecar.telemetry.recordDecisionSpan({
      operationName: "meowgate.decide_system1",
      label: "auth",
      confidence: 0.93,
      abstained: false,
      escalated: false,
      jsonValid: true,
      degradationLevel: "L0_FRONTIER",
      durationMs: 42.5,
      costUsd: Rational.of(1, 100_000),
      modelLabel: "system1-fast",
      promptTextForHash: "sensitive user text",
    });
    expect(rec.attributes["meowgate.decision.confidence"]).toBe(0.93);
    expect(rec.attributes["meowgate.degradation.level"]).toBe("L0_FRONTIER");
    expect(rec.attributes["prompt.sha256"]).toBeDefined();
    expect(sidecar.telemetry.earlyDegradationSnapshot().window_size).toBe(1);
    await sidecar.aclose();
  });

  it("executes 4-tier degradation ladder, Autoencoder anti-evasion, shadow divergence breaker & BatchDualGuard", async () => {
    const tmpDir = makeTempDir();
    try {
      const clock = new FrozenClock({ mono: 500.0 });
      const ctrl = new GracefulDegradationController({
        errorRateThreshold: 0.05,
        p95LatencyMsThreshold: 1000.0,
        recoveryCooldownSeconds: 60.0,
        healthyWindowsToRecover: 2,
        clock,
      });
      expect(ctrl.effective_level).toBe(DegradationLevel.L0_FRONTIER);
      expect(ctrl.evaluateHealth({ errorRate: 0.08 })).toBe(DegradationLevel.L1_SMALL);
      expect(ctrl.evaluateHealth({ p95LatencyMs: 1400.0 })).toBe(DegradationLevel.L2_CACHE_FAQ);
      expect(ctrl.evaluateHealth({ budgetUtilization: 0.95 })).toBe(
        DegradationLevel.L3_STATIC_HUMAN,
      );

      ctrl.evaluateHealth();
      expect(ctrl.effective_level).toBe(DegradationLevel.L3_STATIC_HUMAN);
      clock.advance(70.0);
      ctrl.evaluateHealth();
      expect(ctrl.effective_level).toBe(DegradationLevel.L2_CACHE_FAQ);

      const ladderRes = await ctrl.executeWithLadder<unknown>({
        l0FrontierFn: async () => "l0",
        l1SmallFn: async () => "l1",
        l2CacheOrRuleFn: async () => null,
        l3StaticHumanFn: async () => ({ target: "human_review" }),
      });
      expect(ladderRes.level_used).toBe(DegradationLevel.L3_STATIC_HUMAN);
      expect(ladderRes.degraded).toBe(true);
      expect(ladderRes.attempted_levels).toEqual([
        DegradationLevel.L2_CACHE_FAQ,
        DegradationLevel.L3_STATIC_HUMAN,
      ]);

      // Autoencoder feature-evasion anomaly detector
      const ae = new AutoencoderAnomalyDetector({ bottleneckDim: 1, thresholdMargin: 2.0 });
      const normal = Array.from({ length: 30 }, (_, idx) => {
        const v = idx + 1;
        return [v, v * 2.0, v * 3.0];
      });
      ae.fit(normal);
      const vNormal = ae.inspect([10.0, 20.0, 30.0]);
      expect(vNormal.anomalous).toBe(false);
      expect(vNormal.action).toBe("allow");
      const vAdv = ae.inspect([10.0, -50.0, 80.0]);
      expect(vAdv.anomalous).toBe(true);
      expect(vAdv.action).toBe("intercept_to_rule_or_human");

      // Heterogeneous shadow monitor
      expect(
        () =>
          new HeterogeneousShadowMonitor({
            primaryModel: "gpt-4o-mini",
            shadowModel: "gpt-4o",
          }),
      ).toThrow(TerminalBusinessError);

      const shadowMon = new HeterogeneousShadowMonitor({
        primaryModel: "gpt-4o-mini",
        shadowModel: "claude-3-5-haiku",
        maxDivergenceRate: 0.25,
        minSamples: 4,
      });
      let lastOutcome = await shadowMon.evaluate({
        primaryFn: async () => "allow",
        shadowFn: async () => "allow",
        deterministicRuleFn: () => "rule_engine_verdict",
      });
      for (let i = 1; i < 4; i += 1) {
        lastOutcome = await shadowMon.evaluate({
          primaryFn: async () => "allow",
          shadowFn: async () => (i >= 2 ? "deny" : "allow"),
          deterministicRuleFn: () => "rule_engine_verdict",
        });
      }
      expect(shadowMon.circuit_open).toBe(true);
      expect(lastOutcome.source).toBe("deterministic_rule_engine");
      expect(lastOutcome.decision).toBe("rule_engine_verdict");

      // BatchDualGuard: default dry_run=true -> 0 live writes, blocks live without token, authorizes with token
      const eng = new DualTrackBatchEngine({ journalRoot: path.join(tmpDir, "dg_batches") });
      const guard = new BatchDualGuard({
        defaultDryRun: true,
        expectedApprovalToken: "appr-secret-token",
      });
      const items: BatchItemRequest[] = [
        createBatchItemRequest({ item_id: "b1", payload: { x: 1 } }),
        createBatchItemRequest({ item_id: "b2", payload: { x: 2 } }),
      ];
      const liveCalls: string[] = [];
      const worker = async (it: BatchItemRequest): Promise<Record<string, unknown>> => {
        liveCalls.push(it.item_id);
        return { written: it.item_id };
      };

      const dryRep = await eng.runOnlineBatch({
        runId: "dg_1",
        items,
        workerFn: worker,
        dualGuard: guard,
      });
      expect(dryRep.dry_run_preview).toBe(true);
      expect(dryRep.succeeded).toBe(0);
      expect(liveCalls).toEqual([]);

      await expect(
        eng.runOnlineBatch({
          runId: "dg_1",
          items,
          workerFn: worker,
          dualGuard: guard,
          dryRun: false,
          approvalToken: "wrong-token",
        }),
      ).rejects.toThrow(PolicyDeniedError);
      expect(liveCalls).toEqual([]);

      const liveRep = await eng.runOnlineBatch({
        runId: "dg_1",
        items,
        workerFn: worker,
        dualGuard: guard,
        dryRun: false,
        approvalToken: "appr-secret-token",
      });
      expect(liveRep.dry_run_preview).toBeUndefined();
      expect(liveRep.succeeded).toBe(2);
      expect([...liveCalls].sort()).toEqual(["b1", "b2"]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces eval_signature_overlap == 0, Output-First quotas, zero-egress Ollama, LoRA 4-bit redline & Spot plan", async () => {
    const frozenEval = [
      "Reset server root password immediately",
      "Invoice line tax calculation mismatch",
    ];
    const leakGuard = new FrozenEvalLeakageGuard(frozenEval, { nearDupJaccardThreshold: 0.8 });
    const audit = leakGuard.auditTrainTexts([
      "reset server root password immediately!",
      "Check quarterly network latency metrics",
    ]);
    expect(audit.passed).toBe(false);
    expect(audit.eval_signature_overlap).toBe(1);
    expect(audit.leaked_train_indices).toEqual([0]);

    const builder = new DistillationDatasetBuilder({
      teacherFn: async (label, count) => [
        { text: "Reset server root password immediately", label, confidence: 0.98 },
        ...Array.from({ length: count }, (_, i) => ({
          text: `Unique clean training sample for ${label} #${i}`,
          label,
          confidence: 0.95,
        })),
      ],
    });
    const split = await builder.synthesizeDataset({
      labels: ["auth", "billing"],
      samplesPerLabel: 3,
      frozenEvalTexts: frozenEval,
      strictFailOnEvalLeak: false,
    });
    expect(split.eval_signature_overlap).toBe(0);
    expect(split.leaked_filtered_count).toBeGreaterThanOrEqual(2);

    await expect(
      builder.synthesizeDataset({
        labels: ["auth"],
        samplesPerLabel: 2,
        frozenEvalTexts: frozenEval,
        strictFailOnEvalLeak: true,
      }),
    ).rejects.toThrow(TerminalBusinessError);

    const plan = buildOutputFirstSynthesisPlan({
      labels: ["auth", "billing", "ops"],
      totalTargetSamples: 300,
      existingCounts: { auth: 90, billing: 10, ops: 0 },
      synthesisMode: "easy_dataset_ollama",
    });
    expect(plan.quotas_per_label).toEqual({ auth: 10, billing: 90, ops: 100 });
    expect(validateLocalZeroEgressEndpoint("http://127.0.0.1:11434")).toBe("http://127.0.0.1:11434");
    expect(() =>
      validateLocalZeroEgressEndpoint("https://api.external-cloud.example/v1"),
    ).toThrow(TerminalBusinessError);

    const vBad = validateDistillationServingSpec({
      target_architecture: "llm_lora",
      base_model_id: "qwen2.5-14b-instruct-4bit",
      base_variant: "base",
      train_sample_count: 4000,
      eval_signature_overlap: 0,
      merge_lora: true,
      merge_on_quantized_base: true,
      merge_base_dtype: "nf4",
      ptq_format: "awq",
    });
    expect(vBad.passed).toBe(false);
    expect(vBad.violations.some((x) => x.includes("LORA_MERGE_ON_4BIT_FORBIDDEN"))).toBe(true);
    expect(vBad.violations.some((x) => x.includes("SMALL_DATA_LORA_REQUIRES_CHAT_BASE"))).toBe(true);

    const vGood = validateDistillationServingSpec({
      target_architecture: "llm_lora",
      base_model_id: "qwen2.5-14b-instruct",
      base_variant: "chat",
      train_sample_count: 6000,
      eval_signature_overlap: 0,
      merge_lora: true,
      merge_on_quantized_base: false,
      merge_base_dtype: "bf16",
      ptq_format: "awq",
      serving_engine: "vllm",
    });
    expect(vGood.passed).toBe(true);
    expect(vGood.recommended_runtime).toBe("vllm");

    const spot = SpotCapacityAdvisor.plan({
      onDemandHourlyUsd: Rational.of(10, 1),
      spotDiscountFactor: Rational.of(7, 10),
      preemptionNoticeSeconds: 120,
      perItemCheckpointSeconds: 5,
    });
    expect(spot.spot_hourly_usd.equals(Rational.of(7, 1))).toBe(true);
    expect(spot.savings_pct).toBe(30.0);
    expect(spot.checkpoint_safe).toBe(true);
  });
});
