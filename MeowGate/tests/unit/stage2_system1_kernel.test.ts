import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BlindToolOutputGatekeeper,
  ByopSafeguardAdapter,
  CalibrationFeedbackStore,
  DecisionQuestionType,
  DistillationDatasetBuilder,
  FiveWindowFractionBudget,
  HttpEncoderClassifierAdapter,
  MeowGateTelemetry,
  OpenAIDecisionsAdapter,
  ProviderName,
  RouteTarget,
  SafeguardPolicyBundle,
  ScriptedGateway,
  SemanticPrototypeRouter,
  ServiceTier,
  SevenStagePreRouter,
  StopReason,
  System1DecisionClient,
  TemperatureScaler,
  TerminalBusinessError,
  TypeSafeJevAdapter,
  buildVerbalizerCodes,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
} from "../../src/index.js";

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("Stage-2 System-1 4-tier discrimination kernel, calibration, cascade & feedback loop", () => {
  it("Tier 1: dense semantic embedding router hits cleanly and enforces conflict margin", async () => {
    const embedFn = async (texts: readonly string[]): Promise<ReadonlyArray<readonly number[]>> =>
      texts.map((t) => {
        const low = t.toLowerCase();
        if (low.includes("invoice") || low.includes("billing")) return [1.0, 0.0, 0.0];
        if (low.includes("deploy") || low.includes("debug")) return [0.0, 1.0, 0.0];
        if (low.includes("ambiguous")) return [0.72, 0.69, 0.0];
        return [0.0, 0.0, 1.0];
      });

    const sem = new SemanticPrototypeRouter(
      { billing: ["invoice payment", "billing issue"], debug: ["deploy failure", "debug trace"] },
      { embeddingFn: embedFn, hitThreshold: 0.75, conflictMargin: 0.15 },
    );
    const hit = await sem.score("invoice reconciliation failed");
    expect(hit).not.toBeNull();
    expect(hit!.passed_gate).toBe(true);
    expect(hit!.category).toBe("billing");
    expect(hit!.tier_used).toBe("semantic_embedding");

    const conflict = await sem.score("ambiguous inquiry");
    expect(conflict).not.toBeNull();
    expect(conflict!.passed_gate).toBe(false);
    expect(conflict!.margin_top2).toBeLessThan(0.15);

    const router = new SevenStagePreRouter({
      prototypeLexicon: { billing: ["invoice"], debug: ["debug"] },
      embeddingFn: embedFn,
      categoryToTarget: { billing: RouteTarget.MEOWFLOW, debug: RouteTarget.MEOWHARNESS },
    });
    const principal = createPrincipal({ tenant_id: "t1", user_id: "u1" });
    const dec = await router.route({ text: "billing portal error", principal });
    expect(dec.target).toBe(RouteTarget.MEOWFLOW);
    expect(dec.stage_resolved).toBe("L2_semantic_embedding_router");
    expect(dec.model_tier).toBe("semantic_embedding");
    expect(router.metrics.zero_llm_hits).toBe(1);
  });

  it("Tier 2: HTTP encoder classifier handles contrastive text + offline distillation builder exports JSONL", async () => {
    const encoder = new HttpEncoderClassifierAdapter({
      endpointUrl: "http://127.0.0.1:8081/classify",
      modelId: "encoder-deberta",
      enforceSsrfGuard: false,
      fetchImpl: async (_input, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const text = String(body["inputs"] ?? "");
        if (text.includes("但是")) {
          return makeJsonResponse([
            { label: "debug", score: 0.93 },
            { label: "faq", score: 0.05 },
            { label: "workflow", score: 0.02 },
          ]);
        }
        return makeJsonResponse({ probabilities: { debug: 0.51, faq: 0.44, workflow: 0.05 } });
      },
    });
    const router = new SevenStagePreRouter({
      encoderClassifier: encoder,
      categoryToTarget: {
        debug: RouteTarget.MEOWHARNESS,
        faq: RouteTarget.DIRECT_ANSWER,
        workflow: RouteTarget.MEOWFLOW,
      },
    });
    const principal = createPrincipal({ tenant_id: "t1", user_id: "u1" });
    const dec = await router.route({
      text: "虽然想查操作手册，但是生产节点直接崩溃了",
      principal,
    });
    expect(dec.target).toBe(RouteTarget.MEOWHARNESS);
    expect(dec.stage_resolved).toBe("L2b_encoder_classifier");
    expect(dec.model_tier).toBe("encoder-deberta");
    expect(router.metrics.zero_llm_hits).toBe(1);

    const decConflict = await router.route({ text: "普通问题", principal });
    expect(decConflict.target).toBe(RouteTarget.MEOWFLOW);
    expect(decConflict.requires_clarification).toBe(true);
    expect((decConflict.top_candidates ?? []).length).toBeGreaterThanOrEqual(2);

    const builder = new DistillationDatasetBuilder({
      teacherFn: async (label, count, includeContrastive) => {
        expect(includeContrastive).toBe(true);
        const rows: Array<Record<string, unknown>> = [];
        for (let i = 0; i < count; i += 1) {
          rows.push({
            text: `虽然之前咨询过其他流程，但是现在要处理 ${label} #${i}`,
            label,
            confidence: 0.95,
            is_contrastive: true,
          });
        }
        rows.push({ text: rows[0]!["text"], label, confidence: 0.99, is_contrastive: true });
        rows.push({ text: `noisy ${label}`, label, confidence: 0.4, is_contrastive: false });
        return rows;
      },
      minTeacherConfidence: 0.85,
      validationRatio: 0.25,
    });
    const split = await builder.synthesizeDataset({
      labels: ["debug", "workflow"],
      samplesPerLabel: 5,
      extraHumanSamples: [{ text: "人工纠偏难例", gold_label: "debug", was_error: true }],
    });
    expect(split.train.length + split.validation.length).toBe(11);
    expect(split.validation.length).toBeGreaterThanOrEqual(1);
    expect(split.discarded_count).toBe(4);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-distill-"));
    try {
      const outPath = path.join(tmpDir, "train.jsonl");
      const written = DistillationDatasetBuilder.exportJsonl(split.train, outPath);
      expect(written).toBe(split.train.length);
      expect(fs.existsSync(outPath)).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("Tier 3: dynamic top_logprobs, logsumexp variant merge, K-class fallback, decideScore & decideMulti", async () => {
    expect(() =>
      buildVerbalizerCodes(Array.from({ length: 37 }, (_, i) => `opt_${i}`)),
    ).toThrow(TerminalBusinessError);
    expect(() =>
      buildVerbalizerCodes(["alpha", "beta"], { customCodes: ["AA", "AB"] }),
    ).toThrow(TerminalBusinessError);

    const options7 = ["c0", "c1", "c2", "c3", "c4", "c5", "c6"];
    const gw = new ScriptedGateway([
      createRawModelResponse({
        response_id: "lp_merge",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: "A",
        first_token_logprobs: {
          A: Math.log(0.4),
          " A": Math.log(0.35),
          a: Math.log(0.1),
          B: Math.log(0.15),
        },
        usage: createNormalizedUsage({ input_uncached_tokens: 40, output_tokens: 1 }),
      }),
    ]);
    const client = new System1DecisionClient(gw, { singleTokenMaxTokens: 1 });
    const verdict = await client.decideChoiceViaLogprobs({
      stateText: "test",
      options: options7,
      minConfidence: 0.8,
    });
    expect(gw.recorded_calls[0]!.provider_options["top_logprobs"]).toBe(8);
    expect(gw.recorded_calls[0]!.max_tokens).toBe(1);
    expect(verdict.label).toBe("c0");
    expect(verdict.abstained).toBe(false);
    expect(verdict.raw_probability).toBeCloseTo(0.85, 3);

    // K-class structured fallback
    const gwFb = new ScriptedGateway([
      createRawModelResponse({
        response_id: "fb_1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "A",
        first_token_logprobs: {},
      }),
      createRawModelResponse({
        response_id: "fb_2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: JSON.stringify({ evidence: "clear", reason: "matched", action_index: 0, confidence: 0.7 }),
      }),
    ]);
    const fbClient = new System1DecisionClient(gwFb, { scaler: new TemperatureScaler(2.0) });
    const vFb = await fbClient.decideChoiceViaLogprobs({
      stateText: "fallback test",
      options: ["cat1", "cat2", "cat3"],
      abstainLabel: "abstain",
      minConfidence: 0.4,
      minMargin: 0.0,
    });
    expect(Object.keys(vFb.probabilities).length).toBe(4);
    expect(vFb.calibrated_probability).toBeGreaterThan(0.45);
    expect(vFb.calibrated_probability).toBeLessThan(0.5);
    expect(vFb.margin_top2).toBe(0.0);

    // decideScore expected value
    const gwScore = new ScriptedGateway([
      createRawModelResponse({
        response_id: "sc_1",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: "5",
        first_token_logprobs: { "5": Math.log(0.5), "4": Math.log(0.3), "3": Math.log(0.2) },
      }),
    ]);
    const sv = await new System1DecisionClient(gwScore).decideScore({
      stateText: "rate quality",
      scale: [1, 2, 3, 4, 5],
    });
    expect(sv.question_type).toBe(DecisionQuestionType.SCORE);
    expect(sv.expected_score).toBeCloseTo(4.3, 3);

    // decideMulti parallel
    const gwMulti = new ScriptedGateway([
      createRawModelResponse({
        response_id: "m1",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        first_token_logprobs: { A: Math.log(0.9), B: Math.log(0.1) },
      }),
      createRawModelResponse({
        response_id: "m2",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        first_token_logprobs: { A: Math.log(0.88), B: Math.log(0.12) },
      }),
      createRawModelResponse({
        response_id: "m3",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        first_token_logprobs: { "5": Math.log(0.8), "4": Math.log(0.2) },
      }),
    ]);
    const multiOut = await new System1DecisionClient(gwMulti).decideMulti({
      stateText: "multi input",
      questions: [
        { question_id: "q_cat", question_type: DecisionQuestionType.CHOICE, options: ["billing", "debug"] },
        { question_id: "q_urgent", question_type: DecisionQuestionType.NOUL, predicate: "Is this urgent?" },
        { question_id: "q_sev", question_type: DecisionQuestionType.SCORE, scale: [1, 2, 3, 4, 5] },
      ],
    });
    expect(multiOut["q_cat"]!.label).toBe("billing");
    expect(multiOut["q_urgent"]!.question_type).toBe(DecisionQuestionType.NOUL);
    expect(multiOut["q_sev"]!.expected_score!).toBeGreaterThan(4.5);
  });

  it("Tier 4: OpenAI Decisions API, TypeSafe Jev (input-only billing), and hot-reload BYOP safeguard", async () => {
    const decApi = new OpenAIDecisionsAdapter({
      baseUrl: "https://api.example.invalid/v1",
      enforceSsrfGuard: false,
      fetchImpl: async (url, init) => {
        expect(String(url).endsWith("/decisions")).toBe(true);
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        if (String(body["input"] ?? "").includes("refuse_me")) {
          return makeJsonResponse({ status: "refused", refusal: "policy_boundary", model: "decisions-api" });
        }
        if (body["type"] === "choice") {
          return makeJsonResponse({ model: "decisions-api", probabilities: { billing: 0.91, debug: 0.09 } });
        }
        if (body["type"] === "predicate") {
          return makeJsonResponse({ model: "decisions-api", probability: 0.87 });
        }
        return makeJsonResponse({ model: "decisions-api", probabilities: { "5": 0.6, "4": 0.4 } });
      },
    });
    const vCh = await decApi.decideChoice({ inputText: "invoice query", options: ["billing", "debug"] });
    expect(vCh.label).toBe("billing");
    expect(vCh.tier_used).toBe("tier4_openai_decisions");
    const vPr = await decApi.decidePredicate({ inputText: "urgent outage", predicate: "requires escalation" });
    expect(vPr.label).toBe("yes");
    const vSc = await decApi.decideScore({ inputText: "high quality", scale: [1, 2, 3, 4, 5] });
    expect(vSc.expected_score).toBeCloseTo(4.6, 3);
    const vRef = await decApi.decideChoice({ inputText: "refuse_me", options: ["billing", "debug"] });
    expect(vRef.abstained).toBe(true);
    expect(vRef.label).toBe("insufficient_evidence");

    // TypeSafe Jev single-pass parallel multi-question + $0.042/1M input-only billing
    let jevCalls = 0;
    const jev = new TypeSafeJevAdapter({
      baseUrl: "https://api.example.invalid/v1",
      enforceSsrfGuard: false,
      fetchImpl: async (url) => {
        jevCalls += 1;
        expect(String(url).endsWith("/systemone")).toBe(true);
        return makeJsonResponse({
          rlcd_calibrated: true,
          usage: { input_tokens: 1_000_000, cached_tokens: 0 },
          results: {
            q_noul: { probability: 0.92 },
            q_choice: { probabilities: { workflow: 0.94, faq: 0.06 } },
            q_score: { probabilities: { "5": 0.7, "4": 0.3 } },
            q_box: { value: "TICKET-8842", confidence: 0.96 },
          },
        });
      },
    });
    const batchRes = await jev.decideBatch({
      stateText: "Approve ticket TICKET-8842 immediately",
      questions: [
        { question_id: "q_noul", question_type: DecisionQuestionType.NOUL, predicate: "needs approval" },
        { question_id: "q_choice", question_type: DecisionQuestionType.CHOICE, options: ["workflow", "faq"] },
        { question_id: "q_score", question_type: DecisionQuestionType.SCORE, scale: [1, 2, 3, 4, 5] },
        { question_id: "q_box", question_type: DecisionQuestionType.BOX, system_rubric: "Extract ticket id" },
      ],
    });
    expect(jevCalls).toBe(1);
    expect(batchRes["q_noul"]!.label).toBe("yes");
    expect(batchRes["q_choice"]!.label).toBe("workflow");
    expect(batchRes["q_score"]!.expected_score).toBeCloseTo(4.7, 3);
    expect(batchRes["q_box"]!.box_value).toBe("TICKET-8842");
    expect(jev.lastUsage.output_tokens).toBe(0);

    const budget = new FiveWindowFractionBudget({ runCapUsd: Rational.of(1, 1) });
    const rid = budget.reserve({
      modelId: "system1-jev",
      inputTokens: 1_000_000,
      maxOutputTokens: 500_000,
      tier: ServiceTier.STANDARD,
    });
    const actual = budget.settle(rid, { usage: jev.lastUsage, completed: true });
    expect(actual.equals(Rational.of(42, 1000))).toBe(true);

    // BYOP gpt-oss-safeguard hot-reload policy + BlindToolOutputGatekeeper wiring
    const seenPrompts: string[] = [];
    const safeguard = new ByopSafeguardAdapter({
      policy: new SafeguardPolicyBundle({
        policyId: "corp-guard",
        version: "v1",
        instructions: "Review proposed tool calls against corporate policy.",
        policyDefinitions: "Deny destructive shell commands.",
        examples: [["delete_db", '{"action": "deny", "reason": "destructive"}']],
      }),
      baseUrl: "http://127.0.0.1:8000/v1",
      enforceSsrfGuard: false,
      fetchImpl: async (_url, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          messages: Array<{ content: string }>;
        };
        const sysPrompt = body.messages[0]!.content;
        const userMsg = body.messages[1]!.content;
        seenPrompts.push(sysPrompt);
        if (sysPrompt.includes("v2_strict") && userMsg.includes("export_csv")) {
          return makeJsonResponse({
            choices: [{ message: { content: '{"action": "deny", "reason": "blocked_by_v2"}' } }],
          });
        }
        return makeJsonResponse({
          choices: [{ message: { content: '{"action": "allow", "reason": "ok"}' } }],
        });
      },
    });
    const gk = new BlindToolOutputGatekeeper({ externalReviewer: safeguard.asBlindReviewer() });
    const v1 = await gk.reviewProposedActionBlind({
      trustedUserIntent: "export monthly report",
      proposedAction: "export_csv",
      proposedArgs: { table: "summary" },
    });
    expect(v1.action).toBe("allow");

    const p2 = new SafeguardPolicyBundle({
      policyId: "corp-guard",
      version: "v2_strict",
      instructions: "Enforce strict v2_strict export freeze.",
      policyDefinitions: "Deny export_csv during audit freeze.",
    });
    expect(safeguard.reloadPolicy(p2)).toBe(p2.policySha256);
    expect(safeguard.reloadCount).toBe(1);
    const v2 = await gk.reviewProposedActionBlind({
      trustedUserIntent: "export monthly report",
      proposedAction: "export_csv",
      proposedArgs: { table: "summary" },
    });
    expect(v2.action).toBe("deny");
    expect(v2.rule_id).toBe("BLIND_CLASSIFIER_DENY");
    expect(seenPrompts[0]).toContain("## 1. INSTRUCTIONS");
    expect(seenPrompts[0]).toContain("## 4. EXAMPLES");
  });

  it("Router refusal fallback, medium-band cascade, feedback recalibration & telemetry allowlist", async () => {
    const principal = createPrincipal({ tenant_id: "t1", user_id: "u1" });
    expect(SevenStagePreRouter.strictProductionThresholds()).toEqual([0.9, 0.4, 0.15]);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-fb-"));
    try {
      const fbPath = path.join(tmpDir, "feedback.jsonl");
      const fbStore = new CalibrationFeedbackStore({ jsonlPath: fbPath });

      // 1. HTTP 200 Refusal degrades safely to HUMAN_REVIEW
      const refGw = new ScriptedGateway([
        createRawModelResponse({
          response_id: "ref_1",
          provider: ProviderName.DECISIONS,
          model: "system1-fast",
          stop_reason: StopReason.REFUSAL,
        }),
      ]);
      const refRouter = new SevenStagePreRouter({
        categoryToTarget: { faq: RouteTarget.DIRECT_ANSWER, workflow: RouteTarget.MEOWFLOW },
        decisionClient: new System1DecisionClient(refGw),
        feedbackStore: fbStore,
      });
      const refDec = await refRouter.route({ text: "edge request", principal });
      expect(refDec.target).toBe(RouteTarget.HUMAN_REVIEW);
      expect(refDec.stage_resolved).toBe("L3_system1_refusal_escalate");
      expect(refDec.escalation).not.toBeNull();
      expect(refDec.feedback_case_id).toBeTruthy();

      // 2. Medium-confidence cascade upgrade
      const fastGw = new ScriptedGateway([
        createRawModelResponse({
          response_id: "f_med",
          provider: ProviderName.DECISIONS,
          model: "system1-fast",
          first_token_logprobs: { A: Math.log(0.6), B: Math.log(0.4) },
        }),
      ]);
      const strongGw = new ScriptedGateway([
        createRawModelResponse({
          response_id: "s_hi",
          provider: ProviderName.OPENAI,
          model: "frontier-strong",
          first_token_logprobs: { A: Math.log(0.95), B: Math.log(0.05) },
        }),
      ]);
      const cascRouter = new SevenStagePreRouter({
        categoryToTarget: { faq: RouteTarget.DIRECT_ANSWER, workflow: RouteTarget.MEOWFLOW },
        decisionClient: new System1DecisionClient(fastGw),
        cascadeDecisionClient: new System1DecisionClient(strongGw, {
          provider: ProviderName.OPENAI,
          model: "frontier-strong",
        }),
        feedbackStore: fbStore,
        highConfThreshold: 0.9,
        lowConfThreshold: 0.4,
        conflictMarginThreshold: 0.15,
      });
      const cascDec = await cascRouter.route({ text: "medium band request", principal });
      expect(cascDec.stage_resolved).toBe("L3b_system1_cascade_upgraded");
      expect(cascDec.cascade_upgraded).toBe(true);
      expect(cascDec.target).toBe(RouteTarget.DIRECT_ANSWER);
      expect((cascDec.top_candidates ?? []).length).toBe(2);

      // 3. Human review backfill updates audit metrics & refits TemperatureScaler
      cascRouter.recordHumanOutcome(cascDec.feedback_case_id!, {
        goldLabel: "workflow",
        shouldHaveEscalated: true,
      });
      expect(cascRouter.metrics.false_non_escalations).toBe(1);

      const golds = ["faq", "workflow", "faq", "workflow"];
      for (let i = 0; i < golds.length; i += 1) {
        const cid = fbStore.enqueueReview({
          tenantId: "t1",
          text: `sample ${i}`,
          predictedLabel: "faq",
          predictedTarget: "direct_answer",
          calibratedProbability: 0.94,
          marginTop2: 0.88,
          probabilities: { faq: 0.94, workflow: 0.06 },
          stageResolved: "L3_system1_calibrated",
          reason: "overconfident",
          escalated: true,
        });
        cascRouter.recordHumanOutcome(cid, {
          goldLabel: golds[i]!,
          shouldHaveEscalated: false,
        });
      }
      expect(cascRouter.metrics.false_escalations).toBe(4);

      const scaler = new TemperatureScaler();
      const rep = fbStore.refitScaler(scaler, { minSamples: 4 });
      expect(rep).not.toBeNull();
      expect(rep!.best_temperature).toBeGreaterThan(1.0);
      expect(rep!.ece_after).toBeLessThan(rep!.ece_before);
      expect(fbStore.exportTrainingSamples().length).toBe(5);
      expect(fs.existsSync(fbPath)).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 4. Telemetry allowlist & zero_llm counter
    const telemetry = new MeowGateTelemetry();
    for (const m of ["system1-jev", "decisions-api", "encoder-deberta", "gpt-oss-safeguard", "semantic_embedding"]) {
      const [rec] = telemetry.recordSpan({ operationName: "test", modelLabel: m });
      expect(rec.attributes["gen_ai.request.model"]).toBe(m);
    }
    expect(telemetry.zero_llm_requests).toBe(2);
  });
});
