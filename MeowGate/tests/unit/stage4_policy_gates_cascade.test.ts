import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational, type TypedSchemaContract } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  ExplorationCrystallizer,
  MeowGateSidecar,
  OfflinePolicyCompiler,
  ProviderName,
  ResilientSystem1Gateway,
  RouteTarget,
  ScriptedGateway,
  ShapeSanityGroundingGate,
  StopReason,
  StructuredOutputPipeline,
  TerminalBusinessError,
  ThinkingBudgetCascadeEngine,
  ZeroLlmComplianceEngine,
  createPrincipal,
  createRawModelResponse,
  runVerifierCascade,
} from "../../src/index.js";
import { OfflinePolicyCompiler as CompatCompiler } from "../../src/engines/extraction/compliance-rules.js";

const PoLineZod = z
  .object({
    sku: z.string(),
    qty: z.number().int(),
  })
  .strict();

const PoExtractZod = z
  .object({
    vendor_id: z.string(),
    contract_date: z.string(),
    delivery_date: z.string(),
    net_amount: z.string(),
    tax_amount: z.string(),
    gross_amount: z.string(),
    evidence_quote: z.string(),
    lines: z.array(PoLineZod),
  })
  .strict();

const PO_CONTRACT: TypedSchemaContract<z.infer<typeof PoExtractZod>> = {
  name: "PurchaseOrderExtract",
  zodSchema: PoExtractZod,
  jsonSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      vendor_id: { type: "string" },
      contract_date: { type: "string" },
      delivery_date: { type: "string" },
      net_amount: { type: "string" },
      tax_amount: { type: "string" },
      gross_amount: { type: "string" },
      evidence_quote: { type: "string" },
      lines: {
        type: "array",
        items: {
          type: "object",
          additionalProperties: false,
          properties: {
            sku: { type: "string" },
            qty: { type: "integer" },
          },
          required: ["sku", "qty"],
        },
      },
    },
    required: [
      "vendor_id",
      "contract_date",
      "delivery_date",
      "net_amount",
      "tax_amount",
      "gross_amount",
      "evidence_quote",
      "lines",
    ],
  },
};

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-stage4-"));
}

describe("Stage 4: Offline Policy Compiler, 0-LLM Rule Engine, 3-Stage Gates, Cascade & Flywheel", () => {
  it("enforces static rule validation and catches contradictory bounds", () => {
    const compiler = new OfflinePolicyCompiler();
    expect(CompatCompiler).toBe(OfflinePolicyCompiler);

    for (const badVal of ["not_a_num", true, Number.NaN]) {
      let caught: unknown = null;
      try {
        compiler.compile({
          policyId: "p1",
          version: "v1",
          rawRules: [
            { rule_id: "R1", clause_ref: "§1", field: "amount", operator: "lte", value: badVal },
          ],
        });
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(TerminalBusinessError);
      expect((caught as TerminalBusinessError).error_code).toBe("INVALID_RULE_THRESHOLD");
    }

    expect(() =>
      compiler.compile({
        policyId: "p1",
        version: "v1",
        rawRules: [
          { rule_id: "R1", clause_ref: "§1", field: "currency", operator: "in", value: [] },
        ],
      }),
    ).toThrow(/non-empty list/i);

    expect(() =>
      compiler.compile({
        policyId: "p1",
        version: "v1",
        rawRules: [
          { rule_id: "R1", clause_ref: "§1", field: "gross", operator: "field_gte", value: "" },
        ],
      }),
    ).toThrow(/target field name/i);

    expect(() =>
      compiler.compile({
        policyId: "p1",
        version: "v1",
        rawRules: [
          {
            rule_id: "R1",
            clause_ref: "§1",
            field: "gross",
            operator: "field_gte",
            value: "gross",
          },
        ],
      }),
    ).toThrow(/against itself/i);

    let contraErr: unknown = null;
    try {
      compiler.compile({
        policyId: "p1",
        version: "v1",
        rawRules: [
          { rule_id: "R1", clause_ref: "§1", field: "amount", operator: "gte", value: 100 },
          { rule_id: "R2", clause_ref: "§2", field: "amount", operator: "lte", value: 50 },
        ],
      });
    } catch (err) {
      contraErr = err;
    }
    expect(contraErr).toBeInstanceOf(TerminalBusinessError);
    expect((contraErr as TerminalBusinessError).error_code).toBe("CONTRADICTORY_POLICY_RULES");
  });

  it("compiles NL policies, persists canonical JSON with SHA-256 tamper check, and computes policy diffs", async () => {
    const tmpDir = makeTempDir();
    try {
      const compiler = new OfflinePolicyCompiler();
      const policyText = [
        "# Enterprise Procurement Policy v2026.12",
        "§1.1: vendor_id required",
        "§2.1: gross_amount <= 50000",
        "§2.2: delivery_date >= contract_date",
        "§3.1: business_justification judged: verify vendor rationale matches budget",
        "§4.1: clauses forbid regex 'unlimited liability|auto-renew'",
        "§5.1: Try to keep expenses reasonable whenever possible",
      ].join("\n");

      const outcome = await compiler.compileFromNaturalLanguage({
        policyId: "procure_nl",
        version: "2026.12",
        policyText,
      });
      expect(outcome.bundle.rules).toHaveLength(5);
      expect(outcome.judged_fields).toEqual(["business_justification"]);
      expect(outcome.uncompilable_clauses).toHaveLength(1);
      expect(outcome.uncompilable_clauses[0]!.clause_ref).toBe("§5.1");
      expect(outcome.warnings).toHaveLength(1);

      await expect(
        compiler.compileFromNaturalLanguage({
          policyId: "procure_nl",
          version: "2026.12",
          policyText,
          strictRejectUncompilable: true,
        }),
      ).rejects.toThrow(/uncompilable clauses/i);

      const outFile = path.join(tmpDir, "policies", "procure_nl.json");
      OfflinePolicyCompiler.saveCanonicalJson(outcome.bundle, outFile);
      const reloaded = OfflinePolicyCompiler.loadCanonicalJson(outFile);
      expect(reloaded.policy_sha256).toBe(outcome.bundle.policy_sha256);
      expect(fs.existsSync(`${outFile}.tmp`)).toBe(false);

      // Tamper without updating SHA-256 -> fail closed
      const tampered = JSON.parse(fs.readFileSync(outFile, "utf8")) as Record<string, unknown>;
      const tRules = tampered["rules"] as Array<Record<string, unknown>>;
      tRules[1]!["value"] = "99999999";
      fs.writeFileSync(outFile, JSON.stringify(tampered, null, 2), "utf8");
      let tamperErr: unknown = null;
      try {
        OfflinePolicyCompiler.loadCanonicalJson(outFile);
      } catch (err) {
        tamperErr = err;
      }
      expect(tamperErr).toBeInstanceOf(TerminalBusinessError);
      expect((tamperErr as TerminalBusinessError).error_code).toBe("POLICY_INTEGRITY_MISMATCH");

      // Version diff
      const v2Bundle = compiler.compile({
        policyId: "procure_nl",
        version: "2027.01",
        rawRules: [
          ...outcome.bundle.rules
            .filter((r) => r.rule_id !== "R02")
            .map((r) => ({ ...r, when: [...r.when] })),
          {
            rule_id: "R02",
            clause_ref: "§2.1",
            field: "gross_amount",
            operator: "lte",
            value: "25000",
          },
          {
            rule_id: "R99",
            clause_ref: "§9.9",
            field: "currency",
            operator: "in",
            value: ["USD", "EUR"],
          },
        ],
      });
      const diff = OfflinePolicyCompiler.diffPolicyBundles(outcome.bundle, v2Bundle);
      expect(diff["has_changes"]).toBe(true);
      expect((diff["added"] as Array<Record<string, unknown>>)[0]!["rule_id"]).toBe("R99");
      expect((diff["modified"] as Array<Record<string, unknown>>)[0]!["rule_id"]).toBe("R02");
      expect(diff["removed"]).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("evaluates `when` preconditions, `judgedOverrides`, missing fields, and $0 reauditBatch", () => {
    const compiler = new OfflinePolicyCompiler();
    const bundle = compiler.compile({
      policyId: "expense_rules",
      version: "v1",
      rawRules: [
        {
          rule_id: "R_TRAVEL_CAP",
          clause_ref: "§2.1",
          field: "amount",
          operator: "lte",
          value: 2000,
          when: [{ field: "category", operator: "eq", value: "travel" }],
        },
        {
          rule_id: "R_SUBJ_RATIONALE",
          clause_ref: "§3.4",
          field: "rationale",
          operator: "judged_field",
          description: "Manager confirms business necessity",
        },
      ],
    });
    const engine = new ZeroLlmComplianceEngine();

    const recOffice = { category: "software", amount: 9500, rationale: "Annual CI license" };
    const resNeeds = engine.evaluate({ record: recOffice, bundle });
    expect(resNeeds.llm_calls_used).toBe(0);
    expect(resNeeds.verdict).toBe("needs_review");
    expect(resNeeds.assertions[0]!.status).toBe("not_applicable");
    expect(resNeeds.assertions[1]!.status).toBe("needs_human_judgment");

    const resPass = engine.evaluate({
      record: recOffice,
      bundle,
      judgedOverrides: { R_SUBJ_RATIONALE: true },
    });
    expect(resPass.verdict).toBe("pass");
    expect(resPass.assertions[1]!.status).toBe("pass");

    const recTravelHigh = { category: "travel", amount: 3500, rationale: "Flight" };
    const resRej = engine.evaluate({
      record: recTravelHigh,
      bundle,
      judgedOverrides: { rationale: true },
    });
    expect(resRej.verdict).toBe("reject");
    expect(resRej.assertions[0]!.status).toBe("fail");

    const recMissing = { category: "travel", rationale: "Flight" };
    const resMiss = engine.evaluate({
      record: recMissing,
      bundle,
      judgedOverrides: { rationale: true },
    });
    expect(resMiss.verdict).toBe("needs_review");
    expect(resMiss.assertions[0]!.status).toBe("missing_field");

    const batch = engine.reauditBatch({
      records: [recOffice, recTravelHigh, recMissing],
      bundle,
    });
    expect(batch).toHaveLength(3);
    expect(batch.every((r) => r.llm_calls_used === 0)).toBe(true);
  });

  it("enforces sequential shape -> sanity -> grounding deterministic gates", () => {
    const sourceDoc =
      "PO with Vendor V-100 signed 2026-01-10, delivery 2026-01-25. " +
      "Items: SKU-1 qty 2. Net 100.00 + Tax 13.00 = Gross 113.00.";

    const gate = new ShapeSanityGroundingGate({
      requiredFields: ["vendor_id", "contract_date", "delivery_date", "evidence_quote"],
      fieldTypes: { "lines[].qty": "integer" },
      numericBounds: {
        gross_amount: {
          minValue: Rational.fromString("0.01"),
          maxValue: Rational.fromString("100000"),
        },
      },
      dateOrderChecks: [{ earlierField: "contract_date", laterField: "delivery_date" }],
      requiredNonEmptyPages: [1],
      arithmeticCheck: (rec) => {
        try {
          const net = Rational.fromString(String(rec["net_amount"]));
          const tax = Rational.fromString(String(rec["tax_amount"]));
          const gross = Rational.fromString(String(rec["gross_amount"]));
          if (!net.add(tax).equals(gross)) {
            return [`${net.toString()} + ${tax.toString()} != ${gross.toString()}`];
          }
          return [];
        } catch {
          return ["missing_or_invalid_amounts"];
        }
      },
      sourceCorpus: sourceDoc,
      evidenceFields: ["evidence_quote"],
      masterRegistries: {
        vendor_id: new Set(["V-100", "V-200"]),
        "lines[].sku": new Set(["SKU-1", "SKU-2"]),
      },
    });

    const goodRec = {
      vendor_id: "V-100",
      contract_date: "2026-01-10",
      delivery_date: "2026-01-25",
      net_amount: "100.00",
      tax_amount: "13.00",
      gross_amount: "113.00",
      evidence_quote: "PO with Vendor V-100 signed 2026-01-10",
      lines: [{ sku: "SKU-1", qty: 2 }],
    };
    const okRep = gate.evaluate(goodRec, { pageTexts: { 1: sourceDoc } });
    expect(okRep.passed).toBe(true);
    expect(okRep.failed_stage).toBeNull();
    expect(okRep.all_errors).toEqual([]);

    // Stage 1 (shape): bool-as-number + missing required + failFast
    const badShape = { ...goodRec, vendor_id: "", lines: [{ sku: "SKU-1", qty: true }] };
    const repShape = gate.evaluate(badShape, { pageTexts: { 1: sourceDoc }, failFast: true });
    expect(repShape.passed).toBe(false);
    expect(repShape.failed_stage).toBe("shape");
    expect(repShape.shape_errors.some((e) => e.includes("SHAPE_MISSING_REQUIRED:vendor_id"))).toBe(true);
    expect(repShape.shape_errors.some((e) => e.includes("SHAPE_BOOL_AS_NUMBER:lines[0].qty"))).toBe(true);
    expect(repShape.sanity_errors).toEqual([]);

    // Stage 2 (sanity): reversed dates, arithmetic mismatch, empty critical page
    const badSanity = {
      ...goodRec,
      contract_date: "2026-03-01",
      delivery_date: "2026-02-01",
      gross_amount: "999.00",
    };
    const repSanity = gate.evaluate(badSanity, { pageTexts: { 1: "   " } });
    expect(repSanity.passed).toBe(false);
    expect(repSanity.failed_stage).toBe("sanity");
    expect(repSanity.sanity_errors.some((e) => e.includes("SANITY_DATE_ORDER"))).toBe(true);
    expect(repSanity.sanity_errors.some((e) => e.includes("SANITY_ARITHMETIC"))).toBe(true);
    expect(repSanity.sanity_errors.some((e) => e.includes("SANITY_EMPTY_CRITICAL_PAGE:page_1"))).toBe(true);

    // Stage 3 (grounding): ungrounded quote + unknown vendor & SKU 404
    const badGround = {
      ...goodRec,
      vendor_id: "V-404",
      evidence_quote: "Totally hallucinated clause",
      lines: [{ sku: "SKU-999", qty: 2 }],
    };
    const repGround = gate.evaluate(badGround, { pageTexts: { 1: sourceDoc } });
    expect(repGround.passed).toBe(false);
    expect(repGround.failed_stage).toBe("grounding");
    expect(repGround.grounding_errors.some((e) => e.includes("GROUNDING_UNGROUNDED_QUOTE"))).toBe(true);
    expect(repGround.grounding_errors.some((e) => e.includes("GROUNDING_MASTER_DATA_404:vendor_id"))).toBe(true);
    expect(repGround.grounding_errors.some((e) => e.includes("GROUNDING_MASTER_DATA_404:lines[0].sku"))).toBe(true);
  });

  it("runs ThinkingBudgetCascadeEngine (fast -> escalate w/ feedback -> abstain 0 wrong answers) with >40% cost savings", async () => {
    const sourceDoc =
      "Order Vendor V-100 signed 2026-01-10 delivery 2026-01-25 " +
      "SKU-1 qty 2 Net 100.00 Tax 13.00 Gross 113.00.";
    const validJson = JSON.stringify({
      vendor_id: "V-100",
      contract_date: "2026-01-10",
      delivery_date: "2026-01-25",
      net_amount: "100.00",
      tax_amount: "13.00",
      gross_amount: "113.00",
      evidence_quote: "Order Vendor V-100 signed 2026-01-10",
      lines: [{ sku: "SKU-1", qty: 2 }],
    });
    const badFastJson = JSON.stringify({
      vendor_id: "V-100",
      contract_date: "2026-02-20",
      delivery_date: "2026-01-25",
      net_amount: "100.00",
      tax_amount: "13.00",
      gross_amount: "113.00",
      evidence_quote: "Order Vendor V-100 signed 2026-01-10",
      lines: [{ sku: "SKU-1", qty: 2 }],
    });

    const gate = new ShapeSanityGroundingGate({
      dateOrderChecks: [{ earlierField: "contract_date", laterField: "delivery_date" }],
      sourceCorpus: sourceDoc,
      evidenceFields: ["evidence_quote"],
      masterRegistries: { vendor_id: new Set(["V-100"]), "lines[].sku": new Set(["SKU-1"]) },
    });

    const responses = [
      ...Array.from({ length: 9 }, (_, i) =>
        createRawModelResponse({
          response_id: `fast-${i}`,
          provider: ProviderName.OPENAI,
          model: "fast-mini",
          text: validJson,
        }),
      ),
      createRawModelResponse({
        response_id: "fast-10",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: badFastJson,
      }),
      createRawModelResponse({
        response_id: "strong-10",
        provider: ProviderName.ANTHROPIC,
        model: "frontier-strong",
        text: validJson,
      }),
      createRawModelResponse({
        response_id: "fast-11",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: badFastJson,
      }),
      createRawModelResponse({
        response_id: "strong-11",
        provider: ProviderName.ANTHROPIC,
        model: "frontier-strong",
        text: "Source ambiguous",
        stop_reason: StopReason.REFUSAL,
      }),
    ];

    const gw = new ScriptedGateway(responses);
    const pipe = new StructuredOutputPipeline(gw, { maxRepairRetries: 0 });
    const cascade = new ThinkingBudgetCascadeEngine({
      pipeline: pipe,
      fastTier: {
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        reasoningEffort: "low",
        estimatedCostUnits: 1.0,
      },
      strongTier: {
        provider: ProviderName.ANTHROPIC,
        model: "frontier-strong",
        reasoningEffort: "high",
        estimatedCostUnits: 5.0,
      },
      defaultGate: gate,
    });

    for (let i = 0; i < 9; i += 1) {
      const out = await cascade.run({
        systemPrompt: "Extract PO JSON.",
        userPrompt: sourceDoc,
        contract: PO_CONTRACT,
      });
      expect(out.status).toBe("passed_fast");
      expect(out.llm_calls_used).toBe(1);
      expect(out.route_target).toBe(RouteTarget.DIRECT_ANSWER);
    }

    const escOut = await cascade.run({
      systemPrompt: "Extract PO JSON.",
      userPrompt: sourceDoc,
      contract: PO_CONTRACT,
    });
    expect(escOut.status).toBe("passed_strong");
    expect(escOut.llm_calls_used).toBe(2);
    expect(escOut.route_target).toBe(RouteTarget.DIRECT_ANSWER);
    expect(escOut.fast_violations.some((v) => v.includes("SANITY_DATE_ORDER"))).toBe(true);
    const strongCall = gw.recorded_calls[10]!;
    expect(strongCall.reasoning_effort).toBe("high");
    expect(strongCall.user_prompt).toContain("[VERIFICATION_FEEDBACK]");
    expect(strongCall.user_prompt).toContain("SANITY_DATE_ORDER");

    const abstainOut = await cascade.run({
      systemPrompt: "Extract PO JSON.",
      userPrompt: sourceDoc,
      contract: PO_CONTRACT,
      tenantId: "tenant-audit",
    });
    expect(abstainOut.status).toBe("abstained_human_review");
    expect(abstainOut.parsed).toBeNull();
    expect(abstainOut.route_target).toBe(RouteTarget.HUMAN_REVIEW);
    expect(abstainOut.escalation).not.toBeNull();
    expect(abstainOut.escalation!.verified_facts).toContain("tenant=tenant-audit");
    expect(abstainOut.strong_violations.length).toBeGreaterThanOrEqual(1);

    expect(cascade.metrics.total_runs).toBe(11);
    expect(cascade.metrics.fast_passes).toBe(9);
    expect(cascade.metrics.strong_escalations).toBe(2);
    expect(cascade.metrics.strong_passes).toBe(1);
    expect(cascade.metrics.human_abstentions).toBe(1);
    expect(cascade.metrics.estimated_cost_savings_ratio).toBeGreaterThan(0.4);
  });

  it("supports verifier cascade abstention, flywheel atomic manifest & sidecar Stage-4 methods", async () => {
    const tmpDir = makeTempDir();
    try {
      // 1. runVerifierCascade abstainOnDoubleFailure=true vs legacy default false
      const badFast = async (): Promise<Record<string, unknown>> => ({ total: -1 });
      const badStrong = async (): Promise<Record<string, unknown>> => ({ total: -2 });
      const verify = (rec: Record<string, unknown>): [boolean, string] => [
        Number(rec["total"] ?? 0) > 0,
        "total must be positive",
      ];

      await expect(
        runVerifierCascade({
          fastFn: badFast,
          strongFn: badStrong,
          deterministicVerifier: verify,
        }),
      ).rejects.toThrow(TerminalBusinessError);

      const [outAbstain, tier, escalated] = await runVerifierCascade({
        fastFn: badFast,
        strongFn: badStrong,
        deterministicVerifier: verify,
        abstainOnDoubleFailure: true,
      });
      expect(outAbstain).toEqual({});
      expect(tier).toBe("human_review_abstained");
      expect(escalated).toBe(true);

      // 2. ExplorationCrystallizer atomic saveManifest + loadManifest
      const cryst = new ExplorationCrystallizer();
      cryst.crystallize({
        ruleId: "C01_PING",
        version: "1.0",
        triggerRegex: "^ping$",
        requiredInputKeys: ["id"],
        handler: (p) => ({ pong: p["id"] }),
        sourceTraceIds: ["trace-001"],
      });
      const manifestPath = path.join(tmpDir, "manifests", "crystallizer.json");
      cryst.saveManifest(manifestPath);
      const loaded = ExplorationCrystallizer.loadManifest(manifestPath);
      const rules = loaded["rules"] as Array<Record<string, unknown>>;
      expect(rules[0]!["rule_id"]).toBe("C01_PING");
      expect(fs.existsSync(`${manifestPath}.tmp`)).toBe(false);

      // 3. Sidecar Stage-4 methods
      const principal = createPrincipal({ tenant_id: "t1", user_id: "u1" });
      const sourceDoc =
        "Order Vendor V-100 signed 2026-01-10 delivery 2026-01-25 SKU-1 qty 2 Net 100 Tax 13 Gross 113.";
      const validJson = JSON.stringify({
        vendor_id: "V-100",
        contract_date: "2026-01-10",
        delivery_date: "2026-01-25",
        net_amount: "100",
        tax_amount: "13",
        gross_amount: "113",
        evidence_quote: "Order Vendor V-100 signed 2026-01-10",
        lines: [{ sku: "SKU-1", qty: 2 }],
      });
      const sidecar = new MeowGateSidecar({
        gateway: new ResilientSystem1Gateway({
          transport: new ScriptedGateway([
            createRawModelResponse({
              response_id: "sidecar-1",
              provider: ProviderName.OPENAI,
              model: "fast-mini",
              text: validJson,
            }),
          ]),
        }),
      });
      const compOutcome = await sidecar.compilePolicyFromText({
        policyId: "sidecar_pol",
        version: "v1",
        policyText: "§1: vendor_id required\n§2: gross_amount <= 500",
      });
      expect(compOutcome.bundle.rules).toHaveLength(2);

      const gate = new ShapeSanityGroundingGate({
        sourceCorpus: sourceDoc,
        evidenceFields: ["evidence_quote"],
        masterRegistries: { vendor_id: new Set(["V-100"]), "lines[].sku": new Set(["SKU-1"]) },
      });
      const [evalOut, tp1] = sidecar.evaluateComplianceThreeStage({
        record: JSON.parse(validJson) as Record<string, unknown>,
        principal,
        bundle: compOutcome.bundle,
        gate,
      });
      expect(evalOut["verdict"]).toBe("pass");
      expect(evalOut["llm_calls_used"]).toBe(0);
      expect(tp1.length).toBeGreaterThan(0);

      const [cascadeOut, tp2] = await sidecar.runThinkingCascade({
        systemPrompt: "Extract PO JSON.",
        userPrompt: sourceDoc,
        contract: PO_CONTRACT,
        principal,
        gate,
        policyBundle: compOutcome.bundle,
      });
      expect(cascadeOut.status).toBe("passed_fast");
      expect(tp2.length).toBeGreaterThan(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
