import { Rational, type TypedSchemaContract } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  DeterministicInvoiceTableParser,
  DualTrackSeriousReportEngine,
  DynamicFewShotSelector,
  type ExtractionModelSpec,
  type LockedMetric,
  OfflinePolicyCompiler,
  ProviderName,
  RouteTarget,
  SchemaValidationError,
  ScriptedGateway,
  StructuredOutputPipeline,
  TabularStructuredCodec,
  TerminalBusinessError,
  ZeroLlmComplianceEngine,
  ZeroToleranceCrossVerifier,
  createNormalizedUsage,
  createRawModelResponse,
} from "../../src/index.js";

const RowZod = z
  .object({
    item_id: z.string(),
    vendor: z.string(),
    amount: z.string(),
    qty: z.number().int(),
  })
  .strict();

const ROW_CONTRACT: TypedSchemaContract<z.infer<typeof RowZod>> = {
  name: "_RowSchema",
  zodSchema: RowZod,
  jsonSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      item_id: { type: "string" },
      vendor: { type: "string" },
      amount: { type: "string" },
      qty: { type: "integer" },
    },
    required: ["item_id", "vendor", "amount", "qty"],
  },
};

const InvoiceExtractZod = z
  .object({
    evidence: z.string(),
    invoice_id: z.string().nullable(),
    net_amount: z.string().nullable(),
    tax_amount: z.string().nullable(),
    gross_amount: z.string().nullable(),
    verdict: z.enum(["valid", "invalid", "insufficient_evidence"]),
  })
  .strict();

const INVOICE_EXTRACT_CONTRACT: TypedSchemaContract<z.infer<typeof InvoiceExtractZod>> = {
  name: "_InvoiceExtractSchema",
  zodSchema: InvoiceExtractZod,
  jsonSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      evidence: { type: "string" },
      invoice_id: { anyOf: [{ type: "string" }, { type: "null" }] },
      net_amount: { anyOf: [{ type: "string" }, { type: "null" }] },
      tax_amount: { anyOf: [{ type: "string" }, { type: "null" }] },
      gross_amount: { anyOf: [{ type: "string" }, { type: "null" }] },
      verdict: { type: "string", enum: ["valid", "invalid", "insufficient_evidence"] },
    },
    required: ["evidence", "invoice_id", "net_amount", "tax_amount", "gross_amount", "verdict"],
  },
};

describe("Stage-3 Few-Shot, Lossless Tabular, CFG, Shared-Prefill Vote, Cross-Verify & Dual-Track Report", () => {
  it("selects diverse interleaved few-shot examples with boundaries + encodes/decodes lossless CSV/TSV/TOON", async () => {
    const selector = new DynamicFewShotSelector([
      { example_id: "e1", input_text: "invoice tax mismatch on vendor billing", expected_output: { cat: "billing" }, category: "billing" },
      { example_id: "e2", input_text: "invoice net amount billing check", expected_output: { cat: "billing" }, category: "billing" },
      { example_id: "e3", input_text: "invoice refund billing audit", expected_output: { cat: "billing" }, category: "billing" },
      { example_id: "e4", input_text: "contract delivery schedule clause", expected_output: { cat: "legal" }, category: "legal" },
      {
        example_id: "e5",
        input_text: "corrupted unreadable scan with missing fields",
        expected_output: { cat: "insufficient_evidence" },
        category: "abstain",
        is_negative_boundary: true,
        rationale: "Return null when unreadable",
      },
    ]);
    const selected = await selector.select("invoice billing reconciliation", {
      k: 4,
      minNegativeExamples: 1,
      seed: 7,
    });
    expect(selected.length).toBe(4);
    expect(selected.some((ex) => ex.is_negative_boundary)).toBe(true);
    const cats = selected.map((ex) => ex.category);
    expect(cats[0] !== cats[1] || cats[1] !== cats[2]).toBe(true);
    expect(DynamicFewShotSelector.formatPromptBlock(selected)).toContain("BOUNDARY/ABSTAIN");

    const rows = [
      { item_id: "R1", vendor: "Alpha, Corp", amount: "1,200.00", qty: 2 },
      { item_id: "R2", vendor: "Beta Co", amount: "350.50", qty: 5 },
    ];
    const csvText = TabularStructuredCodec.encodeCsv(rows);
    const decCsv = TabularStructuredCodec.decodeTypedRows(csvText, ROW_CONTRACT, { fmt: "csv" });
    expect(decCsv[0]!.vendor).toBe("Alpha, Corp");
    expect(decCsv[0]!.amount).toBe("1,200.00");
    expect(decCsv[0]!.qty).toBe(2);

    const tsvText = TabularStructuredCodec.encodeTsv(rows);
    expect(TabularStructuredCodec.decodeTypedRows(tsvText, ROW_CONTRACT, { fmt: "tsv" })[1]!.qty).toBe(5);

    const [toonText, fmtUsed] = TabularStructuredCodec.encodeToonOrJson(rows);
    expect(fmtUsed).toBe("toon");
    const decToon = TabularStructuredCodec.decodeTypedRows(toonText, ROW_CONTRACT, { fmt: "toon" });
    expect(decToon[0]!.vendor).toBe("Alpha, Corp");
    expect(decToon[0]!.amount).toBe("1,200.00");

    const [, fmtNested] = TabularStructuredCodec.encodeToonOrJson([
      { a: { nested: 1 } },
      { a: { nested: 2 } },
    ]);
    expect(fmtNested).toBe("json");
  });

  it("enforces high repetition_penalty guard, LARK CFG extraction, and single-call shared-prefill self-consistency", async () => {
    const pipeGuard = new StructuredOutputPipeline(new ScriptedGateway([]));
    await expect(
      pipeGuard.extractTyped({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
        contract: INVOICE_EXTRACT_CONTRACT,
        repetitionPenalty: 1.25,
      }),
    ).rejects.toThrow(SchemaValidationError);

    const gwCfg = new ScriptedGateway([
      createRawModelResponse({
        response_id: "cfg1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "<think>plan query</think>SELECT id, total FROM ledger WHERE status = 'open';",
        usage: createNormalizedUsage({ input_uncached_tokens: 30, output_tokens: 15 }),
      }),
    ]);
    const [sqlOut] = await new StructuredOutputPipeline(gwCfg).extractWithGrammar({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Emit valid SQL only.",
      userPrompt: "Open ledger rows",
      grammar: 'start: "SELECT" /[^;]+/ ";"',
      grammarMode: "lark_cfg",
      textVerbosity: "low",
      validator: (s) => (s.toUpperCase().startsWith("SELECT ") && s.endsWith(";") ? null : "invalid_sql"),
    });
    expect(sqlOut.startsWith("SELECT ")).toBe(true);
    expect(sqlOut).not.toContain("<think>");
    expect(gwCfg.recorded_calls[0]!.provider_options["grammar_mode"]).toBe("lark_cfg");
    expect(gwCfg.recorded_calls[0]!.provider_options["text_verbosity"]).toBe("low");

    const candA = JSON.stringify({
      evidence: "e",
      invoice_id: "INV-7",
      net_amount: "100.00",
      tax_amount: "13.00",
      gross_amount: "113.00",
      verdict: "valid",
    });
    const candB = JSON.stringify({
      evidence: "e",
      invoice_id: "INV-9",
      net_amount: "100.00",
      tax_amount: "13.00",
      gross_amount: "113.00",
      verdict: "valid",
    });
    const gwVote = new ScriptedGateway([
      createRawModelResponse({
        response_id: "vote_shared",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: candA,
        candidate_texts: [candA, candB, candA],
      }),
    ]);
    const pipeVote = new StructuredOutputPipeline(gwVote);
    await expect(
      pipeVote.extractSelfConsistent({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
        contract: INVOICE_EXTRACT_CONTRACT,
        n: 3,
        temperature: 0.0,
      }),
    ).rejects.toThrow(TerminalBusinessError);

    const voteRes = await pipeVote.extractSelfConsistent({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u",
      contract: INVOICE_EXTRACT_CONTRACT,
      n: 3,
      temperature: 0.7,
      enforceEvidenceFirst: true,
    });
    expect(voteRes.shared_prefill_used).toBe(true);
    expect(voteRes.api_calls_used).toBe(1);
    expect(voteRes.winner.invoice_id).toBe("INV-7");
    expect(voteRes.agreement_ratio).toBeCloseTo(2 / 3, 3);
  });

  it("checks tax_rate reconciliation, credit notes, cross-field compliance rules & $0 reauditDiff", () => {
    const badTaxInvoice = [
      "发票号: INV-CR-1",
      "卖方: Vendor-Beta",
      "| SKU-1 | 工时服务 | 1.5 | 100.00 | 150.00 |",
      "| DISC-1 | 折扣冲红 | 1 | -50.00 | -50.00 |",
      "不含税合计: 100.00",
      "税率: 13%",
      "税额: 10.00",
      "价税合计: 110.00",
    ].join("\n");
    const [rec, errs] = new DeterministicInvoiceTableParser().parseText(badTaxInvoice);
    expect(rec.lines.length).toBe(2);
    expect(rec.lines[0]!.quantity).toBe(1.5);
    expect(errs.some((e) => e.includes("TAX_RATE_MATH_MISMATCH"))).toBe(true);

    const compiler = new OfflinePolicyCompiler();
    const bV1 = compiler.compile({
      policyId: "procure",
      version: "v1",
      rawRules: [
        { rule_id: "R_GROSS", clause_ref: "§1", field: "gross_amount", operator: "field_gte", value: "net_amount" },
        { rule_id: "R_DATE", clause_ref: "§2", field: "delivery_date", operator: "field_gte", value: "contract_date" },
        { rule_id: "R_TERMS", clause_ref: "§3", field: "payment_terms_days", operator: "lte", value: 60 },
      ],
    });
    const bV2 = compiler.compile({
      policyId: "procure",
      version: "v2",
      rawRules: [
        { rule_id: "R_GROSS", clause_ref: "§1", field: "gross_amount", operator: "field_gte", value: "net_amount" },
        { rule_id: "R_DATE", clause_ref: "§2", field: "delivery_date", operator: "field_gte", value: "contract_date" },
        { rule_id: "R_TERMS", clause_ref: "§3", field: "payment_terms_days", operator: "lte", value: 30 },
      ],
    });
    const eng = new ZeroLlmComplianceEngine();
    const records = [
      { net_amount: "100.00", gross_amount: "113.00", contract_date: "2026-01-01", delivery_date: "2026-01-10", payment_terms_days: 45 },
      { net_amount: "100.00", gross_amount: "90.00", contract_date: "2026-01-10", delivery_date: "2026-01-05", payment_terms_days: 15 },
    ];
    expect(eng.evaluate({ record: records[0]!, bundle: bV1 }).verdict).toBe("pass");
    expect(eng.evaluate({ record: records[1]!, bundle: bV1 }).verdict).toBe("reject");
    const diff = eng.reauditDiff({ records, oldBundle: bV1, newBundle: bV2 });
    expect(diff["changed_count"]).toBe(1);
    expect(diff["llm_calls_used"]).toBe(0);
  });

  it("executes 4-layer dual heterogeneous cross-verification & dual-track serious numerical report audit", async () => {
    const specA: ExtractionModelSpec = { provider: ProviderName.OPENAI, model: "gpt-4o-mini", label: "model-A" };
    const specB: ExtractionModelSpec = { provider: ProviderName.GEMINI, model: "gemini-2.5-flash", label: "model-B" };

    expect(
      () =>
        new ZeroToleranceCrossVerifier({
          pipelineA: new StructuredOutputPipeline(new ScriptedGateway([])),
          modelA: specA,
          modelB: specA,
          requireHeterogeneousModels: true,
        }),
    ).toThrow(TerminalBusinessError);

    const invMath = (d: Record<string, unknown>): string[] => {
      const net = Rational.fromString(String(d["net_amount"]));
      const tax = Rational.fromString(String(d["tax_amount"]));
      const gross = Rational.fromString(String(d["gross_amount"]));
      const diff = net.add(tax).sub(gross);
      const absDiff = diff.numerator < 0n ? Rational.of(-diff.numerator, diff.denominator) : diff;
      return absDiff.lte(Rational.of(1, 100)) ? [] : [`GROSS_MISMATCH`];
    };

    const okPayload = JSON.stringify({
      evidence: "ok",
      invoice_id: "INV-100",
      net_amount: "1000.00",
      tax_amount: "130.00",
      gross_amount: "1130.00",
      verdict: "valid",
    });
    const gwOk = new ScriptedGateway([
      createRawModelResponse({ response_id: "a1", provider: ProviderName.OPENAI, model: "gpt-4o-mini", text: okPayload }),
      createRawModelResponse({ response_id: "b1", provider: ProviderName.GEMINI, model: "gemini-2.5-flash", text: okPayload }),
    ]);
    const resOk = await new ZeroToleranceCrossVerifier({
      pipelineA: new StructuredOutputPipeline(gwOk),
      modelA: specA,
      modelB: specB,
    }).verifyAndExtract({
      documentText: "Invoice INV-100 net 1000 tax 130 gross 1130",
      contract: INVOICE_EXTRACT_CONTRACT,
      docType: "invoice",
      arithmeticVerifier: invMath,
    });
    expect(resOk.status).toBe("verified");
    expect(resOk.route_target).toBe(RouteTarget.DIRECT_ANSWER);

    const badBPayload = JSON.stringify({
      evidence: "b",
      invoice_id: "INV-100",
      net_amount: "1000.00",
      tax_amount: "180.00",
      gross_amount: "1180.00",
      verdict: "valid",
    });
    const gwDiff = new ScriptedGateway([
      createRawModelResponse({ response_id: "a2", provider: ProviderName.OPENAI, model: "gpt-4o-mini", text: okPayload }),
      createRawModelResponse({ response_id: "b2", provider: ProviderName.GEMINI, model: "gemini-2.5-flash", text: badBPayload }),
    ]);
    const resDiff = await new ZeroToleranceCrossVerifier({
      pipelineA: new StructuredOutputPipeline(gwDiff),
      modelA: specA,
      modelB: specB,
    }).verifyAndExtract({
      documentText: "Invoice INV-100",
      contract: INVOICE_EXTRACT_CONTRACT,
      arithmeticVerifier: invMath,
      sourceLocators: { tax_amount: "page=1,row=4" },
    });
    expect(resDiff.status).toBe("blocked_for_hitl");
    expect(resDiff.merged_record).toBeNull();
    expect(resDiff.route_target).toBe(RouteTarget.HUMAN_REVIEW);
    expect(resDiff.renderDiffTable()).toContain("page=1,row=4");

    // Dual-Track Serious Numerical Report
    const reportEngine = new DualTrackSeriousReportEngine();
    const metrics: LockedMetric[] = [
      { metric_id: "net_rev", label: "Net Revenue", value: "1000.00", unit: "USD" },
      { metric_id: "tax_amt", label: "Tax", value: "130.00", unit: "USD" },
      { metric_id: "gross_rev", label: "Gross Revenue", value: "1130.00", unit: "USD", formula_expr: "net_rev + tax_amt" },
    ];
    const assertions = [
      {
        assertion_id: "A_GROSS",
        target_metric_id: "gross_rev",
        expected_fn: (m: ReadonlyMap<string, Rational>) => m.get("net_rev")!.add(m.get("tax_amt")!),
      },
    ];
    const chunks = {
      src_1: "Q1 ledger closed with net revenue 1000.00 and gross revenue 1130.00 driven by enterprise renewals.",
    };

    const repOk = await reportEngine.generateReport({
      reportId: "RPT-1",
      metrics,
      sourceChunks: chunks,
      formulaAssertions: assertions,
      narrativeGenerator: async (table) => {
        expect(table.toReadonlyPromptBlock()).toContain("READ-ONLY LOCKED FACT TABLE");
        return [
          {
            text: "Enterprise renewals drove net revenue of 1000.00 and gross revenue of 1130.00.",
            citations: [{ chunk_id: "src_1", quote: "driven by enterprise renewals" }],
            referenced_metric_ids: ["net_rev", "gross_rev"],
          },
        ];
      },
    });
    expect(repOk.status).toBe("published");
    expect(repOk.llm_calls_used).toBe(1);

    const repMut = await reportEngine.generateReport({
      reportId: "RPT-2",
      metrics,
      sourceChunks: chunks,
      formulaAssertions: assertions,
      narrativeGenerator: async () => [
        {
          text: "Gross revenue surged to 1250.00 due to renewals.",
          citations: [{ chunk_id: "src_1", quote: "driven by enterprise renewals" }],
          referenced_metric_ids: ["gross_rev"],
        },
      ],
    });
    expect(repMut.status).toBe("blocked_narrative_audit");
    expect(repMut.violations.some((v) => v.includes("NUMBER_MUTATION_OR_UNGROUNDED"))).toBe(true);

    const repObjFail = await reportEngine.generateReport({
      reportId: "RPT-3",
      metrics: [
        { metric_id: "net_rev", label: "Net Revenue", value: "1000.00", unit: "USD" },
        { metric_id: "tax_amt", label: "Tax", value: "130.00", unit: "USD" },
        { metric_id: "gross_rev", label: "Gross Revenue", value: "1200.00", unit: "USD" },
      ],
      sourceChunks: chunks,
      formulaAssertions: assertions,
      narrativeGenerator: async () => {
        throw new Error("Track-2 LLM must NOT be called on objective audit fail!");
      },
    });
    expect(repObjFail.status).toBe("blocked_objective_audit");
    expect(repObjFail.llm_calls_used).toBe(0);
  });
});
