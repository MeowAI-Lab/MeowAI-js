/**
 * Unit tests for S0/S1/S2: Strict Schema, Safe Repair, System-1 Calibration, Extraction & 0-LLM Compliance.
 */

import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  DeterministicInvoiceTableParser,
  JsonSchemaTransformer,
  LengthTruncatedError,
  MimeAndPageCostRouter,
  ModelRefusalError,
  OfflinePolicyCompiler,
  ProviderName,
  SchemaFlowPostGuards,
  SchemaValidationError,
  StopReason,
  StructuredOutputPipeline,
  System1DecisionClient,
  TemperatureScaler,
  TerminalBusinessError,
  type TypedSchemaContract,
  ZeroLlmComplianceEngine,
  computeServerResizedSize,
  createNormalizedUsage,
  createRawModelResponse,
  hasUnterminatedString,
  injectVlmPlaceholderText,
  isOptionalSchema,
  isRealSuccess,
  lintStrictSchema,
  mapCropToOriginal,
  normalizeToolArguments,
  parseJsonlStream,
  reverseNullToUndefined,
  safeExtractNonFalsy,
  safeJsonParseAndRepair,
  validateFieldOrdering,
  validateTypedPayload,
  ScriptedGateway,
} from "../../src/index.js";

const TicketOutputZod = z
  .object({
    evidence: z.string(),
    reason: z.string(),
    order_id: z.number().int().nullable(),
    score: z.number().int(),
    verdict: z.enum(["approve", "reject", "insufficient_evidence"]),
  })
  .strict();

type TicketOutput = z.infer<typeof TicketOutputZod>;

const TICKET_SCHEMA: Record<string, unknown> = {
  type: "object",
  additionalProperties: false,
  properties: {
    evidence: { type: "string" },
    reason: { type: "string" },
    order_id: { anyOf: [{ type: "integer" }, { type: "null" }] },
    score: { type: "integer" },
    verdict: { type: "string", enum: ["approve", "reject", "insufficient_evidence"] },
  },
  required: ["evidence", "reason", "order_id", "score", "verdict"],
};

const TICKET_CONTRACT: TypedSchemaContract<TicketOutput> = {
  name: "_TicketOutput",
  zodSchema: TicketOutputZod,
  jsonSchema: TICKET_SCHEMA,
};

const BAD_ORDER_SCHEMA: Record<string, unknown> = {
  type: "object",
  additionalProperties: false,
  properties: {
    verdict: { type: "string" },
    evidence: { type: "string" },
  },
  required: ["verdict", "evidence"],
};

describe("S0/S1/S2 Structured Output, Extraction & Compliance", () => {
  it("validates schema linting, transform, field ordering & safe repair", () => {
    // 1. Optional union detection & falsy preservation
    expect(isOptionalSchema({ anyOf: [{ type: "integer" }, { type: "null" }] })).toBe(true);
    expect(isOptionalSchema({ type: "integer" })).toBe(false);
    expect(safeExtractNonFalsy({ flag: false, zero: 0, empty: "" }, "flag", true)).toBe(false);
    expect(safeExtractNonFalsy({ zero: 0 }, "zero", 99)).toBe(0);
    expect(safeExtractNonFalsy({ empty: "" }, "empty", "fallback")).toBe("");
    expect(
      reverseNullToUndefined({ a: null, b: 0, c: false }, { optionalKeys: new Set(["a"]) }),
    ).toEqual({ b: 0, c: false });

    // 2. Strict linter + field ordering (evidence BEFORE verdict!)
    const goodSchema = new JsonSchemaTransformer().transform(TICKET_SCHEMA, {
      provider: ProviderName.OPENAI,
    });
    expect(lintStrictSchema(goodSchema)).toEqual([]);
    expect(validateFieldOrdering(goodSchema)).toEqual([]);
    expect(validateFieldOrdering(BAD_ORDER_SCHEMA).length).toBeGreaterThan(0);

    // 3. Cyclic $ref truncation & Anthropic root-level union stripping
    const cyclic = {
      type: "object",
      oneOf: [{ type: "object" }],
      $defs: { Node: { type: "object", properties: { next: { $ref: "#/$defs/Node" } } } },
      properties: { root: { $ref: "#/$defs/Node" } },
    };
    const ant = new JsonSchemaTransformer().transform(cyclic, { provider: ProviderName.ANTHROPIC });
    expect("oneOf" in ant).toBe(false);
    expect("$defs" in ant).toBe(false);

    // 4. Safe repair: strips <think>, repairs \alpha & trailing comma, unwraps double-encoded JSON, blocks NaN & unterminated string!
    const [val, repaired, thought] = safeJsonParseAndRepair(
      '<think>internal {"x": 1}</think>\n```json\n{"formula": "\\alpha", "ok": true,}\n```',
    );
    expect(repaired).toBe(true);
    expect(thought.startsWith("<think>")).toBe(true);
    expect((val as Record<string, unknown>)["ok"]).toBe(true);

    const doubleEnc = JSON.stringify(JSON.stringify({ a: 1 }));
    const [val2, rep2] = safeJsonParseAndRepair(doubleEnc);
    expect(rep2).toBe(true);
    expect(val2).toEqual({ a: 1 });

    expect(hasUnterminatedString('{"a": "truncated')).toBe(true);
    expect(() => safeJsonParseAndRepair('{"a": "truncated')).toThrow(LengthTruncatedError);
    expect(() => safeJsonParseAndRepair('{"x": NaN}')).toThrow(SchemaValidationError);

    // 5. Bool-as-int trap explicitly blocked!
    expect(() =>
      validateTypedPayload(
        { evidence: "e", reason: "r", order_id: true, score: 1, verdict: "approve" },
        TICKET_CONTRACT,
      ),
    ).toThrow(SchemaValidationError);

    // OpenAI str vs Anthropic dict tool args normalization
    expect(normalizeToolArguments('{"x": 1}')).toEqual({ x: 1 });
    expect(normalizeToolArguments({ x: 1 })).toEqual({ x: 1 });
  });

  it("handles bounded structured pipeline refusal, length escalation, repair & JSONL stream", async () => {
    // 1. Refusal -> 0 retries, immediate ModelRefusalError
    const gwRef = new ScriptedGateway([
      createRawModelResponse({
        response_id: "r1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        stop_reason: StopReason.REFUSAL,
        text: "No",
      }),
    ]);
    const pipeRef = new StructuredOutputPipeline(gwRef, { maxRepairRetries: 2 });
    await expect(
      pipeRef.extractTyped({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
        contract: TICKET_CONTRACT,
      }),
    ).rejects.toThrow(ModelRefusalError);
    expect(gwRef.recorded_calls).toHaveLength(1);

    // 2. Length truncation escalates max_tokens cleanly, then bad schema gets 1 bounded repair retry + SchemaFlow post-guard!
    const gw = new ScriptedGateway([
      createRawModelResponse({
        response_id: "t1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        stop_reason: StopReason.LENGTH,
        text: '{"evidence":"cut',
      }),
      createRawModelResponse({
        response_id: "t2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"evidence":"bad_quote","reason":"r","order_id":999,"score":0,"verdict":"approve"}',
      }),
      createRawModelResponse({
        response_id: "t3",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"evidence":"ORD-102 paid","reason":"verified","order_id":102,"score":0,"verdict":"approve"}',
      }),
    ]);
    const pipe = new StructuredOutputPipeline(gw, { maxRepairRetries: 2 });
    const res = await pipe.extractTyped({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u",
      contract: TICKET_CONTRACT,
      maxTokens: 64,
      enforceEvidenceFirst: true,
      postGuards: new SchemaFlowPostGuards({
        validIds: new Set(["102"]),
        idField: "order_id",
        sourceCorpus: "Invoice shows ORD-102 paid on time.",
        evidenceField: "evidence",
      }),
    });
    expect(res.parsed.order_id).toBe(102);
    expect(res.parsed.score).toBe(0);
    expect(res.repairs_used).toBe(1);
    expect(gw.recorded_calls[1]?.max_tokens).toBe(128);

    // 3. Streaming JSONL validates each line atomically
    async function* lines(): AsyncGenerator<string> {
      yield '{"evidence":"ok","reason":"r","order_id":1,"score":0,"verdict":"approve"}\n';
      yield '{"bad": true}\n';
    }
    const parsedRows: Array<[number, TicketOutput | null, string | null]> = [];
    for await (const row of parseJsonlStream(lines(), TICKET_CONTRACT)) {
      parsedRows.push(row);
    }
    expect(parsedRows[0]?.[1]).not.toBeNull();
    expect(parsedRows[0]?.[2]).toBeNull();
    expect(parsedRows[1]?.[1]).toBeNull();
    expect(parsedRows[1]?.[2]).not.toBeNull();
  });

  it("validates temperature scaling, logprobs abstention, vision crop & 0-LLM compliance", async () => {
    // 1. Temperature Scaling pulls overconfident ambiguous sample below 0.70 threshold!
    const heldout: Array<readonly [Record<string, number>, string]> = [
      [{ a: 0.95, b: 0.05 }, "a"],
      [{ a: 0.9, b: 0.1 }, "b"],
      [{ a: 0.85, b: 0.15 }, "b"],
      [{ a: 0.92, b: 0.08 }, "a"],
    ];
    const scaler = new TemperatureScaler();
    const [tOpt, nllBefore, nllAfter] = scaler.fit(heldout);
    expect(tOpt).toBeGreaterThan(1.0);
    expect(nllAfter).toBeLessThan(nllBefore);
    expect(TemperatureScaler.computeEce(heldout)).toBeGreaterThanOrEqual(0.0);

    const gw = new ScriptedGateway([
      createRawModelResponse({
        response_id: "lp1",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        first_token_logprobs: { A: Math.log(0.7335), B: Math.log(0.2665) },
        usage: createNormalizedUsage({ input_uncached_tokens: 100, output_tokens: 0 }),
      }),
    ]);
    const client = new System1DecisionClient(gw, { scaler: new TemperatureScaler(1.5) });
    const verdict = await client.decideChoiceViaLogprobs({
      stateText: "ambiguous query",
      options: ["refund", "faq"],
      minConfidence: 0.7,
    });
    expect(verdict.raw_probability).toBeGreaterThan(0.73);
    expect(verdict.calibrated_probability).toBeLessThan(0.7);
    expect(verdict.abstained).toBe(true);

    // 2. Vision Path-A absolute pixel crop & normalized [0,1] rejection + MIME router + soft-block
    const resized = computeServerResizedSize(3200, 2400);
    expect(Math.max(resized[0], resized[1])).toBeLessThanOrEqual(1568);
    const origBox = mapCropToOriginal({
      cropBoxAbs: [100, 100, 300, 300],
      resizedDims: [800, 600],
      originalDims: [1600, 1200],
    });
    expect(origBox).toEqual([200, 200, 600, 600]);
    expect(() =>
      mapCropToOriginal({
        cropBoxAbs: [0.1, 0.2, 0.5, 0.8],
        resizedDims: [800, 600],
        originalDims: [1600, 1200],
      }),
    ).toThrow(TerminalBusinessError);
    expect(injectVlmPlaceholderText("   ").startsWith("Inspect")).toBe(true);
    expect(isRealSuccess("Please solve CAPTCHA to continue")[0]).toBe(false);

    const probes = new MimeAndPageCostRouter().routeDocument({
      mimeType: "application/pdf",
      pageProbes: [
        [600, 0.05, false],
        [10, 0.95, false],
        [200, 0.2, true],
      ],
    });
    expect(probes.map((p) => p.tier)).toEqual(["flash_text", "vlm_crop", "vlm_full_page"]);

    // 3. 0-LLM invoice arithmetic + compiled compliance engine (missing field -> needs_review, $0 reaudit!)
    const [rec, errs] = new DeterministicInvoiceTableParser().parseText(
      "发票号: INV-1\n卖方: Vendor-Alpha\n| ITEM-1 | 标准单元 | 2 | 100.00 | 250.00 |\n不含税合计: 250.00\n税额: 0.00\n价税合计: 250.00\n",
    );
    expect(errs.some((e) => e.includes("LINE_MATH_MISMATCH"))).toBe(true);
    const bundle = new OfflinePolicyCompiler().compile({
      policyId: "p1",
      version: "v1",
      rawRules: [
        { rule_id: "R1", clause_ref: "§1", field: "vendor_name", operator: "required" },
        { rule_id: "R2", clause_ref: "§2", field: "payment_terms_days", operator: "lte", value: 60 },
      ],
    });
    const eng = new ZeroLlmComplianceEngine();
    const recObj = rec as unknown as Record<string, unknown>;
    const resMissing = eng.evaluate({ record: recObj, bundle });
    expect(resMissing.verdict).toBe("needs_review");
    expect(resMissing.llm_calls_used).toBe(0);
    expect(eng.reauditBatch({ records: [recObj], bundle })).toHaveLength(1);
  });
});
