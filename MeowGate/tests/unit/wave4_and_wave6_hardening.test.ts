/**
 * Wave 4 (P1 Security / Concurrency / JS-Rule Hardening) & Wave 6 (ESM Subpath Lazy-Load SDK) Tests.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  AnthropicBatchHttpAdapter,
  BudgetExceededError,
  DeterministicInvoiceTableParser,
  DualTrackBatchEngine,
  ExactContentHashCache,
  FiveWindowFractionBudget,
  FrozenClock,
  GeminiBatchHttpAdapter,
  IngestCommitCoordinator,
  type LockedMetric,
  ObjectiveTrackEngine,
  OpenAIBatchHttpAdapter,
  PolicyDeniedError,
  ProviderName,
  ResilientSystem1Gateway,
  RestrictedSemanticCache,
  ScriptedBatchProvider,
  ScriptedGateway,
  SyncAsyncOffloadRouter,
  TerminalBusinessError,
  UnpricedModelError,
  WorkflowJournal,
  ZeroToleranceCrossVerifier,
  compareExtractedRecords,
  createBatchItemRequest,
  createNormalizedUsage,
  createRawModelResponse,
  loadMcpServer,
  loadServer,
  stripEgressFileMetadata,
  stripJpegExifAndComments,
  stripPdfMetadataAnnotations,
  verifyNarrativeNumbers,
} from "../../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

function makeTmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function collectTransitiveStaticImports(entryFile: string, isTs: boolean): Set<string> {
  const visited = new Set<string>();
  const externalPackages = new Set<string>();
  const queue: string[] = [path.resolve(entryFile)];
  const staticImportRe =
    /(?:^|\n)\s*(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g;

  while (queue.length > 0) {
    const file = queue.pop()!;
    if (visited.has(file) || !fs.existsSync(file)) continue;
    visited.add(file);
    const content = fs.readFileSync(file, "utf8");
    staticImportRe.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = staticImportRe.exec(content)) !== null) {
      const spec = m[1]!;
      if (spec.startsWith(".")) {
        const resolved = path.resolve(path.dirname(file), spec);
        const candidate = isTs ? resolved.replace(/\.js$/, ".ts") : resolved;
        if (fs.existsSync(candidate)) {
          queue.push(candidate);
        }
      } else {
        externalPackages.add(spec);
      }
    }
  }
  return externalPackages;
}

describe("Wave 4 P1 Hardening", () => {
  it("isolates L3 semantic cache by model, systemPrompt, jsonSchema, and promptVersion", async () => {
    const clock = new FrozenClock({ mono: 100.0 });
    const constantEmbed = (): readonly number[] => [1.0, 0.0];
    const semCache = new RestrictedSemanticCache({
      enabled: true,
      similarityThreshold: 0.95,
      clock,
      embedFn: constantEmbed,
    });
    const transport = new ScriptedGateway([
      createRawModelResponse({
        response_id: "r1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"task":"classify","label":"billing"}',
      }),
      createRawModelResponse({
        response_id: "r2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"task":"extract","amount":"100.00"}',
      }),
      createRawModelResponse({
        response_id: "r3",
        provider: ProviderName.OPENAI,
        model: "gpt-4o-mini",
        text: '{"task":"classify_other_model"}',
      }),
      createRawModelResponse({
        response_id: "r4",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"task":"classify_v2"}',
      }),
      createRawModelResponse({
        response_id: "r5",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"task":"classify_with_schema"}',
      }),
    ]);

    const gw = new ResilientSystem1Gateway({
      transport,
      l1Cache: new ExactContentHashCache({ clock }),
      semanticCache: semCache,
    });

    const r1 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Task A: classify",
      userPrompt: "invoice issue alpha",
      promptVersion: "v1",
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(r1.text).toContain("classify");

    // Different systemPrompt MUST NOT hit Task A's L3 entry
    const r2 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Task B: extract",
      userPrompt: "invoice issue beta",
      promptVersion: "v1",
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(r2.metadata["cache_layer"]).not.toBe("l3_semantic");
    expect(r2.text).toContain("extract");

    // Different model MUST NOT hit L3 entry
    const r3 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "gpt-4o-mini",
      systemPrompt: "Task A: classify",
      userPrompt: "invoice issue gamma",
      promptVersion: "v1",
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(r3.metadata["cache_layer"]).not.toBe("l3_semantic");

    // Different promptVersion MUST NOT hit L3 entry
    const r4 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Task A: classify",
      userPrompt: "invoice issue delta",
      promptVersion: "v2",
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(r4.metadata["cache_layer"]).not.toBe("l3_semantic");

    // Different jsonSchema MUST NOT hit L3 entry
    const r5 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Task A: classify",
      userPrompt: "invoice issue epsilon",
      promptVersion: "v1",
      jsonSchema: { type: "object", properties: { label: { type: "string" } } },
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(r5.metadata["cache_layer"]).not.toBe("l3_semantic");

    // Identical model/systemPrompt/jsonSchema/promptVersion DOES hit L3
    const rHit = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "Task A: classify",
      userPrompt: "invoice issue paraphrase",
      promptVersion: "v1",
      tenantId: "t1",
      allowSemanticCache: true,
    });
    expect(rHit.metadata["cache_layer"]).toBe("l3_semantic");
    expect(rHit.text).toBe(r1.text);
  });

  it("enforces UnpricedModelError without broad prefix bypass and prevents LRU eviction of active tenant spend or blockedRuns", () => {
    const budget = new FiveWindowFractionBudget({
      strictPricing: true,
      tenantDayCapUsd: Rational.of(10, 1),
      tenantMonthCapUsd: Rational.of(100, 1),
      globalCapUsd: Rational.of(10000, 1),
    });

    // Known exact + dated snapshot models still resolve
    expect(budget.priceCard("gpt-4o-2024-11-20").model_id).toBe("gpt-4o");
    expect(budget.priceCard("claude-3-5-sonnet-20241022").model_id).toBe("claude-3-5-sonnet");

    // Unknown higher-tier variants MUST throw UnpricedModelError (no broad prefix fallback!)
    for (const unpriced of [
      "gpt-5-pro",
      "gpt-4o-realtime",
      "claude-future-max",
      "gemini-99-ultra",
      "o3-pro",
    ]) {
      expect(() => budget.priceCard(unpriced)).toThrow(UnpricedModelError);
    }

    // Active tenant spend must survive > 10_000 distinct tenant settlements in the same billing day
    const resTarget = budget.reserve({
      modelId: "gpt-4o",
      inputTokens: 100_000,
      maxOutputTokens: 10_000,
      tenantId: "tenant_victim",
      runId: "run_victim",
    });
    budget.settle(resTarget, {
      usage: createNormalizedUsage({ input_uncached_tokens: 100_000, output_tokens: 10_000 }),
      completed: true,
    });
    const remBefore = budget.remainingSnapshot({ tenantId: "tenant_victim" })["tenant_day"]!;
    expect(remBefore.lt(Rational.of(10, 1))).toBe(true);

    // Churn 10_005 other tenants on the same day — victim's active day spend must NOT be evicted
    for (let i = 0; i < 10_005; i += 1) {
      const rid = budget.reserve({
        modelId: "fast-mini",
        inputTokens: 10,
        maxOutputTokens: 10,
        tenantId: `churn_${i}`,
        runId: `churn_run_${i}`,
      });
      budget.settle(rid, {
        usage: createNormalizedUsage({ input_uncached_tokens: 10, output_tokens: 10 }),
        completed: true,
      });
    }
    const remAfter = budget.remainingSnapshot({ tenantId: "tenant_victim" })["tenant_day"]!;
    expect(remAfter.equals(remBefore)).toBe(true);

    // blockedRuns saturation escalates to fail-closed global block instead of evicting first blocked run
    const b2 = new FiveWindowFractionBudget({ strictPricing: true });
    b2.blockOnUncertainty("first_blocked_run");
    expect(b2.isRunBlocked("first_blocked_run")).toBe(true);
    for (let i = 0; i < 10_005; i += 1) {
      b2.blockOnUncertainty(`flood_run_${i}`);
    }
    expect(b2.isGlobalBlocked()).toBe(true);
    expect(b2.isRunBlocked("first_blocked_run")).toBe(true);
    expect(() =>
      b2.reserve({
        modelId: "fast-mini",
        inputTokens: 10,
        maxOutputTokens: 10,
        runId: "first_blocked_run",
      }),
    ).toThrow(BudgetExceededError);
  });

  it("enforces HTTPS/SSRF on batch baseUrl, blocks '..' path traversal, and rejects refusals/truncation in provider batch parsers", async () => {
    // 1. SSRF / HTTP baseUrl rejected
    expect(
      () => new OpenAIBatchHttpAdapter({ apiKey: "k", baseUrl: "http://api.openai.com/v1" }),
    ).toThrow(PolicyDeniedError);
    expect(
      () => new OpenAIBatchHttpAdapter({ apiKey: "k", baseUrl: "https://127.0.0.1/v1" }),
    ).toThrow(PolicyDeniedError);
    expect(
      () => new AnthropicBatchHttpAdapter({ apiKey: "k", baseUrl: "https://169.254.169.254/v1" }),
    ).toThrow(PolicyDeniedError);
    expect(
      () => new GeminiBatchHttpAdapter({ apiKey: "k", baseUrl: "https://localhost:8443/v1beta" }),
    ).toThrow(PolicyDeniedError);

    // 2. '..' path traversal blocked in all 3 adapters
    const noopFetch: typeof fetch = async () => new Response("{}", { status: 200 });
    const oai = new OpenAIBatchHttpAdapter({ apiKey: "k", fetchImpl: noopFetch });
    await expect(oai.getBatchStatus("..")).rejects.toThrow(PolicyDeniedError);

    const anth = new AnthropicBatchHttpAdapter({ apiKey: "k", fetchImpl: noopFetch });
    await expect(anth.getBatchStatus("../admin")).rejects.toThrow(PolicyDeniedError);

    const gem = new GeminiBatchHttpAdapter({ apiKey: "k", fetchImpl: noopFetch });
    gem.rehydrateRemoteBatchId("b_trav", "batches/../../secret");
    await expect(gem.getBatchStatus("b_trav")).rejects.toThrow(PolicyDeniedError);

    // 3. OpenAI refusal / length truncation / empty choices / bad JSONL line -> ok=false, dlq=true
    const oaiRefusalFetch: typeof fetch = async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/batches/b1")) {
        return new Response(
          JSON.stringify({ id: "b1", status: "completed", output_file_id: "f1" }),
          { status: 200 },
        );
      }
      const lines = [
        JSON.stringify({
          custom_id: "refused",
          response: {
            body: { choices: [{ finish_reason: "stop", message: { refusal: "I cannot comply" } }] },
          },
        }),
        JSON.stringify({
          custom_id: "truncated",
          response: {
            body: { choices: [{ finish_reason: "length", message: { content: '{"a":' } }] },
          },
        }),
        JSON.stringify({
          custom_id: "empty",
          response: { body: { choices: [] } },
        }),
        "{broken json line",
      ].join("\n");
      return new Response(lines, { status: 200 });
    };
    const oai2 = new OpenAIBatchHttpAdapter({ apiKey: "k", fetchImpl: oaiRefusalFetch });
    const oaiRes = await oai2.getBatchResults("b1");
    expect(oaiRes).toHaveLength(4);
    expect(oaiRes.every((r) => !r.ok && r.dlq)).toBe(true);
    expect(oaiRes[0]?.error_code).toBe("MODEL_REFUSAL");
    expect(oaiRes[1]?.error_code).toBe("OUTPUT_TRUNCATED");
    expect(oaiRes[2]?.error_code).toBe("EMPTY_CHOICES");
    expect(oaiRes[3]?.error_code).toBe("MALFORMED_BATCH_JSONL");

    // 4. Anthropic refusal / max_tokens -> ok=false, dlq=true
    const anthRefusalFetch: typeof fetch = async () =>
      new Response(
        [
          JSON.stringify({
            custom_id: "a_ref",
            result: { type: "succeeded", message: { stop_reason: "refusal", content: [] } },
          }),
          JSON.stringify({
            custom_id: "a_trunc",
            result: {
              type: "succeeded",
              message: { stop_reason: "max_tokens", content: [{ type: "text", text: "partial" }] },
            },
          }),
        ].join("\n"),
        { status: 200 },
      );
    const anth2 = new AnthropicBatchHttpAdapter({ apiKey: "k", fetchImpl: anthRefusalFetch });
    const anthRes = await anth2.getBatchResults("b_a");
    expect(anthRes.every((r) => !r.ok && r.dlq)).toBe(true);
    expect(anthRes[0]?.error_code).toBe("MODEL_REFUSAL");
    expect(anthRes[1]?.error_code).toBe("OUTPUT_TRUNCATED");

    // 5. Gemini SAFETY / MAX_TOKENS / empty candidates -> ok=false, dlq=true
    const gemRefusalFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          response: {
            inlinedResponses: {
              inlinedResponses: [
                {
                  metadata: { key: "g_safe" },
                  response: { candidates: [{ finishReason: "SAFETY", content: { parts: [] } }] },
                },
                {
                  metadata: { key: "g_trunc" },
                  response: {
                    candidates: [
                      { finishReason: "MAX_TOKENS", content: { parts: [{ text: "cut" }] } },
                    ],
                  },
                },
                {
                  metadata: { key: "g_empty" },
                  response: { candidates: [] },
                },
              ],
            },
          },
        }),
        { status: 200 },
      );
    const gem2 = new GeminiBatchHttpAdapter({ apiKey: "k", fetchImpl: gemRefusalFetch });
    const gemRes = await gem2.getBatchResults("b_g");
    expect(gemRes.every((r) => !r.ok && r.dlq)).toBe(true);
    expect(gemRes[0]?.error_code).toBe("MODEL_REFUSAL");
    expect(gemRes[1]?.error_code).toBe("OUTPUT_TRUNCATED");
    expect(gemRes[2]?.error_code).toBe("EMPTY_CANDIDATES");
  });

  it("blocks serious-report numeric escapes, bare year self-whitelist, and 100x percent bypass while preserving Rational precision", () => {
    const metrics: LockedMetric[] = [
      { metric_id: "margin", label: "Margin", value: "0.05", unit: "ratio" },
      { metric_id: "rev", label: "Revenue", value: "1000.00", unit: "USD" },
    ];
    const table = ObjectiveTrackEngine.buildLockedFactTable({
      reportId: "RPT-P1",
      metrics,
    });
    const chunks = { c1: "Audited margin was 5% on revenue of 1000.00 in FY2026." };

    // Valid: 5% matches 0.05 ratio; FY2026 is explicit year context
    expect(
      verifyNarrativeNumbers(
        [
          {
            text: "In FY2026, margin reached 5% on revenue of 1000.00.",
            citations: [{ chunk_id: "c1", quote: "Audited margin was 5%" }],
            referenced_metric_ids: ["margin", "rev"],
          },
        ],
        table,
        { sourceChunks: chunks },
      ),
    ).toEqual([]);

    // 100x percent bypass blocked: 0.05% MUST NOT match 0.05 ratio; 6% MUST NOT match 0.05 ratio
    const pctBypass = verifyNarrativeNumbers(
      [
        {
          text: "Margin was 0.05% and later 6%.",
          citations: [{ chunk_id: "c1", quote: "Audited margin was 5%" }],
          referenced_metric_ids: ["margin"],
        },
      ],
      table,
      { sourceChunks: chunks },
    );
    expect(pctBypass.length).toBeGreaterThanOrEqual(2);

    // Numeric escape via unit/currency/scientific notation & bare 2050 year self-whitelist blocked
    const escapes = verifyNarrativeNumbers(
      [
        {
          text: "Profit was 2050 with $500M boost, 99.9x multiple, 12ms latency, USD99999 fee, and 1e9 scale.",
          citations: [{ chunk_id: "c1", quote: "Audited margin was 5%" }],
        },
      ],
      table,
      { sourceChunks: chunks },
    );
    expect(escapes.length).toBeGreaterThanOrEqual(6);

    // Rational precision preserved in reconciliation mismatch (no toNumber() truncation)
    const highPrec = ObjectiveTrackEngine.buildLockedFactTable({
      reportId: "RPT-PREC",
      metrics: [{ metric_id: "m1", label: "M1", value: "100000000000000000.01" }],
      formulaAssertions: [
        {
          assertion_id: "A1",
          target_metric_id: "m1",
          expected_fn: () => Rational.fromString("100000000000000000.05"),
        },
      ],
    });
    expect(highPrec.audit_passed).toBe(false);
    expect(highPrec.reconciliation_errors[0]).toContain("100000000000000000.01");
    expect(highPrec.reconciliation_errors[0]).toContain("100000000000000000.05");
  });

  it("parses 1%/0.5% invoice tax rates accurately and enforces fail-closed PDF/JPEG metadata stripping", () => {
    const parser = new DeterministicInvoiceTableParser();
    const inv1Pct = [
      "发票号: INV-SMALL-1",
      "| SKU-1 | 服务费 | 1 | 1000.00 | 1000.00 |",
      "不含税合计: 1000.00",
      "税率: 1%",
      "税额: 10.00",
      "价税合计: 1010.00",
    ].join("\n");
    const [rec1, errs1] = parser.parseText(inv1Pct);
    expect(rec1.tax_rate).toBe("0.01");
    expect(errs1).toEqual([]);

    const invHalfPct = [
      "发票号: INV-SMALL-2",
      "| SKU-1 | 服务费 | 1 | 1000.00 | 1000.00 |",
      "不含税合计: 1000.00",
      "税率: 0.5%",
      "税额: 5.00",
      "价税合计: 1005.00",
    ].join("\n");
    const [rec2, errs2] = parser.parseText(invHalfPct);
    expect(rec2.tax_rate).toBe("0.005");
    expect(errs2).toEqual([]);

    // Leading-byte PDF polyglot is detected & metadata stripped (no fail-open bypass)
    const leadingBytePdf = Buffer.from(
      "\xef\xbb\xbf\n%PDF-1.7 /Author (Secret User) /Annots [1 0 R] endobj",
      "latin1",
    );
    const [cleanPdf, strippedCount] = stripPdfMetadataAnnotations(leadingBytePdf);
    expect(strippedCount).toBeGreaterThanOrEqual(2);
    expect(cleanPdf.includes(Buffer.from("Secret User"))).toBe(false);
    expect(cleanPdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");

    // Non-PDF / non-JPEG fail-closed with PolicyDeniedError
    expect(() => stripPdfMetadataAnnotations(Buffer.from("NOT_A_PDF"))).toThrow(PolicyDeniedError);
    expect(() => stripJpegExifAndComments(Buffer.from("NOT_A_JPEG"))).toThrow(PolicyDeniedError);
    // Strict JPEG is default: crafted segLen=0 fails closed
    const badJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x00, 0xff, 0xd9]);
    expect(() => stripEgressFileMetadata({ mimeType: "image/jpeg", raw: badJpeg })).toThrow(
      PolicyDeniedError,
    );
  });

  it("distinguishes leading-zero and numeric strings in cross-verify and normalizes heterogeneous model checks", () => {
    const diffs = compareExtractedRecords(
      { code: "00123", version: "1.01", amount: 100.0 },
      { code: "123", version: "1.02", amount: 100.005 },
    );
    const diffPaths = diffs.map((d) => d.field_path);
    expect(diffPaths).toContain("code");
    expect(diffPaths).toContain("version");
    expect(diffPaths).not.toContain("amount");

    // Case/whitespace bypass of heterogeneous model check is blocked
    expect(
      () =>
        new ZeroToleranceCrossVerifier({
          pipelineA: {} as never,
          modelA: { provider: ProviderName.OPENAI, model: "gpt-4o" },
          modelB: { provider: ProviderName.OPENAI, model: " GPT-4O " },
        }),
    ).toThrow(TerminalBusinessError);
  });

  it("serializes concurrent offload flushes, validates finite cursors, cancels IngestCommitCoordinator workers on commit failure, and supports Symbol.dispose", async () => {
    const dir = makeTmpDir("meowgate-w4-batch-");
    try {
      // 1. Concurrent offload flush mutex prevents duplicate batch submission
      const router = new SyncAsyncOffloadRouter(path.join(dir, "spool"));
      router.enqueueSync({ lane: "orders", item_id: "i1", payload: { x: 1 } });
      router.enqueueSync({ lane: "orders", item_id: "i2", payload: { x: 2 } });

      const engine = new DualTrackBatchEngine({
        journalRoot: path.join(dir, "journal"),
        offlineProviders: new Map([
          [ProviderName.OPENAI, new ScriptedBatchProvider(ProviderName.OPENAI)],
        ]),
      });

      const [r1, r2] = await Promise.all([
        router.flushLaneToOfflineBatch({
          lane: "orders",
          batchEngine: engine,
          provider: ProviderName.OPENAI,
          model: "fast-mini",
          systemPrompt: "ok",
        }),
        router.flushLaneToOfflineBatch({
          lane: "orders",
          batchEngine: engine,
          provider: ProviderName.OPENAI,
          model: "fast-mini",
          systemPrompt: "ok",
        }),
      ]);
      // Exactly one flush submits; the second sees cursor advanced and returns null
      expect([r1, r2].filter((x) => x !== null)).toHaveLength(1);

      // 2. Non-finite cursor is rejected instead of silently stalling forever
      const cursorPath = path.join(dir, "spool", "orders.cursor.json");
      fs.writeFileSync(cursorPath, JSON.stringify({ committed_lines: "NaN" }), "utf8");
      expect(() => router.pendingItems("orders")).toThrow(TerminalBusinessError);
      router[Symbol.dispose]();
      engine[Symbol.dispose]();

      // 3. WorkflowJournal supports [Symbol.dispose]() releasing exclusive lock
      const jDir = path.join(dir, "j_disp");
      const j1 = new WorkflowJournal(jDir, "disp_run");
      j1.acquireExclusiveLock();
      j1[Symbol.dispose]();
      const j2 = new WorkflowJournal(jDir, "disp_run");
      expect(() => j2.acquireExclusiveLock()).not.toThrow();
      j2[Symbol.dispose]();

      // 4. IngestCommitCoordinator cancels remaining background workers when commitFn fails
      const coord = new IngestCommitCoordinator();
      const items = Array.from({ length: 20 }, (_, i) =>
        createBatchItemRequest({ item_id: `item_${i}`, payload: { i } }),
      );
      let preparedCount = 0;
      await expect(
        coord.runOrderedCommits({
          items,
          maxConcurrency: 2,
          prepareFn: async (it) => {
            preparedCount += 1;
            await new Promise((r) => setTimeout(r, 5));
            return { id: it.item_id };
          },
          commitFn: async (id) => {
            if (id === "item_0") {
              throw new Error("COMMIT_FAILED_FAST");
            }
          },
        }),
      ).rejects.toThrow("COMMIT_FAILED_FAST");
      expect(preparedCount).toBeLessThan(items.length);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Wave 6 ESM Subpath Lazy-Load SDK", () => {
  it("exposes subpath exports in package.json and keeps zero eager imports of fastify or @modelcontextprotocol/sdk", async () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"),
    ) as { exports: Record<string, unknown> };
    expect(pkg.exports["."]).toBeDefined();
    expect(pkg.exports["./sdk"]).toBeDefined();
    expect(pkg.exports["./server"]).toBeDefined();
    expect(pkg.exports["./mcp"]).toBeDefined();

    // Static transitive import graph of src/index.ts & src/sdk.ts has ZERO fastify / MCP SDK
    for (const entry of ["src/index.ts", "src/sdk.ts"]) {
      const externals = collectTransitiveStaticImports(path.join(REPO_ROOT, entry), true);
      expect(externals.has("fastify")).toBe(false);
      expect([...externals].some((e) => e.startsWith("@modelcontextprotocol/sdk"))).toBe(false);
    }

    // Lazy loaders resolve server & MCP entries on demand
    const serverMod = await loadServer();
    expect(typeof serverMod.createApp).toBe("function");
    expect(typeof serverMod.issueGateBearerToken).toBe("function");

    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.createStatelessMcpServer).toBe("function");

    // If dist/ is already built, also verify dist/index.js & dist/sdk.js in a clean Node subprocess
    const distIndex = path.join(REPO_ROOT, "dist/index.js");
    const distSdk = path.join(REPO_ROOT, "dist/sdk.js");
    if (fs.existsSync(distIndex) && fs.existsSync(distSdk)) {
      for (const distEntry of [distIndex, distSdk]) {
        const externals = collectTransitiveStaticImports(distEntry, false);
        expect(externals.has("fastify")).toBe(false);
        expect([...externals].some((e) => e.startsWith("@modelcontextprotocol/sdk"))).toBe(false);
      }
      const out = execFileSync(
        process.execPath,
        [
          "-e",
          `Promise.all([import(${JSON.stringify(distIndex)}), import(${JSON.stringify(distSdk)})]).then(([idx, sdk]) => { if (typeof idx.loadServer !== "function" || typeof idx.loadMcpServer !== "function" || typeof sdk.MeowGateSidecar !== "function") process.exit(1); console.log("OK"); })`,
        ],
        { encoding: "utf8" },
      );
      expect(out.trim()).toBe("OK");
    }
  });
});
