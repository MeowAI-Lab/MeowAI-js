import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  type BatchItemRequest,
  BudgetExceededError,
  DualTrackBatchEngine,
  ExactContentHashCache,
  FiveWindowFractionBudget,
  FrozenClock,
  MeowGateSidecar,
  PromptCachePolicyManager,
  PromptPrefixAssembler,
  ProviderName,
  RequestCoalescer,
  ResilientSystem1Gateway,
  RestrictedSemanticCache,
  ScriptedGateway,
  System1DecisionClient,
  TerminalBusinessError,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
} from "../../src/index.js";

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-stage6-"));
}

describe("Stage 6: Extreme Latency Output Compression, 3-Tier Caching, 3s Coalescing & Batch Budget Pause/Resume", () => {
  it("compresses decode output tokens in machine-only terse mode (Logits & fallback)", async () => {
    // 1. Logits path with suppressExplanation=true locks max_tokens=1
    const gwLp = new ScriptedGateway([
      createRawModelResponse({
        response_id: "lp-1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "A",
        first_token_logprobs: { A: -0.05, B: -3.2, C: -4.5 },
      }),
    ]);
    const clientLp = new System1DecisionClient(gwLp, {
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      suppressExplanation: true,
    });
    const vLp = await clientLp.decideChoiceViaLogprobs({
      stateText: "reset server password",
      options: ["auth", "billing"],
    });
    expect(vLp.label).toBe("auth");
    expect(vLp.abstained).toBe(false);
    expect(gwLp.recorded_calls[0]!.max_tokens).toBe(1);
    expect(gwLp.recorded_calls[0]!.reasoning_effort).toBe("none");

    // 2. No-logprobs structured fallback with suppressExplanation=true omits evidence/reason (max_tokens=32)!
    const gwFb = new ScriptedGateway([
      createRawModelResponse({
        response_id: "fb-1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "A",
        first_token_logprobs: {},
      }),
      createRawModelResponse({
        response_id: "fb-2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: JSON.stringify({ action_index: 1, confidence: 0.96 }),
      }),
    ]);
    const clientFb = new System1DecisionClient(gwFb, {
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      suppressExplanation: true,
    });
    const vFb = await clientFb.decideChoiceViaLogprobs({
      stateText: "invoice overdue",
      options: ["auth", "billing"],
    });
    expect(vFb.label).toBe("billing");
    expect(vFb.tier_used).toBe("tier3_terse_fallback");
    expect(vFb.reason).toBe("suppressed_machine_mode");
    const fbCall = gwFb.recorded_calls[1]!;
    expect(fbCall.max_tokens).toBe(32);
    expect(fbCall.json_schema).not.toBeNull();
    const props = (fbCall.json_schema?.["properties"] ?? {}) as Record<string, unknown>;
    expect(Object.keys(props).sort()).toEqual(["action_index", "confidence"]);
  });

  it("assembles byte-locked prompt prefix, rejects dynamic contamination & diagnoses byte-level diff", () => {
    const locked = PromptPrefixAssembler.assemble({
      instructions: "Classify tickets into exact enum codes.",
      schemaDefinitions: '{"type":"object","properties":{"code":{"type":"string"}}}',
      sharedHandbook: "Section 1: Policy rules. ".repeat(200),
      fixedFewShot: "Input: vpn down -> net_ops",
    });
    expect(locked.dynamic_contamination_warnings).toEqual([]);
    expect(locked.prefix_text.startsWith("[INSTRUCTIONS]")).toBe(true);
    const hints = locked.buildBreakpointHints({
      provider: ProviderName.ANTHROPIC,
      use1hTtl: true,
    });
    const breakpoints = hints["cache_breakpoints"] as Array<{ ttl: string; slot: string }>;
    expect(breakpoints[0]!.ttl).toBe("1h");

    // Dynamic timestamp / trace_id contamination detected & rejected when strictRejectDynamic=true
    const dirty = PromptPrefixAssembler.assemble({
      instructions: "Current time: 2026-12-26T23:00:00Z, trace_id=abc123456",
      sharedHandbook: "Rules",
    });
    expect(dirty.dynamic_contamination_warnings).toHaveLength(2);

    let thrown: unknown = null;
    try {
      PromptPrefixAssembler.assemble({
        instructions: "UUID 550e8400-e29b-41d4-a716-446655440000",
        strictRejectDynamic: true,
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(TerminalBusinessError);
    expect((thrown as TerminalBusinessError).error_code).toBe("DYNAMIC_PREFIX_CONTAMINATION");

    // Byte-level first_diff_byte diagnosis in PromptCachePolicyManager.auditTurn()
    const mgr = new PromptCachePolicyManager();
    const usage = createNormalizedUsage({ input_uncached_tokens: 100, cache_read_tokens: 900 });
    expect(mgr.auditTurn({ systemPrefix: "STATIC_HEADER_V1_BODY", usage })).toBeNull();
    const alert = mgr.auditTurn({ systemPrefix: "STATIC_HEADER_V2_BODY", usage });
    expect(alert).not.toBeNull();
    expect(alert!["kind"]).toBe("prefix_mutation");
    expect(alert!["first_diff_byte"]).toBe(15); // '1' vs '2' at byte index 15!
  });

  it("supports 3s coalescer window, scoped L1 invalidation & vector L3 semantic gateway with entity guard", async () => {
    const clock = new FrozenClock({ mono: 10.0 });

    // 1. RequestCoalescer 3s short window shares completed result across staggered requests!
    const coal = new RequestCoalescer({ windowSeconds: 3.0, clock });
    let calls = 0;
    const fetchFn = async (): Promise<Record<string, number>> => {
      calls += 1;
      return { run: calls };
    };

    const r1 = await coal.run("hot_key", fetchFn);
    clock.advance(2.5); // Within 3.0s short window after leader finished!
    const r2 = await coal.run("hot_key", fetchFn);
    expect(r1).toEqual({ run: 1 });
    expect(r2).toEqual({ run: 1 });
    expect(calls).toBe(1);
    expect(coal.coalesced_count).toBe(1);

    clock.advance(1.0); // Now +3.5s past leader completion -> fresh upstream call
    const r3 = await coal.run("hot_key", fetchFn);
    expect(r3).toEqual({ run: 2 });
    expect(calls).toBe(2);

    // 2. ExactContentHashCache scoped invalidation & expired eviction
    const l1 = new ExactContentHashCache({ clock });
    l1.set("k_t1_v1", { a: 1 }, { ttlSeconds: 60.0, tenantId: "t1", promptVersion: "v1" });
    l1.set("k_t1_v2", { a: 2 }, { ttlSeconds: 60.0, tenantId: "t1", promptVersion: "v2" });
    l1.set("k_t2_v1", { a: 3 }, { ttlSeconds: 5.0, tenantId: "t2", promptVersion: "v1" });
    expect(l1.invalidateScope({ tenantId: "t1", promptVersion: "v1" })).toBe(1);
    expect(l1.get("k_t1_v1")).toBeNull();
    expect(l1.get("k_t1_v2")).toEqual({ a: 2 });
    clock.advance(10.0); // t2 expired -> evicted on read
    expect(l1.get("k_t2_v1")).toBeNull();

    // 3. Vector RestrictedSemanticCache + Gateway cache_layer & settled_cost_usd metadata
    const toyEmbed = (text: string): readonly number[] => {
      const low = text.toLowerCase();
      if (low.includes("warranty") || low.includes("guarantee") || low.includes("质保")) {
        return [0.99, 0.14];
      }
      return [0.0, 1.0];
    };

    const semCache = new RestrictedSemanticCache({
      enabled: true,
      similarityThreshold: 0.95,
      clock,
      embedFn: toyEmbed,
    });
    const gw = new ResilientSystem1Gateway({
      transport: new ScriptedGateway([
        createRawModelResponse({
          response_id: "g1",
          provider: ProviderName.OPENAI,
          model: "fast-mini",
          text: "5-year warranty",
          usage: createNormalizedUsage({
            input_uncached_tokens: 100,
            cache_read_tokens: 900,
            output_tokens: 20,
          }),
        }),
      ]),
      l1Cache: new ExactContentHashCache({ clock }),
      coalescer: new RequestCoalescer({ windowSeconds: 3.0, clock }),
      semanticCache: semCache,
    });

    const out1 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "FAQ assistant",
      userPrompt: "hardware warranty duration",
      tenantId: "t1",
      aclRoles: ["public"],
      allowSemanticCache: true,
      semanticDataVersion: "v1",
    });
    expect(out1.metadata["cache_layer"]).toBe("l2_prompt_cache");
    expect(out1.metadata["settled_cost_usd"]).not.toBe("0");

    // Exact repeat hits L1
    const outL1 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "FAQ assistant",
      userPrompt: "hardware warranty duration",
      tenantId: "t1",
      aclRoles: ["public"],
      allowSemanticCache: true,
      semanticDataVersion: "v1",
    });
    expect(outL1.metadata["cache_layer"]).toBe("l1_exact");
    expect(outL1.metadata["settled_cost_usd"]).toBe("0");

    // Paraphrase hits L3 vector semantic cache (same tenant/version/entities)
    const outL3 = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "FAQ assistant",
      userPrompt: "hardware guarantee period",
      tenantId: "t1",
      aclRoles: ["public"],
      allowSemanticCache: true,
      semanticDataVersion: "v1",
    });
    expect(outL3.metadata["cache_layer"]).toBe("l3_semantic");
    expect(outL3.text).toBe("5-year warranty");

    // Entity guard STILL blocks distinct entity ("键盘" vs "鼠标") even with identical embedding!
    semCache.put({
      tenantId: "t1",
      aclRoles: ["public"],
      dataVersion: "v1",
      query: "键盘质保几年",
      response: "2年",
    });
    const [hitMouse] = semCache.lookup({
      tenantId: "t1",
      aclRoles: ["public"],
      dataVersion: "v1",
      query: "鼠标质保几年",
    });
    expect(hitMouse).toBeNull();
  });

  it("enforces batch budget preflight, graceful pause on BudgetExceededError, cap expansion & resume", async () => {
    const tmpDir = makeTempDir();
    try {
      // Pricing for fast-mini: $0.25/1M input ($0.3125/1M cache-write worst-case), $1.00/1M output.
      // Each item: 1000 in + 1000 out -> worst_case = $0.0013125, settled = $0.00125.
      const budget = new FiveWindowFractionBudget({
        runCapUsd: Rational.of(1, 1),
        batchCapUsd: Rational.of(27, 10_000), // $0.0027 -> fits 2 items ($0.002625 worst-case), rejects 3rd!
        softWarnRatio: Rational.of(4, 5),
      });

      // 1. Preflight detects over-cap and approval threshold
      const pfOver = budget.preflightBatch({
        modelId: "fast-mini",
        itemCount: 4,
        estimatedInputTokensPerItem: 1000,
        estimatedMaxOutputTokensPerItem: 1000,
        tenantId: "t1",
        batchId: "job_budget_1",
      });
      expect(pfOver.decision).toBe("rejected_over_cap");
      expect(pfOver.blocking_window).toBe("batch");

      const pfApprove = budget.preflightBatch({
        modelId: "fast-mini",
        itemCount: 2,
        estimatedInputTokensPerItem: 1000,
        estimatedMaxOutputTokensPerItem: 1000,
        tenantId: "t1",
        batchId: "job_budget_1",
        autoApproveThresholdUsd: Rational.of(1, 1000), // $0.001 < $0.002625 -> requires approval
      });
      expect(pfApprove.decision).toBe("requires_approval");

      // 2. runOnlineBatch with requirePreflightApproval=true rejects upfront with 0 worker calls
      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "budget_batches"),
        maxConcurrency: 1,
      });
      const items: BatchItemRequest[] = Array.from({ length: 4 }, (_, i) =>
        createBatchItemRequest({ item_id: `it_${i}`, payload: { n: i } }),
      );
      const workerCalls: string[] = [];

      const billedWorker = async (item: BatchItemRequest): Promise<Record<string, unknown>> => {
        workerCalls.push(item.item_id);
        const rid = budget.reserve({
          modelId: "fast-mini",
          inputTokens: 1000,
          maxOutputTokens: 1000,
          tenantId: "t1",
          runId: item.item_id,
          batchId: "job_budget_1",
        });
        budget.settle(rid, {
          usage: createNormalizedUsage({ input_uncached_tokens: 1000, output_tokens: 1000 }),
          completed: true,
        });
        return { ok: item.item_id };
      };

      await expect(
        eng.runOnlineBatch({
          runId: "job_budget_1",
          items,
          workerFn: billedWorker,
          budget,
          budgetModelId: "fast-mini",
          estimatedInputTokensPerItem: 1000,
          estimatedMaxOutputTokensPerItem: 1000,
          tenantId: "t1",
          requirePreflightApproval: true,
        }),
      ).rejects.toThrow(BudgetExceededError);
      expect(workerCalls).toEqual([]);

      // 3. Runtime graceful pause on BudgetExceededError: 2 items persisted to journal, 0 polluted in DLQ!
      const repPaused = await eng.runOnlineBatch({
        runId: "job_budget_1",
        items,
        workerFn: billedWorker,
        pauseOnBudgetExceeded: true,
      });
      expect(repPaused.paused_budget_exhausted).toBe(true);
      expect(repPaused.succeeded).toBe(2);
      expect(repPaused.remaining_unprocessed).toBe(2);
      expect(repPaused.dlq_items).toEqual([]);
      expect(repPaused.pause_reason).not.toBeNull();
      expect(budget.soft_warnings.some((w) => w["window"] === "batch")).toBe(true);

      // 4. Expand batch cap & resume same runId -> first 2 items served from journal (0 cost!), last 2 complete!
      budget.expandCap("batch", Rational.of(1, 100)); // Expand to $0.01
      workerCalls.length = 0;
      const repDone = await eng.runOnlineBatch({
        runId: "job_budget_1",
        items,
        workerFn: billedWorker,
        pauseOnBudgetExceeded: true,
      });
      expect(repDone.paused_budget_exhausted).toBe(false);
      expect(repDone.succeeded).toBe(4);
      expect(repDone.resumed_from_journal).toBe(2);
      expect(repDone.remaining_unprocessed).toBe(0);
      expect(workerCalls).toEqual(["it_2", "it_3"]); // Zero duplicate billing!

      // 5. Sidecar Stage-6 helpers
      const sidecar = new MeowGateSidecar();
      const principal = createPrincipal({ tenant_id: "t_sc", user_id: "u_sc" });
      const pref = MeowGateSidecar.buildLockedPromptPrefix({
        instructions: "Always emit enum code.",
      });
      expect(pref.prefix_sha256.length).toBeGreaterThan(0);
      const pfSc = sidecar.preflightBatchBudget({
        modelId: "fast-mini",
        itemCount: 10,
        principal,
      });
      expect(pfSc.decision).toBe("approved");
      expect(sidecar.expandBudgetCap("batch", Rational.of(25, 1)).equals(Rational.of(25, 1))).toBe(
        true,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
