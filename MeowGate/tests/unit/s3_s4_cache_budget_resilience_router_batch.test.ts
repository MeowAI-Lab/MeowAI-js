/**
 * Unit tests for S3/S4: 3-Tier Cache, Rational Budget, Cross-Provider Gateway, 7-Stage Router & Batch Engine.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  type BatchItemRequest,
  BatchVsCachedCostAdvisor,
  BudgetExceededError,
  DualTrackBatchEngine,
  ExactContentHashCache,
  FiveWindowFractionBudget,
  Fts5StrongSignalIndex,
  IngestCommitCoordinator,
  ModelSlot,
  ModelSlotRegistry,
  PolicyDeniedError,
  PromptCachePolicyManager,
  ProviderName,
  RequestCoalescer,
  ResilientSystem1Gateway,
  RestrictedSemanticCache,
  RouteTarget,
  ScriptedGateway,
  ServiceTier,
  SevenStagePreRouter,
  StopReason,
  TerminalBusinessError,
  ToonMicroBatchCodec,
  TransientInfraError,
  UnpricedModelError,
  WorkflowJournal,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
  normalizedUsageFromProvider,
  runParallelSectioning,
  runSelfConsistencyVote,
  runSingleShotRagLookup,
  runTwoPhaseSkeptic,
  runVerifierCascade,
} from "../../src/index.js";

describe("S3/S4 Cache, Budget, Resilience, Router & Batch Engine", () => {
  it("validates 3-tier cache, coalescing, Rational budget, slots & cross-provider fallback", async () => {
    // 1. L1 deep-copy isolation & L2 _cache_off + 15-RPM sharding + cliff alert
    const l1 = new ExactContentHashCache();
    const k = ExactContentHashCache.buildKey({
      tenantId: "t1",
      modelId: "m1",
      promptVersion: "v1",
      schemaHash: "s1",
      normalizedInput: "hi",
    });
    l1.set(k, { x: [1] });
    const got = l1.get<{ x: number[] }>(k)!;
    got.x.push(999);
    expect(l1.get(k)).toEqual({ x: [1] }); // Deep-copy prevents global cache corruption!

    const l2 = new PromptCachePolicyManager();
    expect(
      PromptCachePolicyManager.shouldEnableExplicitCacheWrite({
        expectedReuseCount: 1,
        prefixTokens: 2048,
      }),
    ).toBe(false);
    expect(
      PromptCachePolicyManager.shouldEnableExplicitCacheWrite({
        expectedReuseCount: 5,
        prefixTokens: 2048,
      }),
    ).toBe(true);
    expect(
      PromptCachePolicyManager.shouldInlineFullRubric({
        ruleCount: 30,
        estimatedRpm: 20.0,
        totalRubricTokens: 5000,
      }),
    ).toBe(true);
    const sharded = PromptCachePolicyManager.computeShardedCacheKey({
      baseKey: "tenant_default",
      estimatedRpm: 45.0,
      routingHint: "item42",
    });
    expect(sharded).toContain(":b");
    l2.auditTurn({
      systemPrefix: "static",
      usage: createNormalizedUsage({ input_uncached_tokens: 100, cache_read_tokens: 900 }),
    });
    const cliff = l2.auditTurn({
      systemPrefix: "static",
      usage: createNormalizedUsage({ input_uncached_tokens: 900, cache_read_tokens: 100 }),
    });
    expect(cliff).not.toBeNull();
    expect(cliff?.["kind"]).toBe("cache_hit_cliff");

    // 2. L3 Restricted Semantic Cache: OFF by default; guards entity IDs, negation, volatile price & tenant!
    const l3Off = new RestrictedSemanticCache();
    expect(
      l3Off.lookup({ tenantId: "t1", aclRoles: ["user"], dataVersion: "v1", query: "质保几年" })[1],
    ).toBe("disabled");
    const l3 = new RestrictedSemanticCache({ enabled: true, similarityThreshold: 0.8 });
    expect(
      l3.put({
        tenantId: "t1",
        aclRoles: ["user"],
        dataVersion: "v1",
        query: "节能硬件质保几年",
        response: "5年",
      }),
    ).toBe(true);
    expect(
      l3.put({
        tenantId: "t1",
        aclRoles: ["user"],
        dataVersion: "v1",
        query: "键盘现在的价格是多少",
        response: "99",
      }),
    ).toBe(false);
    expect(
      l3.lookup({
        tenantId: "t1",
        aclRoles: ["user"],
        dataVersion: "v1",
        query: "节能硬件质保几年",
      })[0],
    ).toBe("5年");
    expect(
      l3.lookup({
        tenantId: "t_other",
        aclRoles: ["user"],
        dataVersion: "v1",
        query: "节能硬件质保几年",
      })[0],
    ).toBeNull();
    expect(
      l3.lookup({
        tenantId: "t1",
        aclRoles: ["user"],
        dataVersion: "v1",
        query: "传感器质保几年",
      })[0],
    ).toBeNull();
    expect(
      l3
        .lookup({
          tenantId: "t1",
          aclRoles: ["user"],
          dataVersion: "v1",
          query: "不能享受硬件模块质保吗",
        })[1]
        .startsWith("bypassed:negation"),
    ).toBe(true);

    // 3. Request coalescing deduplicates concurrent identical calls
    const coal = new RequestCoalescer();
    let calls = 0;
    const slow = async (): Promise<{ v: number }> => {
      calls += 1;
      await new Promise((r) => setTimeout(r, 20));
      return { v: calls };
    };
    const [rA, rB] = await Promise.all([coal.run("k1", slow), coal.run("k1", slow)]);
    expect(calls).toBe(1);
    expect(rA).toEqual(rB);
    expect(coal.coalesced_count).toBe(1);

    // 4. 5-slot isolation + Rational budget (Unpriced Fail-Closed, no reasoning double-count, Fail-Closed hold on timeout)
    const slots = new ModelSlotRegistry();
    expect(() => slots.register(ModelSlot.EMBEDDING, ProviderName.LOCAL, "deepseek-r1-7b")).toThrow(
      PolicyDeniedError,
    );
    slots.register(ModelSlot.EMBEDDING, ProviderName.LOCAL, "bge-m3");

    const bud = new FiveWindowFractionBudget({ runCapUsd: Rational.of(1, 10) });
    expect(() =>
      bud.reserve({ modelId: "mystery-model", inputTokens: 100, maxOutputTokens: 100 }),
    ).toThrow(UnpricedModelError);
    const rid = bud.reserve({ modelId: "balanced-sonnet", inputTokens: 2000, maxOutputTokens: 1000 });
    const u = normalizedUsageFromProvider({
      inputTokens: 2000,
      outputTokens: 500,
      cacheReadTokens: 1000,
      reasoningTokens: 300,
      reasoningIncludedInOutput: true,
    });
    const actual = bud.settle(rid, { usage: u, completed: true });
    // 1000*$3/M + 1000*$0.3/M + 500*$15/M = $0.0108 = Rational(108, 10000)
    expect(actual.equals(Rational.of(108, 10000))).toBe(true);
    expect(bud.reserved_usd.equals(Rational.ZERO)).toBe(true);

    const beforeUncertain = bud.settledRunUsdFor("__default_run__");
    const rid2 = bud.reserve({
      modelId: "balanced-sonnet",
      inputTokens: 1000,
      maxOutputTokens: 1000,
    });
    const worstCharged = bud.settle(rid2, { usage: createNormalizedUsage(), completed: false });
    expect(bud.isRunBlocked("__default_run__")).toBe(true);
    expect(bud.isGlobalBlocked()).toBe(false);
    expect(bud.settledRunUsdFor("__default_run__").equals(beforeUncertain.add(worstCharged))).toBe(
      true,
    );
    expect(bud.reserved_usd.equals(Rational.ZERO)).toBe(true);
    expect(() =>
      bud.reserve({ modelId: "fast-mini", inputTokens: 10, maxOutputTokens: 10 }),
    ).toThrow(BudgetExceededError);
    // Other independent runs/tenants MUST NOT be bricked by one run's timeout!
    const ridOther = bud.reserve({
      modelId: "fast-mini",
      inputTokens: 10,
      maxOutputTokens: 10,
      tenantId: "tenant_other",
      runId: "run_other_ok",
    });
    expect(ridOther.startsWith("res_")).toBe(true);
    bud.settle(ridOther, {
      usage: createNormalizedUsage({ input_uncached_tokens: 10, output_tokens: 10 }),
      completed: true,
    });

    // 5. Cross-provider 529 fallback strips private cache_control & Refusal fallback tracks iterations!
    const scripted = new ScriptedGateway([
      new TransientInfraError("overloaded", { statusCode: 529 }),
      new TransientInfraError("overloaded", { statusCode: 529 }),
      createRawModelResponse({
        response_id: "fb_ok",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"ok": true}',
        usage: createNormalizedUsage({ input_uncached_tokens: 50, output_tokens: 10 }),
      }),
    ]);
    const gw = new ResilientSystem1Gateway({
      transport: scripted,
      fallbackChain: [{ provider: ProviderName.OPENAI, model: "fast-mini" }],
    });
    const out = await gw.invoke({
      provider: ProviderName.ANTHROPIC,
      model: "balanced-sonnet",
      systemPrompt: "sys",
      userPrompt: "usr",
      providerOptions: { cache_control: { type: "ephemeral" }, prompt_cache_key: "k1" },
    });
    expect(out.provider).toBe(ProviderName.OPENAI);
    const lastOpts = scripted.recorded_calls[scripted.recorded_calls.length - 1]!.provider_options;
    expect("cache_control" in lastOpts).toBe(false);
    expect(lastOpts["sdk_max_retries"]).toBe(0);

    // Bidirectional refusal fallback
    const scriptedRef = new ScriptedGateway([
      createRawModelResponse({
        response_id: "rf1",
        provider: ProviderName.ANTHROPIC,
        model: "balanced-sonnet",
        stop_reason: StopReason.REFUSAL,
      }),
      createRawModelResponse({
        response_id: "rf2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "safe answer",
      }),
    ]);
    const gwRef = new ResilientSystem1Gateway({
      transport: scriptedRef,
      refusalFallback: { provider: ProviderName.OPENAI, model: "fast-mini" },
    });
    const outRf = await gwRef.invoke({
      provider: ProviderName.ANTHROPIC,
      model: "balanced-sonnet",
      systemPrompt: "s",
      userPrompt: "u",
    });
    expect(outRf.text).toBe("safe answer");
    expect(outRf.iterations).toBe(2);
  });

  it("validates 7-stage router, micro-pipelines & dual-track batch engine", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-s34-"));
    try {
      const fts = new Fts5StrongSignalIndex();
      fts.addFaq({
        docId: "f1",
        tenantId: "t1",
        category: "faq",
        question: "PROTO-2 配额上限 100",
        answer: "上限为100",
      });
      const router = new SevenStagePreRouter({
        rules: [
          {
            rule_id: "R_ERR",
            pattern: /ERR_504/,
            category: "debug",
            target: RouteTarget.MEOWHARNESS,
          },
        ],
        ftsIndex: fts,
      });
      const p = createPrincipal({ tenant_id: "t1", user_id: "u1" });
      const d0 = await router.route({ text: "遇到 ERR_504", principal: p });
      expect(d0.target).toBe(RouteTarget.MEOWHARNESS);
      expect(d0.stage_resolved.startsWith("L0_")).toBe(true);

      const d1 = await router.route({ text: "PROTO-2 配额上限 100", principal: p });
      expect(d1.target).toBe(RouteTarget.DIRECT_ANSWER);
      expect(d1.stage_resolved).toBe("L1_fts5_strong_signal");
      fts.close();

      // Micro-pipelines: cascade, parallel sectioning, voting T>0 redline, skeptic, 0-LLM CRAG RAG refusal
      const [cascRes, tier, escalated] = await runVerifierCascade({
        fastFn: async () => ({ val: 253 }),
        strongFn: async () => ({ val: 254 }),
        deterministicVerifier: (d) => [d["val"] === 254, "must be 254"],
      });
      expect(cascRes["val"]).toBe(254);
      expect(tier).toBe("strong_escalated");
      expect(escalated).toBe(true);

      const par = await runParallelSectioning([
        { branch_id: "req_a", fn: async () => "yes", required: true },
        {
          branch_id: "opt_b",
          fn: async () => {
            throw new Error("timeout");
          },
          required: false,
        },
      ]);
      expect(par["req_a"]?.["status"]).toBe("OK");
      expect(par["opt_b"]?.["status"]).toBe("DEGRADED");

      await expect(
        runSelfConsistencyVote({ sampleFn: async () => "yes", n: 3, temperature: 0.0 }),
      ).rejects.toThrow(TerminalBusinessError);
      const vote = await runSelfConsistencyVote({
        sampleFn: async () => "yes",
        n: 3,
        temperature: 0.7,
      });
      expect(vote["winner"]).toBe("yes");
      expect(vote["unanimous"]).toBe(true);

      const skOut = await runTwoPhaseSkeptic({
        items: [
          { id: "1", risk: "LOW" },
          { id: "2", risk: "HIGH" },
        ],
        verifyFn: async (x) => x,
        skepticFn: async (x) => ({ ...x, skeptic_checked: "true" }),
        suspiciousPredicate: (d) => d["risk"] === "HIGH",
      });
      expect("skeptic_checked" in skOut[0]!).toBe(false);
      expect(skOut[1]?.["skeptic_checked"]).toBe("true");

      const ragRes = await runSingleShotRagLookup({
        query: "test",
        principal: p,
        retrieverFn: async () => [{ chunk_id: "c1", score: 0.2, text: "irrelevant" }],
        generatorFn: async () => {
          throw new Error("Generator must NOT be called when CRAG preflight rejects!");
        },
      });
      expect(ragRes["answered"]).toBe(false);
      expect(ragRes["llm_calls"]).toBe(0);

      // Batch engine: WorkflowJournal exclusive lock conflict, resume 0 LLM calls, TOON binary-split, IngestCommitCoordinator, Cost Advisor
      const j = new WorkflowJournal(path.join(tmpDir, "j"), "lock_test");
      j.acquireExclusiveLock();
      const j2 = new WorkflowJournal(path.join(tmpDir, "j"), "lock_test");
      expect(() => j2.acquireExclusiveLock()).toThrow(TerminalBusinessError);
      j.releaseExclusiveLock();

      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "batches"),
        maxConcurrency: 4,
      });
      const items = [
        createBatchItemRequest({ item_id: "i1", payload: { v: "ok1" }, priority: 2 }),
        createBatchItemRequest({ item_id: "i2", payload: { v: "poison" }, priority: 0 }),
        createBatchItemRequest({ item_id: "i3", payload: { v: "ok3" }, priority: 1 }),
      ];
      const callsMade: string[] = [];
      const worker = async (it: BatchItemRequest): Promise<Record<string, unknown>> => {
        callsMade.push(it.item_id);
        if (it.payload["v"] === "poison") {
          throw new TerminalBusinessError("bad row", { errorCode: "BAD_ROW" });
        }
        return { id: it.item_id };
      };

      const r1 = await eng.runOnlineBatch({ runId: "r_batch", items, workerFn: worker });
      expect(r1.results.map((r) => r.item_id)).toEqual(["i1", "i2", "i3"]);
      expect(r1.succeeded).toBe(2);
      expect(r1.dlq_items).toHaveLength(1);
      callsMade.length = 0;
      const r2 = await eng.runOnlineBatch({ runId: "r_batch", items, workerFn: worker });
      expect(r2.resumed_from_journal).toBe(2);
      expect(callsMade).toEqual(["i2"]);

      // TOON micro-batch binary-split isolates poison item i2 while preserving i1 & i3!
      const toonTxt = ToonMicroBatchCodec.encode(items, { fields: ["v"] });
      expect(toonTxt.startsWith("items[3]{item_id,v}:")).toBe(true);

      const splitOut = await eng.runToonMicroBatchWithBinarySplit({
        items,
        fields: ["v"],
        batchCallFn: async (_toon, sub) => {
          if (sub.some((x) => x.item_id === "i2")) {
            throw new Error("poison batch");
          }
          return sub.map((x) => ({ item_id: x.item_id, clean: "yes" }));
        },
      });
      expect(splitOut.map((x) => x.ok)).toEqual([true, false, true]);

      // Ordered commit coordinator
      const coord = new IngestCommitCoordinator();
      const committed: string[] = [];
      await coord.runOrderedCommits({
        items,
        prepareFn: async (it) => ({ id: it.item_id }),
        commitFn: async (iid) => {
          committed.push(iid);
        },
      });
      expect(committed).toEqual(["i1", "i2", "i3"]);

      // Batch vs Cached Online cost advisor catches large-shared-prefix cache advantage!
      const recCached = BatchVsCachedCostAdvisor.recommend({
        itemCount: 500,
        sharedPrefixTokens: 10_000,
        perItemDynamicTokens: 100,
        perItemOutputTokens: 50,
        inputPer1mUsd: Rational.of(3, 1),
        cacheReadPer1mUsd: Rational.of(3, 10),
        outputPer1mUsd: Rational.of(15, 1),
      });
      expect(recCached.recommended_track).toBe("online_cached_micro_batch");

      const recBatch = BatchVsCachedCostAdvisor.recommend({
        itemCount: 500,
        sharedPrefixTokens: 200,
        perItemDynamicTokens: 2000,
        perItemOutputTokens: 500,
        inputPer1mUsd: Rational.of(3, 1),
        cacheReadPer1mUsd: Rational.of(3, 10),
        outputPer1mUsd: Rational.of(15, 1),
      });
      expect(recBatch.recommended_track).toBe("offline_batch_50pct");
      expect(ServiceTier.BATCH).toBe("batch");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
