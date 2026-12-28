import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  AnthropicBatchHttpAdapter,
  type BatchItemRequest,
  BatchVsCachedCostAdvisor,
  BudgetExceededError,
  DualBucketRateLimiter,
  DualTrackBatchEngine,
  FiveWindowFractionBudget,
  IngestCommitCoordinator,
  MeowGateSidecar,
  ModelRefusalError,
  OpenAIBatchHttpAdapter,
  ProviderName,
  RequestCoalescer,
  ResilientSystem1Gateway,
  ScriptedBatchProvider,
  ScriptedGateway,
  ServiceTier,
  SyncAsyncOffloadRouter,
  ToonMicroBatchCodec,
  TransientInfraError,
  WorkflowJournal,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
} from "../../src/index.js";

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-stage5-"));
}

describe("Stage 5: High-Throughput Batch Engine, DLQ, Flex Fallback, Chunked TOON, Sync/Async Offload & Cost Advisor", () => {
  it("versions semantic keys by prompt/model, persists dead_letter.jsonl, skips on resume & replays DLQ", async () => {
    const tmpDir = makeTempDir();
    try {
      const kV1 = WorkflowJournal.semanticKey({
        kind: "online_batch",
        itemId: "rec-1",
        payload: { text: "hello" },
        schemaVersion: "v1",
        promptVersion: "p1",
        model: "fast-mini",
      });
      const kV2 = WorkflowJournal.semanticKey({
        kind: "online_batch",
        itemId: "rec-1",
        payload: { text: "hello" },
        schemaVersion: "v1",
        promptVersion: "p2",
        model: "fast-mini",
      });
      const kM2 = WorkflowJournal.semanticKey({
        kind: "online_batch",
        itemId: "rec-1",
        payload: { text: "hello" },
        schemaVersion: "v1",
        promptVersion: "p1",
        model: "balanced-sonnet",
      });
      expect(new Set([kV1, kV2, kM2]).size).toBe(3);

      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "batches"),
        maxConcurrency: 2,
      });
      const items: BatchItemRequest[] = [
        createBatchItemRequest({ item_id: "i1", payload: { v: "ok" }, priority: 2 }),
        createBatchItemRequest({ item_id: "i2", payload: { v: "bad_refusal" }, priority: 0 }),
        createBatchItemRequest({ item_id: "i3", payload: { v: "flaky_once" }, priority: 1 }),
      ];
      const execOrder: string[] = [];
      let flakyCalls = 0;
      let refusalFixed = false;

      const worker = async (it: BatchItemRequest): Promise<Record<string, unknown>> => {
        execOrder.push(it.item_id);
        if (it.payload["v"] === "bad_refusal" && !refusalFixed) {
          throw new ModelRefusalError("safety refusal", { refusalReason: "policy" });
        }
        if (it.payload["v"] === "flaky_once") {
          flakyCalls += 1;
          if (flakyCalls === 1) {
            throw new TransientInfraError("rate limit 429", {
              statusCode: 429,
              retryAfterSeconds: 0.001,
            });
          }
        }
        return { processed: it.item_id };
      };

      const rep1 = await eng.runOnlineBatch({
        runId: "stage5_dlq",
        items,
        workerFn: worker,
        promptVersion: "p1",
        model: "fast-mini",
        maxItemRetries: 1,
        baseRetryBackoffSeconds: 0.001,
      });
      expect(rep1.results.map((r) => r.item_id)).toEqual(["i1", "i2", "i3"]);
      expect(rep1.succeeded).toBe(2);
      expect(rep1.failed).toBe(1);
      expect(rep1.dlq_path && fs.existsSync(rep1.dlq_path)).toBe(true);
      expect(execOrder.filter((id) => id === "i2")).toHaveLength(1); // Refusal NEVER retried
      expect(execOrder.filter((id) => id === "i3")).toHaveLength(2); // Transient retried once

      execOrder.length = 0;
      const rep2 = await eng.runOnlineBatch({
        runId: "stage5_dlq",
        items,
        workerFn: worker,
        promptVersion: "p1",
        model: "fast-mini",
        skipDlqOnResume: true,
      });
      expect(execOrder).toEqual([]);
      expect(rep2.resumed_from_journal).toBe(2);
      expect(rep2.skipped_dlq_from_journal).toBe(1);

      refusalFixed = true;
      const replayRep = await eng.replayDlq({ runId: "stage5_dlq", workerFn: worker });
      expect(replayRep.total_items).toBe(1);
      expect(replayRep.succeeded).toBe(1);
      expect(replayRep.failed).toBe(0);
      expect(replayRep.dlq_path).toBeNull();

      execOrder.length = 0;
      const rep3 = await eng.runOnlineBatch({
        runId: "stage5_dlq",
        items,
        workerFn: worker,
        promptVersion: "p1",
        model: "fast-mini",
      });
      expect(rep3.resumed_from_journal).toBe(3);
      expect(execOrder).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports Flex->Standard fallback, sharded cache hints, coalescing, and smooth rate-limit pacing", async () => {
    const budget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(1, 1),
      batchCapUsd: Rational.of(1, 100),
    });
    const transport = new ScriptedGateway([
      new TransientInfraError("flex peak 529", { statusCode: 529 }),
      new TransientInfraError("flex peak 529", { statusCode: 529 }),
      createRawModelResponse({
        response_id: "std_ok",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: '{"ok": true}',
        usage: createNormalizedUsage({ input_uncached_tokens: 1_000, output_tokens: 500 }),
      }),
    ]);
    const gw = new ResilientSystem1Gateway({
      transport,
      budget,
      flexFallbackToStandard: true,
      autoInjectCacheHints: true,
      coalescer: new RequestCoalescer(),
      maxRetries: 2,
    });

    const resp = await gw.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "A".repeat(4000),
      userPrompt: "classify this",
      serviceTier: ServiceTier.FLEX,
      runId: "r_flex",
      batchId: "batch_A",
      expectedCacheReuse: 5,
      estimatedRpm: 45.0,
    });
    expect(resp.metadata["tier_fallback"]).toBe("flex->standard");
    expect(resp.metadata["effective_service_tier"]).toBe("standard");
    expect(transport.recorded_calls[0]!.service_tier).toBe(ServiceTier.FLEX);
    expect(transport.recorded_calls[transport.recorded_calls.length - 1]!.service_tier).toBe(
      ServiceTier.STANDARD,
    );
    expect(
      String(
        transport.recorded_calls[transport.recorded_calls.length - 1]!.provider_options[
          "prompt_cache_key"
        ] ?? "",
      ),
    ).toContain(":b");
    // Standard pricing: 1000 * $0.25/1M + 500 * $1.00/1M = $0.00075 (NOT 50% Flex)
    expect(budget.settledRunUsdFor("r_flex").equals(Rational.of(75, 100_000))).toBe(true);

    // Burst coalescing deduplicates identical concurrent calls
    let slowCalls = 0;
    const slowTransport = {
      invoke: async (params: { provider: ProviderName; model: string }) => {
        slowCalls += 1;
        await new Promise((r) => setTimeout(r, 20));
        return createRawModelResponse({
          response_id: `c-${slowCalls}`,
          provider: params.provider,
          model: params.model,
          text: "coalesced",
          usage: createNormalizedUsage({ input_uncached_tokens: 10, output_tokens: 5 }),
        });
      },
    };
    const gwCoal = new ResilientSystem1Gateway({
      transport: slowTransport,
      coalescer: new RequestCoalescer(),
    });
    const [r1, r2] = await Promise.all([
      gwCoal.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "same",
      }),
      gwCoal.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "same",
      }),
    ]);
    expect(slowCalls).toBe(1);
    expect(r1.text).toBe("coalesced");
    expect(r2.text).toBe("coalesced");

    // DualBucketRateLimiter smooth wait pacing + fail-fast above bucket capacity
    let nowT = 100.0;
    const stepClock = {
      nowUtc: () => new Date(),
      monotonicSeconds: () => {
        nowT += 2.0;
        return nowT;
      },
    };
    const limiter = new DualBucketRateLimiter({
      rpmLimit: 60,
      tpmLimit: 1000,
      maxConcurrency: 2,
      clock: stepClock,
    });
    const tok1 = await limiter.acquire({ estimatedTokens: 900 });
    limiter.releaseAndReconcile({ reservedTokens: tok1, actualTokens: 900 });
    const tok2 = await limiter.acquire({ estimatedTokens: 200, waitTimeoutSeconds: 1.0 });
    expect(tok2).toBe(200);
    limiter.releaseAndReconcile({ reservedTokens: tok2, actualTokens: 200 });
    await expect(
      limiter.acquire({ estimatedTokens: 5000, waitTimeoutSeconds: 1.0 }),
    ).rejects.toThrow(TransientInfraError);
  });

  it("encodes/decodes lossless TOON and runs chunked micro-batch with transient retry + poison binary split", async () => {
    const tmpDir = makeTempDir();
    try {
      const tricky = [
        createBatchItemRequest({ item_id: "t1", payload: { text: 'Hello, "world"\nline2' } }),
        createBatchItemRequest({ item_id: "t2", payload: { text: "plain text" } }),
      ];
      const encoded = ToonMicroBatchCodec.encode(tricky, { fields: ["text"] });
      expect(ToonMicroBatchCodec.decodeRows(encoded)).toEqual([
        { item_id: "t1", text: 'Hello, "world"\nline2' },
        { item_id: "t2", text: "plain text" },
      ]);

      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "micro"),
        maxConcurrency: 2,
      });
      const items = Array.from({ length: 6 }, (_, i) =>
        createBatchItemRequest({ item_id: `m${i}`, payload: { text: `msg_${i}` } }),
      );
      const callsSeen: string[][] = [];
      let transientFired = false;

      const rep = await eng.runChunkedMicroBatch({
        runId: "micro_run_1",
        items,
        fields: ["text"],
        chunkSize: 3,
        maxTransientRetries: 1,
        batchCallFn: async (_toon, sub) => {
          const ids = sub.map((x) => x.item_id);
          callsSeen.push(ids);
          if (ids.join(",") === "m0,m1,m2" && !transientFired) {
            transientFired = true;
            throw new TransientInfraError("temp 429", { statusCode: 429 });
          }
          if (ids.includes("m4")) {
            return sub
              .filter((x) => x.item_id !== "m4")
              .map((x) => ({ item_id: x.item_id, label: "ok" }));
          }
          return sub.map((x) => ({ item_id: x.item_id, label: "ok" }));
        },
      });
      expect(rep.succeeded).toBe(5);
      expect(rep.failed).toBe(1);
      expect(rep.results.map((r) => r.item_id)).toEqual(["m0", "m1", "m2", "m3", "m4", "m5"]);
      expect(rep.dlq_items[0]!.item_id).toBe("m4");
      expect(rep.dlq_path && fs.existsSync(rep.dlq_path)).toBe(true);
      expect(callsSeen.filter((ids) => ids.join(",") === "m0,m1,m2")).toHaveLength(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("runs SyncAsyncOffloadRouter, auto-chunks offline batch with budget guard & strips fenced HTTP JSON", async () => {
    const tmpDir = makeTempDir();
    try {
      const spoolRouter = new SyncAsyncOffloadRouter(path.join(tmpDir, "spools"));
      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "offload_j"),
        offlineProviders: new Map([
          [ProviderName.OPENAI, new ScriptedBatchProvider(ProviderName.OPENAI)],
        ]),
      });

      const out = await spoolRouter.executeWithOffload({
        primaryFn: async () => ({ answer: "Order shipped yesterday." }),
        sideTasksFromResult: (res) => [
          { lane: "qa_audit", item_id: "qa-1", payload: { reply: res.answer } },
          { lane: "sentiment", item_id: "sent-1", payload: { reply: res.answer } },
        ],
      });
      expect(out.primary_result).toEqual({ answer: "Order shipped yesterday." });
      expect(out.offloaded).toHaveLength(2);
      expect(out.offloaded.every((r) => r.queued)).toBe(true);
      expect(spoolRouter.pendingItems("qa_audit")).toHaveLength(1);

      const flushed = await spoolRouter.flushLaneToOfflineBatch({
        lane: "qa_audit",
        batchEngine: eng,
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "Audit reply quality.",
        tenantId: "tenant-1",
      });
      expect(flushed).not.toBeNull();
      expect(flushed!.total_items).toBe(1);
      expect(flushed!.estimated_discount_pct).toBe(50);

      const secondFlush = await spoolRouter.flushLaneToOfflineBatch({
        lane: "qa_audit",
        batchEngine: eng,
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "Audit reply quality.",
        tenantId: "tenant-1",
      });
      expect(secondFlush).toBeNull();

      // Chunked offline batch + budget fail-closed guard
      const many = Array.from({ length: 5 }, (_, i) =>
        createBatchItemRequest({ item_id: `b${i}`, payload: { x: "v".repeat(20) } }),
      );
      const shards = await eng.submitOfflineBatchChunked({
        provider: ProviderName.OPENAI,
        batchId: "big_job",
        model: "fast-mini",
        items: many,
        systemPrompt: "sys",
        maxItemsPerChunk: 2,
        tenantId: "tenant-1",
      });
      expect(shards.map((s) => s.batch_id)).toEqual(["big_job_p001", "big_job_p002", "big_job_p003"]);

      const tinyBudget = new FiveWindowFractionBudget({ batchCapUsd: Rational.of(1, 100_000) });
      await expect(
        eng.submitOfflineBatch({
          provider: ProviderName.OPENAI,
          batchId: "too_expensive",
          model: "frontier-strong",
          items: many,
          systemPrompt: "sys",
          budget: tinyBudget,
          tenantId: "tenant-1",
        }),
      ).rejects.toThrow(BudgetExceededError);

      // HTTP batch adapters strip markdown fences & <think> blocks
      const oai = new OpenAIBatchHttpAdapter({
        apiKey: "sk-x",
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith("/batches/b_fence")) {
            return new Response(
              JSON.stringify({ id: "b_fence", status: "completed", output_file_id: "f_out" }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          if (url.endsWith("/files/f_out/content")) {
            const fenced = '<think>reasoning</think>\n```json\n{"verdict": "pass"}\n```';
            return new Response(
              `${JSON.stringify({ custom_id: "c1", response: { body: { choices: [{ message: { content: fenced } }] } } })}\n`,
              { status: 200 },
            );
          }
          return new Response("not found", { status: 404 });
        },
      });
      const oaiRes = await oai.getBatchResults("b_fence");
      expect(oaiRes[0]!.ok).toBe(true);
      expect(oaiRes[0]!.data).toEqual({ verdict: "pass" });

      const anth = new AnthropicBatchHttpAdapter({
        apiKey: "ak-x",
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.endsWith("/messages/batches/ab_fence/results")) {
            const fenced = '```json\n{"score": 9}\n```';
            const row = {
              custom_id: "a1",
              result: {
                type: "succeeded",
                message: { content: [{ type: "text", text: fenced }] },
              },
            };
            return new Response(`${JSON.stringify(row)}\n`, { status: 200 });
          }
          return new Response("not found", { status: 404 });
        },
      });
      const anthRes = await anth.getBatchResults("ab_fence");
      expect(anthRes[0]!.ok).toBe(true);
      expect(anthRes[0]!.data).toEqual({ score: 9 });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports model-aware Cost Advisor, streaming ordered commits & Sidecar Stage-5 SDK", async () => {
    const tmpDir = makeTempDir();
    try {
      const smallRec = BatchVsCachedCostAdvisor.recommendForModel({
        modelId: "balanced-sonnet",
        itemCount: 50,
        sharedPrefixTokens: 8_000,
        perItemDynamicTokens: 100,
        perItemOutputTokens: 50,
        allowFlex: true,
        slaHours: 2.0,
      });
      expect(smallRec.scale_tier_hint).toBe("small_office_tabular_hint");
      expect(smallRec.recommended_track).toBe("flex_50pct");
      expect(smallRec.flex_usd && smallRec.flex_usd.lt(smallRec.online_cached_usd)).toBe(true);

      // Streaming IngestCommitCoordinator preserves strict launch order
      const coord = new IngestCommitCoordinator();
      const delays: Record<string, number> = { i0: 30, i1: 10, i2: 0 };
      const prepDone: string[] = [];
      const commitDone: string[] = [];
      await coord.runOrderedCommits({
        items: ["i0", "i1", "i2"].map((id) => createBatchItemRequest({ item_id: id, payload: {} })),
        prepareFn: async (it) => {
          await new Promise((r) => setTimeout(r, delays[it.item_id]!));
          prepDone.push(it.item_id);
          return { ok: it.item_id };
        },
        commitFn: async (iid) => {
          commitDone.push(iid);
        },
        maxConcurrency: 3,
      });
      expect(prepDone[0]).toBe("i2");
      expect(commitDone).toEqual(["i0", "i1", "i2"]);

      // Sidecar Stage-5 SDK
      const sidecar = new MeowGateSidecar({
        batchEngine: new DualTrackBatchEngine({
          journalRoot: path.join(tmpDir, "sc_batch"),
          offlineProviders: new Map([
            [ProviderName.OPENAI, new ScriptedBatchProvider(ProviderName.OPENAI)],
          ]),
        }),
      });
      sidecar.offload_router = new SyncAsyncOffloadRouter(path.join(tmpDir, "sc_spool"));
      const principal = createPrincipal({ tenant_id: "t_sc", user_id: "u_sc" });
      const adv = MeowGateSidecar.adviseBatchVsCached({
        itemCount: 1000,
        sharedPrefixTokens: 10_000,
        perItemDynamicTokens: 100,
        perItemOutputTokens: 50,
        modelId: "balanced-sonnet",
      });
      expect(adv.recommended_track).toBe("online_cached_micro_batch");

      const offRes = await sidecar.executeWithAsyncOffload({
        primaryFn: async () => "ok",
        sideTasks: [{ lane: "audit", item_id: "x1", payload: { msg: "hi" } }],
      });
      expect(offRes.primary_result).toBe("ok");
      expect(offRes.offloaded[0]!.queued).toBe(true);

      const job = await sidecar.flushOffloadLane({
        lane: "audit",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "audit",
        principal,
      });
      expect(job).not.toBeNull();
      expect(job!.total_items).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
