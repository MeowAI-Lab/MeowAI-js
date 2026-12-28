import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { Rational, SsrfBlockedError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  PolicyDeniedError,
  TransientInfraError,
} from "../../src/domain/errors.js";
import {
  type BatchJobRecord,
  BatchJobStatus,
  ProviderName,
  ServiceTier,
  StopReason,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
} from "../../src/domain/models.js";
import type {
  ModelGatewayProtocol,
  ProviderBatchProtocol,
} from "../../src/domain/protocols.js";
import { DualTrackBatchEngine } from "../../src/engines/batch/batch-engine.js";
import { SyncAsyncOffloadRouter } from "../../src/engines/batch/offload.js";
import {
  FiveWindowFractionBudget,
  ResilientSystem1Gateway,
} from "../../src/engines/gateway/budget-and-resilience.js";
import { RequestCoalescer } from "../../src/engines/gateway/caching.js";
import { RemoteMeowWikiProbeAdapter } from "../../src/engines/routing/wiki-probe-adapter.js";
import {
  ByopSafeguardAdapter,
  HttpEncoderClassifierAdapter,
  OpenAIDecisionsAdapter,
  SafeguardPolicyBundle,
  TypeSafeJevAdapter,
} from "../../src/engines/system1/tiers.js";
import { createApp } from "../../src/surfaces/app.js";
import {
  issueGateBearerToken,
  resolveGateHmacSecret,
} from "../../src/surfaces/rest-and-a2a.js";
import { buildDefaultSidecar } from "../../src/surfaces/sidecar-sdk.js";

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Wave 1 + Wave 2 + Wave 3 P0 Regressions", () => {
  it("P0 #7 & #8: RemoteMeowWikiProbeAdapter signs HS256 JWT (aud=https://meowwiki.local/api) and parses MeowWiki hit_slug/digest_snippet/lexical_coverage", async () => {
    const secret = "meowwiki-test-jwt-secret-0123456789abcdef";
    let authHeader = "";
    const adapter = new RemoteMeowWikiProbeAdapter({
      wikiBaseUrl: "http://wiki.internal:8020",
      hmacSecret: secret,
      fetchImpl: async (_url, init) => {
        const hdrs = init?.headers as Record<string, string>;
        authHeader = hdrs["Authorization"] ?? "";
        return new Response(
          JSON.stringify({
            shortcut_eligible: true,
            top_score: 0.94,
            score_gap: 0.42,
            lexical_coverage: 0.88,
            hit_slug: "ops/runbook-sre",
            hit_title: "SRE Incident Runbook",
            digest_snippet: "Restart worker pool and verify /readyz.",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    const principal = createPrincipal({
      tenant_id: "tenant_alpha",
      user_id: "usr_42",
      roles: ["engineer", "ops"],
    });

    const dec = await adapter.evaluateRoute({
      principal,
      query: "how to restart worker pool",
    });
    expect(dec).not.toBeNull();
    expect(dec!.stage_resolved).toBe("L1_meowwiki_0llm_probe");
    expect(dec!.direct_payload?.["slug"]).toBe("ops/runbook-sre");
    expect(dec!.direct_payload?.["title"]).toBe("SRE Incident Runbook");
    expect(dec!.direct_payload?.["answer"]).toBe("Restart worker pool and verify /readyz.");
    expect(dec!.direct_payload?.["version"]).toBe(1);

    // Verify cryptographic HS256 JWT signature
    expect(authHeader.startsWith("Bearer ")).toBe(true);
    const [hB64, pB64, sB64] = authHeader.slice(7).split(".");
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(`${hB64}.${pB64}`, "utf8")
      .digest("base64url");
    expect(sB64).toBe(expectedSig);
    const payload = JSON.parse(Buffer.from(pB64!, "base64url").toString("utf8")) as Record<
      string,
      unknown
    >;
    expect(payload["aud"]).toBe("https://meowwiki.local/api");
    expect(payload["tenant_id"]).toBe("tenant_alpha");
    expect(payload["acl_roles"]).toEqual(["engineer", "ops"]);

    // Short-circuit empty and >2000 char queries without calling remote
    expect(await adapter.probe({ principal, query: "   " })).toBeNull();
    expect(await adapter.probe({ principal, query: "x".repeat(2001) })).toBeNull();
  });

  it("Wave 1: resolveGateHmacSecret ignores empty env vars, CORS + /v1/inline/complete + kill-switch shed_tools + RFC 9728 work", async () => {
    const resolved = resolveGateHmacSecret(undefined, {
      MEOWGATE_HMAC_SECRET: "",
      MEOW_HMAC_SECRET: "shared-secret-at-least-32-bytes-long-ok!",
    });
    expect(resolved).toBe("shared-secret-at-least-32-bytes-long-ok!");

    const app = createApp(buildDefaultSidecar(), {
      authHmacSecret: resolved,
      adminBearerToken: "admin-token-at-least-24-bytes!",
    });
    await app.ready();
    try {
      // CORS preflight allows traceparent & X-Audience
      const optResp = await app.inject({
        method: "OPTIONS",
        url: "/v1/route",
        headers: {
          host: "localhost",
          origin: "http://localhost:3000",
        },
      });
      expect(optResp.statusCode).toBe(204);
      expect(optResp.headers["access-control-allow-origin"]).toBe("http://localhost:3000");
      expect(String(optResp.headers["access-control-allow-headers"])).toContain("traceparent");
      expect(String(optResp.headers["access-control-allow-headers"])).toContain("X-Audience");

      // RFC 9728 resource matches aud="meowgate"
      const oauthMeta = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: { host: "localhost" },
      });
      expect(oauthMeta.statusCode).toBe(200);
      expect((oauthMeta.json() as Record<string, unknown>)["resource"]).toBe("meowgate");

      // POST /v1/inline/complete returns structured suggestion/completion + traceparent
      const token = issueGateBearerToken({
        secret: resolved,
        tenantId: "tenant_console",
        userId: "u1",
      });
      const inlineResp = await app.inject({
        method: "POST",
        url: "/v1/inline/complete",
        headers: {
          host: "localhost",
          authorization: `Bearer ${token}`,
          "x-audience": "meowgate",
        },
        payload: { text: "What is the API rate limit?", mode: "chat" },
      });
      expect(inlineResp.statusCode).toBe(200);
      expect(inlineResp.headers["traceparent"]).toBeTruthy();
      const inlineJson = inlineResp.json() as Record<string, unknown>;
      expect(typeof inlineJson["suggestion"]).toBe("string");
      expect(typeof inlineJson["completion"]).toBe("string");
      expect(inlineJson["route_decision"]).toBeTruthy();

      // Kill-switch wires shed_tools as well as shed_lanes
      const ksResp = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: {
          host: "localhost",
          authorization: "Bearer admin-token-at-least-24-bytes!",
        },
        payload: {
          level: "tool_shedding",
          reason: "shed risky tool",
          shed_tools: ["meowgate_submit_batch"],
        },
      });
      expect(ksResp.statusCode).toBe(200);
      const ksJson = ksResp.json() as Record<string, unknown>;
      expect(ksJson["shed_tools"]).toEqual(["meowgate_submit_batch"]);
    } finally {
      await app.close();
    }
  });

  it("Wave 2: k8s.yaml removes args:[info], isolates spot-worker PVC/secrets/fsGroup, and nginx.conf sets client_max_body_size 10m", () => {
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const k8sYaml = fs.readFileSync(path.join(repoRoot, "deploy/k8s.yaml"), "utf8");
    const nginxConf = fs.readFileSync(path.join(repoRoot, "deploy/nginx.conf"), "utf8");

    expect(k8sYaml).not.toContain('args: ["info"]');
    expect(k8sYaml).toContain("claimName: meowgate-batch-worker-pvc");
    expect(k8sYaml).toContain("kind: Service");
    expect(k8sYaml).toContain("MEOW_ALLOWED_HOSTS");
    // Both deployments have fsGroup: 10001 and meowgate-secrets
    expect(k8sYaml.match(/fsGroup:\s*10001/g)?.length ?? 0).toBeGreaterThanOrEqual(2);
    expect(k8sYaml.match(/name:\s*meowgate-secrets/g)?.length ?? 0).toBeGreaterThanOrEqual(2);
    expect(nginxConf).toContain("client_max_body_size 10m;");
  });

  it("P0 #6: FiveWindowFractionBudget remainingSnapshot and preflightBatch match reserve batchKey format", () => {
    const budget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(100, 1),
      batchCapUsd: Rational.of(1, 10), // $0.10 batch cap
      tenantDayCapUsd: Rational.of(100, 1),
      tenantMonthCapUsd: Rational.of(100, 1),
      globalCapUsd: Rational.of(100, 1),
    });

    const rid = budget.reserve({
      modelId: "fast-mini",
      inputTokens: 100_000,
      maxOutputTokens: 50_000,
      tier: ServiceTier.STANDARD,
      tenantId: "tenant_a",
      runId: "run_1",
      batchId: "batch_42",
    });

    const snapDuringReserve = budget.remainingSnapshot({
      tenantId: "tenant_a",
      runId: "run_1",
      batchId: "batch_42",
    });
    expect(snapDuringReserve["batch"]!.lt(Rational.of(1, 10))).toBe(true);

    // Different tenant with same batchId is completely isolated
    const otherTenantSnap = budget.remainingSnapshot({
      tenantId: "tenant_b",
      runId: "run_1",
      batchId: "batch_42",
    });
    expect(otherTenantSnap["batch"]!.equals(Rational.of(1, 10))).toBe(true);

    budget.settle(rid, {
      usage: createNormalizedUsage({ input_uncached_tokens: 100_000, output_tokens: 50_000 }),
      completed: true,
    });
    const pf = budget.preflightBatch({
      modelId: "fast-mini",
      itemCount: 1000,
      estimatedInputTokensPerItem: 1000,
      estimatedMaxOutputTokensPerItem: 500,
      tenantId: "tenant_a",
      batchId: "batch_42",
    });
    expect(pf.decision).toBe("rejected_over_cap");
    expect(pf.blocking_window).toBe("batch");
    expect(pf.remaining_batch_usd.lt(Rational.of(1, 10))).toBe(true);
  });

  it("P0 #4: RequestCoalescer never overwrites leader settled_cost_usd when followers coalesce concurrently", async () => {
    let transportCalls = 0;
    const transport: ModelGatewayProtocol = {
      async invoke(params) {
        transportCalls += 1;
        await new Promise((r) => setTimeout(r, 30));
        return createRawModelResponse({
          response_id: `resp_${transportCalls}`,
          provider: params.provider,
          model: params.model,
          text: '{"ok":true}',
          stop_reason: StopReason.COMPLETED,
          usage: createNormalizedUsage({
            input_uncached_tokens: 1000,
            output_tokens: 500,
          }),
        });
      },
    };
    const gw = new ResilientSystem1Gateway({
      transport,
      coalescer: new RequestCoalescer({ windowSeconds: 1.0 }),
    });

    const [r1, r2] = await Promise.all([
      gw.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "sys",
        userPrompt: "same-prompt",
        tenantId: "t1",
      }),
      gw.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "sys",
        userPrompt: "same-prompt",
        tenantId: "t1",
      }),
    ]);

    expect(transportCalls).toBe(1);
    const costs = [r1.metadata["settled_cost_usd"], r2.metadata["settled_cost_usd"]];
    const layers = [r1.metadata["cache_layer"], r2.metadata["cache_layer"]];
    // Exactly one leader (non-zero Rational cost, not coalesced) and one follower ("0", "coalesced")
    expect(costs.filter((c) => c === "0")).toHaveLength(1);
    expect(costs.filter((c) => typeof c === "string" && c !== "0" && c.length > 0)).toHaveLength(1);
    expect(layers.filter((l) => l === "coalesced")).toHaveLength(1);
  });

  it("P0 #5: ResilientSystem1Gateway Fail-Closed locks budget on post-dispatch 408 and network failure", async () => {
    const failingTransport: ModelGatewayProtocol = {
      async invoke() {
        throw new TypeError("fetch failed: ECONNRESET");
      },
    };
    const budget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(5, 1),
      globalCapUsd: Rational.of(100, 1),
    });
    const gw = new ResilientSystem1Gateway({
      transport: failingTransport,
      budget,
    });

    await expect(
      gw.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "sys",
        userPrompt: "hello",
        tenantId: "t_net",
        runId: "run_net_fail",
      }),
    ).rejects.toThrow("fetch failed");

    // Worst-case cost must be charged (remaining global < cap) and run must be blocked!
    expect(budget.remainingSnapshot()["global"]!.lt(Rational.of(100, 1))).toBe(true);
    expect(budget.reserved_usd.equals(Rational.ZERO)).toBe(true);
    await expect(
      gw.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "sys",
        userPrompt: "hello2",
        tenantId: "t_net",
        runId: "run_net_fail",
      }),
    ).rejects.toThrow(BudgetExceededError);

    // Upstream 408 timeout also Fail-Closed locks budget
    const timeoutTransport: ModelGatewayProtocol = {
      async invoke() {
        throw new TransientInfraError("upstream timeout", { statusCode: 408 });
      },
    };
    const budget408 = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(5, 1),
      globalCapUsd: Rational.of(100, 1),
    });
    const gw408 = new ResilientSystem1Gateway({ transport: timeoutTransport, budget: budget408 });
    await expect(
      gw408.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "sys",
        userPrompt: "hello",
        tenantId: "t_408",
        runId: "run_408",
      }),
    ).rejects.toThrow(TransientInfraError);
    expect(budget408.remainingSnapshot()["global"]!.lt(Rational.of(100, 1))).toBe(true);
  });

  it("P0 #1: runChunkedMicroBatch waits for in-flight chunks via Promise.allSettled before releasing journal lock", async () => {
    const dir = tmpDir("meowgate-p0-1-");
    const engine = new DualTrackBatchEngine({ journalRoot: dir, maxConcurrency: 2 });
    let slowFinished = false;
    const items = [
      createBatchItemRequest({ item_id: "i1", payload: { v: 1 } }),
      createBatchItemRequest({ item_id: "i2", payload: { v: 2 } }),
      createBatchItemRequest({ item_id: "i3", payload: { v: 3 } }),
    ];

    let callIdx = 0;
    await expect(
      engine.runChunkedMicroBatch({
        runId: "run_chunk_settled",
        items,
        fields: ["v"],
        chunkSize: 1,
        batchCallFn: async () => {
          callIdx += 1;
          if (callIdx === 1) {
            throw new PolicyDeniedError("fatal policy error", { ruleId: "R1" });
          }
          await new Promise((r) => setTimeout(r, 40));
          slowFinished = true;
          return [{ ok: true }];
        },
      }),
    ).rejects.toThrow(PolicyDeniedError);

    // By the time runChunkedMicroBatch rejects and releases the lock, the in-flight chunk MUST have finished!
    expect(slowFinished).toBe(true);
  });

  it("P0 #2: submitOfflineBatch persists remote_batch_id before getBatchResults, settles budget without leak, and Fail-Closed locks on startBatch network failure", async () => {
    const dir = tmpDir("meowgate-p0-2-");
    const dbPath = path.join(dir, "gate.db");

    // 1. Persists remote_batch_id even when getBatchResults fails, and settles budget (zero pending leak)
    const makeRec = (
      batchId: string,
      status: BatchJobStatus,
      totalItems: number,
      metadata: Record<string, unknown> = {},
    ): BatchJobRecord => ({
      batch_id: batchId,
      provider: ProviderName.OPENAI,
      service_tier: ServiceTier.BATCH,
      status,
      total_items: totalItems,
      completed_items: status === BatchJobStatus.COMPLETED ? totalItems : 0,
      failed_items: 0,
      estimated_discount_pct: 50,
      created_at_utc: new Date().toISOString(),
      metadata,
    });

    const flakyResultAdapter: ProviderBatchProtocol = {
      provider_name: ProviderName.OPENAI,
      async startBatch(params) {
        return makeRec(params.batchId, BatchJobStatus.COMPLETED, params.items.length, {
          remote_batch_id: "batch_remote_paid_999",
        });
      },
      async getBatchStatus(batchId) {
        return makeRec(batchId, BatchJobStatus.COMPLETED, 1, {
          remote_batch_id: "batch_remote_paid_999",
        });
      },
      async getBatchResults() {
        throw new Error("transient network drop while fetching results");
      },
      async cancelBatch(batchId) {
        return makeRec(batchId, BatchJobStatus.CANCELLED, 1);
      },
    };

    const budget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(10, 1),
      globalCapUsd: Rational.of(100, 1),
    });
    const engine = new DualTrackBatchEngine({
      journalRoot: dir,
      sqlitePath: dbPath,
      offlineProviders: new Map([[ProviderName.OPENAI, flakyResultAdapter]]),
    });

    await expect(
      engine.submitOfflineBatch({
        provider: ProviderName.OPENAI,
        batchId: "b_paid_1",
        model: "fast-mini",
        items: [createBatchItemRequest({ item_id: "x1", payload: { q: "hi" } })],
        systemPrompt: "classify",
        tenantId: "tenant_1",
        budget,
      }),
    ).rejects.toThrow("transient network drop");

    // Pending reservation must NOT leak (0 reserved, committed to spent)
    expect(budget.reserved_usd.equals(Rational.ZERO)).toBe(true);
    expect(budget.remainingSnapshot()["global"]!.lt(Rational.of(100, 1))).toBe(true);

    // remote_batch_id must be durably saved in SQLite despite getBatchResults error
    const persistedStatus = await engine.getOfflineBatchStatus({
      provider: ProviderName.OPENAI,
      batchId: "b_paid_1",
      tenantId: "tenant_1",
    });
    expect(persistedStatus.metadata["remote_batch_id"]).toBe("batch_remote_paid_999");

    // 2. startBatch uncertain network error must Fail-Closed lock budget (not $0 release)
    const failingStartAdapter: ProviderBatchProtocol = {
      ...flakyResultAdapter,
      async startBatch() {
        throw new TypeError("fetch failed");
      },
    };
    const budgetFail = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(10, 1),
      globalCapUsd: Rational.of(100, 1),
    });
    const engineFail = new DualTrackBatchEngine({
      journalRoot: dir,
      offlineProviders: new Map([[ProviderName.OPENAI, failingStartAdapter]]),
    });
    await expect(
      engineFail.submitOfflineBatch({
        provider: ProviderName.OPENAI,
        batchId: "b_net_err",
        model: "fast-mini",
        items: [createBatchItemRequest({ item_id: "x1", payload: { q: "hi" } })],
        systemPrompt: "classify",
        tenantId: "tenant_1",
        budget: budgetFail,
      }),
    ).rejects.toThrow("fetch failed");
    expect(budgetFail.reserved_usd.equals(Rational.ZERO)).toBe(true);
    expect(budgetFail.remainingSnapshot()["global"]!.lt(Rational.of(100, 1))).toBe(true);
    engine.close();
  });

  it("P0 #3: SyncAsyncOffloadRouter.flushLaneOnline supports dotted lane names and preserves cursor on budget pause", async () => {
    const dir = tmpDir("meowgate-p0-3-");
    const router = new SyncAsyncOffloadRouter(path.join(dir, "spool"));
    const engine = new DualTrackBatchEngine({ journalRoot: path.join(dir, "journal") });

    router.enqueueSync({ lane: "billing.v1", item_id: "item_1", payload: { n: 1 } });
    router.enqueueSync({ lane: "billing.v1", item_id: "item_2", payload: { n: 2 } });

    // Simulate budget pause on first item
    const pausedReport = await router.flushLaneOnline({
      lane: "billing.v1",
      batchEngine: engine,
      workerFn: async () => {
        throw new BudgetExceededError("out of budget", { window: "batch" });
      },
    });
    expect(pausedReport).not.toBeNull();
    expect(pausedReport!.paused_budget_exhausted).toBe(true);
    // Cursor MUST NOT advance when paused! Both items remain pending
    expect(router.pendingItems("billing.v1")).toHaveLength(2);

    // Subsequent flush succeeds and advances cursor
    const okReport = await router.flushLaneOnline({
      lane: "billing.v1",
      batchEngine: engine,
      workerFn: async (item) => ({ ok: true, id: item.item_id }),
    });
    expect(okReport!.succeeded).toBe(2);
    expect(router.pendingItems("billing.v1")).toHaveLength(0);
  });

  it("P0 #9: System-1 HTTP adapters enforce async SSRF guard by default, block 3xx redirects, and cap response size", async () => {
    const encoder = new HttpEncoderClassifierAdapter({
      endpointUrl: "http://127.0.0.1:8081/classify",
    });
    await expect(encoder.classify("hello")).rejects.toThrow(SsrfBlockedError);

    const decApi = new OpenAIDecisionsAdapter({
      baseUrl: "http://169.254.169.254/latest",
    });
    await expect(
      decApi.decideChoice({ inputText: "hi", options: ["a", "b"] }),
    ).rejects.toThrow(SsrfBlockedError);

    const jev = new TypeSafeJevAdapter({
      baseUrl: "http://127.0.0.1:9000/v1",
    });
    await expect(
      jev.decideBatch({
        stateText: "hi",
        questions: [],
      }),
    ).resolves.toEqual({});

    // Redirect 3xx blocked fail-closed
    const redirectEncoder = new HttpEncoderClassifierAdapter({
      endpointUrl: "https://api.example.invalid/classify",
      enforceSsrfGuard: false,
      fetchImpl: async (_url, init) => {
        expect(init?.redirect).toBe("manual");
        return new Response("", { status: 302, headers: { location: "http://169.254.169.254" } });
      },
    });
    await expect(redirectEncoder.classify("hello")).rejects.toThrow(SsrfBlockedError);

    // Oversized response body blocked fail-closed
    const bigEncoder = new HttpEncoderClassifierAdapter({
      endpointUrl: "https://api.example.invalid/classify",
      enforceSsrfGuard: false,
      maxResponseBytes: 1024,
      fetchImpl: async () =>
        new Response(JSON.stringify({ data: "A".repeat(4096) }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    await expect(bigEncoder.classify("hello")).rejects.toThrow("exceed");

    // ByopSafeguardAdapter defaults to enforceSsrfGuard=true and fails closed (deny) on loopback SSRF
    const byop = new ByopSafeguardAdapter({
      policy: new SafeguardPolicyBundle({
        policyId: "p1",
        version: "v1",
        instructions: "check",
        policyDefinitions: "deny",
      }),
    });
    const [action, reason] = await byop.evaluate("test");
    expect(action).toBe("deny");
    expect(reason).toContain("byop_safeguard_fail_closed");
    expect(reason).toContain("SSRF blocked");
  });

  it("P0 #10 & #11: REST guard endpoints reject fail_mode=open (422) and /v1/batches/online enforces tenant isolation", async () => {
    const secret = "test-p0-10-11-secret-must-be-32bytes!!";
    const sidecar = buildDefaultSidecar({ journalRoot: tmpDir("meowgate-p0-11-") });
    const app = createApp(sidecar, {
      authHmacSecret: secret,
      adminBearerToken: "admin-token-at-least-24-bytes!",
    });
    await app.ready();
    try {
      const tokA = issueGateBearerToken({ secret, tenantId: "tenant_A", userId: "uA" });
      const tokB = issueGateBearerToken({ secret, tenantId: "tenant_B", userId: "uB" });

      // P0 #10: fail_mode: "open" rejected with 422 on all 3 guard/pipeline REST endpoints
      for (const [url, payload] of [
        ["/v1/guard/ingress", { text: "hello", fail_mode: "open" }],
        [
          "/v1/guard/action",
          {
            trusted_user_intent: "read",
            proposed_action: "read_doc",
            proposed_args: {},
            fail_mode: "open",
          },
        ],
        ["/v1/pipeline", { text: "hello", fail_mode: "open" }],
      ] as const) {
        const res = await app.inject({
          method: "POST",
          url,
          headers: { host: "localhost", authorization: `Bearer ${tokA}` },
          payload,
        });
        expect(res.statusCode).toBe(422);
      }

      // P0 #11: Tenant A and Tenant B using identical run_id are strictly isolated
      const batchResA = await app.inject({
        method: "POST",
        url: "/v1/batches/online",
        headers: { host: "localhost", authorization: `Bearer ${tokA}` },
        payload: {
          run_id: "shared_run_001",
          mode: "echo",
          items: [{ item_id: "doc1", payload: { secret: "tenant_A_secret" } }],
        },
      });
      expect(batchResA.statusCode).toBe(200);
      expect((batchResA.json() as { resumed_from_journal: number }).resumed_from_journal).toBe(0);

      // Tenant B calls with same run_id and same item_id/payload: MUST NOT resume Tenant A's journal!
      const batchResB = await app.inject({
        method: "POST",
        url: "/v1/batches/online",
        headers: { host: "localhost", authorization: `Bearer ${tokB}` },
        payload: {
          run_id: "shared_run_001",
          mode: "echo",
          items: [{ item_id: "doc1", payload: { secret: "tenant_A_secret" } }],
        },
      });
      expect(batchResB.statusCode).toBe(200);
      expect((batchResB.json() as { resumed_from_journal: number }).resumed_from_journal).toBe(0);

      // Invalid run_id with path traversal rejected with 422
      const badRun = await app.inject({
        method: "POST",
        url: "/v1/batches/online",
        headers: { host: "localhost", authorization: `Bearer ${tokA}` },
        payload: {
          run_id: "../escape",
          mode: "echo",
          items: [{ item_id: "doc1", payload: {} }],
        },
      });
      expect(badRun.statusCode).toBe(422);
    } finally {
      await app.close();
    }
  });
});
