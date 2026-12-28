/**
 * Wave R3 Audit Regression Tests for MeowGate:
 * P0-2 (Live openai_compat), P0-3 (Per-run timeout isolation & online batchCap),
 * P0-4/P0-5 (Strict prod env, /metrics auth, fail-closed Host, MCP risk_tier, CLI env),
 * P1-6/P1-7/P2-14 (Batch SQLite remote_batch_id & error_file_id, refusal loop cap,
 * rate-limiter retry/refund, caller abort, multi-scan JPEG & length-preserving PDF strip).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

import { OpenAICompatibleConfig, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../../src/cli.js";
import {
  BatchJobStatus,
  BreakerState,
  BudgetExceededError,
  DualBucketRateLimiter,
  DualTrackBatchEngine,
  FiveWindowFractionBudget,
  GateSettings,
  ModelPriceCard,
  OpenAIBatchHttpAdapter,
  OpenAICompatibleGateTransport,
  ProviderName,
  ResilientSystem1Gateway,
  RiskTier,
  ScriptedGateway,
  StopReason,
  ThreeStateCircuitBreaker,
  TransientInfraError,
  UnpricedModelError,
  createBatchItemRequest,
  createNormalizedUsage,
  createRawModelResponse,
  stripJpegExifAndComments,
  stripPdfMetadataAnnotations,
} from "../../src/index.js";
import { normalizeMcpRiskTier } from "../../src/mcp-entry.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

async function withEnv(
  overrides: Record<string, string | undefined>,
  fn: () => void | Promise<void>,
): Promise<void> {
  const prev = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(overrides)) {
    prev.set(k, process.env[k]);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn();
  } finally {
    for (const [k, v] of prev.entries()) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

describe("Wave R3 MeowGate Audit Regressions", () => {
  it("P0-2: maps synthetic logical aliases to config.model, prices real models, handles reasoning params & wraps network/abort errors", async () => {
    const sentBodies: Array<Record<string, unknown>> = [];
    const cfg = new OpenAICompatibleConfig({ apiKey: "sk-live", model: "gpt-4o-mini" });
    const transport = new OpenAICompatibleGateTransport(cfg, {
      modelAliases: { "flagship-pro": "gpt-5" },
      transport: async (req) => {
        const parsed = JSON.parse(req.body) as Record<string, unknown>;
        sentBodies.push(parsed);
        return new Response(
          JSON.stringify({
            model: String(parsed["model"]),
            choices: [{ message: { content: "A" }, finish_reason: "stop" }],
            usage: { prompt_tokens: 20, completion_tokens: 5 },
          }),
          { status: 200 },
        );
      },
    });

    // Synthetic aliases map to config.model ("gpt-4o-mini") or configured override ("gpt-5")
    for (const alias of ["system1-fast", "fast-mini", "backup-safe"]) {
      const resp = await transport.invoke({
        provider: ProviderName.OPENAI,
        model: alias,
        systemPrompt: "sys",
        userPrompt: "usr",
        requestLogprobs: true,
      });
      expect(resp.model).toBe("gpt-4o-mini");
    }
    expect(sentBodies[0]?.["model"]).toBe("gpt-4o-mini");
    expect(sentBodies[0]?.["logprobs"]).toBe(true);
    expect(sentBodies[0]?.["max_tokens"]).toBe(512);

    // Explicit alias override to reasoning model gpt-5 omits temperature & logprobs and uses max_completion_tokens
    await transport.invoke({
      provider: ProviderName.OPENAI,
      model: "flagship-pro",
      systemPrompt: "sys",
      userPrompt: "usr",
      temperature: 0.4,
      maxTokens: 300,
      requestLogprobs: true,
    });
    const gpt5Body = sentBodies[3]!;
    expect(gpt5Body["model"]).toBe("gpt-5");
    expect("temperature" in gpt5Body).toBe(false);
    expect("logprobs" in gpt5Body).toBe(false);
    expect("top_logprobs" in gpt5Body).toBe(false);
    expect("max_tokens" in gpt5Body).toBe(false);
    expect(gpt5Body["max_completion_tokens"]).toBe(300);

    // FiveWindowFractionBudget prices real production models & prefixes, rejects unknown in strict mode
    const strictBudget = new FiveWindowFractionBudget();
    for (const modelId of [
      "gpt-4o-mini",
      "gpt-4o-2024-11-20",
      "gpt-5",
      "gpt-5-mini-2026-01",
      "o3-mini",
      "claude-3-5-sonnet-20241022",
      "claude-haiku-4-5",
      "gemini-2.5-flash",
      "gemini-2.5-pro",
    ]) {
      expect(strictBudget.priceCard(modelId)).toBeInstanceOf(ModelPriceCard);
    }
    expect(() => strictBudget.priceCard("totally-unknown-model-xyz")).toThrow(UnpricedModelError);

    // Non-strict budget uses configured fallback price card
    const fallbackCard = new ModelPriceCard({
      modelId: "fallback",
      inputPer1mUsd: Rational.of(1, 1),
      cacheReadPer1mUsd: Rational.of(1, 10),
      cacheWritePer1mUsd: Rational.of(1, 1),
      outputPer1mUsd: Rational.of(2, 1),
    });
    const nonStrictBudget = new FiveWindowFractionBudget({
      strictPricing: false,
      fallbackPriceCard: fallbackCard,
    });
    expect(nonStrictBudget.priceCard("custom-vllm-model")).toBe(fallbackCard);

    // Network/timeout non-ModelAdapterError wraps into TransientInfraError
    const netFailTransport = new OpenAICompatibleGateTransport(cfg, {
      transport: async () => {
        throw new TypeError("fetch failed: ECONNRESET");
      },
    });
    await expect(
      netFailTransport.invoke({
        provider: ProviderName.OPENAI,
        model: "gpt-4o-mini",
        systemPrompt: "sys",
        userPrompt: "usr",
      }),
    ).rejects.toThrow(TransientInfraError);

    // Caller-aborted signal rethrows caller-abort error (NOT TransientInfraError) and does NOT poison breaker
    const ac = new AbortController();
    ac.abort(new DOMException("caller cancelled", "AbortError"));
    let caughtErr: unknown;
    try {
      await netFailTransport.invoke({
        provider: ProviderName.OPENAI,
        model: "gpt-4o-mini",
        systemPrompt: "sys",
        userPrompt: "usr",
        signal: ac.signal,
      });
    } catch (e) {
      caughtErr = e;
    }
    expect(caughtErr).not.toBeInstanceOf(TransientInfraError);
  });

  it("P0-3: isolates timeout budget block per runId, surfaces global block in /readyz, and skips batchCap on online traffic", async () => {
    // 1. Single-run timeout blocks ONLY that runId; other tenants/runs stay healthy and /readyz stays 200
    const budget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(1, 1),
      batchCapUsd: Rational.of(1, 100), // Tiny $0.01 batch cap to prove online traffic ignores it!
      tenantDayCapUsd: Rational.of(50, 1),
      tenantMonthCapUsd: Rational.of(500, 1),
      globalCapUsd: Rational.of(5000, 1),
    });

    const ridA = budget.reserve({
      modelId: "balanced-sonnet",
      inputTokens: 1000,
      maxOutputTokens: 1000,
      tenantId: "tenant_a",
      runId: "run_timeout_1",
    });
    budget.settle(ridA, { usage: createNormalizedUsage(), completed: false });
    expect(budget.isRunBlocked("run_timeout_1")).toBe(true);
    expect(budget.isRunBlocked("run_healthy_2")).toBe(false);
    expect(budget.isGlobalBlocked()).toBe(false);

    // Same runId is blocked
    expect(() =>
      budget.reserve({
        modelId: "fast-mini",
        inputTokens: 10,
        maxOutputTokens: 10,
        tenantId: "tenant_a",
        runId: "run_timeout_1",
      }),
    ).toThrow(BudgetExceededError);

    // Different runId on same or other tenant succeeds, AND online spend exceeding $0.01 batchCap succeeds!
    for (let i = 0; i < 3; i += 1) {
      const ridOnline = budget.reserve({
        modelId: "balanced-sonnet",
        inputTokens: 1000,
        maxOutputTokens: 1000, // worst-case $0.01875 > $0.01 batchCapUsd!
        tenantId: "tenant_a",
        runId: `run_online_${i}`,
      });
      budget.settle(ridOnline, {
        usage: createNormalizedUsage({ input_uncached_tokens: 1000, output_tokens: 1000 }),
        completed: true,
      });
    }

    // Explicit batchId DOES enforce batchCapUsd ($0.01)
    expect(() =>
      budget.reserve({
        modelId: "balanced-sonnet",
        inputTokens: 1000,
        maxOutputTokens: 1000, // worst-case $0.01875 > $0.01 batchCapUsd
        tenantId: "tenant_a",
        runId: "run_batch_1",
        batchId: "batch_job_42",
      }),
    ).toThrow(BudgetExceededError);

    // 2. /readyz stays 200 after single-run block, returns 503 only when blockGlobal() is invoked
    const app = createApp();
    try {
      const r1 = app.sidecar.gateway.budget.reserve({
        modelId: "fast-mini",
        inputTokens: 100,
        maxOutputTokens: 100,
        runId: "single_bad_run",
      });
      app.sidecar.gateway.budget.settle(r1, { usage: createNormalizedUsage(), completed: false });

      const readyAfterRunTimeout = await app.inject({ method: "GET", url: "/readyz" });
      expect(readyAfterRunTimeout.statusCode).toBe(200);
      expect(readyAfterRunTimeout.json()["budget_global_blocked"]).toBe(false);

      app.sidecar.gateway.budget.blockGlobal();
      const readyAfterGlobalBlock = await app.inject({ method: "GET", url: "/readyz" });
      expect(readyAfterGlobalBlock.statusCode).toBe(503);
      expect(readyAfterGlobalBlock.json()["ready"]).toBe(false);
      expect(readyAfterGlobalBlock.json()["budget_global_blocked"]).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("P0-4 & P0-5: enforces strict prod env precedence, /metrics auth, MEOW_HMAC_SECRET fallback, fail-closed Host, MCP risk_tier & CLI env", async () => {
    const strongHmac = "9xK4mN7pQ2vR8wZ1cF6hJ3bL5yT0dS8aX9uV2eK4gM7";
    const strongAdmin = "P7q2M9xR4wK8cN1vB5tY0hJ6dS3fA2zL";
    const strongMetrics = "M3tR9xQ2pL7vK4wZ8cN1bF6hJ0yT5dS8";

    // 1. NODE_ENV=production MUST NOT be downgraded by MEOW_ENV=dev!
    await withEnv(
      {
        NODE_ENV: "production",
        MEOW_ENV: "dev",
        MEOWGATE_ENVIRONMENT: undefined,
        MEOWGATE_ENV: undefined,
        MEOWGATE_HMAC_SECRET: undefined,
        MEOW_HMAC_SECRET: undefined,
        MEOWGATE_ADMIN_TOKEN: undefined,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
        expect(() => createApp()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );

    // 2. MEOW_HMAC_SECRET fallback works consistently in GateSettings, app.ts (/mcp), and REST routes
    await withEnv(
      {
        NODE_ENV: "production",
        MEOW_ENV: "dev",
        MEOWGATE_HMAC_SECRET: undefined,
        MEOW_HMAC_SECRET: strongHmac,
        MEOWGATE_ADMIN_TOKEN: strongAdmin,
        MEOW_METRICS_BEARER_TOKEN: strongMetrics,
      },
      async () => {
        const cfg = new GateSettings();
        expect(cfg.environment).toBe("production");
        expect(cfg.hmac_secret).toBe(strongHmac);

        const app = createApp();
        const tok = issueGateBearerToken({ secret: strongHmac, tenantId: "t_prod" });
        try {
          // /metrics requires Bearer token in production even when MEOW_ENV=dev!
          const mUnauth = await app.inject({ method: "GET", url: "/metrics" });
          expect(mUnauth.statusCode).toBe(401);
          const mOk = await app.inject({
            method: "GET",
            url: "/metrics",
            headers: { authorization: `Bearer ${strongMetrics}` },
          });
          expect(mOk.statusCode).toBe(200);

          // /v1/route and /mcp both accept token signed with MEOW_HMAC_SECRET
          const rOk = await app.inject({
            method: "POST",
            url: "/v1/route",
            headers: { authorization: `Bearer ${tok}` },
            payload: { text: "hello" },
          });
          expect(rOk.statusCode).toBe(200);

          const mcpOk = await app.inject({
            method: "POST",
            url: "/mcp",
            headers: {
              authorization: `Bearer ${tok}`,
              accept: "*/*",
              "content-type": "application/json",
            },
            payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
          });
          expect(mcpOk.statusCode).toBe(200);
        } finally {
          await app.close();
        }
      },
    );

    // 3. Explicit environment: "production" passed to createApp enforces /metrics auth
    const explicitProdApp = createApp(null, {
      environment: "production",
      authHmacSecret: strongHmac,
      adminBearerToken: strongAdmin,
      metricsBearerToken: strongMetrics,
    });
    try {
      expect((await explicitProdApp.inject({ method: "GET", url: "/metrics" })).statusCode).toBe(
        401,
      );
      expect(
        (
          await explicitProdApp.inject({
            method: "GET",
            url: "/metrics",
            headers: { authorization: `Bearer ${strongMetrics}` },
          })
        ).statusCode,
      ).toBe(200);
    } finally {
      await explicitProdApp.close();
    }

    // 4. Fail-closed Host guard on empty allowlist + crafted Host userinfo/path/query/fragment + K8s probe exemption
    const emptyHostApp = createApp(null, { allowedHosts: new Set() });
    try {
      expect(
        (
          await emptyHostApp.inject({
            method: "GET",
            url: "/v1/health",
            headers: { host: "localhost" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await emptyHostApp.inject({
            method: "GET",
            url: "/healthz",
            headers: { host: "10.0.1.23:8095" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await emptyHostApp.inject({
            method: "GET",
            url: "/readyz",
            headers: { host: "10.0.1.23:8095" },
          })
        ).statusCode,
      ).toBe(200);
    } finally {
      await emptyHostApp.close();
    }

    const hostApp = createApp();
    try {
      for (const crafted of [
        "localhost@evil.example",
        "localhost/evil",
        "localhost?x=1",
        "localhost#frag",
        "localhost\\evil",
        "local host",
      ]) {
        const res = await hostApp.inject({
          method: "GET",
          url: "/v1/health",
          headers: { host: crafted },
        });
        expect(res.statusCode, `Host '${crafted}' must be blocked`).toBe(403);
      }
    } finally {
      await hostApp.close();
    }

    // 5. MCP risk_tier normalization & real /mcp tools/call fail-closed to RiskTier.HIGH for unknown/critical values
    expect(normalizeMcpRiskTier("low")).toBe(RiskTier.LOW);
    expect(normalizeMcpRiskTier("LOW")).toBe(RiskTier.LOW);
    expect(normalizeMcpRiskTier("Medium")).toBe(RiskTier.MEDIUM);
    expect(normalizeMcpRiskTier("HIGH")).toBe(RiskTier.HIGH);
    expect(normalizeMcpRiskTier("critical")).toBe(RiskTier.HIGH);
    expect(normalizeMcpRiskTier("unknown_tier")).toBe(RiskTier.HIGH);
    expect(normalizeMcpRiskTier("")).toBe(RiskTier.HIGH);

    const mcpRiskApp = createApp();
    const mcpRiskTok = issueGateBearerToken({ tenantId: "t_risk", userId: "u_risk" });
    try {
      for (const rawTier of ["HIGH", "critical"]) {
        const res = await mcpRiskApp.inject({
          method: "POST",
          url: "/mcp",
          headers: {
            authorization: `Bearer ${mcpRiskTok}`,
            accept: "application/json, text/event-stream",
            "content-type": "application/json",
          },
          payload: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: {
              name: "meowgate_guard_action",
              arguments: {
                trusted_user_intent: "read config",
                proposed_action: "read_file",
                proposed_args: { path: "README.md" },
                risk_tier: rawTier,
              },
            },
          },
        });
        expect(res.statusCode).toBe(200);
        const bodyJson = JSON.parse(res.body) as {
          result: { structuredContent: { verdict: { risk_tier: string; action: string } } };
        };
        expect(bodyJson.result.structuredContent.verdict.risk_tier).toBe("high");
        expect(bodyJson.result.structuredContent.verdict.action).toBe("ask");
      }
    } finally {
      await mcpRiskApp.close();
    }

    // 6. CLI `serve` leaves host/port undefined when omitted so MEOWGATE_HOST/MEOWGATE_PORT env vars apply
    const parsedServe = parseCliArgs(["serve"]);
    expect(parsedServe.kind).toBe("serve");
    if (parsedServe.kind === "serve") {
      expect(parsedServe.host).toBeUndefined();
      expect(parsedServe.port).toBeUndefined();
    }
    await withEnv({ MEOWGATE_HOST: "0.0.0.0", MEOWGATE_PORT: "9095" }, () => {
      const cfg = new GateSettings({
        ...(parsedServe.kind === "serve" && parsedServe.host !== undefined
          ? { host: parsedServe.host }
          : {}),
        ...(parsedServe.kind === "serve" && parsedServe.port !== undefined
          ? { port: parsedServe.port }
          : {}),
      });
      expect(cfg.host).toBe("0.0.0.0");
      expect(cfg.port).toBe(9095);
    });

    // 7. Architectural check: src/config.ts imports leaf constants, NOT ./surfaces/
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
    const configSrc = fs.readFileSync(path.join(root, "src", "config.ts"), "utf8");
    expect(configSrc).toContain("./constants.js");
    expect(configSrc).not.toContain("./surfaces/");
  });

  it("P1-6: rehydrates remote_batch_id across restarts, persists polled status/results, merges OpenAI error_file_id, wraps network errors & migrates legacy SQLite safely", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-r3-batch-"));
    try {
      const dbPath = path.join(tmpDir, "batch_state.db");

      // 1. Seed a legacy SQLite DB (missing tenant_id, wrong PK, plus a stale offline_batch_jobs_v2 leftover!)
      const legacyDb = new DatabaseSync(dbPath);
      legacyDb.exec(`
        CREATE TABLE offline_batch_jobs (
          provider TEXT NOT NULL,
          batch_id TEXT NOT NULL,
          record_json TEXT NOT NULL,
          results_json TEXT NOT NULL,
          PRIMARY KEY (provider, batch_id)
        );
        CREATE TABLE offline_batch_jobs_v2 (id INTEGER);
        INSERT INTO offline_batch_jobs VALUES (
          'openai',
          'legacy_b1',
          '{"batch_id":"legacy_b1","provider":"openai","service_tier":"batch","status":"running","total_items":1,"completed_items":0,"failed_items":0,"created_at_utc":"2026-01-01T00:00:00Z","estimated_discount_pct":50,"metadata":{"remote_batch_id":"batch_legacy_remote"}}',
          '[]'
        );
      `);
      legacyDb.close();

      // 2. Boot engine #1 -> migrates atomically, submits new running batch with remote_batch_id="batch_remote_777"
      const requestedPaths: string[] = [];
      const mockFetch: typeof fetch = async (input, init) => {
        const url = new URL(typeof input === "string" ? input : input.toString());
        const method = (init?.method ?? "GET").toUpperCase();
        requestedPaths.push(`${method} ${url.pathname}`);
        if (method === "POST" && url.pathname === "/v1/files") {
          return new Response(JSON.stringify({ id: "file_in_777" }), { status: 200 });
        }
        if (method === "POST" && url.pathname === "/v1/batches") {
          return new Response(
            JSON.stringify({
              id: "batch_remote_777",
              status: "in_progress",
              request_counts: { total: 2, completed: 0, failed: 0 },
            }),
            { status: 200 },
          );
        }
        if (method === "GET" && url.pathname === "/v1/batches/batch_remote_777") {
          return new Response(
            JSON.stringify({
              id: "batch_remote_777",
              status: "completed",
              output_file_id: "file_out_777",
              error_file_id: "file_err_777",
              request_counts: { total: 2, completed: 1, failed: 1 },
            }),
            { status: 200 },
          );
        }
        if (method === "GET" && url.pathname === "/v1/files/file_out_777/content") {
          const okRow = JSON.stringify({
            custom_id: "item_ok",
            response: {
              status_code: 200,
              body: { choices: [{ message: { content: '{"result":"done"}' } }] },
            },
          });
          return new Response(`${okRow}\n`, { status: 200 });
        }
        if (method === "GET" && url.pathname === "/v1/files/file_err_777/content") {
          const errRow = JSON.stringify({
            custom_id: "item_err",
            response: {
              status_code: 400,
              body: { error: { code: "invalid_request", message: "bad input" } },
            },
          });
          return new Response(`${errRow}\n`, { status: 200 });
        }
        return new Response("not found", { status: 404 });
      };

      const eng1 = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "j1"),
        sqlitePath: dbPath,
        offlineProviders: new Map([
          [ProviderName.OPENAI, new OpenAIBatchHttpAdapter({ apiKey: "k", fetchImpl: mockFetch })],
        ]),
      });
      try {
        const sub = await eng1.submitOfflineBatch({
          provider: ProviderName.OPENAI,
          batchId: "b_restart_test",
          model: "gpt-4o-mini",
          items: [
            createBatchItemRequest({ item_id: "item_ok", payload: { x: 1 } }),
            createBatchItemRequest({ item_id: "item_err", payload: { x: 2 } }),
          ],
          systemPrompt: "sys",
          tenantId: "tenant_x",
        });
        expect(sub.status).toBe(BatchJobStatus.RUNNING);
      } finally {
        eng1.close();
      }

      // 3. Restart with fresh adapter (empty in-memory remoteIds!) -> MUST rehydrate "batch_remote_777"!
      const eng2 = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "j2"),
        sqlitePath: dbPath,
        offlineProviders: new Map([
          [ProviderName.OPENAI, new OpenAIBatchHttpAdapter({ apiKey: "k", fetchImpl: mockFetch })],
        ]),
      });
      try {
        const st = await eng2.getOfflineBatchStatus({
          provider: ProviderName.OPENAI,
          batchId: "b_restart_test",
          tenantId: "tenant_x",
        });
        expect(st.status).toBe(BatchJobStatus.COMPLETED);
        expect(requestedPaths).toContain("GET /v1/batches/batch_remote_777");

        // Results merge BOTH output_file_id AND error_file_id!
        const results = await eng2.getOfflineBatchResults({
          provider: ProviderName.OPENAI,
          batchId: "b_restart_test",
          tenantId: "tenant_x",
        });
        expect(results).toHaveLength(2);
        expect(results.find((r) => r.item_id === "item_ok")?.ok).toBe(true);
        const errItem = results.find((r) => r.item_id === "item_err");
        expect(errItem?.ok).toBe(false);
        expect(errItem?.dlq).toBe(true);
        expect(errItem?.error_code).toBe("invalid_request");
      } finally {
        eng2.close();
      }

      // 4. Verify updated status & merged results were saved back to SQLite!
      const verifyDb = new DatabaseSync(dbPath);
      try {
        const row = verifyDb
          .prepare(
            "SELECT remote_batch_id, record_json, results_json FROM offline_batch_jobs WHERE tenant_id = ? AND batch_id = ?",
          )
          .get("tenant_x", "b_restart_test") as Record<string, string>;
        expect(row["remote_batch_id"]).toBe("batch_remote_777");
        expect(JSON.parse(row["record_json"]!)["status"]).toBe("completed");
        expect(JSON.parse(row["results_json"]!)).toHaveLength(2);
      } finally {
        verifyDb.close();
      }

      // 5. Fetch network error wrapped as TransientInfraError
      const failingAdapter = new OpenAIBatchHttpAdapter({
        apiKey: "k",
        fetchImpl: async () => {
          throw new TypeError("socket hang up");
        },
      });
      await expect(failingAdapter.getBatchStatus("b1")).rejects.toThrow(TransientInfraError);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P1-7 & P2-14: caps refusal_fallback recursion to 1 hop, retries local rate-limit 429, refunds reqTokens, honors caller abort & hardens JPEG/PDF strippers", async () => {
    // 1. refusal_fallback recursion cap (max 1 hop even when fallback_chain cycles back to primary!)
    const cyclicTransport = new ScriptedGateway([
      createRawModelResponse({
        response_id: "r1",
        provider: ProviderName.ANTHROPIC,
        model: "balanced-sonnet",
        stop_reason: StopReason.REFUSAL,
        text: "refused_1",
      }),
      new TransientInfraError("529", { statusCode: 529 }),
      new TransientInfraError("529", { statusCode: 529 }),
      createRawModelResponse({
        response_id: "r2",
        provider: ProviderName.ANTHROPIC,
        model: "balanced-sonnet",
        stop_reason: StopReason.REFUSAL,
        text: "refused_again_must_stop",
      }),
    ]);
    const gwCycle = new ResilientSystem1Gateway({
      transport: cyclicTransport,
      fallbackChain: [{ provider: ProviderName.ANTHROPIC, model: "balanced-sonnet" }],
      refusalFallback: { provider: ProviderName.OPENAI, model: "fast-mini" },
    });
    const cycRes = await gwCycle.invoke({
      provider: ProviderName.ANTHROPIC,
      model: "balanced-sonnet",
      systemPrompt: "sys",
      userPrompt: "usr",
    });
    expect(cycRes.stop_reason).toBe(StopReason.REFUSAL);
    expect(cycRes.text).toBe("refused_again_must_stop");
    expect(cyclicTransport.recorded_calls.length).toBeLessThanOrEqual(4);

    // 2. Local rate_limiter 429 retries inside backoff cleanly without tripping circuit breaker
    let nowSec = 100.0;
    const fakeClock = {
      nowUtc: () => new Date(nowSec * 1000),
      monotonicSeconds: () => {
        // Advance monotonic clock on refill checks so retry after local 429 refills tokens!
        nowSec += 35.0;
        return nowSec;
      },
    };
    const limiter = new DualBucketRateLimiter({
      rpmLimit: 2,
      tpmLimit: 1000,
      maxConcurrency: 2,
      clock: fakeClock,
    });
    // Drain tokens before invoke
    const drainTok = await limiter.acquire({ estimatedTokens: 900 });
    limiter.releaseAndReconcile({ reservedTokens: drainTok, actualTokens: 900 });
    const drainTok2 = await limiter.acquire({ estimatedTokens: 50 });
    limiter.releaseAndReconcile({ reservedTokens: drainTok2, actualTokens: 50 });

    const breaker = new ThreeStateCircuitBreaker({ failureThreshold: 1 });
    const gwRetryRl = new ResilientSystem1Gateway({
      transport: new ScriptedGateway([
        createRawModelResponse({
          response_id: "ok_after_rl",
          provider: ProviderName.OPENAI,
          model: "fast-mini",
          text: "recovered",
        }),
      ]),
      rateLimiter: limiter,
      breaker,
      maxRetries: 2,
    });
    const rlOk = await gwRetryRl.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u",
      maxTokens: 100,
    });
    expect(rlOk.text).toBe("recovered");
    expect(breaker.state("openai:fast-mini")).toBe(BreakerState.CLOSED);

    // 3. Refund rate_limiter reqTokens when budget.reserve() throws before transport dispatch
    const staticClock = {
      nowUtc: () => new Date("2026-01-01T00:00:00Z"),
      monotonicSeconds: () => 500.0,
    };
    const refundLimiter = new DualBucketRateLimiter({
      rpmLimit: 5,
      tpmLimit: 10_000,
      clock: staticClock,
    });
    const gwRefund = new ResilientSystem1Gateway({
      transport: new ScriptedGateway(),
      rateLimiter: refundLimiter,
    });
    const beforeReqTok = refundLimiter.available_request_tokens;
    await expect(
      gwRefund.invoke({
        provider: ProviderName.OPENAI,
        model: "unpriced-mystery-model",
        systemPrompt: "s",
        userPrompt: "u",
      }),
    ).rejects.toThrow(UnpricedModelError);
    expect(refundLimiter.available_request_tokens).toBe(beforeReqTok);

    // 4. Caller abort short-circuits immediately without tripping circuit breaker
    const abortBreaker = new ThreeStateCircuitBreaker({ failureThreshold: 1 });
    const ac = new AbortController();
    const gwAbort = new ResilientSystem1Gateway({
      transport: {
        invoke: async (params) =>
          new Promise((_resolve, reject) => {
            params.signal?.addEventListener("abort", () =>
              reject(new DOMException("aborted", "AbortError")),
            );
            setTimeout(() => ac.abort(new DOMException("user cancelled", "AbortError")), 15);
          }),
      },
      breaker: abortBreaker,
    });
    await expect(
      gwAbort.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
        signal: ac.signal,
      }),
    ).rejects.toThrow();
    expect(abortBreaker.state("openai:fast-mini")).toBe(BreakerState.CLOSED);

    // 5. Multi-scan JPEG metadata stripping + post-EOI trailing metadata stripping
    const multiScanJpg = Buffer.concat([
      Buffer.from([0xff, 0xd8]),
      // Scan 1 SOS header (length 4: 0x00 0x04 + 2 bytes) + entropy bytes including 0xFF 0x00 and 0xFF 0xD0
      Buffer.from([0xff, 0xda, 0x00, 0x04, 0x01, 0x02, 0x11, 0xff, 0x00, 0x22, 0xff, 0xd0, 0x33]),
      // Hidden EXIF between scans!
      Buffer.from([0xff, 0xe1, 0x00, 0x08]),
      Buffer.from("Exif\0\0", "latin1"),
      // Scan 2 SOS header + entropy bytes + EOI
      Buffer.from([0xff, 0xda, 0x00, 0x04, 0x01, 0x03, 0x44, 0x55, 0xff, 0xd9]),
      // Post-EOI hidden comment payload!
      Buffer.from("POST_EOI_SECRET_GPS_TAG", "latin1"),
    ]);
    const [cleanedJpg, strippedSegs] = stripJpegExifAndComments(multiScanJpg);
    expect(strippedSegs).toBe(2);
    expect(cleanedJpg.includes(Buffer.from("Exif"))).toBe(false);
    expect(cleanedJpg.includes(Buffer.from("POST_EOI_SECRET_GPS_TAG"))).toBe(false);
    expect(cleanedJpg.subarray(cleanedJpg.length - 2).equals(Buffer.from([0xff, 0xd9]))).toBe(true);

    // 6. PDF metadata/annotation stripping preserves exact byte length (xref offsets remain valid!)
    const rawPdf = Buffer.from(
      "%PDF-1.7\n1 0 obj\n<< /Author (Confidential Alice) /Title (Secret \\(Draft\\)) /Annots [10 0 R 11 0 R] >>\nendobj\n2 0 obj\n<< /Type /Catalog >>\nendobj\n",
      "latin1",
    );
    const obj2OffsetBefore = rawPdf.indexOf("2 0 obj");
    const [cleanedPdf, pdfCount] = stripPdfMetadataAnnotations(rawPdf);
    expect(pdfCount).toBe(3);
    expect(cleanedPdf.length).toBe(rawPdf.length);
    expect(cleanedPdf.indexOf("2 0 obj")).toBe(obj2OffsetBefore);
    expect(cleanedPdf.toString("latin1")).not.toContain("Confidential Alice");
    expect(cleanedPdf.toString("latin1")).not.toContain("Secret");
    expect(cleanedPdf.toString("latin1")).not.toContain("10 0 R");
  });
});
