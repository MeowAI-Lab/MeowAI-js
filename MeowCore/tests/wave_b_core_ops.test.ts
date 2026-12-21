/**
 * Wave B Core Tests: B-01 Connection Pooling, B-02 Tenant Rate Limiting (Local + Redis),
 * B-04 JSON Redacting Logs & Prometheus `/metrics`.
 */

import Fastify from "fastify";
import { describe, expect, it } from "vitest";

import {
  HttpRerankAdapter,
  MeowMetricsRegistry,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  OpenAICompatibleEmbeddingAdapter,
  PROMETHEUS_CONTENT_TYPE,
  TenantRateLimiter,
  configureRuntimeLogging,
  installStandardHttpGovernance,
  makeTenantRateLimitPreHandler,
  mountStandardOpsRoutes,
  normalizeRouteBucket,
  type AsyncRedisEvalLike,
  type HttpTransportRequest,
} from "../src/index.js";

describe("Wave B Core HTTP Ops, Pooling, Rate Limiting & Metrics", () => {
  it("B-01 lazily reuses pooled HTTP client handle and closes cleanly", async () => {
    const calls: string[] = [];
    const handler = (req: HttpTransportRequest): Response => {
      calls.push(req.path);
      if (req.path.endsWith("/chat/completions")) {
        return Response.json({
          model: "gpt-4o-mini",
          choices: [{ message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
          usage: { prompt_tokens: 5, completion_tokens: 2 },
        });
      }
      if (req.path.endsWith("/embeddings")) {
        return Response.json({ data: [{ index: 0, embedding: [0.1, 0.2] }] });
      }
      if (req.path.endsWith("/rerank")) {
        return Response.json({ results: [{ index: 0, relevance_score: 0.9 }] });
      }
      return new Response("Not Found", { status: 404 });
    };

    const cfg = new OpenAICompatibleConfig({
      baseUrl: "https://api.example.test/v1",
      apiKey: "test-key",
      timeoutSeconds: 12.0,
      connectTimeoutSeconds: 3.0,
      maxConnections: 32,
      maxKeepaliveConnections: 8,
    });

    const chat = new OpenAICompatibleChatAdapter(cfg, { transport: handler });
    expect(chat._client).toBeNull();
    await chat.complete([{ role: "user", content: "hi" }]);
    const firstClient = chat._client;
    expect(firstClient).not.toBeNull();
    expect(firstClient!.isClosed).toBe(false);
    expect(firstClient!.connectTimeoutSeconds).toBe(3.0);
    expect(firstClient!.readTimeoutSeconds).toBe(12.0);
    await chat.complete([{ role: "user", content: "hi again" }]);
    expect(chat._client).toBe(firstClient);
    await chat.aclose();
    expect(chat._client).toBeNull();
    expect(firstClient!.isClosed).toBe(true);

    const emb = new OpenAICompatibleEmbeddingAdapter(cfg, { transport: handler });
    const v1 = await emb.embed(["alpha"]);
    const c1 = emb._client;
    const v2 = await emb.embed(["beta"]);
    expect(emb._client).toBe(c1);
    expect(v1).toEqual([[0.1, 0.2]]);
    expect(v2).toEqual([[0.1, 0.2]]);
    await emb.aclose();
    expect(c1!.isClosed).toBe(true);

    const reranker = new HttpRerankAdapter(cfg, { transport: handler });
    const r1 = await reranker.rerank("q", ["doc1"]);
    const rc1 = reranker._client;
    const r2 = await reranker.rerank("q", ["doc2"]);
    expect(reranker._client).toBe(rc1);
    expect(r1).toEqual([[0, 0.9]]);
    expect(r2).toEqual([[0, 0.9]]);
    await reranker.aclose();
    expect(rc1!.isClosed).toBe(true);
    expect(calls).toHaveLength(6);
  });

  it("B-02 supports Redis atomic Lua rate limiting and route bucket normalization", async () => {
    const counts = new Map<string, number>();
    const fakeRedis: AsyncRedisEvalLike = {
      async eval(_script, _numKeys, key, ttl) {
        const next = (counts.get(key) ?? 0) + 1;
        counts.set(key, next);
        return [next, ttl];
      },
    };
    const limiter = new TenantRateLimiter({ maxRequestsPerMinute: 2, redisClient: fakeRedis });
    expect(limiter.usesRedis).toBe(true);

    const v1 = await limiter.check("tenant-a", "/v1/query", "POST", { nowTs: 1700000000.0 });
    const v2 = await limiter.check("tenant-a", "/v1/query", "POST", { nowTs: 1700000001.0 });
    const v3 = await limiter.check("tenant-a", "/v1/query", "POST", { nowTs: 1700000002.0 });
    const other = await limiter.check("tenant-b", "/v1/query", "POST", { nowTs: 1700000002.0 });

    expect(v1.allowed && v1.remaining === 1).toBe(true);
    expect(v2.allowed && v2.remaining === 0).toBe(true);
    expect(!v3.allowed && v3.reason === "REDIS_RPM_LIMIT_EXCEEDED" && v3.retry_after_seconds >= 1.0).toBe(true);
    expect(other.allowed).toBe(true);

    expect(normalizeRouteBucket("/v1/sessions/sess_abc12345/stream")).toBe(
      "/v1/sessions/:id/stream",
    );
    expect(normalizeRouteBucket("/mcp/tools/call")).toBe("/mcp");
  });

  it("B-02 + B-04 returns 429 + Retry-After on burst, exempts /healthz+/metrics, and exports Prometheus", async () => {
    const app = Fastify();
    const ks = mountStandardOpsRoutes(app, {
      serviceName: "MeowTestSvc",
      adminBearerToken: "test-admin-token-1234567890abcdef",
      mountMetrics: false,
    });
    installStandardHttpGovernance(app, {
      serviceName: "MeowTestSvc",
      maxRequestsPerMinute: 2,
      killSwitchProvider: () => ks.state.level,
    });

    const dep = makeTenantRateLimitPreHandler({
      maxRequestsPerMinute: 10,
      serviceName: "MeowTestSvc",
    });
    app.post("/v1/work", { preHandler: [dep] }, async () => ({ ok: true }));
    app.post("/mcp", async () => ({ jsonrpc: "2.0" }));

    const r1 = await app.inject({
      method: "POST",
      url: "/v1/work",
      headers: { "x-tenant-id": "tenant-alpha" },
    });
    const r2 = await app.inject({
      method: "POST",
      url: "/v1/work",
      headers: { "x-tenant-id": "tenant-alpha" },
    });
    const r3 = await app.inject({
      method: "POST",
      url: "/v1/work",
      headers: { "x-tenant-id": "tenant-alpha" },
    });
    expect(r1.statusCode).toBe(200);
    expect(r1.headers["x-ratelimit-remaining"]).toBe("1");
    expect(r2.statusCode).toBe(200);
    expect(r2.headers["x-ratelimit-remaining"]).toBe("0");
    expect(r3.statusCode).toBe(429);
    expect(Number(r3.headers["retry-after"])).toBeGreaterThanOrEqual(1);
    expect(r3.json()["code"]).toBe("RATE_LIMIT_EXCEEDED");

    // Spoofing x-tenant-id from the same IP CANNOT bypass pre-auth IP rate limiting
    const rbSameIp = await app.inject({
      method: "POST",
      url: "/v1/work",
      headers: { "x-tenant-id": "tenant-beta" },
    });
    expect(rbSameIp.statusCode).toBe(429);

    // Distinct client IP gets its own independent pre-auth bucket
    const rbOtherIp = await app.inject({
      method: "POST",
      url: "/v1/work",
      remoteAddress: "10.0.0.99",
    });
    expect(rbOtherIp.statusCode).toBe(200);

    expect(
      (
        await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { "x-tenant-id": "tenant-alpha" },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { "x-tenant-id": "tenant-alpha" },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { "x-tenant-id": "tenant-alpha" },
        })
      ).statusCode,
    ).toBe(429);

    for (let i = 0; i < 5; i += 1) {
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/healthz",
            headers: { "x-tenant-id": "tenant-alpha" },
          })
        ).statusCode,
      ).toBe(200);
    }

    const metricsResp = await app.inject({ method: "GET", url: "/metrics" });
    expect(metricsResp.statusCode).toBe(200);
    expect(String(metricsResp.headers["content-type"])).toContain(
      PROMETHEUS_CONTENT_TYPE.split(";")[0]!,
    );
    const body = metricsResp.body;
    expect(body).toContain("meow_http_requests_total");
    expect(body).toContain("meow_rate_limit_rejected_total");
    expect(body).toContain('meow_kill_switch_active{level="normal",service="MeowTestSvc"} 0');
    await app.close();
  });

  it("B-04 redacts secrets, Bearer tokens, URL query strings, emails, and phones in JSON logs", () => {
    const lines: string[] = [];
    const logger = configureRuntimeLogging("MeowAuditSvc", {
      level: "INFO",
      sink: { write: (s) => lines.push(s) },
      loggerName: "meowcore.test.b04_redaction",
      secretsToGuard: ["UltraSecretTokenValue987654"],
    });
    logger.info(
      "Call failed with Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456 " +
        "key=sk-proj-secret1234567890abcdef email=alice@example.com phone=13812345678 " +
        "url=https://api.example.com/v1?api_key=leak123 raw=UltraSecretTokenValue987654",
      {
        trace_id: "trc_12345",
        tenant_id: "tenant-a",
        authorization: "Bearer top-secret-value",
        detail: "contact bob@corp.test",
      },
    );
    const line = lines.join("").trim();
    const record = JSON.parse(line) as Record<string, unknown>;
    expect(record["service"]).toBe("MeowAuditSvc");
    expect(record["level"]).toBe("INFO");
    expect(record["trace_id"]).toBe("trc_12345");
    expect(record["authorization"]).toBe("[REDACTED]");
    expect(line).not.toContain("sk-proj-secret1234567890abcdef");
    expect(line).not.toContain("UltraSecretTokenValue987654");
    expect(line).not.toContain("alice@example.com");
    expect(line).not.toContain("bob@corp.test");
    expect(line).not.toContain("13812345678");
    expect(line).not.toContain("leak123");
    expect(line).not.toContain("top-secret-value");
  });

  it("B-04 supports optional Bearer token protection and custom counters on /metrics", async () => {
    const reg = new MeowMetricsRegistry({ serviceName: "MeowMetricsCheck" });
    reg.inc("meow_llm_calls_total", 1, {
      labels: { service: "MeowMetricsCheck", model: "gpt-4o-mini", status: "ok" },
    });
    reg.inc("meow_budget_usd_total", 0.0125, {
      labels: { service: "MeowMetricsCheck", tenant: "t1" },
    });
    const snap = reg.snapshot();
    expect("meow_llm_calls_total" in snap).toBe(true);

    const app = Fastify();
    mountStandardOpsRoutes(app, {
      serviceName: "MeowMetricsCheck",
      adminBearerToken: "adm-tok-12345678901234567890",
      metricsRegistry: reg,
      metricsBearerToken: "prom-scrape-secret-123456",
    });

    expect((await app.inject({ method: "GET", url: "/metrics" })).statusCode).toBe(401);
    expect(
      (
        await app.inject({
          method: "GET",
          url: "/metrics",
          headers: { authorization: "Bearer wrong" },
        })
      ).statusCode,
    ).toBe(403);
    const ok = await app.inject({
      method: "GET",
      url: "/metrics",
      headers: { authorization: "Bearer prom-scrape-secret-123456" },
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.body).toContain(
      'meow_llm_calls_total{model="gpt-4o-mini",service="MeowMetricsCheck",status="ok"} 1',
    );
    expect(ok.body).toContain(
      'meow_budget_usd_total{service="MeowMetricsCheck",tenant="t1"} 0.0125',
    );
    await app.close();
  });
});
