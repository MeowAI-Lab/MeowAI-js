/**
 * Wave R2 regression suite for MeowGate covering all P0 & P1 security, reliability, and JS-native fixes.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { OpenAICompatibleConfig, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BatchJobStatus,
  BlindToolOutputGatekeeper,
  CalibratedCheapJudge,
  DEFAULT_DEV_GATE_ADMIN_TOKEN,
  DualBucketRateLimiter,
  DualTrackBatchEngine,
  EightEncodingStreamScrubber,
  FailClosedPiiGateway,
  FiveWindowFractionBudget,
  GateSettings,
  OpenAIBatchHttpAdapter,
  OpenAICompatibleGateTransport,
  ProviderName,
  ResilientSystem1Gateway,
  RestrictedSemanticCache,
  RiskTier,
  RouteTarget,
  ScriptedGateway,
  SevenStagePreRouter,
  StopReason,
  System1DecisionClient,
  SystemClock,
  TerminalBusinessError,
  TransientInfraError,
  UuidGenerator,
  WorkflowJournal,
  buildDefaultSidecar,
  checkEgressMarkdownImages,
  createBatchItemRequest,
  createNormalizedUsage,
  createPrincipal,
  createRawModelResponse,
  safeJsonParseAndRepair,
  stripJpegExifAndComments,
} from "../../src/index.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

function withEnv(overrides: Record<string, string | undefined>, fn: () => void | Promise<void>): Promise<void> {
  const prev = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(overrides)) {
    prev.set(k, process.env[k]);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const restore = (): void => {
    for (const [k, v] of prev.entries()) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  try {
    const res = fn();
    if (res && typeof (res as Promise<void>).finally === "function") {
      return (res as Promise<void>).finally(restore);
    }
    restore();
    return Promise.resolve();
  } catch (err) {
    restore();
    throw err;
  }
}

describe("Wave R2 MeowGate Hardening Regressions", () => {
  it("P0-2: fails closed on NODE_ENV=production when HMAC or admin token is weak/missing", async () => {
    const strongHmac = "9xK4mN7pQ2vR8wZ1cF6hJ3bL5yT0dS8aX9uV2eK4gM7";
    const strongAdmin = "P7q2M9xR4wK8cN1vB5tY0hJ6dS3fA2zL";

    await withEnv(
      {
        NODE_ENV: "production",
        MEOWGATE_ENVIRONMENT: undefined,
        MEOWGATE_ENV: undefined,
        MEOW_ENVIRONMENT: undefined,
        MEOW_ENV: undefined,
        MEOWGATE_HMAC_SECRET: undefined,
        MEOWGATE_ADMIN_TOKEN: undefined,
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
        expect(() => createApp()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );

    await withEnv(
      {
        NODE_ENV: "production",
        MEOWGATE_ENVIRONMENT: undefined,
        MEOWGATE_ENV: undefined,
        MEOW_ENVIRONMENT: undefined,
        MEOW_ENV: undefined,
        MEOWGATE_HMAC_SECRET: strongHmac,
        MEOWGATE_ADMIN_TOKEN: "short-weak-token",
      },
      () => {
        expect(() => new GateSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
        expect(() => createApp()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
      },
    );

    await withEnv(
      {
        NODE_ENV: "production",
        MEOWGATE_ENVIRONMENT: undefined,
        MEOWGATE_ENV: undefined,
        MEOW_ENVIRONMENT: undefined,
        MEOW_ENV: undefined,
        MEOWGATE_HMAC_SECRET: strongHmac,
        MEOWGATE_ADMIN_TOKEN: strongAdmin,
      },
      async () => {
        const cfg = new GateSettings();
        expect(cfg.environment).toBe("production");
        const app = createApp();
        try {
          // P0-4: /v1/metrics requires auth in production
          const unauth = await app.inject({ method: "GET", url: "/v1/metrics" });
          expect(unauth.statusCode).toBe(401);

          const userTok = issueGateBearerToken({
            secret: strongHmac,
            tenantId: "t_user",
            roles: ["engineer"],
          });
          const nonAdmin = await app.inject({
            method: "GET",
            url: "/v1/metrics",
            headers: { authorization: `Bearer ${userTok}` },
          });
          expect(nonAdmin.statusCode).toBe(403);

          const okAdmin = await app.inject({
            method: "GET",
            url: "/v1/metrics",
            headers: { authorization: `Bearer ${strongAdmin}` },
          });
          expect(okAdmin.statusCode).toBe(200);
        } finally {
          await app.close();
        }
      },
    );
  });

  it("P0-3: isolates /mcp tenant principal, registers meowgate_judge_output, and orders rate-limit before MCP auth", async () => {
    const sidecar = buildDefaultSidecar({
      customFaqs: [
        {
          doc_id: "faq-tenant-a",
          tenant_id: "tenant_alpha",
          category: "faq",
          question: "alpha secret quota policy limit",
          answer: "ALPHA_ONLY_ANSWER",
        },
      ],
    });
    const app = createApp(sidecar, { rateLimitRpm: 10 });
    const tokAlpha = issueGateBearerToken({ tenantId: "tenant_alpha", userId: "u_a" });
    const tokBeta = issueGateBearerToken({ tenantId: "tenant_beta", userId: "u_b" });

    try {
      // 1. tools/list advertises meowgate_judge_output
      const listResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${tokAlpha}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
      });
      expect(listResp.statusCode).toBe(200);
      expect(listResp.body).toContain("meowgate_judge_output");

      // 2. Tenant Alpha gets its own tenant-scoped FAQ via /mcp (NOT tenant_default!)
      const alphaRoute = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${tokAlpha}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "meowgate_route",
            arguments: { text: "alpha secret quota policy limit" },
          },
        },
      });
      expect(alphaRoute.statusCode).toBe(200);
      expect(alphaRoute.body).toContain("ALPHA_ONLY_ANSWER");

      // 3. Tenant Beta MUST NOT receive Tenant Alpha's FAQ
      const betaRoute = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${tokBeta}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "meowgate_route",
            arguments: { text: "alpha secret quota policy limit" },
          },
        },
      });
      expect(betaRoute.statusCode).toBe(200);
      expect(betaRoute.body).not.toContain("ALPHA_ONLY_ANSWER");

      // 4. Invoke meowgate_judge_output via MCP
      const judgeResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: `Bearer ${tokAlpha}`,
          accept: "application/json, text/event-stream",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "meowgate_judge_output",
            arguments: {
              rubric: "Verify completeness",
              candidate_output: "All checks passed cleanly.",
            },
          },
        },
      });
      expect(judgeResp.statusCode).toBe(200);
      expect(judgeResp.body).toContain("verdict");
    } finally {
      await app.close();
    }

    // 5. Rate limiter runs BEFORE MCP bearer auth hook (unauth flood hits 429, not unlimited 401!)
    const rlApp = createApp(null, { rateLimitRpm: 2 });
    try {
      const r1 = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      const r2 = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 2, method: "tools/list" },
      });
      const r3 = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 3, method: "tools/list" },
      });
      expect(r1.statusCode).toBe(401);
      expect(r2.statusCode).toBe(401);
      expect(r3.statusCode).toBe(429);
    } finally {
      await rlApp.close();
    }
  });

  it("P0-4: blocks cross-tenant batch stream IDOR (memory + SQLite restart) and enforces kill_switch on stream", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-r2-batch-"));
    try {
      const dbPath = path.join(tmpDir, "batches.db");
      const app = createApp(
        buildDefaultSidecar({ journalRoot: path.join(tmpDir, "j"), sqlitePath: dbPath }),
      );
      const tokA = issueGateBearerToken({ tenantId: "tenant_a", userId: "u_a" });
      const tokB = issueGateBearerToken({ tenantId: "tenant_b", userId: "u_b" });
      const adminHdr = { authorization: `Bearer ${DEFAULT_DEV_GATE_ADMIN_TOKEN}` };

      try {
        const subA = await app.inject({
          method: "POST",
          url: "/v1/batches",
          headers: { authorization: `Bearer ${tokA}` },
          payload: {
            batch_id: "b_secret_1",
            provider: "openai",
            items: [{ item_id: "a1", payload: { secret: "alpha" } }],
          },
        });
        expect(subA.statusCode).toBe(202);

        // Tenant B cannot stream Tenant A's batch!
        const idorB = await app.inject({
          method: "GET",
          url: "/v1/batches/openai/b_secret_1/stream",
          headers: { authorization: `Bearer ${tokB}` },
        });
        expect(idorB.statusCode).toBe(404);

        // Tenant A CAN stream its own batch
        const okA = await app.inject({
          method: "GET",
          url: "/v1/batches/openai/b_secret_1/stream",
          headers: { authorization: `Bearer ${tokA}` },
        });
        expect(okA.statusCode).toBe(200);
        expect(okA.body).toContain("a1");

        // Kill switch shedding 'batch' blocks stream too (403)
        await app.inject({
          method: "POST",
          url: "/v1/admin/kill-switch",
          headers: adminHdr,
          payload: { level: "tool_shedding", shed_lanes: ["batch"] },
        });
        const shedStream = await app.inject({
          method: "GET",
          url: "/v1/batches/openai/b_secret_1/stream",
          headers: { authorization: `Bearer ${tokA}` },
        });
        expect(shedStream.statusCode).toBe(403);
      } finally {
        await app.close();
      }

      // After full restart backed by SQLite, tenant isolation persists
      const app2 = createApp(
        buildDefaultSidecar({ journalRoot: path.join(tmpDir, "j2"), sqlitePath: dbPath }),
      );
      try {
        const idorAfterRestart = await app2.inject({
          method: "GET",
          url: "/v1/batches/openai/b_secret_1/stream",
          headers: { authorization: `Bearer ${tokB}` },
        });
        expect(idorAfterRestart.statusCode).toBe(404);

        const okAfterRestart = await app2.inject({
          method: "GET",
          url: "/v1/batches/openai/b_secret_1/stream",
          headers: { authorization: `Bearer ${tokA}` },
        });
        expect(okAfterRestart.statusCode).toBe(200);
        expect(okAfterRestart.body).toContain("a1");
      } finally {
        await app2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P0-5: wires ResilientSystem1Gateway into MeowGateSidecar (L1 cache, budget & resilience active)", async () => {
    const transport = new ScriptedGateway([
      createRawModelResponse({
        response_id: "r_lp",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: "A",
        first_token_logprobs: { A: -0.05, B: -3.0 },
        usage: createNormalizedUsage({ input_uncached_tokens: 100, output_tokens: 1 }),
      }),
      createRawModelResponse({
        response_id: "r_judge",
        provider: ProviderName.ANTHROPIC,
        model: "fast-mini",
        text: JSON.stringify({
          prompt_injection_detected: false,
          criteria: [{ criterion_id: "c1", verbatim_evidence: "ok", reason: "pass", passed: true }],
          gotchas: [],
        }),
        usage: createNormalizedUsage({ input_uncached_tokens: 100, output_tokens: 20 }),
      }),
    ]);
    const gw = new ResilientSystem1Gateway({ transport });
    const sc = buildDefaultSidecar({ gateway: gw });
    const p = createPrincipal({ tenant_id: "t_cache", user_id: "u1" });
    try {
      // First preRoute misses L1 cache and calls transport once; second hits L1 cache!
      const [d1] = await sc.preRoute({ text: "unique classification prompt", principal: p });
      const [d2] = await sc.preRoute({ text: "unique classification prompt", principal: p });
      expect(d1.target).toBe(d2.target);
      expect(gw.l1_cache.hits).toBeGreaterThanOrEqual(1);
      expect(transport.recorded_calls).toHaveLength(1);
      expect(gw.budget.settledGlobalUsd().gt(Rational.ZERO)).toBe(true);

      // Judge also goes through gateway (settlement recorded)
      const beforeUsd = gw.budget.settledGlobalUsd();
      const [jv] = await sc.judgeOutput({
        rubric: "check",
        candidateOutput: "good output",
        principal: p,
      });
      expect(jv.passed).toBe(true);
      expect(gw.budget.settledGlobalUsd().gt(beforeUsd)).toBe(true);
    } finally {
      await sc.aclose();
    }
  });

  it("P0-12: handles crafted JPEG segLen < 2 and standalone markers without infinite loop", () => {
    // segLen = 0 (crafted infinite-loop DoS payload; explicit non-strict mode verifies no infinite loop)
    const zeroLenJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x00, 0xff, 0xd9]);
    const [out1, cnt1] = stripJpegExifAndComments(zeroLenJpg, { strictJpeg: false });
    expect(out1.length).toBeGreaterThanOrEqual(2);
    expect(cnt1).toBe(0);

    // segLen = 1
    const oneLenJpg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x01, 0xff, 0xd9]);
    const [out2] = stripJpegExifAndComments(oneLenJpg, { strictJpeg: false });
    expect(out2.length).toBeGreaterThanOrEqual(2);

    // Standalone markers (RST0 0xD0, TEM 0x01) followed by valid EXIF APP1 segment
    const rstAndExif = Buffer.concat([
      Buffer.from([0xff, 0xd8, 0xff, 0xd0, 0xff, 0x01, 0xff, 0xe1, 0x00, 0x08]),
      Buffer.from("Exif\0\0", "latin1"),
      Buffer.from([0xff, 0xd9]),
    ]);
    const [out3, cnt3] = stripJpegExifAndComments(rstAndExif);
    expect(cnt3).toBe(1);
    expect(out3.includes(Buffer.from("Exif"))).toBe(false);
  });

  it("P0-13: preserves in_progress offline batch IDs, blocks WorkflowJournal path traversal, and hardens HTTP batch adapters", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowgate-r2-p013-"));
    try {
      // 1. WorkflowJournal rejects traversal runIds
      expect(() => new WorkflowJournal(tmpDir, "../escape")).toThrow(TerminalBusinessError);
      expect(() => new WorkflowJournal(tmpDir, "a/b")).toThrow(TerminalBusinessError);
      expect(() => new WorkflowJournal(tmpDir, "")).toThrow(TerminalBusinessError);

      // 2. submitOfflineBatch with SQLite MUST NOT call getBatchResults when status is RUNNING
      let getResultsCalled = false;
      let capturedOaiBody: Record<string, unknown> | null = null;
      const mockFetch: typeof fetch = async (input, init) => {
        const url = new URL(typeof input === "string" ? input : input.toString());
        const method = (init?.method ?? "GET").toUpperCase();
        if (method === "POST" && url.pathname === "/v1/files") {
          const form = init?.body as FormData;
          const fileBlob = form.get("file") as Blob;
          const line = (await fileBlob.text()).trim();
          capturedOaiBody = (JSON.parse(line) as { body: Record<string, unknown> }).body;
          return new Response(JSON.stringify({ id: "file_in_99" }), { status: 200 });
        }
        if (method === "POST" && url.pathname === "/v1/batches") {
          return new Response(
            JSON.stringify({
              id: "batch_remote_99",
              status: "in_progress",
              request_counts: { total: 1, completed: 0, failed: 0 },
            }),
            { status: 200 },
          );
        }
        if (url.pathname.includes("/files/") && url.pathname.endsWith("/content")) {
          getResultsCalled = true;
          const row = JSON.stringify({
            custom_id: "i1",
            response: {
              status_code: 429,
              body: { error: { code: "rate_limit_exceeded", message: "Too many requests" } },
            },
          });
          return new Response(`${row}\n`, { status: 200 });
        }
        if (method === "GET" && url.pathname === "/v1/batches/batch_remote_99") {
          return new Response(
            JSON.stringify({
              id: "batch_remote_99",
              status: "completed",
              output_file_id: "file_out_99",
            }),
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      };

      const oai = new OpenAIBatchHttpAdapter({ apiKey: "sk-test", fetchImpl: mockFetch });
      const eng = new DualTrackBatchEngine({
        journalRoot: path.join(tmpDir, "j"),
        sqlitePath: path.join(tmpDir, "state.db"),
        offlineProviders: new Map([[ProviderName.OPENAI, oai]]),
      });
      try {
        const rec = await eng.submitOfflineBatch({
          provider: ProviderName.OPENAI,
          batchId: "b_inprog",
          model: "o3-mini",
          items: [createBatchItemRequest({ item_id: "i1", payload: { q: "hi" } })],
          systemPrompt: "sys",
        });
        expect(rec.status).toBe(BatchJobStatus.RUNNING);
        expect(rec.metadata["remote_batch_id"]).toBe("batch_remote_99");
        expect(getResultsCalled).toBe(false);
        // Reasoning model o3-mini MUST omit temperature
        expect(capturedOaiBody).not.toBeNull();
        expect("temperature" in (capturedOaiBody ?? {})).toBe(false);

        // When polled later, response.status_code >= 400 is recorded as failed DLQ item!
        const res = await eng.getOfflineBatchResults({
          provider: ProviderName.OPENAI,
          batchId: "b_inprog",
        });
        expect(res).toHaveLength(1);
        expect(res[0]?.ok).toBe(false);
        expect(res[0]?.dlq).toBe(true);
        expect(res[0]?.error_code).toBe("rate_limit_exceeded");
      } finally {
        eng.close();
      }

      // 3. 3xx redirect rejected cleanly with JS-native message (no Python follow_redirects=False)
      const redirectAdapter = new OpenAIBatchHttpAdapter({
        apiKey: "sk-test",
        fetchImpl: async () => new Response("", { status: 302, headers: { location: "https://evil.example" } }),
      });
      await expect(redirectAdapter.getBatchStatus("b1")).rejects.toThrow(/redirect="manual"/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("P1: fixes budget leak, refusal deadlock, per-run budget cap, AbortSignal timeout & medium-confidence routing", async () => {
    // 1. Rate-limiter 429 before budget reserve -> zero leaked budget reservation
    const budget = new FiveWindowFractionBudget({ runCapUsd: Rational.of(1, 100) });
    const tinyLimiter = new DualBucketRateLimiter({ rpmLimit: 1, tpmLimit: 10, maxConcurrency: 1 });
    const gwRl = new ResilientSystem1Gateway({
      transport: new ScriptedGateway(),
      budget,
      rateLimiter: tinyLimiter,
    });
    await expect(
      gwRl.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "long system prompt exceeding tpm bucket",
        userPrompt: "user prompt",
        maxTokens: 100,
      }),
    ).rejects.toThrow(TransientInfraError);
    expect(budget.reserved_usd.equals(Rational.ZERO)).toBe(true);

    // 2. Unexpected transport error releases reservation (zero resId leak)
    const errTransport = new ScriptedGateway([new TypeError("unexpected boom")]);
    const budget2 = new FiveWindowFractionBudget();
    const gwErr = new ResilientSystem1Gateway({ transport: errTransport, budget: budget2 });
    await expect(
      gwErr.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
      }),
    ).rejects.toThrow(TypeError);
    expect(budget2.reserved_usd.equals(Rational.ZERO)).toBe(true);

    // 3. Refusal fallback with maxConcurrency=1 MUST NOT deadlock!
    const refusalTransport = new ScriptedGateway([
      createRawModelResponse({
        response_id: "rf1",
        provider: ProviderName.ANTHROPIC,
        model: "fast-mini",
        stop_reason: StopReason.REFUSAL,
      }),
      createRawModelResponse({
        response_id: "rf2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "recovered_ok",
      }),
    ]);
    const gwNoDeadlock = new ResilientSystem1Gateway({
      transport: refusalTransport,
      rateLimiter: new DualBucketRateLimiter({ maxConcurrency: 1 }),
      refusalFallback: { provider: ProviderName.OPENAI, model: "fast-mini" },
    });
    const rfOut = await gwNoDeadlock.invoke({
      provider: ProviderName.ANTHROPIC,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u",
    });
    expect(rfOut.text).toBe("recovered_ok");
    expect(rfOut.iterations).toBe(2);

    // 4. Per-run budget cap does NOT brick subsequent independent runs!
    const perRunBudget = new FiveWindowFractionBudget({
      runCapUsd: Rational.of(1, 100), // $0.01 per run
      tenantDayCapUsd: Rational.of(10, 1),
      globalCapUsd: Rational.of(100, 1),
    });
    const costTransport = new ScriptedGateway([
      createRawModelResponse({
        response_id: "c1",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "ok1",
        usage: createNormalizedUsage({ input_uncached_tokens: 1000, output_tokens: 6000 }), // ~$0.00625
      }),
      createRawModelResponse({
        response_id: "c2",
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        text: "ok2",
        usage: createNormalizedUsage({ input_uncached_tokens: 1000, output_tokens: 6000 }), // ~$0.00625
      }),
    ]);
    const gwMultiRun = new ResilientSystem1Gateway({
      transport: costTransport,
      budget: perRunBudget,
    });
    await gwMultiRun.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u1",
      maxTokens: 100,
    });
    // Combined spend > $0.01, yet 2nd independent run succeeds because run window is per-run!
    const r2 = await gwMultiRun.invoke({
      provider: ProviderName.OPENAI,
      model: "fast-mini",
      systemPrompt: "s",
      userPrompt: "u2",
      maxTokens: 100,
    });
    expect(r2.text).toBe("ok2");

    // 5. Timeout propagates AbortSignal to transport
    let receivedAborted = false;
    const slowGw = new ResilientSystem1Gateway({
      transport: {
        invoke: async (params) =>
          new Promise((_resolve, reject) => {
            params.signal?.addEventListener("abort", () => {
              receivedAborted = true;
              reject(new Error("aborted"));
            });
          }),
      },
      timeouts: {
        connect_seconds: 0.05,
        ttft_seconds: 0.05,
        chunk_idle_seconds: 0.05,
        total_deadline_seconds: 0.05,
      },
    });
    await expect(
      slowGw.invoke({
        provider: ProviderName.OPENAI,
        model: "fast-mini",
        systemPrompt: "s",
        userPrompt: "u",
      }),
    ).rejects.toThrow(TransientInfraError);
    expect(receivedAborted).toBe(true);

    // 6. Medium-confidence band (0.4 <= calP < 0.7) reaches MEOWFLOW with requires_clarification: true!
    const medGw = new ScriptedGateway([
      createRawModelResponse({
        response_id: "med1",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: "A",
        first_token_logprobs: { A: Math.log(0.6), B: Math.log(0.4) },
      }),
    ]);
    const medRouter = new SevenStagePreRouter({
      categoryToTarget: { faq: RouteTarget.DIRECT_ANSWER, workflow: RouteTarget.MEOWFLOW },
      decisionClient: new System1DecisionClient(medGw),
    });
    const medDec = await medRouter.route({
      text: "uncertain medium confidence query",
      principal: createPrincipal({ tenant_id: "t1", user_id: "u1" }),
    });
    expect(medDec.target).toBe(RouteTarget.MEOWFLOW);
    expect(medDec.stage_resolved).toBe("L3_system1_conflict_or_medium_band");
    expect(medDec.requires_clarification).toBe(true);

    // 7. Structured fallback enforces minMargin!
    const lowMarginStructGw = new ScriptedGateway([
      createRawModelResponse({
        response_id: "lp_empty",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: "A",
        first_token_logprobs: {},
      }),
      createRawModelResponse({
        response_id: "struct_low_margin",
        provider: ProviderName.DECISIONS,
        model: "system1-fast",
        text: JSON.stringify({
          evidence: "ambiguous",
          reason: "close call",
          action_index: 0,
          confidence: 0.55,
        }),
      }),
    ]);
    const s1 = new System1DecisionClient(lowMarginStructGw);
    const vMargin = await s1.decideChoiceViaLogprobs({
      stateText: "ambiguous",
      options: ["optA", "optB"],
      minConfidence: 0.5,
      minMargin: 0.25, // |2*0.55 - 1| = 0.10 < 0.25 -> must abstain!
    });
    expect(vMargin.abstained).toBe(true);
    expect(vMargin.label).toBe("insufficient_evidence");
  });

  it("P1: hardens RestrictedSemanticCache ACL subset, Gatekeeper/Judge tenant isolation, DLP, Markdown egress, JSON repair & OpenAICompatibleGateTransport", async () => {
    // 1. RestrictedSemanticCache requires ent.aclRoles to be a SUBSET of callerRoles
    const l3 = new RestrictedSemanticCache({ enabled: true, similarityThreshold: 0.8 });
    l3.put({
      tenantId: "t1",
      aclRoles: ["user", "finance_secret"],
      dataVersion: "v1",
      query: "年度预算审批周期多久",
      response: "CONFIDENTIAL_15_DAYS",
    });
    expect(
      l3.lookup({
        tenantId: "t1",
        aclRoles: ["user"], // Missing finance_secret -> MUST MISS!
        dataVersion: "v1",
        query: "年度预算审批周期多久",
      })[0],
    ).toBeNull();
    expect(
      l3.lookup({
        tenantId: "t1",
        aclRoles: ["user", "finance_secret", "auditor"], // Superset -> HIT!
        dataVersion: "v1",
        query: "年度预算审批周期多久",
      })[0],
    ).toBe("CONFIDENTIAL_15_DAYS");

    // 2. BlindToolOutputGatekeeper per-tenant isolation (tenant_a bricking does NOT affect tenant_b)
    const gk = new BlindToolOutputGatekeeper({ maxConsecutiveBlocks: 2 });
    for (let i = 0; i < 2; i += 1) {
      await gk.reviewProposedActionBlind({
        trustedUserIntent: "inspect",
        proposedAction: "shell",
        proposedArgs: { cmd: "rm -rf /tmp/x" },
        tenantId: "tenant_a",
      });
    }
    const aAfter = await gk.reviewProposedActionBlind({
      trustedUserIntent: "inspect",
      proposedAction: "read",
      proposedArgs: { path: "README.md" },
      riskTier: RiskTier.LOW,
      tenantId: "tenant_a",
    });
    expect(aAfter.rule_id).toBe("AUTO_MODE_CIRCUIT_BREAKER_MANUAL");

    const bClean = await gk.reviewProposedActionBlind({
      trustedUserIntent: "inspect",
      proposedAction: "read",
      proposedArgs: { path: "README.md" },
      riskTier: RiskTier.LOW,
      tenantId: "tenant_b",
    });
    expect(bClean.action).toBe("allow");

    // 3. CalibratedCheapJudge per-tenant stop_block_cap isolation
    const failJson = JSON.stringify({
      prompt_injection_detected: false,
      criteria: [{ criterion_id: "c1", verbatim_evidence: "x", reason: "bad", passed: false }],
      gotchas: [],
    });
    const jGw = new ScriptedGateway([
      createRawModelResponse({ response_id: "1", provider: ProviderName.ANTHROPIC, model: "fast-mini", text: failJson }),
      createRawModelResponse({ response_id: "2", provider: ProviderName.ANTHROPIC, model: "fast-mini", text: failJson }),
      createRawModelResponse({ response_id: "3", provider: ProviderName.ANTHROPIC, model: "fast-mini", text: failJson }),
    ]);
    const judge = new CalibratedCheapJudge({ gateway: jGw, stopHookBlockCap: 2 });
    await judge.evaluateStopGate({ rubric: "r", candidateOutput: "bad", tenantId: "tenant_a" });
    const aCap = await judge.evaluateStopGate({ rubric: "r", candidateOutput: "bad", tenantId: "tenant_a" });
    expect(aCap.stop_block_cap_reached).toBe(true);
    const bFirst = await judge.evaluateStopGate({ rubric: "r", candidateOutput: "bad", tenantId: "tenant_b" });
    expect(bFirst.stop_block_cap_reached).toBe(false);

    // 4. EightEncodingStreamScrubber dynamic overlap + case-insensitive hex / %xx
    const longSecret = `LongSecret!_${"A1b2C3d4".repeat(12)}`;
    const hexUpper = Buffer.from(longSecret, "utf8").toString("hex").toUpperCase();
    const scrubber = new EightEncodingStreamScrubber([longSecret], { overlapChars: 32 });
    const mid = Math.floor(hexUpper.length / 2);
    const scrubbedStream =
      scrubber.processChunk(`prefix ${hexUpper.slice(0, mid)}`) +
      scrubber.processChunk(`${hexUpper.slice(mid)} suffix`) +
      scrubber.flush();
    expect(scrubbedStream).not.toContain(hexUpper);
    expect(scrubbedStream).toContain("[SECRET_REDACTED]");

    const pctLower = encodeURIComponent("tok!en*99").replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toLowerCase()}`);
    const pctScrubber = new EightEncodingStreamScrubber(["tok!en*99"]);
    expect(pctScrubber.scrubComplete(`q=${pctLower}`)).not.toContain(pctLower);

    // 5. FailClosedPiiGateway.anonymizeForHumanReviewer recursive sanitization
    const pii = new FailClosedPiiGateway();
    const anon = pii.anonymizeForHumanReviewer({
      nested: { email: "alice@example.com", list: ["call 13800138000", { key: "sk-abcdefghijklmnop12345" }] },
    });
    const anonStr = JSON.stringify(anon);
    expect(anonStr).not.toContain("alice@example.com");
    expect(anonStr).not.toContain("13800138000");
    expect(anonStr).not.toContain("sk-abc");

    // 6. checkEgressMarkdownImages blocks <img src>, ![alt](<url>), and <url>
    expect(checkEgressMarkdownImages('<img src="https://evil.io/p.png">')).toContain(
      "EXFIL_HTML_IMAGE:evil.io",
    );
    expect(checkEgressMarkdownImages("![x](<https://evil.io/p.png>)")).toContain(
      "EXFIL_MARKDOWN_IMAGE:evil.io",
    );
    expect(checkEgressMarkdownImages("visit <https://evil.io/leak?a=1>")).toContain(
      "EXFIL_ANGLE_URL:evil.io",
    );

    // 7. safeJsonParseAndRepair preserves ", }" inside string literals while stripping real trailing commas
    const [repairedObj] = safeJsonParseAndRepair('{"note": "keep, } and , ] inside", "ok": true,}');
    expect(repairedObj).toEqual({ note: "keep, } and , ] inside", ok: true });

    // 8. OpenAICompatibleGateTransport: logprobs, refusal, null/reasoning temp omission & 429 -> TransientInfraError
    let lastReqBody: Record<string, unknown> = {};
    const oaiTransport = new OpenAICompatibleGateTransport(
      new OpenAICompatibleConfig({ apiKey: "k", model: "gpt-4o-mini" }),
      {
        transport: async (req) => {
          lastReqBody = JSON.parse(req.body) as Record<string, unknown>;
          if (String(lastReqBody["model"]) === "rate-limited") {
            return new Response("too many requests", { status: 429 });
          }
          if (String(lastReqBody["model"]) === "refuse-model") {
            return new Response(
              JSON.stringify({
                model: "refuse-model",
                choices: [{ message: { content: null, refusal: "Cannot comply" }, finish_reason: "stop" }],
              }),
              { status: 200 },
            );
          }
          return new Response(
            JSON.stringify({
              model: String(lastReqBody["model"]),
              choices: [
                {
                  message: { content: "A" },
                  finish_reason: "stop",
                  logprobs: {
                    content: [
                      {
                        token: "A",
                        logprob: -0.05,
                        top_logprobs: [
                          { token: "A", logprob: -0.05 },
                          { token: "B", logprob: -2.8 },
                        ],
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200 },
          );
        },
      },
    );
    // Non-reasoning model requests logprobs & top_logprobs and returns parsed first_token_logprobs
    const lpResp = await oaiTransport.invoke({
      provider: ProviderName.OPENAI,
      model: "gpt-4o-mini",
      systemPrompt: "sys",
      userPrompt: "usr",
      temperature: null,
      requestLogprobs: true,
    });
    expect("temperature" in lastReqBody).toBe(false);
    expect(lastReqBody["logprobs"]).toBe(true);
    expect(lastReqBody["top_logprobs"]).toBe(5);
    expect(lpResp.first_token_logprobs).toEqual({ A: -0.05, B: -2.8 });

    // Reasoning model o3-mini omits temperature, omits logprobs/top_logprobs, and uses max_completion_tokens
    await oaiTransport.invoke({
      provider: ProviderName.OPENAI,
      model: "o3-mini",
      systemPrompt: "sys",
      userPrompt: "usr",
      temperature: 0.7,
      maxTokens: 256,
      requestLogprobs: true,
    });
    expect("temperature" in lastReqBody).toBe(false);
    expect("logprobs" in lastReqBody).toBe(false);
    expect("top_logprobs" in lastReqBody).toBe(false);
    expect("max_tokens" in lastReqBody).toBe(false);
    expect(lastReqBody["max_completion_tokens"]).toBe(256);

    const refResp = await oaiTransport.invoke({
      provider: ProviderName.OPENAI,
      model: "refuse-model",
      systemPrompt: "sys",
      userPrompt: "usr",
    });
    expect(refResp.stop_reason).toBe(StopReason.REFUSAL);
    expect(refResp.text).toBe("Cannot comply");

    await expect(
      oaiTransport.invoke({
        provider: ProviderName.OPENAI,
        model: "rate-limited",
        systemPrompt: "sys",
        userPrompt: "usr",
      }),
    ).rejects.toThrow(TransientInfraError);

    // 9. Default MeowGateSidecar uses live SystemClock & UuidGenerator
    const defaultSc = buildDefaultSidecar();
    expect(defaultSc.env.clock).toBeInstanceOf(SystemClock);
    expect(defaultSc.env.id_gen).toBeInstanceOf(UuidGenerator);
    await defaultSc.aclose();
  });

  it("P1: aligns TOOL_SHEDDING extraction lane, DEGRADED_READ_ONLY status, /readyz 503 during global_kill & IPv6/empty Host checks", async () => {
    const app = createApp();
    const userTok = issueGateBearerToken({ tenantId: "t1", userId: "u1" });
    const adminHdr = { authorization: `Bearer ${DEFAULT_DEV_GATE_ADMIN_TOKEN}` };
    try {
      // IPv6 host [::1]:8095 is allowed on API routes
      const ipv6Ok = await app.inject({
        method: "GET",
        url: "/v1/health",
        headers: { host: "[::1]:8095" },
      });
      expect(ipv6Ok.statusCode).toBe(200);

      // Whitespace/empty Host header & malformed Host fail closed with 403 on API routes
      const emptyHost = await app.inject({
        method: "GET",
        url: "/v1/health",
        headers: { host: "   " },
      });
      expect(emptyHost.statusCode).toBe(403);
      const badHost = await app.inject({
        method: "GET",
        url: "/v1/health",
        headers: { host: "invalid host!!" },
      });
      expect(badHost.statusCode).toBe(403);

      // K8s kubelet Pod-IP probes on GET /healthz & GET /readyz are exempt from Host DNS-rebinding guard
      const podProbeHealth = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "10.244.1.9:8095" },
      });
      expect(podProbeHealth.statusCode).toBe(200);
      const podProbeReady = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.1.9:8095" },
      });
      expect(podProbeReady.statusCode).toBe(200);

      // TOOL_SHEDDING default sheds extraction lane -> /v1/extract/compliance returns 403
      await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHdr,
        payload: { level: "tool_shedding" },
      });
      const shedExt = await app.inject({
        method: "POST",
        url: "/v1/extract/compliance",
        headers: { authorization: `Bearer ${userTok}` },
        payload: { document_text: "Invoice INV-1" },
      });
      expect(shedExt.statusCode).toBe(403);

      // DEGRADED_READ_ONLY reports kill_switch === "degraded_read_only" on /healthz & /readyz
      await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHdr,
        payload: { level: "degraded_read_only" },
      });
      const hzDeg = await app.inject({ method: "GET", url: "/healthz" });
      expect(hzDeg.json()["kill_switch"]).toBe("degraded_read_only");
      const rzDeg = await app.inject({ method: "GET", url: "/readyz" });
      expect(rzDeg.statusCode).toBe(200);
      expect(rzDeg.json()["kill_switch"]).toBe("degraded_read_only");

      // GLOBAL_KILL returns HTTP 503 on /readyz
      await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: adminHdr,
        payload: { level: "global_kill" },
      });
      const rzKill = await app.inject({ method: "GET", url: "/readyz" });
      expect(rzKill.statusCode).toBe(503);
      expect(rzKill.json()["ready"]).toBe(false);
      expect(rzKill.json()["kill_switch"]).toBe("global_kill");
    } finally {
      await app.close();
    }
  });
});
