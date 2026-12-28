import { describe, expect, it } from "vitest";
import Fastify from "fastify";
import crypto from "node:crypto";

import {
  CoreShellAstGuard,
  PinnedKeyRegistry,
  PrincipalSpoofingError,
  Rational,
  ShellDecision,
  SideEffectTier,
  SqliteTeamFinOpsStore,
  SqliteTombstoneRecordStore,
  ToolRegistry,
  WorkflowRuntime,
  assertNoPrincipalSpoofing,
  b64urlDecode,
  checkEgressMarkdownImages,
  createBillingAttribution,
  createToolRuntime,
  createWorkflowLimits,
  installStandardHttpGovernance,
  mountMetricsRoute,
  registerStreamingBodyLimitHook,
  signDualAuthorityReceipt,
  verifyDualAuthorityReceipt,
} from "../src/index.js";

describe("Wave 0 MeowCore P0 Security, Concurrency & JS/Fastify Regressions", () => {
  it("registerStreamingBodyLimitHook preserves normal POST body via Transform and blocks >limit & invalid Content-Length", async () => {
    const app = Fastify();
    registerStreamingBodyLimitHook(app, { maxBodyBytes: 1024 });
    app.post("/echo", async (req) => ({ body: req.body }));

    const okRes = await app.inject({
      method: "POST",
      url: "/echo",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ hello: "world" }),
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json()).toEqual({ body: { hello: "world" } });

    const bigRes = await app.inject({
      method: "POST",
      url: "/echo",
      headers: { "content-type": "application/json" },
      payload: JSON.stringify({ data: "x".repeat(2048) }),
    });
    expect(bigRes.statusCode).toBe(413);

    const badLenRes = await app.inject({
      method: "POST",
      url: "/echo",
      headers: { "content-type": "application/json", "content-length": "NaN" },
      payload: "{}",
    });
    expect(badLenRes.statusCode).toBe(400);
    await app.close();
  });

  it("spoofed Upgrade: websocket header cannot bypass HTTP rate limit and /metrics fails closed 503 in prod", async () => {
    const app = Fastify();
    installStandardHttpGovernance(app, {
      serviceName: "test_svc",
      maxRequestsPerMinute: 2,
      deferWebsocketRateLimit: true,
      environment: "production",
      metricsBearerToken: "",
    });
    app.get("/v1/work", async () => ({ ok: true }));

    const mRes = await app.inject({ method: "GET", url: "/metrics" });
    expect(mRes.statusCode).toBe(503);

    const r1 = await app.inject({
      method: "GET",
      url: "/v1/work",
      headers: { upgrade: "websocket", connection: "upgrade" },
    });
    const r2 = await app.inject({
      method: "GET",
      url: "/v1/work",
      headers: { upgrade: "websocket", connection: "upgrade" },
    });
    const r3 = await app.inject({
      method: "GET",
      url: "/v1/work",
      headers: { upgrade: "websocket", connection: "upgrade" },
    });
    expect(r1.statusCode).toBe(200);
    expect(r2.statusCode).toBe(200);
    expect(r3.statusCode).toBe(429);
    await app.close();
  });

  it("b64urlDecode rejects non-canonical padding bits and verifyDualAuthorityReceipt enforces org/ticket/type binding", () => {
    expect(() => b64urlDecode("AB")).toThrow(/non-canonical/);

    const reg = new PinnedKeyRegistry();
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    reg.register({
      key_id: "human_k1",
      role: "human_approver",
      public_key: publicKey,
      private_key: privateKey,
    });
    const receipt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "human_k1",
      ticketId: "tkt_1",
      orgId: "org_a",
      policyVersion: "v1",
      actionDigest: "dig_1",
      planHash: "plan_1",
      idempotencyKey: "idem_1",
      parentApprovalRef: null,
      previousReceiptHash: "GENESIS",
    });
    const [okBadOrg, reasonOrg] = verifyDualAuthorityReceipt(reg, receipt, {
      expectedActionDigest: "dig_1",
      expectedPlanHash: "plan_1",
      expectedPolicyVersion: "v1",
      expectedOrgId: "org_b",
    });
    expect(okBadOrg).toBe(false);
    expect(reasonOrg).toBe("RECEIPT_ORG_MISMATCH");

    const [okBadType, reasonType] = verifyDualAuthorityReceipt(reg, receipt, {
      expectedActionDigest: "dig_1",
      expectedPlanHash: "plan_1",
      expectedPolicyVersion: "v1",
      expectedReceiptType: "agent.action.v1",
    });
    expect(okBadType).toBe(false);
    expect(reasonType).toBe("RECEIPT_TYPE_MISMATCH");
  });

  it("assertNoPrincipalSpoofing blocks camelCase, non-string, and blank spoof values", () => {
    expect(() =>
      assertNoPrincipalSpoofing(
        { tenantId: "org_evil" },
        { authenticatedTenantId: "org_a", authenticatedUserId: "u_1" },
      ),
    ).toThrow(PrincipalSpoofingError);
    expect(() =>
      assertNoPrincipalSpoofing(
        { tenant_id: 12345 },
        { authenticatedTenantId: "org_a", authenticatedUserId: "u_1" },
      ),
    ).toThrow(PrincipalSpoofingError);
    expect(() =>
      assertNoPrincipalSpoofing(
        { userId: "   " },
        { authenticatedTenantId: "org_a", authenticatedUserId: "u_1" },
      ),
    ).toThrow(PrincipalSpoofingError);
  });

  it("ShellAstGuard blocks single &, LD_PRELOAD, env -S/-C, find -delete, and git diff --output", () => {
    const guard = new CoreShellAstGuard();
    expect(guard.evaluate("ls & rm -rf /").decision).toBe(ShellDecision.DENY);
    expect(guard.evaluate("LD_PRELOAD=/tmp/evil.so ls").decision).toBe(ShellDecision.DENY);
    expect(guard.evaluate("env -S 'sh -c id'").decision).toBe(ShellDecision.DENY);
    expect(guard.evaluate("env -C /etc cat passwd").decision).toBe(ShellDecision.DENY);
    expect(guard.evaluate("find . -delete").decision).toBe(ShellDecision.DENY);
    expect(guard.evaluate("git diff --output=/tmp/x").decision).toBe(ShellDecision.DENY);
  });

  it("checkEgressMarkdownImages blocks reference images, HTML img, and encoded schemes", () => {
    expect(checkEgressMarkdownImages("![x][ref]\n\n[ref]: https://evil.example/p.png").length).toBeGreaterThan(0);
    expect(checkEgressMarkdownImages('<img src="https://evil.example/a.gif" />').length).toBeGreaterThan(0);
    expect(checkEgressMarkdownImages("![x](https%3A%2F%2Fevil.example%2Fp.png)").length).toBeGreaterThan(0);
  });

  it("SqliteTeamFinOpsStore.commitReservation enforces tenant/team match atomically", () => {
    const store = new SqliteTeamFinOpsStore(":memory:");
    const res = store.reserveBudget({
      orgId: "org_a",
      teamId: "team_1",
      modelId: "gpt-4o-mini-2024-07-18",
      worstCaseUsd: Rational.of(1n, 10n),
    });
    expect(() =>
      store.commitReservation({
        reservationId: res.reservation_id,
        attribution: createBillingAttribution({
          org_id: "org_b",
          team_id: "team_1",
          model_id: "gpt-4o-mini-2024-07-18",
        }),
        inputUncachedTokens: 100,
        outputTokens: 50,
      }),
    ).toThrow(/RESERVATION_CONTEXT_MISMATCH/);
    store.close();
  });

  it("SqliteTombstoneRecordStore blocks cross-tenant overwrite and supports scoped getRecord", () => {
    const store = new SqliteTombstoneRecordStore(":memory:");
    const baseRow = {
      record_id: "rec_1",
      tenant_id: "org_a",
      owner_id: "u_1",
      kind: "semantic",
      content: "hello",
      content_hash: "h1",
      valid_at_iso: "2026-01-01T00:00:00Z",
      invalid_at_iso: null,
      observed_at_iso: "2026-01-01T00:00:00Z",
      human_locked: false,
      confidence: 0.9,
      epoch_id: 1,
      metadata: {},
    };
    store.putRecord(baseRow);
    expect(store.getRecord("rec_1", { tenantId: "org_b" })).toBeNull();
    expect(() => store.putRecord({ ...baseRow, tenant_id: "org_b", owner_id: "u_2" })).toThrow(
      /CROSS_TENANT_RECORD_CONFLICT/,
    );
    store.close();
  });

  it("ToolRegistry fails closed on empty ToolRuntime.scopes for write tools", async () => {
    const reg = new ToolRegistry();
    reg.register(
      {
        name: "mutate_item",
        description: "write tool",
        input_schema: { type: "object", properties: {}, required: [] },
        tier: SideEffectTier.L1_REVERSIBLE_WRITE,
      },
      async () => ({ ok: true }),
    );
    const rt = createToolRuntime({ tenant_id: "org_a", user_id: "u_1", scopes: new Set() });
    const res = await reg.dispatch("mutate_item", {}, { runtime: rt });
    expect(res.ok).toBe(false);
    expect(res.error_code).toBe("PERMISSION_DENIED");
  });

  it("WorkflowRuntime parallel() invoking agent() does not deadlock at concurrency=1", async () => {
    const wf = new WorkflowRuntime({
      limits: createWorkflowLimits({ concurrency: 1, agentCap: 10 }),
      agentExecutor: async (id, prompt) => `${id}:${prompt}`,
    });
    const out = await wf.parallel([
      ["b1", () => wf.agent("a1", "p1")],
      ["b2", () => wf.agent("a2", "p2")],
    ]);
    expect(out.results["b1"]).toBe("a1:p1");
    expect(out.results["b2"]).toBe("a2:p2");
  });

  it("mountMetricsRoute rejects weak bearer token in prod with 503", async () => {
    const app = Fastify();
    mountMetricsRoute(app, {
      serviceName: "svc_weak",
      environment: "production",
      metricsBearerToken: "dev-short",
    });
    const res = await app.inject({ method: "GET", url: "/metrics" });
    expect(res.statusCode).toBe(503);
    await app.close();
  });
});
