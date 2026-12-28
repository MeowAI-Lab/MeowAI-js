/**
 * Wave 2 (W2-04): HTTP security negative tests for MeowFlow.
 */

import { describe, expect, it } from "vitest";

import {
  MeowFlowService,
  OAuthResourceConfig,
  PolicyDeniedError,
  WorkflowBlockedError,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

describe("HTTP security negative tests", () => {
  it("blocks untrusted Host, anonymous runs, wrong RFC 8707 audience, and unauthorized kill-switch", async () => {
    const app = createApp();
    try {
      // 1. Untrusted Host -> 403 DNS Rebinding Guard on non-probe routes
      const rebind = await app.inject({
        method: "GET",
        url: "/health",
        headers: { host: "evil.attacker.example" },
      });
      expect(rebind.statusCode).toBe(403);

      // K8s kubelet Pod-IP probes on GET /healthz & /readyz are exempt from Host guard
      const kubeProbe = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "10.244.0.12:8010" },
      });
      expect(kubeProbe.statusCode).toBe(200);

      // 2. Anonymous run & wrong RFC 8707 audience -> 401/403
      const anonRun = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { query: "hi" },
      });
      expect([401, 403]).toContain(anonRun.statusCode);

      const wrongAudRun = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: { authorization: "Bearer wrong-aud-token" },
        payload: { query: "hi" },
      });
      expect([401, 403]).toContain(wrongAudRun.statusCode);

      // 3. Anonymous & non-admin kill-switch -> 401/403
      const anonKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "global_kill" },
      });
      expect([401, 403]).toContain(anonKs.statusCode);

      const salesKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: "Bearer dev-sales-token" },
        payload: { level: "global_kill" },
      });
      expect(salesKs.statusCode).toBe(403);

      // 4. Invalid kill-switch enum -> fail-closed 422
      const badKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: "Bearer dev-admin-token" },
        payload: { level: "bogus_level" },
      });
      expect([400, 422]).toContain(badKs.statusCode);
    } finally {
      await app.close();
    }
  });

  it("enforces Wave B tenant rate limiting (429) and Prometheus /metrics", async () => {
    const app = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        await app.inject({
          method: "POST",
          url: "/v1/runs",
          headers: { "x-tenant-id": "rl-f1" },
          payload: { query: "q" },
        });
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: { "x-tenant-id": "rl-f1" },
        payload: { query: "q" },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);

      const metrics = await app.inject({ method: "GET", url: "/metrics" });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_kill_switch_active");
      expect(metrics.body).toContain("meow_rate_limit_rejected_total");
    } finally {
      await app.close();
    }
  });

  it("rejects unauthenticated, forged, and wrong-audience /mcp requests (401/403)", async () => {
    const app = createApp();
    try {
      const anon = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(anon.statusCode).toBe(401);
      expect(anon.headers["www-authenticate"]).toBeDefined();

      const forged = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: "Bearer invalid-token" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(forged.statusCode).toBe(401);

      const wrongAud = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: "Bearer wrong-aud-token" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(wrongAud.statusCode).toBe(403);

      // Wave N1: Authorized POST /mcp with Accept: */* or application/json succeeds (200, not 406)
      const wildcardAccept = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: "Bearer dev-sales-token",
          accept: "*/*",
          "content-type": "application/json",
        },
        payload: { jsonrpc: "2.0", id: 10, method: "tools/list", params: {} },
      });
      expect(wildcardAccept.statusCode).toBe(200);
      const mcpJson = wildcardAccept.json() as {
        result?: { tools?: Array<{ name: string }> };
      };
      expect(mcpJson.result?.tools?.some((t) => t.name === "flow_list_sessions")).toBe(true);

      const jsonOnlyAccept = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: "Bearer dev-sales-token",
          accept: "application/json",
          "content-type": "application/json",
        },
        payload: { jsonrpc: "2.0", id: 11, method: "tools/list", params: {} },
      });
      expect(jsonOnlyAccept.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it("enforces Object.prototype Bearer rejection (401), /mcp flood 429, fail-closed empty allowedHosts & accurate non-404 errors", async () => {
    // 1. OAuthResourceConfig.verifyBearer("Bearer constructor") -> PolicyDeniedError (OAUTH_INVALID_TOKEN) -> HTTP 401
    const oauth = new OAuthResourceConfig({ validTokens: {} });
    let protoErr: unknown;
    try {
      oauth.verifyBearer("Bearer constructor");
    } catch (err) {
      protoErr = err;
    }
    expect(protoErr).toBeInstanceOf(PolicyDeniedError);
    expect((protoErr as PolicyDeniedError).error_code).toBe("OAUTH_INVALID_TOKEN");

    // 2. Unauthenticated /mcp flood gets rate-limited (429) BEFORE 401
    const rlApp = createApp(null, { rateLimitRpm: 1 });
    try {
      const protoHttp = await rlApp.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: "Bearer constructor" },
      });
      expect(protoHttp.statusCode).toBe(401);

      const firstMcp = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        headers: { "x-tenant-id": "mcp-flood" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(firstMcp.statusCode).toBe(401);

      const secondMcp = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        headers: { "x-tenant-id": "mcp-flood" },
        payload: { jsonrpc: "2.0", id: 2, method: "tools/list" },
      });
      expect(secondMcp.statusCode).toBe(429);
    } finally {
      await rlApp.close();
    }

    // 3. Explicit empty allowedHosts Set is fail-closed (403 on non-probe routes)
    const emptyHostApp = createApp(null, { allowedHosts: new Set() });
    try {
      const denied = await emptyHostApp.inject({
        method: "GET",
        url: "/health",
        headers: { host: "localhost:8010" },
      });
      expect(denied.statusCode).toBe(403);
    } finally {
      await emptyHostApp.close();
    }

    // 4. REST routes return 404 ONLY for NotFoundError, not WorkflowBlockedError / unexpected errors
    const svc = new MeowFlowService();
    const origAbort = svc.abortRun.bind(svc);
    svc.abortRun = (opts) => {
      if (opts.runId === "blocked_run") {
        throw new WorkflowBlockedError("Lineage blocked");
      }
      return origAbort(opts);
    };
    const errApp = createApp(svc);
    try {
      const missing = await errApp.inject({
        method: "POST",
        url: "/v1/runs/does_not_exist/abort",
        headers: { authorization: "Bearer dev-sales-token" },
      });
      expect(missing.statusCode).toBe(404);

      const blocked = await errApp.inject({
        method: "POST",
        url: "/v1/runs/blocked_run/abort",
        headers: { authorization: "Bearer dev-sales-token" },
      });
      expect(blocked.statusCode).not.toBe(404);
      expect(blocked.statusCode).toBe(409);
    } finally {
      await errApp.close();
    }
  });
});
