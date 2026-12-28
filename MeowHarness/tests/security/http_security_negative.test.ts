/**
 * Wave 2 (W2-04): HTTP security negative tests for MeowHarness.
 */

import { describe, expect, it } from "vitest";

import { HarnessSettings, PolicyDeniedError } from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

describe("MeowHarness HTTP security negative suite", () => {
  it("enforces Host DNS rebinding guard, OAuth aud check, and kill-switch RBAC", async () => {
    const app = createApp();
    try {
      // GET /healthz & GET /readyz are exempt for K8s kubelet Pod-IP probes, while API endpoints enforce Host guard
      expect(
        (await app.inject({ method: "GET", url: "/healthz", headers: { host: "10.244.0.9:8090" } }))
          .statusCode,
      ).toBe(200);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: { host: "evil.attacker.example", authorization: "Bearer dev-eng-token" },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        [401, 403].includes(
          (await app.inject({ method: "POST", url: "/v1/runs", payload: { prompt: "hi" } }))
            .statusCode,
        ),
      ).toBe(true);

      expect(
        [401, 403].includes(
          (
            await app.inject({
              method: "POST",
              url: "/v1/runs",
              payload: { prompt: "hi" },
              headers: { authorization: "Bearer bad-aud-token" },
            })
          ).statusCode,
        ),
      ).toBe(true);

      expect(
        [401, 403].includes(
          (
            await app.inject({
              method: "POST",
              url: "/v1/admin/kill-switch",
              payload: { level: "global_kill" },
            })
          ).statusCode,
        ),
      ).toBe(true);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
            headers: { authorization: "Bearer dev-eng-token" },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        [400, 422].includes(
          (
            await app.inject({
              method: "POST",
              url: "/v1/admin/kill-switch",
              payload: { level: "not_a_real_level" },
              headers: { authorization: "Bearer dev-admin-token" },
            })
          ).statusCode,
        ),
      ).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("exposes /metrics and enforces per-tenant 429 rate limiting with Retry-After", async () => {
    const app = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        await app.inject({
          method: "POST",
          url: "/v1/runs",
          payload: { prompt: "hi" },
          headers: { "x-tenant-id": "rl-hs1" },
        });
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/v1/runs",
        payload: { prompt: "hi" },
        headers: { "x-tenant-id": "rl-hs1" },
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

  it("blocks unauthenticated, forged, and wrong-audience /mcp requests", async () => {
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
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
        headers: { authorization: "Bearer forged-token" },
      });
      expect(forged.statusCode).toBe(401);

      const wrongAud = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
        headers: { authorization: "Bearer bad-aud-token" },
      });
      expect(wrongAud.statusCode).toBe(403);

      // Prototype-key Bearer token ("Bearer toString") must return 401 OAUTH_INVALID
      const protoToken = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
        headers: { authorization: "Bearer toString" },
      });
      expect(protoToken.statusCode).toBe(401);

      const protoRest = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: "Bearer toString" },
      });
      expect(protoRest.statusCode).toBe(401);

      let oauthErr: unknown;
      try {
        app.service.oauth.verify("Bearer toString");
      } catch (err) {
        oauthErr = err;
      }
      expect(oauthErr).toBeInstanceOf(PolicyDeniedError);
      expect((oauthErr as PolicyDeniedError).error_code).toBe("OAUTH_INVALID");

      // Authenticated POST /mcp with Accept: */* must return 200 (not 406) via unified Fastify<->Web bridge
      const okMcp = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 42, method: "tools/list" },
        headers: {
          authorization: "Bearer dev-eng-token",
          accept: "*/*",
          "content-type": "application/json",
        },
      });
      expect(okMcp.statusCode).toBe(200);
      expect(okMcp.body).toContain("harness_list_sessions");
    } finally {
      await app.close();
    }
  });

  it("rate-limits unauthenticated /mcp floods with 429, fail-closes empty allowedHosts, and enforces prod HarnessSettings", async () => {
    // 1. Unauthenticated /mcp flood hits 429 before Bearer auth 401
    const rlApp = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        const res = await rlApp.inject({
          method: "POST",
          url: "/mcp",
          payload: { jsonrpc: "2.0", id: i + 1, method: "tools/list" },
          headers: { "x-tenant-id": "mcp-flood-1" },
        });
        expect(res.statusCode).toBe(401);
      }
      const flooded = await rlApp.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 3, method: "tools/list" },
        headers: { "x-tenant-id": "mcp-flood-1" },
      });
      expect(flooded.statusCode).toBe(429);
    } finally {
      await rlApp.close();
    }

    // 2. Empty allowedHosts Set MUST fail-closed (403) on non-probe routes, never fail-open
    const closedApp = createApp(null, { allowedHosts: new Set() });
    try {
      const denied = await closedApp.inject({
        method: "GET",
        url: "/acp/manifest",
        headers: { host: "localhost:8090" },
      });
      expect(denied.statusCode).toBe(403);
    } finally {
      await closedApp.close();
    }

    // 3. HarnessSettings loads MEOWHARNESS_ENVIRONMENT=production fail-closed & validates MEOWHARNESS_PORT strictly
    expect(
      () => new HarnessSettings({}, { MEOWHARNESS_ENVIRONMENT: "production" }),
    ).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);
    expect(
      () => new HarnessSettings({}, { MEOWHARNESS_PORT: "8090abc" }),
    ).toThrow(/INVALID_ENV_INT/);
    const prodOk = new HarnessSettings(
      {},
      {
        MEOWHARNESS_ENVIRONMENT: "production",
        MEOWHARNESS_HMAC_SECRET: "A9k#mP2xQ7vL4nR8zW1cY6bT0fJ5hD3s",
        MEOWHARNESS_PORT: "8099",
      },
    );
    expect(prodOk.environment).toBe("production");
    expect(prodOk.port).toBe(8099);
  });
});
