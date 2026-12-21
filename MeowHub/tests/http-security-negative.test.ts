/**
 * Wave 2 (W2-04) & Wave B/C: HTTP security negative tests for MeowHub.
 */

import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";

describe("HTTP Security Negative Gates", () => {
  it("rejects anonymous/invalid kill-switch, unknown kill-switch level & unauthorized SCIM", async () => {
    const app = createControlApp();
    try {
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(401);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
            headers: { authorization: "Bearer wrong-token" },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "emergency_stop_unknown" },
            headers: { authorization: "Bearer meowhub-dev-admin-token" },
          })
        ).statusCode,
      ).toBe(422);

      expect(
        (await app.inject({ method: "POST", url: "/v1/scim/users/usr_1/offboard" })).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/scim/users/usr_1/offboard",
            headers: { authorization: "Bearer wrong-scim" },
          })
        ).statusCode,
      ).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("Wave B: /metrics & tenant rate limit 429", async () => {
    const app = createControlApp(null, { rateLimitRpm: 2 });
    const adminAuth = `Bearer ${app.runtime.settings.admin_bearer_token}`;
    try {
      for (let i = 0; i < 2; i += 1) {
        const res = await app.inject({
          method: "GET",
          url: "/v1/sessions",
          headers: { authorization: adminAuth, "x-tenant-id": "rl-h1" },
        });
        expect(res.statusCode).toBe(200);
      }
      const throttled = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { authorization: adminAuth, "x-tenant-id": "rl-h1" },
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

  it("Wave C: /mcp unauthenticated & forged Bearer returns 401 with WWW-Authenticate", async () => {
    const app = createControlApp();
    try {
      const anon = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(anon.statusCode).toBe(401);
      expect(anon.headers["www-authenticate"]).toBeTruthy();

      const forged = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: "Bearer wrong-hub-token" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(forged.statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });
});
