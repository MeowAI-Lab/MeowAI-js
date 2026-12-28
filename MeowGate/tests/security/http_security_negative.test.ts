/**
 * Wave 2 (W2-04): HTTP security negative tests for MeowGate.
 */

import { describe, expect, it } from "vitest";

import { DEFAULT_DEV_GATE_ADMIN_TOKEN } from "../../src/index.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

describe("HTTP security negative tests", () => {
  it("enforces DNS rebinding guard, signed Bearer auth, and admin kill-switch ACL", async () => {
    const app = createApp();
    const userTok = issueGateBearerToken({
      tenantId: "tenant_a",
      userId: "u1",
      roles: ["engineer"],
    });
    try {
      // 1. Untrusted Host -> 403 DNS Rebinding Guard on API routes (while GET /healthz & /readyz allow K8s Pod-IP probes)
      const badHost = await app.inject({
        method: "GET",
        url: "/v1/health",
        headers: { host: "evil.attacker.example" },
      });
      expect(badHost.statusCode).toBe(403);

      const kubeProbe = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "10.244.0.15:8095" },
      });
      expect(kubeProbe.statusCode).toBe(200);

      // 2. Anonymous or forged unsigned Bearer -> 401
      const anon = await app.inject({
        method: "POST",
        url: "/v1/route",
        payload: { text: "hello" },
      });
      expect(anon.statusCode).toBe(401);

      const forged = await app.inject({
        method: "POST",
        url: "/v1/route",
        headers: { authorization: "Bearer tenant:t2:admin" },
        payload: { text: "hello" },
      });
      expect(forged.statusCode).toBe(401);

      // 3. Anonymous & non-admin kill-switch -> 401 / 403
      const ksAnon = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "global_kill" },
      });
      expect(ksAnon.statusCode).toBe(401);

      const ksUser = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${userTok}` },
        payload: { level: "global_kill" },
      });
      expect(ksUser.statusCode).toBe(403);

      // 4. Invalid kill-switch enum -> fail-closed 422
      const ksBad = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${DEFAULT_DEV_GATE_ADMIN_TOKEN}` },
        payload: { level: "bogus_level" },
      });
      expect(ksBad.statusCode).toBe(422);
    } finally {
      await app.close();
    }
  });

  it("enforces Wave B Prometheus /metrics and per-tenant 429 rate limiting", async () => {
    const app = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        await app.inject({
          method: "POST",
          url: "/v1/route",
          headers: { "x-tenant-id": "rl-g1" },
          payload: { text: "hello" },
        });
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/v1/route",
        headers: { "x-tenant-id": "rl-g1" },
        payload: { text: "hello" },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);

      const prom = await app.inject({ method: "GET", url: "/metrics" });
      expect(prom.statusCode).toBe(200);
      expect(prom.body).toContain("meow_kill_switch_active");
      expect(prom.body).toContain("meow_rate_limit_rejected_total");

      // Legacy JSON alias preserved
      const legacy = await app.inject({ method: "GET", url: "/v1/metrics" });
      expect(legacy.statusCode).toBe(200);
      expect("unit_economics" in (legacy.json() as Record<string, unknown>)).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("enforces Wave C MCP unauthenticated 401 with WWW-Authenticate", async () => {
    const app = createApp();
    try {
      const anon = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(anon.statusCode).toBe(401);
      expect("www-authenticate" in anon.headers).toBe(true);

      const forged = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: "Bearer unsigned-forged-token" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(forged.statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });
});
