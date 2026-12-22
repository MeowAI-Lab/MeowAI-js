/**
 * Wave 2 (W2-04): HTTP security negative tests for MeowRAG.
 */

import { describe, expect, it } from "vitest";

import { createApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("HTTP Security Negative Suite", () => {
  it("blocks untrusted Host, anonymous access, RBAC violations, bad kill-switch level, and cross-tenant IDOR", async () => {
    const container = await ServiceContainer.createLocalOffline();
    const app = createApp(container);
    const userATok = issueDevJwt({ tenantId: "tenant_a", userId: "alice", aclRoles: ["public"] });
    const userBTok = issueDevJwt({ tenantId: "tenant_b", userId: "bob", aclRoles: ["public"] });
    const adminTok = issueDevJwt({
      tenantId: "tenant_a",
      userId: "ops_admin",
      aclRoles: ["public", "admin"],
    });

    try {
      // 1. Untrusted Host header -> 403 DNS Rebinding Guard on API routes; K8s Pod-IP probes succeed on /healthz & /readyz
      const evilHost = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: { host: "evil.attacker.example" },
      });
      expect(evilHost.statusCode).toBe(403);

      const k8sHealth = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "10.244.0.12:8000" },
      });
      expect(k8sHealth.statusCode).toBe(200);

      const k8sReady = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.0.12:8000" },
      });
      expect(k8sReady.statusCode).toBe(200);

      // 2. Anonymous protected query -> 401
      const anonQ = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers: { host: "testserver" },
        payload: { question: "secret?" },
      });
      expect(anonQ.statusCode).toBe(401);

      // 3. Anonymous & non-admin kill-switch -> 401 / 403
      const anonKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "testserver" },
        payload: { level: "global_kill" },
      });
      expect(anonKs.statusCode).toBe(401);

      const nonAdminKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "testserver", authorization: `Bearer ${userATok}` },
        payload: { level: "global_kill" },
      });
      expect(nonAdminKs.statusCode).toBe(403);

      // 4. Unknown kill-switch level -> fail-closed 400/422
      const badKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "testserver", authorization: `Bearer ${adminTok}` },
        payload: { level: "emergency_stop_unknown" },
      });
      expect([400, 422]).toContain(badKs.statusCode);

      // 5. Cross-tenant run replay IDOR -> 403/404
      const qa = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers: { host: "testserver", authorization: `Bearer ${userATok}` },
        payload: { question: "hello" },
      });
      const runId = qa.json<{ run_id: string }>().run_id;
      const idor = await app.inject({
        method: "GET",
        url: `/v1/runs/${runId}/events`,
        headers: { host: "testserver", authorization: `Bearer ${userBTok}` },
      });
      expect([403, 404]).toContain(idor.statusCode);
    } finally {
      await app.close();
    }
  });

  it("enforces Wave B Prometheus metrics and tenant rate-limit 429", async () => {
    const container = await ServiceContainer.createLocalOffline();
    const app = createApp(container, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        const r = await app.inject({
          method: "POST",
          url: "/v1/query",
          headers: { host: "testserver", "x-tenant-id": "rl-t1" },
          payload: { question: "q" },
        });
        expect(r.statusCode).toBe(401);
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers: { host: "testserver", "x-tenant-id": "rl-t1" },
        payload: { question: "q" },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);

      const metrics = await app.inject({
        method: "GET",
        url: "/metrics",
        headers: { host: "testserver" },
      });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_kill_switch_active");
      expect(metrics.body).toContain("meow_rate_limit_rejected_total");
    } finally {
      await app.close();
    }
  });
});
