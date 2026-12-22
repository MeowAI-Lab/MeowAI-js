/**
 * Wave 2 (W2-04) + Wave B + Wave C: HTTP security negative tests for MeowWiki.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { RequestContext } from "../../src/domain/context.js";
import { OptimisticLockConflictError } from "../../src/domain/errors.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { createWikiReviewItem } from "../../src/wiki/models.js";
import { WikiService } from "../../src/wiki/service.js";

describe("MeowWiki HTTP security negative tests", () => {
  it("enforces untrusted Host 403, anonymous 401, non-admin 403, vault traversal 400/403, unknown kill-switch 422", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowwiki-sec-"));
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { vaultExportRoot: path.join(tmpDir, "vault_root") });
    const userTok = issueDevJwt({ tenantId: "tenant_a", userId: "reader", aclRoles: ["public"] });
    const adminTok = issueDevJwt({
      tenantId: "tenant_a",
      userId: "admin_1",
      aclRoles: ["public", "admin"],
    });

    try {
      // 1. Untrusted Host -> 403 on API routes, while K8s Pod-IP probes on GET /healthz & /readyz succeed (200)
      const evilHost = await app.inject({
        method: "GET",
        url: "/v1/wiki/index",
        headers: { host: "evil.attacker.example" },
      });
      expect(evilHost.statusCode).toBe(403);

      const k8sHealthz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "10.244.1.15:8020" },
      });
      expect(k8sHealthz.statusCode).toBe(200);

      const k8sReadyz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "10.244.1.15:8020" },
      });
      expect(k8sReadyz.statusCode).toBe(200);

      // 2. Anonymous source upload & kill-switch -> 401
      const anonSrc = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: { host: "localhost" },
        payload: { source_id: "s1", title: "x", content: "y" },
      });
      expect(anonSrc.statusCode).toBe(401);

      const anonKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost" },
        payload: { level: "global_kill" },
      });
      expect(anonKs.statusCode).toBe(401);

      // 3. Non-admin kill-switch -> 403
      const nonAdminKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${userTok}` },
        payload: { level: "global_kill" },
      });
      expect(nonAdminKs.statusCode).toBe(403);

      // 4. Path traversal on vault export -> 400/403
      for (const badDir of ["../outside", "/tmp/evil_escape"]) {
        const res = await app.inject({
          method: "POST",
          url: "/v1/wiki/export/obsidian-vault",
          headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
          payload: { vault_dir: badDir },
        });
        expect([400, 403]).toContain(res.statusCode);
      }

      // 5. Unknown kill-switch level -> fail-closed 422; @meowai/core KillSwitchPayload fields accepted
      const badKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: { level: "unknown_ks_level" },
      });
      expect([400, 422]).toContain(badKs.statusCode);

      const corePayloadKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { host: "localhost", authorization: `Bearer ${adminTok}` },
        payload: {
          level: "degraded_read_only",
          reason: "planned_drill",
          updated_by: "ops_console",
          shed_lanes: ["wiki_propose_edit"],
        },
      });
      expect(corePayloadKs.statusCode).toBe(200);
      expect(corePayloadKs.json()["level"]).toBe("degraded_read_only");
    } finally {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("exposes /metrics and enforces tenant rate limit 429 with Retry-After", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        await app.inject({
          method: "POST",
          url: "/v1/wiki/sources",
          headers: { host: "localhost", "x-tenant-id": "rl-w1" },
          payload: { source_id: "s", title: "t", content: "c" },
        });
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers: { host: "localhost", "x-tenant-id": "rl-w1" },
        payload: { source_id: "s", title: "t", content: "c" },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);

      const metrics = await app.inject({
        method: "GET",
        url: "/metrics",
        headers: { host: "localhost" },
      });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_kill_switch_active");
      expect(metrics.body).toContain("meow_rate_limit_rejected_total");
    } finally {
      await app.close();
    }
  });

  it("blocks unauthenticated and forged JWT requests to /mcp with 401", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc);
    try {
      const anon = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(anon.statusCode).toBe(401);
      expect(anon.headers["www-authenticate"]).toBeDefined();

      const forged = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost", authorization: "Bearer forged.invalid.jwt" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(forged.statusCode).toBe(401);
      expect(forged.headers["www-authenticate"]).toBeDefined();

      // Unauthenticated malformed JSON must fail with 401 + WWW-Authenticate BEFORE body parsing (not 400!)
      const anonBadJson = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost", "content-type": "application/json" },
        payload: "{not-valid-json",
      });
      expect(anonBadJson.statusCode).toBe(401);
      expect(anonBadJson.headers["www-authenticate"]).toBeDefined();
    } finally {
      await app.close();
    }
  });

  it("rate-limits unauthenticated /mcp floods with 429 and preserves rollback/reviews router semantics", async () => {
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc, { rateLimitRpm: 3 });
    const tok = issueDevJwt({
      tenantId: "tenant_r",
      userId: "u_r",
      aclRoles: ["public", "engineer"],
    });
    const ctx = new RequestContext({
      tenant_id: "tenant_r",
      user_id: "u_r",
      acl_roles: ["public", "engineer"],
    });

    try {
      // Unauthenticated /mcp flood hits 429 before 401 once RPM is exceeded
      for (let i = 0; i < 3; i += 1) {
        const res = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { host: "localhost", "x-tenant-id": "mcp-flood" },
          payload: "{bad",
        });
        expect(res.statusCode).toBe(401);
      }
      const flooded = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { host: "localhost", "x-tenant-id": "mcp-flood" },
        payload: "{bad",
      });
      expect(flooded.statusCode).toBe(429);

      // GET /v1/wiki/reviews distinguishes omitted status ("open") from ?status= (empty string)
      await svc.store.createReview(
        createWikiReviewItem({
          tenant_id: "tenant_r",
          kind: "edit_proposal",
          slug: "concepts/demo",
          summary: "Open review",
          status: "open",
        }),
      );
      await svc.store.createReview(
        createWikiReviewItem({
          tenant_id: "tenant_r",
          kind: "edit_proposal",
          slug: "concepts/demo",
          summary: "Resolved review",
          status: "resolved",
        }),
      );

      const omittedRes = await app.inject({
        method: "GET",
        url: "/v1/wiki/reviews",
        headers: { host: "localhost", authorization: `Bearer ${tok}` },
      });
      expect(omittedRes.statusCode).toBe(200);
      expect(omittedRes.json()["reviews"]).toHaveLength(1);
      expect(omittedRes.json()["reviews"][0]["status"]).toBe("open");

      const emptyStatusRes = await app.inject({
        method: "GET",
        url: "/v1/wiki/reviews?status=",
        headers: { host: "localhost", authorization: `Bearer ${tok}` },
      });
      expect(emptyStatusRes.statusCode).toBe(200);
      expect(emptyStatusRes.json()["reviews"]).toHaveLength(0);

      // POST /v1/wiki/rollback/* returns 404 for missing revision, but rethrows MeowWikiError & unexpected errors
      const missingRev = await app.inject({
        method: "POST",
        url: "/v1/wiki/rollback/concepts/missing",
        headers: { host: "localhost", authorization: `Bearer ${tok}` },
        payload: { target_version: 1 },
      });
      expect(missingRev.statusCode).toBe(404);

      const origRollback = svc.store.rollbackPage.bind(svc.store);
      svc.store.rollbackPage = async () => {
        throw new OptimisticLockConflictError("Simulated concurrent edit conflict");
      };
      const conflictRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/rollback/concepts/demo",
        headers: { host: "localhost", authorization: `Bearer ${tok}` },
        payload: { target_version: 1 },
      });
      expect(conflictRes.statusCode).toBe(409);

      svc.store.rollbackPage = async () => {
        throw new Error("SQLITE_IOERR: disk full");
      };
      const ioErrRes = await app.inject({
        method: "POST",
        url: "/v1/wiki/rollback/concepts/demo",
        headers: { host: "localhost", authorization: `Bearer ${tok}` },
        payload: { target_version: 1 },
      });
      expect(ioErrRes.statusCode).toBe(500);
      expect(ioErrRes.body).not.toContain("SQLITE_IOERR");
      svc.store.rollbackPage = origRollback;
      expect(ctx.tenant_id).toBe("tenant_r");
    } finally {
      await app.close();
    }
  });
});
