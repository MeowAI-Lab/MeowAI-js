/**
 * Mandatory HTTP Security Negative Gate for MeowOntology.
 * Covers:
 * - Production weak/missing/default secret fail-closed rejection
 * - Missing/wrong RFC 8707 `aud` (403)
 * - JWT `alg` tampering (401) & `exp: NaN/Infinity/"never"` bypass prevention (401)
 * - DNS-Rebinding malicious `Host` (403) & `Origin` (403)
 * - Production `/metrics` without bearer token (503)
 * - Non-admin write / Kill-Switch RBAC (403) & Kill-Switch GLOBAL_KILL `/readyz` (503)
 * - Cross-tenant Schema & Object IDOR isolation (403/404)
 * - Engine prototype-key & NaN/Infinity hardening + CLI port validation
 */

import { createHmac } from "node:crypto";

import { describe, expect, it } from "vitest";

import { parseValidPort, runCli } from "../src/cli.js";
import { OntologyContext } from "../src/domain/context.js";
import { OntologyEngine } from "../src/engine.js";
import {
  createApp,
  DEFAULT_DEV_ONTOLOGY_SECRET,
  DEFAULT_ONTOLOGY_AUDIENCE,
  issueOntologyJwt,
} from "../src/server.js";

const STRONG_PROD_SECRET = "prod-k8s-9f4e2a7c1b8d3e6f0a5c9d2e7b4a1f8c";

function signRawJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  secret: string,
): string {
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const s = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  return `${h}.${p}.${s}`;
}

describe("MeowOntology HTTP security negative tests", () => {
  it("fails closed on startup in production with missing, weak, empty, or default dev JWT secret", () => {
    expect(() =>
      createApp(undefined, {
        environment: "production",
        env: { NODE_ENV: "production" },
      }),
    ).toThrow();

    expect(() =>
      createApp(undefined, {
        environment: "production",
        jwtSecret: DEFAULT_DEV_ONTOLOGY_SECRET,
      }),
    ).toThrow();

    expect(() =>
      createApp(undefined, {
        environment: "production",
        jwtSecret: "too-short",
      }),
    ).toThrow();

    expect(() =>
      createApp(undefined, {
        jwtSecret: "",
      }),
    ).toThrow();

    expect(() =>
      createApp(undefined, {
        host: "0.0.0.0",
        env: {},
      }),
    ).toThrow();
  });

  it("rejects missing, forged, expired, alg-tampered, and NaN/Infinity exp JWTs with 401", async () => {
    const app = createApp();
    try {
      const noAuth = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        payload: { query: "test", top_k: 5 },
      });
      expect(noAuth.statusCode).toBe(401);

      const forged = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: "Bearer not.a.validjwt" },
        payload: { query: "test", top_k: 5 },
      });
      expect(forged.statusCode).toBe(401);

      const wrongSecret = issueOntologyJwt({
        tenantId: "t1",
        userId: "u1",
        secret: "completely-wrong-secret-0123456789",
      });
      const badSig = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: `Bearer ${wrongSecret}` },
        payload: { query: "test", top_k: 5 },
      });
      expect(badSig.statusCode).toBe(401);

      const expired = issueOntologyJwt({
        tenantId: "t1",
        userId: "u1",
        ttlSeconds: -60,
      });
      const expRes = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: `Bearer ${expired}` },
        payload: { query: "test", top_k: 5 },
      });
      expect(expRes.statusCode).toBe(401);

      // alg tampering: alg="none" and alg="RS256"
      const nowSec = Math.floor(Date.now() / 1000);
      const algNone = signRawJwt(
        { alg: "none", typ: "JWT" },
        { sub: "u1", tenant_id: "t1", aud: DEFAULT_ONTOLOGY_AUDIENCE, exp: nowSec + 300 },
        DEFAULT_DEV_ONTOLOGY_SECRET,
      );
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/search",
            headers: { authorization: `Bearer ${algNone}` },
            payload: { query: "test" },
          })
        ).statusCode,
      ).toBe(401);

      const algRs256 = signRawJwt(
        { alg: "RS256", typ: "JWT" },
        { sub: "u1", tenant_id: "t1", aud: DEFAULT_ONTOLOGY_AUDIENCE, exp: nowSec + 300 },
        DEFAULT_DEV_ONTOLOGY_SECRET,
      );
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/search",
            headers: { authorization: `Bearer ${algRs256}` },
            payload: { query: "test" },
          })
        ).statusCode,
      ).toBe(401);

      // Non-numeric / Infinity exp bypass attempts
      for (const badExp of ["never", "Infinity", null, {}]) {
        const badExpTok = signRawJwt(
          { alg: "HS256", typ: "JWT" },
          { sub: "u1", tenant_id: "t1", aud: DEFAULT_ONTOLOGY_AUDIENCE, exp: badExp },
          DEFAULT_DEV_ONTOLOGY_SECRET,
        );
        const res = await app.inject({
          method: "POST",
          url: "/v1/ontology/search",
          headers: { authorization: `Bearer ${badExpTok}` },
          payload: { query: "test" },
        });
        expect(res.statusCode).toBe(401);
      }
    } finally {
      await app.close();
    }
  });

  it("rejects missing or mismatched RFC 8707 aud with 403", async () => {
    const app = createApp();
    try {
      const nowSec = Math.floor(Date.now() / 1000);
      const missingAud = signRawJwt(
        { alg: "HS256", typ: "JWT" },
        { sub: "u1", tenant_id: "t1", acl_roles: ["admin"], exp: nowSec + 300 },
        DEFAULT_DEV_ONTOLOGY_SECRET,
      );
      const resMissing = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: `Bearer ${missingAud}` },
        payload: { query: "test" },
      });
      expect(resMissing.statusCode).toBe(403);

      const wrongAud = issueOntologyJwt({
        tenantId: "t1",
        userId: "u1",
        aclRoles: ["admin"],
        audience: "https://meowrag.local/api",
      });
      const resWrong = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: `Bearer ${wrongAud}` },
        payload: { query: "test" },
      });
      expect(resWrong.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("blocks DNS rebinding Host and disallowed Origin with 403", async () => {
    const app = createApp();
    try {
      const evilHost = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: { host: "attacker.evil.example:8050" },
      });
      expect(evilHost.statusCode).toBe(403);

      const evilOrigin = await app.inject({
        method: "GET",
        url: "/.well-known/oauth-protected-resource",
        headers: {
          host: "localhost:8050",
          origin: "https://evil.example",
        },
      });
      expect(evilOrigin.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("returns 503 on GET /metrics in production when MEOW_METRICS_BEARER_TOKEN is not configured", async () => {
    const app = createApp(undefined, {
      environment: "production",
      jwtSecret: STRONG_PROD_SECRET,
      metricsBearerToken: "",
      env: { NODE_ENV: "production" },
    });
    try {
      const res = await app.inject({
        method: "GET",
        url: "/metrics",
        headers: { host: "localhost:8050" },
      });
      expect(res.statusCode).toBe(503);
    } finally {
      await app.close();
    }
  });

  it("enforces admin RBAC on schema, rule, action, write, and kill-switch endpoints (403) and returns 503 on GLOBAL_KILL", async () => {
    const app = createApp();
    try {
      const publicJwt = issueOntologyJwt({
        tenantId: "t1",
        userId: "u_public",
        aclRoles: ["public"],
      });
      const adminJwt = issueOntologyJwt({
        tenantId: "t1",
        userId: "u_admin",
        aclRoles: ["admin"],
      });

      // Non-admin rejected on object-types, link-types, rules, actions, objects, links, kill-switch
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/object-types",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: { type_name: "Service" },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/link-types",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: { link_name: "USES", source_type: "A", target_type: "B" },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/rules",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: {
              rule_id: "r1",
              tenant_id: "t1",
              name: "R1",
              target_type: "Service",
              conditions: [{ field: "status", op: "eq", value: "down" }],
              consequence: "alert",
            },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/actions",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: {
              action_name: "restart",
              tenant_id: "t1",
              target_type: "Service",
              permission_level: "L1_READONLY",
              requires_hitl_approval: false,
            },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/objects",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: {
              object_id: "obj1",
              tenant_id: "t1",
              type_name: "Service",
              display_name: "Obj1",
            },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: { authorization: `Bearer ${publicJwt}` },
            payload: { level: "global_kill", reason: "unauthorized" },
          })
        ).statusCode,
      ).toBe(403);

      // Admin activates GLOBAL_KILL -> /readyz returns 503 and business routes return 503
      const ksRes = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { level: "global_kill", reason: "maintenance" },
      });
      expect(ksRes.statusCode).toBe(200);

      const readyRes = await app.inject({ method: "GET", url: "/readyz" });
      expect(readyRes.statusCode).toBe(503);

      const blockedSearch = await app.inject({
        method: "POST",
        url: "/v1/ontology/search",
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { query: "test" },
      });
      expect(blockedSearch.statusCode).toBe(503);
    } finally {
      await app.close();
    }
  });

  it("prevents cross-tenant Schema poisoning/leakage and cross-tenant object IDOR (403/404)", async () => {
    const app = createApp();
    try {
      const adminA = issueOntologyJwt({ tenantId: "tenant_a", userId: "admin_a", aclRoles: ["admin"] });
      const adminB = issueOntologyJwt({ tenantId: "tenant_b", userId: "admin_b", aclRoles: ["admin"] });

      // Tenant A registers ObjectType & Object
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/object-types",
            headers: { authorization: `Bearer ${adminA}` },
            payload: {
              type_name: "Asset",
              mapped_sql_table: "tenant_a_assets",
              primary_key: "asset_id",
            },
          })
        ).statusCode,
      ).toBe(200);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/ontology/objects",
            headers: { authorization: `Bearer ${adminA}` },
            payload: {
              object_id: "asset-01",
              tenant_id: "tenant_a",
              type_name: "Asset",
              display_name: "Tenant A Secret Asset",
              acl_roles: ["admin"],
            },
          })
        ).statusCode,
      ).toBe(200);

      // Tenant B cannot see Tenant A's schema hints
      const hintsB = await app.inject({
        method: "GET",
        url: "/v1/ontology/schema-hints",
        headers: { authorization: `Bearer ${adminB}` },
      });
      expect(hintsB.statusCode).toBe(200);
      expect(hintsB.json()["tables"]).toEqual([]);

      // Tenant B cannot read Tenant A's object (404)
      const readB = await app.inject({
        method: "GET",
        url: "/v1/ontology/objects/asset-01",
        headers: { authorization: `Bearer ${adminB}` },
      });
      expect(readB.statusCode).toBe(404);

      // Tenant B cannot write into Tenant A (403)
      const writeCross = await app.inject({
        method: "POST",
        url: "/v1/ontology/objects",
        headers: { authorization: `Bearer ${adminB}` },
        payload: {
          object_id: "asset-01",
          tenant_id: "tenant_a",
          type_name: "Asset",
          display_name: "Hijacked",
          acl_roles: ["public"],
        },
      });
      expect(writeCross.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("blocks prototype-chain bypasses, NaN/Infinity numeric comparisons, and invalid CLI ports", async () => {
    const engine = new OntologyEngine();
    const admin = new OntologyContext({ tenantId: "t1", userId: "a1", aclRoles: ["admin"] });

    // Prototype keys rejected in rules & actions
    expect(() =>
      engine.registerCausalRule(admin, {
        rule_id: "r_proto",
        tenant_id: "t1",
        name: "Proto",
        target_type: "Node",
        conditions: [{ field: "toString", op: "contains", value: "function" }],
        consequence: "bad",
      }),
    ).toThrow();

    expect(() =>
      engine.registerActionBinding(admin, {
        action_name: "a_proto",
        tenant_id: "t1",
        target_type: "Node",
        required_params: ["constructor"],
      }),
    ).toThrow();

    // NaN / Infinity / empty string / boolean do not trigger numeric rule comparisons
    engine.upsertObject(admin, {
      object_id: "n1",
      tenant_id: "t1",
      type_name: "Node",
      display_name: "Node 1",
      properties: { load: "Infinity", empty_val: "", flag: false },
      acl_roles: ["admin"],
    });
    engine.registerCausalRule(admin, {
      rule_id: "r_num",
      tenant_id: "t1",
      name: "Numeric Check",
      target_type: "Node",
      conditions: [{ field: "load", op: "gt", value: 10 }],
      consequence: "high load",
      acl_roles: ["admin"],
    });
    const evals = engine.evaluateRules(admin, "n1");
    expect(evals[0]?.triggered).toBe(false);

    // CLI port validation rejects NaN, trailing chars, 0, and >65535
    expect(() => parseValidPort("abc")).toThrow();
    expect(() => parseValidPort("8050abc")).toThrow();
    expect(() => parseValidPort("0")).toThrow();
    expect(() => parseValidPort("70000")).toThrow();
    expect(parseValidPort("8050")).toBe(8050);

    const exitCode = await runCli(["serve", "--port", "not-a-port"], {});
    expect(exitCode).toBe(1);
  });
});
