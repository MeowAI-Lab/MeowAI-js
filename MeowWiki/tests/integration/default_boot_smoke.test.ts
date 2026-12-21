/**
 * Wave 2 (W2-04): Default boot smoke test for MeowWiki (zero injected fakes).
 */

import { MeowBaseSettings } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { WikiSettings } from "../../src/config.js";
import { createWikiOnlyApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { WikiService } from "../../src/wiki/service.js";

describe("MeowWiki default boot smoke", () => {
  it("passes healthz, readyz, Docker host header, ingest, and query with zero fakes", async () => {
    expect(new WikiSettings()).toBeInstanceOf(MeowBaseSettings);
    const svc = await WikiService.createStandalone();
    const app = createWikiOnlyApp(svc);
    const tok = issueDevJwt({
      tenantId: "tenant_smoke",
      userId: "editor",
      aclRoles: ["public", "engineer", "admin"],
    });
    const headers = {
      host: "meowwiki:8020",
      authorization: `Bearer ${tok}`,
    };

    try {
      const hz = await app.inject({ method: "GET", url: "/healthz", headers: { host: "meowwiki:8020" } });
      expect(hz.statusCode).toBe(200);

      const rz = await app.inject({ method: "GET", url: "/readyz", headers: { host: "meowwiki:8020" } });
      expect(rz.statusCode).toBe(200);
      expect(rz.json()["ready"]).toBe(true);

      const ing = await app.inject({
        method: "POST",
        url: "/v1/wiki/sources",
        headers,
        payload: {
          source_id: "src_smoke_1",
          title: "Smoke Spec",
          content: "# Smoke Spec\nStandard smoke entity content.",
          category: "spec",
          acl_roles: ["public"],
          auto_compile: true,
        },
      });
      expect(ing.statusCode).toBe(201);

      const q = await app.inject({
        method: "POST",
        url: "/v1/wiki/query",
        headers,
        payload: { question: "Smoke Spec" },
      });
      expect(q.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });
});
