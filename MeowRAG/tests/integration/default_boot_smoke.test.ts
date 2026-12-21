/**
 * Wave 2 (W2-04): Default boot smoke test for MeowRAG (zero injected fakes).
 */

import { MeowBaseSettings } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../../src/cli.js";
import { RAGSettings } from "../../src/config.js";
import { createApp } from "../../src/transports/app.js";
import { issueDevJwt } from "../../src/transports/auth.js";
import { ServiceContainer } from "../../src/transports/container.js";

describe("Default boot smoke", () => {
  it("boots cleanly, accepts Docker service Host, indexes/queries, and parses CLI args", async () => {
    expect(new RAGSettings()).toBeInstanceOf(MeowBaseSettings);
    const container = await ServiceContainer.createLocalOffline();
    const app = createApp(container);
    const token = issueDevJwt({
      tenantId: "tenant_smoke",
      userId: "u1",
      aclRoles: ["public", "ops"],
    });
    const headers = {
      authorization: `Bearer ${token}`,
      host: "meowrag:8000",
    };

    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowrag:8000" },
      });
      expect(hz.statusCode).toBe(200);

      const rz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowrag:8000" },
      });
      expect(rz.statusCode).toBe(200);
      expect(rz.json<{ ready: boolean }>().ready).toBe(true);

      const up = await app.inject({
        method: "POST",
        url: "/v1/documents",
        headers,
        payload: {
          doc_id: "smoke_1",
          title: "Smoke Guide",
          content: "# Smoke\nDefault boot smoke verified.",
          category: "ops",
          acl_roles: ["public"],
        },
      });
      expect([200, 202]).toContain(up.statusCode);

      const q = await app.inject({
        method: "POST",
        url: "/v1/query",
        headers,
        payload: { question: "What does Smoke Guide say?", top_k: 3 },
      });
      expect(q.statusCode).toBe(200);
      expect("run_id" in q.json<Record<string, unknown>>()).toBe(true);
    } finally {
      await app.close();
    }

    const ns = parseCliArgs([
      "serve",
      "--host",
      "0.0.0.0",
      "--port",
      "8000",
      "--sqlite-path",
      "/tmp/r.db",
    ]);
    expect(ns.command).toBe("serve");
    expect(ns.host).toBe("0.0.0.0");
    expect(ns.port).toBe(8000);
    expect(ns.sqlitePath).toBe("/tmp/r.db");
  });
});
