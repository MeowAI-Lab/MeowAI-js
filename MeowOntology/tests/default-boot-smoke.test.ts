/**
 * Mandatory Default Boot Smoke Gate for MeowOntology.
 */

import { describe, expect, it } from "vitest";

import { createApp } from "../src/server.js";

describe("MeowOntology default boot smoke", () => {
  it("boots Fastify app with defaults and responds 200 on GET /healthz", async () => {
    const app = createApp();
    try {
      const res = await app.inject({ method: "GET", url: "/healthz" });
      expect(res.statusCode).toBe(200);
      const body = res.json() as Record<string, unknown>;
      expect(body["status"]).toBe("ok");
      expect(body["service"]).toBe("MeowOntology");
    } finally {
      await app.close();
    }
  });
});
