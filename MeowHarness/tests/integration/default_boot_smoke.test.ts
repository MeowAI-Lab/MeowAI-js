/**
 * Wave 2 (W2-04): Default boot smoke test for MeowHarness (zero injected fakes).
 */

import { MeowBaseSettings } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { HarnessSettings } from "../../src/index.js";
import { parseCliArgs } from "../../src/cli.js";
import { createApp } from "../../src/server-entry.js";

describe("Default boot smoke test for MeowHarness", () => {
  it("boots cleanly with health, readyz, docker Host header, real run, and CLI flags", async () => {
    expect(new HarnessSettings()).toBeInstanceOf(MeowBaseSettings);
    const app = createApp();
    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowharness:8090" },
      });
      expect(hz.statusCode).toBe(200);

      const rz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowharness:8090" },
      });
      expect(rz.statusCode).toBe(200);
      expect(rz.json()["ready"]).toBe(true);

      const run = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: {
          host: "meowharness:8090",
          authorization: "Bearer dev-eng-token",
        },
        payload: { prompt: "Inspect workspace readiness" },
      });
      expect(run.statusCode).toBe(200);
      const body = run.json() as Record<string, unknown>;
      expect(body["status"]).toBe("completed");
      expect(Number(body["steps_used"])).toBeGreaterThanOrEqual(1);
    } finally {
      await app.close();
    }

    const args = parseCliArgs([
      "serve",
      "--host",
      "0.0.0.0",
      "--port",
      "8090",
      "--sqlite-path",
      "/tmp/h.db",
    ]);
    expect(args.command).toBe("serve");
    expect(args.optHost).toBe("0.0.0.0");
    expect(args.optPort).toBe(8090);
    expect(args.sqlitePath).toBe("/tmp/h.db");
  });
});
