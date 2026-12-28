/**
 * Wave 2 (W2-04): Default boot smoke test for MeowGate (zero injected fakes).
 */

import { MeowBaseSettings } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { runCli } from "../../src/cli.js";
import { GateSettings } from "../../src/index.js";
import { createApp, issueGateBearerToken } from "../../src/server-entry.js";

describe("Default boot smoke test", () => {
  it("boots cleanly with default app, docker host, repeated /v1/route and CLI info", async () => {
    expect(new GateSettings()).toBeInstanceOf(MeowBaseSettings);
    const app = createApp();
    const tok = issueGateBearerToken({ tenantId: "tenant_smoke", userId: "u1" });
    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowgate:8095" },
      });
      expect(hz.statusCode).toBe(200);
      expect(hz.json()["status"]).toBe("ok");
      expect("kill_switch" in (hz.json() as Record<string, unknown>)).toBe(true);

      const rz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowgate:8095" },
      });
      expect(rz.statusCode).toBe(200);
      expect(rz.json()["ready"]).toBe(true);

      // Repeated calls on default createApp() MUST never hit 500 ScriptedGateway exhausted!
      for (let idx = 0; idx < 5; idx += 1) {
        const r = await app.inject({
          method: "POST",
          url: "/v1/route",
          headers: {
            host: "meowgate:8095",
            authorization: `Bearer ${tok}`,
          },
          payload: { text: `Standard operational inquiry #${idx}` },
        });
        expect(r.statusCode).toBe(200);
        expect("target" in (r.json() as Record<string, unknown>)).toBe(true);
      }
    } finally {
      await app.close();
    }

    expect(await runCli(["info"])).toBe(0);
  });
});
