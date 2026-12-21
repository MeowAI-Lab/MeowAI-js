/**
 * Wave 2 (W2-04): Default boot smoke test & Docker env alignment for MeowHub (:8040/:8041).
 */

import { MeowBaseSettings } from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { HubSettings } from "../src/config.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";

describe("Default Boot Smoke & Docker Env Alignment", () => {
  const saved = {
    MEOWHARNESS_URL: process.env["MEOWHARNESS_URL"],
    MEOWRAG_URL: process.env["MEOWRAG_URL"],
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it("HubSettings inherits MeowBaseSettings, honors Compose env vars & boots dual-port apps", async () => {
    process.env["MEOWHARNESS_URL"] = "http://meowharness:8090";
    process.env["MEOWRAG_URL"] = "http://meowrag:8000";
    const settings = new HubSettings();
    expect(settings).toBeInstanceOf(MeowBaseSettings);
    expect(settings.meowharness_url).toBe("http://meowharness:8090");
    expect(settings.meowrag_url).toBe("http://meowrag:8000");

    const ctrl = createControlApp();
    const proxy = createEgressProxyApp();
    try {
      const hz = await ctrl.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowhub:8040" },
      });
      expect(hz.statusCode).toBe(200);
      expect((hz.json() as Record<string, unknown>)["status"]).toBe("ok");

      const rz = await ctrl.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowhub:8040" },
      });
      expect(rz.statusCode).toBe(200);
      expect((rz.json() as Record<string, unknown>)["ready"]).toBe(true);

      const phz = await proxy.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowhub-proxy:8041" },
      });
      expect(phz.statusCode).toBe(200);
    } finally {
      await ctrl.close();
      await proxy.close();
    }
  });
});
