/**
 * Wave 2 (W2-04): Default boot smoke test & Docker env alignment for MeowVoice.
 */

import { MeowBaseSettings } from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";

import { createApp } from "../src/api/app.js";
import { VoiceSettings } from "../src/config.js";

describe("Default Boot Smoke & Docker Env Alignment", () => {
  const savedEnv = {
    MEOWRAG_URL: process.env["MEOWRAG_URL"],
    MEOWWIKI_URL: process.env["MEOWWIKI_URL"],
    MEOWFLOW_URL: process.env["MEOWFLOW_URL"],
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  it("VoiceSettings inherits MeowBaseSettings, honors shared Compose env vars & boots cleanly", async () => {
    process.env["MEOWRAG_URL"] = "http://meowrag:8000";
    process.env["MEOWWIKI_URL"] = "http://meowwiki:8020";
    process.env["MEOWFLOW_URL"] = "http://meowflow:8010";

    const settings = new VoiceSettings();
    expect(settings).toBeInstanceOf(MeowBaseSettings);
    expect(settings.meowrag_url).toBe("http://meowrag:8000");
    expect(settings.meowwiki_url).toBe("http://meowwiki:8020");
    expect(settings.meowflow_url).toBe("http://meowflow:8010");
    expect(settings.allowed_hosts).toContain("meowvoice");

    const app = createApp();
    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowvoice:8030" },
      });
      expect(hz.statusCode).toBe(200);
      expect((hz.json() as Record<string, unknown>)["status"]).toBe("ok");

      const rz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowvoice:8030" },
      });
      expect(rz.statusCode).toBe(200);
      expect((rz.json() as Record<string, unknown>)["ready"]).toBe(true);

      const sess = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: {
          host: "meowvoice:8030",
          authorization: `Bearer ${settings.auth_bearer_token}`,
        },
        payload: { direction: "webrtc", tenant_id: "org-smoke", prompt: "hello" },
      });
      expect(sess.statusCode).toBe(200);
      const body = sess.json() as Record<string, unknown>;
      expect("run_id" in body).toBe(true);
      expect("session_id" in (body["session"] as Record<string, unknown>)).toBe(true);
    } finally {
      await app.close();
    }
  });
});
