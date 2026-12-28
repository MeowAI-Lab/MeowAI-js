/**
 * Wave 2 (W2-04): Default boot smoke test for MeowFlow (zero injected fakes).
 */

import { MeowBaseSettings } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { parseServeArgs } from "../../src/cli.js";
import { FlowSettings } from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

describe("Default boot smoke test", () => {
  it("boots cleanly with default settings, health/readyz, Docker host header, real workflow run, and CLI args", async () => {
    expect(new FlowSettings()).toBeInstanceOf(MeowBaseSettings);
    const app = createApp();
    try {
      const hz = await app.inject({
        method: "GET",
        url: "/healthz",
        headers: { host: "meowflow:8010" },
      });
      expect(hz.statusCode).toBe(200);
      expect(hz.json()["status"]).toBe("ok");

      const rz = await app.inject({
        method: "GET",
        url: "/readyz",
        headers: { host: "meowflow:8010" },
      });
      expect(rz.statusCode).toBe(200);
      expect(rz.json()["ready"]).toBe(true);

      const run = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: {
          host: "meowflow:8010",
          authorization: "Bearer dev-sales-token",
        },
        payload: { query: "Standard operational check" },
      });
      expect(run.statusCode).toBe(200);
      const body = run.json();
      expect(body["status"]).toBe("completed");
      expect(body["executed_nodes"]).toContain("intake");
    } finally {
      await app.close();
    }

    const parsed = parseServeArgs([
      "--host",
      "0.0.0.0",
      "--port",
      "8010",
      "--sqlite-path",
      "/tmp/f.db",
    ]);
    expect(parsed.host).toBe("0.0.0.0");
    expect(parsed.port).toBe(8010);
    expect(parsed.sqlitePath).toBe("/tmp/f.db");

    const eqParsed = parseServeArgs([
      "--host=127.0.0.1",
      "--port=9000",
      "--sqlite-path=/tmp/eq.db",
    ]);
    expect(eqParsed).toEqual({ host: "127.0.0.1", port: 9000, sqlitePath: "/tmp/eq.db" });
    expect(() => parseServeArgs(["--unknown-flag"])).toThrow(/Unknown CLI flag/);
    expect(() => parseServeArgs(["--port"])).toThrow(/Missing or invalid CLI flag/);
    expect(() => parseServeArgs(["--port", "notanint"])).toThrow(/Invalid --port/);
    expect(() => parseServeArgs(["--port=70000"])).toThrow(/Invalid --port/);
    expect(() => parseServeArgs(["0.0.0.0", "8010", "extra"])).toThrow(
      /Unexpected positional arguments/,
    );
    expect(parseServeArgs(["0.0.0.0", "9090"])).toMatchObject({ host: "0.0.0.0", port: 9090 });

    const prevSqlite = process.env["MEOWFLOW_SQLITE_PATH"];
    try {
      process.env["MEOWFLOW_SQLITE_PATH"] = "";
      expect(parseServeArgs([]).sqlitePath).toBe(".meowflow_state.db");
    } finally {
      if (prevSqlite === undefined) delete process.env["MEOWFLOW_SQLITE_PATH"];
      else process.env["MEOWFLOW_SQLITE_PATH"] = prevSqlite;
    }
  });

  it("enforces MEOWFLOW_ENVIRONMENT=production fail-closed validation and strict MEOWFLOW_PORT", () => {
    const savedKeys = [
      "MEOWFLOW_ENVIRONMENT",
      "MEOWFLOW_ENV",
      "MEOW_ENV",
      "MEOWFLOW_HMAC_SECRET",
      "MEOW_HMAC_SECRET",
      "MEOWFLOW_PORT",
    ] as const;
    const backup = new Map<string, string | undefined>(
      savedKeys.map((k) => [k, process.env[k]]),
    );
    try {
      for (const k of savedKeys) delete process.env[k];
      process.env["MEOWFLOW_ENVIRONMENT"] = "production";
      expect(() => new FlowSettings()).toThrow(/FAIL_CLOSED_SECRET_VIOLATION/);

      process.env["MEOWFLOW_HMAC_SECRET"] = "Pr0d!Str0ng#R4nd0m$Secret%Key^9876543210";
      const prodSettings = new FlowSettings();
      expect(prodSettings.environment).toBe("production");

      process.env["MEOWFLOW_PORT"] = "8080abc";
      expect(() => new FlowSettings()).toThrow(/INVALID_ENV_INT/);
    } finally {
      for (const [k, v] of backup.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });
});
