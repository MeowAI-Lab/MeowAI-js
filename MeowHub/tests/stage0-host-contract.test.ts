/**
 * Stage 0: Unified Harness Host Container Contract (Same-Image Contract) tests.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { verifyReleaseBundlePinnedForProduction } from "@meowai/core";
import { afterEach, describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { HubSettings } from "../src/config.js";
import {
  assertLiveApiCallsAllowed,
  GracefulShutdownCoordinator,
  isLiveApiCallsEnabled,
} from "../src/lifecycle.js";
import { HarnessKind } from "../src/models.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";
import { MeowHubRuntime } from "../src/runtime.js";
import { SqliteHubStore } from "../src/storage/index.js";

describe("Stage 0: Same-Image Host Contract", () => {
  const savedEnv: Record<string, string | undefined> = {};
  const trackedKeys = [
    "PORT",
    "MEOWHUB_CONTROL_PORT",
    "RUN_LIVE_API_CALLS",
    "MEOWHUB_RUN_LIVE_API_CALLS",
  ];

  const snapshotEnv = () => {
    for (const k of trackedKeys) {
      if (!(k in savedEnv)) savedEnv[k] = process.env[k];
    }
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    for (const k of Object.keys(savedEnv)) delete savedEnv[k];
  });

  it("listens on PORT env var by default when MEOWHUB_CONTROL_PORT is unset", () => {
    snapshotEnv();
    delete process.env["MEOWHUB_CONTROL_PORT"];
    process.env["PORT"] = "9123";
    const s = new HubSettings();
    expect(s.control_port).toBe(9123);
  });

  it("exposes GET /health distinguishing liveness vs readiness and flips readiness to 503 on draining", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const adminHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const healthy = await app.inject({
        method: "GET",
        url: "/health?check=readiness",
      });
      expect(healthy.statusCode).toBe(200);
      // Untrusted Pod-IP Host header is blocked on /health (only /healthz & /readyz are K8s-exempt)
      const untrustedHealth = await app.inject({
        method: "GET",
        url: "/health?check=readiness",
        headers: { host: "10.244.1.2:8040" },
      });
      expect(untrustedHealth.statusCode).toBe(403);
      const hBody = healthy.json() as Record<string, unknown>;
      expect(hBody["liveness"]).toBe("ok");
      expect(hBody["readiness"]).toBe("ready");
      expect(hBody["ready"]).toBe(true);

      // Dynamic ReleaseBundle passes production pinned digest check
      const healthz = (await app.inject({ method: "GET", url: "/healthz" })).json() as Record<
        string,
        unknown
      >;
      const bundle = healthz["release_bundle"] as ReturnType<MeowHubRuntime["buildReleaseBundle"]>;
      expect(() => verifyReleaseBundlePinnedForProduction(bundle)).not.toThrow();

      // Flip readiness unhealthy on SIGTERM draining
      rt.shutdown.markDraining("sigterm_test");

      // Liveness remains 200, readiness probe flips to 503
      const livenessRes = await app.inject({ method: "GET", url: "/health?check=liveness" });
      expect(livenessRes.statusCode).toBe(200);
      expect((livenessRes.json() as Record<string, unknown>)["liveness"]).toBe("ok");
      expect((livenessRes.json() as Record<string, unknown>)["ready"]).toBe(false);

      const readinessRes = await app.inject({ method: "GET", url: "/health?check=readiness" });
      expect(readinessRes.statusCode).toBe(503);

      const readyzRes = await app.inject({ method: "GET", url: "/readyz" });
      expect(readyzRes.statusCode).toBe(503);

      // New sessions & streams rejected with 503 SERVICE_DRAINING
      const createRes = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: adminHdr,
        payload: { harness_kind: HarnessKind.SCRIPTED },
      });
      expect(createRes.statusCode).toBe(503);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("graceful SIGTERM drain waits for in-flight SSE stream and flushes SQLite checkpoints", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-stage0-drain-"));
    const dbPath = path.join(tmpDir, "hub.sqlite");
    const rt = new MeowHubRuntime(new HubSettings({ sqlite_path: dbPath }), {
      sync_external_proxy: false,
    });
    try {
      const rec = await rt.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
      let releaseStream!: () => void;
      const streamGate = new Promise<void>((resolve) => {
        releaseStream = resolve;
      });
      let streamStarted!: () => void;
      const startedPromise = new Promise<void>((resolve) => {
        streamStarted = resolve;
      });

      const inflight = rt.shutdown.trackStream(async () => {
        streamStarted();
        await streamGate;
        return "sse_done";
      });
      await startedPromise;
      expect(rt.shutdown.totalInflight).toBe(1);

      const drainPromise = rt.shutdown.drainAndFlush({
        reason: "sigterm_received",
        timeoutSeconds: 2.0,
      });
      expect(rt.shutdown.isDraining).toBe(true);

      // Complete in-flight SSE stream
      releaseStream();
      expect(await inflight).toBe("sse_done");
      const report = await drainPromise;
      expect(report.draining).toBe(true);
      expect(report.timed_out).toBe(false);
      expect(report.remaining_inflight).toBe(0);
      expect(report.flushed).toBe(true);

      // Verify checkpoint durability across reopen
      rt.close();
      const reopened = new SqliteHubStore(dbPath);
      try {
        const snap = reopened.getSessionSnapshot(rec.session_id, { orgId: "org-default" });
        expect(snap).not.toBeNull();
        expect(snap?.["session_id"]).toBe(rec.session_id);
        const frames = reopened.listEventFrames(rec.session_id, { orgId: "org-default" });
        expect(frames.length).toBeGreaterThanOrEqual(1);
      } finally {
        reopened.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces streaming body size limit (413) on both control plane (:8040) and egress proxy (:8041)", async () => {
    const settings = new HubSettings({ max_request_body_bytes: 1024 });
    const rt = new MeowHubRuntime(settings, { sync_external_proxy: false });
    const ctrl = createControlApp(rt);
    const proxyShutdown = new GracefulShutdownCoordinator();
    const proxy = createEgressProxyApp({
      dns_guard: rt.dns_guard,
      broker: rt.broker,
      redactor: rt.dlp,
      control_token: settings.admin_bearer_token,
      tunnel_tokens: ["mht_limit_test"],
      max_request_body_bytes: 1024,
      shutdown: proxyShutdown,
    });
    try {
      const oversized = JSON.stringify({ prompt: "x".repeat(2048) });
      const ctrlRes = await ctrl.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: {
          authorization: `Bearer ${settings.admin_bearer_token}`,
          "content-type": "application/json",
        },
        payload: oversized,
      });
      expect(ctrlRes.statusCode).toBe(413);

      const proxyRes = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: {
          "x-meowhub-tunnel-token": "mht_limit_test",
          "content-type": "application/json",
        },
        payload: JSON.stringify({
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          body_text: "y".repeat(2048),
        }),
      });
      expect(proxyRes.statusCode).toBe(413);

      // Egress proxy /health also flips readiness to 503 on drain
      proxyShutdown.markDraining("proxy_sigterm");
      const proxyHealth = await proxy.inject({
        method: "GET",
        url: "/health?check=readiness",
      });
      expect(proxyHealth.statusCode).toBe(503);
      const proxyFwdDraining = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: { "x-meowhub-tunnel-token": "mht_limit_test" },
        payload: { method: "GET", url: "https://api.openai.com/v1/models" },
      });
      expect(proxyFwdDraining.statusCode).toBe(503);
    } finally {
      await ctrl.close();
      await proxy.close();
      rt.close();
    }
  });

  it("defaults RUN_LIVE_API_CALLS to false and blocks live paid API calls unless opted in", () => {
    snapshotEnv();
    delete process.env["RUN_LIVE_API_CALLS"];
    delete process.env["MEOWHUB_RUN_LIVE_API_CALLS"];
    expect(isLiveApiCallsEnabled()).toBe(false);
    expect(() => assertLiveApiCallsAllowed({ operation: "paid_llm_probe" })).toThrow(
      /LIVE_API_CALLS_DISABLED_BY_DEFAULT/,
    );
    expect(isLiveApiCallsEnabled(true)).toBe(true);
    expect(() => assertLiveApiCallsAllowed({ explicit: true })).not.toThrow();
  });
});
