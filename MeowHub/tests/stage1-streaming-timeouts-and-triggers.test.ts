/**
 * Stage 1.1 & 1.3 Tests: SSE Anti-Buffering/Escaping/Heartbeat/Chunk-Idle, Cross-Replica Last-Event-ID,
 * Four-Layer Timeout Policy, Nginx Template, Cron Self-Contained /trigger & /pubsub dry_run=true.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { extractRateLimitTenant } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { createNorthboundTimeoutPolicy, HubSettings } from "../src/config.js";
import { HarnessKind } from "../src/models.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("Stage 1.1 & 1.3: Streaming, Timeouts, Trusted Proxies & Dual Triggers", () => {
  it("enforces four-layer timeout hierarchy, trustedProxies XFF extraction, and Nginx anti-buffering template", () => {
    expect(() =>
      createNorthboundTimeoutPolicy({ turn_deadline_s: 120, outer_proxy_timeout_s: 120 }),
    ).toThrow(/TIMEOUT_INVARIANT_VIOLATION/);
    expect(() =>
      createNorthboundTimeoutPolicy({ ttft_header_timeout_s: 60, reasoning_ttft_timeout_s: 30 }),
    ).toThrow(/TIMEOUT_INVARIANT_VIOLATION/);

    const valid = createNorthboundTimeoutPolicy();
    expect(valid.outer_proxy_timeout_s).toBeGreaterThan(valid.turn_deadline_s);

    expect(
      extractRateLimitTenant({ "x-forwarded-for": "203.0.113.9, 10.0.0.5" }, "10.0.0.5", {
        trustedProxies: new Set(["10.0.0.5"]),
      }),
    ).toBe("ip:203.0.113.9");
    expect(
      extractRateLimitTenant({ "x-forwarded-for": "198.51.100.77" }, "192.0.2.10", {
        trustedProxies: new Set(["10.0.0.5"]),
      }),
    ).toBe("ip:192.0.2.10");

    const nginxPath = path.resolve(import.meta.dirname, "..", "deploy", "nginx.conf");
    const nginxConf = fs.readFileSync(nginxPath, "utf8");
    for (const directive of [
      "proxy_buffering off;",
      "proxy_cache off;",
      "gzip off;",
      "add_header X-Accel-Buffering no always;",
      "proxy_connect_timeout 5s;",
      "proxy_read_timeout 180s;",
      "/.well-known/agent-card.json",
    ]) {
      expect(nginxConf).toContain(directive);
    }
  });

  it("escapes Unicode line separators in SSE, supports agui_v1 format, cross-replica Last-Event-ID & keepalive/chunk-idle", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-stage1-replica-"));
    const dbPath = path.join(tmpDir, "hub_replica.sqlite");
    try {
      const rt1 = new MeowHubRuntime(new HubSettings({ sqlite_path: dbPath }), {
        sync_external_proxy: false,
      });
      const rec = await rt1.createHostedSession({ harness_kind: HarnessKind.SCRIPTED });
      const ev = rec.handle.emit("delta", { text: "line1\u2028line2\u2029line3\nend" });
      rt1.publishFrame(rec.session_id, rec.attribution.org_id, ev);
      rt1.flushCheckpoints();

      const sseConsole = rt1.formatAguiSse(rec.session_id, { wire_format: "console" });
      expect(sseConsole).not.toContain("\u2028");
      expect(sseConsole).not.toContain("\u2029");
      expect(sseConsole).toContain("\\u2028");
      expect(sseConsole).toContain("\\u2029");

      const sseAgui = rt1.formatAguiSse(rec.session_id, { wire_format: "agui_v1" });
      expect(sseAgui).toContain("event: RUN_STARTED");
      expect(sseAgui).toContain("event: TEXT_MESSAGE_CONTENT");
      rt1.state_store.close();

      // Replica #2 (cold memory, same SQLite WAL) resumes seamlessly via Last-Event-ID
      const rt2 = new MeowHubRuntime(new HubSettings({ sqlite_path: dbPath }), {
        sync_external_proxy: false,
      });
      const app2 = createControlApp(rt2);
      const adm = { authorization: `Bearer ${rt2.settings.admin_bearer_token}` };
      try {
        const resumed = await app2.inject({
          method: "GET",
          url: `/v1/sessions/${rec.session_id}/stream?wire_format=agui_v1`,
          headers: { ...adm, "last-event-id": "1" },
        });
        expect(resumed.statusCode).toBe(200);
        expect(resumed.headers["x-accel-buffering"]).toBe("no");
        expect(resumed.body).toContain("event: TEXT_MESSAGE_CONTENT");
        expect(resumed.body).not.toContain("event: RUN_STARTED");

        const followRes = await app2.inject({
          method: "GET",
          url: `/v1/sessions/${rec.session_id}/stream?follow=true&heartbeat_seconds=0.02&idle_timeout_seconds=0.08`,
          headers: { ...adm, "last-event-id": String(ev.seq) },
        });
        expect(followRes.statusCode).toBe(200);
        expect(followRes.body).toContain(": keepalive\n\n");
        expect(followRes.body).toContain("CHUNK_IDLE_TIMEOUT");
      } finally {
        await app2.close();
        rt2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces Cron Self-Contained /trigger and Pub/Sub dry_run=true default guards", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const adm = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const badCron = await app.inject({
        method: "POST",
        url: "/trigger",
        headers: adm,
        payload: { job_id: "nightly", prompt: "audit", session_id: "mhs_old" },
      });
      expect(badCron.statusCode).toBe(400);
      expect(String((badCron.json() as Record<string, unknown>)["detail"])).toContain(
        "CRON_MUST_BE_SELF_CONTAINED",
      );

      const l2Cron = await app.inject({
        method: "POST",
        url: "/trigger",
        headers: adm,
        payload: { job_id: "bad_l2", prompt: "mutate", tier: "L2_HIGH_RISK_WRITE" },
      });
      expect(l2Cron.statusCode).toBe(403);

      const ok1 = await app.inject({
        method: "POST",
        url: "/trigger",
        headers: adm,
        payload: { job_id: "hourly_health", prompt: "check", dry_run: true },
      });
      expect(ok1.statusCode).toBe(200);
      expect((ok1.json() as Record<string, unknown>)["enqueued"]).toBe(true);

      const ok2 = await app.inject({
        method: "POST",
        url: "/trigger",
        headers: adm,
        payload: { job_id: "hourly_health", prompt: "check", dry_run: true },
      });
      expect(ok2.statusCode).toBe(200);
      expect((ok2.json() as Record<string, unknown>)["deduplicated"]).toBe(true);

      const psDry = await app.inject({
        method: "POST",
        url: "/pubsub",
        headers: adm,
        payload: { event_id: "ev_1", topic: "alerts" },
      });
      expect(psDry.statusCode).toBe(200);
      expect((psDry.json() as Record<string, unknown>)["dry_run"]).toBe(true);
      expect((psDry.json() as Record<string, unknown>)["external_write_executed"]).toBe(false);

      const psEphemeral = await app.inject({
        method: "POST",
        url: "/pubsub",
        headers: adm,
        payload: { event_id: "ev_2", topic: "alerts", transport_kind: "redis_pubsub" },
      });
      expect(psEphemeral.statusCode).toBe(400);

      const psLiveDenied = await app.inject({
        method: "POST",
        url: "/pubsub",
        headers: adm,
        payload: { event_id: "ev_3", topic: "alerts", dry_run: false },
      });
      expect(psLiveDenied.statusCode).toBe(403);
    } finally {
      await app.close();
      rt.close();
    }

    const rtVerified = new MeowHubRuntime(
      new HubSettings({ pubsub_external_write_creds_verified: true }),
      { sync_external_proxy: false },
    );
    const appV = createControlApp(rtVerified);
    try {
      const psLiveOk = await appV.inject({
        method: "POST",
        url: "/pubsub",
        headers: { authorization: `Bearer ${rtVerified.settings.admin_bearer_token}` },
        payload: { event_id: "ev_4", topic: "alerts", dry_run: false },
      });
      expect(psLiveOk.statusCode).toBe(200);
      expect((psLiveOk.json() as Record<string, unknown>)["external_write_executed"]).toBe(true);
    } finally {
      await appV.close();
      rtVerified.close();
    }
  });
});
