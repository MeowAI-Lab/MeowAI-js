/**
 * Wave 2 (W2-04) & Wave B/C: HTTP security negative tests for MeowVoice.
 */

import crypto from "node:crypto";
import { describe, expect, it } from "vitest";
import WebSocket from "ws";

import { createApp } from "../src/api/app.js";
import { VoiceSettings } from "../src/config.js";
import { MeowVoiceRuntime } from "../src/runtime.js";

function waitWsClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve, reject) => {
    ws.once("close", (code, reason) => resolve({ code, reason: reason.toString() }));
    ws.once("error", reject);
  });
}

function openWs(url: string, headers: Record<string, string>): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}

describe("HTTP Security Negative Gates", () => {
  it("rejects anonymous/non-admin kill-switch, unknown kill-switch level & forged Twilio webhook", async () => {
    const app = createApp();
    try {
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(401);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
            headers: { authorization: "Bearer meowvoice-dev-token" },
          })
        ).statusCode,
      ).toBe(403);

      const bad = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "emergency_stop_invalid" },
        headers: { authorization: "Bearer meowvoice-dev-admin-token" },
      });
      expect(bad.statusCode).toBe(422);

      const badHook = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "x-twilio-signature": "forged_invalid_sig",
        },
        payload: "CallSid=CA_forged_1&From=%2B15550001111",
      });
      expect(badHook.statusCode).toBe(403);
    } finally {
      await app.close();
    }
  });

  it("Wave B: /metrics & tenant rate limit 429", async () => {
    const app = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        const res = await app.inject({
          method: "GET",
          url: "/v1/sessions",
          headers: {
            "x-tenant-id": "rl-v1",
            authorization: "Bearer meowvoice-dev-token",
          },
        });
        expect(res.statusCode).toBe(200);
      }
      const throttled = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: {
          "x-tenant-id": "rl-v1",
          authorization: "Bearer meowvoice-dev-token",
        },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);

      const metrics = await app.inject({ method: "GET", url: "/metrics" });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_kill_switch_active");
      expect(metrics.body).toContain("meow_rate_limit_rejected_total");
    } finally {
      await app.close();
    }
  });

  it("Wave C: /mcp unauthenticated & forged Bearer returns 401 with WWW-Authenticate", async () => {
    const app = createApp();
    try {
      const anon = await app.inject({
        method: "POST",
        url: "/mcp",
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(anon.statusCode).toBe(401);
      expect(anon.headers["www-authenticate"]).toBeTruthy();

      const forged = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { authorization: "Bearer wrong-voice-token" },
        payload: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      });
      expect(forged.statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it("rate-limits unauthenticated /mcp floods with 429 before Bearer auth", async () => {
    const app = createApp(null, { rateLimitRpm: 2 });
    try {
      for (let i = 0; i < 2; i += 1) {
        const res = await app.inject({
          method: "POST",
          url: "/mcp",
          headers: { "x-tenant-id": "anon-flood" },
          payload: { jsonrpc: "2.0", id: i + 1, method: "tools/list" },
        });
        expect(res.statusCode).toBe(401);
      }
      const throttled = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: { "x-tenant-id": "anon-flood" },
        payload: { jsonrpc: "2.0", id: 3, method: "tools/list" },
      });
      expect(throttled.statusCode).toBe(429);
      expect(Number(throttled.headers["retry-after"])).toBeGreaterThanOrEqual(1);
    } finally {
      await app.close();
    }
  });

  it("enforces WS rate-limiting with close code 4429 and increments Prometheus counter", async () => {
    const settings = new VoiceSettings({ auth_bearer_token: "ws-rl-token" });
    const rt = new MeowVoiceRuntime(settings);
    const ctx = await rt.createSession({ direction: "webrtc" });
    const app = createApp(rt, { rateLimitRpm: 2 });

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const wsBase = address.replace(/^http/, "ws");
      const headers = {
        Authorization: "Bearer ws-rl-token",
        "x-tenant-id": "ws-tenant-rl",
      };

      for (let i = 0; i < 2; i += 1) {
        const ws = await openWs(`${wsBase}/v1/voice/ws/${ctx.session_id}`, headers);
        ws.close();
        await waitWsClose(ws);
      }

      const wsBlocked = new WebSocket(`${wsBase}/v1/voice/ws/${ctx.session_id}`, { headers });
      const closed = await waitWsClose(wsBlocked);
      expect(closed.code).toBe(4429);
      expect(closed.reason).toBe("RATE_LIMIT_EXCEEDED");

      const metrics = await app.inject({ method: "GET", url: "/metrics" });
      expect(metrics.statusCode).toBe(200);
      expect(metrics.body).toContain("meow_rate_limit_rejected_total");
    } finally {
      await app.close();
    }
  });

  it("webhook accepts non-JSON / arbitrary content-types without 415/400 and sanitizes x-forwarded-proto", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const pubSpki = publicKey.export({ format: "der", type: "spki" });
    const pubRaw32Hex = pubSpki.subarray(pubSpki.length - 32).toString("hex");
    const settings = new VoiceSettings({
      allowed_hosts: ["testserver", "127.0.0.1"],
      twilio_auth_token: "test-twilio-proto-token",
      telnyx_public_key_hex: pubRaw32Hex,
    });
    const app = createApp(new MeowVoiceRuntime(settings));
    try {
      // Arbitrary binary / non-JSON content-type must reach signature verification (not 415/400)
      const nowTs = String(Math.floor(Date.now() / 1000));
      const rawPayload = Buffer.from("raw-non-json-webhook-body", "utf8");
      const telnyxSig = crypto
        .sign(null, Buffer.concat([Buffer.from(`${nowTs}|`, "utf8"), rawPayload]), privateKey)
        .toString("base64");
      const okOctet = await app.inject({
        method: "POST",
        url: "/v1/telephony/telnyx/webhook",
        headers: {
          host: "testserver",
          "content-type": "application/octet-stream",
          "telnyx-timestamp": nowTs,
          "telnyx-signature-ed25519": telnyxSig,
        },
        payload: rawPayload,
      });
      expect(okOctet.statusCode).toBe(200);

      // Invalid JSON under application/json must not prematurely fail with 400
      const badJsonUnsigned = await app.inject({
        method: "POST",
        url: "/v1/telephony/telnyx/webhook",
        headers: {
          host: "testserver",
          "content-type": "application/json",
          "telnyx-timestamp": nowTs,
          "telnyx-signature-ed25519": "invalid",
        },
        payload: "{not-json",
      });
      expect(badJsonUnsigned.statusCode).toBe(403);

      // x-forwarded-proto: "https, http" sanitizes to "https"; malicious proto falls back to "http"
      const formBody = "CallSid=CA77";
      const httpsSig = crypto
        .createHmac("sha1", "test-twilio-proto-token")
        .update("https://testserver/v1/telephony/twilio/webhookCallSidCA77", "utf8")
        .digest("base64");
      const multiProto = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          host: "testserver",
          "x-forwarded-proto": "https, http",
          "content-type": "application/x-www-form-urlencoded",
          "x-twilio-signature": httpsSig,
        },
        payload: formBody,
      });
      expect(multiProto.statusCode).toBe(200);

      const httpSig = crypto
        .createHmac("sha1", "test-twilio-proto-token")
        .update("http://testserver/v1/telephony/twilio/webhookCallSidCA77", "utf8")
        .digest("base64");
      const badProto = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          host: "testserver",
          "x-forwarded-proto": "javascript://evil",
          "content-type": "application/x-www-form-urlencoded",
          "x-twilio-signature": httpSig,
        },
        payload: formBody,
      });
      expect(badProto.statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });
});
