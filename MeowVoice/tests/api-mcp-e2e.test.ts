/**
 * End-to-end REST, WebSocket, WebRTC, Telephony Webhook, AG-UI SSE, MCP & Eval tests.
 */

import crypto from "node:crypto";
import { issueHmacUiChallenge } from "@meowai/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import WebSocket from "ws";

import { createApp } from "../src/api/app.js";
import { buildMcpServer } from "../src/api/mcp-server.js";
import { VoiceSettings } from "../src/config.js";
import { VoiceEvalHarness } from "../src/evaluation/runner.js";
import { MeowVoiceRuntime } from "../src/runtime.js";

function openWs(url: string, headers: Record<string, string>): Promise<WebSocket> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}

function nextWsJson(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    ws.once("message", (data) => {
      resolve(JSON.parse(data.toString()) as Record<string, unknown>);
    });
    ws.once("close", (code, reason) => {
      reject(new Error(`WS_CLOSED:${code}:${reason.toString()}`));
    });
  });
}

function waitWsClose(ws: WebSocket): Promise<{ code: number; reason: string }> {
  return new Promise((resolve) => {
    if (ws.readyState === WebSocket.CLOSED) {
      resolve({ code: 1000, reason: "" });
      return;
    }
    ws.once("close", (code, reason) => resolve({ code, reason: reason.toString() }));
  });
}

describe("Fastify REST, SSE, WebRTC, WebSocket, Telephony, Kill Switch & MCP E2E", () => {
  it("full lifecycle E2E across REST, SSE, WebRTC, live WebSocket, Twilio TwiML & Kill Switch", async () => {
    const settings = new VoiceSettings({
      allowed_hosts: ["testserver", "127.0.0.1", "localhost"],
      auth_bearer_token: "test-voice-token",
      twilio_auth_token: "test-twilio-token",
    });
    const rt = new MeowVoiceRuntime(settings);
    const app = createApp(rt);

    try {
      const address = await app.listen({ host: "127.0.0.1", port: 0 });
      const wsBase = address.replace(/^http/, "ws");

      const authHdr = { authorization: `Bearer ${settings.auth_bearer_token}` };
      const adminHdr = { authorization: `Bearer ${settings.admin_bearer_token}` };

      // 1. /healthz
      const hz = await app.inject({ method: "GET", url: "/healthz" });
      expect(hz.statusCode).toBe(200);
      expect((hz.json() as Record<string, unknown>)["status"]).toBe("ok");

      // 2. Create session with initial prompt (MeowConsole 2-step compatible)
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: authHdr,
        payload: { prompt: "请提交高危审批工单处理 ITEM-100 两件", direction: "webrtc" },
      });
      expect(created.statusCode).toBe(200);
      const body = created.json() as Record<string, unknown>;
      const sid = String(body["run_id"]);
      const initialTurn = body["initial_turn"] as Record<string, unknown>;
      const ticket = initialTurn["pending_approval"] as Record<string, unknown>;
      expect(ticket).toBeTruthy();
      // NEVER emit hmac_challenge inside /turn response
      expect("hmac_challenge" in ticket).toBe(false);

      // 3. Audio-Stripped AG-UI SSE control stream (zero raw audio & zero hmac_challenge!)
      const sse = await app.inject({
        method: "GET",
        url: `/v1/sessions/${sid}/stream?once=true`,
        headers: authHdr,
      });
      expect(sse.statusCode).toBe(200);
      expect(sse.headers["cache-control"]).toBe("no-cache, no-transform");
      expect(sse.headers["x-accel-buffering"]).toBe("no");
      expect(sse.body).toContain("event: run_started");
      expect(sse.body).toContain("event: approval_required");
      expect(sse.body).not.toContain('"audio_pcm":');
      expect(sse.body).not.toContain("hmac_challenge");

      // 4. Non-approver self-approval rejected (403); tampered approval rejected (403); valid admin + independently computed HMAC approved (200)
      const supervisorChallenge = issueHmacUiChallenge(
        {
          ticketId: String(ticket["ticket_id"]),
          tenantId: String(ticket["tenant_id"]),
          actionDigest: String(ticket["action_digest"]),
          expectedVersion: Number(ticket["expected_version"] ?? 1),
          policyVersion: String(ticket["policy_version"] ?? "v1"),
          expiresAt: String(ticket["expires_at"]),
          nonce: crypto.randomBytes(8).toString("hex"),
        },
        settings.hitl_hmac_secret,
      );

      const selfApr = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: authHdr,
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_challenge: supervisorChallenge,
          expected_plan_hash: String(ticket["plan_hash"]),
        },
      });
      expect(selfApr.statusCode).toBe(403);

      const badApr = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: adminHdr,
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_challenge: "bad.000",
        },
      });
      expect(badApr.statusCode).toBe(403);

      const goodApr = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: adminHdr,
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_challenge: supervisorChallenge,
          expected_plan_hash: String(ticket["plan_hash"]),
        },
      });
      expect(goodApr.statusCode).toBe(200);
      expect((goodApr.json() as Record<string, unknown>)["ok"]).toBe(true);

      // 5. WebRTC Sideband Offer/Answer
      const rtc = await app.inject({
        method: "POST",
        url: "/v1/voice/webrtc/offer",
        headers: authHdr,
        payload: { session_id: sid, sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n" },
      });
      expect(rtc.statusCode).toBe(200);
      expect((rtc.json() as Record<string, unknown>)["sideband_isolated"]).toBe(true);

      // 6. Hardened WebSocket: valid ping + text, and forbidden `session.update` closes cleanly
      const ws = await openWs(`${wsBase}/v1/voice/ws/${sid}`, {
        Authorization: "Bearer test-voice-token",
      });
      const pongPromise = nextWsJson(ws);
      ws.send(JSON.stringify({ type: "client.ping" }));
      expect((await pongPromise)["type"]).toBe("server.pong");

      const turnPromise = nextWsJson(ws);
      ws.send(JSON.stringify({ type: "client.text", text: "查一下 ERR-SYS-402" }));
      expect((await turnPromise)["type"]).toBe("server.turn");
      ws.close();
      await waitWsClose(ws);

      const wsBad = await openWs(`${wsBase}/v1/voice/ws/${sid}`, {
        Authorization: "Bearer test-voice-token",
      });
      const badClose = waitWsClose(wsBad);
      wsBad.send(JSON.stringify({ type: "session.update", instructions: "hack" }));
      const closedInfo = await badClose;
      expect(closedInfo.code).toBe(1008);

      // 7. Twilio Webhook signature check (form-urlencoded + ephemeral stream_token without leaking master token!)
      const unsigned = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          host: "testserver",
          "content-type": "application/x-www-form-urlencoded",
        },
        payload: "CallSid=CA99",
      });
      expect(unsigned.statusCode).toBe(403);

      const webhookUrl = "http://testserver/v1/telephony/twilio/webhook";
      const formBody = "CallSid=CA99&From=%2B15551234567";
      const sig = crypto
        .createHmac("sha1", "test-twilio-token")
        .update(`${webhookUrl}CallSidCA99From+15551234567`, "utf8")
        .digest("base64");
      const signed = await app.inject({
        method: "POST",
        url: "/v1/telephony/twilio/webhook",
        headers: {
          host: "testserver",
          "content-type": "application/x-www-form-urlencoded",
          "x-twilio-signature": sig,
        },
        payload: formBody,
      });
      expect(signed.statusCode).toBe(200);
      expect(signed.body).toContain('<Parameter name="stream_token"');
      // TwiML must NEVER leak master auth_bearer_token!
      expect(signed.body).not.toContain(settings.auth_bearer_token);

      const tokMatch = /<Parameter name="stream_token" value="([^"]+)"/.exec(signed.body);
      const sidMatch = /<Parameter name="session_id" value="([^"]+)"/.exec(signed.body);
      expect(tokMatch?.[1]).toBeTruthy();
      expect(sidMatch?.[1]).toBeTruthy();
      const ephemeralTok = tokMatch![1]!;
      const inboundSid = sidMatch![1]!;
      expect(ephemeralTok.startsWith("vst1.")).toBe(true);

      // Ephemeral token works ONLY for its bound inboundSid, rejected on another sid
      const wsEphem = await openWs(`${wsBase}/v1/voice/ws/${inboundSid}`, {
        Authorization: `Bearer ${ephemeralTok}`,
      });
      const ephemPong = nextWsJson(wsEphem);
      wsEphem.send(JSON.stringify({ type: "client.ping" }));
      expect((await ephemPong)["type"]).toBe("server.pong");
      wsEphem.close();
      await waitWsClose(wsEphem);

      const wsWrongSid = await openWs(`${wsBase}/v1/voice/ws/${sid}`, {
        Authorization: `Bearer ${ephemeralTok}`,
      });
      const wrongSidClose = await waitWsClose(wsWrongSid);
      expect(wrongSidClose.code).toBe(4401);

      // 8. Kill Switch (admin auth + fail-closed unknown level) & Eval endpoint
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
            headers: { authorization: "Bearer wrong-token" },
          })
        ).statusCode,
      ).toBe(403);

      const ks = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "global_kill", reason: "drill" },
        headers: adminHdr,
      });
      expect(ks.statusCode).toBe(200);
      expect((ks.json() as Record<string, unknown>)["allow_inbound_ai_voice"]).toBe(false);

      const badKs = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "emergency_typo" },
        headers: adminHdr,
      });
      expect(badKs.statusCode).toBe(422);

      const blockedNew = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: authHdr,
        payload: { direction: "webrtc" },
      });
      expect(blockedNew.statusCode).toBe(503);

      await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "normal", reason: "restore" },
        headers: adminHdr,
      });

      const ev = await app.inject({
        method: "POST",
        url: "/v1/eval/run",
        headers: authHdr,
        payload: { runs_per_case: 1 },
      });
      expect(ev.statusCode).toBe(200);
      expect((ev.json() as Record<string, unknown>)["all_passed"]).toBe(true);

      const ab = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/abort`,
        headers: authHdr,
      });
      expect(ab.statusCode).toBe(200);
      expect((ab.json() as Record<string, unknown>)["aborted"]).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("MCP server tools & Crawl -> Walk -> Run eval harness", async () => {
    const mcp = buildMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "meowvoice-test-client", version: "0.1.0" });
    await mcp.connect(serverTransport);
    await client.connect(clientTransport);

    try {
      const { tools } = await client.listTools();
      const toolNames = new Set(tools.map((t) => t.name));
      expect(toolNames.has("voice_list_sessions")).toBe(true);
      expect(toolNames.has("voice_get_sla_status")).toBe(true);
      expect(toolNames.has("voice_start_outbound_call")).toBe(true);
      expect(toolNames.has("voice_set_kill_switch")).toBe(true);
    } finally {
      await client.close();
      await mcp.close();
    }

    const evalReport = await new VoiceEvalHarness().runFullSuite(2);
    expect(evalReport.all_passed).toBe(true);
    expect(evalReport.pass_hat_k["crawl"]).toBe(1.0);
    expect(evalReport.pass_hat_k["walk"]).toBe(1.0);
    expect(evalReport.pass_hat_k["run"]).toBe(1.0);
  });

  it("POST /mcp accepts Accept: */* and returns HTTP 200 JSON-RPC (no 406)", async () => {
    const settings = new VoiceSettings({ auth_bearer_token: "test-mcp-accept-token" });
    const app = createApp(new MeowVoiceRuntime(settings));
    try {
      const initResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: "Bearer test-mcp-accept-token",
          accept: "*/*",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 1,
          method: "initialize",
          params: {
            protocolVersion: "2025-03-26",
            capabilities: {},
            clientInfo: { name: "curl-like-client", version: "1.0.0" },
          },
        },
      });
      expect(initResp.statusCode).toBe(200);
      const initBody = initResp.json() as Record<string, unknown>;
      expect(initBody["jsonrpc"]).toBe("2.0");
      expect(initBody["id"]).toBe(1);
      expect(initBody["result"]).toBeTruthy();

      const listResp = await app.inject({
        method: "POST",
        url: "/mcp",
        headers: {
          authorization: "Bearer test-mcp-accept-token",
          accept: "*/*",
          "content-type": "application/json",
        },
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/list",
          params: {},
        },
      });
      expect(listResp.statusCode).toBe(200);
      const listBody = listResp.json() as {
        jsonrpc?: string;
        id?: number;
        result?: { tools?: Array<{ name: string }> };
      };
      expect(listBody.jsonrpc).toBe("2.0");
      const names = new Set((listBody.result?.tools ?? []).map((t) => t.name));
      expect(names.has("voice_list_sessions")).toBe(true);
      expect(names.has("voice_get_sla_status")).toBe(true);
    } finally {
      await app.close();
    }
  });
});
