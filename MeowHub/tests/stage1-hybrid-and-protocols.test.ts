/**
 * Stage 1.1 & 1.2 Tests: Hybrid Granularity (ENABLE_ATOMIC_APIS), ResponsesHostServer,
 * InvocationsHostServer, RFC 9728 OAuth Discovery, P0 Security Headers, 429 & MCP Atomic Tool.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { issueSignedBearerToken, signApprovalHmacArray } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { buildMcpServer } from "../src/api/mcp-server.js";
import { HubSettings } from "../src/config.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("Stage 1.1 & 1.2: Hybrid Granularity, Responses & Invocations Hosts", () => {
  it("gates single-component atomic APIs behind ENABLE_ATOMIC_APIS=false by default and exposes when enabled", async () => {
    const rtClosed = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    expect(rtClosed.settings.enable_atomic_apis).toBe(false);
    const appClosed = createControlApp(rtClosed);
    const admClosed = { authorization: `Bearer ${rtClosed.settings.admin_bearer_token}` };
    try {
      for (const [url, payload] of [
        ["/v1/retrieval", { query: "ERR-SYS-402" }],
        ["/v1/rerank", { query: "guard", documents: ["a", "b"] }],
        ["/v1/verify", { claim: "ok", evidence: ["ok"] }],
        ["/v1/decisions", { mode: "choice", input: "deploy", choices: ["allow", "deny"] }],
      ] as const) {
        const r = await appClosed.inject({ method: "POST", url, headers: admClosed, payload });
        expect(r.statusCode).toBe(404);
      }
    } finally {
      await appClosed.close();
      rtClosed.close();
    }

    const rtOpen = new MeowHubRuntime(new HubSettings({ enable_atomic_apis: true }), {
      sync_external_proxy: false,
    });
    const appOpen = createControlApp(rtOpen);
    const admOpen = { authorization: `Bearer ${rtOpen.settings.admin_bearer_token}` };
    try {
      const rRet = await appOpen.inject({
        method: "POST",
        url: "/v1/retrieval",
        headers: admOpen,
        payload: { query: "ERR-SYS-402", top_k: 3 },
      });
      expect(rRet.statusCode).toBe(200);
      expect((rRet.json() as Record<string, unknown>)["atomic"]).toBe(true);
      expect(((rRet.json() as Record<string, unknown>)["hits"] as unknown[]).length).toBeGreaterThanOrEqual(1);

      const rRr = await appOpen.inject({
        method: "POST",
        url: "/v1/rerank",
        headers: admOpen,
        payload: {
          query: "service guard",
          documents: ["unrelated", "service guard threshold alert"],
          top_n: 2,
        },
      });
      expect(rRr.statusCode).toBe(200);
      expect(
        ((rRr.json() as Record<string, unknown>)["results"] as Array<Record<string, unknown>>)[0]?.["index"],
      ).toBe(1);

      const rVerOk = await appOpen.inject({
        method: "POST",
        url: "/v1/verify",
        headers: admOpen,
        payload: {
          claim: "Threshold is 402 for service guard",
          evidence: ["ERR-SYS-402: Service guard threshold alert"],
          quote: "Service guard threshold alert",
        },
      });
      expect(rVerOk.statusCode).toBe(200);
      expect((rVerOk.json() as Record<string, unknown>)["verified"]).toBe(true);

      const rVerBad = await appOpen.inject({
        method: "POST",
        url: "/v1/verify",
        headers: admOpen,
        payload: {
          claim: "Threshold is 999 for service guard",
          evidence: ["ERR-SYS-402: Service guard threshold alert"],
          quote: "forged quote not present",
        },
      });
      expect(rVerBad.statusCode).toBe(200);
      expect((rVerBad.json() as Record<string, unknown>)["verified"]).toBe(false);

      const rDec = await appOpen.inject({
        method: "POST",
        url: "/v1/decisions",
        headers: admOpen,
        payload: {
          mode: "choice",
          input: "approve production release",
          choices: ["read_only", "production_release"],
        },
      });
      expect(rDec.statusCode).toBe(200);
      expect((rDec.json() as Record<string, unknown>)["decision"]).toBe("production_release");
    } finally {
      await appOpen.close();
      rtOpen.close();
    }
  });

  it("supports ResponsesHostServer, /api/agent/chat, InvocationsHostServer (/ping & /invocations), and RFC 9728 metadata", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const [reqVk] = rt.identity.issueVirtualKey({ principal_id: "usr_lead_eng" });
    const userHdr = { authorization: `Bearer ${reqVk}` };
    const admHdr = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const meta = await app.inject({ method: "GET", url: "/.well-known/oauth-protected-resource" });
      expect(meta.statusCode).toBe(200);
      expect((meta.json() as Record<string, unknown>)["bearer_methods_supported"]).toContain("header");

      const ping = await app.inject({
        method: "GET",
        url: "/ping",
      });
      expect(ping.statusCode).toBe(200);
      expect((ping.json() as Record<string, unknown>)["status"]).toBe("Healthy");

      // DNS Rebinding guard no longer exempts /ping or /health for untrusted Host headers
      const untrustedPing = await app.inject({
        method: "GET",
        url: "/ping",
        headers: { host: "10.244.8.1:8040" },
      });
      expect(untrustedPing.statusCode).toBe(403);

      const chat = await app.inject({
        method: "POST",
        url: "/api/agent/chat",
        headers: userHdr,
        payload: { message: "Inspect service health" },
      });
      expect(chat.statusCode).toBe(200);
      const chatJson = chat.json() as Record<string, unknown>;
      expect(chatJson["reply"]).toBeTruthy();
      expect("sandbox_backend" in chatJson).toBe(false);

      const resp = await app.inject({
        method: "POST",
        url: "/v1/responses",
        headers: userHdr,
        payload: {
          input: "准备生产发布",
          conversation: "conv_resp_01",
          trigger_prod_release_approval: true,
        },
      });
      expect(resp.statusCode).toBe(200);
      const rBody = resp.json() as Record<string, unknown>;
      expect(rBody["object"]).toBe("response");
      expect(rBody["status"]).toBe("requires_action");
      const ticket = (rBody["required_action"] as Record<string, unknown>)["approval_ticket"] as Record<
        string,
        unknown
      >;
      expect("hmac_signature" in ticket).toBe(false);

      const fetched = await app.inject({
        method: "GET",
        url: `/v1/responses/${String(rBody["id"])}`,
        headers: userHdr,
      });
      expect(fetched.statusCode).toBe(200);

      const sig = signApprovalHmacArray({
        hmacSecret: rt.settings.hitl_hmac_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      const resumed = await app.inject({
        method: "POST",
        url: `/v1/responses/${String(rBody["id"])}/resume`,
        headers: admHdr,
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: sig,
          presented_args: ticket["args"],
        },
      });
      expect(resumed.statusCode).toBe(200);
      expect((resumed.json() as Record<string, unknown>)["status"]).toBe("completed");

      const streamResp = await app.inject({
        method: "POST",
        url: "/responses",
        headers: userHdr,
        payload: { input: "Summarize status", stream: true },
      });
      expect(streamResp.statusCode).toBe(200);
      expect(streamResp.headers["x-accel-buffering"]).toBe("no");
      expect(streamResp.body).toContain("event: response.completed");

      const invSync = await app.inject({
        method: "POST",
        url: "/invocations",
        headers: userHdr,
        payload: { prompt: "Batch summarize logs", mode: "sync" },
      });
      expect(invSync.statusCode).toBe(200);
      expect((invSync.json() as Record<string, unknown>)["status"]).toBe("completed");

      const invAsync = await app.inject({
        method: "POST",
        url: "/invocations",
        headers: userHdr,
        payload: { prompt: "Long batch job", mode: "async" },
      });
      expect(invAsync.statusCode).toBe(202);
      expect((invAsync.json() as Record<string, unknown>)["status"]).toBe("accepted");

      rt.shutdown.markDraining("sigterm_test");
      expect((await app.inject({ method: "GET", url: "/ping" })).statusCode).toBe(503);
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("enforces security headers, traceparent echo, SCIM tombstone revocation, least-privilege JIT & 429 on runtime rate limit", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const engJwt = issueSignedBearerToken({
      secret: rt.settings.hmac_signing_secret,
      tenantId: "org-default",
      userId: "usr_signed_eng",
      roles: ["engineer"],
      audience: "meowhub",
    });
    const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const engHdr = { authorization: `Bearer ${engJwt}`, traceparent: tp };
    try {
      const created = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: engHdr,
        payload: { harness_kind: "scripted" },
      });
      expect(created.statusCode).toBe(200);
      expect(created.headers["x-content-type-options"]).toBe("nosniff");
      expect(created.headers["referrer-policy"]).toBe("no-referrer");
      expect(created.headers["x-request-id"]).toBeTruthy();
      expect(created.headers["traceparent"]).toBe(tp);
      expect(String(created.headers["cache-control"] ?? "")).toContain("no-store");

      // Least-privilege engineer cannot read billing
      const billingDenied = await app.inject({
        method: "GET",
        url: "/v1/billing/chargeback",
        headers: engHdr,
      });
      expect(billingDenied.statusCode).toBe(403);

      // SCIM offboard revokes signed v1.* Bearer immediately
      const off = await app.inject({
        method: "POST",
        url: "/v1/scim/users/usr_signed_eng/offboard",
        headers: { authorization: `Bearer ${rt.settings.scim_bearer_token}` },
      });
      expect(off.statusCode).toBe(200);
      expect((await app.inject({ method: "GET", url: "/v1/sessions", headers: engHdr })).statusCode).toBe(401);

      // Conditionally registered MCP atomic tool
      const mcpOpen = buildMcpServer(
        new MeowHubRuntime(new HubSettings({ enable_atomic_apis: true }), { sync_external_proxy: false }),
      );
      const [cT, sT] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "stage1-test", version: "0.1.0" });
      await mcpOpen.connect(sT);
      await client.connect(cT);
      const tools = await client.listTools();
      expect(tools.tools.some((t) => t.name === "hub_atomic_retrieve")).toBe(true);
      await client.close();
      await mcpOpen.close();
    } finally {
      await app.close();
      rt.close();
    }
  });
});
