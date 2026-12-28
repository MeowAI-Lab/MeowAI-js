/**
 * Stage 1.4 Tests: A2A v1.0 (Agent Card ACL, mTLS, Credential-in-URL/Body Ban, Task FSM & JSON-RPC)
 * and Long-Task 202 Async Runs + Durable Queue + SSRF-Safe HMAC-SHA256 Webhook Callback & Dedup.
 */

import { issueSignedBearerToken, signApprovalHmacArray } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { HubSettings } from "../src/config.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("Stage 1.4: A2A v1.0 & Long-Task 202 Async Webhook Decoupling", () => {
  it("blocks credentials in URL query parameters and JSON body top-level fields", async () => {
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt);
    const adm = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const rQs = await app.inject({
        method: "GET",
        url: "/v1/sessions?api_key=sk-leak-123",
        headers: adm,
      });
      expect(rQs.statusCode).toBe(400);
      expect(String((rQs.json() as Record<string, unknown>)["detail"])).toContain(
        "CREDENTIAL_IN_URL_FORBIDDEN",
      );

      const rBody = await app.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: adm,
        payload: { harness_kind: "scripted", access_token: "tok_secret" },
      });
      expect(rBody.statusCode).toBe(400);
      expect(String((rBody.json() as Record<string, unknown>)["detail"])).toContain(
        "CREDENTIAL_IN_BODY_FORBIDDEN",
      );
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("enforces A2A v1.0 Agent Card ACL, mTLS headers, Task FSM & JSON-RPC 2.0", async () => {
    const rt = new MeowHubRuntime(
      new HubSettings({ a2a_agent_card_public: false, a2a_require_mtls: true }),
      { sync_external_proxy: false },
    );
    const app = createControlApp(rt);
    const [reqVk] = rt.identity.issueVirtualKey({ principal_id: "usr_lead_eng" });
    const userHdr = { authorization: `Bearer ${reqVk}` };
    const approverToken = issueSignedBearerToken({
      tenantId: "org-default",
      userId: "usr_ops_eng",
      roles: ["approver"],
      secret: rt.settings.hmac_signing_secret,
      audience: "meowhub",
    });
    const approverHdr = { authorization: `Bearer ${approverToken}` };
    const mtlsHdr = {
      "x-client-cert-verified": "SUCCESS",
      "x-client-cert-fingerprint": "sha256:abcdef0123456789",
      "x-client-cert-subject": "CN=partner-agent.enterprise.local",
    };
    try {
      expect((await app.inject({ method: "GET", url: "/.well-known/agent-card.json" })).statusCode).toBe(401);
      expect(
        (await app.inject({ method: "GET", url: "/.well-known/agent-card.json", headers: userHdr })).statusCode,
      ).toBe(403);

      const card = await app.inject({
        method: "GET",
        url: "/.well-known/agent-card.json",
        headers: { ...userHdr, ...mtlsHdr },
      });
      expect(card.statusCode).toBe(200);
      expect((card.json() as Record<string, unknown>)["protocolVersion"]).toBe("1.0");

      const created = await app.inject({
        method: "POST",
        url: "/a2a/tasks",
        headers: { ...userHdr, ...mtlsHdr },
        payload: {
          input: "执行生产发布审批",
          contextId: "ctx_cross_hour_01",
          trigger_prod_release_approval: true,
        },
      });
      expect(created.statusCode).toBe(200);
      const task = created.json() as Record<string, unknown>;
      expect(task["contextId"]).toBe("ctx_cross_hour_01");
      expect((task["status"] as Record<string, unknown>)["state"]).toBe("input-required");
      const histStates = (task["history"] as Array<Record<string, unknown>>).map((h) => h["state"]);
      expect(histStates).toEqual(["submitted", "working", "input-required"]);

      const ticket = task["pending_approval"] as Record<string, unknown>;
      const sig = signApprovalHmacArray({
        hmacSecret: rt.settings.hitl_hmac_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      const settled = await app.inject({
        method: "POST",
        url: `/a2a/tasks/${String(task["id"])}/input`,
        headers: { ...approverHdr, ...mtlsHdr },
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: sig,
          presented_args: ticket["args"],
        },
      });
      expect(settled.statusCode).toBe(200);
      expect(((settled.json() as Record<string, unknown>)["status"] as Record<string, unknown>)["state"]).toBe(
        "completed",
      );

      // JSON-RPC 2.0 tasks/send -> tasks/get -> tasks/cancel
      const rpcSend = await app.inject({
        method: "POST",
        url: "/a2a",
        headers: { ...userHdr, ...mtlsHdr },
        payload: {
          jsonrpc: "2.0",
          id: 7,
          method: "tasks/send",
          params: { input: "Inspect workspace", harness_kind: "scripted" },
        },
      });
      expect(rpcSend.statusCode).toBe(200);
      const rpcTaskId = String(((rpcSend.json() as Record<string, unknown>)["result"] as Record<string, unknown>)["id"]);

      const rpcGet = await app.inject({
        method: "POST",
        url: "/a2a",
        headers: { ...userHdr, ...mtlsHdr },
        payload: { jsonrpc: "2.0", id: 8, method: "tasks/get", params: { id: rpcTaskId } },
      });
      expect(rpcGet.statusCode).toBe(200);

      const rpcCancel = await app.inject({
        method: "POST",
        url: "/a2a",
        headers: { ...userHdr, ...mtlsHdr },
        payload: { jsonrpc: "2.0", id: 9, method: "tasks/cancel", params: { id: rpcTaskId } },
      });
      expect(rpcCancel.statusCode).toBe(200);
      expect(
        (((rpcCancel.json() as Record<string, unknown>)["result"] as Record<string, unknown>)["status"] as Record<
          string,
          unknown
        >)["state"],
      ).toBe("canceled");
    } finally {
      await app.close();
      rt.close();
    }
  });

  it("supports 202 Accepted async runs, SSRF-safe HMAC-SHA256 webhook callbacks & (turn_id, call_id) replay dedup", async () => {
    const delivered: Array<{ url: string; body: Buffer; headers: Record<string, string> }> = [];
    const rt = new MeowHubRuntime(new HubSettings(), { sync_external_proxy: false });
    const app = createControlApp(rt, {
      webhookDeliveryHook: async (url, body, headers) => {
        delivered.push({ url, body, headers });
        return 200;
      },
    });
    const adm = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const ssrfCb = await app.inject({
        method: "POST",
        url: "/v1/async/runs",
        headers: adm,
        payload: {
          prompt: "long task",
          callback_url: "http://169.254.169.254/latest/meta-data",
        },
      });
      expect(ssrfCb.statusCode).toBe(403);
      expect(String((ssrfCb.json() as Record<string, unknown>)["detail"])).toContain(
        "WEBHOOK_CALLBACK_SSRF_BLOCKED",
      );

      const accepted = await app.inject({
        method: "POST",
        url: "/v1/async/runs",
        headers: adm,
        payload: {
          prompt: "Run background audit",
          harness_kind: "scripted",
          callback_url: "https://api.github.com/repos/org-default/hooks",
          turn_id: "turn_cb_1",
          call_id: "call_cb_1",
        },
      });
      expect(accepted.statusCode).toBe(202);
      const aBody = accepted.json() as Record<string, unknown>;
      const runId = String(aBody["run_id"]);
      expect(aBody["status"]).toBe("accepted");
      expect(
        ((aBody["async_task_card"] as Record<string, unknown>)["nodes"] as Array<Record<string, unknown>>)[0]?.["type"],
      ).toBe("async_task_card");

      // Poll until background worker completes
      let job: Record<string, unknown> = {};
      for (let i = 0; i < 40; i += 1) {
        const r = await app.inject({
          method: "GET",
          url: `/v1/async/runs/${runId}`,
          headers: adm,
        });
        job = r.json() as Record<string, unknown>;
        if (job["status"] === "completed" || job["status"] === "failed") break;
        await new Promise((res) => setTimeout(res, 15));
      }
      expect(job["status"]).toBe("completed");
      expect(
        String((job["task_notification"] as Record<string, unknown>)["xml_message"]),
      ).toContain("<task_notification");
      expect(delivered).toHaveLength(1);

      const cbBody = delivered[0]!.body.toString("utf8");
      const cbHdrs = {
        "content-type": "application/json",
        "x-meowhub-signature": delivered[0]!.headers["X-MeowHub-Signature"]!,
        "x-meowhub-timestamp": delivered[0]!.headers["X-MeowHub-Timestamp"]!,
        "x-meowhub-turn-id": "turn_cb_1",
        "x-meowhub-call-id": "call_cb_1",
        "x-org-id": "org-default",
      };
      const badSig = await app.inject({
        method: "POST",
        url: "/v1/webhooks/callback",
        headers: { ...cbHdrs, "x-meowhub-signature": "deadbeef" },
        payload: cbBody,
      });
      expect(badSig.statusCode).toBe(401);

      const first = await app.inject({
        method: "POST",
        url: "/v1/webhooks/callback",
        headers: cbHdrs,
        payload: cbBody,
      });
      expect(first.statusCode).toBe(202);
      expect((first.json() as Record<string, unknown>)["accepted"]).toBe(true);
      expect((first.json() as Record<string, unknown>)["deduplicated"]).toBe(false);

      const replay = await app.inject({
        method: "POST",
        url: "/v1/webhooks/callback",
        headers: cbHdrs,
        payload: cbBody,
      });
      expect(replay.statusCode).toBe(202);
      expect((replay.json() as Record<string, unknown>)["accepted"]).toBe(false);
      expect((replay.json() as Record<string, unknown>)["deduplicated"]).toBe(true);
    } finally {
      await app.close();
      rt.close();
    }
  });
});
