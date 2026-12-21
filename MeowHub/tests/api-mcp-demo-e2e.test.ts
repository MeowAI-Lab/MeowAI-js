/**
 * End-to-end Dual-Port Control Plane (:8040), Egress Proxy (:8041), MCP & pass^k Eval tests.
 */

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { createControlApp } from "../src/api/control-app.js";
import { buildMcpServer } from "../src/api/mcp-server.js";
import { HubSettings } from "../src/config.js";
import { signApprovalHmacArray } from "../src/crypto/jcs-receipts.js";
import {
  CrossHarnessBenchmarkRunner,
  exactPassAtK,
  exactPassHatK,
} from "../src/evaluation/benchmark.js";
import { createEgressProxyApp } from "../src/proxy/egress-app.js";
import { MeowHubRuntime } from "../src/runtime.js";

describe("Dual-Port Control Plane (:8040), Egress Proxy (:8041), MCP & Benchmark E2E", () => {
  it("full lifecycle E2E across control plane & zero-credential egress proxy", async () => {
    const settings = new HubSettings();
    const rt = new MeowHubRuntime(settings);
    const ctrl = createControlApp(rt);
    const proxy = createEgressProxyApp({
      dns_guard: rt.dns_guard,
      broker: rt.broker,
      redactor: rt.dlp,
      control_token: settings.admin_bearer_token,
      tunnel_tokens: ["mhtun_e2e_session_token"],
    });
    const adminHdr = { authorization: `Bearer ${settings.admin_bearer_token}` };
    const tunnelHdr = { "x-meowhub-tunnel-token": "mhtun_e2e_session_token" };

    try {
      // 1. Both /healthz endpoints respond cleanly
      expect((await ctrl.inject({ method: "GET", url: "/healthz" })).json()["status"]).toBe("ok");
      expect((await proxy.inject({ method: "GET", url: "/healthz" })).json()["status"]).toBe("ok");

      // 2. Launch Claude Code hosted session with prod release approval
      const created = await ctrl.inject({
        method: "POST",
        url: "/v1/sessions",
        headers: adminHdr,
        payload: {
          harness_kind: "claude-code",
          prompt: "修复 ERR-SYS-402 并申请生产发布",
        },
      });
      expect(created.statusCode).toBe(200);
      const body = created.json() as Record<string, unknown>;
      const sid = String(body["run_id"]);
      const ticket = (body["initial_turn"] as Record<string, unknown>)[
        "pending_approval"
      ] as Record<string, unknown>;
      expect(ticket).toBeTruthy();
      // Security invariant (P0-3): hmac_signature MUST NEVER be emitted in prompt response or SSE
      expect("hmac_signature" in ticket).toBe(false);

      // 3. Cursor-based doReadHistory & AG-UI SSE stream
      const hist = (
        await ctrl.inject({
          method: "GET",
          url: `/v1/sessions/${sid}/history?since_seq=0`,
          headers: adminHdr,
        })
      ).json() as Record<string, unknown>;
      expect((hist["frames"] as unknown[]).length).toBeGreaterThanOrEqual(3);

      const sse = await ctrl.inject({
        method: "GET",
        url: `/v1/sessions/${sid}/stream`,
        headers: adminHdr,
      });
      expect(sse.statusCode).toBe(200);
      expect(sse.body).toContain("event: approval_required");
      expect(sse.body).not.toContain("hmac_signature");

      // 4. Egress proxy (:8041): blocks IMDSv6 (403), allows scoped GitHub placeholder injection (200)
      const badSsrf = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: tunnelHdr,
        payload: { method: "GET", url: "https://[fd00:ec2::254]/latest" },
      });
      expect(badSsrf.statusCode).toBe(403);

      const reg = (
        await proxy.inject({
          method: "POST",
          url: "/proxy/bindings",
          headers: adminHdr,
          payload: {
            binding_id: "test_gh",
            real_secret: "ghp_SecretTokenOnlyInsideProxy999",
            allowed_host: "api.github.com",
            allowed_path_prefix: "/repos/org-default/",
            allowed_methods: ["GET"],
          },
        })
      ).json() as Record<string, unknown>;
      expect(String(reg["placeholder"])).not.toContain("ghp_SecretToken");

      const fwd = await proxy.inject({
        method: "POST",
        url: "/proxy/forward",
        headers: tunnelHdr,
        payload: {
          method: "GET",
          url: "https://api.github.com/repos/org-default/fw",
          headers: { Authorization: `Bearer ${String(reg["placeholder"])}` },
          simulate_upstream_response: "ok ghp_SecretTokenOnlyInsideProxy999",
        },
      });
      expect(fwd.statusCode).toBe(200);
      const fwdJson = fwd.json() as Record<string, unknown>;
      expect(fwdJson["injected_binding_ids"]).toEqual(["test_gh"]);
      expect(String(fwdJson["response_body"])).not.toContain("ghp_SecretToken");

      // 5. Tampered approval rejected (403); MeowConsole independently computes HMAC for Dual-Authority approval (200)
      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: `/v1/sessions/${sid}/approve`,
            headers: adminHdr,
            payload: {
              ticket_id: String(ticket["ticket_id"]),
              decision: "approved",
              hmac_signature: "bad",
            },
          })
        ).statusCode,
      ).toBe(403);

      const expectedHmac = signApprovalHmacArray({
        hmacSecret: settings.hmac_signing_secret,
        approvalId: String(ticket["ticket_id"]),
        toolCallId: String(ticket["tool_call_id"]),
        toolName: String(ticket["tool_name"]),
        inputDigest: String(ticket["input_digest"]),
        planHash: String(ticket["plan_hash"]),
      });
      expect(sse.body).not.toContain(expectedHmac);

      const goodApr = await ctrl.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/approve`,
        headers: adminHdr,
        payload: {
          ticket_id: String(ticket["ticket_id"]),
          decision: "approved",
          hmac_signature: expectedHmac,
          presented_args: ticket["args"],
        },
      });
      expect(goodApr.statusCode).toBe(200);
      expect((goodApr.json() as Record<string, unknown>)["ok"]).toBe(true);

      // 6. 750s suspend, Chargeback report, SOC2 evidence, SCIM offboarding & Kill Switch
      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: `/v1/sessions/${sid}/suspend`,
            headers: adminHdr,
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          (
            await ctrl.inject({
              method: "GET",
              url: "/v1/billing/chargeback?org_id=org-default",
              headers: adminHdr,
            })
          ).json() as Record<string, unknown>
        )["entries_count"],
      ).toBeGreaterThanOrEqual(2);
      expect(
        (
          (
            await ctrl.inject({
              method: "GET",
              url: "/v1/audit/soc2-evidence?org_id=org-default",
              headers: adminHdr,
            })
          ).json() as Record<string, unknown>
        )["hash_chain_intact"],
      ).toBe(true);

      const scim = await ctrl.inject({
        method: "POST",
        url: "/v1/scim/users/usr_ops_eng/offboard",
        headers: { authorization: `Bearer ${settings.scim_bearer_token}` },
      });
      expect(scim.statusCode).toBe(200);
      expect((scim.json() as Record<string, unknown>)["tombstone_set"]).toBe(true);

      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(401);
      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "global_kill" },
            headers: { authorization: "Bearer wrong-admin-token" },
          })
        ).statusCode,
      ).toBe(403);

      const ks = await ctrl.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "global_kill", reason: "drill" },
        headers: adminHdr,
      });
      expect(ks.statusCode).toBe(200);
      expect((ks.json() as Record<string, unknown>)["allow_any_execution"]).toBe(false);

      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            payload: { level: "invalid_level_typo" },
            headers: adminHdr,
          })
        ).statusCode,
      ).toBe(422);
      expect(
        (
          await ctrl.inject({
            method: "POST",
            url: "/v1/sessions",
            headers: adminHdr,
            payload: { harness_kind: "codex" },
          })
        ).statusCode,
      ).toBe(503);

      await ctrl.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        payload: { level: "normal", reason: "restore" },
        headers: adminHdr,
      });

      const ab = await ctrl.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/abort`,
        headers: adminHdr,
      });
      expect((ab.json() as Record<string, unknown>)["aborted"]).toBe(true);
    } finally {
      await ctrl.close();
      await proxy.close();
    }
  });

  it("MCP server tools, exact pass@k/pass^k math & cross-harness benchmark matrix", async () => {
    expect(exactPassAtK(5, 1, 1)).toBe(0.2);
    expect(exactPassHatK(5, 4, 3)).toBe(0.4);

    const mcp = buildMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "meowhub-test-client", version: "0.1.0" });
    await mcp.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const { tools } = await client.listTools();
      const names = new Set(tools.map((t) => t.name));
      expect(names.has("hub_list_sessions")).toBe(true);
      expect(names.has("hub_get_team_chargeback")).toBe(true);
      expect(names.has("hub_launch_hosted_session")).toBe(true);
      expect(names.has("hub_set_kill_switch")).toBe(true);
    } finally {
      await client.close();
      await mcp.close();
    }

    const bench = await new CrossHarnessBenchmarkRunner().runMatrix({ trials: 2 });
    expect(bench.all_passed).toBe(true);
    expect(bench.matrix).toHaveLength(4);
  });
});
