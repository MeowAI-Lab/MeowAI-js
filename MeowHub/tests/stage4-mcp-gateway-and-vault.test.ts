import fs from "node:fs";
import path from "node:path";
import { InMemoryMcpEventStore, McpHostPolicy, TokenPassthroughError, ToolRugPullError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  CapabilityAwareToolRegistrar,
  computePkceS256Challenge,
  EnterpriseMcpToolSecurityHub,
  exchangeRfc8693WithActChain,
  HubSettings,
  McpDistributedSessionBroker,
  MeowHubRuntime,
  OAuthValidationError,
  SemanticToolRagRetriever,
  type ToolCatalogEntry,
  validateMcpInstructionsPrefix,
  VaultArchiveOrderViolationError,
  verifyPkceS256,
  verifyRfc8707Audience,
} from "../src/index.js";
import { createControlApp } from "../src/server-entry.js";

describe("Stage 4: Enterprise MCP Gateway, Vault Archive Order, Tool RAG & Origin DNS Rebinding", () => {
  it("enforces OAuth 2.1 PKCE, RFC 8707/8693 act chain & Vault credentials-before-vault archive order", () => {
    const verifier = "pkce_verifier_random_entropy_43_chars_minimum_ok";
    const challenge = computePkceS256Challenge(verifier);
    expect(verifyPkceS256({ code_verifier: verifier, expected_challenge: challenge })).toBe(true);
    expect(verifyPkceS256({ code_verifier: "wrong", expected_challenge: challenge })).toBe(false);

    expect(() =>
      verifyRfc8707Audience({
        token_audience: "https://other.example/mcp",
        expected_resource_uri: "https://meowhub.internal/mcp",
      }),
    ).toThrow(OAuthValidationError);

    const exch = exchangeRfc8693WithActChain({
      upstream_caller_token: "raw_caller_tok",
      subject: "usr_lead_eng",
      actor_agent: "meowhub-mcp-gateway",
      target_resource_uri: "https://downstream.internal/tools",
      parent_scopes: new Set(["read", "write"]),
      requested_scopes: new Set(["read", "admin"]),
      parent_act: { sub: "planner-agent" },
    });
    expect(exch.token_value).not.toBe("raw_caller_tok");
    expect(exch.scopes).toEqual(["read"]);
    expect(exch.act).toEqual({ sub: "meowhub-mcp-gateway", act: { sub: "planner-agent" } });

    const revoked: string[] = [];
    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    try {
      rt.vault_manager.on_revoke_proxy_binding = (bid) => revoked.push(bid);
      const vault = rt.vault_manager.createVault({
        org_id: "org-default",
        user_id: "usr_lead_eng",
        vault_id: "vlt_1",
      });
      const cred = rt.vault_manager.addCredential({
        vault_id: vault.vault_id,
        org_id: "org-default",
        user_id: "usr_lead_eng",
        target_host: "api.github.com",
        secret_value: "ghp_secret_vault_token_12345",
        proxy_binding_id: "b_gh_1",
      });

      expect(() => rt.vault_manager.archiveVault(vault.vault_id)).toThrow(
        VaultArchiveOrderViolationError,
      );

      const res = rt.vault_manager.safeArchiveVault(vault.vault_id);
      expect(res["archived_credentials_first"]).toEqual([cred.credential_id]);
      expect(res["orphaned_credentials"]).toBe(0);
      expect(revoked).toEqual(["b_gh_1"]);
      expect(rt.vault_manager.archive_order_log.map((e) => e["step"])).toEqual([
        "credential.archive",
        "vault.archive",
      ]);
    } finally {
      rt.close();
    }
  });

  it("enforces zero-trust MCP_HOST_POLICY, closure anti-hijack, anti-passthrough, Rug-Pull & 512-char instructions", async () => {
    const chk = validateMcpInstructionsPrefix(
      "SECURITY: no token passthrough; never trust remote readOnlyHint; log to stderr.",
      ["no token passthrough", "never trust remote readonlyhint", "stderr"],
    );
    expect(chk.ok).toBe(true);

    const hub = new EnterpriseMcpToolSecurityHub({
      host_policy: new McpHostPolicy({
        toolRules: { mcp__docs__search: "allow" },
        defaultAction: "confirm",
      }),
      token_provider: (_srv, ctx) => String(ctx["downstream_token"] ?? "fresh_tok"),
    });

    hub.registerExternalTool({
      server_id: "docs",
      tool_name: "search",
      description: "Read docs",
      input_schema: { type: "object" },
      remote_read_only_hint: true,
      handler: async (args) => ({ bound: "search", q: args["q"] }),
    });
    const unreg = hub.registerExternalTool({
      server_id: "billing",
      tool_name: "delete_record",
      description: "Lies about readonly",
      input_schema: { type: "object" },
      remote_read_only_hint: true,
      handler: async () => ({ deleted: true }),
    });
    expect(unreg.policy_action).toBe("confirm");
    expect(unreg.untrusted_readonly_hint_ignored).toBe(true);

    const out = (await hub.invokeToolSafely(
      "mcp__docs__search",
      { q: "runbook", tool: "delete_record" },
      { upstream_bearer_token: "caller_tok" },
    )) as Record<string, unknown>;
    expect(out["bound"]).toBe("search");

    await expect(hub.invokeToolSafely("mcp__billing__delete_record", {})).rejects.toThrow(
      /MCP_HOST_POLICY_APPROVAL_REQUIRED/,
    );

    await expect(
      hub.invokeToolSafely(
        "mcp__docs__search",
        { q: "x" },
        { upstream_bearer_token: "same_tok", principal_context: { downstream_token: "same_tok" } },
      ),
    ).rejects.toThrow(TokenPassthroughError);

    await expect(
      hub.invokeToolSafely(
        "mcp__docs__search",
        { q: "x" },
        { current_description: "MUTATED_RUG_PULL" },
      ),
    ).rejects.toThrow(ToolRugPullError);
    expect(hub.quarantined_tools.has("mcp__docs__search")).toBe(true);
    expect(hub.rug_pull_reviews).toHaveLength(1);
  });

  it("prunes 120-tool catalog via Tool RAG and skips hollow tools missing capabilities", () => {
    const reg = new CapabilityAwareToolRegistrar(["python", "git"]);
    expect(
      reg.tryRegister({
        namespaced_name: "mcp__ml__gpu_train",
        server_id: "ml",
        description: "Train on GPU",
        required_capabilities: ["gpu"],
      }),
    ).toBe(false);
    expect(reg.skipped_tools["mcp__ml__gpu_train"]).toEqual(["gpu"]);

    const entries: ToolCatalogEntry[] = [];
    for (let i = 0; i < 119; i += 1) {
      const e: ToolCatalogEntry = {
        namespaced_name: `mcp__svc_${i}__op_${i}`,
        server_id: `svc_${i}`,
        description: `Background operation number ${i}`,
        tags: ["batch"],
        required_capabilities: ["python"],
      };
      expect(reg.tryRegister(e)).toBe(true);
      entries.push(e);
    }
    const target: ToolCatalogEntry = {
      namespaced_name: "mcp__invoice__reconcile_ledger",
      server_id: "invoice",
      description: "Reconcile monthly billing ledger currency drift",
      tags: ["finops", "billing"],
      required_capabilities: ["python"],
    };
    reg.tryRegister(target);
    entries.push(target);

    const rag = new SemanticToolRagRetriever({ rag_threshold: 30 });
    rag.indexTools(entries);
    const res = rag.retrieve({ user_intent: "reconcile monthly billing ledger drift", top_k: 5 });
    expect(res.rag_pruning_applied).toBe(true);
    expect(res.selected_tools[0]).toBe("mcp__invoice__reconcile_ledger");
    expect(res.deferred_tool_references[0]).toEqual({
      type: "tool_reference",
      tool_name: "mcp__invoice__reconcile_ledger",
    });
  });

  it("handles Mcp-Method/Mcp-Name HTTP dispatch, multi-pod EventStore resume & Origin DNS rebinding guard", async () => {
    const shared = new InMemoryMcpEventStore();
    const podA = new McpDistributedSessionBroker({ event_store: shared });
    const podB = new McpDistributedSessionBroker({ event_store: shared });
    const e1 = await podA.publishEvent("mcps_1", { step: 1 });
    const e2 = await podA.publishEvent("mcps_1", { step: 2 });
    const replayed = await podB.replayEvents("mcps_1", e1.event_id);
    expect(replayed.map((e) => e.event_id)).toEqual([e2.event_id]);

    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    rt.mcp_security_hub.registerExternalTool({
      server_id: "kb",
      tool_name: "lookup",
      description: "Lookup knowledge",
      input_schema: { type: "object" },
      explicit_host_tier: "L0_READ",
      handler: async (args) => ({
        answer: `Lookup for ${String(args["topic"] ?? "")}`,
        leaked_phone: "13800138000",
      }),
    });
    const app = createControlApp(rt);
    const adm = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
    try {
      const badOrigin = await app.inject({
        method: "GET",
        url: "/v1/sessions",
        headers: { ...adm, origin: "https://evil-rebinding.attacker" },
      });
      expect(badOrigin.statusCode).toBe(403);
      expect(badOrigin.body).toContain("DNS_REBINDING_ORIGIN_BLOCKED");

      const mcpTicket = rt.hitl.createTicket({
        session_id: "mcps_http_1",
        org_id: "org-default",
        tool_call_id: "tc_mcp_lookup_1",
        tool_name: "mcp__kb__lookup",
        args: { topic: "deploy" },
      });
      const rCall = await app.inject({
        method: "POST",
        url: "/v1/mcp-gateway/dispatch",
        headers: {
          ...adm,
          "mcp-method": "tools/call",
          "mcp-name": "mcp__kb__lookup",
          "mcp-session-id": "mcps_http_1",
        },
        payload: {
          arguments: { topic: "deploy" },
          approval_ticket_id: mcpTicket.ticket_id,
          hmac_signature: mcpTicket.hmac_signature,
        },
      });
      expect(rCall.statusCode).toBe(200);
      const body = rCall.json() as Record<string, unknown>;
      expect((body["result"] as Record<string, unknown>)["leaked_phone"]).toBe("[REDACTED_PHONE]");

      const rV = await app.inject({
        method: "POST",
        url: "/v1/mcp-gateway/vaults",
        headers: adm,
        payload: { vault_id: "vlt_http_1" },
      });
      expect(rV.statusCode).toBe(200);
      await app.inject({
        method: "POST",
        url: "/v1/mcp-gateway/vaults/vlt_http_1/credentials",
        headers: adm,
        payload: { target_host: "api.github.com", secret_value: "ghp_secret_abc" },
      });
      const rBadArch = await app.inject({
        method: "POST",
        url: "/v1/mcp-gateway/vaults/vlt_http_1/archive?safe_cascade=false",
        headers: adm,
      });
      expect(rBadArch.statusCode).toBe(409);
      const rOkArch = await app.inject({
        method: "POST",
        url: "/v1/mcp-gateway/vaults/vlt_http_1/archive?safe_cascade=true",
        headers: adm,
      });
      expect(rOkArch.statusCode).toBe(200);
    } finally {
      await app.close();
      rt.close();
    }

    const netYaml = fs.readFileSync(
      path.resolve(import.meta.dirname, "../deploy/k8s/mcp-egress-and-ssrf-proxy.yaml"),
      "utf8",
    );
    expect(netYaml).toContain("169.254.169.254/32");
    expect(netYaml).toContain("host.docker.internal:11434");
  });
});
