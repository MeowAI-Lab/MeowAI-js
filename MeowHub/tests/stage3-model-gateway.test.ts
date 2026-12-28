import { DEFAULT_MODEL_PRICING, DegradationLevel } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  attributeUsageIterations,
  auditOutboundFallbackPaths,
  ComplianceScriptVectorFallback,
  CrossCloudModelIdMapper,
  EnterpriseModelGateway,
  FiveSlotModelRegistry,
  HubSettings,
  MeowHubRuntime,
  ModelSlotMismatchError,
  normalizeVlmMessages,
  ProviderHistoryCompat,
  RetryableModelError,
  SafeModelRetryExecutor,
  SelfHostedReplicaRouter,
  ThreeLayerRateLimiter,
  VirtualKeyModelPolicy,
  VirtualKeyPolicyError,
} from "../src/index.js";
import { createControlApp } from "../src/server-entry.js";

describe("Stage 3: Model Gateway 5-Slot Isolation, ProviderHistoryCompat, Bidirectional Fallback & 4-Tier Degradation", () => {
  it("enforces 5-slot physical isolation, VLM placeholder fill, cross-cloud IDs & KMS rotation", () => {
    const reg = new FiveSlotModelRegistry();
    reg.register({ slot: "llm", provider: "deepseek", model_id: "deepseek-r1" });
    reg.register({ slot: "embedding", provider: "openai", model_id: "text-embedding-3-large" });
    reg.register({ slot: "rerank", provider: "generic", model_id: "bge-reranker-v2-m3" });
    reg.register({ slot: "stt", provider: "openai", model_id: "whisper-1" });
    reg.register({ slot: "tts", provider: "openai", model_id: "gpt-4o-mini-tts" });

    for (const bad of ["embedding", "rerank", "stt", "tts"] as const) {
      expect(() =>
        reg.register({ slot: bad, provider: "deepseek", model_id: "deepseek-r1" }),
      ).toThrow(ModelSlotMismatchError);
    }

    const vlm = normalizeVlmMessages(
      [{ role: "user", content: [{ type: "image_url", image_url: { url: "https://img.example/a.png" } }] }],
      { supports_vision: true },
    );
    expect(vlm.filled_count).toBe(1);
    const parts = vlm.messages[0]?.["content"] as Array<Record<string, unknown>>;
    expect(parts[0]?.["type"]).toBe("text");

    const mapper = new CrossCloudModelIdMapper();
    expect(mapper.translate("claude-sonnet-5-5", "native")).toBe("claude-sonnet-5-5");
    expect(mapper.translate("claude-sonnet-5-5", "bedrock_messages")).toBe(
      "global.anthropic.claude-sonnet-5-5-v1:0",
    );
    expect(mapper.translate("claude-sonnet-5-5", "bedrock_invoke_legacy")).toBe(
      "anthropic.claude-sonnet-5-5-20260514-v1:0",
    );

    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    try {
      expect(rt.kms_vault.setProviderKey("anthropic", "sk-v1-secret")).toBe(1);
      expect(rt.kms_vault.rotateProviderKey("anthropic", "sk-v2-secret")).toBe(2);
      expect(rt.kms_vault.resolveProviderKey("anthropic").api_key).toBe("sk-v2-secret");

      const pol = new VirtualKeyModelPolicy({
        virtual_key_id: "vk_a",
        org_id: "org-default",
        allowed_models: ["claude-sonnet-4-6"],
      });
      pol.assertModelAllowed("claude-sonnet-4-6");
      expect(() => pol.assertModelAllowed("gpt-5.5")).toThrow(VirtualKeyPolicyError);
    } finally {
      rt.close();
    }
  });

  it("preserves same-vendor reasoning blocks and sanitizes cross-vendor failovers", () => {
    const compat = new ProviderHistoryCompat();
    const rawMessages: Array<Record<string, unknown>> = [
      { role: "user", content: "Inspect state" },
      {
        role: "assistant",
        thinking: { type: "thinking", signature: "sig_1" },
        content: [{ type: "thinking", text: "chain" }, { type: "text", text: "Calling" }],
        tool_calls: [
          { id: "call_ok", name: "read", arguments: {} },
          { id: "call_dangling", name: "bash", arguments: {} },
        ],
      },
      { role: "tool", tool_call_id: "call_ok", content: "ok" },
      { role: "tool", tool_call_id: "call_orphan", content: "orphan" },
    ];
    const opts = { cache_control: { type: "ephemeral" }, prompt_cache_key: "pck_1", temperature: 0.2 };

    const same = compat.adapt({
      source_provider: "anthropic",
      target_provider: "claude",
      messages: rawMessages,
      options: opts,
    });
    expect(same.cross_vendor_sanitized).toBe(false);
    expect(same.messages[1]?.["thinking"]).toBeTruthy();

    const cross = compat.adapt({
      source_provider: "anthropic",
      target_provider: "openai",
      messages: rawMessages,
      options: opts,
    });
    expect(cross.cross_vendor_sanitized).toBe(true);
    expect(cross.options["cache_control"]).toBeUndefined();
    expect(cross.dropped_unpaired_tool_calls).toBe(1);
    expect(cross.dropped_orphan_tool_results).toBe(1);
  });

  it("runs bidirectional refusal fallback with sticky BetaFallbackState and usage.iterations attribution", async () => {
    const cfg = {
      primary_model: "claude-sonnet-4-6",
      fallback_models: ["gpt-5.5"],
      enable_on_refusal: true,
    };
    const audit = auditOutboundFallbackPaths({
      retry: cfg,
      regenerate: cfg,
      tool_continuation: cfg,
      subagent: null,
    });
    expect(audit.ok).toBe(false);
    expect(audit.missing).toContain("MISSING_PER_REQUEST_FALLBACK_POLICY:subagent");

    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    try {
      const seen: string[] = [];
      const upstream = async (prov: string, mod: string, msgs: Array<Record<string, unknown>>) => {
        seen.push(`${prov}:${mod}`);
        expect(msgs.every((m) => m["stop_reason"] !== "refusal")).toBe(true);
        if (mod === "claude-sonnet-4-6") {
          return {
            content: "",
            stop_reason: "refusal",
            active_model: mod,
            active_provider: prov,
            tool_calls: [{ id: "tc_half", name: "write", partial: true }],
            usage_iterations: [
              { model_id: "claude-sonnet-4-6", provider: "anthropic", input_uncached_tokens: 100, output_tokens: 10 },
            ],
          };
        }
        return {
          content: "Fallback OK",
          stop_reason: "stop",
          active_model: mod,
          active_provider: prov,
          usage_iterations: [
            { model_id: "gpt-5.5", provider: "openai", input_uncached_tokens: 120, output_tokens: 60 },
          ],
        };
      };

      const r1 = await rt.model_gateway.dispatchLlm({
        session_id: "s_ref",
        turn_id: "t1",
        tenant_id: "org-default",
        principal_scopes: ["read"],
        primary_provider: "anthropic",
        primary_model: "claude-sonnet-4-6",
        messages: [
          { role: "assistant", content: "old refused", stop_reason: "refusal" },
          { role: "user", content: "Check policy" },
        ],
        upstream_invoke: upstream,
        fallback_models: ["gpt-5.5"],
        fallback_provider_map: { "gpt-5.5": "openai" },
      });
      expect(r1.model_id).toBe("gpt-5.5");
      expect(r1.usage_iterations).toHaveLength(2);
      const attr = attributeUsageIterations(r1.usage_iterations, DEFAULT_MODEL_PRICING);
      expect(Object.keys(attr.by_model_usd_fraction).sort()).toEqual(["claude-sonnet-4-6", "gpt-5.5"]);

      seen.length = 0;
      const r2 = await rt.model_gateway.dispatchLlm({
        session_id: "s_ref",
        turn_id: "t2",
        tenant_id: "org-default",
        principal_scopes: ["read"],
        primary_provider: "anthropic",
        primary_model: "claude-sonnet-4-6",
        messages: [{ role: "user", content: "Turn 2" }],
        upstream_invoke: upstream,
        fallback_models: ["gpt-5.5"],
        fallback_provider_map: { "gpt-5.5": "openai" },
      });
      expect(r2.model_id).toBe("gpt-5.5");
      expect(seen).toEqual(["openai:gpt-5.5"]);
    } finally {
      rt.close();
    }
  });

  it("enforces 3-layer rate limits, safe retries, 4-tier degradation, Fail-Closed PII & replica routing", async () => {
    const limiter = new ThreeLayerRateLimiter({ default_tenant_tpm: 1000 });
    const v1 = limiter.admit({
      tenant_key: "vk_1",
      client_ip: "10.0.0.1",
      estimated_input_tokens: 400,
      max_output_tokens: 400,
    });
    expect(v1.allowed).toBe(true);
    expect(limiter.tenant_tpm.currentUsedTokens("vk_1")).toBe(800);
    const refunded = limiter.tenant_tpm.reconcileActualUsage(v1.tpm_reservation!.reservation_id, {
      actual_total_tokens: 300,
    });
    expect(refunded).toBe(500);
    expect(limiter.tenant_tpm.currentUsedTokens("vk_1")).toBe(300);

    const retry = new SafeModelRetryExecutor({ max_attempts: 3, base_delay_s: 0.001 });
    await expect(
      retry.execute(
        async () => {
          throw new RetryableModelError("503", { status_code: 503 });
        },
        { has_write_side_effects: true, idempotency_key: null },
      ),
    ).rejects.toThrow(/RETRY_FORBIDDEN_WRITE_WITHOUT_IDEMPOTENCY_KEY/);

    const rt = new MeowHubRuntime(new HubSettings({ environment: "dev" }));
    const app = createControlApp(rt);
    try {
      const compFb = new ComplianceScriptVectorFallback([
        {
          script_id: "CMP-001",
          intent_description: "account fee schedule disclosure compliance",
          approved_verbatim_text: "VERBATIM_APPROVED: Official fee schedule is in section 4.",
          tenant_id: "org-default",
        },
      ]);
      const gw = new EnterpriseModelGateway({ kms_vault: rt.kms_vault, compliance_fallback: compFb });
      gw.seedL2FaqCache({
        tenant_id: "org-default",
        scopes: ["read"],
        query: "What is the SLA window?",
        answer: "Cached SLA answer: 99.95% uptime.",
      });

      const allDown = async () => {
        throw new RetryableModelError("down", { status_code: 503 });
      };
      const rL2 = await gw.dispatchLlm({
        session_id: "s_d",
        turn_id: "t1",
        tenant_id: "org-default",
        principal_scopes: ["read"],
        primary_provider: "anthropic",
        primary_model: "claude-sonnet-4-6",
        messages: [{ role: "user", content: "What is the SLA window?" }],
        upstream_invoke: allDown,
      });
      expect(rL2.degradation_level).toBe(DegradationLevel.L2_CACHE_FAQ);

      const rL3 = await gw.dispatchLlm({
        session_id: "s_d",
        turn_id: "t2",
        tenant_id: "org-default",
        principal_scopes: ["read"],
        primary_provider: "anthropic",
        primary_model: "claude-sonnet-4-6",
        messages: [{ role: "user", content: "account fee schedule disclosure compliance" }],
        upstream_invoke: allDown,
        realtime_query: true,
        priority: "vip",
        use_compliance_script_l3: true,
      });
      expect(rL3.degradation_level).toBe(DegradationLevel.L3_STATIC_HUMAN);
      expect(rL3.compliance_script_id).toBe("CMP-001");
      expect(rL3.vip_human_queued).toBe(true);

      const gwPii = new EnterpriseModelGateway({ kms_vault: rt.kms_vault });
      const rPii = await gwPii.dispatchLlm({
        session_id: "s_pii",
        turn_id: "t3",
        tenant_id: "org-default",
        principal_scopes: ["read"],
        primary_provider: "anthropic",
        primary_model: "claude-sonnet-4-6",
        messages: [{ role: "user", content: "Call 13800138000" }],
        upstream_invoke: async (p, m, msgs) => ({
          content: String(msgs[0]?.["content"] ?? ""),
          stop_reason: "stop",
          active_model: m,
          active_provider: p,
        }),
        force_pii_failure_for_test: true,
      });
      expect(rPii.content).toContain("[REDACTED_PII_GATEWAY_FAIL_CLOSED]");

      const repRouter = new SelfHostedReplicaRouter([
        { replica_id: "vllm-hot", active_tokens: 50000, kv_cache_vram_ratio: 0.7, warm_prefixes: new Set(["pfx_a"]), is_spot: false, pool_role: "unified" },
        { replica_id: "vllm-spot", active_tokens: 500, kv_cache_vram_ratio: 0.15, warm_prefixes: new Set(), is_spot: true, pool_role: "prefill" },
        { replica_id: "vllm-dec", active_tokens: 200, kv_cache_vram_ratio: 0.1, warm_prefixes: new Set(), is_spot: false, pool_role: "decode" },
      ]);
      const pLong = repRouter.route({ prefix_key: "pfx_l", prompt_tokens: 24_000, hour_utc: 2 });
      expect(pLong.pd_disaggregated).toBe(true);
      expect(pLong.prefill_replica_id).toBe("vllm-spot");
      expect(pLong.decode_replica_id).toBe("vllm-dec");
      expect(pLong.off_peak_mode).toBe("prewarm_or_offline_reuse");

      const adm = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };
      const rSlots = await app.inject({ method: "GET", url: "/v1/model-gateway/slots", headers: adm });
      expect(rSlots.statusCode).toBe(200);
      const rRot = await app.inject({
        method: "POST",
        url: "/v1/model-gateway/keys/rotate",
        headers: adm,
        payload: { provider: "openai", new_api_key: "sk-rotated-live-key-9999" },
      });
      expect(rRot.statusCode).toBe(200);
      expect((rRot.json() as Record<string, unknown>)["key_version"]).toBe(1);
    } finally {
      await app.close();
      rt.close();
    }
  });
});
