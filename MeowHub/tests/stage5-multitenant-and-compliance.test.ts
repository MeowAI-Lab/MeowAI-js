import { PrincipalSpoofingError, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  anonymizeApprovalTicketForReviewer,
  beforeToolIdentityGuard,
  BillingUnitMismatchError,
  BudgetExceededError,
  ComplianceViolationError,
  ComputeCreditsConverter,
  createBillingAttribution,
  createManagedHardLocks,
  CrossTenantLoraAccessError,
  DataClassification,
  DataClassificationRouter,
  DomesticComplianceGate,
  DualEndPiiGateway,
  FairSchedulingDeniedError,
  FixedReleaseQuotaController,
  GpuMigSliceAllocator,
  HarnessKind,
  HubSettings,
  InferenceGeoDeniedError,
  ManagedHardLockEnforcer,
  ManagedHardLockViolationError,
  MeowHubRuntime,
  MultiLoraTenantRegistry,
  OverseasTopologyValidator,
  PinnedKeyRegistry,
  PluggableSm4Adapter,
  POSTGRES_HUB_SCHEMA_SQL,
  runWithVerifiedTenantContext,
  RuntimeProfile,
  signDualAuthorityReceipt,
  TenantNamespaceResolver,
  verifyDualAuthorityReceipt,
  WeightedFairQueueScheduler,
  WorkspaceAndKeyGovernanceManager,
  WorkspaceArchiveConfirmationError,
  XinchuangModelArtifactGuard,
} from "../src/index.js";
import { createControlApp } from "../src/server-entry.js";

describe("Stage 5: SaaS Multi-Tenant 5-Dim Isolation, Org Admin, 7 Hard Locks, PII & Special Compliance", () => {
  it("enforces Multi-LoRA, ContextVar anti-spoofing + OBO, PG FORCE RLS, WFQ + MIG<=8 & Tenant Namespaces", () => {
    // 1. Multi-LoRA
    const lora = new MultiLoraTenantRegistry();
    lora.registerAdapter({
      org_id: "org-alpha",
      base_model: "qwen-72b",
      adapter_id: "lora-alpha-fin",
      adapter_sha256: "a".repeat(64),
    });
    expect(
      lora.resolveAdapterForRequest({
        org_id: "org-alpha",
        adapter_id: "lora-alpha-fin",
        base_model: "qwen-72b",
      }).org_id,
    ).toBe("org-alpha");
    expect(() =>
      lora.resolveAdapterForRequest({ org_id: "org-beta", adapter_id: "lora-alpha-fin" }),
    ).toThrow(CrossTenantLoraAccessError);

    // 2. AsyncLocalStorage Context + before_tool_callback anti-spoofing + OBO + FORCE RLS
    runWithVerifiedTenantContext(
      {
        org_id: "org-alpha",
        workspace_id: "ws-prod",
        app_id: "app-billing",
        user_id: "usr_alice",
        scopes: ["tools:read", "tools:write", "billing:read"],
        agent_scopes: ["tools:read", "billing:read"],
      },
      () => {
        const eff = beforeToolIdentityGuard(
          { query: "status", tenant_id: "org-alpha", user_id: "usr_alice" },
          { required_scopes: ["tools:read"] },
        );
        expect(eff).toEqual(["tools:read", "billing:read"]);
        expect(() =>
          beforeToolIdentityGuard({ nested: { tenant_id: "org-victim" } }),
        ).toThrow(PrincipalSpoofingError);
        expect(() =>
          beforeToolIdentityGuard({ query: "ok" }, { required_scopes: ["tools:write"] }),
        ).toThrow(/OBO_SCOPE_INSUFFICIENT/);
      },
    );

    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("FORCE ROW LEVEL SECURITY");
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("hub_principals");
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("hub_budget_policies");
    expect(POSTGRES_HUB_SCHEMA_SQL).toContain("NULLIF(current_setting(''app.current_org_id''");

    // 3. WFQ + single-tenant inflight cap + MIG <= 8 slices
    const wfq = new WeightedFairQueueScheduler();
    wfq.setTenantPolicy("org-vip", { weight: 4.0, max_inflight: 2 });
    wfq.setTenantPolicy("org-noisy", { weight: 1.0, max_inflight: 1 });
    wfq.enqueue({ org_id: "org-noisy", request_id: "n1", estimated_cost: 1.0 });
    wfq.enqueue({ org_id: "org-noisy", request_id: "n2", estimated_cost: 1.0 });
    wfq.enqueue({ org_id: "org-vip", request_id: "v1", estimated_cost: 1.0 });
    expect(wfq.dequeueNext()?.request_id).toBe("v1");
    expect(wfq.dequeueNext()?.request_id).toBe("n1");
    expect(wfq.dequeueNext()).toBeNull();
    wfq.releaseInflightSlot("org-noisy");
    expect(wfq.dequeueNext()?.request_id).toBe("n2");

    const mig = new GpuMigSliceAllocator();
    expect(() => mig.registerGpu("gpu-bad", 9)).toThrow(/GPU_MIG_SLICE_LIMIT_VIOLATION/);
    mig.registerGpu("gpu-0", 8);
    const s1 = mig.allocateSlice({ gpu_id: "gpu-0", org_id: "org-alpha", profile: "3g.40gb" });
    mig.allocateSlice({ gpu_id: "gpu-0", org_id: "org-beta", profile: "3g.40gb" });
    expect(() =>
      mig.allocateSlice({ gpu_id: "gpu-0", org_id: "org-gamma", profile: "1g.10gb" }),
    ).toThrow(FairSchedulingDeniedError);
    expect(() => mig.verifySliceOwner(s1.allocation_id, "org-beta")).toThrow(
      /CROSS_TENANT_GPU_SLICE_FORBIDDEN/,
    );

    // 4. Tenant Namespaces
    const ns = new TenantNamespaceResolver();
    const key = ns.semanticCacheKey("org-alpha", "ws-1", "gpt-5.5", "h123");
    expect(key.startsWith("tenant:org-alpha:")).toBe(true);
    ns.assertBelongsToTenant(key, "org-alpha");
    expect(() => ns.assertBelongsToTenant(key, "org-beta")).toThrow(
      /CROSS_TENANT_NAMESPACE_VIOLATION/,
    );
  });

  it("enforces 3-level Tenant->App->User Compute Credits 100% hard-stop while keeping read-only history open", async () => {
    const rt = new MeowHubRuntime(new HubSettings({ profile: RuntimeProfile.LOCAL_ZERO_DOCKER }));
    const app = createControlApp(rt);
    const headers = { authorization: `Bearer ${rt.settings.admin_bearer_token}` };

    const conv = new ComputeCreditsConverter(Rational.of(1n, 100n));
    expect(conv.creditsToUsd(Rational.of(500n, 1n)).equals(Rational.of(5n, 1n))).toBe(true);
    expect(() => ComputeCreditsConverter.assertUnitMatches("credit", "usd")).toThrow(
      /BILLING_UNIT_MISMATCH/,
    );

    const created = await app.inject({
      method: "POST",
      url: "/v1/sessions",
      headers,
      payload: {
        org_id: "org-default",
        team_id: "platform-team",
        app_id: "app-support",
        workspace_id: "ws-default",
        harness_kind: HarnessKind.SCRIPTED,
      },
    });
    expect(created.statusCode).toBe(200);
    const createdBody = created.json() as {
      session: { session_id: string; attribution: { principal_id: string } };
    };
    const sid = createdBody.session.session_id;

    rt.finops.setHierarchyBudget({
      org_id: "org-default",
      app_id: "app-support",
      user_id: createdBody.session.attribution.principal_id,
      hard_cap_amount: Rational.of(1n, 100n),
      unit: "credit",
    });

    const blocked = await app.inject({
      method: "POST",
      url: `/v1/sessions/${sid}/prompt`,
      headers,
      payload: { prompt: "run analysis" },
    });
    expect(blocked.statusCode).toBe(429);
    expect((blocked.json() as { detail: string }).detail).toContain("USER_BUDGET_100PCT_BLOCKED");

    // 100% hard stop MUST keep read-only endpoints open
    expect((await app.inject({ method: "GET", url: "/v1/sessions", headers })).statusCode).toBe(200);
    expect(
      (await app.inject({ method: "GET", url: `/v1/sessions/${sid}/history`, headers })).statusCode,
    ).toBe(200);
    expect(
      (await app.inject({ method: "GET", url: "/v1/billing/chargeback", headers })).statusCode,
    ).toBe(200);

    await app.close();
  });

  it("enforces fixed_release quotas, irreversible archive, 90d stale key sweep & per-turn inference_geo revocation", async () => {
    const frq = new FixedReleaseQuotaController();
    expect(() =>
      frq.registerPlan({
        org_id: "org-default",
        workspace_id: "ws-default",
        total_quota: Rational.of(2000n, 1n),
        declared_unit: "credit",
        provider_unit: "usd",
      }),
    ).toThrow(BillingUnitMismatchError);

    const t0 = new Date("2026-01-01T00:00:00Z");
    const plan = frq.registerPlan({
      org_id: "org-default",
      workspace_id: "ws-default",
      total_quota: Rational.of(2000n, 1n),
      initial_release: Rational.of(500n, 1n),
      release_step: Rational.of(500n, 1n),
      release_interval_hours: 168,
      declared_unit: "credit",
      provider_unit: "credit",
      started_at: t0,
    });
    expect(frq.releasedQuotaAt(plan.plan_id, t0).equals(Rational.of(500n, 1n))).toBe(true);
    frq.consume(plan.plan_id, Rational.of(500n, 1n), t0);
    expect(() =>
      frq.consume(plan.plan_id, Rational.of(1n, 1n), new Date(t0.getTime() + 100 * 3_600_000)),
    ).toThrow(BudgetExceededError);
    const t168 = new Date(t0.getTime() + 168 * 3_600_000);
    expect(frq.releasedQuotaAt(plan.plan_id, t168).equals(Rational.of(1000n, 1n))).toBe(true);

    const mgr = new WorkspaceAndKeyGovernanceManager({
      default_allowed_geos: ["cn-shanghai", "sg-sin"],
    });
    mgr.createWorkspace({
      workspace_id: "ws-team-a",
      org_id: "org-default",
      name: "Team A",
      allowed_inference_geos: ["cn-shanghai"],
    });
    const kFresh = mgr.issueWorkspaceKey({
      workspace_id: "ws-team-a",
      principal_id: "usr_lead_eng",
      created_at: new Date(t0.getTime() + 80 * 86_400_000),
    });
    const kStale = mgr.issueWorkspaceKey({
      workspace_id: "ws-team-a",
      principal_id: "usr_lead_eng",
      created_at: new Date(t0.getTime() - 10 * 86_400_000),
    });
    const kOidc = mgr.issueWorkspaceKey({
      workspace_id: "ws-team-a",
      principal_id: "sa:ci-release-bot",
      auth_kind: "oidc_service_account",
      created_at: new Date(t0.getTime() - 120 * 86_400_000),
    });
    expect(mgr.disableApiKey(kFresh.key_id).status).toBe("disabled");
    expect(mgr.reactivateApiKey(kFresh.key_id).status).toBe("active");

    const sweep = mgr.sweepStaleApiKeys({
      max_age_days: 90,
      now: new Date(t0.getTime() + 95 * 86_400_000),
    });
    expect(sweep["revoked_stale_keys"]).toContain(kStale.key_id);
    expect(sweep["revoked_stale_keys"]).not.toContain(kFresh.key_id);
    expect(sweep["oidc_service_accounts_exempt"]).toContain(kOidc.key_id);

    expect(() => mgr.archiveWorkspace("ws-team-a", "yes")).toThrow(WorkspaceArchiveConfirmationError);
    const archived = mgr.archiveWorkspace("ws-team-a", "ARCHIVE:ws-team-a");
    expect(archived["irreversible"]).toBe(true);
    expect(archived["cascade_revoked_keys"]).toContain(kFresh.key_id);
    expect(() => mgr.reactivateApiKey(kFresh.key_id)).toThrow(
      /CANNOT_REACTIVATE_KEY_IN_ARCHIVED_WORKSPACE/,
    );

    // Per-turn inference_geo enforcement on an already-running session
    const rt = new MeowHubRuntime(
      new HubSettings({
        profile: RuntimeProfile.LOCAL_ZERO_DOCKER,
        inference_geo: "cn-shanghai",
        allowed_inference_geos: ["cn-shanghai", "eu-frankfurt"],
      }),
    );
    const rec = await rt.createHostedSession({
      workspace_id: "ws-default",
      harness_kind: HarnessKind.SCRIPTED,
    });
    await rt.promptSession(rec.session_id, { prompt: "first turn ok" });
    rt.workspace_admin.updateAllowedInferenceGeos("ws-default", ["eu-frankfurt"]);
    await expect(
      rt.promptSession(rec.session_id, { prompt: "second turn blocked" }),
    ).rejects.toThrow(InferenceGeoDeniedError);
  });

  it("enforces 7 Managed Hard Locks, Dual-End Fail-Closed PII, Reviewer Anonymization, Receipt Negative & Special Compliance", () => {
    const enforcer = new ManagedHardLockEnforcer(createManagedHardLocks({ disable_auto_mode: true }));
    expect(() => enforcer.checkHook("untrusted-hook")).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkMcpServer("shadow-mcp")).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkPermissionRule("repo-allow-all")).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkReadPath("/etc/passwd")).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkDomain("evil.example.net")).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkBypassPermissionsRequest(true)).toThrow(ManagedHardLockViolationError);
    expect(() => enforcer.checkAutoModeRequest(true)).toThrow(ManagedHardLockViolationError);
    expect(enforcer.violations.length).toBe(7);

    const pii = new DualEndPiiGateway();
    const ing = pii.redactIngress("Contact user@example.com or 13812345678");
    expect(ing.redacted_text).not.toContain("user@example.com");
    expect(ing.redacted_text).not.toContain("13812345678");
    expect(pii.redactEgress("secret", { forceFailureForTest: true }).redacted_text).toBe(
      "[REDACTED_PII_GATEWAY_FAIL_CLOSED]",
    );

    const anon = anonymizeApprovalTicketForReviewer(
      {
        ticket_id: "mhapr_123",
        action_digest: "deadbeef".repeat(8),
        args: { phone: "13812345678", email: "alice@example.com", amount_tier: "high" },
      },
      { gateway: pii },
    );
    expect(anon["reviewer_anonymized"]).toBe(true);
    expect((anon["args"] as Record<string, unknown>)["phone"]).toBe("[ANONYMIZED_FOR_REVIEWER]");
    expect((anon["args"] as Record<string, unknown>)["amount_tier"]).toBe("high");

    // Dual-authority receipt negative security checks
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const rogue = PinnedKeyRegistry.createDefaultDevRegistry();
    const forged = signDualAuthorityReceipt(rogue, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "apr_1",
      orgId: "org-default",
      policyVersion: "v2",
      actionDigest: "dig_1",
      planHash: "plan_1",
      idempotencyKey: "idem_1",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const [ok1] = verifyDualAuthorityReceipt(reg, forged, {
      expectedActionDigest: "dig_1",
      expectedPlanHash: "plan_1",
      expectedPolicyVersion: "v2",
    });
    expect(ok1).toBe(false);

    // Special compliance: Classification + SM4 + Domestic 4-Fold + Overseas Split + Xinchuang Guard
    const router = new DataClassificationRouter();
    expect(router.assertProviderAllowed(DataClassification.PUBLIC, true).route_target).toBe(
      "cloud_flagship",
    );
    expect(() => router.assertProviderAllowed(DataClassification.SECRET, true)).toThrow(
      ComplianceViolationError,
    );

    const sm4 = new PluggableSm4Adapter({ require_certified_backend: false });
    const key = Buffer.from("0123456789abcdef", "utf8");
    const ct = sm4.encrypt(Buffer.from("confidential"), key, Buffer.from("org:org-alpha"));
    expect(sm4.decrypt(ct, key, Buffer.from("org:org-alpha")).toString("utf8")).toBe("confidential");
    expect(() => sm4.decrypt(ct, key, Buffer.from("org:org-beta"))).toThrow(
      ComplianceViolationError,
    );

    const dom = new DomesticComplianceGate({
      algorithm_filing_id: "CN-ALG-2026-1001",
      llm_filing_id: "CN-LLM-2026-2002",
      mlps_level: 3,
      industry_verification_passed: true,
    });
    expect(dom.validateFourFoldAdmission()["passed"]).toBe(true);
    const marked = dom.injectDualWatermark("summary", {
      model_id: "meowharness-native",
      org_id: "org-alpha",
      trace_id: "tr_1",
    });
    expect(String(marked["content"])).toContain("[AI生成内容标识");

    const overseas = new OverseasTopologyValidator();
    expect(
      overseas.validateTopology({ app_region: "ap-southeast-1", storage_region: "eu-central-1" })[
        "physically_separated"
      ],
    ).toBe(true);
    expect(() =>
      overseas.validateTopology({ app_region: "ap-southeast-1", storage_region: "ap-southeast-1" }),
    ).toThrow(ComplianceViolationError);

    const guard = new XinchuangModelArtifactGuard();
    expect(
      guard.validateModelArtifact("models/qwen.safetensors", {
        accelerator_vendor: "ascend_npu",
        sha256_digest: "f".repeat(64),
      }).extension,
    ).toBe(".safetensors");
    expect(() =>
      guard.validateModelArtifact("models/unsafe.pt", {
        accelerator_vendor: "ascend_npu",
        sha256_digest: "f".repeat(64),
      }),
    ).toThrow(ComplianceViolationError);

    const attr = createBillingAttribution();
    expect(attr.workspace_id).toBe("ws-default");
    expect(attr.app_id).toBe("default-app");
  });
});
