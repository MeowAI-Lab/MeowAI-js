/**
 * Tests for Two-Phase Rational FinOps Billing, DRF Limiter, Model Router, OTel ReattachedTrace & Audit.
 */

import { Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  BudgetExceededError,
  createTeamBudgetPolicy,
  TeamFinOpsLedger,
  UnpricedModelError,
} from "../src/billing/ledger.js";
import { UnifiedModelRouter } from "../src/billing/llm-router.js";
import { AtomicBoundedRateLimiter, DrfFairScheduler } from "../src/billing/rate-limit-drf.js";
import { HubSettings } from "../src/config.js";
import { EnterpriseMcpKnowledgeGateway } from "../src/integrations/siblings.js";
import { createBillingAttribution, KillSwitchLevel } from "../src/models.js";
import { DualTrackAuditTrail } from "../src/observability/audit-trail.js";
import {
  CrashSafeToolEffectLedger,
  HubKillSwitchController,
} from "../src/observability/kill-switch.js";
import { HubTelemetryCollector } from "../src/observability/telemetry.js";

describe("FinOps Billing, DRF, Model Router, OTel ReattachedTrace & Dual-Track Audit", () => {
  it("two-phase Rational FinOps reservations, reasoning invariant, TCO & unpriced fail-closed", () => {
    const ledger = new TeamFinOpsLedger();
    ledger.setTeamBudget(
      createTeamBudgetPolicy({
        org_id: "org-default",
        team_id: "fw",
        monthly_hard_cap_usd: Rational.fromString("0.05"),
        soft_warn_ratio: Rational.of(4, 5),
      }),
    );
    const attr = createBillingAttribution({
      org_id: "org-default",
      team_id: "fw",
      model_id: "claude-sonnet-4-6",
    });

    expect(() =>
      ledger.reserveLlmBudget({
        attribution: createBillingAttribution({
          org_id: "org-default",
          team_id: "fw",
          model_id: "unknown-model",
        }),
        estimatedInputTokens: 100,
        maxOutputTokens: 100,
      }),
    ).toThrow(UnpricedModelError);

    const [r1] = ledger.reserveLlmBudget({
      attribution: attr,
      estimatedInputTokens: 1000,
      maxOutputTokens: 2000,
    });
    expect(() =>
      ledger.reserveLlmBudget({
        attribution: attr,
        estimatedInputTokens: 1000,
        maxOutputTokens: 2000,
      }),
    ).toThrow(BudgetExceededError);

    expect(
      ledger
        .commitLlmUsage(r1.reservation_id, {
          inputUncachedTokens: 500,
          outputTokens: 200,
          spanKind: "CLIENT",
        })
        .equals(Rational.ZERO),
    ).toBe(true);

    expect(() =>
      ledger.commitLlmUsage(r1.reservation_id, {
        inputUncachedTokens: 500,
        outputTokens: 100,
        reasoningTokens: 150,
        spanKind: "SERVER",
      }),
    ).toThrow(/BILLING_INVARIANT_VIOLATION/);

    const actual = ledger.commitLlmUsage(r1.reservation_id, {
      inputUncachedTokens: 500,
      cacheReadTokens: 1000,
      outputTokens: 200,
      reasoningTokens: 80,
      spanKind: "SERVER",
    });
    expect(actual.gt(Rational.ZERO)).toBe(true);
    expect(
      ledger
        .commitLlmUsage(r1.reservation_id, { inputUncachedTokens: 500, outputTokens: 200 })
        .equals(actual),
    ).toBe(true);

    const tco = ledger.chargeSandboxTco({
      attribution: attr,
      vcpuSeconds: 60.0,
      ramGbSeconds: 120.0,
      egressGb: 0.01,
    });
    expect(tco.gt(Rational.ZERO)).toBe(true);
    const report = ledger.chargebackReport({ orgId: "org-default" });
    expect(report["entries_count"]).toBe(2);
    expect((report["by_category_usd"] as Record<string, number>)["sandbox_tco"]).toBeGreaterThan(0);
  });

  it("rate limiter, DRF, model router, OTel ReattachedTrace, audit chain & ACL revocation", () => {
    const rl = new AtomicBoundedRateLimiter({ maxRequestsPerMinute: 2, maxTrackedKeys: 16 });
    expect(rl.checkAndConsume("t1", { nowTs: 10.0 }).allowed).toBe(true);
    expect(rl.checkAndConsume("T1", { nowTs: 11.0 }).allowed).toBe(true);
    expect(rl.checkAndConsume("t1", { nowTs: 12.0 }).allowed).toBe(false);

    const drf = new DrfFairScheduler({
      totalVcpus: 8.0,
      totalRamGb: 32.0,
      maxDominantSharePerTenant: 0.5,
    });
    expect(drf.admitSandbox("org-default/fw", { vcpus: 4.0, ramGb: 8.0 })[0]).toBe(true);
    expect(drf.admitSandbox("org-default/fw", { vcpus: 2.0, ramGb: 4.0 })[0]).toBe(false);

    const router = new UnifiedModelRouter({ zdrEnforced: true, inferenceGeo: "cn-shanghai" });
    const plan = router.prepareRequest({
      orgId: "org-default",
      targetProvider: "openai",
      modelId: "gpt-5.5",
      systemPrefix: "SYS",
      frozenTools: ["read", "write"],
      incomingHeaders: { "anthropic-beta": "prompt-caching", "x-session-affinity": "s1" },
      reasoningBlocks: [{ provider: "anthropic", signature: "sig1" }],
      isCrossProviderFallback: true,
    });
    expect(plan.stripped_incompatible_fields).toContain("anthropic-beta");
    expect(plan.preserved_reasoning_blocks).toEqual([]);
    expect(plan.zdr_enforced).toBe(true);

    const otel = new HubTelemetryCollector();
    const snap = otel.startTrace({ workflowName: "wf1", tracingApiKey: "trace-secret" });
    expect(otel.traceStartsEmitted).toBe(1);
    expect(otel.reattachTrace(snap, { tracingApiKey: "trace-secret" })).toBe(snap.trace_id);
    expect(otel.traceStartsEmitted).toBe(1);
    expect(() => otel.reattachTrace(snap, { tracingApiKey: "wrong-key" })).toThrow();

    const sp = otel.recordSpan({
      name: "turn",
      traceId: snap.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: { byok: { api_key: "k" } },
    });
    expect(sp.isError).toBe(false);
    expect(sp.attributes["byok"]).toBe("[redacted]");

    const audit = new DualTrackAuditTrail();
    const r = audit.appendPolicyMutation({
      orgId: "org-default",
      principalId: "u1",
      action: "k",
      outcome: "ok",
      detail: "bad\x00nul",
    });
    expect(r.detail).not.toContain("\x00");
    audit.appendAccessDecision({
      orgId: "org-default",
      principalId: "u1",
      action: "r",
      outcome: "allow",
      detail: "ok",
    });
    expect(audit.exportSoc2EvidenceBundle({ orgId: "org-default" })["hash_chain_intact"]).toBe(
      true,
    );

    const effects = new CrashSafeToolEffectLedger();
    effects.recordStarted({
      tool_call_id: "tc9",
      session_id: "s1",
      tool_name: "deploy",
      idempotency_key: "ik9",
    });
    const unresolved = effects.reconcileAfterCrash("s1");
    expect(unresolved).toHaveLength(1);
    expect(unresolved[0]?.state).toBe("unknown_after_crash");

    const ks = new HubKillSwitchController();
    ks.setLevel(KillSwitchLevel.GLOBAL_KILL, "drill");
    expect(ks.state.allowAnyExecution()).toBe(false);

    const mcpGw = new EnterpriseMcpKnowledgeGateway(new HubSettings());
    const ev = mcpGw.queryEnterpriseKnowledge({ tenant_id: "org-default", question: "402" });
    expect(ev).toHaveLength(2);
    mcpGw.revokeDocumentAcl("wiki/runbooks/err-sys-402");
    const erased = mcpGw.stripRevokedHistoricalEvidence(ev);
    expect(erased.every((x) => x.doc_id !== "wiki/runbooks/err-sys-402")).toBe(true);
  });
});
