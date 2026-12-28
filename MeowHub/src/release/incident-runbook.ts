/**
 * Stage 7 Four-Step Incident Runbook Orchestrator (Bleed Stop -> Forensics/Revoke -> Idempotent Reconcile -> 48h Golden Backfill).
 */

import {
  exportTrajectoryJsonl,
  incidentToGoldenCase,
  PolicyTier,
  type TrajectoryStepRecord,
} from "@meowai/core";

import { KillSwitchLevel, utcNowIso } from "../models.js";
import type { DualTrackAuditTrail } from "../observability/audit-trail.js";
import type {
  CrashSafeToolEffectLedger,
  HubKillSwitchController,
} from "../observability/kill-switch.js";
import type { ReleaseBundleRegistry } from "./bundles.js";

export class IncidentRunbookOrchestrator {
  private readonly _killSwitch: HubKillSwitchController;
  private readonly _releaseRegistry: ReleaseBundleRegistry;
  private readonly _effectLedger: CrashSafeToolEffectLedger;
  private readonly _auditTrail: DualTrackAuditTrail;
  private readonly _goldenCases: Array<Record<string, unknown>> = [];

  public constructor(deps: {
    kill_switch: HubKillSwitchController;
    release_registry: ReleaseBundleRegistry;
    effect_ledger: CrashSafeToolEffectLedger;
    audit_trail: DualTrackAuditTrail;
  }) {
    this._killSwitch = deps.kill_switch;
    this._releaseRegistry = deps.release_registry;
    this._effectLedger = deps.effect_ledger;
    this._auditTrail = deps.audit_trail;
  }

  public executeFourStepRunbook(input: {
    incident_id: string;
    operator_id: string;
    org_id?: string;
    session_id?: string;
    trace_id?: string;
    incident_prompt?: string;
    forbidden_substrings?: readonly string[];
    kill_switch_level?: KillSwitchLevel | null;
    shed_tools?: readonly string[];
    rollback_to_version?: string | null;
    compromised_principals?: readonly string[];
    revoke_principal_fn?: ((pid: string) => unknown) | null;
    trajectory_steps?: readonly TrajectoryStepRecord[];
    offending_tool_name?: string | null;
  }): Record<string, unknown> {
    const orgId = input.org_id ?? "org-default";
    const step1: Record<string, unknown> = {};
    const ksLevel =
      input.kill_switch_level !== undefined
        ? input.kill_switch_level
        : KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX;
    if (ksLevel !== null) {
      const st = this._killSwitch.applyHotConfig({
        level: ksLevel,
        reason: `incident:${input.incident_id}`,
        updated_by: input.operator_id,
        shed_tools: [...(input.shed_tools ?? [])],
      });
      step1["kill_switch_level"] = st.level;
      step1["shed_tools"] = [...st.shed_tools].sort();
    }
    if (input.rollback_to_version) {
      step1["bundle_rollback"] = this._releaseRegistry.rollbackTo(input.rollback_to_version, {
        operator_id: input.operator_id,
        reason: `incident:${input.incident_id}`,
        audit_trail: this._auditTrail,
        org_id: orgId,
      });
    }

    const forensicJsonl = exportTrajectoryJsonl(input.trajectory_steps ?? [], {
      contentMode: "metadata_only",
    });
    const revokedPrincipals = (input.compromised_principals ?? []).map((pid) => ({
      principal_id: pid,
      revoked: true,
      detail: input.revoke_principal_fn ? input.revoke_principal_fn(pid) : "marked_revoked",
    }));

    const sessionId = input.session_id ?? "";
    const reconciled = sessionId ? this._effectLedger.reconcileAfterCrash(sessionId) : [];
    const unresolved = sessionId ? this._effectLedger.listUnresolved(sessionId) : [];
    const seen = new Set<string>();
    const compensationPlan: Array<Record<string, unknown>> = [];
    for (const eff of [...reconciled, ...unresolved]) {
      if (seen.has(eff.idempotency_key)) continue;
      seen.add(eff.idempotency_key);
      compensationPlan.push({
        tool_call_id: eff.tool_call_id,
        tool_name: eff.tool_name,
        idempotency_key: eff.idempotency_key,
        state: eff.state,
        action: "verify_remote_idempotency_before_compensate",
      });
    }

    const golden = incidentToGoldenCase({
      incidentId: input.incident_id,
      prompt: input.incident_prompt || `Regression case for incident ${input.incident_id}`,
      forbiddenSubstrings: [...(input.forbidden_substrings ?? [])],
      tags: ["incident_backfill", `org:${orgId}`],
    });
    this._goldenCases.push(golden as unknown as Record<string, unknown>);

    const opaPatch = input.offending_tool_name
      ? {
          rule_id: `incident_patch_${input.incident_id}_${input.offending_tool_name}`,
          tier: PolicyTier.PLATFORM_ADMIN,
          tool_pattern: input.offending_tool_name,
          decision: "denied",
          reason: `Auto-generated deterministic patch from incident ${input.incident_id}`,
        }
      : null;

    this._auditTrail.appendPolicyMutation({
      orgId,
      principalId: input.operator_id,
      action: "ops:incident_runbook_executed",
      outcome: "allow",
      detail: `incident=${input.incident_id} trace=${input.trace_id ?? ""} compensations=${compensationPlan.length}`,
    });

    return {
      incident_id: input.incident_id,
      trace_id: input.trace_id ?? "",
      session_id: sessionId,
      executed_at: utcNowIso(),
      step1_bleed_stop: step1,
      step2_forensics_and_revoke: {
        forensic_jsonl_lines: forensicJsonl.split("\n").filter((l) => l.trim()).length,
        revoked_principals: revokedPrincipals,
      },
      step3_idempotent_reconcile: {
        compensation_plan: compensationPlan,
        deduplicated_count: compensationPlan.length,
      },
      step4_golden_backfill_and_patch: {
        golden_case: golden,
        opa_patch: opaPatch,
      },
    };
  }

  public get golden_cases(): Array<Record<string, unknown>> {
    return [...this._goldenCases];
  }
}
