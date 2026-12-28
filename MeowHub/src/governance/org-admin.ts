/**
 * Stage 5 Org Admin Governance: Fixed-Release Quotas, Irreversible Workspace Archival,
 * 90d Stale Key Sweep & Per-Turn Inference Geo Residency Lock.
 */

import crypto from "node:crypto";
import { BudgetExceededError, Rational } from "@meowai/core";

import { utcNowIso } from "../models.js";

export class BillingUnitMismatchError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "BillingUnitMismatchError";
  }
}

export class WorkspaceArchiveConfirmationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "WorkspaceArchiveConfirmationError";
  }
}

export class InferenceGeoDeniedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "InferenceGeoDeniedError";
  }
}

export interface FixedReleaseQuotaPlan {
  readonly plan_id: string;
  readonly org_id: string;
  readonly workspace_id: string;
  readonly total_quota: Rational;
  readonly initial_release: Rational;
  readonly release_step: Rational;
  readonly release_interval_hours: number;
  readonly unit: "credit" | "usd";
  readonly started_at: Date;
  consumed: Rational;
}

export class FixedReleaseQuotaController {
  private readonly _plans = new Map<string, FixedReleaseQuotaPlan>();

  public static verifyBillingUnitMatch(
    declaredUnit: "credit" | "usd",
    providerUnit: "credit" | "usd",
  ): void {
    if (declaredUnit !== providerUnit) {
      throw new BillingUnitMismatchError(
        `BILLING_UNIT_MISMATCH_FAIL_CLOSED:declared=${declaredUnit} provider=${providerUnit}`,
      );
    }
  }

  public registerPlan(input: {
    org_id: string;
    workspace_id: string;
    total_quota: Rational;
    initial_release?: Rational;
    release_step?: Rational;
    release_interval_hours?: number;
    declared_unit?: "credit" | "usd";
    provider_unit?: "credit" | "usd";
    started_at?: Date;
    plan_id?: string;
  }): FixedReleaseQuotaPlan {
    const declared = input.declared_unit ?? "credit";
    const provider = input.provider_unit ?? "credit";
    FixedReleaseQuotaController.verifyBillingUnitMatch(declared, provider);
    const interval = input.release_interval_hours ?? 168;
    const init = input.initial_release ?? Rational.of(500n, 1n);
    const step = input.release_step ?? Rational.of(500n, 1n);
    if (input.total_quota.lte(Rational.ZERO) || interval < 1) {
      throw new Error("INVALID_FIXED_RELEASE_PLAN_PARAMETERS");
    }
    const cappedInit = init.gt(input.total_quota) ? input.total_quota : init;
    const plan: FixedReleaseQuotaPlan = {
      plan_id: input.plan_id ?? `frq_${crypto.randomBytes(5).toString("hex")}`,
      org_id: input.org_id,
      workspace_id: input.workspace_id,
      total_quota: input.total_quota,
      initial_release: cappedInit,
      release_step: step,
      release_interval_hours: interval,
      unit: declared,
      started_at: input.started_at ?? new Date(),
      consumed: Rational.ZERO,
    };
    this._plans.set(plan.plan_id, plan);
    return plan;
  }

  public releasedQuotaAt(planId: string, now?: Date): Rational {
    const plan = this._plans.get(planId);
    if (!plan) throw new Error(`UNKNOWN_FIXED_RELEASE_PLAN:${planId}`);
    const ref = now ?? new Date();
    const elapsedHours = Math.max(0, (ref.getTime() - plan.started_at.getTime()) / 3_600_000);
    const intervals = BigInt(Math.floor(elapsedHours / plan.release_interval_hours));
    const released = plan.initial_release.add(plan.release_step.mul(Rational.of(intervals, 1n)));
    return released.gt(plan.total_quota) ? plan.total_quota : released;
  }

  public consume(planId: string, amount: Rational, now?: Date): Record<string, unknown> {
    if (amount.lt(Rational.ZERO)) throw new Error("CONSUME_AMOUNT_MUST_BE_NON_NEGATIVE");
    const plan = this._plans.get(planId);
    if (!plan) throw new Error(`UNKNOWN_FIXED_RELEASE_PLAN:${planId}`);
    const released = this.releasedQuotaAt(planId, now);
    const projected = plan.consumed.add(amount);
    if (projected.gt(released)) {
      throw new BudgetExceededError(
        `FIXED_RELEASE_WINDOW_EXHAUSTED:${planId}:projected=${projected.toString()} > released=${released.toString()} ${plan.unit}`,
      );
    }
    plan.consumed = projected;
    return {
      plan_id: plan.plan_id,
      unit: plan.unit,
      consumed: plan.consumed.toString(),
      released: released.toString(),
      remaining_in_window: released.sub(plan.consumed).toString(),
      total_quota: plan.total_quota.toString(),
    };
  }
}

export interface WorkspaceRecord {
  readonly workspace_id: string;
  readonly org_id: string;
  readonly name: string;
  readonly environment: string;
  status: "active" | "archived";
  allowed_inference_geos: Set<string>;
  readonly created_at: string;
  archived_at: string | null;
}

export interface WorkspaceApiKeyRecord {
  readonly key_id: string;
  readonly workspace_id: string;
  readonly org_id: string;
  readonly principal_id: string;
  readonly auth_kind: "static_api_key" | "oidc_service_account";
  status: "active" | "disabled" | "revoked";
  readonly created_at: Date;
  revoked_reason: string | null;
}

export class WorkspaceAndKeyGovernanceManager {
  private readonly _defaultAllowedGeos: Set<string>;
  private readonly _onKeyRevoked?: ((rec: WorkspaceApiKeyRecord) => void) | null;
  private readonly _workspaces = new Map<string, WorkspaceRecord>();
  private readonly _keys = new Map<string, WorkspaceApiKeyRecord>();

  public constructor(options: {
    default_allowed_geos?: Iterable<string>;
    on_key_revoked?: ((rec: WorkspaceApiKeyRecord) => void) | null;
  } = {}) {
    this._defaultAllowedGeos = new Set(
      [...(options.default_allowed_geos ?? ["cn-shanghai"])]
        .map((g) => g.trim().toLowerCase())
        .filter(Boolean),
    );
    this._onKeyRevoked = options.on_key_revoked;
    this.createWorkspace({
      workspace_id: "ws-default",
      org_id: "org-default",
      name: "Default Workspace",
      environment: "production",
      allowed_inference_geos: this._defaultAllowedGeos,
    });
  }

  public createWorkspace(input: {
    workspace_id: string;
    org_id: string;
    name: string;
    environment?: string;
    allowed_inference_geos?: Iterable<string> | null;
  }): WorkspaceRecord {
    const wsId = input.workspace_id.trim();
    const orgId = input.org_id.trim();
    const name = input.name.trim();
    if (!wsId) throw new Error("WORKSPACE_ID_REQUIRED");
    if (!orgId) throw new Error("WORKSPACE_ORG_ID_REQUIRED");
    if (!name) throw new Error("WORKSPACE_NAME_REQUIRED");

    const existing = this._workspaces.get(wsId);
    if (existing) {
      if (existing.status === "archived") {
        throw new Error(`WORKSPACE_ARCHIVED_CANNOT_RESURRECT:${wsId}`);
      }
      throw new Error(`WORKSPACE_ALREADY_EXISTS:${wsId}`);
    }

    const geos = new Set(
      [...(input.allowed_inference_geos ?? this._defaultAllowedGeos)]
        .map((g) => g.trim().toLowerCase())
        .filter(Boolean),
    );
    if (geos.size === 0) throw new Error("WORKSPACE_ALLOWED_INFERENCE_GEOS_REQUIRED");
    const ws: WorkspaceRecord = {
      workspace_id: wsId,
      org_id: orgId,
      name,
      environment: (input.environment ?? "production").trim(),
      status: "active",
      allowed_inference_geos: geos,
      created_at: utcNowIso(),
      archived_at: null,
    };
    this._workspaces.set(ws.workspace_id, ws);
    return ws;
  }

  public getWorkspace(workspaceId: string): WorkspaceRecord | undefined {
    return this._workspaces.get(workspaceId);
  }

  public issueWorkspaceKey(input: {
    workspace_id: string;
    principal_id: string;
    auth_kind?: "static_api_key" | "oidc_service_account";
    created_at?: Date;
  }): WorkspaceApiKeyRecord {
    const ws = this._workspaces.get(input.workspace_id);
    if (!ws) throw new Error(`UNKNOWN_WORKSPACE:${input.workspace_id}`);
    if (ws.status === "archived") {
      throw new Error(`WORKSPACE_ARCHIVED_IRREVERSIBLE:${input.workspace_id}`);
    }
    const rec: WorkspaceApiKeyRecord = {
      key_id: `wsk_${crypto.randomBytes(5).toString("hex")}`,
      workspace_id: ws.workspace_id,
      org_id: ws.org_id,
      principal_id: input.principal_id,
      auth_kind: input.auth_kind ?? "static_api_key",
      status: "active",
      created_at: input.created_at ?? new Date(),
      revoked_reason: null,
    };
    this._keys.set(rec.key_id, rec);
    return rec;
  }

  public disableApiKey(keyId: string): WorkspaceApiKeyRecord {
    const rec = this._keys.get(keyId);
    if (!rec) throw new Error(`UNKNOWN_WORKSPACE_KEY:${keyId}`);
    if (rec.status === "revoked") throw new Error(`API_KEY_PERMANENTLY_REVOKED:${keyId}`);
    rec.status = "disabled";
    return rec;
  }

  public reactivateApiKey(keyId: string): WorkspaceApiKeyRecord {
    const rec = this._keys.get(keyId);
    if (!rec) throw new Error(`UNKNOWN_WORKSPACE_KEY:${keyId}`);
    const ws = this._workspaces.get(rec.workspace_id);
    if (!ws || ws.status === "archived") {
      throw new Error(`CANNOT_REACTIVATE_KEY_IN_ARCHIVED_WORKSPACE:${rec.workspace_id}`);
    }
    if (rec.status === "revoked") throw new Error(`API_KEY_PERMANENTLY_REVOKED:${keyId}`);
    rec.status = "active";
    return rec;
  }

  public archiveWorkspace(
    workspaceId: string,
    confirmIrreversible: string,
  ): Record<string, unknown> {
    const ws = this._workspaces.get(workspaceId);
    if (!ws) throw new Error(`UNKNOWN_WORKSPACE:${workspaceId}`);
    const expected = `ARCHIVE:${workspaceId}`;
    if (confirmIrreversible !== expected) {
      throw new WorkspaceArchiveConfirmationError(
        `IRREVERSIBLE_ARCHIVE_CONFIRMATION_REQUIRED:expected=${expected}`,
      );
    }
    ws.status = "archived";
    ws.archived_at = utcNowIso();
    const revokedKeys: string[] = [];
    for (const k of this._keys.values()) {
      if (k.workspace_id === workspaceId && k.status !== "revoked") {
        k.status = "revoked";
        k.revoked_reason = "workspace_archived_irreversible";
        revokedKeys.push(k.key_id);
        this._onKeyRevoked?.(k);
      }
    }
    return {
      workspace_id: workspaceId,
      status: ws.status,
      irreversible: true,
      archived_at: ws.archived_at,
      cascade_revoked_keys: revokedKeys,
    };
  }

  public sweepStaleApiKeys(options: { max_age_days?: number; now?: Date } = {}): Record<string, unknown> {
    const maxAgeDays = options.max_age_days ?? 90;
    if (maxAgeDays < 1) throw new Error("MAX_AGE_DAYS_MUST_BE_GE_1");
    const refNow = options.now ?? new Date();
    const cutoffMs = refNow.getTime() - maxAgeDays * 86_400_000;
    const revoked: string[] = [];
    const oidcExempt: string[] = [];
    for (const k of this._keys.values()) {
      if (k.status !== "active") continue;
      if (k.auth_kind === "oidc_service_account") {
        oidcExempt.push(k.key_id);
        continue;
      }
      if (k.created_at.getTime() <= cutoffMs) {
        k.status = "revoked";
        k.revoked_reason = `stale_static_key_exceeded_${maxAgeDays}d`;
        revoked.push(k.key_id);
        this._onKeyRevoked?.(k);
      }
    }
    return {
      max_age_days: maxAgeDays,
      revoked_stale_keys: revoked,
      oidc_service_accounts_exempt: oidcExempt,
      swept_at: refNow.toISOString(),
    };
  }

  public updateAllowedInferenceGeos(
    workspaceId: string,
    allowedGeos: Iterable<string>,
  ): WorkspaceRecord {
    const ws = this._workspaces.get(workspaceId);
    if (!ws) throw new Error(`UNKNOWN_WORKSPACE:${workspaceId}`);
    if (ws.status === "archived") throw new Error(`WORKSPACE_ARCHIVED_IRREVERSIBLE:${workspaceId}`);
    const cleaned = new Set([...allowedGeos].map((g) => g.trim().toLowerCase()).filter(Boolean));
    if (cleaned.size === 0) throw new Error("WORKSPACE_ALLOWED_INFERENCE_GEOS_CANNOT_BE_EMPTY");
    ws.allowed_inference_geos = cleaned;
    return ws;
  }

  public enforceInferenceGeoForTurn(workspaceId: string, requestedGeo: string): void {
    const ws = this._workspaces.get(workspaceId);
    if (!ws) throw new InferenceGeoDeniedError(`UNKNOWN_WORKSPACE_FOR_GEO_CHECK:${workspaceId}`);
    if (ws.status !== "active") {
      throw new InferenceGeoDeniedError(`WORKSPACE_NOT_ACTIVE:${workspaceId}:${ws.status}`);
    }
    const norm = requestedGeo.trim().toLowerCase();
    if (!ws.allowed_inference_geos.has(norm)) {
      throw new InferenceGeoDeniedError(
        `INFERENCE_GEO_REVOKED_FOR_WORKSPACE:${workspaceId}:requested=${norm} allowed=${JSON.stringify([...ws.allowed_inference_geos].sort())}`,
      );
    }
  }
}
