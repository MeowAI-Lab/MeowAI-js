/**
 * Two-Phase Exact `Rational` Multi-Tenant Team Billing Ledger + Stage 5 Tenant->App->User Hierarchy & Compute Credits.
 */

import {
  BudgetExceededError,
  createTeamBudgetPolicy,
  DEFAULT_MODEL_PRICING,
  type LedgerEntry,
  type ModelPricing,
  type QuotaReservation,
  type QuotaReservationStatus,
  Rational,
  SANDBOX_EGRESS_PER_GB_USD,
  SANDBOX_RAM_GB_PER_SECOND_USD,
  SANDBOX_VCPU_PER_SECOND_USD,
  type TeamBudgetPolicy,
  TeamFinOpsLedger as CoreTeamFinOpsLedger,
  UnpricedModelError,
} from "@meowai/core";

import type { BillingAttribution } from "../models.js";

export {
  BudgetExceededError,
  createTeamBudgetPolicy,
  DEFAULT_MODEL_PRICING,
  type LedgerEntry,
  type ModelPricing,
  type QuotaReservation,
  type QuotaReservationStatus,
  SANDBOX_EGRESS_PER_GB_USD,
  SANDBOX_RAM_GB_PER_SECOND_USD,
  SANDBOX_VCPU_PER_SECOND_USD,
  type TeamBudgetPolicy,
  UnpricedModelError,
};

export class ComputeCreditsConverter {
  public readonly usd_per_credit: Rational;

  public constructor(usdPerCredit: Rational = Rational.of(1n, 100n)) {
    if (!usdPerCredit.gt(Rational.ZERO)) {
      throw new Error("COMPUTE_CREDITS_RATE_MUST_BE_POSITIVE");
    }
    this.usd_per_credit = usdPerCredit;
  }

  public usdToCredits(usd: Rational): Rational {
    return usd.div(this.usd_per_credit);
  }

  public creditsToUsd(credits: Rational): Rational {
    return credits.mul(this.usd_per_credit);
  }

  public static assertUnitMatches(
    declaredUnit: "usd" | "credit",
    expectedUnit: "usd" | "credit",
  ): void {
    if (declaredUnit !== expectedUnit) {
      throw new Error(`BILLING_UNIT_MISMATCH:declared=${declaredUnit} expected=${expectedUnit}`);
    }
  }
}

export interface BudgetHierarchyPolicy {
  readonly org_id: string;
  readonly app_id?: string | null;
  readonly user_id?: string | null;
  readonly hard_cap_amount: Rational;
  readonly unit?: "usd" | "credit";
  readonly soft_warn_ratio?: Rational;
  readonly downgrade_model_id?: string;
}

const MAX_TRACKED_HIERARCHY_KEYS = 50_000;

export class TeamFinOpsLedger extends CoreTeamFinOpsLedger {
  public readonly credits_converter: ComputeCreditsConverter;
  private readonly _hierarchyPolicies = new Map<string, BudgetHierarchyPolicy>();
  private readonly _trackedHierarchySpend = new Map<string, Rational>();
  private readonly _reservationHierarchyScopes = new Map<
    string,
    { scopes: string[]; reservedUsd: Rational; settled: boolean }
  >();

  public constructor(
    pricing?: Record<string, ModelPricing>,
    options: { credits_converter?: ComputeCreditsConverter } = {},
  ) {
    super(pricing);
    this.credits_converter = options.credits_converter ?? new ComputeCreditsConverter();
  }

  private static scopeKey(orgId: string, appId?: string | null, userId?: string | null): string {
    return `${orgId}\0${appId ?? "*"}\0${userId ?? "*"}`;
  }

  private static hierarchyScopesFor(attr: BillingAttribution): Array<[string, string]> {
    return [
      ["TENANT", TeamFinOpsLedger.scopeKey(attr.org_id, null, null)],
      ["APP", TeamFinOpsLedger.scopeKey(attr.org_id, attr.app_id, null)],
      ["USER", TeamFinOpsLedger.scopeKey(attr.org_id, attr.app_id, attr.principal_id)],
      ["USER_ORG", TeamFinOpsLedger.scopeKey(attr.org_id, null, attr.principal_id)],
    ];
  }

  private addHierarchySpend(key: string, delta: Rational): void {
    const prev = this._trackedHierarchySpend.get(key) ?? Rational.ZERO;
    const next = prev.add(delta);
    if (next.lte(Rational.ZERO)) {
      this._trackedHierarchySpend.delete(key);
      return;
    }
    if (!this._trackedHierarchySpend.has(key) && this._trackedHierarchySpend.size >= MAX_TRACKED_HIERARCHY_KEYS) {
      const oldest = this._trackedHierarchySpend.keys().next().value;
      if (oldest !== undefined) this._trackedHierarchySpend.delete(oldest);
    }
    this._trackedHierarchySpend.set(key, next);
  }

  private estimateWorstCaseUsd(params: {
    attribution: BillingAttribution;
    estimatedInputTokens: number;
    maxOutputTokens: number;
  }): Rational {
    const price = this.pricing[params.attribution.model_id];
    if (!price) {
      throw new UnpricedModelError(`UNPRICED_MODEL_FAIL_CLOSED:${params.attribution.model_id}`);
    }
    let worstInputRate = price.input_per_1m;
    if (price.cache_read_per_1m.gt(worstInputRate)) worstInputRate = price.cache_read_per_1m;
    if (price.cache_write_per_1m.gt(worstInputRate)) worstInputRate = price.cache_write_per_1m;
    return Rational.of(Math.max(0, params.estimatedInputTokens), 1_000_000)
      .mul(worstInputRate)
      .add(Rational.of(Math.max(0, params.maxOutputTokens), 1_000_000).mul(price.output_per_1m));
  }

  public setHierarchyBudget(policy: BudgetHierarchyPolicy): void {
    this._hierarchyPolicies.set(
      TeamFinOpsLedger.scopeKey(policy.org_id, policy.app_id, policy.user_id),
      policy,
    );
  }

  public override reserveLlmBudget(params: {
    attribution: BillingAttribution;
    estimatedInputTokens: number;
    maxOutputTokens: number;
    dedupToken?: string | null;
  }): [QuotaReservation, boolean, string | null] {
    // Pre-check all hierarchy policies BEFORE calling super.reserveLlmBudget so rejections
    // NEVER leak parent teamReservedUsd!
    const worstCase = this.estimateWorstCaseUsd(params);
    const scopes = TeamFinOpsLedger.hierarchyScopesFor(params.attribution);
    let hierarchySoftWarn = false;
    let hierarchyDowngrade: string | null = null;

    for (const [levelName, key] of scopes) {
      const pol = this._hierarchyPolicies.get(key);
      if (!pol) continue;
      const capUsd =
        (pol.unit ?? "usd") === "credit"
          ? this.credits_converter.creditsToUsd(pol.hard_cap_amount)
          : pol.hard_cap_amount;
      const current = this._trackedHierarchySpend.get(key) ?? Rational.ZERO;
      const projected = current.add(worstCase);
      if (projected.gt(capUsd)) {
        throw new BudgetExceededError(
          `${levelName}_BUDGET_100PCT_BLOCKED:${key.replaceAll("\0", "|")} projected=$${projected.toNumber().toFixed(4)} > cap=$${capUsd.toNumber().toFixed(4)} (unit=${pol.unit ?? "usd"}; read-only history remains open)`,
        );
      }
      const warnRatio = pol.soft_warn_ratio ?? Rational.of(4n, 5n);
      if (projected.gte(capUsd.mul(warnRatio))) {
        hierarchySoftWarn = true;
        hierarchyDowngrade = pol.downgrade_model_id ?? "gemini-2.5-flash";
      }
    }

    const [res, baseSoftWarn, baseDowngrade] = super.reserveLlmBudget(params);
    const scopeKeys = scopes.map(([, k]) => k);
    for (const key of scopeKeys) {
      this.addHierarchySpend(key, res.reserved_usd);
    }
    this._reservationHierarchyScopes.set(res.reservation_id, {
      scopes: scopeKeys,
      reservedUsd: res.reserved_usd,
      settled: false,
    });
    if (this._reservationHierarchyScopes.size > MAX_TRACKED_HIERARCHY_KEYS) {
      for (const [id, meta] of this._reservationHierarchyScopes) {
        if (this._reservationHierarchyScopes.size <= MAX_TRACKED_HIERARCHY_KEYS) break;
        if (meta.settled) this._reservationHierarchyScopes.delete(id);
      }
    }

    return [
      res,
      baseSoftWarn || hierarchySoftWarn,
      hierarchySoftWarn ? hierarchyDowngrade : baseDowngrade,
    ];
  }

  public override commitLlmUsage(
    reservationId: string,
    params: {
      inputUncachedTokens: number;
      cacheWriteTokens?: number;
      cacheReadTokens?: number;
      outputTokens?: number;
      reasoningTokens?: number;
      spanKind?: string;
    },
  ): Rational {
    const actualUsd = super.commitLlmUsage(reservationId, params);
    const meta = this._reservationHierarchyScopes.get(reservationId);
    if (meta && !meta.settled && (params.spanKind ?? "SERVER").toUpperCase() === "SERVER") {
      meta.settled = true;
      const diff = actualUsd.sub(meta.reservedUsd);
      for (const key of meta.scopes) {
        this.addHierarchySpend(key, diff);
      }
    }
    return actualUsd;
  }

  public override lockReservationFailClosed(reservationId: string): void {
    super.lockReservationFailClosed(reservationId);
    const meta = this._reservationHierarchyScopes.get(reservationId);
    if (meta) {
      meta.settled = true;
    }
  }

  public override chargeSandboxTco(params: {
    attribution: BillingAttribution;
    vcpuSeconds: number;
    ramGbSeconds: number;
    egressGb?: number;
  }): Rational {
    const cost = super.chargeSandboxTco(params);
    if (cost.gt(Rational.ZERO)) {
      for (const [, key] of TeamFinOpsLedger.hierarchyScopesFor(params.attribution)) {
        this.addHierarchySpend(key, cost);
      }
    }
    return cost;
  }
}
