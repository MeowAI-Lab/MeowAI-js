/**
 * Two-Phase Exact `Rational` FinOps Ledger, Atomic Bounded Rate Limiter & DRF Fair Scheduler (Ch15/Ch17).
 *
 * Enterprise FinOps, Rate Limiting & Scheduling primitives:
 * 1. Two-phase pessimistic `reserveLlmBudget()` -> `commitLlmUsage()` / `lockReservationFailClosed()`
 *    using exact `BigInt` `Rational` arithmetic (zero IEEE-754 float drift).
 * 2. `UnpricedModelError` fail-closed on missing pricing.
 * 3. Hard billing invariant: `reasoning_tokens <= output_tokens` AND `span_kind === "SERVER"` only.
 * 4. Optional non-LLM Sandbox Compute TCO attribution (`chargeSandboxTco`).
 * 5. `AtomicBoundedRateLimiter` (LRU bounded fail-closed saturation).
 * 6. `DrfFairScheduler` (Dominant Resource Fairness preventing noisy-neighbor starvation).
 */

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

import { utcNowIso } from "./crypto.js";
import { Rational } from "./rational.js";

export class BudgetExceededError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "BudgetExceededError";
  }
}

export class UnpricedModelError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "UnpricedModelError";
  }
}

export interface BillingAttribution {
  readonly org_id: string;
  readonly cost_center: string;
  readonly team_id: string;
  readonly project_id: string;
  readonly user_id: string;
  readonly harness_id: string;
  readonly model_id: string;
}

export function createBillingAttribution(
  overrides: Partial<BillingAttribution> = {},
): BillingAttribution {
  return {
    org_id: overrides.org_id ?? "org-default",
    cost_center: overrides.cost_center ?? "cc-engineering",
    team_id: overrides.team_id ?? "team-platform",
    project_id: overrides.project_id ?? "proj-core",
    user_id: overrides.user_id ?? "user-alice",
    harness_id: overrides.harness_id ?? "meow-service",
    model_id: overrides.model_id ?? "claude-sonnet-4-6",
  };
}

export interface ModelPricing {
  readonly input_per_1m: Rational;
  readonly cache_write_per_1m: Rational;
  readonly cache_read_per_1m: Rational;
  readonly output_per_1m: Rational;
}

export const DEFAULT_MODEL_PRICING: Readonly<Record<string, ModelPricing>> = {
  "claude-sonnet-4-6": {
    input_per_1m: Rational.of(3n),
    cache_write_per_1m: Rational.of(375n, 100n),
    cache_read_per_1m: Rational.of(3n, 10n),
    output_per_1m: Rational.of(15n),
  },
  "gpt-5.5": {
    input_per_1m: Rational.of(25n, 10n),
    cache_write_per_1m: Rational.of(25n, 10n),
    cache_read_per_1m: Rational.of(25n, 100n),
    output_per_1m: Rational.of(10n),
  },
  "gpt-4o": {
    input_per_1m: Rational.of(25n, 10n),
    cache_write_per_1m: Rational.of(25n, 10n),
    cache_read_per_1m: Rational.of(125n, 100n),
    output_per_1m: Rational.of(10n),
  },
  "gpt-4o-mini": {
    input_per_1m: Rational.of(15n, 100n),
    cache_write_per_1m: Rational.of(15n, 100n),
    cache_read_per_1m: Rational.of(75n, 1000n),
    output_per_1m: Rational.of(60n, 100n),
  },
  "gemini-2.5-pro": {
    input_per_1m: Rational.of(125n, 100n),
    cache_write_per_1m: Rational.of(125n, 100n),
    cache_read_per_1m: Rational.of(31n, 100n),
    output_per_1m: Rational.of(10n),
  },
  "gemini-2.5-flash": {
    input_per_1m: Rational.of(15n, 100n),
    cache_write_per_1m: Rational.of(15n, 100n),
    cache_read_per_1m: Rational.of(4n, 100n),
    output_per_1m: Rational.of(60n, 100n),
  },
  "meowharness-native": {
    input_per_1m: Rational.of(1n),
    cache_write_per_1m: Rational.of(1n),
    cache_read_per_1m: Rational.of(1n, 10n),
    output_per_1m: Rational.of(4n),
  },
  "meowflow-graph": {
    input_per_1m: Rational.of(1n),
    cache_write_per_1m: Rational.of(1n),
    cache_read_per_1m: Rational.of(1n, 10n),
    output_per_1m: Rational.of(4n),
  },
  "scripted-offline-v1": {
    input_per_1m: Rational.of(5n, 10n),
    cache_write_per_1m: Rational.of(5n, 10n),
    cache_read_per_1m: Rational.of(5n, 100n),
    output_per_1m: Rational.of(2n),
  },
};

export const SANDBOX_VCPU_PER_SECOND_USD = Rational.of(15n, 1_000_000n);
export const SANDBOX_RAM_GB_PER_SECOND_USD = Rational.of(4n, 1_000_000n);
export const SANDBOX_EGRESS_PER_GB_USD = Rational.of(9n, 100n);

export interface TeamBudgetPolicy {
  readonly org_id: string;
  readonly team_id: string;
  readonly monthly_hard_cap_usd: Rational;
  readonly soft_warn_ratio: Rational;
  readonly downgrade_model_id: string;
}

export function createTeamBudgetPolicy(params: {
  org_id: string;
  team_id: string;
  monthly_hard_cap_usd: Rational;
  soft_warn_ratio?: Rational;
  downgrade_model_id?: string;
}): TeamBudgetPolicy {
  return {
    org_id: params.org_id,
    team_id: params.team_id,
    monthly_hard_cap_usd: params.monthly_hard_cap_usd,
    soft_warn_ratio: params.soft_warn_ratio ?? Rational.of(4n, 5n),
    downgrade_model_id: params.downgrade_model_id ?? "gemini-2.5-pro",
  };
}

export type QuotaReservationStatus =
  | "RESERVED"
  | "COMMITTED"
  | "RELEASED"
  | "LOCKED_FAIL_CLOSED";

export interface QuotaReservation {
  reservation_id: string;
  attribution: BillingAttribution;
  reserved_usd: Rational;
  actual_usd: Rational;
  status: QuotaReservationStatus;
  dedup_token: string;
  created_at: string;
}

export interface LedgerEntry {
  readonly entry_id: string;
  readonly category: "llm_tokens" | "sandbox_tco";
  readonly attribution: BillingAttribution;
  readonly cost_usd: Rational;
  readonly input_tokens: number;
  readonly cache_read_tokens: number;
  readonly cache_write_tokens: number;
  readonly output_tokens: number;
  readonly reasoning_tokens: number;
  readonly sandbox_vcpu_seconds: number;
  readonly sandbox_ram_gb_seconds: number;
  readonly recorded_at: string;
}

export class TeamFinOpsLedger {
  public readonly pricing: Record<string, ModelPricing>;
  private readonly teamPolicies = new Map<string, TeamBudgetPolicy>();
  private readonly reservations = new Map<string, QuotaReservation>();
  private readonly teamCommittedUsd = new Map<string, Rational>();
  private readonly teamReservedUsd = new Map<string, Rational>();
  private readonly entries: LedgerEntry[] = [];
  private readonly dedupTokens = new Set<string>();
  private readonly maxEntries: number;
  private readonly maxDedupTokens: number;
  private readonly maxReservations: number;

  public constructor(
    pricing?: Record<string, ModelPricing>,
    options: { maxEntries?: number; maxDedupTokens?: number; maxReservations?: number } = {},
  ) {
    this.pricing = { ...(pricing ?? DEFAULT_MODEL_PRICING) };
    this.maxEntries = Math.max(100, options.maxEntries ?? 100_000);
    this.maxDedupTokens = Math.max(100, options.maxDedupTokens ?? 100_000);
    this.maxReservations = Math.max(1, Math.trunc(options.maxReservations ?? 10_000));
  }

  private pruneTerminalReservations(): void {
    if (this.reservations.size <= this.maxReservations) {
      return;
    }
    for (const [id, r] of this.reservations) {
      if (this.reservations.size <= this.maxReservations) {
        break;
      }
      if (r.status === "COMMITTED" || r.status === "RELEASED") {
        this.reservations.delete(id);
      }
    }
  }

  private static teamKey(orgId: string, teamId: string): string {
    return `${orgId}\0${teamId}`;
  }

  private addTeamCommitted(orgId: string, teamId: string, delta: Rational): void {
    const k = TeamFinOpsLedger.teamKey(orgId, teamId);
    this.teamCommittedUsd.set(k, (this.teamCommittedUsd.get(k) ?? Rational.ZERO).add(delta));
  }

  private addTeamReserved(orgId: string, teamId: string, delta: Rational): void {
    const k = TeamFinOpsLedger.teamKey(orgId, teamId);
    const next = (this.teamReservedUsd.get(k) ?? Rational.ZERO).add(delta);
    if (next.lte(Rational.ZERO)) {
      this.teamReservedUsd.delete(k);
    } else {
      this.teamReservedUsd.set(k, next);
    }
  }

  private pushEntry(entry: LedgerEntry): void {
    this.entries.push(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.splice(0, this.entries.length - this.maxEntries);
    }
    this.addTeamCommitted(entry.attribution.org_id, entry.attribution.team_id, entry.cost_usd);
  }

  private recordDedupToken(token: string): void {
    this.dedupTokens.add(token);
    if (this.dedupTokens.size > this.maxDedupTokens) {
      const oldest = this.dedupTokens.values().next().value;
      if (oldest !== undefined) this.dedupTokens.delete(oldest);
    }
  }

  public setTeamBudget(policy: TeamBudgetPolicy): void {
    this.teamPolicies.set(TeamFinOpsLedger.teamKey(policy.org_id, policy.team_id), policy);
  }

  public effectiveCommittedAndReserved(orgId: string, teamId: string): Rational {
    const k = TeamFinOpsLedger.teamKey(orgId, teamId);
    const committed = this.teamCommittedUsd.get(k) ?? Rational.ZERO;
    const reserved = this.teamReservedUsd.get(k) ?? Rational.ZERO;
    return committed.add(reserved);
  }

  private requirePricing(modelId: string): ModelPricing {
    const p = this.pricing[modelId];
    if (!p) {
      throw new UnpricedModelError(`UNPRICED_MODEL_FAIL_CLOSED:${modelId}`);
    }
    return p;
  }

  public reserveLlmBudget(params: {
    attribution: BillingAttribution;
    estimatedInputTokens: number;
    maxOutputTokens: number;
    dedupToken?: string | null;
  }): [QuotaReservation, boolean, string | null] {
    const price = this.requirePricing(params.attribution.model_id);
    let worstInputRate = price.input_per_1m;
    if (price.cache_read_per_1m.gt(worstInputRate)) {
      worstInputRate = price.cache_read_per_1m;
    }
    if (price.cache_write_per_1m.gt(worstInputRate)) {
      worstInputRate = price.cache_write_per_1m;
    }
    const worstCase = Rational.of(Math.max(0, params.estimatedInputTokens), 1_000_000)
      .mul(worstInputRate)
      .add(Rational.of(Math.max(0, params.maxOutputTokens), 1_000_000).mul(price.output_per_1m));

    const pol = this.teamPolicies.get(
      TeamFinOpsLedger.teamKey(params.attribution.org_id, params.attribution.team_id),
    );
    let softWarn = false;
    let downgradeTo: string | null = null;

    if (pol) {
      const projected = this.effectiveCommittedAndReserved(
        params.attribution.org_id,
        params.attribution.team_id,
      ).add(worstCase);
      if (projected.gt(pol.monthly_hard_cap_usd)) {
        throw new BudgetExceededError(
          `TEAM_BUDGET_100PCT_BLOCKED:${params.attribution.org_id}/${params.attribution.team_id} ` +
            `projected=$${projected.toNumber().toFixed(4)} > cap=$${pol.monthly_hard_cap_usd.toNumber().toFixed(4)}`,
        );
      }
      if (projected.gte(pol.monthly_hard_cap_usd.mul(pol.soft_warn_ratio))) {
        softWarn = true;
        downgradeTo = pol.downgrade_model_id;
      }
    }

    const res: QuotaReservation = {
      reservation_id: `rsv_${crypto.randomBytes(5).toString("hex")}`,
      attribution: params.attribution,
      reserved_usd: worstCase,
      actual_usd: Rational.ZERO,
      status: "RESERVED",
      dedup_token: params.dedupToken || `ddp_${crypto.randomBytes(5).toString("hex")}`,
      created_at: utcNowIso(),
    };
    this.reservations.set(res.reservation_id, res);
    this.pruneTerminalReservations();
    this.addTeamReserved(
      params.attribution.org_id,
      params.attribution.team_id,
      worstCase,
    );
    return [res, softWarn, downgradeTo];
  }

  public commitLlmUsage(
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
    const res = this.reservations.get(reservationId);
    if (!res) {
      throw new Error(`Unknown reservation_id: ${reservationId}`);
    }
    const spanKind = params.spanKind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") {
      return Rational.ZERO;
    }
    if (res.status === "COMMITTED" || res.status === "RELEASED") {
      return res.actual_usd;
    }
    if (this.dedupTokens.has(res.dedup_token)) {
      if (res.status === "RESERVED" || res.status === "LOCKED_FAIL_CLOSED") {
        res.status = "RELEASED";
        this.addTeamReserved(
          res.attribution.org_id,
          res.attribution.team_id,
          Rational.ZERO.sub(res.reserved_usd),
        );
        this.pruneTerminalReservations();
      }
      return res.actual_usd;
    }

    const outputTokens = params.outputTokens ?? 0;
    const reasoningTokens = params.reasoningTokens ?? 0;
    if (reasoningTokens > outputTokens) {
      throw new Error(
        `BILLING_INVARIANT_VIOLATION: reasoning_tokens (${reasoningTokens}) > output_tokens (${outputTokens})`,
      );
    }

    const price = this.requirePricing(res.attribution.model_id);
    const cacheWriteTokens = params.cacheWriteTokens ?? 0;
    const cacheReadTokens = params.cacheReadTokens ?? 0;

    const actual = Rational.of(Math.max(0, params.inputUncachedTokens), 1_000_000)
      .mul(price.input_per_1m)
      .add(Rational.of(Math.max(0, cacheWriteTokens), 1_000_000).mul(price.cache_write_per_1m))
      .add(Rational.of(Math.max(0, cacheReadTokens), 1_000_000).mul(price.cache_read_per_1m))
      .add(Rational.of(Math.max(0, outputTokens), 1_000_000).mul(price.output_per_1m));

    const wasActiveHold = res.status === "RESERVED" || res.status === "LOCKED_FAIL_CLOSED";
    res.actual_usd = actual;
    res.status = "COMMITTED";
    if (wasActiveHold) {
      this.addTeamReserved(
        res.attribution.org_id,
        res.attribution.team_id,
        Rational.ZERO.sub(res.reserved_usd),
      );
    }
    this.recordDedupToken(res.dedup_token);
    this.pruneTerminalReservations();
    this.pushEntry({
      entry_id: `led_${crypto.randomBytes(5).toString("hex")}`,
      category: "llm_tokens",
      attribution: res.attribution,
      cost_usd: actual,
      input_tokens: params.inputUncachedTokens,
      cache_read_tokens: cacheReadTokens,
      cache_write_tokens: cacheWriteTokens,
      output_tokens: outputTokens,
      reasoning_tokens: reasoningTokens,
      sandbox_vcpu_seconds: 0,
      sandbox_ram_gb_seconds: 0,
      recorded_at: utcNowIso(),
    });
    return actual;
  }

  public lockReservationFailClosed(reservationId: string): void {
    const res = this.reservations.get(reservationId);
    if (res && res.status === "RESERVED") {
      res.status = "LOCKED_FAIL_CLOSED";
    }
  }

  public chargeSandboxTco(params: {
    attribution: BillingAttribution;
    vcpuSeconds: number;
    ramGbSeconds: number;
    egressGb?: number;
  }): Rational {
    const vcpuMs = Number(
      Rational.roundHalfToEvenInt(
        Rational.fromString(String(Math.max(0, params.vcpuSeconds))).numerator * 1000n,
        Rational.fromString(String(Math.max(0, params.vcpuSeconds))).denominator,
      ),
    );
    const ramMs = Number(
      Rational.roundHalfToEvenInt(
        Rational.fromString(String(Math.max(0, params.ramGbSeconds))).numerator * 1000n,
        Rational.fromString(String(Math.max(0, params.ramGbSeconds))).denominator,
      ),
    );
    const egressMb = Number(
      Rational.roundHalfToEvenInt(
        Rational.fromString(String(Math.max(0, params.egressGb ?? 0))).numerator * 1024n,
        Rational.fromString(String(Math.max(0, params.egressGb ?? 0))).denominator,
      ),
    );

    const cost = Rational.of(vcpuMs, 1000)
      .mul(SANDBOX_VCPU_PER_SECOND_USD)
      .add(Rational.of(ramMs, 1000).mul(SANDBOX_RAM_GB_PER_SECOND_USD))
      .add(Rational.of(egressMb, 1024).mul(SANDBOX_EGRESS_PER_GB_USD));

    this.pushEntry({
      entry_id: `sbx_${crypto.randomBytes(5).toString("hex")}`,
      category: "sandbox_tco",
      attribution: params.attribution,
      cost_usd: cost,
      input_tokens: 0,
      cache_read_tokens: 0,
      cache_write_tokens: 0,
      output_tokens: 0,
      reasoning_tokens: 0,
      sandbox_vcpu_seconds: params.vcpuSeconds,
      sandbox_ram_gb_seconds: params.ramGbSeconds,
      recorded_at: utcNowIso(),
    });
    return cost;
  }

  public chargebackReport(options: { orgId?: string | null } = {}): Record<string, unknown> {
    const filtered = this.entries.filter(
      (e) => options.orgId == null || e.attribution.org_id === options.orgId,
    );
    let total = Rational.ZERO;
    const byTeam: Record<string, Rational> = {};
    const byHarness: Record<string, Rational> = {};
    const byCategory: Record<"llm_tokens" | "sandbox_tco", Rational> = {
      llm_tokens: Rational.ZERO,
      sandbox_tco: Rational.ZERO,
    };

    for (const e of filtered) {
      total = total.add(e.cost_usd);
      const tk = `${e.attribution.org_id}/${e.attribution.team_id}`;
      byTeam[tk] = (byTeam[tk] ?? Rational.ZERO).add(e.cost_usd);
      byHarness[e.attribution.harness_id] = (
        byHarness[e.attribution.harness_id] ?? Rational.ZERO
      ).add(e.cost_usd);
      byCategory[e.category] = byCategory[e.category].add(e.cost_usd);
    }

    let lockedCount = 0;
    for (const r of this.reservations.values()) {
      if (
        r.status === "LOCKED_FAIL_CLOSED" &&
        (options.orgId == null || r.attribution.org_id === options.orgId)
      ) {
        lockedCount += 1;
      }
    }

    return {
      total_usd_fraction: total.toString(),
      total_usd_float: total.toRoundedNumber(6),
      by_category_usd: {
        llm_tokens: byCategory.llm_tokens.toRoundedNumber(6),
        sandbox_tco: byCategory.sandbox_tco.toRoundedNumber(6),
      },
      by_team_usd: Object.fromEntries(Object.entries(byTeam).map(([k, v]) => [k, v.toString()])),
      by_harness_usd: Object.fromEntries(
        Object.entries(byHarness).map(([k, v]) => [k, v.toString()]),
      ),
      entries_count: filtered.length,
      locked_fail_closed_reservations: lockedCount,
    };
  }
}

export interface RateLimitVerdict {
  readonly allowed: boolean;
  readonly retry_after_seconds: number;
  readonly remaining: number;
  readonly reason: string;
}

export class AtomicBoundedRateLimiter {
  public readonly maxRequestsPerMinute: number;
  public readonly maxTrackedKeys: number;
  private readonly windows = new Map<string, number[]>();

  public constructor(options: {
    maxRequestsPerMinute?: number;
    maxTrackedKeys?: number;
  } = {}) {
    this.maxRequestsPerMinute = Math.max(1, Math.trunc(options.maxRequestsPerMinute ?? 60));
    this.maxTrackedKeys = Math.max(16, Math.trunc(options.maxTrackedKeys ?? 10_000));
  }

  public checkAndConsume(key: string, options: { nowTs?: number | null } = {}): RateLimitVerdict {
    const now = options.nowTs ?? performance.now() / 1000;
    const cutoff = now - 60.0;
    const normKey = key.trim().toLowerCase();

    let dq = this.windows.get(normKey);
    if (dq === undefined) {
      if (this.windows.size >= this.maxTrackedKeys) {
        const firstEntry = this.windows.entries().next();
        if (!firstEntry.done) {
          const [oldestKey, oldestDq] = firstEntry.value;
          while (oldestDq.length > 0 && oldestDq[0]! <= cutoff) {
            oldestDq.shift();
          }
          if (oldestDq.length > 0) {
            return {
              allowed: false,
              retry_after_seconds: 5.0,
              remaining: 0,
              reason: "RATE_LIMIT_TABLE_SATURATED_FAIL_CLOSED",
            };
          }
          this.windows.delete(oldestKey);
        }
      }
      dq = [];
      this.windows.set(normKey, dq);
    } else {
      // Refresh LRU position
      this.windows.delete(normKey);
      this.windows.set(normKey, dq);
    }

    while (dq.length > 0 && dq[0]! <= cutoff) {
      dq.shift();
    }

    if (dq.length >= this.maxRequestsPerMinute) {
      const retryAfter = Math.max(0.1, Math.round((dq[0]! + 60.0 - now) * 100) / 100);
      return {
        allowed: false,
        retry_after_seconds: retryAfter,
        remaining: 0,
        reason: "RPM_LIMIT_EXCEEDED",
      };
    }

    dq.push(now);
    return {
      allowed: true,
      retry_after_seconds: 0.0,
      remaining: this.maxRequestsPerMinute - dq.length,
      reason: "OK",
    };
  }
}

export interface TenantResourceUsage {
  vcpus_used: number;
  ram_gb_used: number;
  active_sessions: number;
}

export class DrfFairScheduler {
  public readonly totalVcpus: number;
  public readonly totalRamGb: number;
  public readonly maxDominantSharePerTenant: number;
  private readonly usage = new Map<string, TenantResourceUsage>();

  public constructor(options: {
    totalVcpus?: number;
    totalRamGb?: number;
    maxDominantSharePerTenant?: number;
  } = {}) {
    this.totalVcpus = options.totalVcpus ?? 64.0;
    this.totalRamGb = options.totalRamGb ?? 256.0;
    this.maxDominantSharePerTenant = options.maxDominantSharePerTenant ?? 0.5;
  }

  public dominantShare(tenantKey: string): number {
    const u = this.usage.get(tenantKey) ?? { vcpus_used: 0, ram_gb_used: 0, active_sessions: 0 };
    return Math.max(u.vcpus_used / this.totalVcpus, u.ram_gb_used / this.totalRamGb);
  }

  public admitSandbox(
    tenantKey: string,
    options: { vcpus?: number; ramGb?: number } = {},
  ): [boolean, number] {
    const vcpus = options.vcpus ?? 2.0;
    const ramGb = options.ramGb ?? 4.0;
    const existing = this.usage.get(tenantKey);
    const currentVcpus = existing?.vcpus_used ?? 0;
    const currentRamGb = existing?.ram_gb_used ?? 0;
    const projectedShare = Math.max(
      (currentVcpus + vcpus) / this.totalVcpus,
      (currentRamGb + ramGb) / this.totalRamGb,
    );
    const rounded = Math.round(projectedShare * 10000) / 10000;
    if (projectedShare > this.maxDominantSharePerTenant) {
      return [false, rounded];
    }
    const u = existing ?? { vcpus_used: 0, ram_gb_used: 0, active_sessions: 0 };
    if (!existing) {
      this.usage.set(tenantKey, u);
    }
    u.vcpus_used += vcpus;
    u.ram_gb_used += ramGb;
    u.active_sessions += 1;
    return [true, rounded];
  }

  public releaseSandbox(
    tenantKey: string,
    options: { vcpus?: number; ramGb?: number } = {},
  ): void {
    const u = this.usage.get(tenantKey);
    if (!u) return;
    u.vcpus_used = Math.max(0, u.vcpus_used - (options.vcpus ?? 2.0));
    u.ram_gb_used = Math.max(0, u.ram_gb_used - (options.ramGb ?? 4.0));
    u.active_sessions = Math.max(0, u.active_sessions - 1);
    if (u.vcpus_used === 0 && u.ram_gb_used === 0 && u.active_sessions === 0) {
      this.usage.delete(tenantKey);
    }
  }
}
