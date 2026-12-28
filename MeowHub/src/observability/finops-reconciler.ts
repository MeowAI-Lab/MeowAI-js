/**
 * Stage 6 FinOps Monthly Reconciler: Usage API (1m/1h/1d, 5m/1h Cache Split) + Cost API (1d) + Priority Tier Delta.
 */

import { DEFAULT_MODEL_PRICING, type ModelPricing, Rational } from "@meowai/core";

export interface ReconcileModelPricing extends ModelPricing {
  readonly cache_write_1h_per_1m?: Rational;
}

export interface LocalFinOpsEntryLike {
  readonly org_id: string;
  readonly category: "llm_tokens" | "sandbox_tco";
  readonly cost_usd: Rational;
  readonly priority_tier?: boolean;
}

export interface UsageApiBucket {
  readonly bucket_id: string;
  readonly org_id: string;
  readonly model_id: string;
  readonly granularity?: "1m" | "1h" | "1d";
  readonly input_uncached_tokens?: number;
  readonly cache_write_5m_tokens?: number;
  readonly cache_write_1h_tokens?: number;
  readonly cache_read_tokens?: number;
  readonly output_tokens?: number;
  readonly priority_tier?: boolean;
  readonly priority_tier_multiplier?: Rational;
}

export interface CostApiDailyRecord {
  readonly date_iso: string;
  readonly org_id: string;
  readonly billed_usd: Rational;
  readonly granularity?: "1d";
  readonly includes_priority_tier?: boolean;
}

const ONE_MILLION = 1_000_000n;

function absRational(r: Rational): Rational {
  return r.lt(Rational.ZERO) ? Rational.ZERO.sub(r) : r;
}

export class FinOpsReconciler {
  public readonly pricing: Record<string, ReconcileModelPricing>;

  public constructor(pricing?: Record<string, ReconcileModelPricing>) {
    this.pricing = { ...DEFAULT_MODEL_PRICING, ...(pricing ?? {}) };
  }

  public priceUsageBucket(bucket: UsageApiBucket): Rational {
    const price = this.pricing[bucket.model_id];
    if (!price) {
      throw new Error(`UNPRICED_MODEL_IN_RECONCILIATION:${bucket.model_id}`);
    }
    const cw1hRate = price.cache_write_1h_per_1m ?? price.cache_write_per_1m;
    const base = Rational.of(BigInt(Math.max(0, bucket.input_uncached_tokens ?? 0)), ONE_MILLION)
      .mul(price.input_per_1m)
      .add(
        Rational.of(BigInt(Math.max(0, bucket.cache_write_5m_tokens ?? 0)), ONE_MILLION).mul(
          price.cache_write_per_1m,
        ),
      )
      .add(
        Rational.of(BigInt(Math.max(0, bucket.cache_write_1h_tokens ?? 0)), ONE_MILLION).mul(
          cw1hRate,
        ),
      )
      .add(
        Rational.of(BigInt(Math.max(0, bucket.cache_read_tokens ?? 0)), ONE_MILLION).mul(
          price.cache_read_per_1m,
        ),
      )
      .add(
        Rational.of(BigInt(Math.max(0, bucket.output_tokens ?? 0)), ONE_MILLION).mul(
          price.output_per_1m,
        ),
      );
    if (bucket.priority_tier) {
      return base.mul(bucket.priority_tier_multiplier ?? Rational.ONE);
    }
    return base;
  }

  public reconcile(input: {
    org_id: string;
    local_entries: readonly LocalFinOpsEntryLike[];
    usage_buckets: readonly UsageApiBucket[];
    cost_records: readonly CostApiDailyRecord[];
    tolerance_usd?: Rational;
  }): Record<string, unknown> {
    const tol = input.tolerance_usd ?? Rational.of(1n, 1000n);
    const localLlm = input.local_entries.filter(
      (e) => e.org_id === input.org_id && e.category === "llm_tokens",
    );
    let localTotal = Rational.ZERO;
    let localPriority = Rational.ZERO;
    for (const e of localLlm) {
      localTotal = localTotal.add(e.cost_usd);
      if (e.priority_tier) localPriority = localPriority.add(e.cost_usd);
    }

    const orgUsage = input.usage_buckets.filter((u) => u.org_id === input.org_id);
    let usageStandardTotal = Rational.ZERO;
    let usagePriorityTotal = Rational.ZERO;
    const granularities = new Set<string>();
    for (const b of orgUsage) {
      granularities.add(b.granularity ?? "1h");
      const cost = this.priceUsageBucket(b);
      if (b.priority_tier) usagePriorityTotal = usagePriorityTotal.add(cost);
      else usageStandardTotal = usageStandardTotal.add(cost);
    }
    const usageGrandTotal = usageStandardTotal.add(usagePriorityTotal);

    const orgCosts = input.cost_records.filter((c) => c.org_id === input.org_id);
    let costApiTotal = Rational.ZERO;
    let anyIncludesPriority = false;
    for (const c of orgCosts) {
      costApiTotal = costApiTotal.add(c.billed_usd);
      if (c.includes_priority_tier) anyIncludesPriority = true;
    }

    const localVsUsageDelta = localTotal.sub(usageGrandTotal);
    const expectedCostApiTotal = anyIncludesPriority ? usageGrandTotal : usageStandardTotal;
    const usageVsCostDelta = expectedCostApiTotal.sub(costApiTotal);
    const isolatedPriorityDelta = anyIncludesPriority ? Rational.ZERO : usagePriorityTotal;

    const anomalies: string[] = [];
    if (absRational(localVsUsageDelta).gt(tol)) {
      anomalies.push(`LOCAL_VS_USAGE_DRIFT:${localVsUsageDelta.toNumber().toFixed(6)}_USD`);
    }
    if (absRational(usageVsCostDelta).gt(tol)) {
      anomalies.push(`USAGE_VS_COST_API_DRIFT:${usageVsCostDelta.toNumber().toFixed(6)}_USD`);
    }

    return {
      org_id: input.org_id,
      reconciled_clean: anomalies.length === 0,
      usage_granularities: [...granularities].sort(),
      local_ledger_total_usd: localTotal.toString(),
      local_priority_tier_usd: localPriority.toString(),
      usage_api_standard_usd: usageStandardTotal.toString(),
      usage_api_priority_tier_usd: usagePriorityTotal.toString(),
      usage_api_grand_total_usd: usageGrandTotal.toString(),
      cost_api_billed_usd: costApiTotal.toString(),
      isolated_priority_tier_delta_usd: isolatedPriorityDelta.toString(),
      local_vs_usage_delta_usd: localVsUsageDelta.toString(),
      usage_vs_cost_delta_usd: usageVsCostDelta.toString(),
      anomalies,
    };
  }
}
