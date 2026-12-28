/**
 * Engine 5B: 5-slot isolation, Dual-Bucket RPM+TPM Limiter, Rational 5-Window Budget & Immutable Cross-Provider Fallback.
 */

import {
  BreakerState,
  ThreeStateCircuitBreaker as CoreThreeStateCircuitBreaker,
  Rational,
  cleanOptionsForFallback as coreCleanOptionsForFallback,
  validatePinnedModelId,
} from "@meowai/core";

export { BreakerState };

import {
  BudgetExceededError,
  CircuitOpenError,
  PolicyDeniedError,
  TerminalBusinessError,
  TransientInfraError,
  UnpricedModelError,
} from "../../domain/errors.js";
import {
  ModelSlot,
  type NormalizedUsage,
  type ProviderName,
  type RawModelResponse,
  ServiceTier,
  StopReason,
  createNormalizedUsage,
} from "../../domain/models.js";
import {
  type ClockPort,
  type RngPort,
  SystemClock,
  SystemRng,
  sha256Hex,
} from "../../domain/ports.js";
import type { ModelGatewayProtocol } from "../../domain/protocols.js";
import {
  ExactContentHashCache,
  PromptCachePolicyManager,
  type RequestCoalescer,
  type RestrictedSemanticCache,
} from "./caching.js";

const GENERATIVE_ONLY_KEYWORDS = ["deepseek-r1", "o1", "o3", "o4", "claude", "gpt-5", "qwq"];

export class ModelSlotRegistry {
  private readonly slots = new Map<ModelSlot, [ProviderName, string]>();

  public register(slot: ModelSlot, provider: ProviderName, modelId: string): void {
    validatePinnedModelId(modelId, { strict: true });
    const low = modelId.toLowerCase();
    if (slot === ModelSlot.EMBEDDING && GENERATIVE_ONLY_KEYWORDS.some((k) => low.includes(k))) {
      throw new PolicyDeniedError(
        `Generative reasoning model '${modelId}' is FORBIDDEN in EMBEDDING slot.`,
        { ruleId: "INVALID_EMBEDDING_SLOT" },
      );
    }
    this.slots.set(slot, [provider, modelId]);
  }

  public resolve(slot: ModelSlot): [ProviderName, string] {
    const pair = this.slots.get(slot);
    if (!pair) {
      throw new TerminalBusinessError(`Model slot '${slot}' not configured.`, {
        errorCode: "UNCONFIGURED_SLOT",
      });
    }
    return pair;
  }
}

export class ModelPriceCard {
  public readonly model_id: string;
  public readonly input_per_1m_usd: Rational;
  public readonly cache_read_per_1m_usd: Rational;
  public readonly cache_write_per_1m_usd: Rational;
  public readonly output_per_1m_usd: Rational;
  public readonly batch_discount_factor: Rational;

  public constructor(options: {
    modelId: string;
    inputPer1mUsd: Rational;
    cacheReadPer1mUsd: Rational;
    cacheWritePer1mUsd: Rational;
    outputPer1mUsd: Rational;
    batchDiscountFactor?: Rational;
  }) {
    this.model_id = options.modelId;
    this.input_per_1m_usd = options.inputPer1mUsd;
    this.cache_read_per_1m_usd = options.cacheReadPer1mUsd;
    this.cache_write_per_1m_usd = options.cacheWritePer1mUsd;
    this.output_per_1m_usd = options.outputPer1mUsd;
    this.batch_discount_factor = options.batchDiscountFactor ?? Rational.of(1, 2);
  }

  public worstCaseUsd(options: {
    inputTokens: number;
    maxOutputTokens: number;
    tier: ServiceTier;
  }): Rational {
    let maxInRate = this.input_per_1m_usd;
    if (this.cache_read_per_1m_usd.gt(maxInRate)) maxInRate = this.cache_read_per_1m_usd;
    if (this.cache_write_per_1m_usd.gt(maxInRate)) maxInRate = this.cache_write_per_1m_usd;

    const raw = Rational.of(options.inputTokens, 1_000_000)
      .mul(maxInRate)
      .add(Rational.of(options.maxOutputTokens, 1_000_000).mul(this.output_per_1m_usd));
    return options.tier === ServiceTier.BATCH || options.tier === ServiceTier.FLEX
      ? raw.mul(this.batch_discount_factor)
      : raw;
  }

  public exactUsageUsd(usage: NormalizedUsage, options: { tier: ServiceTier }): Rational {
    const billableIn = usage.input_uncached_tokens + usage.discarded_retry_input_tokens;
    const billableOut = usage.output_tokens + usage.discarded_retry_output_tokens;
    const raw = Rational.of(billableIn, 1_000_000)
      .mul(this.input_per_1m_usd)
      .add(Rational.of(usage.cache_read_tokens, 1_000_000).mul(this.cache_read_per_1m_usd))
      .add(Rational.of(usage.cache_write_tokens, 1_000_000).mul(this.cache_write_per_1m_usd))
      .add(Rational.of(billableOut, 1_000_000).mul(this.output_per_1m_usd));
    return options.tier === ServiceTier.BATCH || options.tier === ServiceTier.FLEX
      ? raw.mul(this.batch_discount_factor)
      : raw;
  }
}

export const DEFAULT_PRICE_CARDS: Readonly<Record<string, ModelPriceCard>> = Object.freeze({
  "system1-fast": new ModelPriceCard({
    modelId: "system1-fast",
    inputPer1mUsd: Rational.of(5, 100),
    cacheReadPer1mUsd: Rational.of(1, 100),
    cacheWritePer1mUsd: Rational.of(5, 100),
    outputPer1mUsd: Rational.of(2, 10),
  }),
  "system1-jev": new ModelPriceCard({
    modelId: "system1-jev",
    inputPer1mUsd: Rational.of(42, 1000),
    cacheReadPer1mUsd: Rational.of(1, 100),
    cacheWritePer1mUsd: Rational.of(42, 1000),
    outputPer1mUsd: Rational.ZERO,
  }),
  "decisions-api": new ModelPriceCard({
    modelId: "decisions-api",
    inputPer1mUsd: Rational.of(10, 100),
    cacheReadPer1mUsd: Rational.of(5, 100),
    cacheWritePer1mUsd: Rational.of(10, 100),
    outputPer1mUsd: Rational.ZERO,
  }),
  "encoder-deberta": new ModelPriceCard({
    modelId: "encoder-deberta",
    inputPer1mUsd: Rational.ZERO,
    cacheReadPer1mUsd: Rational.ZERO,
    cacheWritePer1mUsd: Rational.ZERO,
    outputPer1mUsd: Rational.ZERO,
  }),
  "gpt-oss-safeguard": new ModelPriceCard({
    modelId: "gpt-oss-safeguard",
    inputPer1mUsd: Rational.ZERO,
    cacheReadPer1mUsd: Rational.ZERO,
    cacheWritePer1mUsd: Rational.ZERO,
    outputPer1mUsd: Rational.ZERO,
  }),
  "fast-mini": new ModelPriceCard({
    modelId: "fast-mini",
    inputPer1mUsd: Rational.of(25, 100),
    cacheReadPer1mUsd: Rational.of(25, 1000),
    cacheWritePer1mUsd: Rational.of(3125, 10000),
    outputPer1mUsd: Rational.of(1, 1),
  }),
  "backup-safe": new ModelPriceCard({
    modelId: "backup-safe",
    inputPer1mUsd: Rational.of(25, 100),
    cacheReadPer1mUsd: Rational.of(25, 1000),
    cacheWritePer1mUsd: Rational.of(3125, 10000),
    outputPer1mUsd: Rational.of(1, 1),
  }),
  "balanced-sonnet": new ModelPriceCard({
    modelId: "balanced-sonnet",
    inputPer1mUsd: Rational.of(3, 1),
    cacheReadPer1mUsd: Rational.of(3, 10),
    cacheWritePer1mUsd: Rational.of(375, 100),
    outputPer1mUsd: Rational.of(15, 1),
  }),
  "frontier-strong": new ModelPriceCard({
    modelId: "frontier-strong",
    inputPer1mUsd: Rational.of(5, 1),
    cacheReadPer1mUsd: Rational.of(5, 10),
    cacheWritePer1mUsd: Rational.of(625, 100),
    outputPer1mUsd: Rational.of(25, 1),
  }),
  "flagship-pro": new ModelPriceCard({
    modelId: "flagship-pro",
    inputPer1mUsd: Rational.of(5, 1),
    cacheReadPer1mUsd: Rational.of(5, 10),
    cacheWritePer1mUsd: Rational.of(625, 100),
    outputPer1mUsd: Rational.of(25, 1),
  }),
  "gpt-4o-mini": new ModelPriceCard({
    modelId: "gpt-4o-mini",
    inputPer1mUsd: Rational.of(15, 100),
    cacheReadPer1mUsd: Rational.of(75, 1000),
    cacheWritePer1mUsd: Rational.of(15, 100),
    outputPer1mUsd: Rational.of(6, 10),
  }),
  "gpt-4o": new ModelPriceCard({
    modelId: "gpt-4o",
    inputPer1mUsd: Rational.of(25, 10),
    cacheReadPer1mUsd: Rational.of(125, 100),
    cacheWritePer1mUsd: Rational.of(25, 10),
    outputPer1mUsd: Rational.of(10, 1),
  }),
  "gpt-5-mini": new ModelPriceCard({
    modelId: "gpt-5-mini",
    inputPer1mUsd: Rational.of(25, 100),
    cacheReadPer1mUsd: Rational.of(25, 1000),
    cacheWritePer1mUsd: Rational.of(25, 100),
    outputPer1mUsd: Rational.of(2, 1),
  }),
  "gpt-5": new ModelPriceCard({
    modelId: "gpt-5",
    inputPer1mUsd: Rational.of(125, 100),
    cacheReadPer1mUsd: Rational.of(125, 1000),
    cacheWritePer1mUsd: Rational.of(125, 100),
    outputPer1mUsd: Rational.of(10, 1),
  }),
  "o3-mini": new ModelPriceCard({
    modelId: "o3-mini",
    inputPer1mUsd: Rational.of(11, 10),
    cacheReadPer1mUsd: Rational.of(55, 100),
    cacheWritePer1mUsd: Rational.of(11, 10),
    outputPer1mUsd: Rational.of(44, 10),
  }),
  o3: new ModelPriceCard({
    modelId: "o3",
    inputPer1mUsd: Rational.of(2, 1),
    cacheReadPer1mUsd: Rational.of(5, 10),
    cacheWritePer1mUsd: Rational.of(2, 1),
    outputPer1mUsd: Rational.of(8, 1),
  }),
  "o4-mini": new ModelPriceCard({
    modelId: "o4-mini",
    inputPer1mUsd: Rational.of(11, 10),
    cacheReadPer1mUsd: Rational.of(275, 1000),
    cacheWritePer1mUsd: Rational.of(11, 10),
    outputPer1mUsd: Rational.of(44, 10),
  }),
  o1: new ModelPriceCard({
    modelId: "o1",
    inputPer1mUsd: Rational.of(15, 1),
    cacheReadPer1mUsd: Rational.of(75, 10),
    cacheWritePer1mUsd: Rational.of(15, 1),
    outputPer1mUsd: Rational.of(60, 1),
  }),
  "gpt-5-nano": new ModelPriceCard({
    modelId: "gpt-5-nano",
    inputPer1mUsd: Rational.of(25, 100),
    cacheReadPer1mUsd: Rational.of(25, 1000),
    cacheWritePer1mUsd: Rational.of(25, 100),
    outputPer1mUsd: Rational.of(2, 1),
  }),
  "claude-3-5-sonnet": new ModelPriceCard({
    modelId: "claude-3-5-sonnet",
    inputPer1mUsd: Rational.of(3, 1),
    cacheReadPer1mUsd: Rational.of(3, 10),
    cacheWritePer1mUsd: Rational.of(375, 100),
    outputPer1mUsd: Rational.of(15, 1),
  }),
  "claude-3-5-haiku": new ModelPriceCard({
    modelId: "claude-3-5-haiku",
    inputPer1mUsd: Rational.of(8, 10),
    cacheReadPer1mUsd: Rational.of(8, 100),
    cacheWritePer1mUsd: Rational.of(1, 1),
    outputPer1mUsd: Rational.of(4, 1),
  }),
  "claude-sonnet-4": new ModelPriceCard({
    modelId: "claude-sonnet-4",
    inputPer1mUsd: Rational.of(3, 1),
    cacheReadPer1mUsd: Rational.of(3, 10),
    cacheWritePer1mUsd: Rational.of(375, 100),
    outputPer1mUsd: Rational.of(15, 1),
  }),
  "claude-haiku-4-5": new ModelPriceCard({
    modelId: "claude-haiku-4-5",
    inputPer1mUsd: Rational.of(8, 10),
    cacheReadPer1mUsd: Rational.of(8, 100),
    cacheWritePer1mUsd: Rational.of(1, 1),
    outputPer1mUsd: Rational.of(4, 1),
  }),
  "gemini-2.5-flash": new ModelPriceCard({
    modelId: "gemini-2.5-flash",
    inputPer1mUsd: Rational.of(15, 100),
    cacheReadPer1mUsd: Rational.of(375, 10000),
    cacheWritePer1mUsd: Rational.of(15, 100),
    outputPer1mUsd: Rational.of(6, 10),
  }),
  "gemini-2.5-pro": new ModelPriceCard({
    modelId: "gemini-2.5-pro",
    inputPer1mUsd: Rational.of(125, 100),
    cacheReadPer1mUsd: Rational.of(3125, 10000),
    cacheWritePer1mUsd: Rational.of(125, 100),
    outputPer1mUsd: Rational.of(10, 1),
  }),
});

const DATED_SNAPSHOT_SUFFIX_RE = /^(.*)-(?:\d{4}-\d{2}(?:-\d{2})?|\d{8})$/;

function resolveDatedSnapshotPriceCard(
  modelId: string,
  prices: ReadonlyMap<string, ModelPriceCard>,
): ModelPriceCard | null {
  const norm = modelId.trim().toLowerCase();
  const base = norm.includes("/") ? norm.slice(norm.lastIndexOf("/") + 1) : norm;
  const directBase = prices.get(base);
  if (directBase) {
    return directBase;
  }
  const snap = DATED_SNAPSHOT_SUFFIX_RE.exec(base);
  if (snap && snap[1]) {
    const snapCard = prices.get(snap[1]);
    if (snapCard) {
      return snapCard;
    }
  }
  return null;
}

interface Reservation {
  reservationId: string;
  modelId: string;
  tier: ServiceTier;
  amountUsd: Rational;
  runKey: string;
  batchKey: string | null;
  tenantDayKey: string;
  tenantMonthKey: string;
}

export interface BatchBudgetPreflight {
  readonly model_id: string;
  readonly item_count: number;
  readonly tier: ServiceTier;
  readonly estimated_worst_case_usd: Rational;
  readonly remaining_batch_usd: Rational;
  readonly remaining_tenant_day_usd: Rational;
  readonly remaining_global_usd: Rational;
  readonly decision: "approved" | "requires_approval" | "rejected_over_cap";
  readonly blocking_window: string | null;
  readonly reason: string;
}

const MAX_BUDGET_SCOPES = 10_000;

function addBoundedRational(map: Map<string, Rational>, key: string, delta: Rational): void {
  const prev = map.get(key) ?? Rational.ZERO;
  map.delete(key);
  map.set(key, prev.add(delta));
  if (map.size > MAX_BUDGET_SCOPES) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) {
      map.delete(oldest);
    }
  }
}

/**
 * Adds spend to a tenant period map (day/month) without EVER LRU-evicting entries
 * from the active current billing period. Only expired past periods may be pruned.
 */
function addTenantPeriodRational(
  map: Map<string, Rational>,
  key: string,
  delta: Rational,
  activePeriod: string,
): void {
  const prev = map.get(key) ?? Rational.ZERO;
  map.set(key, prev.add(delta));
  if (map.size > MAX_BUDGET_SCOPES) {
    for (const candidateKey of map.keys()) {
      const sepIdx = candidateKey.lastIndexOf(":");
      const period = sepIdx >= 0 ? candidateKey.slice(sepIdx + 1) : "";
      if (period && period < activePeriod) {
        map.delete(candidateKey);
        if (map.size <= MAX_BUDGET_SCOPES) {
          break;
        }
      }
    }
  }
}

export class FiveWindowFractionBudget {
  private readonly prices: Map<string, ModelPriceCard>;
  private readonly caps: Record<string, Rational>;
  private readonly clock: ClockPort;
  private readonly fallbackPriceCard: ModelPriceCard | null;
  private readonly strictPricing: boolean;
  private readonly runSpent = new Map<string, Rational>();
  private readonly batchSpent = new Map<string, Rational>();
  private readonly tenantDaySpent = new Map<string, Rational>();
  private readonly tenantMonthSpent = new Map<string, Rational>();
  private readonly blockedRuns = new Set<string>();
  private globalSpent: Rational = Rational.ZERO;
  private readonly pending = new Map<string, Reservation>();
  private seq = 0;
  private globalBlocked = false;
  public readonly soft_warn_ratio: Rational;
  public readonly soft_warnings: Array<Record<string, unknown>> = [];
  private readonly warnedKeys = new Set<string>();

  public constructor(
    options: {
      priceCards?: Record<string, ModelPriceCard> | null;
      fallbackPriceCard?: ModelPriceCard | null;
      strictPricing?: boolean;
      runCapUsd?: Rational;
      batchCapUsd?: Rational;
      tenantDayCapUsd?: Rational;
      tenantMonthCapUsd?: Rational;
      globalCapUsd?: Rational;
      softWarnRatio?: Rational;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.prices = new Map(Object.entries(options.priceCards ?? DEFAULT_PRICE_CARDS));
    this.fallbackPriceCard = options.fallbackPriceCard ?? null;
    this.strictPricing = options.strictPricing ?? true;
    this.clock = options.clock ?? new SystemClock();
    this.soft_warn_ratio = options.softWarnRatio ?? Rational.of(4, 5);
    this.caps = {
      run: options.runCapUsd ?? Rational.of(1, 1),
      batch: options.batchCapUsd ?? Rational.of(10, 1),
      tenant_day: options.tenantDayCapUsd ?? Rational.of(50, 1),
      tenant_month: options.tenantMonthCapUsd ?? Rational.of(500, 1),
      global: options.globalCapUsd ?? Rational.of(5000, 1),
    };
  }

  private checkSoftWarnings(res: Reservation): void {
    if (this.soft_warn_ratio.lte(Rational.ZERO)) return;
    const entries: Array<readonly [string, string, Rational]> = [
      ["run", res.runKey, this.runSpent.get(res.runKey) ?? Rational.ZERO],
      ["tenant_day", res.tenantDayKey, this.tenantDaySpent.get(res.tenantDayKey) ?? Rational.ZERO],
      [
        "tenant_month",
        res.tenantMonthKey,
        this.tenantMonthSpent.get(res.tenantMonthKey) ?? Rational.ZERO,
      ],
      ["global", "global", this.globalSpent],
    ];
    if (res.batchKey !== null) {
      entries.push(["batch", res.batchKey, this.batchSpent.get(res.batchKey) ?? Rational.ZERO]);
    }
    for (const [win, scope, spent] of entries) {
      const cap = this.caps[win]!;
      if (cap.gt(Rational.ZERO) && spent.gte(cap.mul(this.soft_warn_ratio))) {
        const wkey = `${win}|${scope}|${cap.toString()}`;
        if (!this.warnedKeys.has(wkey)) {
          this.warnedKeys.add(wkey);
          this.soft_warnings.push({
            window: win,
            scope,
            spent_usd: spent.toString(),
            cap_usd: cap.toString(),
            ratio: Number(spent.div(cap).toNumber().toFixed(4)),
          });
        }
      }
    }
  }

  private makeBatchKey(tenantId: string, batchId?: string | null): string | null {
    const rawBatchId = batchId?.trim() ?? "";
    return rawBatchId ? `${tenantId}:${rawBatchId}` : null;
  }

  public remainingSnapshot(
    options: { tenantId?: string; runId?: string; batchId?: string } = {},
  ): Record<string, Rational> {
    const tenantId = options.tenantId ?? "default";
    const runKey = options.runId ?? "__default_run__";
    const batchKey = this.makeBatchKey(tenantId, options.batchId);
    const nowIso = this.clock.nowUtc().toISOString();
    const tenantDayKey = `${tenantId}:${nowIso.slice(0, 10)}`;
    const tenantMonthKey = `${tenantId}:${nowIso.slice(0, 7)}`;

    const rem = (cap: Rational, used: Rational): Rational => {
      const diff = cap.sub(used);
      return diff.lt(Rational.ZERO) ? Rational.ZERO : diff;
    };
    const runUsed = (this.runSpent.get(runKey) ?? Rational.ZERO).add(
      this.heldForPredicate((r) => r.runKey === runKey),
    );
    const batchUsed =
      batchKey !== null
        ? (this.batchSpent.get(batchKey) ?? Rational.ZERO).add(
            this.heldForPredicate((r) => r.batchKey === batchKey),
          )
        : Rational.ZERO;
    const dayUsed = (this.tenantDaySpent.get(tenantDayKey) ?? Rational.ZERO).add(
      this.heldForPredicate((r) => r.tenantDayKey === tenantDayKey),
    );
    const monthUsed = (this.tenantMonthSpent.get(tenantMonthKey) ?? Rational.ZERO).add(
      this.heldForPredicate((r) => r.tenantMonthKey === tenantMonthKey),
    );
    const globalUsed = this.globalSpent.add(this.reserved_usd);

    return {
      run: rem(this.caps["run"]!, runUsed),
      batch: rem(this.caps["batch"]!, batchUsed),
      tenant_day: rem(this.caps["tenant_day"]!, dayUsed),
      tenant_month: rem(this.caps["tenant_month"]!, monthUsed),
      global: rem(this.caps["global"]!, globalUsed),
    };
  }

  public expandCap(
    window: string,
    newCapUsd: Rational,
    options: { allowShrink?: boolean } = {},
  ): Rational {
    if (!(window in this.caps)) {
      throw new TerminalBusinessError(
        `Unknown budget window '${window}'. Expected one of ${Object.keys(this.caps).sort().join(", ")}.`,
        { errorCode: "INVALID_BUDGET_WINDOW" },
      );
    }
    if (newCapUsd.lte(Rational.ZERO)) {
      throw new TerminalBusinessError("Budget cap must be positive.", {
        errorCode: "INVALID_BUDGET_CAP",
      });
    }
    const prev = this.caps[window]!;
    if (!options.allowShrink && newCapUsd.lt(prev)) {
      throw new TerminalBusinessError(
        `Refusing to shrink '${window}' cap from ${prev.toString()} to ${newCapUsd.toString()} without allowShrink=true.`,
        { errorCode: "BUDGET_CAP_SHRINK_FORBIDDEN" },
      );
    }
    this.caps[window] = newCapUsd;
    return newCapUsd;
  }

  public preflightBatch(options: {
    modelId: string;
    itemCount: number;
    estimatedInputTokensPerItem?: number;
    estimatedMaxOutputTokensPerItem?: number;
    tier?: ServiceTier;
    tenantId?: string;
    batchId?: string;
    autoApproveThresholdUsd?: Rational | null;
  }): BatchBudgetPreflight {
    const n = Math.max(0, Math.trunc(options.itemCount));
    const tier = options.tier ?? ServiceTier.STANDARD;
    const card = this.priceCard(options.modelId);
    const perItem = card.worstCaseUsd({
      inputTokens: Math.max(1, options.estimatedInputTokensPerItem ?? 500),
      maxOutputTokens: Math.max(1, options.estimatedMaxOutputTokensPerItem ?? 256),
      tier,
    });
    const estTotal = perItem.mul(Rational.of(n));
    const rem = this.remainingSnapshot({
      tenantId: options.tenantId ?? "default",
      runId: options.batchId ?? "default",
      batchId: options.batchId ?? "default",
    });

    for (const win of ["batch", "tenant_day", "tenant_month", "global"] as const) {
      if (estTotal.gt(rem[win]!)) {
        return Object.freeze({
          model_id: options.modelId,
          item_count: n,
          tier,
          estimated_worst_case_usd: estTotal,
          remaining_batch_usd: rem["batch"]!,
          remaining_tenant_day_usd: rem["tenant_day"]!,
          remaining_global_usd: rem["global"]!,
          decision: "rejected_over_cap",
          blocking_window: win,
          reason: `Estimated batch worst-case (${estTotal.toString()}) exceeds remaining '${win}' headroom (${rem[win]!.toString()}).`,
        });
      }
    }
    if (
      options.autoApproveThresholdUsd !== undefined &&
      options.autoApproveThresholdUsd !== null &&
      estTotal.gt(options.autoApproveThresholdUsd)
    ) {
      return Object.freeze({
        model_id: options.modelId,
        item_count: n,
        tier,
        estimated_worst_case_usd: estTotal,
        remaining_batch_usd: rem["batch"]!,
        remaining_tenant_day_usd: rem["tenant_day"]!,
        remaining_global_usd: rem["global"]!,
        decision: "requires_approval",
        blocking_window: "approval_threshold",
        reason: `Estimated batch cost (${estTotal.toString()}) exceeds auto-approve threshold (${options.autoApproveThresholdUsd.toString()}).`,
      });
    }
    return Object.freeze({
      model_id: options.modelId,
      item_count: n,
      tier,
      estimated_worst_case_usd: estTotal,
      remaining_batch_usd: rem["batch"]!,
      remaining_tenant_day_usd: rem["tenant_day"]!,
      remaining_global_usd: rem["global"]!,
      decision: "approved",
      blocking_window: null,
      reason: "Batch preflight worst-case estimate within all budget windows.",
    });
  }

  public get blocked(): boolean {
    return this.globalBlocked;
  }

  public set blocked(value: boolean) {
    this.globalBlocked = value;
  }

  public isGlobalBlocked(): boolean {
    return this.globalBlocked;
  }

  public isRunBlocked(runId: string): boolean {
    return this.globalBlocked || this.blockedRuns.has(runId);
  }

  public blockGlobal(): void {
    this.globalBlocked = true;
  }

  public registerPriceCard(card: ModelPriceCard): void {
    validatePinnedModelId(card.model_id, { strict: true });
    this.prices.set(card.model_id, card);
  }

  private addBlockedRun(runKey: string): void {
    if (this.blockedRuns.has(runKey)) {
      return;
    }
    if (this.blockedRuns.size >= MAX_BUDGET_SCOPES) {
      // Fail-closed: never silently evict a previously blocked run; escalate to global block.
      this.globalBlocked = true;
      return;
    }
    this.blockedRuns.add(runKey);
  }

  public priceCard(modelId: string): ModelPriceCard {
    const exact = this.prices.get(modelId);
    if (exact) {
      return exact;
    }
    const snapshotCard = resolveDatedSnapshotPriceCard(modelId, this.prices);
    if (snapshotCard) {
      return snapshotCard;
    }
    if (!this.strictPricing && this.fallbackPriceCard !== null) {
      return this.fallbackPriceCard;
    }
    throw new UnpricedModelError(modelId);
  }

  public get reserved_usd(): Rational {
    let acc = Rational.ZERO;
    for (const r of this.pending.values()) {
      acc = acc.add(r.amountUsd);
    }
    return acc;
  }

  public get settled_run_usd(): Rational {
    return this.runSpent.get("__default_run__") ?? Rational.ZERO;
  }

  public settledRunUsdFor(runId = "__default_run__"): Rational {
    return this.runSpent.get(runId) ?? Rational.ZERO;
  }

  public settledGlobalUsd(): Rational {
    return this.globalSpent;
  }

  private heldForPredicate(pred: (r: Reservation) => boolean): Rational {
    let acc = Rational.ZERO;
    for (const r of this.pending.values()) {
      if (pred(r)) {
        acc = acc.add(r.amountUsd);
      }
    }
    return acc;
  }

  public reserve(options: {
    modelId: string;
    inputTokens: number;
    maxOutputTokens: number;
    tier?: ServiceTier;
    tenantId?: string;
    runId?: string;
    batchId?: string;
  }): string {
    if (this.globalBlocked) {
      throw new BudgetExceededError(
        "Budget controller globally blocked after Fail-Closed fault.",
        { window: "blocked" },
      );
    }
    const tenantId = options.tenantId ?? "default";
    const runKey = options.runId ?? "__default_run__";
    if (this.blockedRuns.has(runKey)) {
      throw new BudgetExceededError(
        `Run '${runKey}' blocked after Fail-Closed uncertainty/timeout fault.`,
        { window: "run_blocked" },
      );
    }
    const tier = options.tier ?? ServiceTier.STANDARD;
    const card = this.priceCard(options.modelId);
    const worst = card.worstCaseUsd({
      inputTokens: options.inputTokens,
      maxOutputTokens: options.maxOutputTokens,
      tier,
    });
    const batchKey = this.makeBatchKey(tenantId, options.batchId);
    const nowIso = this.clock.nowUtc().toISOString();
    const dayStr = nowIso.slice(0, 10);
    const monthStr = nowIso.slice(0, 7);
    const tenantDayKey = `${tenantId}:${dayStr}`;
    const tenantMonthKey = `${tenantId}:${monthStr}`;

    const checks: Array<readonly [string, Rational, Rational]> = [
      [
        "run",
        (this.runSpent.get(runKey) ?? Rational.ZERO).add(
          this.heldForPredicate((r) => r.runKey === runKey),
        ),
        this.caps["run"]!,
      ],
    ];
    if (batchKey !== null) {
      checks.push([
        "batch",
        (this.batchSpent.get(batchKey) ?? Rational.ZERO).add(
          this.heldForPredicate((r) => r.batchKey === batchKey),
        ),
        this.caps["batch"]!,
      ]);
    }
    checks.push(
      [
        "tenant_day",
        (this.tenantDaySpent.get(tenantDayKey) ?? Rational.ZERO).add(
          this.heldForPredicate((r) => r.tenantDayKey === tenantDayKey),
        ),
        this.caps["tenant_day"]!,
      ],
      [
        "tenant_month",
        (this.tenantMonthSpent.get(tenantMonthKey) ?? Rational.ZERO).add(
          this.heldForPredicate((r) => r.tenantMonthKey === tenantMonthKey),
        ),
        this.caps["tenant_month"]!,
      ],
      ["global", this.globalSpent.add(this.reserved_usd), this.caps["global"]!],
    );

    for (const [win, used, cap] of checks) {
      if (used.add(worst).gt(cap)) {
        throw new BudgetExceededError(
          `Pre-call worst-case reservation (${worst.toString()}) exceeds '${win}' cap (${cap.toString()}).`,
          { window: win },
        );
      }
    }
    this.seq += 1;
    const rid = `res_${String(this.seq).padStart(6, "0")}`;
    this.pending.set(rid, {
      reservationId: rid,
      modelId: options.modelId,
      tier,
      amountUsd: worst,
      runKey,
      batchKey,
      tenantDayKey,
      tenantMonthKey,
    });
    return rid;
  }

  public settle(
    reservationId: string,
    options: { usage: NormalizedUsage; completed?: boolean; actualModelId?: string },
  ): Rational {
    const res = this.pending.get(reservationId);
    if (!res) {
      throw new TerminalBusinessError(`Unknown reservation_id '${reservationId}'`, {
        errorCode: "UNKNOWN_RESERVATION",
      });
    }
    this.pending.delete(reservationId);
    const nowIso = this.clock.nowUtc().toISOString();
    const activeDay = nowIso.slice(0, 10);
    const activeMonth = nowIso.slice(0, 7);
    if (options.completed === false) {
      // Fail-closed accounting: charge worst-case reserved amount and block ONLY this specific runId!
      addBoundedRational(this.runSpent, res.runKey, res.amountUsd);
      if (res.batchKey !== null) {
        addBoundedRational(this.batchSpent, res.batchKey, res.amountUsd);
      }
      addTenantPeriodRational(this.tenantDaySpent, res.tenantDayKey, res.amountUsd, activeDay);
      addTenantPeriodRational(
        this.tenantMonthSpent,
        res.tenantMonthKey,
        res.amountUsd,
        activeMonth,
      );
      this.globalSpent = this.globalSpent.add(res.amountUsd);
      this.addBlockedRun(res.runKey);
      return res.amountUsd;
    }
    const billingModelId = options.actualModelId?.trim() || res.modelId;
    let card: ModelPriceCard;
    try {
      card = this.priceCard(billingModelId);
    } catch (err) {
      // Fail closed on unpriced actual model: charge worst-case reservation and block runId.
      addBoundedRational(this.runSpent, res.runKey, res.amountUsd);
      if (res.batchKey !== null) {
        addBoundedRational(this.batchSpent, res.batchKey, res.amountUsd);
      }
      addTenantPeriodRational(this.tenantDaySpent, res.tenantDayKey, res.amountUsd, activeDay);
      addTenantPeriodRational(
        this.tenantMonthSpent,
        res.tenantMonthKey,
        res.amountUsd,
        activeMonth,
      );
      this.globalSpent = this.globalSpent.add(res.amountUsd);
      this.addBlockedRun(res.runKey);
      throw err;
    }
    const actual = card.exactUsageUsd(options.usage, { tier: res.tier });
    addBoundedRational(this.runSpent, res.runKey, actual);
    if (res.batchKey !== null) {
      addBoundedRational(this.batchSpent, res.batchKey, actual);
    }
    addTenantPeriodRational(this.tenantDaySpent, res.tenantDayKey, actual, activeDay);
    addTenantPeriodRational(this.tenantMonthSpent, res.tenantMonthKey, actual, activeMonth);
    this.globalSpent = this.globalSpent.add(actual);
    this.checkSoftWarnings(res);
    return actual;
  }

  public blockOnUncertainty(runId?: string): void {
    if (runId !== undefined) {
      this.addBlockedRun(runId);
    } else {
      this.globalBlocked = true;
    }
  }
}

class AsyncSemaphore {
  private permits: number;
  private readonly waiters: Array<() => void> = [];

  public constructor(permits: number) {
    this.permits = Math.max(1, permits);
  }

  public async acquire(): Promise<void> {
    if (this.permits > 0) {
      this.permits -= 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  public release(): void {
    const next = this.waiters.shift();
    if (next) {
      next();
    } else {
      this.permits += 1;
    }
  }
}

export class DualBucketRateLimiter {
  public readonly rpm_limit: number;
  public readonly tpm_limit: number;
  private readonly clock: ClockPort;
  private readonly sem: AsyncSemaphore;
  private reqTokens: number;
  private tokTokens: number;
  private lastRefill: number;
  public in_flight = 0;
  public wait_events = 0;

  public constructor(
    options: {
      rpmLimit?: number;
      tpmLimit?: number;
      maxConcurrency?: number;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.rpm_limit = Math.max(1, options.rpmLimit ?? 120);
    this.tpm_limit = Math.max(1, options.tpmLimit ?? 200_000);
    this.clock = options.clock ?? new SystemClock();
    this.sem = new AsyncSemaphore(Math.max(1, options.maxConcurrency ?? 16));
    this.reqTokens = this.rpm_limit;
    this.tokTokens = this.tpm_limit;
    this.lastRefill = this.clock.monotonicSeconds();
  }

  private refill(): void {
    const now = this.clock.monotonicSeconds();
    const elapsed = Math.max(0.0, now - this.lastRefill);
    if (elapsed > 0.0) {
      this.reqTokens = Math.min(this.rpm_limit, this.reqTokens + elapsed * (this.rpm_limit / 60.0));
      this.tokTokens = Math.min(this.tpm_limit, this.tokTokens + elapsed * (this.tpm_limit / 60.0));
      this.lastRefill = now;
    }
  }

  private computeRefillWait(neededTokens: number): number {
    const reqWait = this.reqTokens < 1.0 ? (1.0 - this.reqTokens) / (this.rpm_limit / 60.0) : 0.0;
    const tokWait =
      this.tokTokens < neededTokens
        ? (neededTokens - this.tokTokens) / (this.tpm_limit / 60.0)
        : 0.0;
    return Math.max(0.0, reqWait, tokWait);
  }

  public async acquire(options: {
    estimatedTokens: number;
    waitTimeoutSeconds?: number;
  }): Promise<number> {
    const needed = Math.max(1, options.estimatedTokens);
    const waitTimeout = options.waitTimeoutSeconds ?? 0.0;
    const deadline = waitTimeout > 0.0 ? this.clock.monotonicSeconds() + waitTimeout : 0.0;

    for (;;) {
      await this.sem.acquire();
      this.in_flight += 1;
      let sleepMs = 0;
      try {
        this.refill();
        if (needed > this.tpm_limit) {
          this.wait_events += 1;
          throw new TransientInfraError(
            `Request tokens (${needed}) exceed local TPM bucket capacity (${this.tpm_limit}).`,
            { statusCode: 429, retryAfterSeconds: 0.01, errorCode: "RATE_LIMIT_LOCAL" },
          );
        }
        if (this.reqTokens >= 1.0 && this.tokTokens >= needed) {
          this.reqTokens -= 1.0;
          this.tokTokens -= needed;
          return needed;
        }
        const exactWait = this.computeRefillWait(needed);
        this.wait_events += 1;
        if (waitTimeout <= 0.0) {
          throw new TransientInfraError(
            `Local dual-bucket rate limit hit (rpm_avail=${this.reqTokens.toFixed(1)}, tpm_avail=${Math.trunc(this.tokTokens)})`,
            {
              statusCode: 429,
              retryAfterSeconds: Math.max(0.01, Math.min(exactWait, 5.0)),
              errorCode: "RATE_LIMIT_LOCAL",
            },
          );
        }
        const remaining = deadline - this.clock.monotonicSeconds();
        if (remaining <= 0.0) {
          throw new TransientInfraError(
            `Local dual-bucket wait timeout (${waitTimeout.toFixed(2)}s) exhausted.`,
            {
              statusCode: 429,
              retryAfterSeconds: Math.max(0.01, Math.min(exactWait, 60.0)),
              errorCode: "RATE_LIMIT_LOCAL",
            },
          );
        }
        sleepMs = Math.min(Math.max(0.005, exactWait), remaining) * 1000;
      } catch (err) {
        this.in_flight -= 1;
        this.sem.release();
        throw err;
      }
      // Release semaphore before sleeping so other in-flight tasks are not blocked!
      this.in_flight -= 1;
      this.sem.release();
      await new Promise<void>((resolve) => setTimeout(resolve, sleepMs));
    }
  }

  public get available_request_tokens(): number {
    this.refill();
    return this.reqTokens;
  }

  public releaseAndReconcile(options: {
    reservedTokens: number;
    actualTokens: number;
    refundRequestToken?: boolean;
  }): void {
    try {
      this.refill();
      if (options.refundRequestToken) {
        this.reqTokens = Math.min(this.rpm_limit, this.reqTokens + 1.0);
      }
      const delta = options.reservedTokens - Math.max(0, options.actualTokens);
      if (delta > 0) {
        this.tokTokens = Math.min(this.tpm_limit, this.tokTokens + delta);
      }
    } finally {
      this.in_flight = Math.max(0, this.in_flight - 1);
      this.sem.release();
    }
  }
}

export class ThreeStateCircuitBreaker {
  public readonly failure_threshold: number;
  public readonly cooldown_seconds: number;
  private readonly clock: ClockPort;
  private readonly breakers = new Map<string, CoreThreeStateCircuitBreaker>();

  public constructor(
    options: {
      failureThreshold?: number;
      cooldownSeconds?: number;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.failure_threshold = Math.max(1, options.failureThreshold ?? 3);
    this.cooldown_seconds = options.cooldownSeconds ?? 30.0;
    this.clock = options.clock ?? new SystemClock();
  }

  private getBreaker(target: string): CoreThreeStateCircuitBreaker {
    let br = this.breakers.get(target);
    if (!br) {
      br = new CoreThreeStateCircuitBreaker({
        failureThreshold: this.failure_threshold,
        cooldownSeconds: this.cooldown_seconds,
        clock: () => this.clock.monotonicSeconds(),
      });
      this.breakers.set(target, br);
    }
    return br;
  }

  public state(target: string): BreakerState {
    const br = this.breakers.get(target);
    return br ? br.state : BreakerState.CLOSED;
  }

  public assertAllowed(target: string): void {
    if (!this.getBreaker(target).allowRequest()) {
      throw new CircuitOpenError(target);
    }
  }

  public recordSuccess(target: string): void {
    this.getBreaker(target).recordSuccess();
  }

  public recordFailure(target: string): BreakerState {
    return this.getBreaker(target).recordFailure();
  }
}

export interface TimeoutPolicy {
  readonly connect_seconds: number;
  readonly ttft_seconds: number;
  readonly chunk_idle_seconds: number;
  readonly total_deadline_seconds: number;
}

export const DEFAULT_TIMEOUT_POLICY: TimeoutPolicy = Object.freeze({
  connect_seconds: 3.0,
  ttft_seconds: 15.0,
  chunk_idle_seconds: 15.0,
  total_deadline_seconds: 45.0,
});

export interface FallbackTarget {
  readonly provider: ProviderName;
  readonly model: string;
}

const EXTRA_VENDOR_OPTION_KEYS: ReadonlySet<string> = new Set([
  "cache_breakpoints",
  "prompt_cache_key",
  "prompt_cache_retention",
  "bedrock_tool_node_cache_point",
  "thinking_signature",
  "encrypted_reasoning",
  "qwen_filler_block",
]);

export function cleanOptionsForFallback(
  options?: Record<string, unknown> | null,
): Record<string, unknown> {
  const [coreCleaned] = coreCleanOptionsForFallback(structuredClone(options ?? {}));
  for (const k of EXTRA_VENDOR_OPTION_KEYS) {
    delete coreCleaned[k];
  }
  coreCleaned["sdk_max_retries"] = 0;
  return coreCleaned;
}

function toCallerAbortError(signal: AbortSignal): Error {
  if (signal.reason instanceof Error) {
    return signal.reason;
  }
  return new DOMException("The operation was aborted by the caller.", "AbortError");
}

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(toCallerAbortError(signal));
  }
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(toCallerAbortError(signal!));
    };
    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

async function withTimeout<T>(
  fn: (signal: AbortSignal) => Promise<T>,
  seconds: number,
  parentSignal?: AbortSignal,
): Promise<T> {
  if (parentSignal?.aborted) {
    throw toCallerAbortError(parentSignal);
  }
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let timedOut = false;

  const onParentAbort = (): void => {
    controller.abort(parentSignal?.reason);
  };
  if (parentSignal) {
    parentSignal.addEventListener("abort", onParentAbort, { once: true });
  }

  try {
    return await Promise.race([
      fn(controller.signal),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          controller.abort(new Error("__GATEWAY_TIMEOUT__"));
          reject(new Error("__GATEWAY_TIMEOUT__"));
        }, Math.max(1, seconds * 1000));
      }),
    ]);
  } catch (err) {
    if (timedOut) {
      throw new Error("__GATEWAY_TIMEOUT__");
    }
    throw err;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (parentSignal) {
      parentSignal.removeEventListener("abort", onParentAbort);
    }
  }
}

function buildScopedSemanticDataVersion(options: {
  semanticDataVersion: string;
  provider: ProviderName;
  model: string;
  promptVersion: string;
  systemPrompt: string;
  jsonSchema: Record<string, unknown> | null;
  temperature: number | null;
  reasoningEffort: string;
  requestLogprobs: boolean;
}): string {
  const scopeDigest = sha256Hex({
    provider: options.provider,
    model: options.model,
    prompt_version: options.promptVersion,
    system_prompt: options.systemPrompt,
    json_schema: options.jsonSchema,
    temperature: options.temperature,
    reasoning_effort: options.reasoningEffort,
    request_logprobs: options.requestLogprobs,
  });
  return `${options.semanticDataVersion}::${scopeDigest}`;
}

export class ResilientSystem1Gateway implements ModelGatewayProtocol {
  public readonly transport: ModelGatewayProtocol;
  public readonly budget: FiveWindowFractionBudget;
  public readonly l1_cache: ExactContentHashCache;
  public readonly prompt_cache: PromptCachePolicyManager;
  public readonly rate_limiter: DualBucketRateLimiter;
  public readonly breaker: ThreeStateCircuitBreaker;
  public readonly fallback_chain: readonly FallbackTarget[];
  public readonly refusal_fallback: FallbackTarget | null;
  public readonly max_retries: number;
  public readonly base_backoff_seconds: number;
  public readonly timeouts: TimeoutPolicy;
  public readonly rng: RngPort;
  public readonly flex_fallback_to_standard: boolean;
  public readonly coalescer: RequestCoalescer | null;
  public readonly semantic_cache: RestrictedSemanticCache | null;
  public readonly auto_inject_cache_hints: boolean;
  public readonly rate_limit_wait_seconds: number;
  private runSeq = 0;

  public constructor(options: {
    transport: ModelGatewayProtocol;
    budget?: FiveWindowFractionBudget;
    l1Cache?: ExactContentHashCache;
    promptCache?: PromptCachePolicyManager;
    rateLimiter?: DualBucketRateLimiter;
    breaker?: ThreeStateCircuitBreaker;
    fallbackChain?: readonly FallbackTarget[];
    refusalFallback?: FallbackTarget | null;
    maxRetries?: number;
    baseBackoffSeconds?: number;
    timeouts?: TimeoutPolicy;
    rng?: RngPort;
    flexFallbackToStandard?: boolean;
    coalescer?: RequestCoalescer | null;
    semanticCache?: RestrictedSemanticCache | null;
    autoInjectCacheHints?: boolean;
    rateLimitWaitSeconds?: number;
  }) {
    this.transport = options.transport;
    this.budget = options.budget ?? new FiveWindowFractionBudget();
    this.l1_cache = options.l1Cache ?? new ExactContentHashCache();
    this.prompt_cache = options.promptCache ?? new PromptCachePolicyManager();
    this.rate_limiter = options.rateLimiter ?? new DualBucketRateLimiter();
    this.breaker = options.breaker ?? new ThreeStateCircuitBreaker();
    this.fallback_chain = Object.freeze([...(options.fallbackChain ?? [])]);
    this.refusal_fallback = options.refusalFallback ?? null;
    this.max_retries = options.maxRetries ?? 2;
    this.base_backoff_seconds = options.baseBackoffSeconds ?? 0.0;
    this.timeouts = options.timeouts ?? DEFAULT_TIMEOUT_POLICY;
    this.rng = options.rng ?? new SystemRng();
    this.flex_fallback_to_standard = options.flexFallbackToStandard ?? false;
    this.coalescer = options.coalescer ?? null;
    this.semantic_cache = options.semanticCache ?? null;
    this.auto_inject_cache_hints = options.autoInjectCacheHints ?? false;
    this.rate_limit_wait_seconds = options.rateLimitWaitSeconds ?? 0.0;
  }

  public async invoke(options: {
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    userPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
    schemaName?: string | null;
    strictSchema?: boolean;
    temperature?: number | null;
    maxTokens?: number;
    reasoningEffort?: string;
    serviceTier?: ServiceTier;
    providerOptions?: Record<string, unknown> | null;
    requestLogprobs?: boolean;
    toolFree?: boolean;
    tenantId?: string;
    runId?: string;
    batchId?: string;
    promptVersion?: string;
    useL1Cache?: boolean;
    allowFlexFallback?: boolean | null;
    expectedCacheReuse?: number;
    estimatedRpm?: number;
    allowSemanticCache?: boolean;
    semanticDataVersion?: string;
    aclRoles?: readonly string[];
    signal?: AbortSignal;
  }): Promise<RawModelResponse> {
    const useL1Cache = options.useL1Cache ?? true;
    const tenantId = options.tenantId ?? "default";
    const promptVersion = options.promptVersion ?? "v1";
    const temperature = options.temperature !== undefined ? options.temperature : 0.0;
    const maxTokens = options.maxTokens ?? 512;
    const reasoningEffort = options.reasoningEffort ?? "none";
    const requestLogprobs = options.requestLogprobs ?? false;

    const cacheKey = ExactContentHashCache.buildKey({
      tenantId,
      modelId: `${options.provider}:${options.model}`,
      promptVersion,
      schemaHash: options.jsonSchema ? JSON.stringify(options.jsonSchema) : "",
      normalizedInput: {
        sys: options.systemPrompt,
        usr: options.userPrompt,
        logprobs: requestLogprobs,
        top_logprobs: options.providerOptions?.["top_logprobs"] ?? null,
        grammar: options.providerOptions?.["grammar"] ?? null,
        n: options.providerOptions?.["n"] ?? null,
        text_verbosity: options.providerOptions?.["text_verbosity"] ?? null,
      },
      decodingParams: { temp: temperature, max_tokens: maxTokens, effort: reasoningEffort },
    });

    if (useL1Cache) {
      const cached = this.l1_cache.get<RawModelResponse>(cacheKey);
      if (cached !== null) {
        return Object.freeze({
          ...cached,
          metadata: Object.freeze({
            ...cached.metadata,
            cache_layer: "l1_exact",
            settled_cost_usd: "0",
          }),
        });
      }
    }

    if (this.semantic_cache !== null && options.allowSemanticCache) {
      const semanticScopeVersion = buildScopedSemanticDataVersion({
        semanticDataVersion: options.semanticDataVersion ?? "v1",
        provider: options.provider,
        model: options.model,
        promptVersion,
        systemPrompt: options.systemPrompt,
        jsonSchema: options.jsonSchema ?? null,
        temperature,
        reasoningEffort,
        requestLogprobs,
      });
      const [semHit, semReason] = this.semantic_cache.lookup<RawModelResponse>({
        tenantId,
        aclRoles: options.aclRoles ?? [],
        dataVersion: semanticScopeVersion,
        query: options.userPrompt,
      });
      if (semHit !== null) {
        return Object.freeze({
          ...semHit,
          metadata: Object.freeze({
            ...semHit.metadata,
            cache_layer: "l3_semantic",
            semantic_cache_status: semReason,
            settled_cost_usd: "0",
          }),
        });
      }
    }

    if (this.coalescer !== null && useL1Cache) {
      const { value: res, coalesced } = await this.coalescer.runWithMeta(cacheKey, () =>
        this.invokeInternal(options, false, cacheKey),
      );
      if (coalesced) {
        return Object.freeze({
          ...res,
          metadata: Object.freeze({
            ...res.metadata,
            cache_layer: "coalesced",
            settled_cost_usd: "0",
          }),
        });
      }
      return res;
    }
    return this.invokeInternal(options, false, cacheKey);
  }

  private async invokeInternal(
    options: {
      provider: ProviderName;
      model: string;
      systemPrompt: string;
      userPrompt: string;
      jsonSchema?: Record<string, unknown> | null;
      schemaName?: string | null;
      strictSchema?: boolean;
      temperature?: number | null;
      maxTokens?: number;
      reasoningEffort?: string;
      serviceTier?: ServiceTier;
      providerOptions?: Record<string, unknown> | null;
      requestLogprobs?: boolean;
      toolFree?: boolean;
      tenantId?: string;
      runId?: string;
      batchId?: string;
      promptVersion?: string;
      useL1Cache?: boolean;
      allowFlexFallback?: boolean | null;
      expectedCacheReuse?: number;
      estimatedRpm?: number;
      allowSemanticCache?: boolean;
      semanticDataVersion?: string;
      aclRoles?: readonly string[];
      signal?: AbortSignal;
    },
    refusalFallbackUsed: boolean,
    precomputedCacheKey?: string,
  ): Promise<RawModelResponse> {
    if (options.signal?.aborted) {
      throw toCallerAbortError(options.signal);
    }

    const temperature = options.temperature !== undefined ? options.temperature : 0.0;
    const maxTokens = options.maxTokens ?? 512;
    const reasoningEffort = options.reasoningEffort ?? "none";
    const serviceTier = options.serviceTier ?? ServiceTier.STANDARD;
    const requestLogprobs = options.requestLogprobs ?? false;
    const toolFree = options.toolFree ?? true;
    const tenantId = options.tenantId ?? "default";
    this.runSeq += 1;
    const runId = options.runId ?? `gw_run_${this.runSeq}`;
    const promptVersion = options.promptVersion ?? "v1";
    const useL1Cache = options.useL1Cache ?? true;
    const effectiveFlexFb =
      options.allowFlexFallback !== undefined && options.allowFlexFallback !== null
        ? options.allowFlexFallback
        : this.flex_fallback_to_standard;

    const cacheKey =
      precomputedCacheKey ??
      ExactContentHashCache.buildKey({
        tenantId,
        modelId: `${options.provider}:${options.model}`,
        promptVersion,
        schemaHash: options.jsonSchema ? JSON.stringify(options.jsonSchema) : "",
        normalizedInput: {
          sys: options.systemPrompt,
          usr: options.userPrompt,
          logprobs: requestLogprobs,
          top_logprobs: options.providerOptions?.["top_logprobs"] ?? null,
          grammar: options.providerOptions?.["grammar"] ?? null,
          n: options.providerOptions?.["n"] ?? null,
          text_verbosity: options.providerOptions?.["text_verbosity"] ?? null,
        },
        decodingParams: { temp: temperature, max_tokens: maxTokens, effort: reasoningEffort },
      });

    if (useL1Cache) {
      const cached = this.l1_cache.get<RawModelResponse>(cacheKey);
      if (cached !== null) {
        return cached;
      }
    }

    const candidates: FallbackTarget[] = [
      { provider: options.provider, model: options.model },
      ...this.fallback_chain,
    ];
    let lastErr: unknown = null;

    for (let idx = 0; idx < candidates.length; idx += 1) {
      if (options.signal?.aborted) {
        throw toCallerAbortError(options.signal);
      }
      const target = candidates[idx]!;
      const targetKey = `${target.provider}:${target.model}`;
      const baseOpts: Record<string, unknown> =
        idx > 0
          ? cleanOptionsForFallback(options.providerOptions)
          : { ...structuredClone(options.providerOptions ?? {}), sdk_max_retries: 0 };

      if (this.auto_inject_cache_hints && options.systemPrompt) {
        const prefixTokens = Math.max(1, Math.floor(options.systemPrompt.length / 3));
        const enableWrite = PromptCachePolicyManager.shouldEnableExplicitCacheWrite({
          expectedReuseCount: options.expectedCacheReuse ?? 1,
          prefixTokens,
        });
        const shardedKey = PromptCachePolicyManager.computeShardedCacheKey({
          baseKey: `${tenantId}:${target.model}:${promptVersion}`,
          estimatedRpm: options.estimatedRpm ?? 1.0,
          routingHint: cacheKey.slice(0, 12),
        });
        const hints = PromptCachePolicyManager.buildProviderCacheHints({
          provider: target.provider,
          cacheKey: shardedKey,
          enableExplicitWrite: enableWrite,
        });
        for (const [hk, hv] of Object.entries(hints)) {
          if (!(hk in baseOpts)) {
            baseOpts[hk] = hv;
          }
        }
      }

      let activeTier = serviceTier;
      let flexDowngraded = false;
      let attempts = 0;
      let streak529 = 0;

      for (;;) {
        if (options.signal?.aborted) {
          throw toCallerAbortError(options.signal);
        }
        try {
          this.breaker.assertAllowed(targetKey);
        } catch (err) {
          if (err instanceof CircuitOpenError) {
            lastErr = err;
            break;
          }
          throw err;
        }

        const estIn = Math.max(
          1,
          Math.floor((options.systemPrompt.length + options.userPrompt.length) / 3),
        );
        let acquiredLimiter = false;
        let reservedTok = 0;
        let actualTok = 0;
        let dispatchedToTransport = false;
        let resId: string | null = null;
        let refusalFallbackTarget: FallbackTarget | null = null;
        let refusalResp: RawModelResponse | null = null;
        let shouldRetry = false;
        let retryDelaySeconds = 0.0;
        let shouldBreakCandidate = false;

        try {
          reservedTok = await this.rate_limiter.acquire({
            estimatedTokens: estIn + maxTokens,
            waitTimeoutSeconds: this.rate_limit_wait_seconds,
          });
          acquiredLimiter = true;

          if (options.signal?.aborted) {
            throw toCallerAbortError(options.signal);
          }

          const effectiveModel =
            typeof this.transport.resolveTargetModel === "function"
              ? this.transport.resolveTargetModel(target.model)
              : target.model;
          resId = this.budget.reserve({
            modelId: effectiveModel,
            inputTokens: estIn,
            maxOutputTokens: maxTokens,
            tier: activeTier,
            tenantId,
            runId,
            batchId: options.batchId,
          });

          dispatchedToTransport = true;
          const resp = await withTimeout(
            (signal) =>
              this.transport.invoke({
                provider: target.provider,
                model: target.model,
                systemPrompt: options.systemPrompt,
                userPrompt: options.userPrompt,
                jsonSchema: options.jsonSchema ? structuredClone(options.jsonSchema) : null,
                schemaName: options.schemaName ?? null,
                strictSchema: options.strictSchema ?? true,
                temperature,
                maxTokens,
                reasoningEffort,
                serviceTier: activeTier,
                providerOptions: structuredClone(baseOpts),
                requestLogprobs,
                toolFree,
                tenantId,
                runId,
                signal,
              }),
            this.timeouts.total_deadline_seconds,
            options.signal,
          );

          actualTok = resp.usage.full_input_tokens + resp.usage.output_tokens;
          const settledCost = this.budget.settle(resId, {
            usage: resp.usage,
            completed: true,
            actualModelId: resp.model || effectiveModel,
          });
          resId = null;
          this.breaker.recordSuccess(targetKey);

          if (
            !refusalFallbackUsed &&
            (resp.stop_reason === StopReason.REFUSAL ||
              resp.stop_reason === StopReason.CONTENT_FILTER) &&
            this.refusal_fallback !== null &&
            (target.provider !== this.refusal_fallback.provider ||
              target.model !== this.refusal_fallback.model)
          ) {
            refusalFallbackTarget = this.refusal_fallback;
            refusalResp = resp;
          } else {
            const meta: Record<string, unknown> = {
              ...resp.metadata,
              effective_service_tier: activeTier,
              settled_cost_usd: settledCost.toString(),
              cache_layer: resp.usage.cache_read_tokens > 0 ? "l2_prompt_cache" : "miss",
            };
            if (flexDowngraded) {
              meta["tier_fallback"] = "flex->standard";
            }
            const finalResp: RawModelResponse = Object.freeze({
              ...resp,
              metadata: Object.freeze(meta),
            });
            this.prompt_cache.auditTurn({
              systemPrefix: options.systemPrompt,
              usage: finalResp.usage,
            });
            if (useL1Cache && finalResp.stop_reason === StopReason.COMPLETED) {
              this.l1_cache.set(cacheKey, finalResp, { tenantId, promptVersion });
            }
            if (
              this.semantic_cache !== null &&
              options.allowSemanticCache &&
              finalResp.stop_reason === StopReason.COMPLETED
            ) {
              const semanticScopeVersion = buildScopedSemanticDataVersion({
                semanticDataVersion: options.semanticDataVersion ?? "v1",
                provider: options.provider,
                model: options.model,
                promptVersion,
                systemPrompt: options.systemPrompt,
                jsonSchema: options.jsonSchema ?? null,
                temperature,
                reasoningEffort,
                requestLogprobs,
              });
              this.semantic_cache.put({
                tenantId,
                aclRoles: options.aclRoles ?? [],
                dataVersion: semanticScopeVersion,
                query: options.userPrompt,
                response: finalResp,
              });
            }
            return finalResp;
          }
        } catch (err) {
          if (err instanceof Error && err.message === "__GATEWAY_TIMEOUT__") {
            if (resId !== null) {
              this.budget.settle(resId, { usage: createNormalizedUsage(), completed: false });
              resId = null;
            }
            this.breaker.recordFailure(targetKey);
            throw new TransientInfraError(
              `Gateway deadline (${this.timeouts.total_deadline_seconds}s) exceeded for ${targetKey}`,
              { statusCode: 408, errorCode: "GATEWAY_TIMEOUT" },
            );
          }
          if (options.signal?.aborted) {
            if (resId !== null) {
              this.budget.settle(resId, {
                usage: createNormalizedUsage(),
                completed: !dispatchedToTransport,
              });
              resId = null;
            }
            throw toCallerAbortError(options.signal);
          }
          if (err instanceof TransientInfraError) {
            const isExplicitUnbilledRejection =
              !dispatchedToTransport ||
              err.error_code === "RATE_LIMIT_LOCAL" ||
              err.status_code === 429 ||
              err.status_code === 503 ||
              err.status_code === 529;
            if (resId !== null) {
              this.budget.settle(resId, {
                usage: createNormalizedUsage(),
                completed: isExplicitUnbilledRejection,
              });
              resId = null;
            }
            if (err.error_code !== "RATE_LIMIT_LOCAL") {
              this.breaker.recordFailure(targetKey);
            }
            // Uncertain post-dispatch timeout/network/502/504 faults lock the run fail-closed:
            // rethrow immediately rather than retrying a blocked run.
            if (!isExplicitUnbilledRejection) {
              throw err;
            }
            lastErr = err;
            attempts += 1;
            streak529 = err.status_code === 529 ? streak529 + 1 : 0;
            if (streak529 >= 2 || attempts > this.max_retries) {
              if (
                activeTier === ServiceTier.FLEX &&
                effectiveFlexFb &&
                !flexDowngraded &&
                err.status_code !== null &&
                (err.status_code === 408 ||
                  err.status_code === 429 ||
                  err.status_code === 503 ||
                  err.status_code === 529)
              ) {
                activeTier = ServiceTier.STANDARD;
                flexDowngraded = true;
                attempts = 0;
                streak529 = 0;
                shouldRetry = true;
                retryDelaySeconds = 0.0;
              } else {
                shouldBreakCandidate = true;
              }
            } else {
              shouldRetry = true;
              retryDelaySeconds =
                err.retry_after_seconds !== null
                  ? Math.min(err.retry_after_seconds, 32.0)
                  : Math.min(this.base_backoff_seconds * 2 ** (attempts - 1), 32.0) *
                    this.rng.random();
            }
          } else {
            if (resId !== null) {
              const isExplicitClientRejection =
                !dispatchedToTransport ||
                (err instanceof TerminalBusinessError &&
                  err.status_code !== null &&
                  err.status_code >= 400 &&
                  err.status_code < 500 &&
                  err.status_code !== 408);
              this.budget.settle(resId, {
                usage: createNormalizedUsage(),
                completed: isExplicitClientRejection,
              });
              resId = null;
            }
            throw err;
          }
        } finally {
          if (acquiredLimiter) {
            this.rate_limiter.releaseAndReconcile({
              reservedTokens: reservedTok,
              actualTokens: actualTok,
              refundRequestToken: !dispatchedToTransport,
            });
          }
        }

        if (refusalFallbackTarget !== null && refusalResp !== null) {
          const fbRes = await this.invokeInternal(
            {
              provider: refusalFallbackTarget.provider,
              model: refusalFallbackTarget.model,
              systemPrompt: options.systemPrompt,
              userPrompt: options.userPrompt,
              jsonSchema: options.jsonSchema ?? null,
              schemaName: options.schemaName ?? null,
              strictSchema: options.strictSchema ?? true,
              temperature,
              maxTokens,
              reasoningEffort,
              serviceTier: activeTier,
              providerOptions: cleanOptionsForFallback(options.providerOptions),
              requestLogprobs,
              toolFree,
              tenantId,
              runId,
              batchId: options.batchId,
              promptVersion,
              useL1Cache: false,
              signal: options.signal,
            },
            true,
          );
          return Object.freeze({
            ...fbRes,
            iterations: refusalResp.iterations + fbRes.iterations,
          });
        }

        if (shouldBreakCandidate) {
          break;
        }
        if (shouldRetry) {
          if (retryDelaySeconds > 0) {
            await sleepWithSignal(retryDelaySeconds * 1000, options.signal);
          }
          continue;
        }
      }
    }

    throw lastErr instanceof Error ? lastErr : new Error("Gateway failed without captured error");
  }
}
