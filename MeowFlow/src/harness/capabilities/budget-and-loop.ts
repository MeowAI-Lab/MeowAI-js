/**
 * Slot 2: Exact Rational 5-Window USD Hard Budget Controller & Doom-Loop Circuit Breaker.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  DEFAULT_MODEL_PRICING,
  LoopDetectedError as CoreLoopDetectedError,
  LoopDetector as CoreLoopDetector,
  Rational,
  WRAP_UP_FINAL_REMINDER,
  estimateMessagesTokensCjk,
  validatePinnedModelId,
} from "@meowai/core";

import {
  ApprovalRequiredError,
  BudgetExceededError,
  LoopDetectedError,
  TransientInfraError,
  UnpricedModelError,
} from "../../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  StopReason,
  type ToolResult,
  UsageMetrics,
  createMessage,
} from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";
import { BaseCapability, type ModelCallNext } from "../bus.js";
import type {
  AgentRunOutcome,
  ModelRequest,
  RunContext,
  ToolExecutionRequest,
} from "../context.js";

const ONE_MILLION = Rational.of(1_000_000);

export class ModelPrice {
  public readonly input_per_m: Rational;
  public readonly output_per_m: Rational;
  public readonly cache_read_per_m: Rational;
  public readonly cache_write_per_m: Rational;
  public readonly batch_discount: Rational;

  public constructor(options: {
    inputPerM: Rational;
    outputPerM: Rational;
    cacheReadPerM: Rational;
    cacheWritePerM: Rational;
    batchDiscount?: Rational;
  }) {
    this.input_per_m = options.inputPerM;
    this.output_per_m = options.outputPerM;
    this.cache_read_per_m = options.cacheReadPerM;
    this.cache_write_per_m = options.cacheWritePerM;
    this.batch_discount = options.batchDiscount ?? Rational.of(1, 2);
    Object.freeze(this);
  }

  public calculateCost(usage: UsageMetrics, options: { isBatch?: boolean } = {}): Rational {
    if (usage.reasoning_tokens > usage.output_tokens) {
      throw new Error("reasoning_tokens cannot exceed output_tokens");
    }
    let cost = Rational.of(usage.input_tokens)
      .mul(this.input_per_m)
      .add(Rational.of(usage.cache_read_tokens).mul(this.cache_read_per_m))
      .add(Rational.of(usage.cache_write_tokens).mul(this.cache_write_per_m))
      .add(Rational.of(usage.output_tokens).mul(this.output_per_m))
      .div(ONE_MILLION);
    if (options.isBatch) {
      cost = cost.mul(this.batch_discount);
    }
    return cost;
  }

  public worstCaseCost(options: {
    estimatedInputTokens: number;
    maxOutputTokens: number;
    isBatch?: boolean;
  }): Rational {
    let worstInputRate = this.input_per_m;
    if (this.cache_read_per_m.gt(worstInputRate)) {
      worstInputRate = this.cache_read_per_m;
    }
    if (this.cache_write_per_m.gt(worstInputRate)) {
      worstInputRate = this.cache_write_per_m;
    }
    let cost = Rational.of(Math.max(0, options.estimatedInputTokens))
      .mul(worstInputRate)
      .add(Rational.of(Math.max(0, options.maxOutputTokens)).mul(this.output_per_m))
      .div(ONE_MILLION);
    if (options.isBatch) {
      cost = cost.mul(this.batch_discount);
    }
    return cost;
  }
}

export class ModelPricingRegistry {
  private readonly prices: Map<string, ModelPrice>;

  public constructor(prices?: Record<string, ModelPrice> | null) {
    this.prices = new Map(Object.entries(prices ?? {}));
  }

  public register(model: string, price: ModelPrice): void {
    validatePinnedModelId(model, { strict: true });
    this.prices.set(model, price);
  }

  public get(model: string): ModelPrice {
    const exact = this.prices.get(model);
    if (exact) {
      return exact;
    }
    const norm = model.trim().toLowerCase();
    const base = norm.includes("/") ? norm.slice(norm.lastIndexOf("/") + 1) : norm;
    // Match dated snapshot names (e.g. "gpt-4o-mini-2024-07-18" -> "gpt-4o-mini") by longest prefix.
    let bestKey = "";
    let bestPrice: ModelPrice | null = null;
    for (const [key, price] of this.prices.entries()) {
      const lowKey = key.toLowerCase();
      if (base.startsWith(`${lowKey}-`) && lowKey.length > bestKey.length) {
        bestKey = lowKey;
        bestPrice = price;
      }
    }
    if (bestPrice !== null) {
      return bestPrice;
    }
    throw new UnpricedModelError(model);
  }

  public static default(): ModelPricingRegistry {
    const frontier = new ModelPrice({
      inputPerM: Rational.of(3, 1),
      outputPerM: Rational.of(15, 1),
      cacheReadPerM: Rational.of(3, 10),
      cacheWritePerM: Rational.of(15, 4),
    });
    const small = new ModelPrice({
      inputPerM: Rational.of(1, 4),
      outputPerM: Rational.of(1, 1),
      cacheReadPerM: Rational.of(1, 40),
      cacheWritePerM: Rational.of(5, 16),
    });
    const entries: Record<string, ModelPrice> = {};
    for (const [mName, corePrice] of Object.entries(DEFAULT_MODEL_PRICING)) {
      entries[mName] = new ModelPrice({
        inputPerM: corePrice.input_per_1m,
        outputPerM: corePrice.output_per_1m,
        cacheReadPerM: corePrice.cache_read_per_1m,
        cacheWritePerM: corePrice.cache_write_per_1m,
      });
    }
    return new ModelPricingRegistry({
      ...entries,
      "frontier-default": frontier,
      "mock-frontier": frontier,
      "fallback-frontier": frontier,
      "small-default": small,
      "mock-small": small,
      "gpt-4o-mini": new ModelPrice({
        inputPerM: Rational.of(15, 100),
        outputPerM: Rational.of(6, 10),
        cacheReadPerM: Rational.of(75, 1000),
        cacheWritePerM: Rational.of(15, 100),
      }),
      "gpt-4o": new ModelPrice({
        inputPerM: Rational.of(25, 10),
        outputPerM: Rational.of(10, 1),
        cacheReadPerM: Rational.of(125, 100),
        cacheWritePerM: Rational.of(25, 10),
      }),
      "gpt-5-mini": new ModelPrice({
        inputPerM: Rational.of(25, 100),
        outputPerM: Rational.of(2, 1),
        cacheReadPerM: Rational.of(25, 1000),
        cacheWritePerM: Rational.of(25, 100),
      }),
      "gpt-5": new ModelPrice({
        inputPerM: Rational.of(125, 100),
        outputPerM: Rational.of(10, 1),
        cacheReadPerM: Rational.of(125, 1000),
        cacheWritePerM: Rational.of(125, 100),
      }),
      "claude-3-5-sonnet": frontier,
      "system1-jev": new ModelPrice({
        inputPerM: Rational.of(42, 1000),
        outputPerM: Rational.ZERO,
        cacheReadPerM: Rational.of(42, 1000),
        cacheWritePerM: Rational.of(42, 1000),
      }),
    });
  }
}

export interface BudgetWindowLimits {
  readonly run_usd: Rational | null;
  readonly session_usd: Rational | null;
  readonly day_usd: Rational | null;
  readonly month_usd: Rational | null;
  readonly total_usd: Rational | null;
}

export function createBudgetWindowLimits(
  input: {
    run_usd?: Rational | null;
    session_usd?: Rational | null;
    day_usd?: Rational | null;
    month_usd?: Rational | null;
    total_usd?: Rational | null;
  } = {},
): BudgetWindowLimits {
  return Object.freeze({
    run_usd: input.run_usd !== undefined ? input.run_usd : Rational.of(1, 1),
    session_usd: input.session_usd !== undefined ? input.session_usd : Rational.of(5, 1),
    day_usd: input.day_usd !== undefined ? input.day_usd : Rational.of(50, 1),
    month_usd: input.month_usd !== undefined ? input.month_usd : Rational.of(500, 1),
    total_usd: input.total_usd !== undefined ? input.total_usd : null,
  });
}

export interface PendingReservation {
  readonly reservation_id: string;
  readonly model: string;
  readonly reserved_usd: Rational;
  readonly window_keys: Record<string, string>;
  settled: boolean;
  locked_on_failure: boolean;
}

export class FiveWindowBudgetStore {
  public readonly limits: BudgetWindowLimits;
  private readonly spent = new Map<string, Rational>();
  private readonly held = new Map<string, Rational>();
  private readonly reservations = new Map<string, PendingReservation>();
  public auxiliary_spent_usd: Rational = Rational.ZERO;
  private db: DatabaseSync | null = null;

  public constructor(
    limits?: BudgetWindowLimits | null,
    options: { sqlitePath?: string | null } = {},
  ) {
    this.limits = limits ?? createBudgetWindowLimits();
    if (options.sqlitePath) {
      const dbPath = options.sqlitePath;
      if (dbPath !== ":memory:") {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true });
      }
      this.db = new DatabaseSync(dbPath);
      this.db.exec("PRAGMA busy_timeout = 5000;");
      if (dbPath !== ":memory:") {
        this.db.exec("PRAGMA journal_mode = WAL;");
      }
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS budget_window_totals (
          scoped_key TEXT PRIMARY KEY,
          spent_num TEXT NOT NULL,
          spent_den TEXT NOT NULL,
          held_num TEXT NOT NULL,
          held_den TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS budget_aux_totals (
          singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
          aux_num TEXT NOT NULL,
          aux_den TEXT NOT NULL
        );
      `);
      this.loadFromSqlite();
    }
  }

  private loadFromSqlite(): void {
    if (!this.db) return;
    const rows = this.db
      .prepare(
        "SELECT scoped_key, spent_num, spent_den, held_num, held_den FROM budget_window_totals",
      )
      .all() as Array<{
      scoped_key: string;
      spent_num: string;
      spent_den: string;
      held_num: string;
      held_den: string;
    }>;
    for (const r of rows) {
      this.spent.set(r.scoped_key, Rational.of(BigInt(r.spent_num), BigInt(r.spent_den)));
      this.held.set(r.scoped_key, Rational.of(BigInt(r.held_num), BigInt(r.held_den)));
    }
    const auxRow = this.db
      .prepare("SELECT aux_num, aux_den FROM budget_aux_totals WHERE singleton_id = 1")
      .get() as { aux_num: string; aux_den: string } | undefined;
    if (auxRow) {
      this.auxiliary_spent_usd = Rational.of(BigInt(auxRow.aux_num), BigInt(auxRow.aux_den));
    }
  }

  private persistKeys(scopedKeys: readonly string[]): void {
    if (!this.db) return;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const upsertWin = this.db.prepare(`
        INSERT INTO budget_window_totals (scoped_key, spent_num, spent_den, held_num, held_den)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(scoped_key) DO UPDATE SET
          spent_num = excluded.spent_num,
          spent_den = excluded.spent_den,
          held_num = excluded.held_num,
          held_den = excluded.held_den
      `);
      for (const key of scopedKeys) {
        const sp = this.spent.get(key) ?? Rational.ZERO;
        const hd = this.held.get(key) ?? Rational.ZERO;
        upsertWin.run(
          key,
          sp.numerator.toString(),
          sp.denominator.toString(),
          hd.numerator.toString(),
          hd.denominator.toString(),
        );
      }
      this.db
        .prepare(
          `
          INSERT INTO budget_aux_totals (singleton_id, aux_num, aux_den)
          VALUES (1, ?, ?)
          ON CONFLICT(singleton_id) DO UPDATE SET
            aux_num = excluded.aux_num,
            aux_den = excluded.aux_den
        `,
        )
        .run(
          this.auxiliary_spent_usd.numerator.toString(),
          this.auxiliary_spent_usd.denominator.toString(),
        );
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  private windowCap(window: string): Rational | null {
    switch (window) {
      case "run":
        return this.limits.run_usd;
      case "session":
        return this.limits.session_usd;
      case "day":
        return this.limits.day_usd;
      case "month":
        return this.limits.month_usd;
      case "total":
        return this.limits.total_usd;
      default:
        throw new Error(`Unknown budget window '${window}'`);
    }
  }

  public totalCommittedPlusHeld(scopedKey: string): Rational {
    return (this.spent.get(scopedKey) ?? Rational.ZERO).add(
      this.held.get(scopedKey) ?? Rational.ZERO,
    );
  }

  public async reserve(options: {
    reservationId: string;
    model: string;
    amountUsd: Rational;
    windowKeys: Record<string, string>;
  }): Promise<PendingReservation> {
    for (const [windowName, scopedKey] of Object.entries(options.windowKeys)) {
      const cap = this.windowCap(windowName);
      if (cap !== null && this.totalCommittedPlusHeld(scopedKey).add(options.amountUsd).gt(cap)) {
        throw new BudgetExceededError(
          `Budget window '${windowName}' (${scopedKey}) would exceed cap ` +
            `$${cap.toNumber().toFixed(4)} USD (requested hold $${options.amountUsd.toNumber().toFixed(4)})`,
          { errorCode: `BUDGET_${windowName.toUpperCase()}_EXCEEDED` },
        );
      }
    }
    for (const scopedKey of Object.values(options.windowKeys)) {
      this.held.set(
        scopedKey,
        (this.held.get(scopedKey) ?? Rational.ZERO).add(options.amountUsd),
      );
    }
    this.persistKeys(Object.values(options.windowKeys));
    const res: PendingReservation = {
      reservation_id: options.reservationId,
      model: options.model,
      reserved_usd: options.amountUsd,
      window_keys: { ...options.windowKeys },
      settled: false,
      locked_on_failure: false,
    };
    this.reservations.set(options.reservationId, res);
    return res;
  }

  public async settle(options: {
    reservationId: string;
    actualUsd: Rational;
  }): Promise<Rational> {
    const res = this.reservations.get(options.reservationId);
    if (!res) throw new Error(`Unknown reservation '${options.reservationId}'`);
    if (res.settled || res.locked_on_failure) {
      return options.actualUsd;
    }
    for (const scopedKey of Object.values(res.window_keys)) {
      const prevHeld = this.held.get(scopedKey) ?? Rational.ZERO;
      const nextHeld = prevHeld.sub(res.reserved_usd);
      this.held.set(scopedKey, nextHeld.lt(Rational.ZERO) ? Rational.ZERO : nextHeld);
      this.spent.set(
        scopedKey,
        (this.spent.get(scopedKey) ?? Rational.ZERO).add(options.actualUsd),
      );
    }
    this.persistKeys(Object.values(res.window_keys));
    res.settled = true;
    return options.actualUsd;
  }

  public async lockHoldFailClosed(options: { reservationId: string }): Promise<Rational> {
    const res = this.reservations.get(options.reservationId);
    if (!res || res.settled || res.locked_on_failure) return Rational.ZERO;
    res.locked_on_failure = true;
    this.persistKeys(Object.values(res.window_keys));
    return res.reserved_usd;
  }

  public async recordAuxiliaryCost(
    amountUsd: Rational,
    options: { windowKeys?: Record<string, string> | null } = {},
  ): Promise<void> {
    this.auxiliary_spent_usd = this.auxiliary_spent_usd.add(amountUsd);
    const keys: string[] = [];
    if (options.windowKeys) {
      for (const scopedKey of Object.values(options.windowKeys)) {
        this.spent.set(scopedKey, (this.spent.get(scopedKey) ?? Rational.ZERO).add(amountUsd));
        keys.push(scopedKey);
      }
    }
    this.persistKeys(keys);
  }

  public spentUsd(scopedKey: string): Rational {
    return this.spent.get(scopedKey) ?? Rational.ZERO;
  }

  public heldUsd(scopedKey: string): Rational {
    return this.held.get(scopedKey) ?? Rational.ZERO;
  }
}

export class PerRunBudgetController {
  public readonly pricing: ModelPricingRegistry;
  public readonly store: FiveWindowBudgetStore;
  private readonly clock: ClockPort;
  public readonly max_steps: number;
  public readonly max_total_tokens: number;
  public readonly max_cost_usd: Rational;
  public readonly max_wall_seconds: number;
  public readonly wrap_up_ratio: Rational;
  private readonly startedAt: number;
  public blocked = false;
  public block_reason = "";
  public steps_used = 0;
  public tokens_used = 0;
  public settled_usd: Rational = Rational.ZERO;
  public locked_hold_usd: Rational = Rational.ZERO;

  public constructor(
    options: {
      pricing?: ModelPricingRegistry | null;
      store?: FiveWindowBudgetStore | null;
      clock?: ClockPort | null;
      maxSteps?: number;
      maxTotalTokens?: number;
      maxCostUsd?: Rational;
      maxWallSeconds?: number;
      wrapUpRatio?: Rational;
    } = {},
  ) {
    this.pricing = options.pricing ?? ModelPricingRegistry.default();
    const maxCost = options.maxCostUsd ?? Rational.of(1, 1);
    this.store =
      options.store ?? new FiveWindowBudgetStore(createBudgetWindowLimits({ run_usd: maxCost }));
    this.clock = options.clock ?? new SystemClock();
    this.max_steps = options.maxSteps ?? 5;
    this.max_total_tokens = options.maxTotalTokens ?? 120_000;
    this.max_cost_usd = maxCost;
    this.max_wall_seconds = options.maxWallSeconds ?? 120.0;
    this.wrap_up_ratio = options.wrapUpRatio ?? Rational.of(9, 10);
    this.startedAt = this.clock.monotonicSeconds();
  }

  public resolveWindowKeys(ctx: RunContext<unknown>): Record<string, string> {
    return this.windowKeys(ctx);
  }

  private windowKeys(ctx: RunContext<unknown>): Record<string, string> {
    const iso = ctx.env.clock.nowUtc().toISOString();
    const today = iso.slice(0, 10);
    const month = iso.slice(0, 7);
    const tenant = ctx.principal.tenant_id;
    return {
      run: `run:${ctx.run_id}`,
      session: `session:${ctx.thread_id}`,
      day: `day:${tenant}:${today}`,
      month: `month:${tenant}:${month}`,
      total: `total:${tenant}`,
    };
  }

  public spawnForRun(): PerRunBudgetController {
    return new PerRunBudgetController({
      pricing: this.pricing,
      store: this.store,
      clock: this.clock,
      maxSteps: this.max_steps,
      maxTotalTokens: this.max_total_tokens,
      maxCostUsd: this.max_cost_usd,
      maxWallSeconds: this.max_wall_seconds,
      wrapUpRatio: this.wrap_up_ratio,
    });
  }

  public check4dLimits(options: { allowWrapUp?: boolean } = {}): void {
    if (this.blocked) {
      throw new BudgetExceededError(`Budget controller locked fail-closed: ${this.block_reason}`);
    }
    if (!options.allowWrapUp && this.steps_used >= this.max_steps) {
      throw new BudgetExceededError(
        `Step budget exhausted (${this.steps_used}/${this.max_steps})`,
        { errorCode: "MAX_STEPS_EXCEEDED" },
      );
    }
    if (this.tokens_used >= this.max_total_tokens) {
      throw new BudgetExceededError(
        `Total token budget exhausted (${this.tokens_used}/${this.max_total_tokens})`,
        { errorCode: "MAX_TOKENS_EXCEEDED" },
      );
    }
    const elapsed = this.clock.monotonicSeconds() - this.startedAt;
    if (elapsed > this.max_wall_seconds) {
      throw new BudgetExceededError(
        `Wall-clock budget exceeded (${elapsed.toFixed(2)}s > ${this.max_wall_seconds.toFixed(2)}s)`,
        { errorCode: "MAX_WALL_SECONDS_EXCEEDED" },
      );
    }
    const used = this.settled_usd.add(this.locked_hold_usd);
    if (used.gte(this.max_cost_usd)) {
      throw new BudgetExceededError(
        `Run USD budget exhausted ($${used.toNumber().toFixed(4)} >= $${this.max_cost_usd.toNumber().toFixed(4)})`,
        { errorCode: "MAX_COST_USD_EXCEEDED" },
      );
    }
  }

  public isInWrapUpWindow(): boolean {
    const costRatio = this.max_cost_usd.gt(Rational.ZERO)
      ? this.settled_usd.add(this.locked_hold_usd).div(this.max_cost_usd)
      : Rational.ONE;
    const stepRatio = Rational.of(this.steps_used, Math.max(1, this.max_steps));
    return costRatio.gte(this.wrap_up_ratio) || stepRatio.gte(this.wrap_up_ratio);
  }

  public async preCallReserve(options: {
    ctx: RunContext<unknown>;
    model: string;
    estimatedInputTokens: number;
    maxOutputTokens: number;
    isBatch?: boolean;
    allowWrapUp?: boolean;
  }): Promise<PendingReservation> {
    this.check4dLimits({ allowWrapUp: options.allowWrapUp });
    const price = this.pricing.get(options.model);
    const worst = price.worstCaseCost({
      estimatedInputTokens: options.estimatedInputTokens,
      maxOutputTokens: options.maxOutputTokens,
      isBatch: options.isBatch ?? false,
    });
    const resId = options.ctx.env.id_gen.nextId("res");
    return this.store.reserve({
      reservationId: resId,
      model: options.model,
      amountUsd: worst,
      windowKeys: this.windowKeys(options.ctx),
    });
  }

  public async postCallSettle(options: {
    reservation: PendingReservation;
    usage: UsageMetrics;
    actualModel?: string | null;
    isBatch?: boolean;
    incrementStep?: boolean;
    usageBreakdown?: ReadonlyArray<readonly [string, UsageMetrics]> | null;
  }): Promise<Rational> {
    let actual: Rational;
    if (options.usageBreakdown && options.usageBreakdown.length > 0) {
      actual = Rational.ZERO;
      for (const [segModel, segUsage] of options.usageBreakdown) {
        const segPrice = this.pricing.get(segModel);
        actual = actual.add(
          segPrice.calculateCost(segUsage, { isBatch: options.isBatch ?? false }),
        );
      }
    } else {
      const billedModel = options.actualModel || options.reservation.model;
      const price = this.pricing.get(billedModel);
      actual = price.calculateCost(options.usage, { isBatch: options.isBatch ?? false });
    }
    await this.store.settle({
      reservationId: options.reservation.reservation_id,
      actualUsd: actual,
    });
    if (options.incrementStep !== false) {
      this.steps_used += 1;
    }
    this.tokens_used += options.usage.total_tokens;
    this.settled_usd = this.settled_usd.add(actual);
    return actual;
  }

  public async blockFailClosed(options: {
    reservation: PendingReservation;
    reason: string;
  }): Promise<void> {
    const held = await this.store.lockHoldFailClosed({
      reservationId: options.reservation.reservation_id,
    });
    this.locked_hold_usd = this.locked_hold_usd.add(held);
    this.blocked = true;
    this.block_reason = options.reason;
  }
}

export class DoomLoopDetector {
  public readonly soft_repeat_threshold: number;
  public readonly hard_repeat_threshold: number;
  public readonly mistake_hitl_threshold: number;
  private readonly coreLoop: CoreLoopDetector;
  private consecutiveErrors = 0;
  private stalledTextTurns = 0;
  public readonly soft_warnings: string[] = [];

  public constructor(
    options: {
      softRepeatThreshold?: number;
      hardRepeatThreshold?: number;
      mistakeHitlThreshold?: number;
    } = {},
  ) {
    this.soft_repeat_threshold = options.softRepeatThreshold ?? 3;
    this.hard_repeat_threshold = options.hardRepeatThreshold ?? 5;
    this.mistake_hitl_threshold = options.mistakeHitlThreshold ?? 6;
    this.coreLoop = new CoreLoopDetector({
      softRepeat: this.soft_repeat_threshold,
      hardRepeat: this.hard_repeat_threshold,
      maxErrorStreak: this.mistake_hitl_threshold + 100,
    });
  }

  public spawnForRun(): DoomLoopDetector {
    return new DoomLoopDetector({
      softRepeatThreshold: this.soft_repeat_threshold,
      hardRepeatThreshold: this.hard_repeat_threshold,
      mistakeHitlThreshold: this.mistake_hitl_threshold,
    });
  }

  public observeToolCall(options: {
    toolName: string;
    arguments: Record<string, unknown>;
    isError: boolean;
  }): string | null {
    const signature = sha256Hex({ tool: options.toolName, arguments: options.arguments });
    if (options.isError) {
      this.consecutiveErrors += 1;
    } else {
      this.consecutiveErrors = 0;
    }

    let warning: string | null = null;
    try {
      const outcome = this.coreLoop.record(options.toolName, options.arguments, {
        failed: options.isError,
      });
      if (outcome.loop_detected) {
        throw new LoopDetectedError(
          outcome.reason ?? `Doom-loop breaker tripped for tool '${options.toolName}'.`,
        );
      }
      warning = outcome.soft_warning;
    } catch (err) {
      if (err instanceof CoreLoopDetectedError) {
        throw new LoopDetectedError(err.message);
      }
      throw err;
    }

    if (this.consecutiveErrors >= this.mistake_hitl_threshold) {
      throw new ApprovalRequiredError(
        `Tool error streak reached ${this.consecutiveErrors}; human intervention required.`,
        {
          ticketId: `mistake_streak_${options.toolName}`,
          actionDigest: signature,
        },
      );
    }
    if (warning !== null) {
      this.soft_warnings.push(warning);
      return warning;
    }
    return null;
  }

  public observeModelTurn(options: { hasTools: boolean; text: string }): boolean {
    if (options.hasTools) {
      this.stalledTextTurns = 0;
      return false;
    }
    const lowered = options.text.trim().toLowerCase();
    if (
      !lowered ||
      ["i will next", "next i'll", "接下来我将"].some((m) => lowered.includes(m))
    ) {
      this.stalledTextTurns += 1;
      return this.stalledTextTurns >= 2;
    }
    this.stalledTextTurns = 0;
    return false;
  }
}

export class ExactBudgetAndLoopGuardCapability extends BaseCapability {
  public override readonly capability_id = "budget_and_loop";
  public override readonly capability_role = "guardrail" as const;
  public override readonly runs_after = ["observability"] as const;
  public override readonly runs_before = [
    "security_guardrails",
    "context_compaction",
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;
  private readonly templateController: PerRunBudgetController;
  private readonly templateLoopDetector: DoomLoopDetector;
  public controller: PerRunBudgetController;
  public loop_detector: DoomLoopDetector;
  private readonly runControllers = new Map<string, PerRunBudgetController>();
  private readonly runDetectors = new Map<string, DoomLoopDetector>();

  public constructor(
    options: {
      controller?: PerRunBudgetController | null;
      loopDetector?: DoomLoopDetector | null;
    } = {},
  ) {
    super();
    this.templateController = options.controller ?? new PerRunBudgetController();
    this.templateLoopDetector = options.loopDetector ?? new DoomLoopDetector();
    this.controller = this.templateController;
    this.loop_detector = this.templateLoopDetector;
  }

  private controllerFor(ctx: RunContext<unknown>): PerRunBudgetController {
    return this.runControllers.get(ctx.run_id) ?? this.controller;
  }

  private detectorFor(ctx: RunContext<unknown>): DoomLoopDetector {
    return this.runDetectors.get(ctx.run_id) ?? this.loop_detector;
  }

  private syncTemplateTelemetry(ctrl: PerRunBudgetController): void {
    if (ctrl === this.templateController) return;
    this.templateController.blocked = ctrl.blocked;
    this.templateController.block_reason = ctrl.block_reason;
    this.templateController.steps_used = ctrl.steps_used;
    this.templateController.tokens_used = ctrl.tokens_used;
    this.templateController.settled_usd = ctrl.settled_usd;
    this.templateController.locked_hold_usd = ctrl.locked_hold_usd;
  }

  public getRunController(runId: string): PerRunBudgetController | null {
    return this.runControllers.get(runId) ?? null;
  }

  public override async onRunStart(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    const ctrl = this.templateController.spawnForRun();
    const det = this.templateLoopDetector.spawnForRun();
    this.runControllers.set(ctx.run_id, ctrl);
    this.runDetectors.set(ctx.run_id, det);
    if (this.runControllers.size === 1) {
      this.controller = ctrl;
      this.loop_detector = det;
    }
    return messages;
  }

  public override async onRunEnd(
    ctx: RunContext<unknown>,
    _outcome: AgentRunOutcome | null,
  ): Promise<void> {
    const finished = this.runControllers.get(ctx.run_id);
    const rawAux = ctx.metadata["auxiliary_model_usages"];
    delete ctx.metadata["auxiliary_model_usages"];
    if (finished !== undefined && Array.isArray(rawAux)) {
      const wkeys = finished.resolveWindowKeys(ctx);
      for (const item of rawAux) {
        if (Array.isArray(item) && item.length === 2 && item[1] instanceof UsageMetrics) {
          const auxModel = String(item[0]);
          const auxUsage = item[1];
          const price = finished.pricing.get(auxModel);
          const auxCost = price.calculateCost(auxUsage);
          await finished.store.recordAuxiliaryCost(auxCost, { windowKeys: wkeys });
          finished.settled_usd = finished.settled_usd.add(auxCost);
        }
      }
    }
    if (finished !== undefined) {
      this.runControllers.delete(ctx.run_id);
      if (this.runControllers.size === 0) {
        this.syncTemplateTelemetry(finished);
      }
    }
    this.runDetectors.delete(ctx.run_id);
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    const ctrl = this.controllerFor(ctx);
    const allowWrapUp = Boolean(ctx.metadata["is_wrap_up_turn"]);
    ctrl.check4dLimits({ allowWrapUp });
    if (ctx.options.wrap_up_on_limit && ctrl.isInWrapUpWindow()) {
      request.tool_choice = "none";
      request.allowed_tools = [];
      if (!request.messages.slice(-2).some((m) => m.content.includes(WRAP_UP_FINAL_REMINDER))) {
        request.messages = [
          ...request.messages,
          createMessage({
            message_id: ctx.env.id_gen.nextId("wrap"),
            role: "user",
            content: WRAP_UP_FINAL_REMINDER,
          }),
        ];
      }
      ctx.emitEvent("budget_wrap_up_activated", { steps_used: ctrl.steps_used });
    }
    return request;
  }

  public override async wrapModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    callNext: ModelCallNext,
  ): Promise<ModelResponse> {
    const ctrl = this.controllerFor(ctx);
    const allowWrapUp = Boolean(ctx.metadata["is_wrap_up_turn"]);
    const estInput = estimateMessagesTokensCjk(
      request.messages,
      request.tools.length > 0 ? { tools: request.tools } : {},
    );
    const reservation = await ctrl.preCallReserve({
      ctx,
      model: request.model,
      estimatedInputTokens: estInput,
      maxOutputTokens: request.max_tokens,
      isBatch: Boolean(request.metadata["is_batch"]),
      allowWrapUp,
    });
    const extraReservations: PendingReservation[] = [];
    const reserveExtra = async (extraReq: ModelRequest): Promise<PendingReservation> => {
      const extraEst = estimateMessagesTokensCjk(
        extraReq.messages,
        extraReq.tools.length > 0 ? { tools: extraReq.tools } : {},
      );
      const extraRes = await ctrl.preCallReserve({
        ctx,
        model: extraReq.model,
        estimatedInputTokens: extraEst,
        maxOutputTokens: extraReq.max_tokens,
        isBatch: Boolean(extraReq.metadata["is_batch"]),
        allowWrapUp: true,
      });
      extraReservations.push(extraRes);
      return extraRes;
    };
    const prevReserveFn = ctx.metadata["_budget_reserve_extra_fn"];
    ctx.metadata["_budget_reserve_extra_fn"] = reserveExtra;

    let response: ModelResponse;
    try {
      response = await callNext(ctx, request);
    } catch (err) {
      // Local rate-limiter 429 occurred before any upstream LLM call: release reservation cleanly instead of locking budget!
      if (
        err instanceof TransientInfraError &&
        (err.error_code === "RPM_LIMIT" || err.error_code === "TPM_LIMIT") &&
        extraReservations.length === 0
      ) {
        await ctrl.store.settle({
          reservationId: reservation.reservation_id,
          actualUsd: Rational.ZERO,
        });
        throw err;
      }
      const name = err instanceof Error ? err.name : "Error";
      const msg = err instanceof Error ? err.message : String(err);
      const reason = `Provider call failed (${name}): ${msg}`;
      await ctrl.blockFailClosed({ reservation, reason });
      for (const ex of extraReservations) {
        await ctrl.blockFailClosed({ reservation: ex, reason });
      }
      throw err;
    } finally {
      if (prevReserveFn === undefined) {
        delete ctx.metadata["_budget_reserve_extra_fn"];
      } else {
        ctx.metadata["_budget_reserve_extra_fn"] = prevReserveFn;
      }
    }

    if (
      response.stop_reason === StopReason.ABORTED ||
      response.stop_reason === StopReason.BUDGET_EXCEEDED
    ) {
      const reason = `Incomplete response stop_reason=${response.stop_reason}`;
      await ctrl.blockFailClosed({ reservation, reason });
      for (const ex of extraReservations) {
        await ctrl.blockFailClosed({ reservation: ex, reason });
      }
      return response;
    }

    const billedModel = response.model || request.model;
    const rawBreakdown = ctx.metadata["_model_usage_breakdown"];
    delete ctx.metadata["_model_usage_breakdown"];
    const usageBreakdown =
      Array.isArray(rawBreakdown) && rawBreakdown.length > 0
        ? (rawBreakdown as ReadonlyArray<readonly [string, UsageMetrics]>)
        : null;
    let actual: Rational;
    try {
      actual = await ctrl.postCallSettle({
        reservation,
        usage: response.usage,
        actualModel: billedModel,
        isBatch: Boolean(request.metadata["is_batch"]),
        usageBreakdown,
      });
      for (const ex of extraReservations) {
        await ctrl.store.settle({ reservationId: ex.reservation_id, actualUsd: Rational.ZERO });
      }
    } catch (err) {
      const name = err instanceof Error ? err.name : "Error";
      const msg = err instanceof Error ? err.message : String(err);
      const reason = `Post-call settlement failed (${name}): ${msg}`;
      await ctrl.blockFailClosed({ reservation, reason });
      for (const ex of extraReservations) {
        await ctrl.blockFailClosed({ reservation: ex, reason });
      }
      throw err;
    }
    ctx.metadata["last_model_cost_usd"] = actual.toString();
    ctx.emitEvent("budget_settled", {
      model: billedModel,
      actual_usd: actual.toString(),
      total_settled_usd: ctrl.settled_usd.toString(),
    });
    return response;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    const det = this.detectorFor(ctx);
    const warning = det.observeToolCall({
      toolName: toolReq.call.name,
      arguments: toolReq.call.arguments,
      isError: result.is_error || !result.envelope.ok,
    });
    if (warning !== null) {
      ctx.emitEvent("doom_loop_soft_warning", { warning });
    }
    return result;
  }
}
