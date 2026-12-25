/**
 * Slot 2: Exact Rational 5-Window USD Hard Budget Controller & Doom-Loop Circuit Breaker.
 */

import {
  LoopDetectedError as CoreLoopDetectedError,
  LoopDetector as CoreLoopDetector,
  Rational,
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
  type ModelResponse,
  StopReason,
  type ToolResult,
  type UsageMetrics,
} from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";
import { BaseCapability, type ModelCallNext } from "../bus.js";
import type { ModelRequest, RunContext, ToolExecutionRequest } from "../context.js";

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
    return new ModelPricingRegistry({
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

  public constructor(limits?: BudgetWindowLimits | null) {
    this.limits = limits ?? createBudgetWindowLimits();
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
    res.settled = true;
    return options.actualUsd;
  }

  public async lockHoldFailClosed(options: { reservationId: string }): Promise<Rational> {
    const res = this.reservations.get(options.reservationId);
    if (!res || res.settled) return Rational.ZERO;
    res.locked_on_failure = true;
    return res.reserved_usd;
  }

  public async recordAuxiliaryCost(amountUsd: Rational): Promise<void> {
    this.auxiliary_spent_usd = this.auxiliary_spent_usd.add(amountUsd);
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

  public check4dLimits(): void {
    if (this.blocked) {
      throw new BudgetExceededError(`Budget controller locked fail-closed: ${this.block_reason}`);
    }
    if (this.steps_used >= this.max_steps) {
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
  }): Promise<PendingReservation> {
    this.check4dLimits();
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
  }): Promise<Rational> {
    const billedModel = options.actualModel || options.reservation.model;
    const price = this.pricing.get(billedModel);
    const actual = price.calculateCost(options.usage, { isBatch: options.isBatch ?? false });
    await this.store.settle({
      reservationId: options.reservation.reservation_id,
      actualUsd: actual,
    });
    this.steps_used += 1;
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
  public override readonly runs_after = ["observability"] as const;
  public override readonly runs_before = [
    "security_guardrails",
    "context_compaction",
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;
  public readonly controller: PerRunBudgetController;
  public readonly loop_detector: DoomLoopDetector;

  public constructor(
    options: {
      controller?: PerRunBudgetController | null;
      loopDetector?: DoomLoopDetector | null;
    } = {},
  ) {
    super();
    this.controller = options.controller ?? new PerRunBudgetController();
    this.loop_detector = options.loopDetector ?? new DoomLoopDetector();
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    this.controller.check4dLimits();
    if (ctx.options.wrap_up_on_limit && this.controller.isInWrapUpWindow()) {
      request.tool_choice = "none";
      ctx.emitEvent("budget_wrap_up_activated", { steps_used: this.controller.steps_used });
    }
    return request;
  }

  public override async wrapModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    callNext: ModelCallNext,
  ): Promise<ModelResponse> {
    const estInput = Math.max(
      1,
      Math.floor(request.messages.reduce((acc, m) => acc + m.content.length, 0) / 4),
    );
    const reservation = await this.controller.preCallReserve({
      ctx,
      model: request.model,
      estimatedInputTokens: estInput,
      maxOutputTokens: request.max_tokens,
      isBatch: Boolean(request.metadata["is_batch"]),
    });
    let response: ModelResponse;
    try {
      response = await callNext(ctx, request);
    } catch (err) {
      // Local rate-limiter 429 occurred before any upstream LLM call: release reservation cleanly instead of locking budget!
      if (
        err instanceof TransientInfraError &&
        (err.error_code === "RPM_LIMIT" || err.error_code === "TPM_LIMIT")
      ) {
        await this.controller.store.settle({
          reservationId: reservation.reservation_id,
          actualUsd: Rational.ZERO,
        });
        throw err;
      }
      const name = err instanceof Error ? err.name : "Error";
      const msg = err instanceof Error ? err.message : String(err);
      await this.controller.blockFailClosed({
        reservation,
        reason: `Provider call failed (${name}): ${msg}`,
      });
      throw err;
    }

    if (
      response.stop_reason === StopReason.ABORTED ||
      response.stop_reason === StopReason.BUDGET_EXCEEDED
    ) {
      await this.controller.blockFailClosed({
        reservation,
        reason: `Incomplete response stop_reason=${response.stop_reason}`,
      });
      return response;
    }

    const billedModel = response.model || request.model;
    let actual: Rational;
    try {
      actual = await this.controller.postCallSettle({
        reservation,
        usage: response.usage,
        actualModel: billedModel,
        isBatch: Boolean(request.metadata["is_batch"]),
      });
    } catch (err) {
      const name = err instanceof Error ? err.name : "Error";
      const msg = err instanceof Error ? err.message : String(err);
      await this.controller.blockFailClosed({
        reservation,
        reason: `Post-call settlement failed (${name}): ${msg}`,
      });
      throw err;
    }
    ctx.metadata["last_model_cost_usd"] = actual.toString();
    ctx.emitEvent("budget_settled", {
      model: billedModel,
      actual_usd: actual.toString(),
      total_settled_usd: this.controller.settled_usd.toString(),
    });
    return response;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    const warning = this.loop_detector.observeToolCall({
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
