/**
 * Vehicle 7: Exact Rational 5-Window USD Budget, Doom-Loop, 4-Layer Resilience & 7-Tier Router.
 */

import {
  BidirectionalFallbackPolicy,
  DEFAULT_MODEL_PRICING,
  LoopDetector,
  Rational,
  ThreeStateCircuitBreaker,
  cleanOptionsForFallback,
  hasUnterminatedJsonString,
  safeJsonParseAndRepair,
  validatePinnedModelId,
} from "@meowai/core";

import { CONTINUATION_PROMPT, isPromptTooLongError } from "../../core/recovery.js";

import {
  ApprovalRequiredError,
  BudgetExceededError,
  CircuitOpenError,
  ErrorClass,
  LoopDetectedError,
  MeowHarnessError,
  TransientInfraError,
  UnpricedModelError,
} from "../../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
} from "../../domain/models.js";
import {
  type ClockPort,
  type RngPort,
  SystemClock,
  SystemRng,
  sha256Hex,
} from "../../domain/ports.js";

const ONE_MILLION = Rational.of(1_000_000, 1);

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

  /**
   * Exact rational USD cost NEVER double-counting reasoning_tokens inside output_tokens.
   */
  public calculateCost(usage: UsageMetrics, options: { isBatch?: boolean } = {}): Rational {
    if (usage.reasoning_tokens > usage.output_tokens) {
      throw new Error("reasoning_tokens cannot exceed output_tokens");
    }
    const cost = Rational.of(usage.input_tokens, 1)
      .mul(this.input_per_m)
      .add(Rational.of(usage.cache_read_tokens, 1).mul(this.cache_read_per_m))
      .add(Rational.of(usage.cache_write_tokens, 1).mul(this.cache_write_per_m))
      .add(Rational.of(usage.output_tokens, 1).mul(this.output_per_m))
      .div(ONE_MILLION);
    return options.isBatch ? cost.mul(this.batch_discount) : cost;
  }

  public worstCaseCost(options: {
    estimatedInputTokens: number;
    maxOutputTokens: number;
  }): Rational {
    return Rational.of(Math.max(0, options.estimatedInputTokens), 1)
      .mul(this.input_per_m)
      .add(Rational.of(Math.max(0, options.maxOutputTokens), 1).mul(this.output_per_m))
      .div(ONE_MILLION);
  }
}

export interface ModelPricingRegistryOptions {
  defaultFallbackPrice?: ModelPrice | null;
}

export interface DefaultPricingOptions {
  defaultFallbackPrice?: ModelPrice | null;
  extraModels?: readonly string[];
  extraPrices?: Record<string, ModelPrice>;
}

export class ModelPricingRegistry {
  private readonly prices = new Map<string, ModelPrice>();
  private readonly defaultFallbackPrice: ModelPrice | null;

  public constructor(
    prices?: Record<string, ModelPrice> | null,
    options: ModelPricingRegistryOptions = {},
  ) {
    for (const [k, v] of Object.entries(prices ?? {})) {
      this.prices.set(k, v);
    }
    this.defaultFallbackPrice = options.defaultFallbackPrice ?? null;
  }

  public register(model: string, price: ModelPrice): this {
    const cleaned = validatePinnedModelId(model);
    this.prices.set(cleaned, price);
    return this;
  }

  public has(model: string): boolean {
    const direct = this.resolveRegistered(model);
    return direct !== null || this.defaultFallbackPrice !== null;
  }

  private resolveRegistered(model: string): ModelPrice | null {
    const direct = this.prices.get(model);
    if (direct) return direct;
    const trimmed = model.trim();
    const directTrimmed = this.prices.get(trimmed);
    if (directTrimmed) return directTrimmed;

    // Normalize optional provider prefix (e.g. "openai/gpt-4o-mini" -> "gpt-4o-mini")
    const slashIdx = trimmed.indexOf("/");
    const candidate = slashIdx >= 0 ? trimmed.slice(slashIdx + 1) : trimmed;
    const normalized = candidate.toLowerCase();
    const byNorm = this.prices.get(normalized);
    if (byNorm) return byNorm;

    // Support dated snapshot suffixes for known standard models (e.g. "gpt-4o-mini-2024-07-18")
    let bestKey = "";
    let bestPrice: ModelPrice | null = null;
    for (const [key, price] of this.prices.entries()) {
      const lk = key.toLowerCase();
      if (normalized.startsWith(`${lk}-`) && lk.length > bestKey.length) {
        bestKey = lk;
        bestPrice = price;
      }
    }
    return bestPrice;
  }

  public get(model: string): ModelPrice {
    const price = this.resolveRegistered(model);
    if (price) {
      return price;
    }
    if (this.defaultFallbackPrice !== null) {
      return this.defaultFallbackPrice;
    }
    throw new UnpricedModelError(model);
  }

  public static default(options: DefaultPricingOptions = {}): ModelPricingRegistry {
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
    const system1 = new ModelPrice({
      inputPerM: Rational.of(42, 1000),
      outputPerM: Rational.ZERO,
      cacheReadPerM: Rational.of(42, 1000),
      cacheWritePerM: Rational.of(42, 1000),
    });

    // Standard OpenAI model pricing (exact Rational USD per 1M tokens)
    const gpt4o = new ModelPrice({
      inputPerM: Rational.of(5, 2), // $2.50 / 1M
      outputPerM: Rational.of(10, 1), // $10.00 / 1M
      cacheReadPerM: Rational.of(5, 4), // $1.25 / 1M
      cacheWritePerM: Rational.of(5, 2),
    });
    const gpt4oMini = new ModelPrice({
      inputPerM: Rational.of(3, 20), // $0.15 / 1M
      outputPerM: Rational.of(3, 5), // $0.60 / 1M
      cacheReadPerM: Rational.of(3, 40), // $0.075 / 1M
      cacheWritePerM: Rational.of(3, 20),
    });
    const gpt41 = new ModelPrice({
      inputPerM: Rational.of(2, 1), // $2.00 / 1M
      outputPerM: Rational.of(8, 1), // $8.00 / 1M
      cacheReadPerM: Rational.of(1, 2), // $0.50 / 1M
      cacheWritePerM: Rational.of(2, 1),
    });
    const gpt41Mini = new ModelPrice({
      inputPerM: Rational.of(2, 5), // $0.40 / 1M
      outputPerM: Rational.of(8, 5), // $1.60 / 1M
      cacheReadPerM: Rational.of(1, 10), // $0.10 / 1M
      cacheWritePerM: Rational.of(2, 5),
    });
    const gpt41Nano = new ModelPrice({
      inputPerM: Rational.of(1, 10), // $0.10 / 1M
      outputPerM: Rational.of(2, 5), // $0.40 / 1M
      cacheReadPerM: Rational.of(1, 40), // $0.025 / 1M
      cacheWritePerM: Rational.of(1, 10),
    });
    const o3 = new ModelPrice({
      inputPerM: Rational.of(10, 1),
      outputPerM: Rational.of(40, 1),
      cacheReadPerM: Rational.of(5, 2),
      cacheWritePerM: Rational.of(10, 1),
    });
    const o3Mini = new ModelPrice({
      inputPerM: Rational.of(11, 10), // $1.10 / 1M
      outputPerM: Rational.of(22, 5), // $4.40 / 1M
      cacheReadPerM: Rational.of(11, 20), // $0.55 / 1M
      cacheWritePerM: Rational.of(11, 10),
    });

    // Standard Anthropic model pricing
    const claudeSonnet = new ModelPrice({
      inputPerM: Rational.of(3, 1),
      outputPerM: Rational.of(15, 1),
      cacheReadPerM: Rational.of(3, 10),
      cacheWritePerM: Rational.of(15, 4),
    });
    const claudeOpus = new ModelPrice({
      inputPerM: Rational.of(15, 1),
      outputPerM: Rational.of(75, 1),
      cacheReadPerM: Rational.of(3, 2),
      cacheWritePerM: Rational.of(75, 4),
    });
    const claudeHaiku = new ModelPrice({
      inputPerM: Rational.of(4, 5), // $0.80 / 1M
      outputPerM: Rational.of(4, 1), // $4.00 / 1M
      cacheReadPerM: Rational.of(2, 25), // $0.08 / 1M
      cacheWritePerM: Rational.of(1, 1),
    });

    // Standard Gemini model pricing
    const geminiPro = new ModelPrice({
      inputPerM: Rational.of(5, 4), // $1.25 / 1M
      outputPerM: Rational.of(10, 1), // $10.00 / 1M
      cacheReadPerM: Rational.of(5, 16),
      cacheWritePerM: Rational.of(5, 4),
    });
    const geminiFlash = new ModelPrice({
      inputPerM: Rational.of(3, 20), // $0.15 / 1M
      outputPerM: Rational.of(3, 5), // $0.60 / 1M
      cacheReadPerM: Rational.of(3, 80),
      cacheWritePerM: Rational.of(3, 20),
    });

    const coreEntries: Record<string, ModelPrice> = {};
    for (const [mName, corePrice] of Object.entries(DEFAULT_MODEL_PRICING)) {
      coreEntries[mName] = new ModelPrice({
        inputPerM: corePrice.input_per_1m,
        outputPerM: corePrice.output_per_1m,
        cacheReadPerM: corePrice.cache_read_per_1m,
        cacheWritePerM: corePrice.cache_write_per_1m,
      });
    }

    const entries: Record<string, ModelPrice> = {
      ...coreEntries,
      // Synthetic Harness aliases
      "frontier-default": frontier,
      "plan-reasoner": frontier,
      "act-coder": frontier,
      "fallback-frontier": frontier,
      "small-default": small,
      "system1-jev": system1,
      // OpenAI standard models
      "gpt-4o": gpt4o,
      "gpt-4o-mini": gpt4oMini,
      "gpt-4.1": gpt41,
      "gpt-4.1-mini": gpt41Mini,
      "gpt-4.1-nano": gpt41Nano,
      o1: o3,
      o3,
      "o3-mini": o3Mini,
      "o4-mini": o3Mini,
      // Anthropic standard models
      "claude-3-5-sonnet": claudeSonnet,
      "claude-3-7-sonnet": claudeSonnet,
      "claude-sonnet-4": claudeSonnet,
      "claude-opus-4": claudeOpus,
      "claude-3-5-haiku": claudeHaiku,
      "claude-haiku-4": claudeHaiku,
      // Gemini standard models
      "gemini-2.5-pro": geminiPro,
      "gemini-2.5-flash": geminiFlash,
      "gemini-2.0-flash": geminiFlash,
      "gemini-1.5-pro": geminiPro,
      "gemini-1.5-flash": geminiFlash,
      ...(options.extraPrices ?? {}),
    };

    const reg = new ModelPricingRegistry(entries, {
      defaultFallbackPrice: options.defaultFallbackPrice ?? null,
    });
    const modelFallback = options.defaultFallbackPrice ?? frontier;
    for (const modelId of options.extraModels ?? []) {
      const cleaned = modelId.trim();
      if (cleaned && !reg.resolveRegistered(cleaned)) {
        reg.register(cleaned, modelFallback);
      }
    }
    return reg;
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
  input: Partial<BudgetWindowLimits> = {},
): BudgetWindowLimits {
  return Object.freeze({
    run_usd: input.run_usd !== undefined ? input.run_usd : Rational.of(2, 1),
    session_usd: input.session_usd !== undefined ? input.session_usd : Rational.of(10, 1),
    day_usd: input.day_usd !== undefined ? input.day_usd : Rational.of(50, 1),
    month_usd: input.month_usd !== undefined ? input.month_usd : Rational.of(500, 1),
    total_usd: input.total_usd !== undefined ? input.total_usd : null,
  });
}

export interface BudgetReservation {
  readonly reservation_id: string;
  readonly model: string;
  readonly reserved_usd: Rational;
  readonly window_keys: Record<string, string>;
  settled: boolean;
  locked_on_failure: boolean;
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T> | T): Promise<T> {
    const prev = this.chain;
    let release!: () => void;
    this.chain = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/**
 * Fail-Closed 5-window Rational USD + 4D engine limits (steps/tokens/USD/wall_seconds) + WrapUp.
 */
export class PerRunBudgetController {
  public readonly pricing: ModelPricingRegistry;
  public readonly limits: BudgetWindowLimits;
  public readonly clock: ClockPort;
  private readonly mutex: AsyncMutex;
  private readonly started: number;
  private readonly spent: Map<string, Rational>;
  private readonly held: Map<string, Rational>;
  public blocked = false;
  public block_reason = "";
  public steps_used = 0;
  public tokens_used = 0;
  public settled_usd: Rational = Rational.ZERO;
  public locked_hold_usd: Rational = Rational.ZERO;
  public auxiliary_usd: Rational = Rational.ZERO;
  public readonly max_steps: number;
  public readonly max_total_tokens: number;
  public readonly max_wall_seconds: number;

  public constructor(
    options: {
      pricing?: ModelPricingRegistry | null;
      limits?: BudgetWindowLimits | null;
      clock?: ClockPort | null;
      maxSteps?: number;
      maxTotalTokens?: number;
      maxWallSeconds?: number;
      sharedSpent?: Map<string, Rational> | null;
      sharedHeld?: Map<string, Rational> | null;
      sharedMutex?: AsyncMutex | null;
    } = {},
  ) {
    this.pricing = options.pricing ?? ModelPricingRegistry.default();
    this.limits = options.limits ?? createBudgetWindowLimits();
    this.clock = options.clock ?? new SystemClock();
    this.started = this.clock.monotonicSeconds();
    this.max_steps = options.maxSteps ?? 12;
    this.max_total_tokens = options.maxTotalTokens ?? 200_000;
    this.max_wall_seconds = options.maxWallSeconds ?? 180.0;
    this.spent = options.sharedSpent ?? new Map<string, Rational>();
    this.held = options.sharedHeld ?? new Map<string, Rational>();
    this.mutex = options.sharedMutex ?? new AsyncMutex();
  }

  /** Create a fresh per-run budget controller sharing persistent session/day/month/total spend maps. */
  public forkForRun(overrides: { maxSteps?: number } = {}): PerRunBudgetController {
    return new PerRunBudgetController({
      pricing: this.pricing,
      limits: this.limits,
      clock: this.clock,
      maxSteps: overrides.maxSteps ?? this.max_steps,
      maxTotalTokens: this.max_total_tokens,
      maxWallSeconds: this.max_wall_seconds,
      sharedSpent: this.spent,
      sharedHeld: this.held,
      sharedMutex: this.mutex,
    });
  }

  private capFor(win: string): Rational | null {
    switch (win) {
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
        throw new Error(`Unknown budget window '${win}'`);
    }
  }

  public check4d(): void {
    if (this.blocked) {
      throw new BudgetExceededError(`Budget locked fail-closed: ${this.block_reason}`);
    }
    if (this.steps_used >= this.max_steps) {
      throw new BudgetExceededError("max_steps exceeded", { errorCode: "MAX_STEPS" });
    }
    if (this.tokens_used >= this.max_total_tokens) {
      throw new BudgetExceededError("max_total_tokens exceeded", { errorCode: "MAX_TOKENS" });
    }
    if (this.clock.monotonicSeconds() - this.started > this.max_wall_seconds) {
      throw new BudgetExceededError("max_wall_seconds exceeded", { errorCode: "MAX_WALL" });
    }
  }

  public isInWrapUpWindow(): boolean {
    const stepRatio = Rational.of(this.steps_used, Math.max(1, this.max_steps));
    const onFinalStep = this.max_steps >= 3 && this.steps_used >= this.max_steps - 1;
    const cap = this.limits.run_usd;
    const costRatio =
      cap !== null && cap.gt(Rational.ZERO)
        ? this.settled_usd.add(this.locked_hold_usd).div(cap)
        : Rational.ZERO;
    const threshold = Rational.of(9, 10);
    return onFinalStep || stepRatio.gte(threshold) || costRatio.gte(threshold);
  }

  public async reserve(options: {
    reservationId: string;
    model: string;
    estimatedInputTokens: number;
    maxOutputTokens: number;
    windowKeys: Record<string, string>;
  }): Promise<BudgetReservation> {
    this.check4d();
    const worst = this.pricing.get(options.model).worstCaseCost({
      estimatedInputTokens: options.estimatedInputTokens,
      maxOutputTokens: options.maxOutputTokens,
    });
    return await this.mutex.runExclusive(() => {
      for (const [win, key] of Object.entries(options.windowKeys)) {
        const cap = this.capFor(win);
        const used = (this.spent.get(key) ?? Rational.ZERO).add(
          this.held.get(key) ?? Rational.ZERO,
        );
        if (cap !== null && used.add(worst).gt(cap)) {
          throw new BudgetExceededError(
            `Window '${win}' cap exceeded (requested hold $${worst.toNumber().toFixed(4)})`,
            { errorCode: `BUDGET_${win.toUpperCase()}_EXCEEDED` },
          );
        }
      }
      for (const key of Object.values(options.windowKeys)) {
        this.held.set(key, (this.held.get(key) ?? Rational.ZERO).add(worst));
      }
      return {
        reservation_id: options.reservationId,
        model: options.model,
        reserved_usd: worst,
        window_keys: { ...options.windowKeys },
        settled: false,
        locked_on_failure: false,
      };
    });
  }

  public async settle(
    res: BudgetReservation,
    usage: UsageMetrics,
    options: { actualModel?: string | null; incrementStep?: boolean } = {},
  ): Promise<Rational> {
    const reqCost = this.pricing.get(res.model).calculateCost(usage);
    let actual = reqCost;
    if (options.actualModel && options.actualModel !== res.model) {
      try {
        const billedCost = this.pricing.get(options.actualModel).calculateCost(usage);
        if (billedCost.gt(actual)) {
          actual = billedCost;
        }
      } catch (err) {
        if (!(err instanceof UnpricedModelError)) {
          throw err;
        }
      }
    }
    return await this.mutex.runExclusive(() => {
      if (res.settled || res.locked_on_failure) {
        return actual;
      }
      for (const key of Object.values(res.window_keys)) {
        const curHeld = (this.held.get(key) ?? Rational.ZERO).sub(res.reserved_usd);
        this.held.set(key, curHeld.lt(Rational.ZERO) ? Rational.ZERO : curHeld);
        this.spent.set(key, (this.spent.get(key) ?? Rational.ZERO).add(actual));
      }
      res.settled = true;
      if (options.incrementStep !== false) {
        this.steps_used += 1;
      }
      this.tokens_used += usage.total_tokens;
      this.settled_usd = this.settled_usd.add(actual);
      return actual;
    });
  }

  /**
   * Release an unsettled reservation hold (e.g., before switching models on 5xx).
   */
  public async release(res: BudgetReservation): Promise<void> {
    await this.mutex.runExclusive(() => {
      if (res.settled || res.locked_on_failure) {
        return;
      }
      for (const key of Object.values(res.window_keys)) {
        const curHeld = (this.held.get(key) ?? Rational.ZERO).sub(res.reserved_usd);
        this.held.set(key, curHeld.lt(Rational.ZERO) ? Rational.ZERO : curHeld);
      }
      res.settled = true;
    });
  }

  /**
   * Retain worst-case hold permanently on failure/timeout (idempotent against double-lock).
   */
  public async blockFailClosed(res: BudgetReservation, reason: string): Promise<void> {
    await this.mutex.runExclusive(() => {
      if (!res.settled && !res.locked_on_failure) {
        res.locked_on_failure = true;
        this.locked_hold_usd = this.locked_hold_usd.add(res.reserved_usd);
      }
      this.blocked = true;
      this.block_reason = reason;
    });
  }
}

export class DoomLoopDetector {
  public readonly soft_repeat: number;
  public readonly hard_repeat: number;
  public readonly mistake_hitl: number;
  private readonly coreDetector: LoopDetector;

  public constructor(
    options: { softRepeat?: number; hardRepeat?: number; mistakeHitl?: number } = {},
  ) {
    this.soft_repeat = options.softRepeat ?? 3;
    this.hard_repeat = options.hardRepeat ?? 5;
    this.mistake_hitl = options.mistakeHitl ?? 6;
    this.coreDetector = new LoopDetector({
      softRepeat: this.soft_repeat,
      hardRepeat: this.hard_repeat,
      maxErrorStreak: this.mistake_hitl,
    });
  }

  public observeTool(options: {
    toolName: string;
    arguments: Record<string, unknown>;
    isError: boolean;
  }): string | null {
    const outcome = this.coreDetector.record(options.toolName, options.arguments, {
      failed: options.isError,
    });
    if (outcome.loop_detected) {
      if (outcome.reason?.startsWith("consecutive_error_streak:")) {
        const sig = sha256Hex({ tool: options.toolName, arguments: options.arguments });
        throw new ApprovalRequiredError(
          `Consecutive tool error streak reached (${outcome.reason}).`,
          { ticketId: `err_streak_${options.toolName}`, actionDigest: sig },
        );
      }
      throw new LoopDetectedError(
        `Tool '${options.toolName}' loop detected (${outcome.reason ?? "repeat"}).`,
      );
    }
    return outcome.soft_warning;
  }
}

export enum ModelSlot {
  LLM = "llm",
  EMBEDDING = "embedding",
  RERANK = "rerank",
  STT = "stt",
  TTS = "tts",
}

export class ModelSlotRegistry {
  private readonly slots = new Map<ModelSlot, readonly [string, string, boolean]>();

  public bind(
    slot: ModelSlot,
    provider: string,
    model: string,
    options: { isReasoning?: boolean } = {},
  ): void {
    const pinnedModel = validatePinnedModelId(model);
    const isReasoning = options.isReasoning ?? false;
    if (slot === ModelSlot.EMBEDDING && isReasoning) {
      throw new Error(`Reasoning model '${pinnedModel}' cannot be bound to EMBEDDING slot`);
    }
    this.slots.set(slot, [provider, pinnedModel, isReasoning]);
  }

  public get(slot: ModelSlot): readonly [string, string] {
    const entry = this.slots.get(slot);
    if (!entry) {
      throw new Error(`Model slot '${slot}' not bound`);
    }
    return [entry[0], entry[1]];
  }
}

export function hasUnterminatedString(text: string): boolean {
  return hasUnterminatedJsonString(text);
}

export function safeJsonRepair(
  text: string,
  options: { allowSingleQuotedLiteralFallback?: boolean } = {},
): Record<string, unknown> {
  const [parsed] = safeJsonParseAndRepair(text, {
    allowSingleQuotedLiteralFallback: options.allowSingleQuotedLiteralFallback ?? false,
  });
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected JSON object");
  }
  return parsed as Record<string, unknown>;
}

const EXTRA_VENDOR_OPTION_KEYS = new Set(["thinking_signature", "encrypted_reasoning"]);

/**
 * Strip incompatible cache headers & foreign encrypted reasoning blocks before failover.
 */
export function cleanForCrossProviderFallback(options: {
  messages: readonly Message[];
  providerOptions: Record<string, unknown>;
  targetProvider: string;
}): readonly [Message[], Record<string, unknown>] {
  const [coreCleaned] = cleanOptionsForFallback(options.providerOptions);
  const opts: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(coreCleaned)) {
    if (!EXTRA_VENDOR_OPTION_KEYS.has(k.toLowerCase())) {
      opts[k] = structuredClone(v);
    }
  }
  const cleanMsgs = options.messages.map((m) =>
    m.reasoning_blocks.length > 0
      ? createMessage({
          message_id: m.message_id,
          role: m.role,
          content: m.content,
          reasoning_blocks: m.reasoning_blocks.filter(
            (rb) => rb.provider === options.targetProvider && !rb.redacted,
          ),
          tool_calls: m.tool_calls,
          tool_result: m.tool_result,
          taint: m.taint,
          pinned: m.pinned,
        })
      : m,
  );
  return [cleanMsgs, opts];
}

/**
 * 7-tier router with System-1 fast path and classifier conflict gate (<0.15 -> human_review).
 */
export class SevenTierRouter {
  public route(options: {
    query: string;
    override?: string | null;
    classifierScores?: ReadonlyArray<readonly [string, number]> | null;
  }): readonly [string, boolean] {
    if (options.override) {
      return [options.override, false];
    }
    if (/^(?:ping|status|health)\b/i.test(options.query.trim())) {
      return ["small-default", false];
    }
    if (options.classifierScores && options.classifierScores.length > 0) {
      const ranked = [...options.classifierScores].sort((a, b) => b[1] - a[1]);
      const [top1Lbl, top1] = ranked[0]!;
      const top2 = ranked.length > 1 ? ranked[1]![1] : 0.0;
      if (top1 < 0.4 || top1 - top2 < 0.15) {
        return ["frontier-default", true];
      }
      if (top1Lbl === "faq" || top1Lbl === "lookup") {
        return ["system1-jev", false];
      }
    }
    return ["frontier-default", false];
  }
}

export class ToolCircuitBreaker {
  public readonly threshold: number;
  public readonly cooldown_seconds: number;
  public readonly clock: ClockPort;
  private readonly breakers = new Map<string, ThreeStateCircuitBreaker>();
  private readonly openUntil = new Map<string, number>();

  public constructor(
    options: { threshold?: number; cooldownSeconds?: number; clock?: ClockPort | null } = {},
  ) {
    this.threshold = options.threshold ?? 3;
    this.cooldown_seconds = options.cooldownSeconds ?? 300.0;
    this.clock = options.clock ?? new SystemClock();
  }

  private getBreaker(toolName: string): ThreeStateCircuitBreaker {
    let br = this.breakers.get(toolName);
    if (!br) {
      br = new ThreeStateCircuitBreaker({
        failureThreshold: this.threshold,
        cooldownSeconds: this.cooldown_seconds,
        clock: () => this.clock.monotonicSeconds(),
      });
      this.breakers.set(toolName, br);
    }
    return br;
  }

  public assertClosed(toolName: string): void {
    const br = this.getBreaker(toolName);
    if (!br.allowRequest()) {
      const remaining = Math.max(0, (this.openUntil.get(toolName) ?? 0) - this.clock.monotonicSeconds());
      throw new CircuitOpenError(toolName, remaining);
    }
  }

  public record(toolName: string, options: { failed: boolean }): boolean {
    const br = this.getBreaker(toolName);
    if (!options.failed) {
      br.recordSuccess();
      this.openUntil.delete(toolName);
      return false;
    }
    const nextState = br.recordFailure();
    if (nextState === "open") {
      this.openUntil.set(toolName, this.clock.monotonicSeconds() + this.cooldown_seconds);
      return true;
    }
    return false;
  }
}

/**
 * 4-layer nested fault recovery: transient backoff, 5xx/529 & optional REFUSAL cross-provider failover,
 * prompt_too_long emergency compaction, and max_tokens 2-stage (token escalation + CONTINUATION_PROMPT).
 */
export class GatewayResilienceEngine {
  public readonly max_retries: number;
  public readonly base_delay_seconds: number;
  public readonly fallback_provider: string;
  public readonly fallback_model: string;
  public readonly enable_refusal_fallback: boolean;
  public readonly max_continuation_turns: number;
  public readonly fallback_policy: BidirectionalFallbackPolicy;
  private readonly rng: RngPort;

  public constructor(
    options: {
      maxRetries?: number;
      baseDelaySeconds?: number;
      fallbackProvider?: string;
      fallbackModel?: string;
      enableRefusalFallback?: boolean;
      maxContinuationTurns?: number;
      rng?: RngPort | null;
    } = {},
  ) {
    this.max_retries = options.maxRetries ?? 3;
    this.base_delay_seconds = options.baseDelaySeconds ?? 0.0;
    this.fallback_provider = options.fallbackProvider ?? "openai";
    this.fallback_model = options.fallbackModel ?? "fallback-frontier";
    this.enable_refusal_fallback = options.enableRefusalFallback ?? false;
    this.max_continuation_turns = Math.max(0, options.maxContinuationTurns ?? 2);
    this.fallback_policy = new BidirectionalFallbackPolicy({
      fallbackProvider: this.fallback_provider,
      fallbackModel: this.fallback_model,
      consecutive5xxThreshold: 2,
    });
    this.rng = options.rng ?? new SystemRng();
  }

  public async executeWithRecovery(options: {
    model: string;
    messages: readonly Message[];
    providerOptions: Record<string, unknown>;
    maxTokens: number;
    callFn: (
      model: string,
      messages: Message[],
      providerOptions: Record<string, unknown>,
      maxTokens: number,
    ) => Promise<ModelResponse>;
    onModelSwitch?: ((nextModel: string) => Promise<void> | void) | null;
    onTokenEscalation?: ((model: string, nextMaxTokens: number) => Promise<void> | void) | null;
    onIntermediateUsage?: ((model: string, usage: UsageMetrics) => Promise<void> | void) | null;
    onPromptTooLong?: ((messages: Message[]) => Promise<Message[]> | Message[]) | null;
  }): Promise<ModelResponse> {
    let attempts = 0;
    let streak5xx = 0;
    let usedFallback = false;
    let escalatedMax = false;
    let continuationTurns = 0;
    let compactedForLength = false;
    let curModel = options.model;
    let curMsgs = [...options.messages];
    let curOpts = structuredClone(options.providerOptions);
    let curMax = options.maxTokens;
    let priorUsage: UsageMetrics | null = null;
    let accumulatedContent = "";

    while (true) {
      let resp: ModelResponse;
      try {
        resp = await options.callFn(curModel, curMsgs, curOpts, curMax);
      } catch (exc) {
        if (isPromptTooLongError(exc) && !compactedForLength && options.onPromptTooLong) {
          compactedForLength = true;
          curMsgs = await options.onPromptTooLong(curMsgs);
          continue;
        }
        if (exc instanceof TransientInfraError) {
          attempts += 1;
          const is5xx =
            exc.status_code !== null && (exc.status_code === 529 || exc.status_code >= 500);
          streak5xx = is5xx ? streak5xx + 1 : 0;
          const fb = this.fallback_policy.evaluate({
            consecutive5xx: streak5xx,
            alreadyUsedFallback: usedFallback,
          });
          if (fb.should_fallback) {
            [curMsgs, curOpts] = cleanForCrossProviderFallback({
              messages: curMsgs,
              providerOptions: options.providerOptions,
              targetProvider: this.fallback_provider,
            });
            curModel = this.fallback_model;
            usedFallback = true;
            await options.onModelSwitch?.(curModel);
            continue;
          }
          if (attempts > this.max_retries) {
            throw exc;
          }
          const delay =
            exc.retry_after_seconds !== null
              ? Math.min(exc.retry_after_seconds, 32.0)
              : Math.min(this.base_delay_seconds * 2 ** (attempts - 1), 32.0) * this.rng.random();
          if (delay > 0) {
            await new Promise((resolve) => setTimeout(resolve, Math.round(delay * 1000)));
          }
          continue;
        }
        if (exc instanceof MeowHarnessError) {
          if (
            exc.error_class === ErrorClass.TERMINAL_BUSINESS ||
            exc.error_class === ErrorClass.FATAL_SECURITY
          ) {
            throw exc;
          }
          throw exc;
        }
        throw exc;
      }

      if (resp.stop_reason === StopReason.REFUSAL) {
        if (this.enable_refusal_fallback) {
          const fb = this.fallback_policy.evaluate({
            stopReason: "refusal",
            alreadyUsedFallback: usedFallback,
          });
          if (fb.should_fallback) {
            [curMsgs, curOpts] = cleanForCrossProviderFallback({
              messages: curMsgs,
              providerOptions: options.providerOptions,
              targetProvider: this.fallback_provider,
            });
            curModel = this.fallback_model;
            usedFallback = true;
            priorUsage = priorUsage ? mergeUsageOnly(priorUsage, resp.usage) : resp.usage;
            await options.onIntermediateUsage?.(resp.model, resp.usage);
            await options.onModelSwitch?.(curModel);
            continue;
          }
        }
        return priorUsage ? mergeResponseUsage(resp, priorUsage) : resp;
      }
      if (resp.stop_reason === StopReason.MAX_TOKENS) {
        if (!escalatedMax && curMax < 16_384) {
          escalatedMax = true;
          priorUsage = priorUsage ? mergeUsageOnly(priorUsage, resp.usage) : resp.usage;
          await options.onIntermediateUsage?.(resp.model || curModel, resp.usage);
          curMax = Math.min(curMax * 2, 16_384);
          await options.onTokenEscalation?.(curModel, curMax);
          continue;
        }
        escalatedMax = true;
        if (continuationTurns < this.max_continuation_turns) {
          continuationTurns += 1;
          accumulatedContent = `${accumulatedContent}${resp.message.content}`;
          priorUsage = priorUsage ? mergeUsageOnly(priorUsage, resp.usage) : resp.usage;
          await options.onIntermediateUsage?.(resp.model || curModel, resp.usage);
          curMsgs = [
            ...curMsgs,
            resp.message,
            createMessage({
              message_id: `cont_${continuationTurns}`,
              role: "user",
              content: CONTINUATION_PROMPT,
            }),
          ];
          await options.onTokenEscalation?.(curModel, curMax);
          continue;
        }
      }
      const stitchedResp = accumulatedContent
        ? createModelResponse({
            response_id: resp.response_id,
            model: resp.model,
            provider: resp.provider,
            message: createMessage({
              message_id: resp.message.message_id,
              role: resp.message.role,
              content: `${accumulatedContent}${resp.message.content}`,
              reasoning_blocks: resp.message.reasoning_blocks,
              tool_calls: resp.message.tool_calls,
              tool_result: resp.message.tool_result,
              taint: resp.message.taint,
              pinned: resp.message.pinned,
            }),
            stop_reason: resp.stop_reason,
            usage: resp.usage,
          })
        : resp;
      return priorUsage ? mergeResponseUsage(stitchedResp, priorUsage) : stitchedResp;
    }
  }
}

function mergeUsageOnly(a: UsageMetrics, b: UsageMetrics): UsageMetrics {
  return new UsageMetrics({
    input_tokens: a.input_tokens + b.input_tokens,
    output_tokens: a.output_tokens + b.output_tokens,
    reasoning_tokens: a.reasoning_tokens + b.reasoning_tokens,
    cache_read_tokens: a.cache_read_tokens + b.cache_read_tokens,
    cache_write_tokens: a.cache_write_tokens + b.cache_write_tokens,
    iterations: a.iterations + b.iterations,
  });
}

function mergeResponseUsage(finalResp: ModelResponse, priorUsage: UsageMetrics): ModelResponse {
  return createModelResponse({
    response_id: finalResp.response_id,
    model: finalResp.model,
    provider: finalResp.provider,
    message: finalResp.message,
    stop_reason: finalResp.stop_reason,
    usage: new UsageMetrics({
      input_tokens: priorUsage.input_tokens + finalResp.usage.input_tokens,
      output_tokens: priorUsage.output_tokens + finalResp.usage.output_tokens,
      reasoning_tokens: priorUsage.reasoning_tokens + finalResp.usage.reasoning_tokens,
      cache_read_tokens: priorUsage.cache_read_tokens + finalResp.usage.cache_read_tokens,
      cache_write_tokens: priorUsage.cache_write_tokens + finalResp.usage.cache_write_tokens,
      iterations: priorUsage.iterations + finalResp.usage.iterations,
    }),
  });
}
