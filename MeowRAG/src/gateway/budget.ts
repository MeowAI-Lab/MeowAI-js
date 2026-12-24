/**
 * Per-Run Exact `Rational` Fail-Closed Hard Budget Controller (Ch 17 / Ch 22).
 *
 * Five mandatory production invariants:
 * 1. Exact `Rational` (`BigInt`) arithmetic — zero floating-point drift.
 * 2. Async mutex-protected Worst-Case Pre-Reservation BEFORE every model call.
 * 3. Underlying SDK clients MUST use `max_retries=0`.
 * 4. `usage.output_tokens` ALREADY includes `reasoning_tokens` — NEVER add twice.
 * 5. Fail-Closed on timeout, exception, or `status !== "completed"`: `block()` locks run
 *    permanently WITHOUT refunding worst-case reservation.
 */

import crypto from "node:crypto";

import { Rational } from "@meowai/core";

import { BudgetBlockedError, BudgetExceededError } from "../domain/errors.js";
import type { LLMRequest, LLMResponse, TokenUsage } from "../domain/models.js";
import type { ModelProvider } from "../domain/protocols.js";

const ONE_MILLION = Rational.of(1_000_000n);

export class RAGModelPricing {
  public readonly inputPerMillion: Rational;
  public readonly outputPerMillion: Rational;
  public readonly cacheReadPerMillion: Rational;
  public readonly cacheCreationPerMillion: Rational;

  public constructor(params: {
    inputPerMillion: Rational;
    outputPerMillion: Rational;
    cacheReadPerMillion?: Rational;
    cacheCreationPerMillion?: Rational;
  }) {
    this.inputPerMillion = params.inputPerMillion;
    this.outputPerMillion = params.outputPerMillion;
    this.cacheReadPerMillion = params.cacheReadPerMillion ?? Rational.ZERO;
    this.cacheCreationPerMillion = params.cacheCreationPerMillion ?? Rational.ZERO;
  }

  public worstCaseCost(estimatedInputTokens: number, maxOutputTokens: number): Rational {
    if (estimatedInputTokens < 0 || maxOutputTokens < 0) {
      throw new Error("Token counts must be non-negative.");
    }
    return Rational.of(estimatedInputTokens)
      .mul(this.inputPerMillion)
      .div(ONE_MILLION)
      .add(Rational.of(maxOutputTokens).mul(this.outputPerMillion).div(ONE_MILLION));
  }

  public actualCost(usage: TokenUsage): Rational {
    return Rational.of(usage.input_tokens)
      .mul(this.inputPerMillion)
      .div(ONE_MILLION)
      .add(
        Rational.of(usage.cache_read_input_tokens)
          .mul(this.cacheReadPerMillion)
          .div(ONE_MILLION),
      )
      .add(
        Rational.of(usage.cache_creation_input_tokens)
          .mul(this.cacheCreationPerMillion)
          .div(ONE_MILLION),
      )
      .add(
        Rational.of(usage.billableOutputTokens).mul(this.outputPerMillion).div(ONE_MILLION),
      );
  }
}

export const DEFAULT_MOCK_PRICING = new RAGModelPricing({
  inputPerMillion: Rational.fromString("3.00"),
  outputPerMillion: Rational.fromString("15.00"),
  cacheReadPerMillion: Rational.fromString("0.30"),
  cacheCreationPerMillion: Rational.fromString("3.75"),
});

export interface BudgetReservation {
  readonly reservation_id: string;
  readonly amount: Rational;
  readonly model_id: string;
}

function estimateCjkAwareTokens(text: string): number {
  if (!text) return 0;
  let cjk = 0;
  for (const ch of text) {
    if (ch >= "\u4e00" && ch <= "\u9fff") cjk += 1;
  }
  const other = text.length - cjk;
  return Math.max(1, Math.trunc(cjk * 1.5 + other * 0.35));
}

export function estimateRequestInputTokens(request: LLMRequest): number {
  let total = 64;
  for (const m of request.messages) {
    total += estimateCjkAwareTokens(m.content) + 4;
    for (const tc of m.tool_calls) {
      total +=
        estimateCjkAwareTokens(tc.name) + estimateCjkAwareTokens(JSON.stringify(tc.arguments));
    }
    for (const tb of m.thinking_blocks) {
      total += estimateCjkAwareTokens(JSON.stringify(tb));
    }
  }
  for (const t of request.tools) {
    total +=
      estimateCjkAwareTokens(t.description) +
      estimateCjkAwareTokens(JSON.stringify(t.input_schema));
  }
  return Math.max(16, total);
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => T | Promise<T>): Promise<T> {
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.chain;
    this.chain = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

export class RunBudgetController {
  private readonly _limit: Rational;
  private readonly _softWarnRatio: Rational;
  private readonly _pricingByModel: Record<string, RAGModelPricing>;
  private readonly _defaultPricing: RAGModelPricing;

  private readonly _mutex = new AsyncMutex();
  private _spent: Rational = Rational.ZERO;
  private _reserved: Rational = Rational.ZERO;
  private readonly _activeReservations = new Map<string, BudgetReservation>();
  private _blocked = false;
  private _blockReason: string | null = null;

  public constructor(options: {
    limitUsd?: Rational | string;
    softWarnRatio?: Rational | string;
    pricingByModel?: Record<string, RAGModelPricing>;
    defaultPricing?: RAGModelPricing;
  } = {}) {
    const rawLimit = options.limitUsd ?? Rational.fromString("0.25");
    this._limit = typeof rawLimit === "string" ? Rational.fromString(rawLimit) : rawLimit;
    if (this._limit.lte(Rational.ZERO)) {
      throw new Error("Budget limitUsd must be positive.");
    }
    const rawWarn = options.softWarnRatio ?? Rational.fromString("0.80");
    this._softWarnRatio = typeof rawWarn === "string" ? Rational.fromString(rawWarn) : rawWarn;
    this._pricingByModel = { ...(options.pricingByModel ?? {}) };
    this._defaultPricing = options.defaultPricing ?? DEFAULT_MOCK_PRICING;
  }

  public get limit(): Rational {
    return this._limit;
  }

  public get spent(): Rational {
    return this._spent;
  }

  public get reserved(): Rational {
    return this._reserved;
  }

  public get committed(): Rational {
    return this._spent.add(this._reserved);
  }

  public get remaining(): Rational {
    const diff = this._limit.sub(this.committed);
    return diff.gt(Rational.ZERO) ? diff : Rational.ZERO;
  }

  public get utilizationRatio(): Rational {
    return this.committed.div(this._limit);
  }

  public get isSoftWarning(): boolean {
    return this.utilizationRatio.gte(this._softWarnRatio);
  }

  public get isBlocked(): boolean {
    return this._blocked;
  }

  public get blockReason(): string | null {
    return this._blockReason;
  }

  public pricingFor(modelId: string): RAGModelPricing {
    return this._pricingByModel[modelId] ?? this._defaultPricing;
  }

  public async reserve(params: {
    modelId: string;
    estimatedInputTokens: number;
    maxOutputTokens: number;
  }): Promise<BudgetReservation> {
    const pricing = this.pricingFor(params.modelId);
    const worstCase = pricing.worstCaseCost(params.estimatedInputTokens, params.maxOutputTokens);

    return this._mutex.runExclusive(() => {
      if (this._blocked) {
        throw new BudgetBlockedError(
          `Run budget is permanently blocked (${this._blockReason ?? "unknown"}).`,
        );
      }
      if (this.committed.add(worstCase).gt(this._limit)) {
        throw new BudgetExceededError(
          `Worst-case call cost ${worstCase} exceeds remaining budget ${this.remaining} ` +
            `(limit=${this._limit}, committed=${this.committed}).`,
        );
      }
      const res: BudgetReservation = {
        reservation_id: `res_${crypto.randomBytes(5).toString("hex")}`,
        amount: worstCase,
        model_id: params.modelId,
      };
      this._reserved = this._reserved.add(worstCase);
      this._activeReservations.set(res.reservation_id, res);
      return res;
    });
  }

  public async settle(reservation: BudgetReservation, usage: TokenUsage): Promise<Rational> {
    const pricing = this.pricingFor(reservation.model_id);
    const actual = pricing.actualCost(usage);

    return this._mutex.runExclusive(() => {
      if (!this._activeReservations.has(reservation.reservation_id)) {
        throw new Error(`Unknown or already settled reservation: ${reservation.reservation_id}`);
      }
      this._activeReservations.delete(reservation.reservation_id);
      this._reserved = this._reserved.sub(reservation.amount);
      this._spent = this._spent.add(actual);
      return actual;
    });
  }

  public async block(
    reason: string,
    options: { activeReservation?: BudgetReservation | null } = {},
  ): Promise<void> {
    await this._mutex.runExclusive(() => {
      this._blocked = true;
      this._blockReason = reason;
      const res = options.activeReservation;
      if (res && this._activeReservations.has(res.reservation_id)) {
        this._activeReservations.delete(res.reservation_id);
        this._reserved = this._reserved.sub(res.amount);
        this._spent = this._spent.add(res.amount);
      }
    });
  }

  public async executeGuarded(
    provider: ModelProvider,
    request: LLMRequest,
  ): Promise<LLMResponse> {
    const estimatedIn = estimateRequestInputTokens(request);
    const reservation = await this.reserve({
      modelId: request.model_id,
      estimatedInputTokens: estimatedIn,
      maxOutputTokens: request.max_output_tokens,
    });
    let response: LLMResponse;
    try {
      response = await provider.generate(request);
    } catch (err) {
      const name = err instanceof Error ? err.constructor.name : typeof err;
      await this.block(`upstream_exception:${name}`, { activeReservation: reservation });
      throw err;
    }

    if (response.status !== "completed") {
      await this.block(`incomplete_status:${response.status}`, { activeReservation: reservation });
      throw new BudgetBlockedError(
        `Model call finished with non-completed status '${response.status}'; ` +
          "budget permanently locked without refund.",
      );
    }

    await this.settle(reservation, response.usage);
    return response;
  }
}
