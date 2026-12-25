/**
 * M1 Shared Foundation: 4D RunBudgetController, DualBucketRateLimiter, ServiceTier & LoopDetector (incl. A-B-A-B).
 */

import crypto from "node:crypto";

import { BudgetExceededError } from "./billing.js";
import { canonicalizeJcs } from "./crypto.js";
import { Rational } from "./rational.js";

export enum ServiceTier {
  STANDARD = "standard",
  BATCH = "batch",
  FLEX = "flex",
  PRIORITY = "priority",
}

export const SERVICE_TIER_MULTIPLIERS: Readonly<Record<ServiceTier, Rational>> = {
  [ServiceTier.STANDARD]: Rational.ONE,
  [ServiceTier.BATCH]: Rational.of(1, 2),
  [ServiceTier.FLEX]: Rational.of(1, 2),
  [ServiceTier.PRIORITY]: Rational.of(3, 2),
};

export interface RunBudgetLimits {
  readonly max_steps: number;
  readonly max_total_tokens: number;
  readonly max_cost_usd: Rational;
  readonly max_wall_seconds: number;
  readonly wrap_up_ratio: Rational;
}

export interface RunReservation {
  readonly reservation_id: string;
  readonly model_id: string;
  readonly reserved_usd: Rational;
  settled: boolean;
  locked_fail_closed: boolean;
}

export class RunBudgetController {
  public readonly limits: RunBudgetLimits;
  private readonly clock: () => number;
  private readonly startedAt: number;
  private stepsUsed = 0;
  private tokensUsed = 0;
  private settledUsd = Rational.ZERO;
  private heldUsd = Rational.ZERO;
  private lockedUsd = Rational.ZERO;
  private blocked = false;
  private blockReason = "";

  public constructor(
    limits: Partial<RunBudgetLimits> = {},
    options: { clock?: () => number } = {},
  ) {
    this.limits = {
      max_steps: limits.max_steps ?? 12,
      max_total_tokens: limits.max_total_tokens ?? 200_000,
      max_cost_usd: limits.max_cost_usd ?? Rational.of(2, 1),
      max_wall_seconds: limits.max_wall_seconds ?? 180.0,
      wrap_up_ratio: limits.wrap_up_ratio ?? Rational.of(9, 10),
    };
    this.clock = options.clock ?? (() => Date.now() / 1000);
    this.startedAt = this.clock();
  }

  public get steps(): number {
    return this.stepsUsed;
  }

  public get tokens(): number {
    return this.tokensUsed;
  }

  public get spentUsd(): Rational {
    return this.settledUsd;
  }

  public get lockedFailClosedUsd(): Rational {
    return this.lockedUsd;
  }

  public check4dLimits(): void {
    if (this.blocked) {
      throw new BudgetExceededError(`BUDGET_LOCKED_FAIL_CLOSED:${this.blockReason}`);
    }
    if (this.stepsUsed >= this.limits.max_steps) {
      throw new BudgetExceededError(`MAX_STEPS_EXCEEDED:${this.stepsUsed}/${this.limits.max_steps}`);
    }
    if (this.tokensUsed >= this.limits.max_total_tokens) {
      throw new BudgetExceededError(
        `MAX_TOKENS_EXCEEDED:${this.tokensUsed}/${this.limits.max_total_tokens}`,
      );
    }
    if (this.clock() - this.startedAt > this.limits.max_wall_seconds) {
      throw new BudgetExceededError(`MAX_WALL_SECONDS_EXCEEDED:${this.limits.max_wall_seconds}`);
    }
  }

  public isInWrapUpWindow(): boolean {
    const stepRatio = Rational.of(this.stepsUsed, Math.max(1, this.limits.max_steps));
    const onFinalStep = this.limits.max_steps >= 2 && this.stepsUsed >= this.limits.max_steps - 1;
    const costRatio = this.limits.max_cost_usd.gt(Rational.ZERO)
      ? this.settledUsd.add(this.lockedUsd).div(this.limits.max_cost_usd)
      : Rational.ZERO;
    return (
      onFinalStep ||
      stepRatio.gte(this.limits.wrap_up_ratio) ||
      costRatio.gte(this.limits.wrap_up_ratio)
    );
  }

  public reserve(params: {
    modelId: string;
    worstCaseUsd: Rational;
    tier?: ServiceTier;
  }): RunReservation {
    this.check4dLimits();
    const mult = SERVICE_TIER_MULTIPLIERS[params.tier ?? ServiceTier.STANDARD];
    const eff = params.worstCaseUsd.mul(mult);
    const projected = this.settledUsd.add(this.heldUsd).add(this.lockedUsd).add(eff);
    if (projected.gt(this.limits.max_cost_usd)) {
      throw new BudgetExceededError(
        `RUN_USD_CAP_EXCEEDED:projected=$${projected.toNumber().toFixed(4)} > cap=$${this.limits.max_cost_usd.toNumber().toFixed(4)}`,
      );
    }
    this.heldUsd = this.heldUsd.add(eff);
    return {
      reservation_id: `rres_${crypto.randomBytes(6).toString("hex")}`,
      model_id: params.modelId,
      reserved_usd: eff,
      settled: false,
      locked_fail_closed: false,
    };
  }

  public settle(
    res: RunReservation,
    params: { actualUsd: Rational; tokensUsed?: number },
  ): Rational {
    if (res.settled || res.locked_fail_closed) {
      return params.actualUsd;
    }
    this.heldUsd = this.heldUsd.gt(res.reserved_usd)
      ? this.heldUsd.sub(res.reserved_usd)
      : Rational.ZERO;
    this.settledUsd = this.settledUsd.add(params.actualUsd);
    this.stepsUsed += 1;
    this.tokensUsed += Math.max(0, params.tokensUsed ?? 0);
    res.settled = true;
    return params.actualUsd;
  }

  public blockFailClosed(res: RunReservation, reason = "upstream_timeout"): void {
    if (!res.settled && !res.locked_fail_closed) {
      this.heldUsd = this.heldUsd.gt(res.reserved_usd)
        ? this.heldUsd.sub(res.reserved_usd)
        : Rational.ZERO;
      this.lockedUsd = this.lockedUsd.add(res.reserved_usd);
      res.locked_fail_closed = true;
    }
    this.blocked = true;
    this.blockReason = reason;
  }
}

export class DualBucketRateLimiter {
  public readonly rpmLimit: number;
  public readonly tpmLimit: number;
  private readonly clock: () => number;
  private reqTimes: number[] = [];
  private tokEvents: Array<[number, number]> = [];

  public constructor(options: {
    rpmLimit?: number;
    tpmLimit?: number;
    clock?: () => number;
  } = {}) {
    this.rpmLimit = Math.max(1, options.rpmLimit ?? 60);
    this.tpmLimit = Math.max(100, options.tpmLimit ?? 120_000);
    this.clock = options.clock ?? (() => Date.now() / 1000);
  }

  private prune(now: number): void {
    const cutoff = now - 60.0;
    this.reqTimes = this.reqTimes.filter((t) => t > cutoff);
    this.tokEvents = this.tokEvents.filter(([t]) => t > cutoff);
  }

  public reserve(estimatedTokens: number): boolean {
    const now = this.clock();
    this.prune(now);
    const curTokens = this.tokEvents.reduce((acc, [, n]) => acc + n, 0);
    if (this.reqTimes.length + 1 > this.rpmLimit || curTokens + estimatedTokens > this.tpmLimit) {
      return false;
    }
    this.reqTimes.push(now);
    this.tokEvents.push([now, Math.max(0, estimatedTokens)]);
    return true;
  }

  public reconcile(estimatedTokens: number, actualTokens: number): void {
    const diff = actualTokens - estimatedTokens;
    if (diff !== 0 && this.tokEvents.length > 0) {
      const last = this.tokEvents[this.tokEvents.length - 1]!;
      last[1] = Math.max(0, last[1] + diff);
    }
  }
}

export class LoopDetectedError extends Error {
  public readonly reason: string;
  public readonly signature: string;

  public constructor(reason: string, signature: string) {
    super(`Loop detected (${reason}): ${signature}`);
    this.name = "LoopDetectedError";
    this.reason = reason;
    this.signature = signature;
  }
}

export interface LoopCheckOutcome {
  readonly loop_detected: boolean;
  readonly soft_warning: string | null;
  readonly reason: string | null;
  readonly signature: string;
}

export class LoopDetector {
  public readonly softRepeat: number;
  public readonly hardRepeat: number;
  public readonly maxErrorStreak: number;
  private readonly history: string[] = [];
  private errorStreak = 0;

  public constructor(options: {
    softRepeat?: number;
    hardRepeat?: number;
    maxErrorStreak?: number;
  } = {}) {
    this.softRepeat = Math.max(2, options.softRepeat ?? 3);
    this.hardRepeat = Math.max(this.softRepeat + 1, options.hardRepeat ?? 5);
    this.maxErrorStreak = Math.max(2, options.maxErrorStreak ?? 6);
  }

  public static signature(toolName: string, args: unknown): string {
    const raw = canonicalizeJcs({ tool: toolName, args });
    return crypto.createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 16);
  }

  public record(
    toolName: string,
    args: unknown,
    options: { failed?: boolean } = {},
  ): LoopCheckOutcome {
    const sig = LoopDetector.signature(toolName, args);
    this.history.push(sig);
    if (this.history.length > 32) {
      this.history.shift();
    }
    this.errorStreak = options.failed ? this.errorStreak + 1 : 0;

    if (this.errorStreak >= this.maxErrorStreak) {
      return {
        loop_detected: true,
        soft_warning: null,
        reason: `consecutive_error_streak:${this.errorStreak}`,
        signature: sig,
      };
    }

    // 1. Consecutive identical repeats
    let streak = 0;
    for (let i = this.history.length - 1; i >= 0; i -= 1) {
      if (this.history[i] === sig) streak += 1;
      else break;
    }
    if (streak >= this.hardRepeat) {
      return {
        loop_detected: true,
        soft_warning: null,
        reason: `identical_repeat:${streak}`,
        signature: sig,
      };
    }

    // 2. Alternating A-B-A-B-A-B cycle (6 calls = hard loop, 4+ calls = soft warning)
    const n = this.history.length;
    if (
      n >= 6 &&
      this.history[n - 1] !== this.history[n - 2] &&
      this.history[n - 1] === this.history[n - 3] &&
      this.history[n - 3] === this.history[n - 5] &&
      this.history[n - 2] === this.history[n - 4] &&
      this.history[n - 4] === this.history[n - 6]
    ) {
      return {
        loop_detected: true,
        soft_warning: null,
        reason: "alternating_abab_cycle:6",
        signature: sig,
      };
    }
    if (
      n >= 4 &&
      this.history[n - 1] !== this.history[n - 2] &&
      this.history[n - 1] === this.history[n - 3] &&
      this.history[n - 2] === this.history[n - 4]
    ) {
      return {
        loop_detected: false,
        soft_warning: `[LOOP_WARNING] Alternating repetitive calls detected involving \`${toolName}\`. Change strategy or verify assumptions before retrying.`,
        reason: "alternating_abab_warning",
        signature: sig,
      };
    }

    if (streak >= this.softRepeat) {
      return {
        loop_detected: false,
        soft_warning: `[LOOP_WARNING] Repeated identical calls to \`${toolName}\` (${streak}x). Adjust strategy before retrying.`,
        reason: `soft_repeat:${streak}`,
        signature: sig,
      };
    }

    return { loop_detected: false, soft_warning: null, reason: null, signature: sig };
  }
}
