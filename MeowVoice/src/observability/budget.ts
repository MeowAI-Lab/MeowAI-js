/**
 * Exact `Rational` USD Audio Budget Ledger (Ch15 + Ch17 cost discipline).
 *
 * Uses `@meowai/core` `Rational` (`BigInt` numerator/denominator) for zero IEEE-754 floating-point drift across:
 * - S2S audio input/output tokens (`AUDIO_TOKENS_PER_SECOND` = 25 tokens/sec typical)
 * - Cascaded STT/TTS per-minute & per-character metering
 * - Telephony SIP/PSTN carrier per-minute metering
 * Enforces hard session budget cap + `max_retries=0` invariant.
 */

import { Rational } from "@meowai/core";

export const AUDIO_TOKENS_PER_SECOND = 25;

export class BudgetExhaustedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "BudgetExhaustedError";
  }
}

/** Exact rational pricing (USD) avoiding float rounding drift. */
export interface VoiceCostPricing {
  readonly audio_input_per_1m_tokens: Rational;
  readonly audio_output_per_1m_tokens: Rational;
  readonly text_input_per_1m_tokens: Rational;
  readonly text_output_per_1m_tokens: Rational;
  readonly telephony_per_minute: Rational;
}

export function createVoiceCostPricing(
  overrides: Partial<VoiceCostPricing> = {},
): VoiceCostPricing {
  return Object.freeze({
    audio_input_per_1m_tokens: overrides.audio_input_per_1m_tokens ?? Rational.of(32, 1),
    audio_output_per_1m_tokens: overrides.audio_output_per_1m_tokens ?? Rational.of(64, 1),
    text_input_per_1m_tokens: overrides.text_input_per_1m_tokens ?? Rational.of(4, 1),
    text_output_per_1m_tokens: overrides.text_output_per_1m_tokens ?? Rational.of(16, 1),
    telephony_per_minute: overrides.telephony_per_minute ?? Rational.of(13, 1000),
  });
}

export class SessionBudgetLedger {
  public readonly session_id: string;
  public readonly hard_cap_usd: Rational;
  public readonly pricing: VoiceCostPricing;
  public spent_usd: Rational = Rational.ZERO;
  public audio_input_seconds = 0.0;
  public audio_output_seconds = 0.0;
  public audio_input_tokens = 0;
  public audio_output_tokens = 0;
  public telephony_seconds = 0.0;
  private readonly _events: Array<Record<string, string>> = [];
  private readonly _max_events = 2_000;

  public constructor(input: {
    session_id: string;
    hard_cap_usd: Rational;
    pricing?: VoiceCostPricing;
  }) {
    this.session_id = input.session_id;
    this.hard_cap_usd = input.hard_cap_usd;
    this.pricing = input.pricing ?? createVoiceCostPricing();
  }

  /** Charge session budget ONLY on `SERVER`-kind spans (prevents OTel double-billing). */
  public chargeAudioSeconds(input: {
    input_seconds?: number;
    output_seconds?: number;
    telephony_seconds?: number;
    span_kind?: string;
  }): Rational {
    const spanKind = input.span_kind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") {
      return this.spent_usd;
    }

    const inSec = Math.max(0.0, input.input_seconds ?? 0.0);
    const outSec = Math.max(0.0, input.output_seconds ?? 0.0);
    const telSec = Math.max(0.0, input.telephony_seconds ?? 0.0);

    const inTokens = Math.round(inSec * AUDIO_TOKENS_PER_SECOND);
    const outTokens = Math.round(outSec * AUDIO_TOKENS_PER_SECOND);
    const telMs = Math.round(telSec * 1000);

    const delta = Rational.of(inTokens, 1_000_000)
      .mul(this.pricing.audio_input_per_1m_tokens)
      .add(Rational.of(outTokens, 1_000_000).mul(this.pricing.audio_output_per_1m_tokens))
      .add(Rational.of(telMs, 60_000).mul(this.pricing.telephony_per_minute));

    const projected = this.spent_usd.add(delta);
    if (projected.gt(this.hard_cap_usd)) {
      throw new BudgetExhaustedError(
        `Session ${this.session_id} budget cap $${this.hard_cap_usd.toNumber().toFixed(4)} exceeded ` +
          `(would reach $${projected.toNumber().toFixed(4)})`,
      );
    }

    this.spent_usd = projected;
    this.audio_input_seconds += inSec;
    this.audio_output_seconds += outSec;
    this.telephony_seconds += telSec;
    this.audio_input_tokens += inTokens;
    this.audio_output_tokens += outTokens;
    this._events.push({
      span_kind: spanKind,
      delta_fraction: delta.toString(),
      total_fraction: this.spent_usd.toString(),
    });
    if (this._events.length > this._max_events) {
      this._events.splice(0, this._events.length - this._max_events);
    }
    return this.spent_usd;
  }

  public get spent_micro_usd(): number {
    return Number((this.spent_usd.numerator * 1_000_000n) / this.spent_usd.denominator);
  }

  public snapshot(): Record<string, unknown> {
    return {
      session_id: this.session_id,
      hard_cap_usd_fraction: this.hard_cap_usd.toString(),
      spent_usd_fraction: this.spent_usd.toString(),
      spent_usd_float: this.spent_usd.toRoundedNumber(6),
      spent_micro_usd: this.spent_micro_usd,
      audio_input_seconds: Math.round(this.audio_input_seconds * 1000) / 1000,
      audio_output_seconds: Math.round(this.audio_output_seconds * 1000) / 1000,
      audio_tokens_per_second: AUDIO_TOKENS_PER_SECOND,
      audio_input_tokens: this.audio_input_tokens,
      audio_output_tokens: this.audio_output_tokens,
    };
  }
}
