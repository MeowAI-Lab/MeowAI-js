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
  readonly stt_per_minute: Rational;
  readonly tts_per_1m_chars: Rational;
  readonly telephony_per_minute: Rational;
  readonly sfu_per_minute: Rational;
}

export function createVoiceCostPricing(
  overrides: Partial<VoiceCostPricing> = {},
): VoiceCostPricing {
  return Object.freeze({
    audio_input_per_1m_tokens: overrides.audio_input_per_1m_tokens ?? Rational.of(32, 1),
    audio_output_per_1m_tokens: overrides.audio_output_per_1m_tokens ?? Rational.of(64, 1),
    text_input_per_1m_tokens: overrides.text_input_per_1m_tokens ?? Rational.of(4, 1),
    text_output_per_1m_tokens: overrides.text_output_per_1m_tokens ?? Rational.of(16, 1),
    stt_per_minute: overrides.stt_per_minute ?? Rational.of(6, 1000),
    tts_per_1m_chars: overrides.tts_per_1m_chars ?? Rational.of(15, 1),
    telephony_per_minute: overrides.telephony_per_minute ?? Rational.of(13, 1000),
    sfu_per_minute: overrides.sfu_per_minute ?? Rational.of(4, 1000),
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
  public stt_seconds = 0.0;
  public tts_chars = 0;
  public llm_input_tokens = 0;
  public llm_output_tokens = 0;
  public reasoning_tokens = 0;
  public telephony_seconds = 0.0;
  public sfu_seconds = 0.0;
  public backend_reasoning_input_tokens = 0;
  public backend_reasoning_output_tokens = 0;
  public backend_reasoning_tokens = 0;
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
      billing_mode: "s2s_audio",
      delta_fraction: delta.toString(),
      total_fraction: this.spent_usd.toString(),
    });
    if (this._events.length > this._max_events) {
      this._events.splice(0, this._events.length - this._max_events);
    }
    return this.spent_usd;
  }

  /**
   * Charge Streaming Cascade turn (STT min + LLM tokens + TTS chars + SIP) on SERVER spans.
   * Enforces Ch17 §17.3 anti-double-billing invariant: `reasoning_tokens <= llm_output_tokens`.
   */
  public chargeCascadeTurn(input: {
    stt_seconds?: number;
    llm_input_tokens?: number;
    llm_output_tokens?: number;
    reasoning_tokens?: number;
    tts_chars?: number;
    telephony_seconds?: number;
    span_kind?: string;
  }): Rational {
    const spanKind = input.span_kind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") {
      return this.spent_usd;
    }

    const inTok = Math.max(0, Math.trunc(input.llm_input_tokens ?? 0));
    const outTok = Math.max(0, Math.trunc(input.llm_output_tokens ?? 0));
    const reasTok = Math.max(0, Math.trunc(input.reasoning_tokens ?? 0));
    if (reasTok > outTok) {
      throw new Error(
        `BILLING REDLINE: reasoning_tokens (${reasTok}) must be <= llm_output_tokens (${outTok}); ` +
          "do not double-bill reasoning tokens on top of output_tokens",
      );
    }
    const sttSec = Math.max(0.0, input.stt_seconds ?? 0.0);
    const chars = Math.max(0, Math.trunc(input.tts_chars ?? 0));
    const telSec = Math.max(0.0, input.telephony_seconds ?? 0.0);

    const delta = Rational.of(Math.round(sttSec * 1000), 60_000)
      .mul(this.pricing.stt_per_minute)
      .add(Rational.of(inTok, 1_000_000).mul(this.pricing.text_input_per_1m_tokens))
      .add(Rational.of(outTok, 1_000_000).mul(this.pricing.text_output_per_1m_tokens))
      .add(Rational.of(chars, 1_000_000).mul(this.pricing.tts_per_1m_chars))
      .add(Rational.of(Math.round(telSec * 1000), 60_000).mul(this.pricing.telephony_per_minute));

    const projected = this.spent_usd.add(delta);
    if (projected.gt(this.hard_cap_usd)) {
      throw new BudgetExhaustedError(
        `Session ${this.session_id} budget cap $${this.hard_cap_usd.toNumber().toFixed(4)} exceeded ` +
          `(would reach $${projected.toNumber().toFixed(4)})`,
      );
    }

    this.spent_usd = projected;
    this.stt_seconds += sttSec;
    this.tts_chars += chars;
    this.llm_input_tokens += inTok;
    this.llm_output_tokens += outTok;
    this.reasoning_tokens += reasTok;
    this.telephony_seconds += telSec;
    this._events.push({
      span_kind: spanKind,
      billing_mode: "streaming_cascade",
      delta_fraction: delta.toString(),
      total_fraction: this.spent_usd.toString(),
    });
    if (this._events.length > this._max_events) {
      this._events.splice(0, this._events.length - this._max_events);
    }
    return this.spent_usd;
  }

  public chargeSfuBandwidth(input: { seconds: number; span_kind?: string }): Rational {
    const spanKind = input.span_kind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") return this.spent_usd;
    const sec = Math.max(0.0, input.seconds);
    if (sec === 0.0) return this.spent_usd;
    const delta = Rational.of(Math.round(sec * 1000), 60_000).mul(this.pricing.sfu_per_minute);
    const projected = this.spent_usd.add(delta);
    if (projected.gt(this.hard_cap_usd)) {
      throw new BudgetExhaustedError(
        `Session ${this.session_id} budget cap $${this.hard_cap_usd.toNumber().toFixed(4)} exceeded ` +
          `(would reach $${projected.toNumber().toFixed(4)})`,
      );
    }
    this.spent_usd = projected;
    this.sfu_seconds += sec;
    this._events.push({
      span_kind: spanKind,
      billing_mode: "webrtc_sfu",
      delta_fraction: delta.toString(),
      total_fraction: this.spent_usd.toString(),
    });
    if (this._events.length > this._max_events) {
      this._events.splice(0, this._events.length - this._max_events);
    }
    return this.spent_usd;
  }

  public chargeBackendReasoning(input: {
    input_tokens?: number;
    output_tokens?: number;
    reasoning_tokens?: number;
    span_kind?: string;
  }): Rational {
    const spanKind = input.span_kind ?? "SERVER";
    if (spanKind.toUpperCase() !== "SERVER") return this.spent_usd;
    const inTok = Math.max(0, Math.trunc(input.input_tokens ?? 0));
    const outTok = Math.max(0, Math.trunc(input.output_tokens ?? 0));
    const reasTok = Math.max(0, Math.trunc(input.reasoning_tokens ?? 0));
    if (reasTok > outTok) {
      throw new Error(
        `BILLING REDLINE: reasoning_tokens (${reasTok}) must be <= output_tokens (${outTok})`,
      );
    }
    const delta = Rational.of(inTok, 1_000_000)
      .mul(this.pricing.text_input_per_1m_tokens)
      .add(Rational.of(outTok, 1_000_000).mul(this.pricing.text_output_per_1m_tokens));
    const projected = this.spent_usd.add(delta);
    if (projected.gt(this.hard_cap_usd)) {
      throw new BudgetExhaustedError(
        `Session ${this.session_id} budget cap $${this.hard_cap_usd.toNumber().toFixed(4)} exceeded ` +
          `(would reach $${projected.toNumber().toFixed(4)})`,
      );
    }
    this.spent_usd = projected;
    this.backend_reasoning_input_tokens += inTok;
    this.backend_reasoning_output_tokens += outTok;
    this.backend_reasoning_tokens += reasTok;
    this._events.push({
      span_kind: spanKind,
      billing_mode: "dual_brain_backend",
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

  public get total_billed_minutes(): number {
    const totalSec = Math.max(
      this.audio_input_seconds + this.audio_output_seconds,
      this.sfu_seconds,
      this.telephony_seconds,
      this.stt_seconds,
    );
    return Math.round((totalSec / 60.0) * 1_000_000) / 1_000_000;
  }

  public get cost_per_minute_usd(): number {
    const mins = this.total_billed_minutes;
    if (mins <= 0.0) return 0.0;
    return Math.round((this.spent_usd.toNumber() / mins) * 1_000_000) / 1_000_000;
  }

  public snapshot(): Record<string, unknown> {
    return {
      session_id: this.session_id,
      hard_cap_usd_fraction: this.hard_cap_usd.toString(),
      spent_usd_fraction: this.spent_usd.toString(),
      spent_usd_float: this.spent_usd.toRoundedNumber(6),
      spent_micro_usd: this.spent_micro_usd,
      cost_per_minute_usd: this.cost_per_minute_usd,
      total_billed_minutes: this.total_billed_minutes,
      audio_input_seconds: Math.round(this.audio_input_seconds * 1000) / 1000,
      audio_output_seconds: Math.round(this.audio_output_seconds * 1000) / 1000,
      audio_tokens_per_second: AUDIO_TOKENS_PER_SECOND,
      audio_input_tokens: this.audio_input_tokens,
      audio_output_tokens: this.audio_output_tokens,
      stt_seconds: Math.round(this.stt_seconds * 1000) / 1000,
      sfu_seconds: Math.round(this.sfu_seconds * 1000) / 1000,
      tts_chars: this.tts_chars,
      llm_input_tokens: this.llm_input_tokens,
      llm_output_tokens: this.llm_output_tokens,
      reasoning_tokens: this.reasoning_tokens,
      backend_reasoning_input_tokens: this.backend_reasoning_input_tokens,
      backend_reasoning_output_tokens: this.backend_reasoning_output_tokens,
    };
  }
}
