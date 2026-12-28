/**
 * Core Realtime Engine Contracts, Stability-Window ReconnectPolicy & ResponseCreateSequencer.
 */

import type { AudioChunk, AudioFormat } from "../models.js";

export class RealtimeEngineError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

export class ReconnectExhaustedError extends RealtimeEngineError {}

export class ReconnectPolicy {
  public readonly max_attempts: number;
  public readonly max_reconnects: number;
  public readonly base_delay_s: number;
  public readonly max_delay_s: number;
  public readonly stable_reset_ms: number;
  public readonly jitter: boolean;

  private consecutiveAttempts = 0;
  private totalSessionReconnects = 0;
  private connectedSinceMs: number | null = null;

  public constructor(
    options: {
      maxAttempts?: number;
      maxReconnects?: number;
      baseDelayS?: number;
      maxDelayS?: number;
      stableResetMs?: number;
      jitter?: boolean;
    } = {},
  ) {
    this.max_attempts = options.maxAttempts ?? 3;
    this.max_reconnects = options.maxReconnects ?? 50;
    this.base_delay_s = options.baseDelayS ?? 0.5;
    this.max_delay_s = options.maxDelayS ?? 30.0;
    this.stable_reset_ms = options.stableResetMs ?? 30_000;
    this.jitter = options.jitter ?? true;
  }

  public markConnected(nowMs: number): void {
    this.connectedSinceMs = nowMs;
  }

  public maybeResetAfterStableWindow(nowMs: number): boolean {
    if (this.connectedSinceMs === null) return false;
    if (nowMs - this.connectedSinceMs >= this.stable_reset_ms) {
      this.consecutiveAttempts = 0;
      return true;
    }
    return false;
  }

  public nextBackoffSeconds(nowMs: number): number {
    this.maybeResetAfterStableWindow(nowMs);
    this.connectedSinceMs = null;

    if (this.totalSessionReconnects >= this.max_reconnects) {
      throw new ReconnectExhaustedError(
        `Session-wide max_reconnects (${this.max_reconnects}) exhausted`,
      );
    }
    if (this.consecutiveAttempts >= this.max_attempts) {
      throw new ReconnectExhaustedError(
        `Consecutive reconnect max_attempts (${this.max_attempts}) exhausted`,
      );
    }

    const attemptIdx = this.consecutiveAttempts;
    this.consecutiveAttempts += 1;
    this.totalSessionReconnects += 1;

    let delay = Math.min(this.max_delay_s, this.base_delay_s * 2 ** attemptIdx);
    if (this.jitter) {
      delay *= 0.75 + Math.random() * 0.25;
    }
    return Number(delay.toFixed(4));
  }

  public handleGoAway(resumptionHandle: string | null | undefined): "resume" | "local_rebuild" {
    if (resumptionHandle && resumptionHandle.trim()) {
      return "resume";
    }
    return "local_rebuild";
  }

  public get total_session_reconnects(): number {
    return this.totalSessionReconnects;
  }

  public get consecutive_attempts(): number {
    return this.consecutiveAttempts;
  }
}

export class SeenEventDeduplicator {
  private readonly queue: string[] = [];
  private readonly seen = new Set<string>();
  private readonly maxlen: number;

  public constructor(maxlen = 2048) {
    this.maxlen = maxlen;
  }

  public markAndIsNew(eventId: string): boolean {
    if (!eventId) return true;
    if (this.seen.has(eventId)) return false;
    this.seen.add(eventId);
    this.queue.push(eventId);
    while (this.queue.length > this.maxlen) {
      const oldest = this.queue.shift()!;
      this.seen.delete(oldest);
    }
    return true;
  }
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

export class ResponseCreateSequencer {
  private readonly mutex = new AsyncMutex();
  private activeId: string | null = null;
  private readonly pendingReasons: string[] = [];
  private dispatchedCount = 0;

  public async requestResponse(reason: string): Promise<readonly [boolean, string]> {
    return await this.mutex.runExclusive(() => {
      if (this.activeId !== null) {
        this.pendingReasons.push(reason);
        return [false, `queued:${this.pendingReasons.length}`] as const;
      }
      this.dispatchedCount += 1;
      const respId = `resp_${String(this.dispatchedCount).padStart(4, "0")}`;
      this.activeId = respId;
      return [true, respId] as const;
    });
  }

  public async completeOrCancelActive(): Promise<readonly [string | null, string | null]> {
    return await this.mutex.runExclusive(() => {
      this.activeId = null;
      if (this.pendingReasons.length === 0) {
        return [null, null] as const;
      }
      const nextReason = this.pendingReasons.shift()!;
      this.dispatchedCount += 1;
      const respId = `resp_${String(this.dispatchedCount).padStart(4, "0")}`;
      this.activeId = respId;
      return [respId, nextReason] as const;
    });
  }

  public get active_response_id(): string | null {
    return this.activeId;
  }
}

export function validateRealtimeToolChoice(toolChoice: string): void {
  if (toolChoice.trim().toLowerCase() === "required") {
    throw new RealtimeEngineError(
      "CONFIG GUARDRAIL: Session-scoped tool_choice='required' is forbidden in realtime voice " +
        "(causes infinite tool-calling loops after every tool return).",
    );
  }
}

export type EffortLevel = "low" | "medium" | "high";

export interface EngineTurnOutput {
  readonly item_id: string;
  readonly content_index: number;
  readonly text: string;
  readonly audio_chunks: AudioChunk[];
  readonly audit_user_transcript: string;
  readonly audit_assistant_transcript: string;
  readonly tool_calls: Array<Record<string, unknown>>;
  readonly effort_level: EffortLevel;
  readonly engine_kind: string;
  readonly llm_ttft_ms: number;
  readonly tts_ttfa_ms: number;
  readonly stt_ms?: number;
  readonly fast_mode?: boolean;
  readonly thinking_directive?: Record<string, unknown> | null;
  readonly input_tokens?: number;
  readonly output_tokens?: number;
  readonly reasoning_tokens?: number;
}

export interface RealtimeVoiceEngine {
  processTurn(options: {
    sessionId: string;
    userText: string;
    userAudio: Uint8Array;
    audioFormat: AudioFormat;
    effortLevel?: EffortLevel;
    revision?: number;
  }): Promise<EngineTurnOutput>;

  cancelAndTruncate(options: {
    itemId: string;
    contentIndex: number;
    audioEndMs: number;
  }): Promise<Record<string, unknown>>;
}
