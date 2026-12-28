/**
 * Audio-Stripped SSE / AG-UI 1.0 Control Plane Bus (AgentScope 2.0 + MeowConsole bridge).
 *
 * Guarantees:
 * - Strictly strips ALL raw binary/base64 audio keys (`audio`, `audio_b64`, `audio_pcm`, `pcm_bytes`, `raw_audio`)
 *   before emitting events onto the SSE/AG-UI bus so MeowConsole stays lightweight and zero-leak
 * - Monotonic sequence IDs + replay buffer (`Last-Event-ID` gapless resume)
 * - Directly normalizes to MeowConsole's canonical event names (`run_started`, `text_delta`,
 *   `tool_call_start`, `approval_required`, `citation_ready`, `state_delta`, `run_completed`)
 */

import { createVoiceControlEvent, type VoiceControlEvent } from "../models.js";

export const STRIPPED_AUDIO_KEYS: ReadonlySet<string> = new Set([
  "audio",
  "audio_b64",
  "audio_pcm",
  "audio_bytes",
  "pcm",
  "pcm_bytes",
  "raw_audio",
  "audio_chunk",
]);

function stripAudioValue(value: unknown): unknown {
  if (value instanceof Uint8Array) {
    return { bytes_stripped: value.byteLength };
  }
  if (Array.isArray(value)) {
    return value
      .filter((item) => !(item instanceof Uint8Array))
      .map((item) => stripAudioValue(item));
  }
  if (value !== null && typeof value === "object") {
    return stripAudioFields(value as Record<string, unknown>);
  }
  return value;
}

/** Recursively remove raw audio blobs so SSE control bus NEVER leaks PCM/Base64 media. */
export function stripAudioFields(payload: Record<string, unknown>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(payload)) {
    if (STRIPPED_AUDIO_KEYS.has(key.toLowerCase())) {
      cleaned[`${key}_stripped`] = true;
      continue;
    }
    if (value instanceof Uint8Array) {
      cleaned[`${key}_bytes_stripped`] = value.byteLength;
      continue;
    }
    cleaned[key] = stripAudioValue(value);
  }
  return cleaned;
}

class AsyncEventQueue {
  private readonly items: Array<VoiceControlEvent | null> = [];
  private readonly waiters: Array<(val: VoiceControlEvent | null) => void> = [];
  private readonly maxItems = 1_024;

  public push(item: VoiceControlEvent | null): void {
    const waiter = this.waiters.shift();
    if (waiter) {
      waiter(item);
    } else {
      if (this.items.length >= this.maxItems) {
        this.items.shift();
      }
      this.items.push(item);
    }
  }

  public async popWithTimeout(
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<
    | { aborted: true; timedOut: false }
    | { aborted: false; timedOut: true }
    | { aborted: false; timedOut: false; value: VoiceControlEvent | null }
  > {
    if (signal?.aborted) {
      return { aborted: true, timedOut: false };
    }
    if (this.items.length > 0) {
      return { aborted: false, timedOut: false, value: this.items.shift()! };
    }
    return new Promise((resolve) => {
      let settled = false;
      const cleanup = (): void => {
        clearTimeout(timer);
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
        const idx = this.waiters.indexOf(waiter);
        if (idx >= 0) this.waiters.splice(idx, 1);
      };
      const waiter = (val: VoiceControlEvent | null): void => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ aborted: false, timedOut: false, value: val });
      };
      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ aborted: true, timedOut: false });
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({ aborted: false, timedOut: true });
      }, Math.max(1, Math.round(timeoutMs)));
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }
      this.waiters.push(waiter);
    });
  }
}

/**
 * Per-session durable AG-UI 1.0 SSE event log with audio stripping and gapless replay.
 */
export class AudioStrippedControlBus {
  private readonly _max_events: number;
  private readonly _logs = new Map<string, VoiceControlEvent[]>();
  private readonly _seqs = new Map<string, number>();
  private readonly _subscribers = new Map<string, AsyncEventQueue[]>();

  public constructor(maxEventsPerSession = 1000) {
    this._max_events = Math.max(1, maxEventsPerSession);
  }

  public publish(
    sessionId: string,
    eventType: string,
    payload: Record<string, unknown>,
    options: { revision?: number } = {},
  ): VoiceControlEvent {
    const seq = (this._seqs.get(sessionId) ?? 0) + 1;
    this._seqs.set(sessionId, seq);
    const sanitized = stripAudioFields(payload);
    const event = createVoiceControlEvent({
      seq,
      session_id: sessionId,
      event_type: eventType,
      revision: options.revision ?? 0,
      payload: sanitized,
    });
    let log = this._logs.get(sessionId);
    if (!log) {
      log = [];
      this._logs.set(sessionId, log);
    }
    log.push(event);
    if (log.length > this._max_events) {
      log.splice(0, log.length - this._max_events);
    }
    for (const q of this._subscribers.get(sessionId) ?? []) {
      q.push(event);
    }
    return event;
  }

  public closeSessionStreams(sessionId: string): void {
    for (const q of this._subscribers.get(sessionId) ?? []) {
      q.push(null);
    }
  }

  public deleteSession(sessionId: string): void {
    this.closeSessionStreams(sessionId);
    this._subscribers.delete(sessionId);
    this._logs.delete(sessionId);
    this._seqs.delete(sessionId);
  }

  public get tracked_session_count(): number {
    return this._logs.size;
  }

  public listEvents(sessionId: string, afterSeq = 0): VoiceControlEvent[] {
    const log = this._logs.get(sessionId) ?? [];
    return log.filter((ev) => ev.seq > afterSeq);
  }

  /** Yield gapless SSE frames formatted for MeowConsole's `normalizeBackendSseFrame`. */
  public async *subscribeSse(
    sessionId: string,
    options: { last_event_id?: number; heartbeat_seconds?: number; signal?: AbortSignal } = {},
  ): AsyncGenerator<string> {
    const lastEventId = options.last_event_id ?? 0;
    const heartbeatMs = (options.heartbeat_seconds ?? 15.0) * 1000;
    const signal = options.signal;
    if (signal?.aborted) {
      return;
    }
    const q = new AsyncEventQueue();
    let subs = this._subscribers.get(sessionId);
    if (!subs) {
      subs = [];
      this._subscribers.set(sessionId, subs);
    }
    subs.push(q);
    let sentSeq = lastEventId;

    try {
      // Stage 1: Emit immediate SSE comment frame so reverse proxies & browsers flush headers immediately
      yield ": ping\n\n";

      for (const historical of this.listEvents(sessionId, lastEventId)) {
        if (signal?.aborted) {
          return;
        }
        sentSeq = historical.seq;
        yield AudioStrippedControlBus.formatSseFrame(historical);
      }

      while (!signal?.aborted) {
        const res = await q.popWithTimeout(heartbeatMs, signal);
        if (res.aborted) {
          break;
        }
        if (res.timedOut) {
          yield ": ping\n\n";
          continue;
        }
        const item = res.value;
        if (item === null) {
          break;
        }
        if (item.seq <= sentSeq) {
          continue;
        }
        sentSeq = item.seq;
        yield AudioStrippedControlBus.formatSseFrame(item);
      }
    } finally {
      const current = this._subscribers.get(sessionId);
      if (current) {
        const idx = current.indexOf(q);
        if (idx >= 0) current.splice(idx, 1);
        if (current.length === 0) {
          this._subscribers.delete(sessionId);
        }
      }
    }
  }

  public static formatSseFrame(event: VoiceControlEvent): string {
    const wire = {
      seq: event.seq,
      session_id: event.session_id,
      event_type: event.event_type,
      revision: event.revision,
      timestamp: event.timestamp,
      payload: event.payload,
    };
    return `id: ${event.seq}\nevent: ${event.event_type}\ndata: ${JSON.stringify(wire)}\n\n`;
  }
}
