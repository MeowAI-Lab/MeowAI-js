/**
 * Cross-Modal Timestamp Alignment Middleware (Ch13 §13.2: Business Key + Sliding Time Window).
 *
 * Resolves clock drift across distributed cameras, telephony audio streams, and ticket/claim systems:
 * - Registers per-source clock drift offsets (`normalized_ts_ms = raw_ts_ms - offset_ms`).
 * - Indexes events under a unified `business_key` (e.g., claim_id / work_order_id / session_id).
 * - Correlates `audio_turn`, `video_evidence`, `ai_diagram`, and `ticket_event` inside a configurable
 *   sliding time window (`window_ms`, default 3000ms) while preserving physical separation between
 *   real camera evidence snapshots and AI-generated schematic diagrams.
 */

import crypto from "node:crypto";

export type ModalityKind = "audio_turn" | "video_evidence" | "ai_diagram" | "ticket_event";

export interface CrossModalEvent {
  readonly event_id: string;
  readonly business_key: string;
  readonly modality: ModalityKind;
  readonly source_id: string;
  readonly raw_ts_ms: number;
  readonly normalized_ts_ms: number;
  readonly revision: number;
  readonly payload: Record<string, unknown>;
  toDict(): Record<string, unknown>;
}

function makeEvent(input: {
  event_id: string;
  business_key: string;
  modality: ModalityKind;
  source_id: string;
  raw_ts_ms: number;
  normalized_ts_ms: number;
  revision: number;
  payload: Record<string, unknown>;
}): CrossModalEvent {
  const payloadCopy = { ...input.payload };
  return Object.freeze({
    event_id: input.event_id,
    business_key: input.business_key,
    modality: input.modality,
    source_id: input.source_id,
    raw_ts_ms: input.raw_ts_ms,
    normalized_ts_ms: input.normalized_ts_ms,
    revision: input.revision,
    payload: payloadCopy,
    toDict(): Record<string, unknown> {
      return {
        event_id: input.event_id,
        business_key: input.business_key,
        modality: input.modality,
        source_id: input.source_id,
        raw_ts_ms: input.raw_ts_ms,
        normalized_ts_ms: input.normalized_ts_ms,
        revision: input.revision,
        payload: { ...payloadCopy },
      };
    },
  });
}

export interface AlignedMultimodalBundle {
  readonly business_key: string;
  readonly center_ts_ms: number;
  readonly window_ms: number;
  readonly audio_turns: CrossModalEvent[];
  readonly evidence_snapshots: CrossModalEvent[];
  readonly ai_diagrams: CrossModalEvent[];
  readonly ticket_events: CrossModalEvent[];
  toDict(): Record<string, unknown>;
}

/**
 * Unified business-key + sliding time-window ID mapper with clock-drift compensation.
 */
export class CrossModalTimelineAligner {
  public readonly window_ms: number;
  public readonly max_events: number;
  private readonly _clock_offsets_ms = new Map<string, number>();
  private readonly _events: CrossModalEvent[] = [];

  public constructor(options: { window_ms?: number; max_events?: number } = {}) {
    this.window_ms = Math.max(100, options.window_ms ?? 3000);
    this.max_events = Math.max(10, options.max_events ?? 2000);
  }

  /** Register clock drift offset (`source_clock - canonical_clock`) in milliseconds. */
  public registerClockOffset(sourceId: string, offsetMs: number): void {
    this._clock_offsets_ms.set(sourceId, Number(offsetMs));
  }

  public getClockOffset(sourceId: string): number {
    return this._clock_offsets_ms.get(sourceId) ?? 0.0;
  }

  public recordEvent(input: {
    business_key: string;
    modality: ModalityKind;
    source_id: string;
    raw_ts_ms: number;
    revision?: number;
    payload?: Record<string, unknown> | null;
    event_id?: string | null;
  }): CrossModalEvent {
    const offset = this._clock_offsets_ms.get(input.source_id) ?? 0.0;
    const rawRounded = Math.round(input.raw_ts_ms * 100) / 100;
    const normalized = Math.round((input.raw_ts_ms - offset) * 100) / 100;
    const ev = makeEvent({
      event_id: input.event_id ?? `cm_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
      business_key: input.business_key,
      modality: input.modality,
      source_id: input.source_id,
      raw_ts_ms: rawRounded,
      normalized_ts_ms: normalized,
      revision: input.revision ?? 0,
      payload: input.payload ?? {},
    });
    this._events.push(ev);
    if (this._events.length > this.max_events) {
      this._events.splice(0, this._events.length - this.max_events);
    }
    return ev;
  }

  /** Correlate events under the same `business_key` within `[center - window, center + window]`. */
  public queryAlignedBundle(input: {
    business_key: string;
    center_ts_ms: number;
    window_ms?: number | null;
  }): AlignedMultimodalBundle {
    const win =
      input.window_ms == null ? this.window_ms : Math.max(1, Math.trunc(input.window_ms));
    const audioTurns: CrossModalEvent[] = [];
    const evidenceSnapshots: CrossModalEvent[] = [];
    const aiDiagrams: CrossModalEvent[] = [];
    const ticketEvents: CrossModalEvent[] = [];

    for (const ev of this._events) {
      if (ev.business_key !== input.business_key) continue;
      if (Math.abs(ev.normalized_ts_ms - input.center_ts_ms) > win) continue;
      if (ev.modality === "audio_turn") {
        audioTurns.push(ev);
      } else if (ev.modality === "video_evidence") {
        evidenceSnapshots.push(ev);
      } else if (ev.modality === "ai_diagram") {
        aiDiagrams.push(ev);
      } else {
        ticketEvents.push(ev);
      }
    }

    const centerRounded = Math.round(input.center_ts_ms * 100) / 100;
    return Object.freeze({
      business_key: input.business_key,
      center_ts_ms: centerRounded,
      window_ms: win,
      audio_turns: audioTurns,
      evidence_snapshots: evidenceSnapshots,
      ai_diagrams: aiDiagrams,
      ticket_events: ticketEvents,
      toDict(): Record<string, unknown> {
        return {
          business_key: input.business_key,
          center_ts_ms: centerRounded,
          window_ms: win,
          audio_turns: audioTurns.map((e) => e.toDict()),
          evidence_snapshots: evidenceSnapshots.map((e) => e.toDict()),
          ai_diagrams: aiDiagrams.map((e) => e.toDict()),
          ticket_events: ticketEvents.map((e) => e.toDict()),
        };
      },
    });
  }

  /** Compute cross-modal alignment recall rate (calibrated vs raw drift comparison). */
  public computeMatchRate(input: {
    business_key: string;
    anchor_modality?: ModalityKind;
    target_modality?: ModalityKind;
    window_ms?: number | null;
    use_calibrated_timestamps?: boolean;
  }): number {
    const anchorMod = input.anchor_modality ?? "audio_turn";
    const targetMod = input.target_modality ?? "video_evidence";
    const win =
      input.window_ms == null ? this.window_ms : Math.max(1, Math.trunc(input.window_ms));
    const useCal = input.use_calibrated_timestamps ?? true;

    const anchors = this._events.filter(
      (e) => e.business_key === input.business_key && e.modality === anchorMod,
    );
    if (anchors.length === 0) return 0.0;
    const targets = this._events.filter(
      (e) => e.business_key === input.business_key && e.modality === targetMod,
    );

    let matched = 0;
    for (const a of anchors) {
      const aTs = useCal ? a.normalized_ts_ms : a.raw_ts_ms;
      if (
        targets.some((t) => {
          const tTs = useCal ? t.normalized_ts_ms : t.raw_ts_ms;
          return Math.abs(tTs - aTs) <= win;
        })
      ) {
        matched += 1;
      }
    }
    return Math.round((matched / anchors.length) * 10000) / 10000;
  }

  public get events(): CrossModalEvent[] {
    return [...this._events];
  }
}
