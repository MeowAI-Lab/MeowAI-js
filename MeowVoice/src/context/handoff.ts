/**
 * Two-Phase Immutable Voice <-> Text Handoff (prepare -> reserve -> bind_to_turn -> commit).
 */

import crypto from "node:crypto";

export type HandoffPhase = "prepared" | "reserved" | "bound" | "committed" | "aborted";

export class HandoffStateError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "HandoffStateError";
  }
}

export interface VoiceTranscriptSegment {
  readonly segment_id: string;
  readonly offset_ms: number;
  readonly speaker: "user" | "assistant";
  readonly text: string;
  readonly confidence: number;
  readonly agent_metadata: Record<string, unknown>;
}

export class HandoffTicket {
  public readonly handoff_id: string;
  public readonly session_id: string;
  public phase: HandoffPhase;
  public readonly watermark_start_ms: number;
  public readonly watermark_end_ms: number;
  public readonly segments: VoiceTranscriptSegment[];
  public bound_turn_id: string | null = null;
  public readonly attestation_nonce: string;

  public constructor(options: {
    handoffId: string;
    sessionId: string;
    phase: HandoffPhase;
    watermarkStartMs: number;
    watermarkEndMs: number;
    segments: readonly VoiceTranscriptSegment[];
  }) {
    this.handoff_id = options.handoffId;
    this.session_id = options.sessionId;
    this.phase = options.phase;
    this.watermark_start_ms = options.watermarkStartMs;
    this.watermark_end_ms = options.watermarkEndMs;
    this.segments = [...options.segments];
    this.attestation_nonce = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
  }

  public userOnly(): Array<Record<string, unknown>> {
    return this.segments.map((s) => ({
      segment_id: s.segment_id,
      offset_ms: s.offset_ms,
      speaker: s.speaker,
      text: s.text,
    }));
  }

  public agentOnly(): Record<string, unknown> {
    return {
      handoff_id: this.handoff_id,
      session_id: this.session_id,
      bound_turn_id: this.bound_turn_id,
      watermark_range_ms: [this.watermark_start_ms, this.watermark_end_ms],
      segments: this.segments.map((s) => ({
        speaker: s.speaker,
        text: s.text,
        confidence: s.confidence,
        metadata: s.agent_metadata,
      })),
    };
  }
}

export class TwoPhaseVoiceTextHandoff {
  public readonly session_id: string;
  private committedWatermarkMs = -1;
  private readonly segments: VoiceTranscriptSegment[] = [];
  private readonly tickets = new Map<string, HandoffTicket>();
  private activeReservedId: string | null = null;

  public constructor(sessionId: string) {
    this.session_id = sessionId;
  }

  public appendSegment(options: {
    offsetMs: number;
    speaker: "user" | "assistant";
    text: string;
    confidence?: number;
    agentMetadata?: Record<string, unknown> | null;
  }): VoiceTranscriptSegment | null {
    if (options.offsetMs <= this.committedWatermarkMs) return null;
    const last = this.segments[this.segments.length - 1];
    if (last && options.offsetMs <= last.offset_ms) return null;

    const seg: VoiceTranscriptSegment = Object.freeze({
      segment_id: `seg_${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`,
      offset_ms: options.offsetMs,
      speaker: options.speaker,
      text: options.text,
      confidence: options.confidence ?? 0.98,
      agent_metadata: { ...(options.agentMetadata ?? {}) },
    });
    this.segments.push(seg);
    return seg;
  }

  public prepare(): HandoffTicket {
    const unclaimed = this.segments.filter((s) => s.offset_ms > this.committedWatermarkMs);
    if (unclaimed.length === 0) {
      throw new HandoffStateError("No uncommitted voice segments available to prepare");
    }
    const ticket = new HandoffTicket({
      handoffId: `ho_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
      sessionId: this.session_id,
      phase: "prepared",
      watermarkStartMs: unclaimed[0]!.offset_ms,
      watermarkEndMs: unclaimed[unclaimed.length - 1]!.offset_ms,
      segments: unclaimed,
    });
    this.tickets.set(ticket.handoff_id, ticket);
    return ticket;
  }

  public reserve(handoffId: string): HandoffTicket {
    if (this.activeReservedId !== null && this.activeReservedId !== handoffId) {
      throw new HandoffStateError(
        `Another handoff ${this.activeReservedId} is already reserved (prevents double-claim)`,
      );
    }
    const ticket = this.requirePhase(handoffId, "prepared");
    ticket.phase = "reserved";
    this.activeReservedId = handoffId;
    return ticket;
  }

  public bindToTurn(handoffId: string, turnId: string): HandoffTicket {
    const ticket = this.requirePhase(handoffId, "reserved");
    ticket.bound_turn_id = turnId;
    ticket.phase = "bound";
    return ticket;
  }

  public commit(handoffId: string): HandoffTicket {
    const ticket = this.requirePhase(handoffId, "bound");
    ticket.phase = "committed";
    this.committedWatermarkMs = Math.max(this.committedWatermarkMs, ticket.watermark_end_ms);
    if (this.activeReservedId === handoffId) {
      this.activeReservedId = null;
    }
    // Invalidate overlapping prepared tickets so already-committed segments can never be re-claimed
    for (const other of this.tickets.values()) {
      if (
        other.handoff_id !== handoffId &&
        other.phase === "prepared" &&
        other.watermark_start_ms <= this.committedWatermarkMs
      ) {
        other.phase = "aborted";
      }
    }
    return ticket;
  }

  public invalidateOnReconnect(): number {
    let aborted = 0;
    for (const ticket of this.tickets.values()) {
      if (ticket.phase === "prepared" || ticket.phase === "reserved" || ticket.phase === "bound") {
        ticket.phase = "aborted";
        aborted += 1;
      }
    }
    this.activeReservedId = null;
    return aborted;
  }

  private requirePhase(handoffId: string, expectedPhase: HandoffPhase): HandoffTicket {
    const ticket = this.tickets.get(handoffId);
    if (!ticket) {
      throw new HandoffStateError(`Unknown handoff_id: ${handoffId}`);
    }
    if (ticket.phase !== expectedPhase) {
      throw new HandoffStateError(
        `Handoff ${handoffId} expected phase='${expectedPhase}', actual='${ticket.phase}'`,
      );
    }
    return ticket;
  }

  public get committed_watermark_ms(): number {
    return this.committedWatermarkMs;
  }
}
