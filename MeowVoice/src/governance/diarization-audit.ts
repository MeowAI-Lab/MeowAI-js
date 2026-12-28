/**
 * Ephemeral Speaker Diarization (<=4 Reference Voiceprints) & Dual-Track Audit Ledger (Stage 5).
 */

import crypto from "node:crypto";

import { utcNowIso } from "../models.js";
import {
  ComplianceViolationError,
  FailClosedPiiRedactor,
  VoiceprintIsolationGuard,
} from "./compliance.js";

export const MAX_REFERENCE_VOICEPRINTS = 4;

export type DiarizedSpeakerRole = "caller" | "agent" | "supervisor" | "third_party";

export interface DiarizedSegment {
  readonly segment_id: string;
  readonly speaker_id: string;
  readonly speaker_role: DiarizedSpeakerRole;
  readonly start_ms: number;
  readonly end_ms: number;
  readonly text: string;
  readonly is_commitment_or_consent: boolean;
}

export class EphemeralSpeakerDiarizer {
  public readonly session_id: string;
  private readonly guard: VoiceprintIsolationGuard;
  private readonly referencePrints = new Map<string, Record<string, string>>();
  private readonly segments: DiarizedSegment[] = [];
  private readonly maxSegments = 2000;

  public constructor(sessionId: string, options: { voiceprintGuard?: VoiceprintIsolationGuard } = {}) {
    this.session_id = sessionId;
    this.guard = options.voiceprintGuard ?? new VoiceprintIsolationGuard();
  }

  public registerReferenceVoiceprint(input: {
    speaker_id: string;
    speaker_role: DiarizedSpeakerRole;
    sample_audio_bytes: Uint8Array;
  }): Record<string, string> {
    this.guard.assertBiometricPolicy({
      persist_voiceprint: false,
      cross_session_match: false,
    });
    if (
      !this.referencePrints.has(input.speaker_id) &&
      this.referencePrints.size >= MAX_REFERENCE_VOICEPRINTS
    ) {
      throw new ComplianceViolationError(
        `DIARIZATION LIMIT: Maximum ${MAX_REFERENCE_VOICEPRINTS} ephemeral reference voiceprints per session`,
      );
    }
    if (input.sample_audio_bytes.byteLength === 0) {
      throw new ComplianceViolationError("Reference voiceprint sample must be non-empty");
    }
    const fp = crypto
      .createHash("sha256")
      .update(input.sample_audio_bytes)
      .digest("hex")
      .slice(0, 24);
    const entry: Record<string, string> = {
      speaker_id: input.speaker_id,
      speaker_role: input.speaker_role,
      ephemeral_hash: fp,
      scope: "in_session_ephemeral_only",
    };
    this.referencePrints.set(input.speaker_id, entry);
    return { ...entry };
  }

  public appendSegment(input: {
    speaker_id: string;
    speaker_role: DiarizedSpeakerRole;
    start_ms: number;
    end_ms: number;
    text: string;
    is_commitment_or_consent?: boolean;
  }): DiarizedSegment {
    const safeText = FailClosedPiiRedactor.redact(input.text);
    const startMs = Math.round(Math.max(0.0, input.start_ms) * 100) / 100;
    const endMs = Math.round(Math.max(startMs, input.end_ms) * 100) / 100;
    const seg: DiarizedSegment = Object.freeze({
      segment_id: `dia_${crypto.randomBytes(4).toString("hex")}`,
      speaker_id: input.speaker_id,
      speaker_role: input.speaker_role,
      start_ms: startMs,
      end_ms: endMs,
      text: safeText,
      is_commitment_or_consent: input.is_commitment_or_consent ?? false,
    });
    this.segments.push(seg);
    if (this.segments.length > this.maxSegments) {
      this.segments.splice(0, this.segments.length - this.maxSegments);
    }
    return seg;
  }

  public destroyEphemeralVoiceprints(): number {
    const count = this.referencePrints.size;
    this.referencePrints.clear();
    return count;
  }

  public toDiarizedJson(): Record<string, unknown> {
    const segList = this.segments.map((s) => ({ ...s }));
    return {
      format: "diarized_json",
      session_id: this.session_id,
      registered_speaker_count: this.referencePrints.size,
      max_reference_voiceprints: MAX_REFERENCE_VOICEPRINTS,
      segments: segList,
      commitments: segList.filter((s) => s.is_commitment_or_consent),
    };
  }

  public get reference_count(): number {
    return this.referencePrints.size;
  }
}

export interface DualTrackAuditEntry {
  readonly entry_id: string;
  readonly session_id: string;
  readonly item_id: string;
  readonly revision: number;
  readonly speaker_id: string;
  readonly role: "user" | "assistant" | "tool" | "system";
  readonly audio_sha256: string | null;
  readonly redacted_transcript: string;
  readonly asr_replacements: Array<[string, string]>;
  readonly tool_calls: Array<Record<string, unknown>>;
  readonly consent_verdict: string | null;
  readonly recorded_at: string;
  readonly expires_at_s: number;
}

export class DualTrackAuditLedger {
  public readonly session_id: string;
  public readonly ttl_seconds: number;
  private readonly maxEntries: number;
  private entries: DualTrackAuditEntry[] = [];

  public constructor(
    sessionId: string,
    options: { ttlSeconds?: number; maxEntries?: number } = {},
  ) {
    this.session_id = sessionId;
    this.ttl_seconds = Math.max(60, options.ttlSeconds ?? 900);
    this.maxEntries = Math.max(16, options.maxEntries ?? 2000);
  }

  public recordTrack(input: {
    item_id: string;
    revision: number;
    speaker_id: string;
    role: "user" | "assistant" | "tool" | "system";
    transcript: string;
    audio_bytes?: Uint8Array | null;
    asr_replacements?: ReadonlyArray<readonly [string, string]>;
    tool_calls?: ReadonlyArray<Record<string, unknown>>;
    consent_verdict?: string | null;
    now_s?: number | null;
  }): DualTrackAuditEntry {
    const now = input.now_s ?? Date.now() / 1000;
    const audioHash =
      input.audio_bytes && input.audio_bytes.byteLength > 0
        ? crypto.createHash("sha256").update(input.audio_bytes).digest("hex")
        : null;
    const safeTranscript = FailClosedPiiRedactor.redact(input.transcript);
    const entry: DualTrackAuditEntry = {
      entry_id: `aud_${crypto.randomBytes(5).toString("hex")}`,
      session_id: this.session_id,
      item_id: input.item_id,
      revision: input.revision,
      speaker_id: input.speaker_id,
      role: input.role,
      audio_sha256: audioHash,
      redacted_transcript: safeTranscript,
      asr_replacements: (input.asr_replacements ?? []).map(([a, b]) => [a, b] as [string, string]),
      tool_calls: (input.tool_calls ?? []).map((t) => ({ ...t })),
      consent_verdict: input.consent_verdict ?? null,
      recorded_at: utcNowIso(),
      expires_at_s: now + this.ttl_seconds,
    };
    this.entries.push(entry);
    if (this.entries.length > this.maxEntries) {
      this.entries.splice(0, this.entries.length - this.maxEntries);
    }
    return entry;
  }

  public purgeExpired(options: { now_s?: number | null } = {}): number {
    const now = options.now_s ?? Date.now() / 1000;
    const before = this.entries.length;
    this.entries = this.entries.filter((e) => e.expires_at_s > now);
    return before - this.entries.length;
  }

  public snapshot(): Array<Record<string, unknown>> {
    return this.entries.map((e) => ({
      entry_id: e.entry_id,
      session_id: e.session_id,
      item_id: e.item_id,
      revision: e.revision,
      speaker_id: e.speaker_id,
      role: e.role,
      audio_sha256: e.audio_sha256,
      redacted_transcript: e.redacted_transcript,
      asr_replacements: e.asr_replacements.map(([a, b]) => [a, b]),
      tool_calls: e.tool_calls.map((t) => ({ ...t })),
      consent_verdict: e.consent_verdict,
      recorded_at: e.recorded_at,
    }));
  }
}
