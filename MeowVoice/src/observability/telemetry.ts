/**
 * Privacy-Safe OTel Voice Waterfall Telemetry (Ch15 + AgentScope audit fix).
 *
 * Enforces 3 strict OpenTelemetry invariants:
 * 1. `StatusCode.UNSET` is NEVER treated as an error (only explicit `ERROR` counts as failed).
 * 2. Billing/cost accounting runs strictly on `SERVER` spans (never double-counted on `CLIENT`/`INTERNAL`).
 * 3. `metadata_only` privacy firewall: strips any raw/base64 audio blobs before recording span
 *    attributes (prevents AgentScope base64 audio span bloat & voice privacy leak!).
 */

import crypto from "node:crypto";
import { type LatencyWaterfall, utcNowIso } from "../models.js";
import { stripAudioFields } from "../transport/agui-bridge.js";

export type SpanKind = "SERVER" | "CLIENT" | "INTERNAL";
export type SpanStatus = "UNSET" | "OK" | "ERROR";

export class VoiceSpanRecord {
  public readonly span_id: string;
  public readonly trace_id: string;
  public readonly name: string;
  public readonly kind: SpanKind;
  public readonly status: SpanStatus;
  public readonly attributes: Record<string, unknown>;
  public readonly started_at: string;

  public constructor(input: {
    span_id: string;
    trace_id: string;
    name: string;
    kind: SpanKind;
    status: SpanStatus;
    attributes: Record<string, unknown>;
    started_at?: string;
  }) {
    this.span_id = input.span_id;
    this.trace_id = input.trace_id;
    this.name = input.name;
    this.kind = input.kind;
    this.status = input.status;
    this.attributes = input.attributes;
    this.started_at = input.started_at ?? utcNowIso();
  }

  /** Strict OTel rule: UNSET != error! */
  public get is_error(): boolean {
    return this.status === "ERROR";
  }

  public get is_billable(): boolean {
    return this.kind === "SERVER";
  }
}

/**
 * In-memory / OTel-compatible privacy-safe span and waterfall collector.
 */
export class VoiceTelemetryCollector {
  public readonly privacy_mode: string;
  public readonly max_spans: number;
  private readonly _spans: VoiceSpanRecord[] = [];

  public constructor(privacyMode = "metadata_only", options: { maxSpans?: number } = {}) {
    if (privacyMode !== "metadata_only") {
      throw new Error("VoiceTelemetryCollector requires privacy_mode='metadata_only'");
    }
    this.privacy_mode = privacyMode;
    this.max_spans = Math.max(1, options.maxSpans ?? 2_000);
  }

  public recordSpan(input: {
    name: string;
    trace_id: string;
    kind?: SpanKind;
    status?: SpanStatus;
    attributes?: Record<string, unknown> | null;
  }): VoiceSpanRecord {
    const sanitized = stripAudioFields({ ...(input.attributes ?? {}) });
    sanitized["meowvoice.privacy_mode"] = this.privacy_mode;
    const rec = new VoiceSpanRecord({
      span_id: `sp_${crypto.randomBytes(6).toString("hex")}`,
      trace_id: input.trace_id,
      name: input.name,
      kind: input.kind ?? "SERVER",
      status: input.status ?? "UNSET",
      attributes: sanitized,
    });
    this._spans.push(rec);
    if (this._spans.length > this.max_spans) {
      this._spans.splice(0, this._spans.length - this.max_spans);
    }
    return rec;
  }

  public recordWaterfallSpan(input: {
    trace_id: string;
    session_id: string;
    waterfall: LatencyWaterfall;
  }): VoiceSpanRecord {
    return this.recordSpan({
      name: "meowvoice.turn.waterfall",
      trace_id: input.trace_id,
      kind: "SERVER",
      status: "UNSET",
      attributes: {
        "session.id": input.session_id,
        "turn.id": input.waterfall.turn_id,
        "voice.engine_mode": input.waterfall.engine_mode,
        "voice.vad_endpointing_ms": input.waterfall.vad_endpointing_ms,
        "voice.stt_ms": input.waterfall.stt_ms,
        "voice.rag_wiki_tool_ms": input.waterfall.rag_wiki_tool_ms,
        "voice.llm_ttft_ms": input.waterfall.llm_ttft_ms,
        "voice.tts_ttfa_ms": input.waterfall.tts_ttfa_ms,
        "voice.transport_jitter_ms": input.waterfall.transport_jitter_ms,
        "voice.e2e_turn_latency_ms": input.waterfall.e2e_turn_latency_ms,
        "voice.target_e2e_ms": input.waterfall.target_e2e_ms,
        "voice.within_800ms_sla": input.waterfall.within_800ms_sla,
        "voice.within_sla": input.waterfall.within_sla,
        "voice.breached_stages": [...input.waterfall.breached_stages],
        "voice.async_backend_ms": input.waterfall.async_backend_ms,
      },
    });
  }

  public get spans(): VoiceSpanRecord[] {
    return [...this._spans];
  }

  public get error_count(): number {
    return this._spans.filter((s) => s.is_error).length;
  }

  public get billable_span_count(): number {
    return this._spans.filter((s) => s.is_billable).length;
  }
}
