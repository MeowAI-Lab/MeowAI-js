/**
 * Tier 2 S2S->Cascade Circuit Breaker & Tier 3 Human Agent Handoff Card (Stage 7 Ch17).
 */

import crypto from "node:crypto";

import { EngineMode } from "../config.js";
import { type DialogStateTracker, utcNowIso } from "../models.js";
import { FailClosedPiiRedactor } from "./compliance.js";

export interface FailoverDecision {
  readonly effective_mode: EngineMode;
  readonly failed_over: boolean;
  readonly reason: string;
  readonly consecutive_s2s_failures: number;
}

export class EngineFailoverCircuitBreaker {
  public static readonly S2S_MODES = new Set<EngineMode>([
    EngineMode.S2S_NATIVE,
    EngineMode.DUAL_BRAIN_DELEGATION,
    EngineMode.MULTIMODAL_LIVE_TEAM,
  ]);

  public readonly error_threshold: number;
  public readonly cooldown_seconds: number;
  private consecutiveFailures = 0;
  private trippedAtS: number | null = null;
  private totalFailovers = 0;
  private lastFailureReason = "";

  public constructor(options: { errorThreshold?: number; cooldownSeconds?: number } = {}) {
    this.error_threshold = Math.max(1, options.errorThreshold ?? 2);
    this.cooldown_seconds = Math.max(1.0, options.cooldownSeconds ?? 30.0);
  }

  public isS2sOpen(options: { now_s?: number | null } = {}): boolean {
    if (this.trippedAtS === null) return false;
    const now = options.now_s ?? performance.now() / 1000.0;
    return now - this.trippedAtS < this.cooldown_seconds;
  }

  public resolveEngineMode(
    requestedMode: EngineMode,
    options: { now_s?: number | null } = {},
  ): EngineMode {
    if (
      EngineFailoverCircuitBreaker.S2S_MODES.has(requestedMode) &&
      this.isS2sOpen(options)
    ) {
      return EngineMode.STREAMING_CASCADE;
    }
    return requestedMode;
  }

  public recordS2sFailure(
    reason: string,
    options: { now_s?: number | null } = {},
  ): FailoverDecision {
    const now = options.now_s ?? performance.now() / 1000.0;
    this.consecutiveFailures += 1;
    this.lastFailureReason = reason;
    this.totalFailovers += 1;
    if (this.consecutiveFailures >= this.error_threshold) {
      this.trippedAtS = now;
    }
    return Object.freeze({
      effective_mode: EngineMode.STREAMING_CASCADE,
      failed_over: true,
      reason,
      consecutive_s2s_failures: this.consecutiveFailures,
    });
  }

  public recordS2sSuccess(): void {
    this.consecutiveFailures = 0;
    this.trippedAtS = null;
    this.lastFailureReason = "";
  }

  public get stats(): Record<string, unknown> {
    return {
      s2s_circuit_open: this.isS2sOpen(),
      consecutive_s2s_failures: this.consecutiveFailures,
      error_threshold: this.error_threshold,
      cooldown_seconds: this.cooldown_seconds,
      total_failovers: this.totalFailovers,
      last_failure_reason: this.lastFailureReason,
    };
  }
}

export interface HumanAgentHandoffCard {
  readonly handoff_id: string;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly business_key: string;
  readonly reason: string;
  readonly current_intent: string;
  readonly entity_id: string | null;
  readonly verified_slots: Record<string, unknown>;
  readonly consent_records: string[];
  readonly revision: number;
  readonly evidence_snapshot_count: number;
  readonly redacted_recent_summary: string;
  readonly created_at: string;
}

export function buildHumanHandoffCard(input: {
  dst: DialogStateTracker;
  business_key: string;
  reason: string;
  recent_turn_texts: readonly string[];
  evidence_snapshot_count: number;
}): HumanAgentHandoffCard {
  const rawSummary = input.recent_turn_texts
    .slice(-6)
    .map((t) => t.trim().slice(0, 80))
    .filter((t) => t.length > 0)
    .join(" | ");
  const redactedSummary = rawSummary ? FailClosedPiiRedactor.redact(rawSummary) : "(no prior turns)";
  return Object.freeze({
    handoff_id: `ho_${crypto.randomBytes(5).toString("hex")}`,
    session_id: input.dst.session_id,
    tenant_id: input.dst.tenant_id,
    business_key: input.business_key,
    reason: input.reason,
    current_intent: input.dst.current_intent,
    entity_id: input.dst.entity_id,
    verified_slots: { ...input.dst.verified_slots },
    consent_records: [...input.dst.consent_records],
    revision: input.dst.revision,
    evidence_snapshot_count: input.evidence_snapshot_count,
    redacted_recent_summary: redactedSummary,
    created_at: utcNowIso(),
  });
}
