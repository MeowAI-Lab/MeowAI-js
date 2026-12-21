/**
 * OTel GenAI Privacy-Safe Telemetry, `ReattachedTrace`, & Dual-Track Hash-Chained Audit Trail (Ch15).
 *
 * - `metadata_only` privacy default (strips raw prompts, outputs, and BYOK credentials)
 * - `UNSET != ERROR` for streaming spans
 * - `SERVER`-only billable span accounting
 * - `ReattachedTrace` verifying SHA-256 hash of `tracing_api_key` without duplicate `trace_start`
 * - `DualTrackAuditTrail` (`authz_audit` vs `authz_decisions`) with NUL/C0 sanitization & SOC2 bundle export
 */

import crypto from "node:crypto";

import { sha256JcsHex, timingSafeEqualStr, utcNowIso } from "./crypto.js";
import { redactByokTelemetryCopy } from "./security.js";

export type SpanKind = "SERVER" | "CLIENT" | "INTERNAL";
export type SpanStatus = "UNSET" | "OK" | "ERROR";

const NUL_AND_C0_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f]/g;

export function sanitizeAuditText(text: string): string {
  return text.replace(NUL_AND_C0_RE, "");
}

export interface TraceStateSnapshot {
  readonly trace_id: string;
  readonly workflow_name: string;
  readonly tracing_api_key_sha256: string;
  readonly started_emitted: boolean;
}

export class MeowSpanRecord {
  public readonly span_id: string;
  public readonly trace_id: string;
  public readonly name: string;
  public readonly kind: SpanKind;
  public readonly status: SpanStatus;
  public readonly attributes: Record<string, unknown>;
  public readonly started_at: string;
  public readonly ended_at: string;

  public constructor(params: {
    spanId: string;
    traceId: string;
    name: string;
    kind: SpanKind;
    status: SpanStatus;
    attributes: Record<string, unknown>;
    startedAt?: string;
    endedAt?: string;
  }) {
    this.span_id = params.spanId;
    this.trace_id = params.traceId;
    this.name = params.name;
    this.kind = params.kind;
    this.status = params.status;
    this.attributes = params.attributes;
    this.started_at = params.startedAt ?? utcNowIso();
    this.ended_at = params.endedAt ?? this.started_at;
  }

  public get isError(): boolean {
    return this.status === "ERROR"; // UNSET != ERROR!
  }

  public get isBillable(): boolean {
    return this.kind === "SERVER";
  }
}

export class MeowTelemetryCollector {
  public readonly privacyMode: string;
  public readonly attrPrefix: string;
  private readonly _spans: MeowSpanRecord[] = [];
  private readonly maxSpans: number;
  private _traceStartsEmitted = 0;

  public constructor(
    privacyMode = "metadata_only",
    options: { attrPrefix?: string; maxSpans?: number } = {},
  ) {
    if (privacyMode !== "metadata_only") {
      throw new Error("MeowTelemetryCollector requires privacyMode='metadata_only'");
    }
    this.privacyMode = privacyMode;
    this.attrPrefix = options.attrPrefix ?? "meowcore";
    this.maxSpans = Math.max(100, options.maxSpans ?? 20_000);
  }

  public static hashTracingApiKey(apiKey: string): string {
    return crypto.createHash("sha256").update(apiKey, "utf8").digest("hex");
  }

  public startTrace(params: {
    workflowName: string;
    tracingApiKey?: string;
  }): TraceStateSnapshot {
    const tid = `tr_${crypto.randomBytes(8).toString("hex")}`;
    this._traceStartsEmitted += 1;
    return {
      trace_id: tid,
      workflow_name: params.workflowName,
      tracing_api_key_sha256: MeowTelemetryCollector.hashTracingApiKey(
        params.tracingApiKey ?? "internal",
      ),
      started_emitted: true,
    };
  }

  public reattachTrace(
    snapshot: TraceStateSnapshot,
    options: { tracingApiKey?: string } = {},
  ): string {
    const expected = MeowTelemetryCollector.hashTracingApiKey(options.tracingApiKey ?? "internal");
    if (!timingSafeEqualStr(snapshot.tracing_api_key_sha256, expected)) {
      throw new Error("REATTACHED_TRACE_API_KEY_MISMATCH");
    }
    return snapshot.trace_id;
  }

  public recordSpan(params: {
    name: string;
    traceId: string;
    kind?: SpanKind;
    status?: SpanStatus;
    attributes?: Record<string, unknown> | null;
    startedAt?: string;
    endedAt?: string;
  }): MeowSpanRecord {
    const sanitized = redactByokTelemetryCopy({ ...(params.attributes ?? {}) });
    sanitized[`${this.attrPrefix}.privacy_mode`] = this.privacyMode;
    const rec = new MeowSpanRecord({
      spanId: `sp_${crypto.randomBytes(6).toString("hex")}`,
      traceId: params.traceId,
      name: params.name,
      kind: params.kind ?? "SERVER",
      status: params.status ?? "UNSET",
      attributes: sanitized,
      startedAt: params.startedAt,
      endedAt: params.endedAt,
    });
    this._spans.push(rec);
    if (this._spans.length > this.maxSpans) {
      this._spans.splice(0, this._spans.length - this.maxSpans);
    }
    return rec;
  }

  public drainSpans(): MeowSpanRecord[] {
    return this._spans.splice(0, this._spans.length);
  }

  public get traceStartsEmitted(): number {
    return this._traceStartsEmitted;
  }

  public get spans(): MeowSpanRecord[] {
    return [...this._spans];
  }

  public get errorCount(): number {
    return this._spans.filter((s) => s.isError).length;
  }

  public get billableSpanCount(): number {
    return this._spans.filter((s) => s.isBillable).length;
  }
}

export interface AuditRecord {
  readonly seq: number;
  readonly track: string;
  readonly org_id: string;
  readonly principal_id: string;
  readonly action: string;
  readonly outcome: string;
  readonly detail: string;
  readonly prev_hash: string;
  readonly record_hash: string;
  readonly timestamp: string;
}

export class DualTrackAuditTrail {
  private readonly authzAudit: AuditRecord[] = [];
  private readonly authzDecisions: AuditRecord[] = [];
  private headHash = "0".repeat(64);
  private seq = 0;

  public appendPolicyMutation(params: {
    orgId: string;
    principalId: string;
    action: string;
    outcome: string;
    detail: string;
  }): AuditRecord {
    return this.append("authz_audit", params);
  }

  public appendAccessDecision(params: {
    orgId: string;
    principalId: string;
    action: string;
    outcome: string;
    detail: string;
  }): AuditRecord {
    return this.append("authz_decisions", params);
  }

  private append(
    track: "authz_audit" | "authz_decisions",
    params: {
      orgId: string;
      principalId: string;
      action: string;
      outcome: string;
      detail: string;
    },
  ): AuditRecord {
    this.seq += 1;
    const cleanDetail = sanitizeAuditText(params.detail);
    const body = {
      seq: this.seq,
      track,
      org_id: params.orgId,
      principal_id: params.principalId,
      action: params.action,
      outcome: params.outcome,
      detail: cleanDetail,
      prev_hash: this.headHash,
    };
    const recHash = sha256JcsHex(body);
    const rec: AuditRecord = {
      seq: this.seq,
      track,
      org_id: params.orgId,
      principal_id: params.principalId,
      action: params.action,
      outcome: params.outcome,
      detail: cleanDetail,
      prev_hash: this.headHash,
      record_hash: recHash,
      timestamp: utcNowIso(),
    };
    this.headHash = recHash;
    if (track === "authz_audit") {
      this.authzAudit.push(rec);
    } else {
      this.authzDecisions.push(rec);
    }
    return rec;
  }

  public verifyHashChainIntegrity(): boolean {
    const combined = [...this.authzAudit, ...this.authzDecisions].sort((a, b) => a.seq - b.seq);
    let prev = "0".repeat(64);
    for (const rec of combined) {
      if (rec.prev_hash !== prev) return false;
      const expected = sha256JcsHex({
        seq: rec.seq,
        track: rec.track,
        org_id: rec.org_id,
        principal_id: rec.principal_id,
        action: rec.action,
        outcome: rec.outcome,
        detail: rec.detail,
        prev_hash: rec.prev_hash,
      });
      if (rec.record_hash !== expected) return false;
      prev = rec.record_hash;
    }
    return true;
  }

  public exportSoc2EvidenceBundle(options: { orgId: string }): Record<string, unknown> {
    const policyEvents = this.authzAudit.filter((r) => r.org_id === options.orgId);
    const decisionEvents = this.authzDecisions.filter((r) => r.org_id === options.orgId);
    return {
      org_id: options.orgId,
      standards: ["SOC2_TYPE_II_CC6_CC7", "ISO_27001_A12"],
      hash_chain_intact: this.verifyHashChainIntegrity(),
      chain_head_hash: this.headHash,
      policy_mutations_count: policyEvents.length,
      access_decisions_count: decisionEvents.length,
      worm_export_ready: true,
    };
  }
}
