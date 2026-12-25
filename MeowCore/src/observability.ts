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
import { Rational } from "./rational.js";
import { redactByokTelemetryCopy } from "./security.js";

export type SpanKind = "SERVER" | "CLIENT" | "INTERNAL";
export type SpanStatus = "UNSET" | "OK" | "ERROR";
export type GenAIOperationName = "invoke_agent" | "chat" | "execute_tool" | "embeddings";

const NUL_AND_C0_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f]/g;
const W3C_TRACEPARENT_RE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/i;

export function sanitizeAuditText(text: string): string {
  return text.replace(NUL_AND_C0_RE, "");
}

export function parseW3cTraceparent(header: string | null | undefined): [string, string] | null {
  if (!header) return null;
  const m = W3C_TRACEPARENT_RE.exec(header.trim());
  if (!m || !m[1] || !m[2]) return null;
  return [m[1].toLowerCase(), m[2].toLowerCase()];
}

export function formatW3cTraceparent(
  traceId: string,
  spanId: string,
  options: { sampled?: boolean } = {},
): string {
  return `00-${traceId}-${spanId}-${(options.sampled ?? true) ? "01" : "00"}`;
}

export function sanitizeMetricLabel(
  value: string,
  options: { allowlist: ReadonlySet<string>; fallback?: string },
): string {
  return options.allowlist.has(value) ? value : (options.fallback ?? "other");
}

export class TailBasedSampler {
  public readonly baseSampleRate: number;
  public readonly slowMsThreshold: number;

  public constructor(options: { baseSampleRate?: number; slowMsThreshold?: number } = {}) {
    this.baseSampleRate = options.baseSampleRate ?? 0.1;
    this.slowMsThreshold = options.slowMsThreshold ?? 2000.0;
  }

  public shouldKeep(params: {
    status: SpanStatus;
    durationMs?: number;
    attributes?: Record<string, unknown> | null;
    rngUnit?: number;
  }): boolean {
    if (params.status === "ERROR") return true;
    const attrs = params.attributes ?? {};
    const finish = attrs["gen_ai.response.finish_reason"];
    if (finish === "length" || finish === "max_tokens") return true;
    if (attrs["guardrail.action"] === "deny" || attrs["meowgate.guardrail.action"] === "deny") {
      return true;
    }
    const score = attrs["judge.score"] ?? attrs["meowgate.judge.score"];
    if (typeof score === "number" && score < 0.5) return true;
    if ((params.durationMs ?? 0) >= this.slowMsThreshold) return true;
    return (params.rngUnit ?? 0) < this.baseSampleRate;
  }
}

export function computeUnitEconomics(params: {
  totalRequests: number;
  completedItems: number;
  zeroLlmRequests: number;
  errorCount: number;
  totalServerCostUsd: Rational;
}): Record<string, unknown> {
  const n = Math.max(1, params.completedItems);
  const usdPer1k = params.totalServerCostUsd.div(Rational.of(n, 1)).mul(Rational.of(1000, 1));
  const totalReq = Math.max(1, params.totalRequests);
  return {
    total_requests: params.totalRequests,
    completed_items: params.completedItems,
    error_count: params.errorCount,
    zero_llm_offload_rate: Math.round((params.zeroLlmRequests / totalReq) * 10000) / 10000,
    total_server_cost_usd: params.totalServerCostUsd.toString(),
    usd_per_1000_items: usdPer1k.toRoundedNumber(6),
  };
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
  public readonly parent_span_id: string | null;
  public readonly name: string;
  public readonly kind: SpanKind;
  public readonly status: SpanStatus;
  public readonly attributes: Record<string, unknown>;
  public readonly started_at: string;
  public readonly ended_at: string;

  public constructor(params: {
    spanId: string;
    traceId: string;
    parentSpanId?: string | null;
    name: string;
    kind: SpanKind;
    status: SpanStatus;
    attributes: Record<string, unknown>;
    startedAt?: string;
    endedAt?: string;
  }) {
    this.span_id = params.spanId;
    this.trace_id = params.traceId;
    this.parent_span_id = params.parentSpanId ?? null;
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
    parentSpanId?: string | null;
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
      parentSpanId: params.parentSpanId ?? null,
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
