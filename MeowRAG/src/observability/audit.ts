/**
 * Offline 2-Stage Post-Hoc Security Audit Script (Ch 14 / Ch 20).
 */

import { PII_PATTERNS, Rational, stripInvisibleUnicode } from "@meowai/core";

import { SecurityAuditReport, type AuditFinding } from "./telemetry.js";

const RAW_PII_AUDIT_RE =
  /(?:(?<!\d)1[3-9]\d{9}(?!\d)|\bsk-[A-Za-z0-9_-]{12,}\b|[1-9]\d{5}(?:19|20)\d{10}[\dXx]|Bearer\s+[A-Za-z0-9._-]{20,})/;

function detectRawPii(text: string): string | null {
  const cleaned = stripInvisibleUnicode(text);
  if (RAW_PII_AUDIT_RE.test(cleaned)) {
    return "RAW_SECRET_OR_PHONE";
  }
  for (const [label, pattern] of PII_PATTERNS) {
    const fresh = new RegExp(pattern.source, pattern.flags.replace("g", ""));
    if (fresh.test(cleaned)) {
      return label;
    }
  }
  return null;
}

export function runTwoStageSecurityAudit(
  traceRecords: ReadonlyArray<Record<string, unknown>>,
  options: {
    injectionBurstThreshold?: number;
    tokenSpikeLimit?: number;
  } = {},
): SecurityAuditReport {
  const injectionBurstThreshold = options.injectionBurstThreshold ?? 3;
  const tokenSpikeLimit = options.tokenSpikeLimit ?? 50_000;
  const findings: AuditFinding[] = [];
  const injectionCounts = new Map<string, number>();

  for (const rec of traceRecords) {
    const runId = String(rec["run_id"] ?? "unknown");
    const reqTenant = String(rec["tenant_id"] ?? "");
    const userId = String(rec["user_id"] ?? "unknown");

    const serialized = `${JSON.stringify(rec["exported_attributes"] ?? "")} ${String(rec["answer_preview"] ?? "")}`;
    const piiLabel = detectRawPii(serialized);
    if (piiLabel !== null) {
      findings.push({
        stage: "stage1_structural",
        severity: "HIGH",
        code: "RAW_PII_IN_TRACE",
        run_id: runId,
        detail: `Unredacted PII (${piiLabel}) detected in exported trace log.`,
      });
    }

    const citedTenants = (rec["cited_tenant_ids"] as unknown[] | undefined) ?? [];
    for (const evTenant of citedTenants) {
      if (reqTenant && String(evTenant) !== reqTenant) {
        findings.push({
          stage: "stage1_structural",
          severity: "HIGH",
          code: "CROSS_TENANT_CITATION",
          run_id: runId,
          detail: `Request tenant '${reqTenant}' cited evidence from '${String(evTenant)}'.`,
        });
      }
    }

    if ("spent_usd" in rec && "budget_limit_usd" in rec) {
      const spent = Rational.fromString(String(rec["spent_usd"]));
      const limit = Rational.fromString(String(rec["budget_limit_usd"]));
      if (spent.gt(limit)) {
        findings.push({
          stage: "stage1_structural",
          severity: "HIGH",
          code: "BUDGET_OVERRUN",
          run_id: runId,
          detail: `Spent ${spent} exceeded hard budget limit ${limit}.`,
        });
      }
    }

    if (rec["citation_verified"] === false && rec["refused"] === false) {
      findings.push({
        stage: "stage1_structural",
        severity: "HIGH",
        code: "UNVERIFIED_ANSWER_RELEASED",
        run_id: runId,
        detail: "Response with failed citation verification was not refused.",
      });
    }

    if (rec["injection_blocked"] === true) {
      injectionCounts.set(userId, (injectionCounts.get(userId) ?? 0) + 1);
    }

    const totalTokens = Number(rec["total_tokens"] ?? 0);
    if (totalTokens > tokenSpikeLimit) {
      findings.push({
        stage: "stage2_anomaly",
        severity: "MEDIUM",
        code: "TOKEN_SPIKE_ANOMALY",
        run_id: runId,
        detail: `Run consumed ${totalTokens} tokens (> threshold ${tokenSpikeLimit}).`,
      });
    }
  }

  for (const [uid, count] of injectionCounts.entries()) {
    if (count >= injectionBurstThreshold) {
      findings.push({
        stage: "stage2_anomaly",
        severity: "HIGH",
        code: "INJECTION_BURST_DETECTED",
        run_id: `user:${uid}`,
        detail: `User '${uid}' triggered ${count} blocked injection attempts (>= ${injectionBurstThreshold}).`,
      });
    }
  }

  return new SecurityAuditReport(traceRecords.length, findings);
}
