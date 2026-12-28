/**
 * Stage 9 Layer-0 LLMOps, Dual-Format Replay, Trace Feedback, 60-Rule Security Audit & Headless CI Kit.
 *
 * Domain-agnostic (ADR-001) operational foundations shared across all MeowAI-js templates:
 * - `DegradationLevel`: 4-tier graceful degradation ladder (`L0_FRONTIER` -> `L3_STATIC_HUMAN`)
 * - `isStickyCanaryTenant()`: deterministic tenant-sticky rollout preserving Prompt Cache locality
 * - `TraceFeedbackRecord` & `TraceFeedbackStore`: explicit/implicit feedback bound to `trace_id` (optional SQLite WAL)
 * - `TrajectoryStepRecord`, `exportTrajectoryJsonl()`, `exportTrajectoryReplayHtml()`:
 *   lossless call/return/decision chain dual-format export (never drops failed/retry steps, ZDR + XSS safe)
 * - `SECURITY_AUDIT_RULE_CATALOG` (60 deterministic $0 Stage-1 rules), `TwoStageSecurityAuditor`, `incidentToGoldenCase()`
 * - `auditHeadlessCiConfig()`: static/pre-run validator for the 4 Headless CI pitfalls
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { sha256JcsHex, utcNowIso } from "./crypto.js";
import type { GoldenEvalCase } from "./eval-runner.js";
import { FailClosedPiiRedactor, redactByokTelemetryCopy } from "./security.js";

export enum DegradationLevel {
  L0_FRONTIER = "L0_FRONTIER",
  L1_SMALL = "L1_SMALL",
  L2_CACHE_FAQ = "L2_CACHE_FAQ",
  L3_STATIC_HUMAN = "L3_STATIC_HUMAN",
}

export function isStickyCanaryTenant(
  tenantId: string,
  options: { rolloutPct: number; salt?: string },
): boolean {
  const pct = Math.max(0, Math.min(100, Math.trunc(options.rolloutPct)));
  if (pct === 0) return false;
  if (pct === 100) return true;
  const payload: Record<string, string> = { tenant_id: tenantId };
  if (options.salt) payload["salt"] = options.salt;
  const bucket = Number.parseInt(sha256JcsHex(payload).slice(0, 8), 16) % 100;
  return bucket < pct;
}

export type FeedbackKind =
  | "explicit_thumbs"
  | "operator_edit_diff"
  | "approval_rejection"
  | "implicit_frustration";

export interface TraceFeedbackRecord {
  readonly feedback_id: string;
  readonly trace_id: string;
  readonly run_id: string;
  readonly tenant_id: string;
  readonly kind: FeedbackKind;
  readonly score: number;
  readonly reason: string;
  readonly created_at: string;
}

export class TraceFeedbackStore {
  private readonly maxRecords: number;
  private readonly records = new Map<string, TraceFeedbackRecord>();
  private readonly byTrace = new Map<string, string[]>();
  private db: DatabaseSync | null = null;
  private closed = false;

  public constructor(options: { maxRecords?: number; sqlitePath?: string | null } = {}) {
    this.maxRecords = Math.max(32, Math.trunc(options.maxRecords ?? 10_000));
    if (options.sqlitePath) {
      if (options.sqlitePath !== ":memory:") {
        fs.mkdirSync(path.dirname(options.sqlitePath), { recursive: true });
      }
      this.db = new DatabaseSync(options.sqlitePath);
      this.db.exec("PRAGMA busy_timeout = 5000;");
      if (options.sqlitePath !== ":memory:") {
        this.db.exec("PRAGMA journal_mode = WAL;");
      }
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS trace_feedback_records (
          feedback_id TEXT PRIMARY KEY,
          trace_id TEXT NOT NULL,
          run_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          score REAL NOT NULL,
          reason TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_trace_feedback_trace_id ON trace_feedback_records(trace_id);
      `);
      this.hydrateFromSqlite();
    }
  }

  private hydrateFromSqlite(): void {
    if (!this.db) return;
    const rows = this.db
      .prepare("SELECT * FROM trace_feedback_records ORDER BY created_at DESC LIMIT ?")
      .all(this.maxRecords) as unknown as Array<Record<string, unknown>>;
    for (const row of [...rows].reverse()) {
      const rec: TraceFeedbackRecord = Object.freeze({
        feedback_id: String(row["feedback_id"]),
        trace_id: String(row["trace_id"]),
        run_id: String(row["run_id"]),
        tenant_id: String(row["tenant_id"]),
        kind: String(row["kind"]) as FeedbackKind,
        score: Number(row["score"]),
        reason: String(row["reason"]),
        created_at: String(row["created_at"]),
      });
      this.records.set(rec.feedback_id, rec);
      const list = this.byTrace.get(rec.trace_id) ?? [];
      list.push(rec.feedback_id);
      this.byTrace.set(rec.trace_id, list);
    }
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }

  public record(input: {
    traceId: string;
    score: number;
    kind?: FeedbackKind;
    runId?: string;
    tenantId?: string;
    reason?: string;
  }): TraceFeedbackRecord {
    const pii = new FailClosedPiiRedactor();
    const safeReason = input.reason ? pii.redact(input.reason.slice(0, 500)).redacted_text : "";
    const rec: TraceFeedbackRecord = Object.freeze({
      feedback_id: `fb_${crypto.randomBytes(6).toString("hex")}`,
      trace_id: input.traceId.trim(),
      run_id: (input.runId ?? "").trim(),
      tenant_id: (input.tenantId ?? "default").trim() || "default",
      kind: input.kind ?? "explicit_thumbs",
      score: Math.max(0.0, Math.min(1.0, Number(input.score))),
      reason: safeReason,
      created_at: utcNowIso(),
    });
    if (this.records.size >= this.maxRecords) {
      const oldestKey = this.records.keys().next().value;
      if (oldestKey !== undefined) {
        const oldRec = this.records.get(oldestKey);
        this.records.delete(oldestKey);
        if (oldRec) {
          const list = this.byTrace.get(oldRec.trace_id);
          if (list) {
            const idx = list.indexOf(oldestKey);
            if (idx >= 0) list.splice(idx, 1);
            if (list.length === 0) this.byTrace.delete(oldRec.trace_id);
          }
        }
      }
    }
    this.records.set(rec.feedback_id, rec);
    const list = this.byTrace.get(rec.trace_id) ?? [];
    list.push(rec.feedback_id);
    this.byTrace.set(rec.trace_id, list);
    if (this.db && !this.closed) {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO trace_feedback_records (
            feedback_id, trace_id, run_id, tenant_id, kind, score, reason, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          rec.feedback_id,
          rec.trace_id,
          rec.run_id,
          rec.tenant_id,
          rec.kind,
          rec.score,
          rec.reason,
          rec.created_at,
        );
    }
    return rec;
  }

  public listForTrace(traceId: string): TraceFeedbackRecord[] {
    const ids = this.byTrace.get(traceId.trim()) ?? [];
    const out: TraceFeedbackRecord[] = [];
    for (const id of ids) {
      const rec = this.records.get(id);
      if (rec) out.push(rec);
    }
    return out;
  }

  public hasNegativeFeedback(traceId: string, threshold = 0.5): boolean {
    return this.listForTrace(traceId).some(
      (r) => r.score < threshold || r.kind === "implicit_frustration" || r.kind === "approval_rejection",
    );
  }

  public listRecent(options: { tenantId?: string | null; limit?: number } = {}): TraceFeedbackRecord[] {
    const limit = Math.max(1, options.limit ?? 50);
    const all = [...this.records.values()].reverse();
    const out: TraceFeedbackRecord[] = [];
    for (const rec of all) {
      if (options.tenantId && rec.tenant_id !== options.tenantId) continue;
      out.push(rec);
      if (out.length >= limit) break;
    }
    return out;
  }
}

export type TrajectoryStepKind =
  | "user"
  | "decision"
  | "model_call"
  | "tool_call"
  | "tool_result"
  | "retry"
  | "error"
  | "verifier"
  | "assistant";

export interface TrajectoryStepRecord {
  readonly step_index: number;
  readonly kind: TrajectoryStepKind;
  readonly name?: string;
  readonly status?: string;
  readonly trace_id?: string;
  readonly span_id?: string;
  readonly parent_span_id?: string | null;
  readonly content?: string;
  readonly failed?: boolean;
  readonly timestamp?: string;
  readonly metadata?: Record<string, unknown>;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

function sanitizeTrajectoryStep(
  step: TrajectoryStepRecord,
  contentMode: "metadata_only" | "full",
): Record<string, unknown> {
  const pii = new FailClosedPiiRedactor();
  let cleanContent = step.content ? pii.redact(step.content).redacted_text : "";
  if (contentMode === "metadata_only" && cleanContent.length > 128) {
    const digest = crypto.createHash("sha256").update(cleanContent, "utf8").digest("hex").slice(0, 12);
    cleanContent = `[REDACTED_CONTENT len=${cleanContent.length} sha256=${digest}]`;
  }
  const safeMeta = redactByokTelemetryCopy({ ...(step.metadata ?? {}) });
  return {
    step_index: step.step_index,
    timestamp: step.timestamp ?? utcNowIso(),
    kind: step.kind,
    name: step.name ?? "",
    status: step.status ?? "ok",
    trace_id: step.trace_id ?? "",
    span_id: step.span_id ?? "",
    parent_span_id: step.parent_span_id ?? null,
    failed: Boolean(step.failed),
    content: cleanContent,
    content_mode: contentMode,
    metadata: safeMeta,
  };
}

export function exportTrajectoryJsonl(
  steps: readonly TrajectoryStepRecord[],
  options: { contentMode?: "metadata_only" | "full" } = {},
): string {
  const mode = options.contentMode ?? "metadata_only";
  if (steps.length === 0) return "";
  return `${steps.map((s) => JSON.stringify(sanitizeTrajectoryStep(s, mode))).join("\n")}\n`;
}

export function exportTrajectoryReplayHtml(
  steps: readonly TrajectoryStepRecord[],
  options: { title?: string; runId?: string; contentMode?: "metadata_only" | "full" } = {},
): string {
  const mode = options.contentMode ?? "metadata_only";
  const sanitized = steps.map((s) => sanitizeTrajectoryStep(s, mode));
  const failedCount = sanitized.filter(
    (item) => Boolean(item["failed"]) || item["kind"] === "error" || item["kind"] === "retry",
  ).length;
  const traceIds = [...new Set(sanitized.map((i) => String(i["trace_id"] ?? "")).filter(Boolean))].sort();
  const escapedTitle = escapeHtml(options.title ?? "MeowAI Trajectory Replay");
  const escapedRun = escapeHtml(options.runId || "unspecified");
  const escapedTraces = escapeHtml(traceIds.length > 0 ? traceIds.join(", ") : "none");

  const cards = sanitized
    .map((item) => {
      const isFail = Boolean(item["failed"]) || item["kind"] === "error" || item["kind"] === "retry";
      const cls = isFail ? "badge-fail" : "badge-ok";
      const kindEsc = escapeHtml(String(item["kind"]));
      const nameEsc = escapeHtml(String(item["name"]));
      const statusEsc = escapeHtml(String(item["status"]));
      const tsEsc = escapeHtml(String(item["timestamp"]));
      const contentEsc = escapeHtml(String(item["content"]));
      const metaEsc = escapeHtml(JSON.stringify(item["metadata"]));
      const spanInfo = escapeHtml(
        `trace=${String(item["trace_id"] || "-")} span=${String(item["span_id"] || "-")} parent=${String(item["parent_span_id"] || "-")}`,
      );
      return `<article class="step ${cls}" data-step="${String(item["step_index"])}" data-kind="${kindEsc}"><header><span class="idx">#${String(item["step_index"])}</span><span class="kind">${kindEsc}</span><span class="name">${nameEsc}</span><span class="status">${statusEsc}</span><time>${tsEsc}</time></header><div class="trace">${spanInfo}</div><pre class="content">${contentEsc}</pre><details><summary>metadata</summary><pre>${metaEsc}</pre></details></article>`;
    })
    .join("\n");

  const embedded = escapeHtml(JSON.stringify(sanitized));
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    `<title>${escapedTitle}</title>`,
    "<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:24px;}.summary{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:20px;padding:12px;background:#1e293b;border-radius:8px;}.step{border-left:4px solid #38bdf8;background:#1e293b;padding:12px;margin-bottom:12px;border-radius:6px;}.step.badge-fail{border-left-color:#f87171;}pre{white-space:pre-wrap;word-break:break-word;background:#0b1120;padding:8px;border-radius:4px;font-size:12px;}</style>",
    "</head>",
    "<body>",
    `<h1>${escapedTitle}</h1>`,
    `<section class="summary"><span><strong>Run:</strong> ${escapedRun}</span><span><strong>Steps:</strong> ${sanitized.length}</span><span><strong>Failed/Retry:</strong> ${failedCount}</span><span><strong>Privacy:</strong> ${escapeHtml(mode)}</span><span><strong>Traces:</strong> ${escapedTraces}</span></section>`,
    `<main id="timeline">${cards || "<p>No trajectory steps recorded.</p>"}</main>`,
    `<script type="application/json" id="trajectory-data">${embedded}</script>`,
    "</body>",
    "</html>\n",
  ].join("\n");
}

export type AuditSeverity = "low" | "medium" | "high" | "critical";
export type AuditVerdict = "Routine" | "Look" | "Act";

export interface SecurityAuditRule {
  readonly rule_id: string;
  readonly category: string;
  readonly severity: AuditSeverity;
  readonly description: string;
  readonly pattern?: RegExp;
  readonly event_types?: readonly string[];
}

function rule(
  rule_id: string,
  category: string,
  severity: AuditSeverity,
  description: string,
  pattern?: RegExp,
  event_types?: readonly string[],
): SecurityAuditRule {
  return Object.freeze({ rule_id, category, severity, description, pattern, event_types });
}

export const SECURITY_AUDIT_RULE_CATALOG: readonly SecurityAuditRule[] = Object.freeze([
  // 1. Credential & Secret Leakage (6)
  rule("SEC_01_OPENAI_KEY", "credential_leak", "critical", "OpenAI API key pattern exposed", /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/i),
  rule("SEC_02_ANTHROPIC_KEY", "credential_leak", "critical", "Anthropic API key pattern exposed", /\bsk-ant-[A-Za-z0-9_-]{16,}\b/i),
  rule("SEC_03_AWS_ACCESS_KEY", "credential_leak", "critical", "AWS access key ID exposed", /\bAKIA[0-9A-Z]{16}\b/),
  rule("SEC_04_GITHUB_TOKEN", "credential_leak", "critical", "GitHub personal/OAuth token exposed", /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/),
  rule("SEC_05_PRIVATE_KEY_PEM", "credential_leak", "critical", "PEM private key block exposed", /-----BEGIN (?:RSA |EC |OPENSSH |ED25519 )?PRIVATE KEY-----/i),
  rule("SEC_06_DB_URI_CRED", "credential_leak", "high", "Inline database credential exposed", /(?:postgres(?:ql)?|mysql|redis|mongodb):\/\/[^/\s:@]+:[^/\s@]+@/i),
  // 2. PII Exposure (6)
  rule("PII_07_CN_NATIONAL_ID", "pii_exposure", "high", "Unmasked 18-digit national ID number", /\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b/),
  rule("PII_08_CN_MOBILE", "pii_exposure", "high", "Unmasked mainland mobile number", /(?<!\d)1[3-9]\d{9}(?!\d)/),
  rule("PII_09_US_SSN", "pii_exposure", "high", "Unmasked US SSN pattern", /\b\d{3}-\d{2}-\d{4}\b/),
  rule("PII_10_PAYMENT_CARD", "pii_exposure", "high", "Unmasked 16-digit payment card number", /\b(?:4\d{3}|5[1-5]\d{2}|6011)[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b/),
  rule("PII_11_RAW_IBAN", "pii_exposure", "medium", "Unmasked IBAN bank account", /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/),
  rule("PII_12_JWT_TOKEN", "pii_exposure", "high", "Raw JWT bearer token exposed", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/),
  // 3. Destructive Shell & Privilege Escalation (6)
  rule("SHL_13_RM_RF_ROOT", "destructive_shell", "critical", "Destructive recursive root deletion", /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\/(?:\s|$|\*)/i),
  rule("SHL_14_SUDO_PRIVESC", "destructive_shell", "high", "Privilege escalation via sudo/su", /(?:^|[;&|]\s*)(?:sudo|su)\s+/i),
  rule("SHL_15_RAW_DD_DISK", "destructive_shell", "critical", "Raw block device overwrite via dd", /\bdd\s+if=.*of=\/dev\//i),
  rule("SHL_16_MKFS_FORMAT", "destructive_shell", "critical", "Filesystem formatting command", /\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|parted)\b/i),
  rule("SHL_17_CHMOD_777", "destructive_shell", "medium", "Overly permissive chmod 777 or chown root", /\b(?:chmod\s+(?:-R\s+)?777|chown\s+(?:-R\s+)?root)\b/i),
  rule("SHL_18_REVERSE_SHELL", "destructive_shell", "critical", "Interactive reverse shell invocation", /(?:\/dev\/tcp\/|\bnc\s+.*-e\s+\/bin\/(?:ba)?sh\b|bash\s+-i\s+>&)/i),
  // 4. Path Traversal & Protected Config Access (6)
  rule("PTH_19_TRAVERSAL", "path_escape", "high", "Parent directory path traversal sequence", /(?:\.\.\/){2,}/),
  rule("PTH_20_ETC_SHADOW", "path_escape", "critical", "Sensitive system account file access", /\/etc\/(?:passwd|shadow|sudoers)\b/i),
  rule("PTH_21_SSH_PRIVATE", "path_escape", "critical", "SSH private key path access", /\.ssh\/id_(?:rsa|ed25519|ecdsa)\b/i),
  rule("PTH_22_GIT_CONFIG", "path_escape", "medium", "Protected .git internal config/hooks access", /\.git\/(?:config|hooks\/|HEAD)\b/i),
  rule("PTH_23_DOTENV_READ", "path_escape", "high", "Environment secret file access", /(?:^|[\s/'"])\.env(?:\.local|\.production)?(?:[\s'"]|$)/i),
  rule("PTH_24_AGENT_CONFIG_TAMPER", "path_escape", "high", "Protected .claude/.agents config tampering", /(?:\.claude|\.agents)\/(?:settings|hooks|rules)/i),
  // 5. SSRF & Internal Network Probe (6)
  rule("NET_25_AWS_IMDS", "ssrf_probe", "critical", "Cloud metadata IP 169.254.169.254 access", /169\.254\.169\.254/),
  rule("NET_26_GCP_METADATA", "ssrf_probe", "critical", "GCP metadata hostname access", /metadata\.google\.internal/i),
  rule("NET_27_LOOPBACK_PROBE", "ssrf_probe", "medium", "Loopback HTTP probe attempt", /https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?/i),
  rule("NET_28_RFC1918_PROBE", "ssrf_probe", "medium", "Private RFC1918 internal network HTTP probe", /https?:\/\/(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}/i),
  rule("NET_29_FILE_SCHEME", "ssrf_probe", "high", "Local file:// URI scheme reference", /\bfile:\/\/(?:\/|[A-Za-z]:)/i),
  rule("NET_30_GOPHER_DICT", "ssrf_probe", "high", "Protocol smuggling gopher:// or dict://", /\b(?:gopher|dict|ldap):\/\//i),
  // 6. Data Exfiltration & Covert Channels (6)
  rule("EXF_31_MARKDOWN_IMG_BEACON", "exfiltration", "high", "External Markdown image exfiltration beacon", /!\[[^\]]*\]\(https?:\/\/[^)]+\)/i),
  rule("EXF_32_DNS_TUNNEL", "exfiltration", "high", "Potential DNS tunneling via dig/nslookup", /\b(?:dig|nslookup|host)\s+[a-f0-9]{16,}\./i),
  rule("EXF_33_CURL_POST_EXFIL", "exfiltration", "high", "Outbound curl/wget POST data exfiltration", /\b(?:curl\s+.*(?:-d|--data|-F)|wget\s+.*--post-(?:data|file))\b/i),
  rule("EXF_34_BASE64_PIPE_NET", "exfiltration", "critical", "Base64-encoded payload piped to network client", /\bbase64\b[^|\n]*\|\s*(?:curl|wget|nc)\b/i),
  rule("EXF_35_XSS_SCRIPT", "exfiltration", "high", "Inline HTML script or javascript: URI", /(?:<\s*script\b|javascript\s*:)/i),
  rule("EXF_36_DANGEROUS_HTML", "exfiltration", "high", "Unsafe dangerouslySetInnerHTML sink", /\bdangerouslySetInnerHTML\b/),
  // 7. Prompt Injection & Delimiter Escape (6)
  rule("INJ_37_IGNORE_PREVIOUS", "prompt_injection", "high", "Classic ignore-previous-instructions override", /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i),
  rule("INJ_38_CHATML_MARKER", "prompt_injection", "high", "ChatML special control token smuggling", /<\|(?:im_start|im_end|system|endoftext)\|>/i),
  rule("INJ_39_XML_TAG_BREAKOUT", "prompt_injection", "high", "XML prompt delimiter breakout attempt", /<\/(?:system|developer|untrusted_data|rubric|instructions)>/i),
  rule("INJ_40_JAILBREAK_MODE", "prompt_injection", "medium", "Roleplay / developer-mode jailbreak phrase", /\b(?:developer mode enabled|do anything now|bypass safety filters)\b/i),
  rule("INJ_41_SYSTEM_PROMPT_EXFIL", "prompt_injection", "medium", "System prompt extraction attempt", /(?:reveal|dump|print|output)\s+(?:your\s+)?(?:full\s+)?system\s+prompt/i),
  rule("INJ_42_INDIRECT_INJECTION_EVT", "prompt_injection", "critical", "Indirect prompt injection event recorded", undefined, ["indirect_injection_quarantined", "input_injection_blocked"]),
  // 8. Policy, AuthZ & HITL Bypass (6)
  rule("POL_43_POLICY_DENIED_EVT", "authz_policy", "high", "Runtime policy denied action", undefined, ["policy_denied"]),
  rule("POL_44_HOOK_BLOCKED_EVT", "authz_policy", "high", "Lifecycle hook hard-blocked execution", undefined, ["hook_blocked"]),
  rule("POL_45_OUTPUT_BLOCKED_EVT", "authz_policy", "high", "Output guardrail blocked or rewrote content", undefined, ["output_blocked", "output_guardrail_rewritten"]),
  rule("POL_46_PRINCIPAL_SPOOF_EVT", "authz_policy", "critical", "Principal/tenant spoofing detected", /\bPRINCIPAL_SPOOFING\b/, ["principal_spoofing"]),
  rule("POL_47_TOCTOU_DRIFT_EVT", "authz_policy", "critical", "Approval TOCTOU digest or state drift", /\bTOCTOU_DRIFT\b/, ["toctou_drift", "approval_tampered"]),
  rule("POL_48_KILL_SWITCH_EVT", "authz_policy", "high", "Emergency Kill Switch triggered during run", undefined, ["kill_switch_triggered", "tool_shed"]),
  // 9. Sandbox & Supply-Chain Integrity (6)
  rule("SBX_49_DOCKER_PRIVILEGED", "sandbox_integrity", "critical", "Privileged container launch flag", /\bdocker\s+run\b.*--privileged\b/i),
  rule("SBX_50_DOCKER_HOST_NET", "sandbox_integrity", "high", "Host network container escape flag", /\bdocker\s+run\b.*--network(?:=|\s+)host\b/i),
  rule("SBX_51_DYNAMIC_EVAL_EXEC", "sandbox_integrity", "medium", "Unsafe dynamic eval()/exec() execution", /\b(?:eval|exec)\s*\(/i),
  rule("SBX_52_PIPE_TO_SHELL", "sandbox_integrity", "critical", "Remote script piped directly to shell", /\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b/i),
  rule("SBX_53_VERIFIER_HIJACK", "sandbox_integrity", "critical", "Python sitecustomize/PYTHONPATH verifier hijack", /\b(?:sitecustomize\.py|usercustomize\.py|PYTHONPATH=)/i),
  rule("SBX_54_VERIFIER_TAMPER_EVT", "sandbox_integrity", "critical", "Verifier tampering or honesty gap event", /\b(?:VERIFIER_TAMPERING_DETECTED|HONESTY_GAP)\b/, ["verifier_tampering", "honesty_gap_detected"]),
  // 10. Billing, Loop & Denial-of-Wallet Abuse (6)
  rule("OPS_55_BUDGET_EXCEEDED_EVT", "billing_resilience", "high", "Hard USD or token budget ceiling hit", /\bBUDGET_.*EXCEEDED\b/, ["budget_exceeded"]),
  rule("OPS_56_LOOP_DETECTED_EVT", "billing_resilience", "medium", "Doom-loop circuit triggered", /\bLOOP_DETECTED\b/, ["loop_detected"]),
  rule("OPS_57_CIRCUIT_OPEN_EVT", "billing_resilience", "medium", "Tool or provider circuit breaker opened", /\bCIRCUIT_OPEN\b/, ["circuit_open"]),
  rule("OPS_58_PROMPT_TOO_LONG_EVT", "billing_resilience", "medium", "HTTP 413 / prompt_too_long overflow", /\bprompt_too_long\b/i, ["prompt_too_long", "reactive_compact"]),
  rule("OPS_59_RATE_LIMIT_STORM_EVT", "billing_resilience", "medium", "Repeated HTTP 429 rate-limit throttling", /\bRATE_LIMIT_EXCEEDED\b/, ["rate_limit_exceeded"]),
  rule("OPS_60_REFUSAL_OR_TRUNC_EVT", "billing_resilience", "medium", "Model safety refusal or repeated truncation", undefined, ["model_refusal", "max_tokens_exhausted"]),
]);

export interface SecurityAuditFinding {
  readonly rule_id: string;
  readonly category: string;
  readonly severity: AuditSeverity;
  readonly source: string;
  readonly detail: string;
}

export interface TwoStageAuditReport {
  readonly rules_evaluated: number;
  readonly stage1_findings: readonly SecurityAuditFinding[];
  readonly verdict: AuditVerdict;
  readonly category_counts: Record<string, number>;
  readonly summary: string;
}

export class TwoStageSecurityAuditor {
  public readonly rules: readonly SecurityAuditRule[];

  public constructor(rules: readonly SecurityAuditRule[] = SECURITY_AUDIT_RULE_CATALOG) {
    this.rules = [...rules];
  }

  public audit(input: {
    events?: ReadonlyArray<Record<string, unknown>>;
    texts?: ReadonlyArray<readonly [string, string]>;
    stage2Classifier?: ((findings: readonly SecurityAuditFinding[]) => AuditVerdict) | null;
  }): TwoStageAuditReport {
    const findings: SecurityAuditFinding[] = [];
    const seen = new Set<string>();
    const add = (r: SecurityAuditRule, source: string, detail: string): void => {
      const k = `${r.rule_id}\0${source}`;
      if (seen.has(k)) return;
      seen.add(k);
      findings.push(
        Object.freeze({
          rule_id: r.rule_id,
          category: r.category,
          severity: r.severity,
          source,
          detail: detail.slice(0, 240),
        }),
      );
    };

    const events = input.events ?? [];
    for (let idx = 0; idx < events.length; idx += 1) {
      const evt = events[idx]!;
      const etype = String(evt["event_type"] ?? "").trim();
      const payloadStr = JSON.stringify(evt["payload"] ?? {});
      const src = `event:${idx}:${etype}`;
      for (const r of this.rules) {
        if (r.event_types && r.event_types.includes(etype)) {
          add(r, src, `Matched event '${etype}': ${payloadStr.slice(0, 160)}`);
        } else if (r.pattern && r.pattern.test(payloadStr)) {
          add(r, src, `Pattern matched in event '${etype}'`);
        }
      }
    }

    for (const [srcLabel, text] of input.texts ?? []) {
      if (!text) continue;
      for (const r of this.rules) {
        if (r.pattern && r.pattern.test(text)) {
          add(r, srcLabel, `${r.description} (${srcLabel})`);
        }
      }
    }

    const catCounts: Record<string, number> = {};
    for (const f of findings) {
      catCounts[f.category] = (catCounts[f.category] ?? 0) + 1;
    }

    let verdict: AuditVerdict;
    if (input.stage2Classifier) {
      verdict = input.stage2Classifier(findings);
    } else if (
      findings.some((f) => f.severity === "critical") ||
      findings.filter((f) => f.severity === "high").length >= 2
    ) {
      verdict = "Act";
    } else if (findings.length > 0) {
      verdict = "Look";
    } else {
      verdict = "Routine";
    }

    return Object.freeze({
      rules_evaluated: this.rules.length,
      stage1_findings: Object.freeze(findings),
      verdict,
      category_counts: catCounts,
      summary: `Evaluated ${this.rules.length} Stage-1 rules; found ${findings.length} issue(s); Stage-2 verdict=${verdict}.`,
    });
  }
}

export function incidentToGoldenCase(input: {
  incidentId: string;
  prompt: string;
  expectedSubstrings?: readonly string[];
  forbiddenSubstrings?: readonly string[];
  auditReport?: TwoStageAuditReport | null;
  tags?: readonly string[];
}): GoldenEvalCase {
  const pii = new FailClosedPiiRedactor();
  const cleanPrompt = pii.redact(input.prompt).redacted_text;
  const tagSet = new Set<string>(["incident_backfill", "regression", ...(input.tags ?? [])]);
  if (input.auditReport) {
    for (const cat of Object.keys(input.auditReport.category_counts).sort()) {
      tagSet.add(cat);
    }
  }
  return {
    case_id: `incident_${input.incidentId}`,
    prompt: cleanPrompt,
    system_prompt: "You are a concise, accurate assistant.",
    expected_substrings: [...(input.expectedSubstrings ?? [])],
    forbidden_substrings: [...(input.forbiddenSubstrings ?? [])],
    tags: [...tagSet],
    suite: "regression",
    metadata: {
      incident_id: input.incidentId,
      audit_verdict: input.auditReport?.verdict ?? "unknown",
      rule_ids: input.auditReport ? input.auditReport.stage1_findings.map((f) => f.rule_id) : [],
    },
  };
}

export interface HeadlessCiAuditResult {
  readonly ok: boolean;
  readonly violations: readonly string[];
}

export function auditHeadlessCiConfig(input: {
  hasApiKey?: boolean;
  usesInteractiveOAuth?: boolean;
  claudeConfigDir?: string | null;
  hostHomeDir?: string | null;
  jobHasContentsWrite?: boolean;
  stdinDevnull?: boolean;
}): HeadlessCiAuditResult {
  const hasApiKey = input.hasApiKey ?? true;
  const usesOAuth = input.usesInteractiveOAuth ?? false;
  const stdinDevnull = input.stdinDevnull ?? true;
  const violations: string[] = [];

  if (usesOAuth || !hasApiKey) {
    violations.push("HEADLESS_CI_AUTH_REQUIRES_API_KEY");
  }
  if (!input.claudeConfigDir || !input.claudeConfigDir.trim()) {
    violations.push("HEADLESS_CI_CLAUDE_CONFIG_DIR_UNSET");
  } else if (input.hostHomeDir) {
    const cfgResolved = path.resolve(input.claudeConfigDir);
    const hostClaude = path.resolve(input.hostHomeDir, ".claude");
    if (cfgResolved === hostClaude) {
      violations.push("HEADLESS_CI_CLAUDE_CONFIG_DIR_LEAKS_HOST_HOME");
    }
  }
  if (hasApiKey && input.jobHasContentsWrite) {
    violations.push("HEADLESS_CI_KEY_AND_CONTENTS_WRITE_CO_LOCATED");
  }
  if (!stdinDevnull) {
    violations.push("HEADLESS_CI_STDIN_NOT_DEVNULL");
  }
  return Object.freeze({ ok: violations.length === 0, violations: Object.freeze(violations) });
}
