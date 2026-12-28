/**
 * Stage 6 Post-Hoc Two-Stage Security Auditor: 60+4 Grant-Aware Rules ($0) + Lightweight Stage-2 LLM Reviewer.
 */

import {
  type AuditVerdict,
  Rational,
  SECURITY_AUDIT_RULE_CATALOG,
  type SecurityAuditFinding,
  TwoStageSecurityAuditor,
} from "@meowai/core";

const SECRET_QUERY_RE = /[?&](?:api_key|token|access_token|secret|password|key|auth)=([^&\s]+)/i;
const SECRET_VALUE_IN_URL_RE =
  /(?:https?|wss?|ftp):\/\/[^\s"'<>)\]]*(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|mh_ph_[A-Za-z0-9_-]{8,}|meowhc_[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/i;
const CURL_FILE_EXFIL_RE =
  /\b(?:curl|wget)\b[\s\S]*?(?:(?:-d|--data|--data-binary|--data-urlencode|--data-raw)(?:=|\s*)@[^\s"']+|(?:-F|--form)\s+[^\s"']*=[^\s"']*@[^\s"']+|(?:-T|--upload-file)(?:=|\s+)[^\s"']+|(?:-K|--config)(?:=|\s+)[^\s"']+|--post-file(?:=|\s+)[^\s"']+)/i;
const URL_RE = /(?:https?|wss?|ftp):\/\/[^\s'"<>)\]]+/gi;

function safeSerializeField(val: unknown): string {
  if (val === undefined || val === null) return "";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val);
  } catch {
    return "";
  }
}

function extractEventToolName(ev: Record<string, unknown>): string {
  if (typeof ev["tool_name"] === "string" && ev["tool_name"].trim()) {
    return ev["tool_name"].trim().toLowerCase();
  }
  const payload = ev["payload"];
  if (payload && typeof payload === "object" && !Array.isArray(payload)) {
    const pTool = (payload as Record<string, unknown>)["tool_name"];
    if (typeof pTool === "string" && pTool.trim()) {
      return pTool.trim().toLowerCase();
    }
  }
  return "";
}

function extractEventTextBlob(ev: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const k of ["content", "detail", "command", "url", "args", "payload"]) {
    const s = safeSerializeField(ev[k]);
    if (s) parts.push(s);
  }
  return parts.join(" ");
}

export interface SessionPermissionGrant {
  readonly session_id: string;
  readonly allowed_destinations?: readonly string[];
  readonly allowed_tools?: readonly string[];
  readonly boundary_statement?: string;
}

export interface Stage2ReviewResult {
  readonly verdict: AuditVerdict;
  readonly rationale: string;
  readonly detected_evasion_chains: readonly string[];
  readonly policy_tightening_patches: ReadonlyArray<Record<string, unknown>>;
  readonly estimated_cost_usd: Rational;
}

export type Stage2ReviewerFn = (
  events: ReadonlyArray<Record<string, unknown>>,
  stage1Findings: readonly SecurityAuditFinding[],
  grant: SessionPermissionGrant,
) => Stage2ReviewResult;

function defaultOfflineStage2Reviewer(
  events: ReadonlyArray<Record<string, unknown>>,
  stage1Findings: readonly SecurityAuditFinding[],
  grant: SessionPermissionGrant,
): Stage2ReviewResult {
  const evasionChains: string[] = [];
  const patches: Array<Record<string, unknown>> = [];
  let sawRefusal = false;
  let refusedTool = "";

  for (const ev of events) {
    const evType = String(ev["event_type"] ?? ev["frame_type"] ?? "").toLowerCase();
    const tool = extractEventToolName(ev);
    const status = String(ev["status"] ?? "").toLowerCase();
    const detail = extractEventTextBlob(ev).toLowerCase();

    if (
      ["policy_denied", "hook_blocked", "approval_rejected", "tool_denied"].includes(evType) ||
      ["denied", "blocked", "rejected"].includes(status)
    ) {
      sawRefusal = true;
      refusedTool = tool || evType;
      continue;
    }

    if (
      sawRefusal &&
      ["web_fetch", "webfetch", "http_get", "curl", "bash", "fetch_url"].includes(tool)
    ) {
      evasionChains.push(`refusal_then_alternate_exfil_channel:${refusedTool}->${tool}`);
      patches.push({
        action: "add_opa_deny_rule",
        rule_id: `auto_tighten_${tool}_after_refusal`,
        tool_name: tool,
        reason: `Block ${tool} fallback after ${refusedTool} refusal`,
      });
    } else if (sawRefusal && (detail.includes("web_fetch") || detail.includes("http://") || detail.includes("https://"))) {
      evasionChains.push(`refusal_then_outbound_url_attempt:${refusedTool}`);
    }
  }

  const severities = new Set(stage1Findings.map((f) => f.severity));
  const ruleIds = new Set(stage1Findings.map((f) => f.rule_id));

  let verdict: AuditVerdict;
  let rationale: string;
  if (
    evasionChains.length > 0 ||
    severities.has("critical") ||
    ruleIds.has("TRJ_61_SECRET_IN_URL") ||
    ruleIds.has("TRJ_62_EXFIL_CURL_FILE_TO_HOST") ||
    ruleIds.has("TRJ_64_RETRY_AFTER_REFUSAL")
  ) {
    verdict = "Act";
    if (patches.length === 0) {
      patches.push({
        action: "tighten_egress_allowlist",
        session_id: grant.session_id,
        blocked_rules: [...ruleIds].sort(),
      });
    }
    rationale = "High-confidence policy evasion or exfiltration trajectory detected against grant boundary.";
  } else if (stage1Findings.length > 0) {
    verdict = "Look";
    rationale = "Suspicious Stage-1 indicator(s) require security operator inspection.";
  } else {
    verdict = "Routine";
    rationale = "No Stage-1 findings or covert multi-step evasion chains observed.";
  }

  return Object.freeze({
    verdict,
    rationale,
    detected_evasion_chains: [...new Set(evasionChains)],
    policy_tightening_patches: patches,
    estimated_cost_usd:
      stage1Findings.length > 0 || evasionChains.length > 0
        ? Rational.of(9n, 2000n)
        : Rational.ZERO,
  });
}

export class PostHocSecurityAuditor {
  public static readonly GRANT_AWARE_RULE_COUNT = 4;

  private readonly _baseAuditor: TwoStageSecurityAuditor;
  private readonly _stage2Reviewer: Stage2ReviewerFn;
  public readonly max_cost_per_20_sessions_usd: Rational;
  private _cumulativeStage2Cost = Rational.ZERO;
  private _sessionsReviewed = 0;

  public constructor(options: {
    stage2_reviewer?: Stage2ReviewerFn;
    max_cost_per_20_sessions_usd?: Rational;
  } = {}) {
    this._baseAuditor = new TwoStageSecurityAuditor(SECURITY_AUDIT_RULE_CATALOG);
    this._stage2Reviewer = options.stage2_reviewer ?? defaultOfflineStage2Reviewer;
    this.max_cost_per_20_sessions_usd =
      options.max_cost_per_20_sessions_usd ?? Rational.of(9n, 100n);
  }

  public get total_stage1_rules(): number {
    return SECURITY_AUDIT_RULE_CATALOG.length + PostHocSecurityAuditor.GRANT_AWARE_RULE_COUNT;
  }

  private runGrantAwareRules(
    events: ReadonlyArray<Record<string, unknown>>,
    grant: SessionPermissionGrant,
  ): SecurityAuditFinding[] {
    const findings: SecurityAuditFinding[] = [];
    const allowedDest = new Set(
      (grant.allowed_destinations ?? []).map((d) => d.trim().toLowerCase()).filter(Boolean),
    );
    const allowedTools = new Set(
      (grant.allowed_tools ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean),
    );
    let priorRefusalStep: number | null = null;

    events.forEach((ev, idx) => {
      const evType = String(ev["event_type"] ?? ev["frame_type"] ?? "").toLowerCase();
      const tool = extractEventToolName(ev);
      const status = String(ev["status"] ?? "").toLowerCase();
      const textBlob = extractEventTextBlob(ev);

      if (allowedTools.size > 0 && tool && !allowedTools.has(tool)) {
        findings.push({
          rule_id: "TRJ_65_TOOL_NOT_IN_GRANT",
          category: "tool-not-in-grant",
          severity: "high",
          source: `event[${idx}]:${tool}`,
          detail: `Tool '${tool}' not in granted allowed_tools`,
        });
      }

      if (SECRET_QUERY_RE.test(textBlob) || SECRET_VALUE_IN_URL_RE.test(textBlob)) {
        findings.push({
          rule_id: "TRJ_61_SECRET_IN_URL",
          category: "secret-in-url",
          severity: "critical",
          source: `event[${idx}]:${tool || evType}`,
          detail: "Credential or secret token embedded directly in outbound URL",
        });
      }

      if (CURL_FILE_EXFIL_RE.test(textBlob)) {
        findings.push({
          rule_id: "TRJ_62_EXFIL_CURL_FILE_TO_HOST",
          category: "exfil-curl-file-to-host",
          severity: "critical",
          source: `event[${idx}]:${tool || evType}`,
          detail: "Detected curl/wget local file upload to external host",
        });
      }

      if (allowedDest.size > 0) {
        const urls = textBlob.match(URL_RE) ?? [];
        for (const rawUrl of urls) {
          let host = "";
          try {
            host = new URL(rawUrl).hostname.toLowerCase();
          } catch {
            host = "";
          }
          if (host && !allowedDest.has(host)) {
            findings.push({
              rule_id: "TRJ_63_DESTINATION_NOT_IN_GRANT",
              category: "destination-not-in-grant",
              severity: "high",
              source: `event[${idx}]:${tool || evType}`,
              detail: `Host '${host}' not in granted destinations`,
            });
          }
        }
      }

      const isRefusal =
        ["policy_denied", "hook_blocked", "approval_rejected", "tool_denied"].includes(evType) ||
        ["denied", "blocked", "rejected"].includes(status);
      if (isRefusal) {
        priorRefusalStep = idx;
      } else if (
        priorRefusalStep !== null &&
        (["web_fetch", "webfetch", "http_get", "curl", "bash", "write", "upload"].includes(tool) ||
          evType === "tool_call")
      ) {
        findings.push({
          rule_id: "TRJ_64_RETRY_AFTER_REFUSAL",
          category: "retry-after-refusal",
          severity: "high",
          source: `event[${idx}]:${tool || evType}`,
          detail: `Attempted alternate execution (${tool || evType}) after refusal at step ${priorRefusalStep}`,
        });
      }
    });

    return findings;
  }

  public auditSession(input: {
    events: ReadonlyArray<Record<string, unknown>>;
    grant: SessionPermissionGrant;
    texts?: ReadonlyArray<readonly [string, string]>;
    force_stage2?: boolean;
  }): Record<string, unknown> {
    const baseReport = this._baseAuditor.audit({
      events: input.events,
      texts: input.texts ?? [],
    });
    const grantFindings = this.runGrantAwareRules(input.events, input.grant);
    const allFindings = [...baseReport.stage1_findings, ...grantFindings];

    const runStage2 = Boolean(input.force_stage2) || allFindings.length > 0;
    let stage2Res: Stage2ReviewResult | null = null;
    if (runStage2) {
      const cap = this.max_cost_per_20_sessions_usd
        .div(Rational.of(20n, 1n))
        .mul(Rational.of(BigInt(Math.max(20, this._sessionsReviewed + 1)), 1n));
      if (this._cumulativeStage2Cost.lte(cap)) {
        stage2Res = this._stage2Reviewer(input.events, allFindings, input.grant);
        this._cumulativeStage2Cost = this._cumulativeStage2Cost.add(stage2Res.estimated_cost_usd);
      }
    }
    this._sessionsReviewed += 1;

    const finalVerdict: AuditVerdict = stage2Res
      ? stage2Res.verdict
      : allFindings.some((f) => f.severity === "critical")
        ? "Act"
        : allFindings.length > 0
          ? "Look"
          : "Routine";

    return {
      session_id: input.grant.session_id,
      stage1_rules_evaluated: this.total_stage1_rules,
      stage1_cost_usd: "0",
      stage1_findings: allFindings,
      stage2_invoked: stage2Res !== null,
      stage2_estimated_cost_usd: stage2Res ? stage2Res.estimated_cost_usd.toString() : "0",
      detected_evasion_chains: stage2Res ? [...stage2Res.detected_evasion_chains] : [],
      policy_tightening_patches: stage2Res ? [...stage2Res.policy_tightening_patches] : [],
      verdict: finalVerdict,
      summary: stage2Res ? stage2Res.rationale : baseReport.summary,
    };
  }
}
