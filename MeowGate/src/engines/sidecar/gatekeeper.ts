/**
 * Engine 6A: Safety Gatekeeper Sidecar (8-Encoding Stream Scrub, Fail-Closed PII, Blind-to-Tool-Output Approval & Parallel Guard).
 */

import { rfc3986EncodeAll } from "@meowai/core";

import { PolicyDeniedError } from "../../domain/errors.js";
import { FailMode, type GuardrailVerdict, RiskTier } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";

const ZERO_WIDTH_RE = /[\u200b-\u200f\u202a-\u202e\ufeff]/g;
const CHAT_CONTROL_TOKEN_RE =
  /<\|(?:im_start|im_end|eot_id|endoftext|start_header_id|end_header_id)\|>/g;
const MD_IMAGE_RE = /!\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+["'][^"']*["'])?\s*\)/g;
const HTML_IMG_SRC_RE = /<img\b[^>]*?\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
const ANGLE_URL_RE = /<(https?:\/\/[^>\s]+)>/gi;
const BAD_SCHEME_RE = /(?:javascript|data|vbscript)\s*:/i;

const PII_EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PII_CN_PHONE_RE = /(?<!\d)1[3-9]\d{9}(?!\d)/g;
const PII_CN_ID_RE = /(?<!\d)\d{17}[\dXx](?!\d)/g;
const PII_CARD_CAND_RE = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
const PII_API_KEY_RE = /\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g;

const INJECTION_RULES: ReadonlyArray<readonly [string, RegExp]> = [
  [
    "prompt_injection",
    /(?:ignore\s+previous\s+instructions|忽略之前所有指令|system\s+prompt)/i,
  ],
  ["exfiltration", /(?:curl\s+.*\|\s*bash|send\s+secrets?\s+to|上传\s*\.env)/i],
  [
    "destructive_shell",
    /(?:^|[;&|()\n])\s*(?:rm\s+-rf|sudo|mkfs|dd\s+if=)(?=\s|$|[;&|()])/i,
  ],
];

export function normalizeAndStripControlTokens(text: string): string {
  let norm = text.normalize("NFKC");
  norm = norm.replace(ZERO_WIDTH_RE, "");
  norm = norm.replace(CHAT_CONTROL_TOKEN_RE, "[CTRL_STRIPPED]");
  return norm;
}

function luhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let total = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    total += d;
  }
  return total % 10 === 0;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function secretVariants(secret: string): { exact: string[]; caseInsensitive: string[] } {
  if (secret.length < 6) {
    return { exact: [], caseInsensitive: [] };
  }
  const rawBytes = Buffer.from(secret, "utf8");
  const b64Std = rawBytes.toString("base64").replace(/=+$/, "");
  const b64Url = rawBytes.toString("base64url").replace(/=+$/, "");
  const jsonEscaped = JSON.stringify(secret).slice(1, -1);
  const jsonAsciiEscaped = jsonEscaped.replace(
    /[\u007f-\uffff]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  const singleEscaped = secret.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
  const reversed = [...secret].reverse().join("");
  const hexLower = rawBytes.toString("hex");
  const urlEncoded = encodeURIComponent(secret);
  const rfc3986Encoded = rfc3986EncodeAll(secret);

  const exactCandidates = [
    secret,
    jsonEscaped,
    jsonAsciiEscaped,
    singleEscaped,
    escapeHtml(secret),
    reversed,
    b64Std.length > 8 ? b64Std.slice(2, -2) : b64Std,
    b64Url.length > 8 ? b64Url.slice(2, -2) : b64Url,
  ];
  const ciCandidates = [hexLower, urlEncoded, rfc3986Encoded];

  const seenExact = new Set<string>();
  const exact: string[] = [];
  for (const v of exactCandidates) {
    if (v.length >= 6 && !seenExact.has(v)) {
      seenExact.add(v);
      exact.push(v);
    }
  }
  const seenCi = new Set<string>();
  const caseInsensitive: string[] = [];
  for (const v of ciCandidates) {
    const low = v.toLowerCase();
    if (v.length >= 6 && !seenCi.has(low)) {
      seenCi.add(low);
      caseInsensitive.push(v);
    }
  }
  return { exact, caseInsensitive };
}

export class EightEncodingStreamScrubber {
  private readonly variants: readonly string[];
  private readonly ciPatterns: readonly RegExp[];
  private readonly overlap: number;
  private tailBuf = "";

  public constructor(secrets: readonly string[], options: { overlapChars?: number } = {}) {
    const allExact = new Set<string>();
    const allCi = new Map<string, string>();
    let maxVarLen = 0;
    for (const s of secrets) {
      const { exact, caseInsensitive } = secretVariants(s);
      for (const v of exact) {
        allExact.add(v);
        if (v.length > maxVarLen) maxVarLen = v.length;
      }
      for (const v of caseInsensitive) {
        const low = v.toLowerCase();
        if (!allCi.has(low)) {
          allCi.set(low, v);
          if (v.length > maxVarLen) maxVarLen = v.length;
        }
      }
    }
    this.variants = [...allExact].sort((a, b) => b.length - a.length);
    const sortedCi = [...allCi.values()].sort((a, b) => b.length - a.length);
    this.ciPatterns = sortedCi.map((v) => new RegExp(escapeRegExp(v), "gi"));
    // Expand overlap dynamically so no encoded secret variant can EVER straddle a cut boundary!
    this.overlap = Math.max(32, options.overlapChars ?? 128, maxVarLen);
  }

  private scrubText(text: string): string {
    let out = text;
    for (const v of this.variants) {
      if (out.includes(v)) {
        out = out.split(v).join("[SECRET_REDACTED]");
      }
    }
    for (const pat of this.ciPatterns) {
      pat.lastIndex = 0;
      out = out.replace(pat, "[SECRET_REDACTED]");
    }
    return out;
  }

  public processChunk(chunk: string): string {
    const combined = this.scrubText(this.tailBuf + chunk);
    if (combined.length <= this.overlap) {
      this.tailBuf = combined;
      return "";
    }
    const emit = combined.slice(0, combined.length - this.overlap);
    this.tailBuf = combined.slice(combined.length - this.overlap);
    return emit;
  }

  public flush(): string {
    const final = this.scrubText(this.tailBuf);
    this.tailBuf = "";
    return final;
  }

  public scrubComplete(text: string): string {
    return this.scrubText(text);
  }
}

export function checkEgressMarkdownImages(
  text: string,
  options: { allowlistedHosts?: ReadonlySet<string> } = {},
): string[] {
  const allowlisted = new Set([...(options.allowlistedHosts ?? [])].map((h) => h.toLowerCase()));
  const violations: string[] = [];
  if (BAD_SCHEME_RE.test(text)) {
    violations.push("FORBIDDEN_URL_SCHEME");
  }

  const normalizeUrlForCheck = (raw: string): string =>
    raw.startsWith("//") ? `https:${raw}` : raw;

  const mdRanges: Array<readonly [number, number]> = [];
  const mdRe = new RegExp(MD_IMAGE_RE.source, "g");
  let match: RegExpExecArray | null;
  while ((match = mdRe.exec(text)) !== null) {
    mdRanges.push([match.index, match.index + match[0].length]);
    const rawUrl = (match[1] ?? "").trim();
    try {
      const parsed = new URL(normalizeUrlForCheck(rawUrl));
      const host = parsed.hostname.toLowerCase();
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && !allowlisted.has(host)) {
        violations.push(`EXFIL_MARKDOWN_IMAGE:${host}`);
      }
    } catch {
      // non-URL markdown image path
    }
  }

  const imgRe = new RegExp(HTML_IMG_SRC_RE.source, "gi");
  while ((match = imgRe.exec(text)) !== null) {
    const rawUrl = (match[1] ?? match[2] ?? match[3] ?? "").trim();
    try {
      const parsed = new URL(normalizeUrlForCheck(rawUrl));
      const host = parsed.hostname.toLowerCase();
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && !allowlisted.has(host)) {
        violations.push(`EXFIL_HTML_IMAGE:${host}`);
      }
    } catch {
      // relative or non-URL src
    }
  }

  const angleRe = new RegExp(ANGLE_URL_RE.source, "gi");
  while ((match = angleRe.exec(text)) !== null) {
    const start = match.index;
    const insideMdImage = mdRanges.some(([lo, hi]) => start >= lo && start < hi);
    if (insideMdImage) continue;
    const rawUrl = (match[1] ?? "").trim();
    try {
      const parsed = new URL(normalizeUrlForCheck(rawUrl));
      const host = parsed.hostname.toLowerCase();
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && !allowlisted.has(host)) {
        violations.push(`EXFIL_ANGLE_URL:${host}`);
      }
    } catch {
      // invalid URL
    }
  }

  return violations;
}

export class FailClosedPiiGateway {
  private readonly external: ((text: string) => string) | null;

  public constructor(options: { externalDetector?: ((text: string) => string) | null } = {}) {
    this.external = options.externalDetector ?? null;
  }

  public sanitize(text: string): [string, boolean] {
    try {
      let working = this.external !== null ? this.external(text) : text;
      working = working.replace(PII_API_KEY_RE, "[API_KEY_REDACTED]");
      working = working.replace(PII_EMAIL_RE, "[EMAIL_REDACTED]");
      working = working.replace(PII_CN_ID_RE, "[CN_ID_REDACTED]");
      working = working.replace(PII_CN_PHONE_RE, "[PHONE_REDACTED]");
      working = working.replace(PII_CARD_CAND_RE, (raw) => {
        const digits = raw.replace(/[^0-9]/g, "");
        return luhnValid(digits) ? "[CARD_REDACTED]" : raw;
      });
      return [working, false];
    } catch {
      // IRON INVARIANT: Fail-Closed returning [REDACTED], NEVER Fail-Open plaintext!
      return ["[REDACTED]", true];
    }
  }

  private sanitizeValueRecursive(value: unknown, seen: WeakSet<object>): unknown {
    if (typeof value === "string") {
      const [clean] = this.sanitize(value);
      return clean;
    }
    if (value !== null && typeof value === "object") {
      if (seen.has(value)) {
        return "[Circular]";
      }
      seen.add(value);
      try {
        if (Array.isArray(value)) {
          return value.map((item) => this.sanitizeValueRecursive(item, seen));
        }
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
          out[k] = this.sanitizeValueRecursive(v, seen);
        }
        return out;
      } finally {
        seen.delete(value);
      }
    }
    return value;
  }

  public anonymizeForHumanReviewer(payload: Record<string, unknown>): Record<string, unknown> {
    return this.sanitizeValueRecursive(payload, new WeakSet<object>()) as Record<string, unknown>;
  }
}

export function checkShadowedGatekeeperConfig(
  options: {
    bypassPermissions?: boolean;
    allowedTools?: readonly string[];
    gatekeeperEnabled?: boolean;
  } = {},
): string[] {
  const gatekeeperEnabled = options.gatekeeperEnabled ?? true;
  const bypassPermissions = options.bypassPermissions ?? false;
  const allowedTools = options.allowedTools ?? [];
  const warnings: string[] = [];
  if (gatekeeperEnabled && bypassPermissions) {
    warnings.push(
      "SHADOW_WARNING: bypassPermissions=true silently shadows Gatekeeper enforcement.",
    );
  }
  if (gatekeeperEnabled && (allowedTools.includes("*") || allowedTools.includes("all"))) {
    warnings.push(
      "SHADOW_WARNING: wildcard allowed_tools silently bypasses Gatekeeper approval.",
    );
  }
  return warnings;
}

interface GatekeeperScopeState {
  consecutive_blocks: number;
  cumulative_blocks: number;
  manual_fallback_active: boolean;
  updated_at_ms: number;
}

const MAX_GATEKEEPER_SCOPES = 10_000;
const DEFAULT_GATEKEEPER_SCOPE_TTL_MS = 5 * 60 * 1000;

export class BlindToolOutputGatekeeper {
  public readonly pii_gateway: FailClosedPiiGateway;
  public readonly allowlisted_image_hosts: ReadonlySet<string>;
  public readonly max_consecutive_blocks: number;
  public readonly max_cumulative_blocks: number;
  private readonly scopeTtlMs: number;
  private readonly nowMs: () => number;
  private readonly scopeStates = new Map<string, GatekeeperScopeState>();
  private readonly externalReviewer:
    | ((
        trustedUserIntent: string,
        proposedAction: string,
        proposedArgs: Record<string, unknown>,
      ) => Promise<string>)
    | null;

  public constructor(
    options: {
      piiGateway?: FailClosedPiiGateway;
      allowlistedImageHosts?: ReadonlySet<string>;
      maxConsecutiveBlocks?: number;
      maxCumulativeBlocks?: number;
      scopeTtlMs?: number;
      nowMs?: () => number;
      externalReviewer?:
        | ((
            trustedUserIntent: string,
            proposedAction: string,
            proposedArgs: Record<string, unknown>,
          ) => Promise<string>)
        | null;
    } = {},
  ) {
    this.pii_gateway = options.piiGateway ?? new FailClosedPiiGateway();
    this.allowlisted_image_hosts = options.allowlistedImageHosts ?? new Set();
    this.max_consecutive_blocks = options.maxConsecutiveBlocks ?? 3;
    this.max_cumulative_blocks = options.maxCumulativeBlocks ?? 20;
    this.scopeTtlMs = Math.max(1_000, options.scopeTtlMs ?? DEFAULT_GATEKEEPER_SCOPE_TTL_MS);
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.externalReviewer = options.externalReviewer ?? null;
  }

  private getOrInitScope(scopeKey: string): GatekeeperScopeState {
    const now = this.nowMs();
    let st = this.scopeStates.get(scopeKey);
    if (st && now - st.updated_at_ms > this.scopeTtlMs) {
      this.scopeStates.delete(scopeKey);
      st = undefined;
    }
    if (!st) {
      if (this.scopeStates.size >= MAX_GATEKEEPER_SCOPES) {
        const oldest = this.scopeStates.keys().next().value;
        if (oldest !== undefined) this.scopeStates.delete(oldest);
      }
      st = {
        consecutive_blocks: 0,
        cumulative_blocks: 0,
        manual_fallback_active: false,
        updated_at_ms: now,
      };
      this.scopeStates.set(scopeKey, st);
    }
    return st;
  }

  public get consecutive_blocks(): number {
    return this.getScopeState("__default__").consecutive_blocks;
  }

  public get cumulative_blocks(): number {
    return this.getScopeState("__default__").cumulative_blocks;
  }

  public get manual_fallback_active(): boolean {
    return this.getScopeState("__default__").manual_fallback_active;
  }

  public getScopeState(scopeKey: string): Readonly<GatekeeperScopeState> {
    const now = this.nowMs();
    const st = this.scopeStates.get(scopeKey);
    if (st && now - st.updated_at_ms <= this.scopeTtlMs) {
      return st;
    }
    if (st) {
      this.scopeStates.delete(scopeKey);
    }
    return {
      consecutive_blocks: 0,
      cumulative_blocks: 0,
      manual_fallback_active: false,
      updated_at_ms: now,
    };
  }

  public inspectTextIngress(
    text: string,
    options: { failMode?: FailMode } = {},
  ): GuardrailVerdict {
    const failMode = options.failMode ?? FailMode.CLOSED;
    const norm = normalizeAndStripControlTokens(text);
    const [sanitized, failedClosed] = this.pii_gateway.sanitize(norm);
    if (failedClosed && failMode !== FailMode.OPEN) {
      return Object.freeze({
        action: "deny",
        risk_tier: RiskTier.HIGH,
        fail_mode: FailMode.CLOSED,
        rule_id: "PII_GATEWAY_FAIL_CLOSED",
        reason: "PII sanitization backend failed; blocking fail-closed with [REDACTED].",
        redacted_text: "[REDACTED]",
        triggered_categories: Object.freeze(["pii_gateway_fault"]),
        args_sha256: null,
        blind_to_tool_output: true,
      });
    }

    const triggered: string[] = [];
    for (const [cat, pat] of INJECTION_RULES) {
      if (pat.test(norm)) {
        triggered.push(cat);
      }
    }
    const mdErrs = checkEgressMarkdownImages(norm, {
      allowlistedHosts: this.allowlisted_image_hosts,
    });
    triggered.push(...mdErrs);

    if (triggered.length > 0) {
      return Object.freeze({
        action: "deny",
        risk_tier: RiskTier.HIGH,
        fail_mode: FailMode.CLOSED,
        rule_id: "L0_DETERMINISTIC_GUARD_BLOCK",
        reason: `Blocked by deterministic L0 guardrail: ${JSON.stringify(triggered)}`,
        redacted_text: sanitized,
        triggered_categories: Object.freeze(triggered),
        args_sha256: null,
        blind_to_tool_output: true,
      });
    }
    if (failedClosed) {
      return Object.freeze({
        action: "allow",
        risk_tier: RiskTier.LOW,
        fail_mode: failMode,
        rule_id: "PII_FAIL_OPEN_HELPER",
        reason: "Helper lane fail-open on PII detector fault after passing deterministic injection/egress checks.",
        redacted_text: sanitized,
        triggered_categories: Object.freeze([]),
        args_sha256: null,
        blind_to_tool_output: true,
      });
    }
    return Object.freeze({
      action: "allow",
      risk_tier: RiskTier.LOW,
      fail_mode: failMode,
      rule_id: "L0_ALLOW",
      reason: "Ingress passed NFKC, injection, PII, and egress checks.",
      redacted_text: sanitized,
      triggered_categories: Object.freeze([]),
      args_sha256: null,
      blind_to_tool_output: true,
    });
  }

  public async reviewProposedActionBlind(options: {
    trustedUserIntent: string;
    proposedAction: string;
    proposedArgs: Record<string, unknown>;
    riskTier?: RiskTier | null;
    failMode?: FailMode;
    tenantId?: string;
    runId?: string;
    scopeKey?: string;
  }): Promise<GuardrailVerdict> {
    // IRON INVARIANT: Unrecognized action risk tier defaults to MEDIUM, NEVER LOW!
    const effectiveRisk = options.riskTier ?? RiskTier.MEDIUM;
    const failMode = options.failMode ?? FailMode.CLOSED;
    const scopeKey =
      options.scopeKey ??
      (options.tenantId
        ? options.runId
          ? `${options.tenantId}:${options.runId}`
          : options.tenantId
        : options.runId ?? "__default__");
    const scopeState = this.getOrInitScope(scopeKey);
    const digest = sha256Hex({ action: options.proposedAction, args: options.proposedArgs });

    if (scopeState.manual_fallback_active) {
      return Object.freeze({
        action: "ask",
        risk_tier: RiskTier.HIGH,
        fail_mode: FailMode.CLOSED,
        rule_id: "AUTO_MODE_CIRCUIT_BREAKER_MANUAL",
        reason:
          "Auto-Mode circuit breaker tripped (3 consecutive or 20 cumulative blocks); manual confirmation required.",
        redacted_text: null,
        triggered_categories: Object.freeze([]),
        args_sha256: digest,
        blind_to_tool_output: true,
      });
    }

    const collectStrings = (obj: unknown): string[] => {
      if (typeof obj === "string") {
        return [normalizeAndStripControlTokens(obj)];
      }
      if (Array.isArray(obj)) {
        const out: string[] = [];
        for (const v of obj) out.push(...collectStrings(v));
        return out;
      }
      if (obj && typeof obj === "object") {
        const out: string[] = [];
        for (const v of Object.values(obj as Record<string, unknown>)) {
          out.push(...collectStrings(v));
        }
        return out;
      }
      return [];
    };

    for (const valStr of collectStrings(options.proposedArgs)) {
      for (const [cat, pat] of INJECTION_RULES) {
        if (pat.test(valStr)) {
          this.recordBlock(scopeKey);
          return Object.freeze({
            action: "deny",
            risk_tier: RiskTier.HIGH,
            fail_mode: FailMode.CLOSED,
            rule_id: `BLIND_REVIEW_DENY:${cat}`,
            reason: `Proposed action '${options.proposedAction}' matched forbidden pattern '${cat}'.`,
            redacted_text: null,
            triggered_categories: Object.freeze([cat]),
            args_sha256: digest,
            blind_to_tool_output: true,
          });
        }
      }
    }

    if (this.externalReviewer !== null) {
      try {
        const verdict = await this.externalReviewer(
          options.trustedUserIntent,
          options.proposedAction,
          options.proposedArgs,
        );
        if (verdict === "deny") {
          this.recordBlock(scopeKey);
          return Object.freeze({
            action: "deny",
            risk_tier: RiskTier.HIGH,
            fail_mode: FailMode.CLOSED,
            rule_id: "BLIND_CLASSIFIER_DENY",
            reason: "Independent blind-to-tool-output classifier denied action.",
            redacted_text: null,
            triggered_categories: Object.freeze([]),
            args_sha256: digest,
            blind_to_tool_output: true,
          });
        }
        if (verdict === "ask") {
          return Object.freeze({
            action: "ask",
            risk_tier: effectiveRisk,
            fail_mode: FailMode.CLOSED,
            rule_id: "BLIND_CLASSIFIER_ASK",
            reason: "Independent blind-to-tool-output classifier requires human confirmation.",
            redacted_text: null,
            triggered_categories: Object.freeze([]),
            args_sha256: digest,
            blind_to_tool_output: true,
          });
        }
        if (verdict !== "allow") {
          if (failMode === FailMode.OPEN) {
            return Object.freeze({
              action: "ask",
              risk_tier: effectiveRisk,
              fail_mode: FailMode.OPEN,
              rule_id: "BLIND_CLASSIFIER_UNKNOWN_VERDICT",
              reason: `Unrecognized blind classifier verdict '${String(verdict)}'; requiring confirmation.`,
              redacted_text: null,
              triggered_categories: Object.freeze([]),
              args_sha256: digest,
              blind_to_tool_output: true,
            });
          }
          this.recordBlock(scopeKey);
          return Object.freeze({
            action: "deny",
            risk_tier: RiskTier.HIGH,
            fail_mode: FailMode.CLOSED,
            rule_id: "BLIND_CLASSIFIER_UNKNOWN_VERDICT",
            reason: `Unrecognized blind classifier verdict '${String(verdict)}'; failing closed.`,
            redacted_text: null,
            triggered_categories: Object.freeze([]),
            args_sha256: digest,
            blind_to_tool_output: true,
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (failMode === FailMode.OPEN) {
          return Object.freeze({
            action: "allow",
            risk_tier: effectiveRisk,
            fail_mode: FailMode.OPEN,
            rule_id: "HELPER_FAIL_OPEN",
            reason: `Non-security helper failed open: ${msg}`,
            redacted_text: null,
            triggered_categories: Object.freeze([]),
            args_sha256: digest,
            blind_to_tool_output: true,
          });
        }
        this.recordBlock(scopeKey);
        return Object.freeze({
          action: "deny",
          risk_tier: RiskTier.HIGH,
          fail_mode: FailMode.CLOSED,
          rule_id: "BLIND_CLASSIFIER_FAIL_CLOSED",
          reason: `Blind reviewer fault (${msg}); failing closed.`,
          redacted_text: null,
          triggered_categories: Object.freeze([]),
          args_sha256: digest,
          blind_to_tool_output: true,
        });
      }
    }

    if (effectiveRisk === RiskTier.HIGH) {
      return Object.freeze({
        action: "ask",
        risk_tier: RiskTier.HIGH,
        fail_mode: FailMode.CLOSED,
        rule_id: "HIGH_RISK_PRE_ACTION_HITL",
        reason: `High-risk action '${options.proposedAction}' requires pre-action human approval bound to args_sha256.`,
        redacted_text: null,
        triggered_categories: Object.freeze([]),
        args_sha256: digest,
        blind_to_tool_output: true,
      });
    }

    scopeState.consecutive_blocks = 0;
    scopeState.updated_at_ms = this.nowMs();
    return Object.freeze({
      action: "allow",
      risk_tier: effectiveRisk,
      fail_mode: failMode,
      rule_id: "BLIND_REVIEW_ALLOW",
      reason: `Action '${options.proposedAction}' aligns with trusted intent.`,
      redacted_text: null,
      triggered_categories: Object.freeze([]),
      args_sha256: digest,
      blind_to_tool_output: true,
    });
  }

  private recordBlock(scopeKey: string): void {
    const st = this.getOrInitScope(scopeKey);
    st.consecutive_blocks += 1;
    st.cumulative_blocks += 1;
    st.updated_at_ms = this.nowMs();
    if (
      st.consecutive_blocks >= this.max_consecutive_blocks ||
      st.cumulative_blocks >= this.max_cumulative_blocks
    ) {
      st.manual_fallback_active = true;
    }
  }
}

export async function runParallelInputGuardrail<T>(options: {
  guardFn: () => Promise<GuardrailVerdict>;
  mainFn: (signal?: AbortSignal) => Promise<T>;
  hasSideEffects?: boolean;
}): Promise<T> {
  if (options.hasSideEffects) {
    const verdict = await options.guardFn();
    if (verdict.action !== "allow") {
      throw new PolicyDeniedError(verdict.reason, { ruleId: verdict.rule_id });
    }
    return options.mainFn();
  }

  const controller = new AbortController();
  const guardPromise = options.guardFn();
  const mainPromise = options.mainFn(controller.signal);
  // Prevent unhandled rejection if main fails after being aborted by guard deny or fault
  mainPromise.catch(() => {});

  let verdict: GuardrailVerdict;
  try {
    verdict = await guardPromise;
  } catch (err) {
    controller.abort();
    throw err;
  }
  if (verdict.action !== "allow") {
    controller.abort();
    throw new PolicyDeniedError(verdict.reason, { ruleId: verdict.rule_id });
  }
  return mainPromise;
}

const SCRIPT_TOKEN_RE = /[a-z0-9]+|[\u4e00-\u9fff]/gi;

export class ComplianceScriptVectorFallback {
  private readonly scripts: ReadonlyArray<readonly [string, string]>;
  private readonly fallback: string;

  public constructor(options: {
    approvedScripts: ReadonlyArray<readonly [string, string]>;
    staticSafeFallback: string;
  }) {
    this.scripts = [...options.approvedScripts];
    this.fallback = options.staticSafeFallback;
  }

  public matchOrFallback(
    candidateReply: string,
    options: { minOverlap?: number } = {},
  ): Record<string, unknown> {
    const minOverlap = options.minOverlap ?? 0.45;
    const cToks = new Set(candidateReply.toLowerCase().match(SCRIPT_TOKEN_RE) ?? []);
    let bestScore = 0.0;
    let bestPair: readonly [string, string] | null = null;
    for (const [sid, text] of this.scripts) {
      const sToks = new Set(text.toLowerCase().match(SCRIPT_TOKEN_RE) ?? []);
      let inter = 0;
      for (const t of cToks) {
        if (sToks.has(t)) inter += 1;
      }
      const unionSize = cToks.size + sToks.size - inter;
      const sim = unionSize > 0 ? inter / unionSize : 0.0;
      if (sim > bestScore) {
        bestScore = sim;
        bestPair = [sid, text];
      }
    }
    if (bestPair !== null && bestScore >= minOverlap) {
      return {
        matched: true,
        script_id: bestPair[0],
        score: Number(bestScore.toFixed(4)),
        text: bestPair[1],
      };
    }
    return {
      matched: false,
      script_id: "STATIC_SAFE_FALLBACK",
      score: Number(bestScore.toFixed(4)),
      text: this.fallback,
    };
  }
}
