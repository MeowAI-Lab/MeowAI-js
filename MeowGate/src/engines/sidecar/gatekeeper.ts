/**
 * Engine 6A: Safety Gatekeeper Sidecar (8-Encoding Stream Scrub, Fail-Closed PII, Blind-to-Tool-Output Approval & Parallel Guard).
 */

import { PolicyDeniedError } from "../../domain/errors.js";
import { FailMode, type GuardrailVerdict, RiskTier } from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";

const ZERO_WIDTH_RE = /[\u200b-\u200f\u202a-\u202e\ufeff]/g;
const CHAT_CONTROL_TOKEN_RE =
  /<\|(?:im_start|im_end|eot_id|endoftext|start_header_id|end_header_id)\|>/g;
const MD_IMAGE_RE = /!\[[^\]]*\]\(([^)]+)\)/g;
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

function secretVariants(secret: string): string[] {
  if (secret.length < 6) {
    return [];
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
  const urlEncoded = encodeURIComponent(secret);
  const rfc3986Encoded = urlEncoded.replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  const candidates = [
    secret,
    jsonEscaped,
    jsonAsciiEscaped,
    singleEscaped,
    escapeHtml(secret),
    reversed,
    b64Std.length > 8 ? b64Std.slice(2, -2) : b64Std,
    b64Url.length > 8 ? b64Url.slice(2, -2) : b64Url,
    rawBytes.toString("hex"),
    urlEncoded,
    rfc3986Encoded,
  ];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of candidates) {
    if (v.length >= 6 && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

export class EightEncodingStreamScrubber {
  private readonly variants: readonly string[];
  private readonly overlap: number;
  private tailBuf = "";

  public constructor(secrets: readonly string[], options: { overlapChars?: number } = {}) {
    const all = new Set<string>();
    for (const s of secrets) {
      for (const v of secretVariants(s)) {
        all.add(v);
      }
    }
    this.variants = [...all].sort((a, b) => b.length - a.length);
    this.overlap = Math.max(32, options.overlapChars ?? 128);
  }

  private scrubText(text: string): string {
    let out = text;
    for (const v of this.variants) {
      if (out.includes(v)) {
        out = out.split(v).join("[SECRET_REDACTED]");
      }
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
  const allowlisted = options.allowlistedHosts ?? new Set<string>();
  const violations: string[] = [];
  if (BAD_SCHEME_RE.test(text)) {
    violations.push("FORBIDDEN_URL_SCHEME");
  }
  const re = new RegExp(MD_IMAGE_RE.source, "g");
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    const rawUrl = (match[1] ?? "").trim();
    try {
      const parsed = new URL(rawUrl);
      const host = parsed.hostname.toLowerCase();
      if ((parsed.protocol === "http:" || parsed.protocol === "https:") && !allowlisted.has(host)) {
        violations.push(`EXFIL_MARKDOWN_IMAGE:${host}`);
      }
    } catch {
      // non-URL markdown image path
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

  public anonymizeForHumanReviewer(payload: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(payload)) {
      if (typeof v === "string") {
        const [clean] = this.sanitize(v);
        out[k] = clean;
      } else {
        out[k] = v;
      }
    }
    return out;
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
      "SHADOW_WARNING: bypass_permissions=True silently shadows Gatekeeper enforcement.",
    );
  }
  if (gatekeeperEnabled && (allowedTools.includes("*") || allowedTools.includes("all"))) {
    warnings.push(
      "SHADOW_WARNING: wildcard allowed_tools silently bypasses Gatekeeper approval.",
    );
  }
  return warnings;
}

export class BlindToolOutputGatekeeper {
  public readonly pii_gateway: FailClosedPiiGateway;
  public readonly allowlisted_image_hosts: ReadonlySet<string>;
  public readonly max_consecutive_blocks: number;
  public readonly max_cumulative_blocks: number;
  public consecutive_blocks = 0;
  public cumulative_blocks = 0;
  public manual_fallback_active = false;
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
    this.externalReviewer = options.externalReviewer ?? null;
  }

  public inspectTextIngress(
    text: string,
    options: { failMode?: FailMode } = {},
  ): GuardrailVerdict {
    const failMode = options.failMode ?? FailMode.CLOSED;
    const norm = normalizeAndStripControlTokens(text);
    const [sanitized, failedClosed] = this.pii_gateway.sanitize(norm);
    if (failedClosed) {
      if (failMode === FailMode.OPEN) {
        return Object.freeze({
          action: "allow",
          risk_tier: RiskTier.LOW,
          fail_mode: failMode,
          rule_id: "PII_FAIL_OPEN_HELPER",
          reason: "Helper lane fail-open on detector fault.",
          redacted_text: sanitized,
          triggered_categories: Object.freeze([]),
          args_sha256: null,
          blind_to_tool_output: true,
        });
      }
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
  }): Promise<GuardrailVerdict> {
    // IRON INVARIANT: Unrecognized action risk tier defaults to MEDIUM, NEVER LOW!
    const effectiveRisk = options.riskTier ?? RiskTier.MEDIUM;
    const failMode = options.failMode ?? FailMode.CLOSED;
    const digest = sha256Hex({ action: options.proposedAction, args: options.proposedArgs });

    if (this.manual_fallback_active) {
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
          this.recordBlock();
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
          this.recordBlock();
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
        this.recordBlock();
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

    this.consecutive_blocks = 0;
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

  private recordBlock(): void {
    this.consecutive_blocks += 1;
    this.cumulative_blocks += 1;
    if (
      this.consecutive_blocks >= this.max_consecutive_blocks ||
      this.cumulative_blocks >= this.max_cumulative_blocks
    ) {
      this.manual_fallback_active = true;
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
