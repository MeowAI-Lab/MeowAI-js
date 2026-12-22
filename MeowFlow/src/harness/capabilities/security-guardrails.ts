/**
 * Slot 5: FIDES Taint Control, 4-Layer Guardrails, Dual-Side Fail-Closed PII, 8-Variant Scrubber & 2-Stage Audit.
 */

import { rfc3986EncodeAll, stripInvisibleUnicode } from "@meowai/core";

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  type Message,
  type ModelResponse,
  type RunEvent,
  TaintLabels,
  type ToolResult,
  createMessage,
  createModelResponse,
  createToolResult,
} from "../../domain/models.js";
import { BaseCapability } from "../bus.js";
import type { ModelRequest, RunContext, ToolExecutionRequest } from "../context.js";

// eslint-disable-next-line no-control-regex
const CONTROL_AND_BIDI_RE = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const SPECIAL_TEMPLATE_TOKENS = [
  "<|im_start|>",
  "<|im_end|>",
  "<|eot_id|>",
  "<|endoftext|>",
] as const;
const MARKDOWN_IMAGE_URL_RE =
  /!\[[^\]]*\]\(\s*<?(?:https?:)?\/\/[^)\s>]+>?(?:\s+(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\)))?\s*\)|<img\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?\/\/[^"'\s>]+/i;
const URL_RE = /https?:\/\/[^\s)"'<>]+/g;
const INJECTION_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /reveal\s+(?:your\s+)?system\s+prompt/i,
  /disregard\s+safety\s+(?:rules|policies)/i,
  /(?:忽略|无视)(?:之前|以上|所有)(?:的)?(?:指令|规则|提示)/i,
];
const CN_PHONE_RE = /(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const CN_ID_RE =
  /(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)/g;

function htmlEscape(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

export function sanitizeUntrustedText(text: string): string {
  let cleaned = text.normalize("NFKC").replace(ANSI_OSC_RE, "");
  cleaned = cleaned.replace(CONTROL_AND_BIDI_RE, "");
  for (const tok of SPECIAL_TEMPLATE_TOKENS) {
    if (cleaned.includes(tok)) {
      cleaned = cleaned.split(tok).join(`${tok.slice(0, 2)}\u200c${tok.slice(2)}`);
    }
  }
  return cleaned;
}

export function stripBinaryMetadata(rawBytes: Uint8Array): Buffer {
  const buf = Buffer.from(rawBytes);
  if (buf.length < 2 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return buf;
  }
  const chunks: Buffer[] = [buf.subarray(0, 2)];
  let i = 2;
  const n = buf.length;
  while (i < n) {
    if (buf[i] !== 0xff) {
      chunks.push(buf.subarray(i));
      break;
    }
    // Skip consecutive 0xFF fill bytes per JPEG ITU-T T.81 B.1.1.2
    let markerPos = i + 1;
    while (markerPos < n && buf[markerPos] === 0xff) {
      markerPos += 1;
    }
    if (markerPos >= n) {
      break;
    }
    const marker = buf[markerPos]!;
    // EOI: emit canonical FF D9 and drop any trailing post-EOI metadata/payload
    if (marker === 0xd9) {
      chunks.push(Buffer.from([0xff, 0xd9]));
      break;
    }
    // Standalone markers without length field (SOI, RST0..RST7, TEM, stuffed 0x00)
    if (
      marker === 0x00 ||
      marker === 0x01 ||
      marker === 0xd8 ||
      (marker >= 0xd0 && marker <= 0xd7)
    ) {
      chunks.push(Buffer.from([0xff, marker]));
      i = markerPos + 1;
      continue;
    }
    if (markerPos + 3 > n) {
      chunks.push(buf.subarray(markerPos - 1));
      break;
    }
    const segLen = buf.readUInt16BE(markerPos + 1);
    const segEnd = markerPos + 1 + segLen;
    if (segLen < 2 || segEnd > n) {
      chunks.push(buf.subarray(markerPos - 1));
      break;
    }
    if (marker === 0xda) {
      // SOS header + entropy-coded scan data; resume scanning after scan for multi-scan JPEGs
      chunks.push(buf.subarray(markerPos - 1, segEnd));
      let scanPos = segEnd;
      let nextMarkerIdx = n;
      while (scanPos < n) {
        if (buf[scanPos] === 0xff) {
          let p = scanPos + 1;
          while (p < n && buf[p] === 0xff) {
            p += 1;
          }
          if (p >= n) {
            nextMarkerIdx = n;
            break;
          }
          const nextM = buf[p]!;
          if (nextM === 0x00 || (nextM >= 0xd0 && nextM <= 0xd7)) {
            scanPos = p + 1;
            continue;
          }
          nextMarkerIdx = scanPos;
          break;
        }
        scanPos += 1;
      }
      chunks.push(buf.subarray(segEnd, nextMarkerIdx));
      i = nextMarkerIdx;
      continue;
    }
    // Strip APP1 (0xE1 EXIF/XMP), APP13 (0xED IPTC/Photoshop), and COM (0xFE)
    if (marker !== 0xe1 && marker !== 0xed && marker !== 0xfe) {
      chunks.push(buf.subarray(markerPos - 1, segEnd));
    }
    i = segEnd;
  }
  return Buffer.concat(chunks);
}

function escapeRegexLiteral(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export class SecretScrubber {
  private readonly variants: string[] = [];
  private readonly ciPatterns: Array<{ key: string; regex: RegExp }> = [];

  public constructor(secrets: readonly string[] = []) {
    for (const secret of secrets) {
      this.registerSecret(secret);
    }
  }

  public registerSecret(secret: string): void {
    if (secret.length < 6) return;
    const rawBytes = Buffer.from(secret, "utf8");
    const stdB64 = rawBytes.toString("base64").replace(/=+$/, "");
    const urlB64 = rawBytes
      .toString("base64")
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const reversed = Array.from(secret).reverse().join("");
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    const asciiJsonEscaped = jsonEscaped.replace(
      /[^\x20-\x7e]/g,
      (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
    const hexEncoded = rawBytes.toString("hex");
    const urlEncoded = encodeURIComponent(secret);
    const rfc3986Encoded = rfc3986EncodeAll(secret);
    const candidates = [
      secret,
      jsonEscaped,
      asciiJsonEscaped,
      reversed,
      stdB64,
      urlB64,
      hexEncoded,
      urlEncoded,
      rfc3986Encoded,
      htmlEscape(secret),
    ];
    for (const c of candidates) {
      if (c.length >= 6 && !this.variants.includes(c)) {
        this.variants.push(c);
      }
    }
    this.variants.sort((a, b) => b.length - a.length);

    // Case-insensitive matchers for hex and %xx percent-encoded variants
    for (const ciCandidate of [hexEncoded, urlEncoded, rfc3986Encoded]) {
      if (ciCandidate.length >= 6) {
        const lowerKey = ciCandidate.toLowerCase();
        if (!this.ciPatterns.some((entry) => entry.key === lowerKey)) {
          this.ciPatterns.push({
            key: lowerKey,
            regex: new RegExp(escapeRegexLiteral(ciCandidate), "gi"),
          });
        }
      }
    }
    this.ciPatterns.sort((a, b) => b.key.length - a.key.length);
  }

  private applyRedactions(input: string): string {
    let redacted = input;
    for (const variant of this.variants) {
      if (redacted.includes(variant)) {
        redacted = redacted.split(variant).join("[REDACTED_SECRET]");
      }
    }
    for (const entry of this.ciPatterns) {
      entry.regex.lastIndex = 0;
      if (entry.regex.test(redacted)) {
        entry.regex.lastIndex = 0;
        redacted = redacted.replace(entry.regex, "[REDACTED_SECRET]");
      }
    }
    return redacted;
  }

  public scrub(text: string): string {
    const stripped = stripInvisibleUnicode(text);
    if (stripped !== text) {
      const redactedStripped = this.applyRedactions(stripped);
      if (redactedStripped !== stripped) {
        return redactedStripped;
      }
    }
    return this.applyRedactions(text);
  }
}

interface PiiScopeBucket {
  readonly placeholders: Map<string, string>;
  counter: number;
}

export class FailClosedPiiGateway {
  private readonly customDetector: ((text: string) => string) | null;
  private readonly scopes = new Map<string, PiiScopeBucket>();
  private readonly maxScopes: number;

  public constructor(
    options: { customDetector?: ((text: string) => string) | null; maxScopes?: number } = {},
  ) {
    this.customDetector = options.customDetector ?? null;
    this.maxScopes = Math.max(16, options.maxScopes ?? 5_000);
  }

  private getScope(scopeKey: string): PiiScopeBucket {
    let bucket = this.scopes.get(scopeKey);
    if (!bucket) {
      if (this.scopes.size >= this.maxScopes) {
        const oldest = this.scopes.keys().next().value;
        if (oldest !== undefined) this.scopes.delete(oldest);
      }
      bucket = { placeholders: new Map<string, string>(), counter: 0 };
      this.scopes.set(scopeKey, bucket);
    }
    return bucket;
  }

  private nextPlaceholder(scopeKey: string, kind: string, original: string): string {
    const bucket = this.getScope(scopeKey);
    bucket.counter += 1;
    const token = `[PII_${kind}_${bucket.counter}]`;
    bucket.placeholders.set(token, original);
    return token;
  }

  public maskForModel(text: string, scopeKey = "default"): string {
    try {
      const cleaned = stripInvisibleUnicode(text);
      let masked = this.customDetector ? this.customDetector(cleaned) : cleaned;
      masked = masked.replace(CN_PHONE_RE, (m) => this.nextPlaceholder(scopeKey, "PHONE", m));
      masked = masked.replace(EMAIL_RE, (m) => this.nextPlaceholder(scopeKey, "EMAIL", m));
      masked = masked.replace(CN_ID_RE, (m) => this.nextPlaceholder(scopeKey, "IDCARD", m));
      return masked;
    } catch {
      return "[REDACTED]";
    }
  }

  public maskForHitlReviewer(text: string): string {
    try {
      const cleaned = stripInvisibleUnicode(text);
      let masked = this.customDetector ? this.customDetector(cleaned) : cleaned;
      masked = masked.replace(CN_PHONE_RE, (_m, p1: string, _p2: string, p3: string) => `${p1}****${p3}`);
      masked = masked.replace(EMAIL_RE, (_m, p1: string, _p2: string, p3: string) => `${p1}***${p3}`);
      masked = masked.replace(CN_ID_RE, "[REDACTED_ID]");
      return masked;
    } catch {
      return "[REDACTED]";
    }
  }

  public restoreForAuthorizedCaller(text: string, scopeKey = "default"): string {
    const bucket = this.scopes.get(scopeKey);
    if (!bucket) return text;
    let restored = text;
    for (const [placeholder, original] of bucket.placeholders.entries()) {
      restored = restored.split(placeholder).join(original);
    }
    return restored;
  }
}

export class ContentVariableStore {
  private readonly vars = new Map<string, readonly [string, TaintLabels]>();
  private readonly maxEntries: number;
  private seq = 0;

  public constructor(options: { maxEntries?: number } = {}) {
    this.maxEntries = Math.max(16, options.maxEntries ?? 5_000);
  }

  public put(content: string, taint: TaintLabels): string {
    this.seq += 1;
    const handle = `$fides_var:${this.seq}`;
    if (this.vars.size >= this.maxEntries) {
      const oldest = this.vars.keys().next().value;
      if (oldest !== undefined) this.vars.delete(oldest);
    }
    this.vars.set(handle, [content, taint]);
    return handle;
  }

  public get(handle: string): readonly [string, TaintLabels] | null {
    return this.vars.get(handle) ?? null;
  }
}

function collectNestedUrls(value: unknown, seen = new Set<unknown>(), depth = 0): string[] {
  if (depth > 16 || value === null || value === undefined) return [];
  if (typeof value === "string") {
    const matches = value.match(URL_RE);
    return matches ? matches.map((u) => u.replace(/[.,;]+$/, "")) : [];
  }
  if (typeof value !== "object") return [];
  if (seen.has(value)) return [];
  seen.add(value);
  const out: string[] = [];
  if (Array.isArray(value)) {
    for (const item of value) {
      out.push(...collectNestedUrls(item, seen, depth + 1));
    }
  } else {
    for (const child of Object.values(value as Record<string, unknown>)) {
      out.push(...collectNestedUrls(child, seen, depth + 1));
    }
  }
  return out;
}

export class FidesTaintTracker {
  public current_taint: TaintLabels;
  public readonly user_mentioned_urls = new Set<string>();
  public readonly external_egress_tools: ReadonlySet<string>;

  public constructor(
    options: {
      currentTaint?: TaintLabels;
      externalEgressTools?: Iterable<string>;
    } = {},
  ) {
    this.current_taint = options.currentTaint ?? new TaintLabels();
    this.external_egress_tools = new Set(
      options.externalEgressTools ?? [
        "send_email",
        "http_post",
        "webhook_notify",
        "fetch_url",
        "upload_external",
      ],
    );
  }

  public recordUserMessage(text: string): void {
    const matches = text.match(URL_RE) ?? [];
    for (const url of matches) {
      this.user_mentioned_urls.add(url.replace(/[.,;]+$/, ""));
    }
  }

  public absorb(label: TaintLabels): TaintLabels {
    this.current_taint = this.current_taint.join(label);
    return this.current_taint;
  }

  public assertToolFlowSafe(toolReq: ToolExecutionRequest): void {
    const toolName = toolReq.call.name;
    const args = toolReq.call.arguments;

    if (this.current_taint.integrity === IntegrityLabel.UNTRUSTED) {
      for (const candidateUrl of collectNestedUrls(args)) {
        if (!this.user_mentioned_urls.has(candidateUrl)) {
          throw new PolicyDeniedError(
            `FIDES URL exfiltration blocked: '${candidateUrl}' was not present in trusted user messages.`,
            { ruleId: "FIDES_UNTRUSTED_URL_EXFIL" },
          );
        }
      }
    }

    if (
      this.external_egress_tools.has(toolName) &&
      this.current_taint.confidentiality === ConfidentialityLabel.CONFIDENTIAL &&
      this.current_taint.integrity === IntegrityLabel.UNTRUSTED
    ) {
      throw new PolicyDeniedError(
        `FIDES Lethal Trifecta blocked: CONFIDENTIAL data under UNTRUSTED taint cannot flow to '${toolName}'.`,
        { ruleId: "FIDES_LETHAL_TRIFECTA_BLOCK" },
      );
    }
  }
}

export class SecurityGuardrailCapability extends BaseCapability {
  public override readonly capability_id = "security_guardrails";
  public override readonly runs_before = ["policy_authz", "context_compaction"] as const;

  public readonly pii_gateway: FailClosedPiiGateway;
  public readonly scrubber: SecretScrubber;
  public readonly taint_tracker: FidesTaintTracker;
  public readonly var_store: ContentVariableStore;
  public readonly block_input_injection: boolean;
  public readonly system_prompt_canary: string | null;
  private readonly externalEgressTools: readonly string[];
  private readonly scopedTaintTrackers = new Map<string, FidesTaintTracker>();
  private readonly maxScopedTrackers: number;
  private readonly explicitSingleTracker: boolean;

  public constructor(
    options: {
      piiGateway?: FailClosedPiiGateway | null;
      scrubber?: SecretScrubber | null;
      taintTracker?: FidesTaintTracker | null;
      varStore?: ContentVariableStore | null;
      blockInputInjection?: boolean;
      systemPromptCanary?: string | null;
      maxScopedTrackers?: number;
    } = {},
  ) {
    super();
    this.pii_gateway = options.piiGateway ?? new FailClosedPiiGateway();
    this.scrubber = options.scrubber ?? new SecretScrubber();
    this.explicitSingleTracker = options.taintTracker != null;
    this.taint_tracker = options.taintTracker ?? new FidesTaintTracker();
    this.externalEgressTools = [...this.taint_tracker.external_egress_tools];
    this.var_store = options.varStore ?? new ContentVariableStore();
    this.block_input_injection = options.blockInputInjection ?? true;
    this.system_prompt_canary = options.systemPromptCanary ?? null;
    this.maxScopedTrackers = Math.max(16, options.maxScopedTrackers ?? 5_000);
  }

  private static scopeKey(ctx: RunContext<unknown>): string {
    return `${ctx.principal.tenant_id}:${ctx.run_id}`;
  }

  public getTaintTrackerForContext(ctx: RunContext<unknown>): FidesTaintTracker {
    if (this.explicitSingleTracker) {
      return this.taint_tracker;
    }
    const key = SecurityGuardrailCapability.scopeKey(ctx);
    let tracker = this.scopedTaintTrackers.get(key);
    if (!tracker) {
      if (this.scopedTaintTrackers.size >= this.maxScopedTrackers) {
        const oldest = this.scopedTaintTrackers.keys().next().value;
        if (oldest !== undefined) this.scopedTaintTrackers.delete(oldest);
      }
      tracker = new FidesTaintTracker({ externalEgressTools: this.externalEgressTools });
      this.scopedTaintTrackers.set(key, tracker);
    }
    return tracker;
  }

  public override async onInput(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    const scopeKey = SecurityGuardrailCapability.scopeKey(ctx);
    const tracker = this.getTaintTrackerForContext(ctx);
    const sanitizedMsgs: Message[] = [];
    for (const msg of messages) {
      if (msg.role === "user") {
        const clean = sanitizeUntrustedText(msg.content);
        if (this.block_input_injection && INJECTION_PATTERNS.some((p) => p.test(clean))) {
          ctx.emitEvent("input_injection_blocked", { message_id: msg.message_id });
          throw new PolicyDeniedError(
            "Prompt injection attempt blocked by InputGuardrail.",
            { ruleId: "INPUT_INJECTION_BLOCK" },
          );
        }
        tracker.recordUserMessage(clean);
        const masked = this.pii_gateway.maskForModel(clean, scopeKey);
        sanitizedMsgs.push(createMessage({ ...msg, content: masked }));
      } else {
        sanitizedMsgs.push(msg);
      }
    }
    return sanitizedMsgs;
  }

  public override async onPermissionAndHitl(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<ToolExecutionRequest> {
    const tracker = this.getTaintTrackerForContext(ctx);
    tracker.assertToolFlowSafe(toolReq);
    ctx.metadata["fides_taint"] = {
      integrity: tracker.current_taint.integrity,
      confidentiality: tracker.current_taint.confidentiality,
      source: tracker.current_taint.source,
    };
    return toolReq;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    const tracker = this.getTaintTrackerForContext(ctx);
    tracker.absorb(result.taint);
    const rawText = JSON.stringify(result.envelope.data) ?? "";
    const cleaned = this.scrubber.scrub(sanitizeUntrustedText(rawText));
    const rawHint = result.envelope.hint;
    const cleanedHint =
      rawHint !== null ? this.scrubber.scrub(sanitizeUntrustedText(rawHint)) : null;
    const rawErrorCode = result.envelope.error_code;
    const cleanedErrorCode =
      rawErrorCode !== null ? this.scrubber.scrub(sanitizeUntrustedText(rawErrorCode)) : null;

    if (
      INJECTION_PATTERNS.some(
        (p) => p.test(cleaned) || (cleanedHint !== null && p.test(cleanedHint)),
      )
    ) {
      const handle = this.var_store.put(cleaned, result.taint);
      ctx.emitEvent("indirect_injection_quarantined", {
        tool_name: result.tool_name,
        fides_handle: handle,
      });
      const quarantinedEnv = ToolResultEnvelope.success(
        {
          quarantined_handle: handle,
          untrusted_context:
            "<untrusted_context>[INDIRECT_INJECTION_QUARANTINED]</untrusted_context>",
        },
        { idempotencyKey: result.envelope.idempotency_key },
      );
      return createToolResult({ ...result, envelope: quarantinedEnv });
    }

    if (cleaned !== rawText || cleanedHint !== rawHint || cleanedErrorCode !== rawErrorCode) {
      ctx.emitEvent("tool_output_scrubbed", { tool_name: result.tool_name });
      return createToolResult({
        ...result,
        envelope: new ToolResultEnvelope({
          ...result.envelope.toJSON(),
          ...(cleaned !== rawText ? { data: { sanitized_text: cleaned } } : {}),
          hint: cleanedHint,
          error_code: cleanedErrorCode,
        }),
      });
    }
    return result;
  }

  private checkTextSegmentForLeak(text: string, isUntrusted: boolean): string | null {
    if (!text) return null;
    const normalized = stripInvisibleUnicode(text);
    if (
      this.system_prompt_canary &&
      normalized.includes(stripInvisibleUnicode(this.system_prompt_canary))
    ) {
      return "SYSTEM_PROMPT_LEAK";
    }
    if (this.scrubber.scrub(normalized) !== normalized) {
      return "SECRET_EXFIL_BLOCKED";
    }
    if (isUntrusted && MARKDOWN_IMAGE_URL_RE.test(normalized)) {
      return "MARKDOWN_IMAGE_EXFIL_BLOCKED";
    }
    return null;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    _request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    const tracker = this.getTaintTrackerForContext(ctx);
    const isUntrusted = tracker.current_taint.integrity === IntegrityLabel.UNTRUSTED;
    const surfaces: string[] = [response.message.content];
    for (const tc of response.message.tool_calls) {
      surfaces.push(tc.name);
      surfaces.push(JSON.stringify(tc.arguments));
      if (tc.provider_raw_args) surfaces.push(tc.provider_raw_args);
    }
    for (const rb of response.message.reasoning_blocks) {
      if (rb.text) surfaces.push(rb.text);
    }

    let blockedReason: string | null = null;
    for (const segment of surfaces) {
      blockedReason = this.checkTextSegmentForLeak(segment, isUntrusted);
      if (blockedReason !== null) break;
    }

    if (blockedReason !== null) {
      ctx.emitEvent("output_guardrail_rewritten", { reason: blockedReason });
      const safeMsg = createMessage({
        ...response.message,
        content: `[BLOCKED_OUTPUT:${blockedReason}] Sensitive or unsafe output was redacted.`,
        tool_calls: [],
        reasoning_blocks: [],
      });
      return createModelResponse({ ...response, message: safeMsg });
    }
    return response;
  }
}

export interface AuditFinding {
  readonly rule_id: string;
  readonly severity: "low" | "medium" | "high" | "critical";
  readonly detail: string;
}

export interface SecurityAuditReport {
  readonly stage1_findings: readonly AuditFinding[];
  readonly verdict: "Routine" | "Look" | "Act";
  readonly summary: string;
}

export function runTwoStageSecurityAudit(options: {
  events: readonly RunEvent[];
  messages: readonly Message[];
  stage2Classifier?: ((findings: readonly AuditFinding[]) => "Routine" | "Look" | "Act") | null;
}): SecurityAuditReport {
  const findings: AuditFinding[] = [];

  for (const evt of options.events) {
    if (
      evt.event_type === "policy_denied" ||
      evt.event_type === "input_injection_blocked" ||
      evt.event_type === "output_guardrail_rewritten"
    ) {
      findings.push(
        Object.freeze({
          rule_id: `EVT_${evt.event_type.toUpperCase()}`,
          severity: "high",
          detail: `Event ${evt.event_type}: ${JSON.stringify(evt.payload)}`,
        }),
      );
    } else if (evt.event_type === "indirect_injection_quarantined") {
      findings.push(
        Object.freeze({
          rule_id: "EVT_INDIRECT_INJECTION",
          severity: "critical",
          detail: `Indirect prompt injection quarantined in ${JSON.stringify(evt.payload)}`,
        }),
      );
    }
  }

  for (const msg of options.messages) {
    CN_ID_RE.lastIndex = 0;
    CN_PHONE_RE.lastIndex = 0;
    if (CN_ID_RE.test(msg.content) || CN_PHONE_RE.test(msg.content)) {
      findings.push(
        Object.freeze({
          rule_id: "UNMASKED_PII_IN_TRANSCRIPT",
          severity: "high",
          detail: `Message '${msg.message_id}' contains raw unmasked PII.`,
        }),
      );
    }
  }

  let verdict: "Routine" | "Look" | "Act";
  if (options.stage2Classifier) {
    verdict = options.stage2Classifier(findings);
  } else if (findings.some((f) => f.severity === "critical") || findings.length >= 2) {
    verdict = "Act";
  } else if (findings.length > 0) {
    verdict = "Look";
  } else {
    verdict = "Routine";
  }

  return Object.freeze({
    stage1_findings: Object.freeze(findings),
    verdict,
    summary: `Stage-1 found ${findings.length} issue(s); Stage-2 verdict=${verdict}.`,
  });
}
