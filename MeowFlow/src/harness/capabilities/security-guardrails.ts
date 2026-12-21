/**
 * Slot 5: FIDES Taint Control, 4-Layer Guardrails, Dual-Side Fail-Closed PII, 8-Variant Scrubber & 2-Stage Audit.
 */

import { stripInvisibleUnicode } from "@meowai/core";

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
const MARKDOWN_IMAGE_URL_RE = /!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/;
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
  let cleaned = text.replace(ANSI_OSC_RE, "");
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
    if (i + 1 >= n) {
      chunks.push(buf.subarray(i));
      break;
    }
    const marker = buf[i + 1]!;
    if (marker === 0xd8 || marker === 0xd9 || marker === 0xda) {
      chunks.push(buf.subarray(i));
      break;
    }
    if (i + 4 > n) {
      chunks.push(buf.subarray(i));
      break;
    }
    const segLen = buf.readUInt16BE(i + 2);
    const segEnd = i + 2 + segLen;
    if (marker !== 0xe1 && marker !== 0xfe) {
      chunks.push(buf.subarray(i, segEnd));
    }
    i = segEnd;
  }
  return Buffer.concat(chunks);
}

export class SecretScrubber {
  private readonly variants: string[] = [];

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
    const urlEncoded = encodeURIComponent(secret);
    const rfc3986Encoded = urlEncoded.replace(
      /[!'()*]/g,
      (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
    );
    const candidates = [
      secret,
      jsonEscaped,
      asciiJsonEscaped,
      reversed,
      stdB64,
      urlB64,
      rawBytes.toString("hex"),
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
  }

  public scrub(text: string): string {
    let redacted = text;
    for (const variant of this.variants) {
      if (redacted.includes(variant)) {
        redacted = redacted.split(variant).join("[REDACTED_SECRET]");
      }
    }
    return redacted;
  }
}

export class FailClosedPiiGateway {
  private readonly customDetector: ((text: string) => string) | null;
  private readonly placeholderMap = new Map<string, string>();
  private counter = 0;

  public constructor(options: { customDetector?: ((text: string) => string) | null } = {}) {
    this.customDetector = options.customDetector ?? null;
  }

  private nextPlaceholder(kind: string, original: string): string {
    this.counter += 1;
    const token = `[PII_${kind}_${this.counter}]`;
    this.placeholderMap.set(token, original);
    return token;
  }

  public maskForModel(text: string): string {
    try {
      const cleaned = stripInvisibleUnicode(text);
      let masked = this.customDetector ? this.customDetector(cleaned) : cleaned;
      masked = masked.replace(CN_PHONE_RE, (m) => this.nextPlaceholder("PHONE", m));
      masked = masked.replace(EMAIL_RE, (m) => this.nextPlaceholder("EMAIL", m));
      masked = masked.replace(CN_ID_RE, (m) => this.nextPlaceholder("IDCARD", m));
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

  public restoreForAuthorizedCaller(text: string): string {
    let restored = text;
    for (const [placeholder, original] of this.placeholderMap.entries()) {
      restored = restored.split(placeholder).join(original);
    }
    return restored;
  }
}

export class ContentVariableStore {
  private readonly vars = new Map<string, readonly [string, TaintLabels]>();
  private seq = 0;

  public put(content: string, taint: TaintLabels): string {
    this.seq += 1;
    const handle = `$fides_var:${this.seq}`;
    this.vars.set(handle, [content, taint]);
    return handle;
  }

  public get(handle: string): readonly [string, TaintLabels] | null {
    return this.vars.get(handle) ?? null;
  }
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

    for (const key of ["url", "endpoint", "webhook_url", "target_url"] as const) {
      const val = args[key];
      if (
        typeof val === "string" &&
        (val.startsWith("http://") || val.startsWith("https://")) &&
        this.current_taint.integrity === IntegrityLabel.UNTRUSTED &&
        !this.user_mentioned_urls.has(val.replace(/[.,;]+$/, ""))
      ) {
        throw new PolicyDeniedError(
          `FIDES URL exfiltration blocked: '${val}' was not present in trusted user messages.`,
          { ruleId: "FIDES_UNTRUSTED_URL_EXFIL" },
        );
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

  public constructor(
    options: {
      piiGateway?: FailClosedPiiGateway | null;
      scrubber?: SecretScrubber | null;
      taintTracker?: FidesTaintTracker | null;
      varStore?: ContentVariableStore | null;
      blockInputInjection?: boolean;
      systemPromptCanary?: string | null;
    } = {},
  ) {
    super();
    this.pii_gateway = options.piiGateway ?? new FailClosedPiiGateway();
    this.scrubber = options.scrubber ?? new SecretScrubber();
    this.taint_tracker = options.taintTracker ?? new FidesTaintTracker();
    this.var_store = options.varStore ?? new ContentVariableStore();
    this.block_input_injection = options.blockInputInjection ?? true;
    this.system_prompt_canary = options.systemPromptCanary ?? null;
  }

  public override async onInput(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    const sanitizedMsgs: Message[] = [];
    for (const msg of messages) {
      if (msg.role === "user") {
        const clean = sanitizeUntrustedText(msg.content);
        this.taint_tracker.recordUserMessage(clean);
        if (this.block_input_injection && INJECTION_PATTERNS.some((p) => p.test(clean))) {
          ctx.emitEvent("input_injection_blocked", { message_id: msg.message_id });
          throw new PolicyDeniedError(
            "Prompt injection attempt blocked by InputGuardrail.",
            { ruleId: "INPUT_INJECTION_BLOCK" },
          );
        }
        const masked = this.pii_gateway.maskForModel(clean);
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
    this.taint_tracker.assertToolFlowSafe(toolReq);
    ctx.metadata["fides_taint"] = {
      integrity: this.taint_tracker.current_taint.integrity,
      confidentiality: this.taint_tracker.current_taint.confidentiality,
      source: this.taint_tracker.current_taint.source,
    };
    return toolReq;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    this.taint_tracker.absorb(result.taint);
    const rawText = JSON.stringify(result.envelope.data);
    const cleaned = this.scrubber.scrub(sanitizeUntrustedText(rawText));

    if (INJECTION_PATTERNS.some((p) => p.test(cleaned))) {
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

    if (cleaned !== rawText) {
      ctx.emitEvent("tool_output_scrubbed", { tool_name: result.tool_name });
      return createToolResult({
        ...result,
        envelope: new ToolResultEnvelope({
          ...result.envelope.toJSON(),
          data: { sanitized_text: cleaned },
        }),
      });
    }
    return result;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    _request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    const text = response.message.content;
    let blockedReason: string | null = null;

    if (this.system_prompt_canary && text.includes(this.system_prompt_canary)) {
      blockedReason = "SYSTEM_PROMPT_LEAK";
    } else if (this.scrubber.scrub(text) !== text) {
      blockedReason = "SECRET_EXFIL_BLOCKED";
    } else if (
      MARKDOWN_IMAGE_URL_RE.test(text) &&
      this.taint_tracker.current_taint.integrity === IntegrityLabel.UNTRUSTED
    ) {
      blockedReason = "MARKDOWN_IMAGE_EXFIL_BLOCKED";
    }

    if (blockedReason !== null) {
      ctx.emitEvent("output_guardrail_rewritten", { reason: blockedReason });
      const safeMsg = createMessage({
        ...response.message,
        content: `[BLOCKED_OUTPUT:${blockedReason}] Sensitive or unsafe output was redacted.`,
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
