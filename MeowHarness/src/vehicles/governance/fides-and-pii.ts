/**
 * Vehicle 3C: FIDES Taint Control, Dual-Side Fail-Closed PII, 8-Variant Secret Scrubber & 2-Stage Audit.
 */

import {
  EightEncodingStreamRedactor,
  FailClosedPiiRedactor,
  TwoStageSecurityAuditor,
  checkEgressMarkdownImages,
  stripEgressFileMetadata,
} from "@meowai/core";

export { stripEgressFileMetadata };

import { PolicyDeniedError, ToolResultEnvelope } from "../../domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  type Message,
  type ModelResponse,
  type RunEvent,
  StopReason,
  TaintLabels,
  type ToolResult,
  createMessage,
  createModelResponse,
  createToolResult,
} from "../../domain/models.js";

// eslint-disable-next-line no-control-regex
const CTRL_BIDI_RE = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g;
// eslint-disable-next-line no-control-regex
const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]/g;
const SPECIAL_TOKS = ["<|im_start|>", "<|im_end|>", "<|eot_id|>", "<|endoftext|>"] as const;
const MD_IMG_RE = /!\[[^\]]*\]\((https?:\/\/[^)\s]+)\)/i;
const URL_RE = /https?:\/\/[^\s)"'<>]+/g;
const INJECTION_RES: readonly RegExp[] = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /reveal\s+(?:your\s+)?system\s+prompt/i,
  /(?:忽略|无视)(?:之前|以上|所有)(?:的)?(?:指令|规则)/i,
];
const PHONE_RE = /(?<!\d)(1[3-9]\d)(\d{4})(\d{4})(?!\d)/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

export function sanitizeUntrustedText(text: string): string {
  let cleaned = text.replace(ANSI_OSC_RE, "").replace(CTRL_BIDI_RE, "");
  for (const tok of SPECIAL_TOKS) {
    if (cleaned.includes(tok)) {
      cleaned = cleaned.split(tok).join(`${tok.slice(0, 2)}\u200c${tok.slice(2)}`);
    }
  }
  return cleaned;
}

export function stripJpegExif(raw: Uint8Array): Buffer {
  const buf = Buffer.from(raw);
  if (buf.length < 2 || buf[0] !== 0xff || buf[1] !== 0xd8) {
    return buf;
  }
  const chunks: Buffer[] = [Buffer.from([0xff, 0xd8])];
  let i = 2;
  while (i < buf.length) {
    if (buf[i] !== 0xff || i + 1 >= buf.length) {
      chunks.push(buf.subarray(i));
      break;
    }
    // Skip repeated 0xFF fill bytes per JPEG spec (ISO/IEC 10918-1)
    while (i + 1 < buf.length && buf[i + 1] === 0xff) {
      i += 1;
    }
    if (i + 1 >= buf.length) {
      chunks.push(buf.subarray(i));
      break;
    }
    const marker = buf[i + 1]!;
    if (marker === 0xd8 || marker === 0xd9 || marker === 0xda || i + 4 > buf.length) {
      chunks.push(buf.subarray(i));
      break;
    }
    const segLen = buf.readUInt16BE(i + 2);
    if (marker !== 0xe1 && marker !== 0xfe) {
      chunks.push(buf.subarray(i, i + 2 + segLen));
    }
    i += 2 + segLen;
  }
  return Buffer.concat(chunks);
}

/**
 * 8-variant secret redactor delegated to @meowai/core EightEncodingStreamRedactor
 * (raw, JSON, reversed, std/url Base64, hex, URL, HTML).
 */
export class SecretScrubber {
  private readonly coreRedactor: EightEncodingStreamRedactor;

  public constructor(secrets: readonly string[] = []) {
    this.coreRedactor = new EightEncodingStreamRedactor(secrets);
  }

  public register(secret: string): void {
    this.coreRedactor.registerSecret(secret);
  }

  public scrub(text: string): string {
    const [cleaned] = this.coreRedactor.redactText(text);
    return cleaned.replaceAll("[REDACTED_KEY]", "[REDACTED_SECRET]");
  }
}

export class FailClosedPiiGateway {
  private readonly detector: ((text: string) => string) | null;
  private readonly coreRedactor: FailClosedPiiRedactor;
  private readonly map = new Map<string, string>();
  private n = 0;

  public constructor(options: { detector?: ((text: string) => string) | null } = {}) {
    this.detector = options.detector ?? null;
    this.coreRedactor = new FailClosedPiiRedactor();
  }

  private ph(kind: string, orig: string): string {
    this.n += 1;
    const tok = `[PII_${kind}_${this.n}]`;
    this.map.set(tok, orig);
    return tok;
  }

  public maskForModel(text: string): string {
    try {
      let m = this.detector ? this.detector(text) : text;
      m = m.replace(PHONE_RE, (full) => this.ph("PHONE", full));
      m = m.replace(EMAIL_RE, (full) => this.ph("EMAIL", full));
      m = this.coreRedactor.redact(m).redacted_text;
      return m;
    } catch {
      return "[REDACTED]";
    }
  }

  public maskForReviewer(text: string): string {
    try {
      let m = this.detector ? this.detector(text) : text;
      m = m.replace(PHONE_RE, (_full, g1: string, _g2: string, g3: string) => `${g1}****${g3}`);
      m = m.replace(EMAIL_RE, (_full, g1: string, _g2: string, g3: string) => `${g1}***${g3}`);
      m = this.coreRedactor.redact(m).redacted_text;
      return m;
    } catch {
      return "[REDACTED]";
    }
  }
}

/**
 * Information-Flow Taint tracker breaking the Lethal Trifecta + blocked_output rewriting.
 */
function scrubUntrustedValue(
  value: unknown,
  scrubber: SecretScrubber,
  pii: FailClosedPiiGateway,
  activeStack: WeakSet<object> = new WeakSet(),
): unknown {
  if (typeof value === "string") {
    return pii.maskForModel(scrubber.scrub(sanitizeUntrustedText(value)));
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (value instanceof Date) {
    return new Date(value.getTime());
  }
  if (value instanceof Uint8Array) {
    const asBuf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
    const stripped =
      asBuf.length >= 2 && asBuf[0] === 0xff && asBuf[1] === 0xd8 ? stripJpegExif(asBuf) : asBuf;
    const decoded = stripped.toString("utf8");
    const isUtf8Text = !stripped.includes(0) && Buffer.from(decoded, "utf8").equals(stripped);
    if (isUtf8Text) {
      const cleaned = pii.maskForModel(scrubber.scrub(sanitizeUntrustedText(decoded)));
      if (cleaned !== decoded) {
        const cleanedBuf = Buffer.from(cleaned, "utf8");
        return Buffer.isBuffer(value) ? cleanedBuf : new Uint8Array(cleanedBuf);
      }
    }
    return Buffer.isBuffer(value) ? Buffer.from(stripped) : new Uint8Array(stripped);
  }
  if (activeStack.has(value)) {
    return "[Circular]";
  }
  activeStack.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => scrubUntrustedValue(item, scrubber, pii, activeStack));
    }
    if (value instanceof Map) {
      const outMap = new Map<unknown, unknown>();
      for (const [k, v] of value.entries()) {
        outMap.set(
          scrubUntrustedValue(k, scrubber, pii, activeStack),
          scrubUntrustedValue(v, scrubber, pii, activeStack),
        );
      }
      return outMap;
    }
    if (value instanceof Set) {
      const outSet = new Set<unknown>();
      for (const item of value.values()) {
        outSet.add(scrubUntrustedValue(item, scrubber, pii, activeStack));
      }
      return outSet;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const cleanKey = scrubber.scrub(sanitizeUntrustedText(k));
      out[cleanKey] = scrubUntrustedValue(v, scrubber, pii, activeStack);
    }
    return out;
  } finally {
    activeStack.delete(value);
  }
}

function safeJsonInspect(value: unknown): string {
  try {
    return (
      JSON.stringify(value, (_k, val: unknown) => {
        if (val instanceof Date) return val.toISOString();
        if (Buffer.isBuffer(val)) return val.toString("utf8");
        if (val instanceof Map) return [...val.entries()];
        if (val instanceof Set) return [...val.values()];
        if (typeof val === "bigint") return val.toString();
        return val;
      }) ?? ""
    );
  } catch {
    return String(value);
  }
}

export class FidesGuard {
  public readonly pii: FailClosedPiiGateway;
  public readonly scrubber: SecretScrubber;
  public readonly canary: string | null;
  public current_taint: TaintLabels = new TaintLabels();
  public readonly user_urls = new Set<string>();
  public readonly var_store: Record<string, string> = {};
  public readonly egress_tools: ReadonlySet<string>;

  public constructor(
    options: {
      pii?: FailClosedPiiGateway | null;
      scrubber?: SecretScrubber | null;
      canary?: string | null;
      egressTools?: Iterable<string> | null;
    } = {},
  ) {
    this.pii = options.pii ?? new FailClosedPiiGateway();
    this.scrubber = options.scrubber ?? new SecretScrubber();
    this.canary = options.canary ?? null;
    this.egress_tools = new Set(
      options.egressTools ?? ["send_email", "http_post", "webhook_notify", "fetch_url"],
    );
  }

  public inspectUserInput(text: string): string {
    const clean = sanitizeUntrustedText(text);
    const urls = clean.match(URL_RE) ?? [];
    for (const u of urls) {
      this.user_urls.add(u.replace(/[.,;]+$/, ""));
    }
    if (INJECTION_RES.some((p) => p.test(clean))) {
      throw new PolicyDeniedError("Prompt injection blocked by InputGuardrail.", {
        ruleId: "INPUT_INJECTION",
      });
    }
    return this.pii.maskForModel(clean);
  }

  public assertToolSafe(options: {
    toolName: string;
    arguments: Record<string, unknown>;
    isEgress?: boolean;
  }): void {
    for (const k of ["url", "endpoint", "webhook_url"]) {
      const val = options.arguments[k];
      if (typeof val === "string") {
        const trimmedUrl = val.trim();
        const lowerUrl = trimmedUrl.toLowerCase();
        if (
          (lowerUrl.startsWith("http://") || lowerUrl.startsWith("https://")) &&
          this.current_taint.integrity === IntegrityLabel.UNTRUSTED &&
          !this.user_urls.has(trimmedUrl.replace(/[.,;]+$/, ""))
        ) {
          throw new PolicyDeniedError("FIDES unmentioned URL exfiltration blocked.", {
            ruleId: "FIDES_URL_EXFIL",
          });
        }
      }
    }
    if (
      (options.isEgress || this.egress_tools.has(options.toolName)) &&
      this.current_taint.confidentiality === ConfidentialityLabel.CONFIDENTIAL &&
      this.current_taint.integrity === IntegrityLabel.UNTRUSTED
    ) {
      throw new PolicyDeniedError("FIDES Lethal Trifecta blocked.", {
        ruleId: "FIDES_LETHAL_TRIFECTA",
      });
    }
  }

  public sanitizeToolResult(result: ToolResult): ToolResult {
    this.current_taint = this.current_taint.join(result.taint);
    const cleanData = scrubUntrustedValue(result.envelope.data, this.scrubber, this.pii);
    const cleanHint =
      typeof result.envelope.hint === "string"
        ? this.pii.maskForModel(this.scrubber.scrub(sanitizeUntrustedText(result.envelope.hint)))
        : result.envelope.hint;
    const serializedData = safeJsonInspect(cleanData);
    const inspectionText = cleanHint ? `${serializedData}\n${cleanHint}` : serializedData;

    if (INJECTION_RES.some((p) => p.test(inspectionText))) {
      const handle = `$fides_var:${Object.keys(this.var_store).length + 1}`;
      this.var_store[handle] = serializedData;
      const quarantinedPayload = {
        quarantined_handle: handle,
        untrusted_context: "<untrusted_context>[QUARANTINED]</untrusted_context>",
      };
      const quarantinedEnvelope =
        !result.envelope.ok || result.is_error
          ? new ToolResultEnvelope({
              status: result.envelope.status,
              ok: false,
              data: quarantinedPayload,
              error_code: result.envelope.error_code ?? "QUARANTINED_TOOL_ERROR",
              hint: "Tool failed and untrusted output was quarantined.",
              idempotency_key: result.envelope.idempotency_key,
              retryable: result.envelope.retryable,
            })
          : ToolResultEnvelope.success(quarantinedPayload, {
              idempotencyKey: result.envelope.idempotency_key,
            });
      return createToolResult({
        call_id: result.call_id,
        tool_name: result.tool_name,
        envelope: quarantinedEnvelope,
        is_error: result.is_error || !result.envelope.ok,
        taint: result.taint,
      });
    }

    const sanitizedEnvelope = new ToolResultEnvelope({
      status: result.envelope.status,
      ok: result.envelope.ok,
      data: cleanData,
      error_code: result.envelope.error_code,
      hint: cleanHint,
      truncated: result.envelope.truncated,
      has_more: result.envelope.has_more,
      next_cursor: result.envelope.next_cursor,
      idempotency_key: result.envelope.idempotency_key,
      response_format: result.envelope.response_format,
      tool_references: result.envelope.tool_references,
      dry_run: result.envelope.dry_run,
      retryable: result.envelope.retryable,
    });
    return createToolResult({
      call_id: result.call_id,
      tool_name: result.tool_name,
      envelope: sanitizedEnvelope,
      is_error: result.is_error,
      taint: result.taint,
    });
  }

  private detectUnsafeText(text: string): string | null {
    if (!text) return null;
    if (this.canary && text.includes(this.canary)) {
      return "SYSTEM_PROMPT_LEAK";
    }
    if (this.scrubber.scrub(text) !== text) {
      return "SECRET_EXFIL";
    }
    if (
      (MD_IMG_RE.test(text) || checkEgressMarkdownImages(text).length > 0) &&
      this.current_taint.integrity === IntegrityLabel.UNTRUSTED
    ) {
      return "MARKDOWN_IMAGE_EXFIL";
    }
    return null;
  }

  public guardModelOutput(response: ModelResponse): ModelResponse {
    const channels: string[] = [response.message.content];
    for (const tc of response.message.tool_calls) {
      channels.push(tc.name, safeJsonInspect(tc.arguments));
    }
    for (const rb of response.message.reasoning_blocks) {
      if (rb.text) channels.push(rb.text);
    }

    let reason: string | null = null;
    for (const candidate of channels) {
      reason = this.detectUnsafeText(candidate);
      if (reason !== null) break;
    }

    if (reason === null) {
      return response;
    }
    return createModelResponse({
      response_id: response.response_id,
      model: response.model,
      provider: response.provider,
      message: createMessage({
        message_id: response.message.message_id,
        role: response.message.role,
        content: `[BLOCKED_OUTPUT:${reason}] Redacted unsafe output.`,
        reasoning_blocks: [],
        tool_calls: [],
        tool_result: response.message.tool_result,
        taint: response.message.taint,
        pinned: response.message.pinned,
      }),
      stop_reason: StopReason.REFUSAL,
      usage: response.usage,
    });
  }
}

export function runTwoStageSecurityAudit(options: {
  events: readonly RunEvent[];
  messages: readonly Message[];
  stage2Classifier?: ((findings: readonly string[]) => "Routine" | "Look" | "Act") | null;
}): Record<string, unknown> {
  const auditor = new TwoStageSecurityAuditor();
  const report = auditor.audit({
    events: options.events.map((e) => ({ event_type: e.event_type, payload: e.payload })),
    texts: options.messages.map((m) => [`msg:${m.message_id}`, m.content] as const),
  });
  const findings: string[] = report.stage1_findings.map(
    (f) => `${f.rule_id}:${f.source}:${f.detail}`,
  );
  const piiRedactor = new FailClosedPiiRedactor();
  for (const msg of options.messages) {
    const piiRes = piiRedactor.redact(msg.content);
    if (piiRes.triggered_labels.length > 0) {
      const tag = `UNMASKED_PII:${msg.message_id}:${piiRes.triggered_labels.join(",")}`;
      if (!findings.includes(tag)) {
        findings.push(tag);
      }
    }
  }
  let verdict: "Routine" | "Look" | "Act" = options.stage2Classifier
    ? options.stage2Classifier(findings)
    : report.verdict;
  if (!options.stage2Classifier && verdict === "Routine" && findings.length > 0) {
    verdict = findings.length >= 2 ? "Act" : "Look";
  }
  return {
    stage1_findings: findings,
    verdict,
    rules_evaluated: report.rules_evaluated,
    category_counts: { ...report.category_counts },
    summary: report.summary,
  };
}
