/**
 * Stage-1 Text Ingress Sanitizer: Unicode/BiDi/Tag/NFKC normalization, control-token scrub & Fail-Closed PII.
 */

import { FailClosedPiiRedactor, normalizeUntrustedText } from "@meowai/core";

const CHAT_CONTROL_TOKEN_RE =
  /<\|(?:im_start|im_end|eot_id|endoftext|start_header_id|end_header_id)\|>/g;

export function sanitizeIngressText(text: string): string {
  const norm = normalizeUntrustedText(text);
  return norm.replace(CHAT_CONTROL_TOKEN_RE, "[CTRL_STRIPPED]");
}

export class FailClosedPiiGateway {
  private readonly core: FailClosedPiiRedactor;

  public constructor(options: { externalDetector?: ((text: string) => string) | null } = {}) {
    this.core = new FailClosedPiiRedactor({
      externalDetector: options.externalDetector ?? null,
      failClosedPlaceholder: "[REDACTED]",
      requireLuhnForCards: true,
    });
  }

  public sanitize(text: string): [string, boolean] {
    const res = this.core.redact(text);
    const failedClosed = res.triggered_labels.includes("fail_closed_error");
    if (failedClosed) {
      return ["[REDACTED]", true];
    }
    const masked = res.redacted_text
      .replaceAll("[REDACTED_API_KEY]", "[API_KEY_REDACTED]")
      .replaceAll("[REDACTED_JWT]", "[JWT_REDACTED]")
      .replaceAll("[REDACTED_PRIVATE_KEY]", "[PRIVATE_KEY_REDACTED]")
      .replaceAll("[REDACTED_EMAIL]", "[EMAIL_REDACTED]")
      .replaceAll("[REDACTED_CN_ID]", "[CN_ID_REDACTED]")
      .replaceAll("[REDACTED_PHONE]", "[PHONE_REDACTED]")
      .replaceAll("[REDACTED_BANK_CARD]", "[CARD_REDACTED]");
    return [masked, false];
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
