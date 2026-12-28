/**
 * Stage 5 Dual-End Fail-Closed PII Gateway & Reviewer-Side HITL Ticket Anonymizer.
 */

import { FailClosedPiiRedactor, type PiiRedactionResult } from "@meowai/core";

export type { PiiRedactionResult };

const SENSITIVE_REVIEWER_KEYS = new Set<string>([
  "phone",
  "mobile",
  "telephone",
  "email",
  "id_card",
  "national_id",
  "ssn",
  "bank_card",
  "card_number",
  "iban",
  "password",
  "secret",
  "token",
  "api_key",
  "customer_name",
  "full_name",
  "home_address",
  "address",
]);

export class DualEndPiiGateway {
  private readonly _redactor: FailClosedPiiRedactor;

  public constructor(redactor?: FailClosedPiiRedactor) {
    this._redactor =
      redactor ??
      new FailClosedPiiRedactor({
        failClosedPlaceholder: "[REDACTED_PII_GATEWAY_FAIL_CLOSED]",
        requireLuhnForCards: false,
      });
  }

  public redactIngress(text: string, options: { forceFailureForTest?: boolean } = {}): PiiRedactionResult {
    return this._redactor.redact(text, options);
  }

  public redactEgress(text: string, options: { forceFailureForTest?: boolean } = {}): PiiRedactionResult {
    return this._redactor.redact(text, options);
  }

  public redactMapping(
    payload: Record<string, unknown>,
    options: { mask_sensitive_keys?: boolean; forceFailureForTest?: boolean } = {},
  ): { cleaned: Record<string, unknown>; triggered_labels: string[] } {
    const triggered: string[] = [];

    const walk = (node: unknown): unknown => {
      if (typeof node === "string") {
        const res = this._redactor.redact(node, { forceFailureForTest: options.forceFailureForTest });
        triggered.push(...res.triggered_labels);
        return res.redacted_text;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item));
      }
      if (node !== null && typeof node === "object") {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          const low = k.trim().toLowerCase();
          if (options.mask_sensitive_keys && SENSITIVE_REVIEWER_KEYS.has(low)) {
            triggered.push(`reviewer_key:${low}`);
            out[k] = "[ANONYMIZED_FOR_REVIEWER]";
          } else {
            out[k] = walk(v);
          }
        }
        return out;
      }
      return node;
    };

    const cleaned = walk(payload) as Record<string, unknown>;
    return { cleaned, triggered_labels: [...new Set(triggered)] };
  }
}

export function anonymizeApprovalTicketForReviewer(
  ticketPayload: Record<string, unknown>,
  options: { gateway?: DualEndPiiGateway; forceFailureForTest?: boolean } = {},
): Record<string, unknown> {
  const gw = options.gateway ?? new DualEndPiiGateway();
  const rawArgs = ticketPayload["args"];
  const argsObj =
    rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
      ? (rawArgs as Record<string, unknown>)
      : {};
  const { cleaned, triggered_labels } = gw.redactMapping(argsObj, {
    mask_sensitive_keys: true,
    forceFailureForTest: options.forceFailureForTest,
  });
  return {
    ...ticketPayload,
    args: cleaned,
    reviewer_anonymized: true,
    anonymized_labels: triggered_labels,
  };
}
