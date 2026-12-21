/**
 * Multi-language temporary-phrase write gate & PII scrubber for long-term memory (Ch 6).
 */

import { DualEndPIIGateway } from "../security/pii.js";

const TEMP_PHRASE_PATTERNS: readonly RegExp[] = [
  /(?:今天临时|临时查一下|临时问一下|随便测一下|帮我测试一次|仅本次有效|只查这一次)/,
  /\b(?:just\s+for\s+today|temporary\s+test|one[- ]?off\s+check|only\s+this\s+once)\b/i,
];

export interface WriteGateDecision {
  readonly allowed: boolean;
  readonly cleaned_content: string;
  readonly reason: string | null;
}

export class MemoryWriteGate {
  private readonly pii: DualEndPIIGateway;

  public constructor(piiGateway?: DualEndPIIGateway | null) {
    this.pii = piiGateway ?? new DualEndPIIGateway();
  }

  public async evaluate(content: string, options: { scope: string }): Promise<WriteGateDecision> {
    const stripped = content.trim();
    if (!stripped) {
      return Object.freeze({ allowed: false, cleaned_content: "", reason: "EMPTY_CONTENT" });
    }

    if (options.scope === "user:" || options.scope === "app:") {
      for (const pat of TEMP_PHRASE_PATTERNS) {
        const match = pat.exec(stripped);
        if (match) {
          return Object.freeze({
            allowed: false,
            cleaned_content: "",
            reason: `EPHEMERAL_PHRASE_BLOCKED:${match[0]}`,
          });
        }
      }
    }

    const redacted = await this.pii.redactForLlm(stripped);
    return Object.freeze({
      allowed: true,
      cleaned_content: redacted.redacted_text,
      reason: null,
    });
  }
}
