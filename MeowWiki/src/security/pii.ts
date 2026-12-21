/**
 * Dual-End Fail-Closed PII Redaction Gateway (Ch 14 / Ch 22).
 */

import { PII_PATTERNS, stripInvisibleUnicode } from "@meowai/core";

import { MeowWikiError } from "../domain/errors.js";

export class PIIRedactionFailedError extends MeowWikiError {
  public override readonly code = "PII_REDACTION_FAILED_CLOSED";

  public constructor(
    message = "PII redaction service failed; request blocked (Fail-Closed).",
  ) {
    super(message, {
      safePublicMessage: "Security redaction check failed; request cannot proceed.",
    });
  }
}

export type CustomNERHook = (text: string) => Promise<string>;

export interface RedactionResult {
  redacted_text: string;
  redacted_count: number;
  placeholder_map: Record<string, string>;
}

async function runWithTimeout<T>(promise: Promise<T>, timeoutSeconds: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new Error("Custom NER hook timed out"));
        }, timeoutSeconds * 1000);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export class DualEndPIIGateway {
  private readonly customNerHook: CustomNERHook | null;
  private readonly hookTimeoutSeconds: number;

  public constructor(
    options: { customNerHook?: CustomNERHook | null; hookTimeoutSeconds?: number } = {},
  ) {
    this.customNerHook = options.customNerHook ?? null;
    this.hookTimeoutSeconds = options.hookTimeoutSeconds ?? 2.0;
  }

  public async redactForLlm(
    text: string,
    options: { existingMap?: Record<string, string> | null } = {},
  ): Promise<RedactionResult> {
    try {
      const mapping: Record<string, string> = { ...(options.existingMap ?? {}) };
      const reverseMap = new Map<string, string>();
      const counters = new Map<string, number>();

      for (const [placeholder, rawVal] of Object.entries(mapping)) {
        reverseMap.set(rawVal, placeholder);
        const strippedTag = placeholder.replace(/^<|>$/g, "");
        const lastIdx = strippedTag.lastIndexOf("_");
        const tag = lastIdx > 0 ? strippedTag.slice(0, lastIdx) : strippedTag;
        const rawSuffix = lastIdx > 0 ? strippedTag.slice(lastIdx + 1) : "";
        const parsedIdx = /^\d+$/.test(rawSuffix) ? Number.parseInt(rawSuffix, 10) : 1;
        counters.set(tag, Math.max(counters.get(tag) ?? 0, parsedIdx));
      }

      let count = 0;
      let out = stripInvisibleUnicode(text);
      for (const [label, pattern] of PII_PATTERNS) {
        const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
        const globalPattern = new RegExp(pattern.source, flags);
        out = out.replace(globalPattern, (raw) => {
          count += 1;
          const existing = reverseMap.get(raw);
          if (existing !== undefined) {
            return existing;
          }
          const nextIdx = (counters.get(label) ?? 0) + 1;
          counters.set(label, nextIdx);
          const token = `<${label}_${nextIdx}>`;
          mapping[token] = raw;
          reverseMap.set(raw, token);
          return token;
        });
      }

      if (this.customNerHook !== null) {
        out = await runWithTimeout(this.customNerHook(out), this.hookTimeoutSeconds);
      }

      return {
        redacted_text: out,
        redacted_count: count,
        placeholder_map: mapping,
      };
    } catch (err) {
      const errName = err instanceof Error ? err.name : typeof err;
      throw new PIIRedactionFailedError(`LLM-side PII redactor failed: ${errName}`);
    }
  }

  public async redactForHumanUi(text: string): Promise<RedactionResult> {
    try {
      let count = 0;
      let out = stripInvisibleUnicode(text);
      for (const [label, pattern] of PII_PATTERNS) {
        const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
        const globalPattern = new RegExp(pattern.source, flags);
        out = out.replace(globalPattern, (raw) => {
          count += 1;
          if (label === "PHONE" && raw.length === 11) {
            return `${raw.slice(0, 3)}****${raw.slice(-4)}`;
          }
          if (label === "EMAIL") {
            const atIdx = raw.indexOf("@");
            if (atIdx >= 0) {
              const local = raw.slice(0, atIdx);
              const domain = raw.slice(atIdx + 1);
              return `${local.slice(0, 2)}***@${domain}`;
            }
          }
          if ((label === "IDCARD" || label === "BANKCARD") && raw.length >= 8) {
            return `${raw.slice(0, 4)}********${raw.slice(-4)}`;
          }
          return `[REDACTED_${label}]`;
        });
      }

      if (this.customNerHook !== null) {
        out = await runWithTimeout(this.customNerHook(out), this.hookTimeoutSeconds);
      }

      return {
        redacted_text: out,
        redacted_count: count,
        placeholder_map: {},
      };
    } catch (err) {
      const errName = err instanceof Error ? err.name : typeof err;
      throw new PIIRedactionFailedError(`Human-UI PII redactor failed: ${errName}`);
    }
  }
}
