/**
 * Dual-End Fail-Closed PII Redaction Gateway (Ch 14 / Ch 22).
 */

import { PII_PATTERNS, stripInvisibleUnicode } from "@meowai/core";

import { MeowRAGError } from "../domain/errors.js";

export class PIIRedactionFailedError extends MeowRAGError {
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
  readonly redacted_text: string;
  readonly redacted_count: number;
  readonly placeholder_map: Record<string, string>;
}

async function runWithTimeout<T>(promise: Promise<T>, timeoutSeconds: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error("NER_HOOK_TIMEOUT")),
          Math.max(10, Math.round(timeoutSeconds * 1000)),
        );
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export class DualEndPIIGateway {
  private readonly customNerHook: CustomNERHook | null;
  private readonly hookTimeoutSeconds: number;

  public constructor(options: {
    customNerHook?: CustomNERHook | null;
    hookTimeoutSeconds?: number;
  } = {}) {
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
        const match = /^<([A-Z0-9_]+)_(\d+)>$/.exec(placeholder);
        if (match) {
          const tag = match[1]!;
          const num = Number.parseInt(match[2]!, 10);
          if (Number.isSafeInteger(num)) {
            counters.set(tag, Math.max(counters.get(tag) ?? 0, num));
          }
        } else {
          const tag = placeholder.replace(/^<|>$/g, "").replace(/_\d+$/, "");
          counters.set(tag, Math.max(counters.get(tag) ?? 0, 1));
        }
      }

      let count = 0;
      let out = stripInvisibleUnicode(text);
      for (const [label, basePattern] of PII_PATTERNS) {
        const pattern = new RegExp(
          basePattern.source,
          basePattern.flags.includes("g") ? basePattern.flags : `${basePattern.flags}g`,
        );
        out = out.replace(pattern, (raw) => {
          count += 1;
          const existing = reverseMap.get(raw);
          if (existing) return existing;
          const nextIdx = (counters.get(label) ?? 0) + 1;
          counters.set(label, nextIdx);
          const token = `<${label}_${nextIdx}>`;
          mapping[token] = raw;
          reverseMap.set(raw, token);
          return token;
        });
      }

      if (this.customNerHook) {
        out = await runWithTimeout(this.customNerHook(out), this.hookTimeoutSeconds);
      }
      return { redacted_text: out, redacted_count: count, placeholder_map: mapping };
    } catch (err) {
      const name = err instanceof Error ? err.constructor.name : typeof err;
      throw new PIIRedactionFailedError(`LLM-side PII redactor failed: ${name}`);
    }
  }

  public async redactForHumanUi(text: string): Promise<RedactionResult> {
    try {
      let count = 0;
      let out = stripInvisibleUnicode(text);
      for (const [label, basePattern] of PII_PATTERNS) {
        const pattern = new RegExp(
          basePattern.source,
          basePattern.flags.includes("g") ? basePattern.flags : `${basePattern.flags}g`,
        );
        out = out.replace(pattern, (raw) => {
          count += 1;
          if (label === "PHONE" && raw.length === 11) {
            return `${raw.slice(0, 3)}****${raw.slice(-4)}`;
          }
          if (label === "EMAIL") {
            const idx = raw.indexOf("@");
            const local = raw.slice(0, idx);
            const domain = raw.slice(idx + 1);
            return `${local.slice(0, 2)}***@${domain}`;
          }
          if ((label === "IDCARD" || label === "BANKCARD") && raw.length >= 8) {
            return `${raw.slice(0, 4)}********${raw.slice(-4)}`;
          }
          return `[REDACTED_${label}]`;
        });
      }

      if (this.customNerHook) {
        out = await runWithTimeout(this.customNerHook(out), this.hookTimeoutSeconds);
      }
      return { redacted_text: out, redacted_count: count, placeholder_map: {} };
    } catch (err) {
      const name = err instanceof Error ? err.constructor.name : typeof err;
      throw new PIIRedactionFailedError(`Human-UI PII redactor failed: ${name}`);
    }
  }
}
