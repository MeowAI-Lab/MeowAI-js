/**
 * Stage 3 Outbound Fail-Closed PII Guard & Zero-Tolerance Compliance Script Vector Fallback.
 */

import { FailClosedPiiRedactor } from "@meowai/core";

const TOKEN_RE = /[a-z0-9]+|[\u4e00-\u9fff]/g;

function vectorize(text: string): Map<string, number> {
  const tokens = text.trim().toLowerCase().match(TOKEN_RE) ?? [];
  const feats = new Map<string, number>();
  for (const t of tokens) {
    feats.set(t, (feats.get(t) ?? 0) + 1);
  }
  for (let i = 0; i < tokens.length - 1; i += 1) {
    const bg = `${tokens[i]}_${tokens[i + 1]}`;
    feats.set(bg, (feats.get(bg) ?? 0) + 1);
  }
  return feats;
}

function cosine(a: Map<string, number>, b: Map<string, number>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (const [k, v] of a.entries()) {
    na += v * v;
    const bv = b.get(k);
    if (bv !== undefined) dot += v * bv;
  }
  for (const v of b.values()) nb += v * v;
  if (dot <= 0 || na <= 0 || nb <= 0) return 0;
  return dot / (Math.sqrt(na) * Math.sqrt(nb));
}

export interface ComplianceScriptEntry {
  readonly script_id: string;
  readonly intent_description: string;
  readonly approved_verbatim_text: string;
  readonly tenant_id?: string;
}

export interface ComplianceFallbackMatch {
  readonly matched: boolean;
  readonly script_id: string | null;
  readonly score: number;
  readonly verbatim_text: string;
}

export class ComplianceScriptVectorFallback {
  public readonly min_similarity: number;
  public readonly default_safe_script: string;
  private readonly _entries: Array<{ entry: Required<ComplianceScriptEntry>; vec: Map<string, number> }> = [];

  public constructor(
    entries: readonly ComplianceScriptEntry[] = [],
    options: { min_similarity?: number; default_safe_script?: string } = {},
  ) {
    this.min_similarity = Math.max(0, Math.min(1, options.min_similarity ?? 0.2));
    this.default_safe_script =
      options.default_safe_script ??
      "The automated assistant is temporarily operating in safe fallback mode. " +
        "Your request has been queued for priority specialist assistance.";
    for (const e of entries) {
      this.addScript(e);
    }
  }

  public addScript(entry: ComplianceScriptEntry): void {
    const normalized: Required<ComplianceScriptEntry> = {
      script_id: entry.script_id,
      intent_description: entry.intent_description,
      approved_verbatim_text: entry.approved_verbatim_text,
      tenant_id: entry.tenant_id ?? "global",
    };
    this._entries.push({
      entry: normalized,
      vec: vectorize(`${normalized.intent_description} ${normalized.approved_verbatim_text}`),
    });
  }

  public matchTop1(input: { query: string; tenant_id: string }): ComplianceFallbackMatch {
    const qVec = vectorize(input.query);
    let best: Required<ComplianceScriptEntry> | null = null;
    let bestScore = 0;
    for (const { entry, vec } of this._entries) {
      if (entry.tenant_id !== "global" && entry.tenant_id !== input.tenant_id) continue;
      const score = cosine(qVec, vec);
      if (score > bestScore) {
        bestScore = score;
        best = entry;
      }
    }
    if (best && bestScore >= this.min_similarity) {
      return Object.freeze({
        matched: true,
        script_id: best.script_id,
        score: Number(bestScore.toFixed(4)),
        verbatim_text: best.approved_verbatim_text,
      });
    }
    return Object.freeze({
      matched: false,
      script_id: null,
      score: Number(bestScore.toFixed(4)),
      verbatim_text: this.default_safe_script,
    });
  }
}

export class ModelOutboundPiiGuard {
  private readonly _redactor: FailClosedPiiRedactor;

  public constructor(redactor?: FailClosedPiiRedactor) {
    this._redactor = redactor ?? new FailClosedPiiRedactor({ requireLuhnForCards: true });
  }

  public redactMessages(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: { force_failure_for_test?: boolean } = {},
  ): { messages: Array<Record<string, unknown>>; triggered_labels: string[] } {
    const labels = new Set<string>();
    const out = messages.map((raw) => {
      const msg: Record<string, unknown> = { ...raw };
      const content = msg["content"];
      if (typeof content === "string") {
        const res = this._redactor.redact(content, {
          forceFailureForTest: Boolean(options.force_failure_for_test),
        });
        msg["content"] = res.redacted_text;
        for (const l of res.triggered_labels) labels.add(l);
      } else if (Array.isArray(content)) {
        msg["content"] = (content as unknown[]).map((part) => {
          if (
            part &&
            typeof part === "object" &&
            !Array.isArray(part) &&
            typeof (part as Record<string, unknown>)["text"] === "string"
          ) {
            const p = { ...(part as Record<string, unknown>) };
            const res = this._redactor.redact(String(p["text"]), {
              forceFailureForTest: Boolean(options.force_failure_for_test),
            });
            p["text"] = res.redacted_text;
            for (const l of res.triggered_labels) labels.add(l);
            return p;
          }
          return part;
        });
      }
      return msg;
    });
    return { messages: out, triggered_labels: Array.from(labels).sort() };
  }
}
