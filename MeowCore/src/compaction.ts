/**
 * Wave C-01: Shared CJK-Aware Token Estimator & Structured Compaction Summary Builder (ADR-001 Layer-0).
 */

import { canonicalizeJcs } from "./crypto.js";
import { estimateCjkAwareTokens } from "./text-search.js";

const EXACT_ID_RE =
  /(?:chunk:\/\/\d+|sha256=[0-9a-fA-F]{8,64}|\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b|\b(?:run|sess|doc|apr|tkt|ord|sku|job|batch|call|msg|rev|prop|trace|usr|tenant)_[A-Za-z0-9_-]{3,40}\b|\b[A-Z]{2,8}-[A-Z0-9]{1,8}(?:-[A-Z0-9]{1,8})?\b)/g;

const ARTIFACT_PATH_RE =
  /(?:(?:[A-Za-z0-9_.-]+\/)+[A-Za-z0-9_.-]+\.(?:py|ts|tsx|js|mjs|cjs|json|jsonl|sql|md|yml|yaml|toml|txt|csv|pdf|docx))/g;

const CONSTRAINT_HINTS = [
  "MUST",
  "NEVER",
  "DO NOT",
  "FORBIDDEN",
  "PROHIBITED",
  "必须",
  "严禁",
  "禁止",
  "不可",
  "不得",
  "约束",
  "红线",
];

const ORIG_Q_RE = /<original_question>([\s\S]*?)<\/original_question>/;
const PROHIBITION_BLOCK_RE = /<l1_prohibitions>([\s\S]*?)<\/l1_prohibitions>/;

function msgField(msg: unknown, name: string, fallback: unknown = undefined): unknown {
  if (msg !== null && typeof msg === "object") {
    const val = (msg as Record<string, unknown>)[name];
    return val !== undefined ? val : fallback;
  }
  return fallback;
}

function sliceSafe(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  const cps = Array.from(text);
  return cps.length <= maxChars ? text : cps.slice(0, maxChars).join("");
}

export function extractExactIdentifiers(
  text: string,
  options: { maxItems?: number } = {},
): string[] {
  const maxItems = options.maxItems ?? 32;
  const seen: string[] = [];
  for (const match of text.matchAll(EXACT_ID_RE)) {
    const val = match[0];
    if (!seen.includes(val)) {
      seen.push(val);
      if (seen.length >= maxItems) break;
    }
  }
  return seen;
}

export function extractArtifactPaths(
  text: string,
  options: { maxItems?: number } = {},
): string[] {
  const maxItems = options.maxItems ?? 24;
  const seen: string[] = [];
  for (const match of text.matchAll(ARTIFACT_PATH_RE)) {
    const val = match[0];
    if (!seen.includes(val)) {
      seen.push(val);
      if (seen.length >= maxItems) break;
    }
  }
  return seen;
}

export function estimateMessagesTokensCjk(
  messages: readonly unknown[],
  options: { underestimateFactor?: number; tools?: readonly unknown[] } = {},
): number {
  const underestimateFactor = options.underestimateFactor ?? 1.0;
  let total = 0;
  for (const msg of messages) {
    const content = String(msgField(msg, "content", "") ?? "");
    total += 4;
    if (content) {
      total += estimateCjkAwareTokens(content);
    }
    const toolCalls = (msgField(msg, "tool_calls", null) as unknown[] | null) ?? [];
    for (const tc of toolCalls) {
      const tcName = String(msgField(tc, "name", "") ?? "");
      const tcArgs = msgField(tc, "arguments", null);
      const argsStr = tcArgs != null ? canonicalizeJcs(tcArgs) : "";
      total += estimateCjkAwareTokens(`${tcName} ${argsStr}`);
    }
  }
  for (const tool of options.tools ?? []) {
    const tName = String(msgField(tool, "name", "") ?? "");
    const tDesc = String(msgField(tool, "description", "") ?? "");
    const tSchema = msgField(tool, "input_schema", null) ?? msgField(tool, "parameters", null);
    const schemaStr = tSchema != null ? canonicalizeJcs(tSchema) : "";
    total += estimateCjkAwareTokens(`${tName} ${tDesc} ${schemaStr}`);
  }
  return Math.max(1, Math.trunc(Math.max(1, total) * Math.max(1.0, underestimateFactor)));
}

export class StructuredCompactionSummary {
  public readonly goal: string;
  public readonly l1_prohibitions: string[];
  public readonly hard_constraints: string[];
  public readonly decisions: string[];
  public readonly artifacts: string[];
  public readonly exact_ids: string[];
  public readonly narrative_summary: string;

  public constructor(params: {
    goal?: string;
    l1_prohibitions?: string[];
    hard_constraints?: string[];
    decisions?: string[];
    artifacts?: string[];
    exact_ids?: string[];
    narrative_summary?: string;
  } = {}) {
    this.goal = params.goal ?? "";
    this.l1_prohibitions = [...(params.l1_prohibitions ?? [])];
    this.hard_constraints = [...(params.hard_constraints ?? [])];
    this.decisions = [...(params.decisions ?? [])];
    this.artifacts = [...(params.artifacts ?? [])];
    this.exact_ids = [...(params.exact_ids ?? [])];
    this.narrative_summary = params.narrative_summary ?? "";
  }

  public renderXml(): string {
    const esc = (raw: string): string =>
      raw.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    const safeGoal = esc(this.goal);
    const lines: string[] = [
      `<original_question>${safeGoal}</original_question>`,
      '<compaction_summary read_only="true">',
      `<goal>${safeGoal}</goal>`,
      "<l1_prohibitions>",
      ...(this.l1_prohibitions.length > 0
        ? this.l1_prohibitions.map((item) => `- ${esc(item)}`)
        : ["- (none)"]),
      "</l1_prohibitions>",
      "<hard_constraints>",
      ...(this.hard_constraints.length > 0
        ? this.hard_constraints.map((item) => `- ${esc(item)}`)
        : ["- (none)"]),
      "</hard_constraints>",
      "<decisions>",
      ...(this.decisions.length > 0
        ? this.decisions.map((item) => `- ${esc(item)}`)
        : ["- (none)"]),
      "</decisions>",
      "<artifacts>",
      ...(this.artifacts.length > 0
        ? this.artifacts.map((item) => `- ${esc(item)}`)
        : ["- (none)"]),
      "</artifacts>",
      "<exact_ids>",
      ...(this.exact_ids.length > 0
        ? this.exact_ids.map((item) => `- ${esc(item)}`)
        : ["- (none)"]),
      "</exact_ids>",
      ...(this.narrative_summary.trim()
        ? ["<narrative_summary>", esc(this.narrative_summary.trim()), "</narrative_summary>"]
        : []),
      "</compaction_summary>",
    ];
    return lines.join("\n");
  }
}

export function buildStructuredCompactionSummary(
  messages: readonly unknown[],
  options: {
    maxItemChars?: number;
    llmSummarizer?: ((msgs: readonly unknown[]) => string) | null;
  } = {},
): StructuredCompactionSummary {
  const maxItemChars = options.maxItemChars ?? 240;
  let goal = "";
  const l1Prohibitions: string[] = [];
  const hardConstraints: string[] = [];
  const decisions: string[] = [];
  const artifacts: string[] = [];
  const exactIds: string[] = [];

  const appendUnique = (target: string[], value: string, limit: number): void => {
    const cleaned = value.trim();
    if (cleaned && !target.includes(cleaned) && target.length < limit) {
      target.push(cleaned);
    }
  };

  // Anti-recursive-summary guard: carry forward anchors from prior read-only summaries, never re-summarize them!
  const rawNonSummary: unknown[] = [];
  for (const msg of messages) {
    const msgId = String(msgField(msg, "message_id", "") ?? "");
    const content = String(msgField(msg, "content", "") ?? "");
    const isPriorSummary =
      msgId.startsWith("compact_summary_") || content.includes("<compaction_summary");
    if (isPriorSummary) {
      if (!goal) {
        const mQ = ORIG_Q_RE.exec(content);
        if (mQ?.[1]?.trim()) {
          goal = sliceSafe(mQ[1].trim(), maxItemChars * 2);
        }
      }
      const mProh = PROHIBITION_BLOCK_RE.exec(content);
      if (mProh?.[1]) {
        for (const ln of mProh[1].split(/\r?\n/)) {
          const cleaned = ln.trim().replace(/^-\s*/, "").trim();
          if (cleaned && cleaned !== "(none)") {
            appendUnique(l1Prohibitions, sliceSafe(cleaned, maxItemChars), 16);
          }
        }
      }
      for (const foundId of extractExactIdentifiers(content)) {
        appendUnique(exactIds, foundId, 32);
      }
      continue;
    }
    rawNonSummary.push(msg);
  }

  for (const msg of rawNonSummary) {
    const role = String(msgField(msg, "role", "") ?? "").toLowerCase();
    const content = String(msgField(msg, "content", "") ?? "");
    const pinned = Boolean(msgField(msg, "pinned", false));

    if (!goal && role === "user" && content.trim()) {
      goal = sliceSafe(content.trim(), maxItemChars * 2);
    }

    if ((role === "system" || pinned) && content.trim()) {
      for (const line of content.split(/\r?\n/)) {
        const stripped = line.trim();
        const upper = stripped.toUpperCase();
        if (stripped && CONSTRAINT_HINTS.some((tok) => stripped.includes(tok) || upper.includes(tok))) {
          appendUnique(l1Prohibitions, sliceSafe(stripped, maxItemChars), 16);
        }
      }
      if (pinned && role !== "system") {
        appendUnique(hardConstraints, `PINNED_SAFETY: ${sliceSafe(content, maxItemChars)}`, 16);
      }
    } else if ((role === "developer" || role === "user") && content) {
      for (const line of content.split(/\r?\n/)) {
        const stripped = line.trim();
        const upper = stripped.toUpperCase();
        if (stripped && CONSTRAINT_HINTS.some((tok) => stripped.includes(tok) || upper.includes(tok))) {
          appendUnique(hardConstraints, sliceSafe(stripped, maxItemChars), 16);
        }
      }
    }

    for (const foundId of extractExactIdentifiers(content)) {
      appendUnique(exactIds, foundId, 32);
    }
    for (const p of extractArtifactPaths(content)) {
      appendUnique(artifacts, p, 24);
    }

    const toolCalls = (msgField(msg, "tool_calls", null) as unknown[] | null) ?? [];
    for (const tc of toolCalls) {
      const tcName = String(msgField(tc, "name", "") ?? "");
      const tcId = String(msgField(tc, "call_id", "") ?? "");
      const tcArgs = msgField(tc, "arguments", null);
      if (tcId) appendUnique(exactIds, tcId, 32);
      if (tcArgs !== null && typeof tcArgs === "object" && !Array.isArray(tcArgs)) {
        const argsText = canonicalizeJcs(tcArgs);
        for (const foundId of extractExactIdentifiers(argsText)) {
          appendUnique(exactIds, foundId, 32);
        }
        for (const p of extractArtifactPaths(argsText)) {
          appendUnique(artifacts, p, 24);
        }
      }
      if (tcName) appendUnique(artifacts, `tool:${tcName}`, 24);
    }
  }

  for (const msg of rawNonSummary.slice(-6)) {
    const role = String(msgField(msg, "role", "") ?? "").toLowerCase();
    const content = String(msgField(msg, "content", "") ?? "").trim();
    if (content && (role === "assistant" || role === "user")) {
      appendUnique(decisions, `[${role}] ${sliceSafe(content, maxItemChars)}`, 8);
    }
  }

  let narrativeSummary = "";
  if (options.llmSummarizer && rawNonSummary.length > 0) {
    try {
      const raw = options.llmSummarizer(rawNonSummary);
      if (typeof raw === "string" && raw.trim()) {
        narrativeSummary = sliceSafe(raw.trim(), maxItemChars * 8);
      }
    } catch {
      narrativeSummary = "";
    }
  }

  return new StructuredCompactionSummary({
    goal,
    l1_prohibitions: l1Prohibitions,
    hard_constraints: hardConstraints,
    decisions,
    artifacts,
    exact_ids: exactIds,
    narrative_summary: narrativeSummary,
  });
}
