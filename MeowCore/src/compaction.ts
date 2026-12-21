/**
 * Wave C-01: Shared CJK-Aware Token Estimator & Structured Compaction Summary Builder (ADR-001 Layer-0).
 */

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
  "必须",
  "严禁",
  "禁止",
  "不可",
  "约束",
];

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
  options: { underestimateFactor?: number } = {},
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
      const argsStr = tcArgs != null ? JSON.stringify(tcArgs) : "";
      total += estimateCjkAwareTokens(`${tcName} ${argsStr}`);
    }
  }
  return Math.max(1, Math.trunc(Math.max(1, total) * Math.max(1.0, underestimateFactor)));
}

export class StructuredCompactionSummary {
  public readonly goal: string;
  public readonly hard_constraints: string[];
  public readonly decisions: string[];
  public readonly artifacts: string[];
  public readonly exact_ids: string[];

  public constructor(params: {
    goal?: string;
    hard_constraints?: string[];
    decisions?: string[];
    artifacts?: string[];
    exact_ids?: string[];
  } = {}) {
    this.goal = params.goal ?? "";
    this.hard_constraints = [...(params.hard_constraints ?? [])];
    this.decisions = [...(params.decisions ?? [])];
    this.artifacts = [...(params.artifacts ?? [])];
    this.exact_ids = [...(params.exact_ids ?? [])];
  }

  public renderXml(): string {
    const esc = (raw: string): string =>
      raw.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
    const safeGoal = esc(this.goal);
    const lines: string[] = [
      `<original_question>${safeGoal}</original_question>`,
      '<compaction_summary read_only="true">',
      `<goal>${safeGoal}</goal>`,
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
      "</compaction_summary>",
    ];
    return lines.join("\n");
  }
}

export function buildStructuredCompactionSummary(
  messages: readonly unknown[],
  options: { maxItemChars?: number } = {},
): StructuredCompactionSummary {
  const maxItemChars = options.maxItemChars ?? 240;
  let goal = "";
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

  for (const msg of messages) {
    const role = String(msgField(msg, "role", "") ?? "").toLowerCase();
    const content = String(msgField(msg, "content", "") ?? "");
    const pinned = Boolean(msgField(msg, "pinned", false));

    if (!goal && role === "user" && content.trim()) {
      goal = sliceSafe(content.trim(), maxItemChars * 2);
    }

    if (pinned && role !== "system" && content.trim()) {
      appendUnique(hardConstraints, `PINNED_SAFETY: ${sliceSafe(content, maxItemChars)}`, 16);
    } else if ((role === "system" || role === "developer" || role === "user") && content) {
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
        const argsText = JSON.stringify(tcArgs);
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

  for (const msg of messages.slice(-6)) {
    const role = String(msgField(msg, "role", "") ?? "").toLowerCase();
    const content = String(msgField(msg, "content", "") ?? "").trim();
    if (content && (role === "assistant" || role === "user")) {
      appendUnique(decisions, `[${role}] ${sliceSafe(content, maxItemChars)}`, 8);
    }
  }

  return new StructuredCompactionSummary({
    goal,
    hard_constraints: hardConstraints,
    decisions,
    artifacts,
    exact_ids: exactIds,
  });
}
