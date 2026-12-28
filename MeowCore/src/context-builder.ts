/**
 * Stage 4: Unified 3-Tier GSSC ContextBuilder, Boundary Guards, Volatility Lint & Safe TOON Codec (Layer 0).
 */

import crypto from "node:crypto";

import { canonicalizeJcs } from "./crypto.js";
import { estimateCjkAwareTokens } from "./text-search.js";

export enum ContextTier {
  STATIC_PREFIX = "static_prefix",
  SEMI_STATIC = "semi_static",
  DYNAMIC_TAIL = "dynamic_tail",
}

export enum BoundaryKind {
  COMPACTION = "compaction",
  MEMORY = "memory",
  REVIEWED_ARTIFACT = "reviewed_artifact",
}

const ISO_TIMESTAMP_RE =
  /\b20\d{2}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b/;
const UUID_RE =
  /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/;
const VOLATILE_KEY_RE =
  /\b(?:trace_id|traceparent|span_id|request_id|run_id)\s*[:=]\s*[A-Za-z0-9_.:-]{4,}/i;

const EPHEMERAL_COMPACTION_MARKERS: readonly string[] = [
  "<compaction_summary",
  "<persisted-output",
  "[micro-compacted",
  "[MICRO_COMPACTED_TOOL_RESULT",
  "[OFFLOADED ",
  "[VOICE_COMPACTED_CONTEXT]",
  "<rewind_summary",
];

export function lintStaticPrefixVolatility(text: string): string[] {
  if (!text) return [];
  const warnings: string[] = [];
  if (ISO_TIMESTAMP_RE.test(text)) {
    warnings.push("VOLATILE_TIMESTAMP_IN_STATIC_PREFIX");
  }
  if (VOLATILE_KEY_RE.test(text)) {
    warnings.push("VOLATILE_TRACE_OR_RUN_ID_IN_STATIC_PREFIX");
  }
  if (UUID_RE.test(text)) {
    warnings.push("VOLATILE_UUID_IN_STATIC_PREFIX");
  }
  return warnings;
}

export function isEphemeralCompactionOrSpill(text: string): boolean {
  if (!text) return false;
  return EPHEMERAL_COMPACTION_MARKERS.some((marker) => text.includes(marker));
}

export function canonicalToolsJson(tools: readonly unknown[]): string {
  const normalized: Array<{
    description: string;
    input_schema: unknown;
    name: string;
    strict: boolean;
  }> = [];
  for (const t of tools) {
    if (t !== null && typeof t === "object") {
      const rec = t as Record<string, unknown>;
      normalized.push({
        description: String(rec["description"] ?? ""),
        input_schema: rec["input_schema"] ?? rec["parameters"] ?? {},
        name: String(rec["name"] ?? ""),
        strict: rec["strict"] !== undefined ? Boolean(rec["strict"]) : true,
      });
    }
  }
  normalized.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return canonicalizeJcs(normalized);
}

function escapeToonCell(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return text
    .replaceAll("\\", "\\\\")
    .replaceAll("|", "\\|")
    .replaceAll("\r", " ")
    .replaceAll("\n", " ");
}

export function encodeToonTable(rows: readonly Record<string, unknown>[]): string {
  if (rows.length === 0) return "";
  const headerSet = new Set<string>();
  for (const row of rows) {
    for (const k of Object.keys(row)) {
      headerSet.add(k);
    }
  }
  const headers = [...headerSet].sort();
  const lines = [headers.map((h) => escapeToonCell(h)).join("|")];
  for (const row of rows) {
    lines.push(headers.map((h) => escapeToonCell(row[h])).join("|"));
  }
  return lines.join("\n");
}

export function maybeEncodeToon(
  rows: readonly Record<string, unknown>[],
  options: { minRows?: number; minColOverlap?: number } = {},
): readonly [string, boolean] {
  const minRows = options.minRows ?? 2;
  const minColOverlap = options.minColOverlap ?? 0.7;
  if (rows.length === 0) return ["[]", false];
  if (rows.length < minRows) return [canonicalizeJcs(rows), false];

  const allKeys = new Set<string>();
  const keyCounts = new Map<string, number>();
  for (const row of rows) {
    if (row === null || typeof row !== "object" || Array.isArray(row)) {
      return [canonicalizeJcs(rows), false];
    }
    for (const [k, v] of Object.entries(row)) {
      if (v !== null && typeof v === "object") {
        return [canonicalizeJcs(rows), false];
      }
      allKeys.add(k);
      keyCounts.set(k, (keyCounts.get(k) ?? 0) + 1);
    }
  }
  if (allKeys.size === 0) return [canonicalizeJcs(rows), false];
  let filled = 0;
  for (const cnt of keyCounts.values()) filled += cnt;
  const avgFill = filled / (allKeys.size * rows.length);
  if (avgFill < minColOverlap) return [canonicalizeJcs(rows), false];
  return [encodeToonTable(rows), true];
}

export interface StaticPrefixAudit {
  readonly estimated_tokens: number;
  readonly system_prompt_tokens: number;
  readonly system_budget_tokens: number;
  readonly exceeds_system_budget: boolean;
  readonly volatility_warnings: readonly string[];
  readonly prefix_sha256: string;
}

export interface AssembledContext {
  readonly static_prefix: string;
  readonly semi_static_section: string;
  readonly dynamic_tail: string;
  readonly canonical_prefix_bytes: Buffer;
  readonly audit: StaticPrefixAudit;
  readonly boundaries_used: readonly BoundaryKind[];
}

export interface ContextBuilderOptions {
  systemStatic: string;
  l1SafetyRedlines?: readonly string[];
  toolsManifest?: string;
  repoMapSnapshot?: string;
  rulesAndSkillsL1?: string;
  sharedHandbook?: string;
  systemBudgetTokens?: number;
  hotHistoryTurns?: number;
}

export class ContextBuilder {
  public readonly system_static: string;
  public readonly l1_safety_redlines: readonly string[];
  public readonly tools_manifest: string;
  public readonly repo_map_snapshot: string;
  public readonly rules_and_skills_l1: string;
  public readonly shared_handbook: string;
  public readonly system_budget_tokens: number;
  public readonly hot_history_turns: number;

  public constructor(options: ContextBuilderOptions) {
    this.system_static = options.systemStatic;
    this.l1_safety_redlines = Object.freeze([...(options.l1SafetyRedlines ?? [])]);
    this.tools_manifest = options.toolsManifest ?? "";
    this.repo_map_snapshot = options.repoMapSnapshot ?? "";
    this.rules_and_skills_l1 = options.rulesAndSkillsL1 ?? "";
    this.shared_handbook = options.sharedHandbook ?? "";
    this.system_budget_tokens = options.systemBudgetTokens ?? 1000;
    this.hot_history_turns = options.hotHistoryTurns ?? 6;
  }

  public buildStaticPrefix(options: { tools?: readonly unknown[] } = {}): string {
    const parts: string[] = [];
    if (this.system_static.trim()) parts.push(this.system_static.trim());
    const redlines = this.l1_safety_redlines.filter((r) => r.trim().length > 0);
    if (redlines.length > 0) {
      parts.push(
        `<l1_safety_redlines>\n${redlines.map((r) => `- ${r.trim()}`).join("\n")}\n</l1_safety_redlines>`,
      );
    }
    if (this.tools_manifest.trim()) {
      parts.push(this.tools_manifest.trim());
    } else if (options.tools && options.tools.length > 0) {
      parts.push(`<tools_manifest>${canonicalToolsJson(options.tools)}</tools_manifest>`);
    }
    if (this.repo_map_snapshot.trim()) parts.push(this.repo_map_snapshot.trim());
    if (this.rules_and_skills_l1.trim()) parts.push(this.rules_and_skills_l1.trim());
    return parts.join("\n\n");
  }

  public buildSemiStatic(
    options: {
      compactionSummary?: string;
      memoryItems?: readonly string[];
      reviewedArtifacts?: readonly string[];
      ragSnippets?: readonly string[];
    } = {},
  ): readonly [string, readonly BoundaryKind[]] {
    const sections: string[] = [];
    const boundaries: BoundaryKind[] = [];
    if (this.shared_handbook.trim()) {
      sections.push(`<shared_handbook>\n${this.shared_handbook.trim()}\n</shared_handbook>`);
    }
    if (options.compactionSummary?.trim()) {
      boundaries.push(BoundaryKind.COMPACTION);
      sections.push(options.compactionSummary.trim());
    }
    const cleanMemories = (options.memoryItems ?? [])
      .map((m) => m.trim())
      .filter((m) => m.length > 0 && !isEphemeralCompactionOrSpill(m));
    if (cleanMemories.length > 0) {
      boundaries.push(BoundaryKind.MEMORY);
      sections.push(
        `<cross_session_memory boundary="memory">\n${cleanMemories.map((m) => `- ${m}`).join("\n")}\n</cross_session_memory>`,
      );
    }
    const cleanArtifacts = [...(options.reviewedArtifacts ?? []), ...(options.ragSnippets ?? [])]
      .map((a) => a.trim())
      .filter((a) => a.length > 0);
    if (cleanArtifacts.length > 0) {
      boundaries.push(BoundaryKind.REVIEWED_ARTIFACT);
      sections.push(
        `<reviewed_artifacts boundary="reviewed_artifact">\n${cleanArtifacts.map((a) => `- ${a}`).join("\n")}\n</reviewed_artifacts>`,
      );
    }
    return [sections.join("\n\n"), Object.freeze(boundaries)];
  }

  public buildDynamicTail(options: {
    userTurn: string;
    atFilePointers?: readonly string[];
    originalQuestion?: string;
    todoRecap?: string;
    teamClock?: string;
    volatileMetadata?: Record<string, unknown> | null;
  }): string {
    const blocks: string[] = options.userTurn ? [options.userTurn] : [];
    for (const fpath of options.atFilePointers ?? []) {
      blocks.push(
        `<system-reminder>Referenced file pointer: @${fpath} (call read_file before editing)</system-reminder>`,
      );
    }
    if (options.originalQuestion?.trim()) {
      blocks.push(
        `<original_question>${options.originalQuestion.trim().slice(0, 500)}</original_question>`,
      );
    }
    if (options.todoRecap?.trim()) blocks.push(options.todoRecap.trim());
    if (options.teamClock?.trim()) blocks.push(options.teamClock.trim());
    if (options.volatileMetadata && Object.keys(options.volatileMetadata).length > 0) {
      blocks.push(`<turn_metadata>${canonicalizeJcs(options.volatileMetadata)}</turn_metadata>`);
    }
    return blocks.join("\n");
  }

  public auditStaticPrefix(options: { tools?: readonly unknown[] } = {}): StaticPrefixAudit {
    const staticText = this.buildStaticPrefix(options);
    const sysTokens = estimateCjkAwareTokens(this.system_static);
    const totalTokens = estimateCjkAwareTokens(staticText);
    const warnings = Object.freeze(lintStaticPrefixVolatility(staticText));
    const digest = crypto.createHash("sha256").update(staticText, "utf8").digest("hex");
    return Object.freeze({
      estimated_tokens: totalTokens,
      system_prompt_tokens: sysTokens,
      system_budget_tokens: this.system_budget_tokens,
      exceeds_system_budget: sysTokens > this.system_budget_tokens,
      volatility_warnings: warnings,
      prefix_sha256: digest,
    });
  }

  public assemble(options: {
    userTurn: string;
    tools?: readonly unknown[];
    compactionSummary?: string;
    memoryItems?: readonly string[];
    reviewedArtifacts?: readonly string[];
    ragSnippets?: readonly string[];
    atFilePointers?: readonly string[];
    originalQuestion?: string;
    todoRecap?: string;
    teamClock?: string;
    volatileMetadata?: Record<string, unknown> | null;
  }): AssembledContext {
    const tools = options.tools ?? [];
    const staticPrefix = this.buildStaticPrefix({ tools });
    const [semiStatic, boundaries] = this.buildSemiStatic({
      compactionSummary: options.compactionSummary,
      memoryItems: options.memoryItems,
      reviewedArtifacts: options.reviewedArtifacts,
      ragSnippets: options.ragSnippets,
    });
    const dynamicTail = this.buildDynamicTail({
      userTurn: options.userTurn,
      atFilePointers: options.atFilePointers,
      originalQuestion: options.originalQuestion,
      todoRecap: options.todoRecap,
      teamClock: options.teamClock,
      volatileMetadata: options.volatileMetadata,
    });
    const canonicalBytes = Buffer.from(
      canonicalizeJcs({
        static_prefix: staticPrefix,
        tools: tools.length > 0 ? canonicalToolsJson(tools) : "",
      }),
      "utf8",
    );
    const audit = this.auditStaticPrefix({ tools });
    return Object.freeze({
      static_prefix: staticPrefix,
      semi_static_section: semiStatic,
      dynamic_tail: dynamicTail,
      canonical_prefix_bytes: canonicalBytes,
      audit,
      boundaries_used: boundaries,
    });
  }
}
