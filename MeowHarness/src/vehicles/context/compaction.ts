/**
 * Vehicle 2: Layered Compaction, Sawtooth Cleanup, BFS Tool-Pair Closure & Prompt Cache Stability Monitor.
 */

import fs from "node:fs";
import path from "node:path";

import {
  ArtifactOffloader,
  PromptCachePolicyManager,
  Rational,
  buildStructuredCompactionSummary,
  estimateMessagesTokensCjk,
} from "@meowai/core";

import { ToolResultEnvelope } from "../../domain/errors.js";
import {
  type Message,
  type ToolResult,
  type UsageMetrics,
  createMessage,
  createToolResult,
} from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";

export function sliceUnicodeSafe(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  return Array.from(text).slice(0, maxChars).join("");
}

export function encodeToonRows(rows: ReadonlyArray<Record<string, unknown>>): string {
  if (rows.length === 0) return "";
  const headerSet = new Set<string>();
  for (const r of rows) {
    for (const k of Object.keys(r)) headerSet.add(k);
  }
  const headers = [...headerSet].sort();
  const lines = [headers.join("|")];
  for (const row of rows) {
    lines.push(headers.map((h) => String(row[h] ?? "").replace(/\n/g, " ")).join("|"));
  }
  return lines.join("\n");
}

/**
 * Freezes immutable static prefix across sessions (exclude_dynamic_sections).
 */
export class SystemPromptPreset {
  public readonly static_instructions: string;
  public readonly exclude_dynamic_sections: boolean;
  public readonly snapshot_hash: string;

  public constructor(options: {
    staticInstructions: string;
    excludeDynamicSections?: boolean;
    snapshotHash?: string;
  }) {
    this.static_instructions = options.staticInstructions;
    this.exclude_dynamic_sections = options.excludeDynamicSections ?? true;
    this.snapshot_hash = options.snapshotHash ?? "";
    Object.freeze(this);
  }

  public static freeze(instructions: string): SystemPromptPreset {
    return new SystemPromptPreset({
      staticInstructions: instructions,
      excludeDynamicSections: true,
      snapshotHash: sha256Hex(instructions),
    });
  }
}

export function buildProviderCacheHints(options: {
  provider: string;
  messages: readonly Message[];
  promptCacheKey?: string | null;
}): Record<string, unknown> {
  const hints: Record<string, unknown> = {};
  if (options.promptCacheKey) {
    hints["prompt_cache_key"] = options.promptCacheKey;
  }
  const low = options.provider.toLowerCase();
  if (low === "anthropic") {
    hints["cache_breakpoints"] = ["system", "tools", "repomap"];
    hints["ttl_order"] = ["1h", "5m"];
  } else if (low === "bedrock") {
    let lastToolIdx: number | null = null;
    for (let i = 0; i < options.messages.length; i += 1) {
      if (options.messages[i]!.role === "tool") lastToolIdx = i;
    }
    const pts: number[] = [0];
    if (lastToolIdx !== null && lastToolIdx !== 0) pts.push(lastToolIdx);
    hints["cache_point_indices"] = pts;
  } else if (low === "qwen") {
    hints["single_chunk_filler"] = " ";
  } else if (low === "openai") {
    hints["prompt_cache_retention"] = "24h";
  }
  return hints;
}

/**
 * Audits prefix stability (startsRequestSeries), hit-rate cliffs, and cold-cache reheat cost.
 */
export class CacheHealthMonitor {
  public readonly drop_threshold: number;
  public readonly policy_manager: PromptCachePolicyManager;
  public last_prefix_hash: string | null = null;
  public last_hit_ratio: number | null = null;
  public prefix_breaks = 0;
  public readonly alerts: Array<Record<string, unknown>> = [];

  public constructor(options: { dropThreshold?: number } = {}) {
    this.drop_threshold = options.dropThreshold ?? 0.2;
    this.policy_manager = new PromptCachePolicyManager({ dropThreshold: this.drop_threshold });
  }

  public checkPrefix(options: {
    systemText: string;
    sortedToolNames: readonly string[];
  }): boolean {
    const serialized = JSON.stringify({ system: options.systemText, tools: [...options.sortedToolNames] });
    const audit = this.policy_manager.checkPrefixBytes(serialized);
    const prev = this.last_prefix_hash;
    this.last_prefix_hash = audit.prefix_sha256;
    if (audit.prefix_broke) {
      this.prefix_breaks += 1;
      this.alerts.push({
        kind: "prefix_mutation",
        previous: (prev ?? "").slice(0, 12),
        current: audit.prefix_sha256.slice(0, 12),
      });
    }
    return audit.prefix_broke;
  }

  public checkPrefixBytes(serializedPrefix: string): boolean {
    const audit = this.policy_manager.checkPrefixBytes(serializedPrefix);
    const prev = this.last_prefix_hash;
    this.last_prefix_hash = audit.prefix_sha256;
    if (audit.prefix_broke) {
      this.prefix_breaks += 1;
      this.alerts.push({
        kind: "prefix_mutation",
        previous: (prev ?? "").slice(0, 12),
        current: audit.prefix_sha256.slice(0, 12),
      });
    }
    return audit.prefix_broke;
  }

  public recordUsage(usage: UsageMetrics): Record<string, unknown> | null {
    const fullIn = usage.full_context_tokens;
    if (fullIn <= 0) return null;
    const ratio = usage.cache_read_tokens / fullIn;
    const coreAlert = this.policy_manager.recordHitRatio(ratio);
    let alert: Record<string, unknown> | null = null;
    if (coreAlert !== null && this.last_hit_ratio !== null) {
      alert = {
        kind: "cache_hit_drop",
        previous_hit_ratio: Number(this.last_hit_ratio.toFixed(4)),
        current_hit_ratio: Number(ratio.toFixed(4)),
        drop: Number((this.last_hit_ratio - ratio).toFixed(4)),
      };
      this.alerts.push(alert);
    }
    this.last_hit_ratio = ratio;
    return alert;
  }

  public static estimateReheatCostUsd(options: {
    prefixTokens: number;
    cacheWritePerMUsd?: Rational;
  }): Rational {
    const rate = options.cacheWritePerMUsd ?? Rational.of(15, 4);
    return Rational.of(Math.max(0, options.prefixTokens), 1)
      .mul(rate)
      .div(Rational.of(1_000_000, 1));
  }
}

export class SpillStore {
  private readonly blobs = new Map<string, string>();
  private readonly offloader: ArtifactOffloader | null;

  public constructor(options: { spillDir?: string | null; ttlSeconds?: number } = {}) {
    this.offloader = options.spillDir
      ? new ArtifactOffloader(options.spillDir, {
          charThreshold: 64,
          ttlSeconds: options.ttlSeconds ?? 3600,
        })
      : null;
  }

  public spill(
    content: string,
    options: { previewChars?: number } = {},
  ): Record<string, unknown> {
    const digest = sha256Hex(content);
    this.blobs.set(digest, content);
    let diskPath: string | null = null;
    if (this.offloader !== null) {
      const [, art] = this.offloader.offloadIfOversized(content, {
        prefix: "spill",
        previewChars: options.previewChars ?? 2000,
      });
      if (art) diskPath = art.path;
    }
    return {
      persisted_output: `<persisted-output sha256="${digest}" chars="${content.length}">`,
      sha256: digest,
      total_chars: content.length,
      preview: sliceUnicodeSafe(content, options.previewChars ?? 2000),
      ...(diskPath ? { path: diskPath } : {}),
    };
  }

  public sweepExpired(options: { nowEpochSeconds?: number } = {}): number {
    return this.offloader ? this.offloader.sweepExpired(options) : 0;
  }

  public readRange(
    digest: string,
    options: { startLine?: number; limitLines?: number } = {},
  ): string {
    const raw = this.blobs.get(digest);
    if (raw === undefined) {
      throw new Error(`Unknown spill digest '${digest}'`);
    }
    if (sha256Hex(raw) !== digest) {
      throw new Error(`Spill integrity mismatch for ${digest}`);
    }
    const lines = raw.split(/\r?\n/);
    const start = Math.max(0, (options.startLine ?? 1) - 1);
    const limit = Math.max(1, options.limitLines ?? 100);
    return lines.slice(start, start + limit).join("\n");
  }
}

/**
 * Anti-recursive summary guard: detects whether a message slice already starts from a compaction summary.
 */
export function hasExistingSummary(messages: readonly Message[]): boolean {
  return messages.some((m) => m.message_id.startsWith("compact_summary_"));
}

/**
 * Atomic exclusive-create ("wx") transcript archiver under `.transcripts/<sessionId>_<seq>.jsonl`.
 */
export function archiveTranscriptExclusive(options: {
  workspaceRoot: string;
  sessionId: string;
  messages: readonly Message[];
  archiveName?: string;
}): string {
  const safeSess = options.sessionId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 64) || "session";
  const dir = path.join(path.resolve(options.workspaceRoot), ".transcripts");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const filename =
    options.archiveName ?? `${safeSess}_${Date.now()}_${sha256Hex(options.messages.map((m) => m.message_id)).slice(0, 8)}.jsonl`;
  const target = path.join(dir, filename);
  const lines = options.messages.map((m) =>
    JSON.stringify({
      message_id: m.message_id,
      role: m.role,
      content: m.content,
      pinned: m.pinned,
    }),
  );
  // Exclusive "wx" flag guarantees zero silent overwrite races!
  fs.writeFileSync(target, `${lines.join("\n")}\n`, { encoding: "utf8", mode: 0o600, flag: "wx" });
  return target;
}

export interface GsscDrawers {
  system_rules: string;
  repo_map?: string;
  active_plan?: string;
  skills_and_memory?: string;
  evidence_handles?: string;
  conversation: readonly Message[];
}

/**
 * Vehicle 2 GSSC (Gather-Select-Structure-Compress) 6-drawer context builder preserving static prefix order.
 */
export class GSSCContextBuilder {
  public build(drawers: GsscDrawers): Message[] {
    const out: Message[] = [
      createMessage({
        message_id: "gssc_system_rules",
        role: "system",
        content: drawers.system_rules,
        pinned: true,
      }),
    ];
    if (drawers.repo_map && drawers.repo_map.trim()) {
      out.push(
        createMessage({
          message_id: "gssc_repo_map",
          role: "developer",
          content: `<repo_map>\n${drawers.repo_map.trim()}\n</repo_map>`,
          pinned: true,
        }),
      );
    }
    if (drawers.active_plan && drawers.active_plan.trim()) {
      out.push(
        createMessage({
          message_id: "gssc_active_plan",
          role: "developer",
          content: `<active_plan>\n${drawers.active_plan.trim()}\n</active_plan>`,
          pinned: true,
        }),
      );
    }
    if (drawers.skills_and_memory && drawers.skills_and_memory.trim()) {
      out.push(
        createMessage({
          message_id: "gssc_skills_and_memory",
          role: "developer",
          content: `<skills_and_memory>\n${drawers.skills_and_memory.trim()}\n</skills_and_memory>`,
        }),
      );
    }
    if (drawers.evidence_handles && drawers.evidence_handles.trim()) {
      out.push(
        createMessage({
          message_id: "gssc_evidence_handles",
          role: "developer",
          content: `<evidence_handles>\n${drawers.evidence_handles.trim()}\n</evidence_handles>`,
        }),
      );
    }
    for (const m of drawers.conversation) {
      if (m.role !== "system") out.push(m);
    }
    return out;
  }
}

export interface CompactionSidecar {
  readonly prefix_fingerprint: string;
  readonly summary_message: Message;
  readonly original_count: number;
}

function bfsToolComponents(messages: readonly Message[]): number[][] {
  const n = messages.length;
  const byCall = new Map<string, number[]>();
  for (let idx = 0; idx < n; idx += 1) {
    const msg = messages[idx]!;
    for (const tc of msg.tool_calls) {
      const list = byCall.get(tc.call_id) ?? [];
      list.push(idx);
      byCall.set(tc.call_id, list);
    }
    if (msg.tool_result !== null) {
      const list = byCall.get(msg.tool_result.call_id) ?? [];
      list.push(idx);
      byCall.set(msg.tool_result.call_id, list);
    }
  }
  const adj: Array<Set<number>> = Array.from({ length: n }, () => new Set<number>());
  for (const idxs of byCall.values()) {
    for (const a of idxs) {
      for (const b of idxs) {
        if (a !== b) adj[a]!.add(b);
      }
    }
  }
  const visited = new Set<number>();
  const comps: number[][] = [];
  for (let i = 0; i < n; i += 1) {
    if (visited.has(i)) continue;
    const queue = [i];
    const comp: number[] = [];
    visited.add(i);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      comp.push(cur);
      for (const nb of [...adj[cur]!].sort((a, b) => a - b)) {
        if (!visited.has(nb)) {
          visited.add(nb);
          queue.push(nb);
        }
      }
    }
    comps.push(comp.sort((a, b) => a - b));
  }
  return comps;
}

/**
 * 4-phase BFS tool-pair closure preserving system, pinned, first/last user & atomic tool pairs.
 */
export function projectToolPairClosure(
  messages: readonly Message[],
  options: { targetCount: number },
): Message[] {
  if (messages.length <= options.targetCount) {
    return [...messages];
  }
  let firstUser: number | null = null;
  let lastUser: number | null = null;
  const protectedIdxs = new Set<number>();
  for (let i = 0; i < messages.length; i += 1) {
    const m = messages[i]!;
    if (m.role === "system" || m.role === "developer" || m.pinned) {
      protectedIdxs.add(i);
    }
    if (m.role === "user") {
      if (firstUser === null) firstUser = i;
      lastUser = i;
    }
  }
  if (firstUser !== null) protectedIdxs.add(firstUser);
  if (lastUser !== null) protectedIdxs.add(lastUser);

  const keep = new Set<number>();
  const droppable: number[][] = [];
  for (const comp of bfsToolComponents(messages)) {
    if (comp.some((i) => protectedIdxs.has(i))) {
      for (const i of comp) keep.add(i);
    } else {
      droppable.push(comp);
    }
  }
  for (let k = droppable.length - 1; k >= 0; k -= 1) {
    const comp = droppable[k]!;
    if (keep.size + comp.length <= options.targetCount || keep.size === 0) {
      for (const i of comp) keep.add(i);
    }
  }
  return [...keep].sort((a, b) => a - b).map((i) => messages[i]!);
}

/**
 * Anti-413 32MB guard: slice from latest compaction boundary while keeping pinned system rules.
 */
export function truncateToLastCompaction(messages: readonly Message[]): Message[] {
  let lastIdx: number | null = null;
  for (let i = 0; i < messages.length; i += 1) {
    if (messages[i]!.message_id.startsWith("compact_summary_")) {
      lastIdx = i;
    }
  }
  if (lastIdx === null) {
    return [...messages];
  }
  const prefix = messages
    .slice(0, lastIdx)
    .filter((m) => m.role === "system" || m.role === "developer" || m.pinned);
  return [...prefix, ...messages.slice(lastIdx)];
}

/**
 * Vehicle 2: Sawtooth batching, 4-step compaction, SpillStore & Prompt Cache stability monitor.
 */
export class ContextCompactionEngine {
  public readonly max_single_tool_chars: number;
  public readonly snip_trigger_messages: number;
  public readonly snip_target_messages: number;
  public readonly keep_recent_results: number;
  public readonly context_token_watermark: number;
  public readonly sawtooth_clear_every: number;
  public readonly sawtooth_stale_bytes: number;
  public readonly spill_store: SpillStore;
  public readonly cache_monitor = new CacheHealthMonitor();
  public readonly sidecars: Record<string, CompactionSidecar> = {};
  public underestimate_factor = 1.0;
  private lastFullTokens = 0;
  private staleBytes = 0;

  public constructor(
    options: {
      maxSingleToolChars?: number;
      snipTriggerMessages?: number;
      snipTargetMessages?: number;
      keepRecentResults?: number;
      contextTokenWatermark?: number;
      sawtoothClearEvery?: number;
      sawtoothStaleBytes?: number;
      spillDir?: string | null;
      spillTtlSeconds?: number;
    } = {},
  ) {
    this.max_single_tool_chars = options.maxSingleToolChars ?? 30_000;
    this.snip_trigger_messages = options.snipTriggerMessages ?? 50;
    this.snip_target_messages = options.snipTargetMessages ?? 30;
    this.keep_recent_results = options.keepRecentResults ?? 3;
    this.context_token_watermark = options.contextTokenWatermark ?? 80_000;
    this.sawtooth_clear_every = Math.max(1, options.sawtoothClearEvery ?? 5);
    this.sawtooth_stale_bytes = options.sawtoothStaleBytes ?? 65_536;
    this.spill_store = new SpillStore({
      spillDir: options.spillDir ?? null,
      ttlSeconds: options.spillTtlSeconds ?? 3600,
    });
  }

  public resetRunState(): void {
    this.lastFullTokens = 0;
    this.staleBytes = 0;
  }

  public estimateTokens(messages: readonly Message[]): number {
    return estimateMessagesTokensCjk(messages, {
      underestimateFactor: this.underestimate_factor,
    });
  }

  public calibrateAfterResponse(
    estimated: number,
    usage: UsageMetrics,
  ): Record<string, unknown> | null {
    const actual = usage.full_context_tokens;
    if (estimated > 0 && actual > 0) {
      this.underestimate_factor = Math.min(4.0, Math.max(1.0, actual / estimated));
    }
    this.lastFullTokens = actual;
    return this.cache_monitor.recordUsage(usage);
  }

  public spillToolResultIfOversized(result: ToolResult): ToolResult {
    const raw = JSON.stringify(result.envelope.toJSON());
    if (raw.length <= this.max_single_tool_chars) {
      return result;
    }
    const spilled = this.spill_store.spill(raw, { previewChars: 2000 });
    this.staleBytes += Buffer.byteLength(raw, "utf8");
    const envelope =
      !result.envelope.ok || result.is_error
        ? new ToolResultEnvelope({
            status: result.envelope.status,
            ok: false,
            data: spilled,
            error_code: result.envelope.error_code ?? "OVERSIZED_TOOL_ERROR",
            hint: result.envelope.hint,
            truncated: true,
            idempotency_key: result.envelope.idempotency_key,
          })
        : ToolResultEnvelope.success(spilled, {
            truncated: true,
            idempotencyKey: result.envelope.idempotency_key,
          });
    return createToolResult({
      call_id: result.call_id,
      tool_name: result.tool_name,
      envelope,
      is_error: result.is_error || !result.envelope.ok,
      taint: result.taint,
    });
  }

  private microCompact(messages: readonly Message[]): Message[] {
    const toolIdxs: number[] = [];
    for (let i = 0; i < messages.length; i += 1) {
      if (messages[i]!.role === "tool") toolIdxs.push(i);
    }
    if (toolIdxs.length <= this.keep_recent_results) {
      return [...messages];
    }
    const fold = new Set(toolIdxs.slice(0, toolIdxs.length - this.keep_recent_results));
    const out: Message[] = [];
    for (let idx = 0; idx < messages.length; idx += 1) {
      const msg = messages[idx]!;
      if (fold.has(idx) && msg.tool_result !== null && msg.content.length > 160) {
        const spilled = this.spill_store.spill(msg.content, { previewChars: 120 });
        const digest = String(spilled["sha256"]).slice(0, 12);
        out.push(
          createMessage({
            message_id: msg.message_id,
            role: msg.role,
            content: `[micro-compacted sha256=${digest}]`,
            reasoning_blocks: msg.reasoning_blocks,
            tool_calls: msg.tool_calls,
            tool_result: msg.tool_result,
            taint: msg.taint,
            pinned: msg.pinned,
          }),
        );
      } else {
        out.push(msg);
      }
    }
    return out;
  }

  public compactHistorySidecar(
    messages: readonly Message[],
    options: { summaryId: string },
  ): Message[] {
    const nonSummary = messages.filter((m) => !m.message_id.startsWith("compact_summary_"));
    const firstUser = nonSummary.find((m) => m.role === "user");
    const fp = sha256Hex(messages.map((m) => [m.role, m.content]));
    if (!this.sidecars[fp]) {
      const structured = buildStructuredCompactionSummary(nonSummary);
      const originalGoalTag = firstUser
        ? `<original_question>${firstUser.content.slice(0, 500)}</original_question>\n`
        : "";
      this.sidecars[fp] = Object.freeze({
        prefix_fingerprint: fp,
        summary_message: createMessage({
          message_id: `compact_summary_${options.summaryId}`,
          role: "developer",
          content: `${originalGoalTag}${structured.renderXml()}`,
        }),
        original_count: messages.length,
      });
    }
    const sidecar = this.sidecars[fp]!;
    const sysPrefix = messages.filter((m) => m.role === "system");
    // Preserve atomic tool-call pairs: never retain a pinned assistant tool_calls or tool result without its mate
    const pinnedSet = new Set<number>();
    for (let i = 0; i < messages.length; i += 1) {
      const m = messages[i]!;
      if (m.pinned && m.role !== "system") {
        pinnedSet.add(i);
      }
    }
    const callOwner = new Map<string, number>();
    for (let i = 0; i < messages.length; i += 1) {
      for (const tc of messages[i]!.tool_calls) {
        callOwner.set(tc.call_id, i);
      }
    }
    for (let i = 0; i < messages.length; i += 1) {
      const m = messages[i]!;
      if (pinnedSet.has(i) && m.tool_result !== null) {
        const ownerIdx = callOwner.get(m.tool_result.call_id);
        if (ownerIdx !== undefined) pinnedSet.add(ownerIdx);
      }
      if (m.tool_result !== null) {
        const ownerIdx = callOwner.get(m.tool_result.call_id);
        if (ownerIdx !== undefined && pinnedSet.has(ownerIdx)) {
          pinnedSet.add(i);
        }
      }
    }
    const pinnedKeep = [...pinnedSet]
      .sort((a, b) => a - b)
      .map((idx) => messages[idx]!);
    const tailUser = messages.slice(-2).filter((m) => m.role === "user" && !m.pinned);
    return [...sysPrefix, ...pinnedKeep, sidecar.summary_message, ...tailUser];
  }

  public prepareMessages(options: {
    messages: readonly Message[];
    step: number;
    sortedToolNames: readonly string[];
    summaryId: string;
  }): Message[] {
    const sysText = options.messages
      .filter((m) => m.role === "system")
      .map((m) => m.content)
      .join("\n");
    this.cache_monitor.checkPrefix({
      systemText: sysText,
      sortedToolNames: options.sortedToolNames,
    });

    let cur = truncateToLastCompaction(options.messages);
    if (
      options.step > 0 &&
      (options.step % this.sawtooth_clear_every === 0 ||
        this.staleBytes >= this.sawtooth_stale_bytes)
    ) {
      cur = this.microCompact(cur);
      this.staleBytes = 0;
    }
    if (cur.length >= this.snip_trigger_messages) {
      cur = projectToolPairClosure(cur, { targetCount: this.snip_target_messages });
    }
    const est = Math.max(this.estimateTokens(cur), this.lastFullTokens);
    if (est >= this.context_token_watermark && cur.length > 4) {
      cur = this.compactHistorySidecar(cur, { summaryId: options.summaryId });
      this.lastFullTokens = this.estimateTokens(cur);
    }
    return cur;
  }
}
