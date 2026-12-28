/**
 * Slot 1: Context Engineering, Prompt Cache Stability, Sawtooth Cleanup & 4-Step BFS Compaction.
 */

import fs from "node:fs";
import path from "node:path";

import {
  ArtifactOffloader,
  type ArtifactStorageBackend,
  type ContextBuilder,
  PromptCachePolicyManager,
  buildStructuredCompactionSummary,
  canonicalToolsJson,
  canonicalizeJcs,
  encodeToonTable,
  enforcePayloadByteBudget,
  estimateMessagesTokensCjk,
  formatHeadTailPreview,
  lintStaticPrefixVolatility,
  splitLines,
  wrapUntrustedData,
} from "@meowai/core";

import { ToolResultEnvelope } from "../../domain/errors.js";
import {
  IntegrityLabel,
  type Message,
  type ModelResponse,
  type ToolResult,
  type UsageMetrics,
  createMessage,
  createToolCall,
  createToolResult,
} from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { BaseCapability } from "../bus.js";
import type {
  AgentRunOutcome,
  ModelRequest,
  RunContext,
  ToolExecutionRequest,
} from "../context.js";

function compareCodePoint(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function sliceUnicodeSafe(text: string, maxChars: number): string {
  if (maxChars <= 0) return "";
  const codepoints = Array.from(text);
  if (codepoints.length <= maxChars) return text;
  return codepoints.slice(0, maxChars).join("");
}

export function encodeToonRows(rows: readonly Record<string, unknown>[]): string {
  return encodeToonTable(rows);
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
  const lower = options.provider.toLowerCase();
  if (lower === "anthropic") {
    hints["cache_breakpoints"] = ["system", "tools", "prefix_anchor"];
    hints["ttl_order"] = ["1h", "5m"];
  } else if (lower === "bedrock") {
    let lastToolIdx: number | null = null;
    options.messages.forEach((m, i) => {
      if (m.role === "tool") lastToolIdx = i;
    });
    hints["cache_point_indices"] = lastToolIdx !== null ? [0, lastToolIdx] : [0];
  } else if (lower === "qwen") {
    hints["single_chunk_filler"] = " ";
  } else if (lower === "openai") {
    hints["prompt_cache_retention"] = "24h";
  }
  return hints;
}

export class SpillStore {
  private readonly blobs = new Map<string, string>();
  private readonly diskPaths = new Map<string, string>();
  private readonly maxEntries: number;
  private readonly spillDir: string | null;
  private readonly diskOffloader: ArtifactOffloader | null;

  public constructor(
    options: {
      maxEntries?: number;
      spillDir?: string | null;
      ttlSeconds?: number;
      multiDay?: boolean;
      storageBackend?: ArtifactStorageBackend | null;
    } = {},
  ) {
    this.maxEntries = Math.max(16, options.maxEntries ?? 2_048);
    this.spillDir = options.spillDir ? path.resolve(options.spillDir) : null;
    if (options.multiDay && !options.storageBackend && !this.spillDir) {
      throw new Error(
        "SHARED_STORAGE_REQUIRED_FOR_MULTI_DAY_OFFLOAD: " +
          "multi-day tasks require an explicit shared ArtifactStorageBackend " +
          "(e.g. ObjectStoreArtifactBackend) or persistent non-/tmp spillDir.",
      );
    }
    this.diskOffloader =
      this.spillDir || options.storageBackend
        ? new ArtifactOffloader(this.spillDir ?? ".", {
            charThreshold: 64,
            byteThreshold: 256,
            ttlSeconds: options.ttlSeconds ?? 86_400,
            multiDay: options.multiDay ?? false,
            storageBackend: options.storageBackend ?? null,
          })
        : null;
  }

  public spill(
    content: string,
    options: { previewChars?: number } = {},
  ): Record<string, unknown> {
    const previewChars = options.previewChars ?? 2000;
    const digest = sha256Hex(content);
    if (this.blobs.has(digest)) {
      this.blobs.delete(digest);
    } else if (this.blobs.size >= this.maxEntries) {
      const oldestKey = this.blobs.keys().next().value;
      if (oldestKey !== undefined) this.blobs.delete(oldestKey);
    }
    this.blobs.set(digest, content);
    let diskPath: string | null = null;
    if (this.diskOffloader !== null) {
      const [, artifact] = this.diskOffloader.offloadIfOversized(content, {
        prefix: "spill",
        previewChars,
      });
      diskPath = artifact ? artifact.storage_uri || artifact.path : null;
      if (artifact !== null) {
        this.diskPaths.set(digest, artifact.path);
      }
    }
    const totalChars = Array.from(content).length;
    const totalBytes = Buffer.byteLength(content, "utf8");
    const preview = formatHeadTailPreview(content, { maxChars: previewChars });
    return {
      persisted_output: `<persisted-output sha256="${digest}" chars="${totalChars}">`,
      sha256: digest,
      total_chars: totalChars,
      total_bytes: totalBytes,
      preview,
      ...(diskPath !== null ? { disk_path: diskPath } : {}),
    };
  }

  public sweepExpired(options: { nowEpochSeconds?: number } = {}): number {
    if (this.diskOffloader === null) return 0;
    return this.diskOffloader.sweepExpired(options);
  }

  public clearMemoryCache(): void {
    this.blobs.clear();
  }

  public readRange(
    digest: string,
    options: { startLine?: number; limitLines?: number } = {},
  ): string {
    let raw = this.blobs.get(digest);
    if (raw === undefined && this.diskOffloader !== null) {
      const fromBackend = this.diskOffloader.storageBackend.readText(
        `spill_${digest.slice(0, 16)}.txt`,
      );
      if (fromBackend !== null) {
        raw = fromBackend;
      }
    }
    if (raw === undefined) {
      const diskPath = this.diskPaths.get(digest);
      if (diskPath && fs.existsSync(diskPath)) {
        raw = fs.readFileSync(diskPath, "utf8");
      } else if (this.spillDir && fs.existsSync(this.spillDir)) {
        for (const entry of fs.readdirSync(this.spillDir)) {
          if (entry.includes(digest.slice(0, 16))) {
            const candidate = path.join(this.spillDir, entry);
            if (fs.statSync(candidate).isFile()) {
              const content = fs.readFileSync(candidate, "utf8");
              if (sha256Hex(content) === digest) {
                raw = content;
                break;
              }
            }
          }
        }
      }
    }
    if (raw === undefined) {
      throw new Error(`Unknown spill digest '${digest}'`);
    }
    if (sha256Hex(raw) !== digest) {
      throw new Error(`Spill blob integrity mismatch for ${digest}`);
    }
    const lines = splitLines(raw);
    const startIdx = Math.max(0, (options.startLine ?? 1) - 1);
    const limit = Math.max(1, options.limitLines ?? 100);
    return lines.slice(startIdx, startIdx + limit).join("\n");
  }
}

export class CacheHealthMonitor {
  public readonly drop_threshold: number;
  private readonly maxAlerts: number;
  public readonly core_manager: PromptCachePolicyManager;
  public last_hit_ratio: number | null = null;
  public prefix_breaks = 0;
  public readonly alerts: Array<Record<string, unknown>> = [];

  public constructor(options: { dropThreshold?: number; maxAlerts?: number } = {}) {
    this.drop_threshold = options.dropThreshold ?? 0.2;
    this.maxAlerts = Math.max(16, options.maxAlerts ?? 1_000);
    this.core_manager = new PromptCachePolicyManager({ dropThreshold: this.drop_threshold });
  }

  public spawnForRun(): CacheHealthMonitor {
    return new CacheHealthMonitor({
      dropThreshold: this.drop_threshold,
      maxAlerts: this.maxAlerts,
    });
  }

  private pushAlert(alert: Record<string, unknown>): void {
    if (this.alerts.length >= this.maxAlerts) {
      this.alerts.shift();
    }
    this.alerts.push(alert);
  }

  public record(
    usage: UsageMetrics,
    options: { prefixText?: string } = {},
  ): Record<string, unknown> | null {
    const fullIn = usage.full_context_tokens;
    if (fullIn <= 0) return null;
    const prev = this.last_hit_ratio;
    let alert: Record<string, unknown> | null = null;
    const prefixText = options.prefixText ?? "";
    if (prefixText) {
      const byteAudit = this.core_manager.checkPrefixBytes(prefixText);
      if (byteAudit.prefix_broke) {
        this.prefix_breaks += 1;
        alert = {
          kind: "prefix_byte_mutation",
          first_diff_byte: byteAudit.first_diff_byte,
          prefix_sha256: byteAudit.prefix_sha256.slice(0, 12),
        };
        this.pushAlert(alert);
      }
    }
    const ratio = usage.cache_read_tokens / fullIn;
    const alertMsg = this.core_manager.recordHitRatio(ratio);
    if (alertMsg !== null && prev !== null) {
      const cliffAlert: Record<string, unknown> = {
        kind: "cache_hit_drop",
        previous_hit_ratio: Number(prev.toFixed(4)),
        current_hit_ratio: Number(ratio.toFixed(4)),
        drop: Number((prev - ratio).toFixed(4)),
      };
      this.pushAlert(cliffAlert);
      alert = cliffAlert;
    }
    this.last_hit_ratio = ratio;
    return alert;
  }
}

export interface CompactionSidecar {
  readonly prefix_fingerprint: string;
  readonly cutoff_message_id: string;
  readonly summary_message: Message;
  readonly original_message_count: number;
}

function atomicMessageComponents(messages: readonly Message[]): number[][] {
  const n = messages.length;
  const callIdToIndices = new Map<string, number[]>();
  const addIdx = (callId: string, idx: number): void => {
    const arr = callIdToIndices.get(callId);
    if (arr) arr.push(idx);
    else callIdToIndices.set(callId, [idx]);
  };

  for (let idx = 0; idx < n; idx += 1) {
    const msg = messages[idx]!;
    for (const tc of msg.tool_calls) {
      addIdx(tc.call_id, idx);
    }
    if (msg.tool_result !== null) {
      addIdx(msg.tool_result.call_id, idx);
    }
  }

  const adj: Array<Set<number>> = Array.from({ length: n }, () => new Set<number>());
  for (const indices of callIdToIndices.values()) {
    for (const a of indices) {
      for (const b of indices) {
        if (a !== b) adj[a]!.add(b);
      }
    }
  }

  const visited = new Set<number>();
  const components: number[][] = [];
  for (let i = 0; i < n; i += 1) {
    if (visited.has(i)) continue;
    const queue = [i];
    const comp: number[] = [];
    visited.add(i);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      comp.push(cur);
      const nbs = [...adj[cur]!].sort((a, b) => a - b);
      for (const nb of nbs) {
        if (!visited.has(nb)) {
          visited.add(nb);
          queue.push(nb);
        }
      }
    }
    comp.sort((a, b) => a - b);
    components.push(comp);
  }
  return components;
}

export function projectToolPairClosure(
  messages: readonly Message[],
  options: { targetCount: number },
): Message[] {
  if (messages.length <= options.targetCount) {
    return [...messages];
  }

  let firstUserIdx: number | null = null;
  let lastUserIdx: number | null = null;
  for (let i = 0; i < messages.length; i += 1) {
    if (messages[i]!.role === "user") {
      if (firstUserIdx === null) firstUserIdx = i;
      lastUserIdx = i;
    }
  }

  const protectedIndices = new Set<number>();
  messages.forEach((msg, idx) => {
    if (msg.role === "system" || msg.role === "developer" || msg.pinned) {
      protectedIndices.add(idx);
    }
  });
  if (firstUserIdx !== null) protectedIndices.add(firstUserIdx);
  if (lastUserIdx !== null) protectedIndices.add(lastUserIdx);

  const components = atomicMessageComponents(messages);
  const keepIndices = new Set<number>();
  const droppableComponents: number[][] = [];

  for (const comp of components) {
    if (comp.some((idx) => protectedIndices.has(idx))) {
      for (const idx of comp) keepIndices.add(idx);
    } else {
      droppableComponents.push(comp);
    }
  }

  for (let i = droppableComponents.length - 1; i >= 0; i -= 1) {
    const comp = droppableComponents[i]!;
    if (keepIndices.size + comp.length <= options.targetCount || keepIndices.size === 0) {
      for (const idx of comp) keepIndices.add(idx);
    }
  }

  return [...keepIndices].sort((a, b) => a - b).map((i) => messages[i]!);
}

export function truncateToLastCompaction(messages: readonly Message[]): Message[] {
  if (messages.length === 0) return [];
  let lastBoundary: number | null = null;
  messages.forEach((m, i) => {
    if (m.message_id.startsWith("compact_summary_") || m.content.includes("<compaction_summary")) {
      lastBoundary = i;
    }
  });
  if (lastBoundary === null) return [...messages];
  const prefix = messages
    .slice(0, lastBoundary)
    .filter((m) => m.role === "system" || m.role === "developer" || m.pinned);
  return [...prefix, ...messages.slice(lastBoundary)];
}

export function computeV2PrefixFingerprint(messages: readonly Message[]): string {
  const stablePayload = messages.map((m) => ({
    role: m.role,
    content: m.content,
    tool_calls: m.tool_calls.map((tc) => tc.name),
    tool_name: m.tool_result ? m.tool_result.tool_name : null,
  }));
  return sha256Hex(stablePayload);
}

interface CompactionRunState {
  underestimateFactor: number;
  staleBytesAccumulated: number;
  lastObservedFullTokens: number;
  batchStepSeen: number;
  batchToolCharsUsed: number;
  seenToolCallIds: Set<string>;
  lastPrefixText: string;
  cacheHealth: CacheHealthMonitor;
}

export class ContextCompactionCapability extends BaseCapability {
  public override readonly capability_id = "context_compaction";
  public override readonly runs_after = [
    "observability",
    "budget_and_loop",
    "security_guardrails",
  ] as const;
  public override readonly runs_before = [
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;

  public readonly max_single_tool_chars: number;
  public readonly max_single_tool_bytes: number;
  public readonly max_batch_tool_chars: number;
  public readonly snip_trigger_messages: number;
  public readonly snip_target_messages: number;
  public readonly keep_recent_results: number;
  public readonly context_token_watermark: number;
  public readonly sawtooth_clear_every: number;
  public readonly sawtooth_stale_bytes: number;
  public readonly sawtooth_high_watermark_ratio: number;
  public readonly sawtooth_low_watermark_ratio: number;
  public readonly max_payload_bytes: number;
  public readonly max_sidecars: number;
  public readonly transcripts_archive_dir: string | null;
  public readonly context_builder: ContextBuilder | null;
  public readonly wrap_untrusted_tool_outputs: boolean;
  public readonly audit_static_prefix: boolean;
  public readonly sweep_interval_seconds: number;
  private lastSweepMs = 0;
  public readonly spill_store: SpillStore;
  public readonly cache_health: CacheHealthMonitor;
  public readonly sidecars: Record<string, CompactionSidecar> = {};
  private readonly llmSummarizer: ((msgs: readonly unknown[]) => string) | null;
  private _underestimateFactor = 1.0;
  private staleBytesAccumulated = 0;
  private lastObservedFullTokens = 0;
  private lastBatchStep = -1;
  private stepBatchChars = 0;
  private readonly runStates = new Map<string, CompactionRunState>();

  public constructor(
    options: {
      maxSingleToolChars?: number;
      maxSingleToolBytes?: number;
      maxBatchToolChars?: number;
      snipTriggerMessages?: number;
      snipTargetMessages?: number;
      keepRecentResults?: number;
      contextTokenWatermark?: number;
      sawtoothClearEvery?: number;
      sawtoothStaleBytes?: number;
      sawtoothHighWatermarkRatio?: number;
      sawtoothLowWatermarkRatio?: number;
      maxPayloadBytes?: number;
      maxSidecars?: number;
      spillStore?: SpillStore | null;
      transcriptsArchiveDir?: string | null;
      llmSummarizer?: ((msgs: readonly unknown[]) => string) | null;
      contextBuilder?: ContextBuilder | null;
      wrapUntrustedToolOutputs?: boolean;
      auditStaticPrefix?: boolean;
      sweepIntervalSeconds?: number;
    } = {},
  ) {
    super();
    this.max_single_tool_chars = options.maxSingleToolChars ?? 30_000;
    this.max_single_tool_bytes = options.maxSingleToolBytes ?? 51_200;
    this.max_batch_tool_chars = options.maxBatchToolChars ?? 200_000;
    this.snip_trigger_messages = options.snipTriggerMessages ?? 50;
    this.snip_target_messages = options.snipTargetMessages ?? 30;
    this.keep_recent_results = options.keepRecentResults ?? 3;
    this.context_token_watermark = options.contextTokenWatermark ?? 80_000;
    this.sawtooth_clear_every = Math.max(1, options.sawtoothClearEvery ?? 5);
    this.sawtooth_stale_bytes = options.sawtoothStaleBytes ?? 65_536;
    this.sawtooth_high_watermark_ratio = Math.max(
      0.5,
      Math.min(0.95, options.sawtoothHighWatermarkRatio ?? 0.8),
    );
    this.sawtooth_low_watermark_ratio = Math.max(
      0.2,
      Math.min(
        this.sawtooth_high_watermark_ratio - 0.1,
        options.sawtoothLowWatermarkRatio ?? 0.4,
      ),
    );
    this.max_payload_bytes = Math.max(4096, options.maxPayloadBytes ?? 28 * 1024 * 1024);
    this.max_sidecars = Math.max(16, options.maxSidecars ?? 1_000);
    this.transcripts_archive_dir = options.transcriptsArchiveDir ?? null;
    this.llmSummarizer = options.llmSummarizer ?? null;
    this.context_builder = options.contextBuilder ?? null;
    this.wrap_untrusted_tool_outputs = options.wrapUntrustedToolOutputs ?? true;
    this.audit_static_prefix = options.auditStaticPrefix ?? true;
    this.sweep_interval_seconds = Math.max(0, options.sweepIntervalSeconds ?? 60.0);
    this.spill_store = options.spillStore ?? new SpillStore();
    this.cache_health = new CacheHealthMonitor();
  }

  private stateFor(ctx: RunContext<unknown>): CompactionRunState {
    let st = this.runStates.get(ctx.run_id);
    if (!st) {
      st = {
        underestimateFactor: this._underestimateFactor,
        staleBytesAccumulated: this.staleBytesAccumulated,
        lastObservedFullTokens: this.lastObservedFullTokens,
        batchStepSeen: this.lastBatchStep,
        batchToolCharsUsed: this.stepBatchChars,
        seenToolCallIds: new Set<string>(),
        lastPrefixText: "",
        cacheHealth: this.cache_health,
      };
      this.runStates.set(ctx.run_id, st);
    }
    return st;
  }

  public override async onRunStart(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    this.runStates.set(ctx.run_id, {
      underestimateFactor: 1.0,
      staleBytesAccumulated: 0,
      lastObservedFullTokens: 0,
      batchStepSeen: -1,
      batchToolCharsUsed: 0,
      seenToolCallIds: new Set<string>(),
      lastPrefixText: "",
      cacheHealth: this.cache_health.spawnForRun(),
    });
    return messages;
  }

  public override async onRunEnd(
    ctx: RunContext<unknown>,
    _outcome: AgentRunOutcome | null,
  ): Promise<void> {
    const finished = this.runStates.get(ctx.run_id);
    if (finished) {
      this.runStates.delete(ctx.run_id);
      this._underestimateFactor = finished.underestimateFactor;
      this.lastObservedFullTokens = finished.lastObservedFullTokens;
      this.staleBytesAccumulated = finished.staleBytesAccumulated;
      this.cache_health.last_hit_ratio = finished.cacheHealth.last_hit_ratio;
      this.cache_health.prefix_breaks += finished.cacheHealth.prefix_breaks;
      if (finished.cacheHealth !== this.cache_health && finished.cacheHealth.alerts.length > 0) {
        this.cache_health.alerts.push(...finished.cacheHealth.alerts);
      }
    }
    if (this.sweep_interval_seconds > 0) {
      const nowMs = Date.now();
      if (nowMs - this.lastSweepMs >= this.sweep_interval_seconds * 1000) {
        this.lastSweepMs = nowMs;
        const removed = this.spill_store.sweepExpired();
        if (removed > 0) {
          ctx.emitEvent("spill_store_expired_swept", { removed });
        }
      }
    }
  }

  public get underestimate_factor(): number {
    return this._underestimateFactor;
  }

  public estimateTokens(
    messages: readonly Message[],
    options: { underestimateFactor?: number; tools?: readonly unknown[] } = {},
  ): number {
    return estimateMessagesTokensCjk(messages, {
      underestimateFactor: options.underestimateFactor ?? this._underestimateFactor,
      ...(options.tools ? { tools: options.tools } : {}),
    });
  }

  public calibrateEstimator(estimatedTokens: number, actualFullTokens: number): void {
    if (estimatedTokens > 0 && actualFullTokens > 0) {
      const ratio = actualFullTokens / estimatedTokens;
      this._underestimateFactor = Math.min(4.0, Math.max(1.0, ratio));
    }
    this.lastObservedFullTokens = actualFullTokens;
  }

  private archiveTranscriptExclusive(
    messages: readonly Message[],
    summaryId: string,
  ): string | null {
    if (!this.transcripts_archive_dir || messages.length === 0) return null;
    const dir = path.resolve(this.transcripts_archive_dir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const safeId = summaryId.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "archive";
    let seq = 0;
    while (true) {
      const target = path.join(dir, `transcript_${safeId}_${seq}.jsonl`);
      try {
        const lines = messages.map((m) =>
          JSON.stringify({
            message_id: m.message_id,
            role: m.role,
            content: m.content,
            pinned: m.pinned,
          }),
        );
        fs.writeFileSync(target, `${lines.join("\n")}\n`, {
          encoding: "utf8",
          mode: 0o600,
          flag: "wx",
        });
        return target;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          seq += 1;
          continue;
        }
        throw err;
      }
    }
  }

  public microCompactToolResults(
    messages: Message[],
    options: { seenToolCallIds?: ReadonlySet<string> | null } = {},
  ): Message[] {
    const seen = options.seenToolCallIds ?? null;
    const toolIndices: number[] = [];
    messages.forEach((m, i) => {
      if (
        m.role === "tool" &&
        !m.pinned &&
        (seen === null || (m.tool_result !== null && seen.has(m.tool_result.call_id)))
      ) {
        toolIndices.push(i);
      }
    });
    if (toolIndices.length <= this.keep_recent_results) {
      return messages;
    }
    const foldTargets = new Set(
      toolIndices.slice(0, toolIndices.length - this.keep_recent_results),
    );
    return messages.map((msg, idx) => {
      if (foldTargets.has(idx) && msg.tool_result !== null && msg.content.length > 160) {
        const spilled = this.spill_store.spill(msg.content, { previewChars: 120 });
        const digest = String(spilled["sha256"]);
        const origEnv = msg.tool_result.envelope;
        const foldedData = { compacted_handle: digest, preview: spilled["preview"] };
        const foldedEnv =
          origEnv.status === "error" || !origEnv.ok || msg.tool_result.is_error
            ? new ToolResultEnvelope({
                status: "error",
                ok: false,
                data: foldedData,
                error_code: origEnv.error_code ?? "TOOL_ERROR",
                hint: origEnv.hint ?? "Inspect spilled error output handle.",
                truncated: true,
                idempotency_key: origEnv.idempotency_key,
                retryable: origEnv.retryable,
              })
            : ToolResultEnvelope.success(foldedData, {
                truncated: true,
                idempotencyKey: origEnv.idempotency_key,
              });
        return createMessage({
          ...msg,
          content: `[micro-compacted tool output sha256=${digest.slice(0, 12)}]`,
          tool_result: createToolResult({
            ...msg.tool_result,
            envelope: foldedEnv,
            is_error: msg.tool_result.is_error || !foldedEnv.ok,
          }),
        });
      }
      return msg;
    });
  }

  public compactHistoryNonDestructive(options: {
    ctx: RunContext<unknown>;
    messages: readonly Message[];
  }): Message[] {
    const { ctx, messages } = options;
    const nonSummary = messages.filter((m) => !m.message_id.startsWith("compact_summary_"));
    const prefixFp = computeV2PrefixFingerprint(nonSummary);
    let sidecar = this.sidecars[prefixFp];
    if (!sidecar) {
      const cmpId = ctx.env.id_gen.nextId("cmp");
      this.archiveTranscriptExclusive(nonSummary, `${ctx.run_id}_${cmpId}`);
      const structured = buildStructuredCompactionSummary(messages, {
        llmSummarizer: this.llmSummarizer,
      });
      const summaryMsg = createMessage({
        message_id: `compact_summary_${cmpId}`,
        role: "developer",
        content: structured.renderXml(),
        pinned: false,
      });
      sidecar = Object.freeze({
        prefix_fingerprint: prefixFp,
        cutoff_message_id:
          nonSummary.length > 0 ? nonSummary[nonSummary.length - 1]!.message_id : "",
        summary_message: summaryMsg,
        original_message_count: nonSummary.length,
      });
      const sidecarKeys = Object.keys(this.sidecars);
      if (sidecarKeys.length >= this.max_sidecars) {
        delete this.sidecars[sidecarKeys[0]!];
      }
      this.sidecars[prefixFp] = sidecar;
    }

    const systemPrefix = messages.filter((m) => m.role === "system");
    const pinnedKeep = messages.filter((m) => m.pinned && m.role !== "system");
    const tailUser = messages
      .slice(-2)
      .filter(
        (m) =>
          m.role === "user" && !m.pinned && m.tool_calls.length === 0 && m.tool_result === null,
      );
    return [...systemPrefix, ...pinnedKeep, sidecar.summary_message, ...tailUser];
  }

  private enforceMessageByteBudget(ctx: RunContext<unknown>, messages: Message[]): Message[] {
    const byteLen = Buffer.byteLength(JSON.stringify(messages), "utf8");
    if (byteLen <= this.max_payload_bytes) {
      return messages;
    }
    const compacted = this.compactHistoryNonDestructive({ ctx, messages });
    const rawItems = compacted.map((m) => ({
      message_id: m.message_id,
      role: m.role,
      content: m.content,
      pinned: m.pinned,
    }));
    const [trimmed, didTrim] = enforcePayloadByteBudget(rawItems, {
      maxBytes: this.max_payload_bytes,
    });
    if (!didTrim) return compacted;
    const byId = new Map(compacted.map((m) => [m.message_id, m]));
    const out: Message[] = [];
    for (const item of trimmed) {
      const orig = byId.get(item.message_id);
      if (orig) {
        out.push(
          item.content !== orig.content
            ? createMessage({
                ...orig,
                content: item.content,
              })
            : orig,
        );
      }
    }
    let resultMsgs = out.length > 0 ? out : compacted;
    if (Buffer.byteLength(JSON.stringify(resultMsgs), "utf8") > this.max_payload_bytes) {
      resultMsgs = resultMsgs.map((m) => {
        if (m.tool_calls.length === 0) return m;
        const shrunkTcs = m.tool_calls.map((tc) => {
          const rawArgs = JSON.stringify(tc.arguments);
          const argBytes = Buffer.byteLength(rawArgs, "utf8");
          if (argBytes > 4096) {
            return createToolCall({
              ...tc,
              arguments: {
                _truncated_args_preview: rawArgs.slice(0, 512),
                _original_bytes: argBytes,
              },
            });
          }
          return tc;
        });
        return createMessage({ ...m, tool_calls: shrunkTcs });
      });
    }
    return resultMsgs;
  }

  public unloadCompletedSkills(messages: Message[]): Message[] {
    return messages.map((msg) => {
      if (
        msg.role === "tool" &&
        msg.tool_result !== null &&
        (msg.tool_result.tool_name === "skill_read" ||
          msg.tool_result.tool_name === "load_skill") &&
        msg.content.length > 512
      ) {
        return createMessage({
          ...msg,
          content: `[unloaded completed skill body: ${msg.message_id}]`,
        });
      }
      return msg;
    });
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    const st = this.stateFor(ctx);
    if (request.tools.length > 0) {
      request.tools = Object.freeze(
        [...request.tools].sort((a, b) => compareCodePoint(a.name, b.name)),
      );
    }

    let msgs = truncateToLastCompaction(request.messages);
    const estOpts = {
      underestimateFactor: st.underestimateFactor,
      ...(request.tools.length > 0 ? { tools: request.tools } : {}),
    };
    let est = Math.max(this.estimateTokens(msgs, estOpts), st.lastObservedFullTokens);

    // Option A Sawtooth Gate
    const highWm = Math.floor(this.context_token_watermark * this.sawtooth_high_watermark_ratio);
    const lowWm = Math.floor(this.context_token_watermark * this.sawtooth_low_watermark_ratio);
    const hitHighWatermark = est >= highWm;
    const hitStaleBytes = st.staleBytesAccumulated >= this.sawtooth_stale_bytes;
    const hitPeriodicAboveLow =
      ctx.step > 0 && ctx.step % this.sawtooth_clear_every === 0 && est >= lowWm;
    if (hitHighWatermark || hitStaleBytes || hitPeriodicAboveLow) {
      msgs = this.unloadCompletedSkills(msgs);
      msgs = this.microCompactToolResults(msgs, { seenToolCallIds: st.seenToolCallIds });
      st.staleBytesAccumulated = 0;
      if (hitHighWatermark && msgs.length > this.snip_target_messages) {
        const lowTarget = Math.max(6, Math.floor(msgs.length * this.sawtooth_low_watermark_ratio));
        const projected = projectToolPairClosure(msgs, { targetCount: lowTarget });
        const keptIds = new Set(projected.map((m) => m.message_id));
        const snipped = msgs.filter((m) => !keptIds.has(m.message_id));
        if (snipped.length > 0) {
          this.archiveTranscriptExclusive(snipped, `sawtooth_${ctx.run_id}_${ctx.step}`);
        }
        msgs = projected;
      }
    }

    if (msgs.length >= this.snip_trigger_messages) {
      const projected = projectToolPairClosure(msgs, { targetCount: this.snip_target_messages });
      const keptIds = new Set(projected.map((m) => m.message_id));
      const snipped = msgs.filter((m) => !keptIds.has(m.message_id));
      if (snipped.length > 0) {
        this.archiveTranscriptExclusive(snipped, `snip_${ctx.run_id}_${ctx.step}`);
      }
      msgs = projected;
      ctx.emitEvent("context_snip_compacted", { resulting_messages: msgs.length });
    }

    est = Math.max(this.estimateTokens(msgs, estOpts), st.lastObservedFullTokens);
    if (est >= this.context_token_watermark && msgs.length > 4) {
      msgs = this.compactHistoryNonDestructive({ ctx, messages: msgs });
      st.lastObservedFullTokens = this.estimateTokens(msgs, estOpts);
      ctx.emitEvent("context_history_compacted", { resulting_messages: msgs.length });
    }

    if (this.wrap_untrusted_tool_outputs) {
      msgs = msgs.map((m) => {
        if (
          m.role === "tool" &&
          m.taint.integrity === IntegrityLabel.UNTRUSTED &&
          !m.content.includes("<untrusted_data")
        ) {
          const srcName = m.tool_result !== null ? m.tool_result.tool_name : "tool";
          const stableNonce = sha256Hex(`${ctx.run_id}:${m.message_id}:${srcName}`).slice(0, 16);
          return createMessage({
            ...m,
            content: wrapUntrustedData(m.content, `tool:${srcName}`, { nonce: stableNonce }),
          });
        }
        return m;
      });
    }

    msgs = this.enforceMessageByteBudget(ctx, msgs);

    const rawTodoRecap = ctx.metadata["todo_recap"];
    if (typeof rawTodoRecap === "string" && rawTodoRecap.trim()) {
      const recapTxt = rawTodoRecap.trim();
      if (!msgs.slice(-2).some((m) => m.content.includes(recapTxt))) {
        msgs = [
          ...msgs,
          createMessage({
            message_id: ctx.env.id_gen.nextId("todo"),
            role: "user",
            content: recapTxt,
          }),
        ];
      }
    }

    request.messages = msgs;
    const sysText = msgs
      .filter((m) => m.role === "system")
      .map((m) => m.content)
      .join("\n");
    if (this.audit_static_prefix) {
      const volWarnings = [...lintStaticPrefixVolatility(sysText)];
      if (this.context_builder !== null) {
        const audit = this.context_builder.auditStaticPrefix({ tools: request.tools });
        for (const w of audit.volatility_warnings) {
          if (!volWarnings.includes(w)) volWarnings.push(w);
        }
        if (audit.exceeds_system_budget) {
          ctx.emitEvent("system_prompt_budget_exceeded", {
            system_prompt_tokens: audit.system_prompt_tokens,
            system_budget_tokens: audit.system_budget_tokens,
          });
        }
      }
      if (volWarnings.length > 0) {
        ctx.emitEvent("static_prefix_volatility_warning", { warnings: volWarnings });
      }
    }
    st.lastPrefixText = canonicalizeJcs({
      system: sysText,
      tools: request.tools.length > 0 ? canonicalToolsJson(request.tools) : "",
    });
    const rawCacheKey = ctx.metadata["prompt_cache_key"];
    const cacheKey =
      typeof rawCacheKey === "string" && rawCacheKey.trim()
        ? rawCacheKey.trim()
        : st.cacheHealth.core_manager.buildShardedCacheKey({
            tenantId: ctx.principal.tenant_id,
            prefixBytes: Buffer.from(st.lastPrefixText, "utf8"),
            shardSeed: ctx.thread_id,
          });
    const hints = buildProviderCacheHints({
      provider: request.provider,
      messages: request.messages,
      promptCacheKey: cacheKey,
    });
    if (this.context_builder !== null && this.context_builder.shared_handbook.trim()) {
      hints["shared_handbook"] = this.context_builder.shared_handbook.trim();
    }
    Object.assign(request.provider_options, hints);
    return request;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    const st = this.stateFor(ctx);
    for (const m of request.messages) {
      if (m.tool_result !== null) {
        st.seenToolCallIds.add(m.tool_result.call_id);
      }
    }
    const est = this.estimateTokens(request.messages, {
      underestimateFactor: st.underestimateFactor,
      ...(request.tools.length > 0 ? { tools: request.tools } : {}),
    });
    const actualFull = response.usage.full_context_tokens;
    if (est > 0 && actualFull > 0) {
      st.underestimateFactor = Math.min(4.0, Math.max(1.0, actualFull / est));
      this._underestimateFactor = st.underestimateFactor;
    }
    st.lastObservedFullTokens = actualFull;
    this.lastObservedFullTokens = actualFull;
    const alert = st.cacheHealth.record(response.usage, { prefixText: st.lastPrefixText });
    if (alert !== null) {
      ctx.emitEvent("prompt_cache_health_drop", alert);
    }
    return response;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    const st = this.stateFor(ctx);
    if (ctx.step !== st.batchStepSeen) {
      st.batchStepSeen = ctx.step;
      st.batchToolCharsUsed = 0;
    }
    const serialized = JSON.stringify(result.envelope.toJSON());
    const rawBytes = Buffer.byteLength(serialized, "utf8");
    const exceedsSingle =
      serialized.length > this.max_single_tool_chars || rawBytes > this.max_single_tool_bytes;
    const exceedsBatch = st.batchToolCharsUsed + serialized.length > this.max_batch_tool_chars;
    if (exceedsSingle || exceedsBatch) {
      const spillReason = exceedsSingle ? "single_tool_cap" : "batch_tool_cap";
      const spilled = this.spill_store.spill(serialized, { previewChars: 2000 });
      const spillPayload = { ...spilled, spill_reason: spillReason };
      st.staleBytesAccumulated += rawBytes;
      st.batchToolCharsUsed += JSON.stringify(spillPayload).length;
      ctx.emitEvent("tool_result_spilled", {
        tool_name: result.tool_name,
        sha256: spilled["sha256"],
        chars: serialized.length,
        bytes: rawBytes,
        reason: spillReason,
      });
      const origEnv = result.envelope;
      const spilledEnv =
        origEnv.status === "error" || !origEnv.ok
          ? new ToolResultEnvelope({
              status: "error",
              ok: false,
              data: spillPayload,
              error_code: origEnv.error_code ?? "TOOL_ERROR",
              hint: origEnv.hint ?? "Inspect spilled error output handle.",
              truncated: true,
              has_more: origEnv.has_more,
              next_cursor: origEnv.next_cursor,
              idempotency_key: origEnv.idempotency_key,
              retryable: origEnv.retryable,
            })
          : ToolResultEnvelope.success(spillPayload, {
              truncated: true,
              idempotencyKey: origEnv.idempotency_key,
            });
      return createToolResult({
        ...result,
        envelope: spilledEnv,
        is_error: result.is_error || !spilledEnv.ok,
      });
    }
    st.batchToolCharsUsed += serialized.length;
    return result;
  }
}
