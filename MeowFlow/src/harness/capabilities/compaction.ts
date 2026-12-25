/**
 * Slot 1: Context Engineering, Prompt Cache Stability, Sawtooth Cleanup & 4-Step BFS Compaction.
 */

import {
  ArtifactOffloader,
  PromptCachePolicyManager,
  buildStructuredCompactionSummary,
  estimateMessagesTokensCjk,
  splitLines,
} from "@meowai/core";

import { ToolResultEnvelope } from "../../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  type ToolResult,
  type UsageMetrics,
  createMessage,
  createToolResult,
} from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import { BaseCapability } from "../bus.js";
import type { ModelRequest, RunContext, ToolExecutionRequest } from "../context.js";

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
  if (rows.length === 0) return "";
  const headerSet = new Set<string>();
  for (const row of rows) {
    for (const k of Object.keys(row)) {
      headerSet.add(k);
    }
  }
  const headers = [...headerSet].sort();
  const lines = [headers.join("|")];
  for (const row of rows) {
    lines.push(
      headers.map((h) => String(row[h] ?? "").replace(/\n/g, " ")).join("|"),
    );
  }
  return lines.join("\n");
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
  private readonly maxEntries: number;
  private readonly diskOffloader: ArtifactOffloader | null;

  public constructor(
    options: { maxEntries?: number; spillDir?: string | null; ttlSeconds?: number } = {},
  ) {
    this.maxEntries = Math.max(16, options.maxEntries ?? 5_000);
    this.diskOffloader = options.spillDir
      ? new ArtifactOffloader(options.spillDir, {
          charThreshold: 1,
          ttlSeconds: options.ttlSeconds ?? 3600,
        })
      : null;
  }

  public spill(
    content: string,
    options: { previewChars?: number } = {},
  ): Record<string, unknown> {
    const previewChars = options.previewChars ?? 2000;
    const digest = sha256Hex(content);
    if (!this.blobs.has(digest) && this.blobs.size >= this.maxEntries) {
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
      diskPath = artifact?.path ?? null;
    }
    const totalChars = Array.from(content).length;
    const preview = sliceUnicodeSafe(content, previewChars);
    return {
      persisted_output: `<persisted-output sha256="${digest}" chars="${totalChars}">`,
      sha256: digest,
      total_chars: totalChars,
      preview,
      ...(diskPath !== null ? { disk_path: diskPath } : {}),
    };
  }

  public sweepExpired(options: { nowEpochSeconds?: number } = {}): number {
    if (this.diskOffloader === null) return 0;
    return this.diskOffloader.sweepExpired(options);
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
  private readonly coreManager: PromptCachePolicyManager;
  public last_hit_ratio: number | null = null;
  public readonly alerts: Array<Record<string, unknown>> = [];

  public constructor(options: { dropThreshold?: number; maxAlerts?: number } = {}) {
    this.drop_threshold = options.dropThreshold ?? 0.2;
    this.maxAlerts = Math.max(16, options.maxAlerts ?? 1_000);
    this.coreManager = new PromptCachePolicyManager({ dropThreshold: this.drop_threshold });
  }

  public record(usage: UsageMetrics): Record<string, unknown> | null {
    const fullIn = usage.full_context_tokens;
    if (fullIn <= 0) return null;
    const ratio = usage.cache_read_tokens / fullIn;
    const prev = this.last_hit_ratio;
    const alertMsg = this.coreManager.recordHitRatio(ratio);
    let alert: Record<string, unknown> | null = null;
    if (alertMsg !== null && prev !== null) {
      alert = {
        previous_hit_ratio: Number(prev.toFixed(4)),
        current_hit_ratio: Number(ratio.toFixed(4)),
        drop: Number((prev - ratio).toFixed(4)),
      };
      if (this.alerts.length >= this.maxAlerts) {
        this.alerts.shift();
      }
      this.alerts.push(alert);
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
    if (m.message_id.startsWith("compact_summary_")) {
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
  public readonly max_batch_tool_chars: number;
  public readonly snip_trigger_messages: number;
  public readonly snip_target_messages: number;
  public readonly keep_recent_results: number;
  public readonly context_token_watermark: number;
  public readonly sawtooth_clear_every: number;
  public readonly sawtooth_stale_bytes: number;
  public readonly spill_store: SpillStore;
  public readonly cache_health: CacheHealthMonitor;
  public readonly sidecars: Record<string, CompactionSidecar> = {};
  private _underestimateFactor = 1.0;
  private staleBytesAccumulated = 0;
  private lastObservedFullTokens = 0;

  public constructor(
    options: {
      maxSingleToolChars?: number;
      maxBatchToolChars?: number;
      snipTriggerMessages?: number;
      snipTargetMessages?: number;
      keepRecentResults?: number;
      contextTokenWatermark?: number;
      sawtoothClearEvery?: number;
      sawtoothStaleBytes?: number;
      spillStore?: SpillStore | null;
    } = {},
  ) {
    super();
    this.max_single_tool_chars = options.maxSingleToolChars ?? 30_000;
    this.max_batch_tool_chars = options.maxBatchToolChars ?? 200_000;
    this.snip_trigger_messages = options.snipTriggerMessages ?? 50;
    this.snip_target_messages = options.snipTargetMessages ?? 30;
    this.keep_recent_results = options.keepRecentResults ?? 3;
    this.context_token_watermark = options.contextTokenWatermark ?? 80_000;
    this.sawtooth_clear_every = Math.max(1, options.sawtoothClearEvery ?? 5);
    this.sawtooth_stale_bytes = options.sawtoothStaleBytes ?? 65_536;
    this.spill_store = options.spillStore ?? new SpillStore();
    this.cache_health = new CacheHealthMonitor();
  }

  public get underestimate_factor(): number {
    return this._underestimateFactor;
  }

  public estimateTokens(messages: readonly Message[]): number {
    return estimateMessagesTokensCjk(messages, {
      underestimateFactor: this._underestimateFactor,
    });
  }

  public calibrateEstimator(estimatedTokens: number, actualFullTokens: number): void {
    if (estimatedTokens > 0 && actualFullTokens > 0) {
      const ratio = actualFullTokens / estimatedTokens;
      this._underestimateFactor = Math.min(4.0, Math.max(1.0, ratio));
    }
    this.lastObservedFullTokens = actualFullTokens;
  }

  private microCompactToolResults(messages: Message[]): Message[] {
    const toolIndices: number[] = [];
    messages.forEach((m, i) => {
      if (m.role === "tool") toolIndices.push(i);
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
          origEnv.status === "error" || !origEnv.ok
            ? new ToolResultEnvelope({
                status: "error",
                ok: false,
                data: foldedData,
                error_code: origEnv.error_code ?? "TOOL_ERROR",
                hint: origEnv.hint ?? "Inspect spilled error output handle.",
                truncated: true,
                idempotency_key: origEnv.idempotency_key,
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
    const prefixFp = computeV2PrefixFingerprint(messages);
    let sidecar = this.sidecars[prefixFp];
    if (!sidecar) {
      const structured = buildStructuredCompactionSummary(messages);
      const summaryMsg = createMessage({
        message_id: `compact_summary_${ctx.env.id_gen.nextId("cmp")}`,
        role: "developer",
        content: structured.renderXml(),
        pinned: false,
      });
      sidecar = Object.freeze({
        prefix_fingerprint: prefixFp,
        cutoff_message_id: messages.length > 0 ? messages[messages.length - 1]!.message_id : "",
        summary_message: summaryMsg,
        original_message_count: messages.length,
      });
      const sidecarKeys = Object.keys(this.sidecars);
      if (sidecarKeys.length >= 1_000) {
        delete this.sidecars[sidecarKeys[0]!];
      }
      this.sidecars[prefixFp] = sidecar;
    }

    const systemPrefix = messages.filter((m) => m.role === "system");
    const pinnedKeep = messages.filter((m) => m.pinned && m.role !== "system");
    const tailUser = messages
      .slice(-2)
      .filter((m) => m.role === "user" && !m.pinned);
    return [...systemPrefix, ...pinnedKeep, sidecar.summary_message, ...tailUser];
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
    if (request.tools.length > 0) {
      request.tools = Object.freeze(
        [...request.tools].sort((a, b) => compareCodePoint(a.name, b.name)),
      );
    }

    let msgs = truncateToLastCompaction(request.messages);

    if (
      ctx.step > 0 &&
      (ctx.step % this.sawtooth_clear_every === 0 ||
        this.staleBytesAccumulated >= this.sawtooth_stale_bytes)
    ) {
      msgs = this.unloadCompletedSkills(msgs);
      msgs = this.microCompactToolResults(msgs);
      this.staleBytesAccumulated = 0;
    }

    if (msgs.length >= this.snip_trigger_messages) {
      msgs = projectToolPairClosure(msgs, { targetCount: this.snip_target_messages });
      ctx.emitEvent("context_snip_compacted", { resulting_messages: msgs.length });
    }

    const est = Math.max(this.estimateTokens(msgs), this.lastObservedFullTokens);
    if (est >= this.context_token_watermark && msgs.length > 4) {
      msgs = this.compactHistoryNonDestructive({ ctx, messages: msgs });
      this.lastObservedFullTokens = this.estimateTokens(msgs);
      ctx.emitEvent("context_history_compacted", { resulting_messages: msgs.length });
    }

    request.messages = msgs;
    const rawCacheKey = ctx.metadata["prompt_cache_key"];
    Object.assign(
      request.provider_options,
      buildProviderCacheHints({
        provider: request.provider,
        messages: request.messages,
        promptCacheKey: typeof rawCacheKey === "string" ? rawCacheKey : null,
      }),
    );
    return request;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    const est = this.estimateTokens(request.messages);
    this.calibrateEstimator(est, response.usage.full_context_tokens);
    const alert = this.cache_health.record(response.usage);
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
    const serialized = JSON.stringify(result.envelope.toJSON());
    if (serialized.length > this.max_single_tool_chars) {
      const spilled = this.spill_store.spill(serialized, { previewChars: 2000 });
      this.staleBytesAccumulated += Buffer.byteLength(serialized, "utf8");
      ctx.emitEvent("tool_result_spilled", {
        tool_name: result.tool_name,
        sha256: spilled["sha256"],
        chars: serialized.length,
      });
      const origEnv = result.envelope;
      const spilledEnv =
        origEnv.status === "error" || !origEnv.ok
          ? new ToolResultEnvelope({
              status: "error",
              ok: false,
              data: spilled,
              error_code: origEnv.error_code ?? "TOOL_ERROR",
              hint: origEnv.hint ?? "Inspect spilled error output handle.",
              truncated: true,
              has_more: origEnv.has_more,
              next_cursor: origEnv.next_cursor,
              idempotency_key: origEnv.idempotency_key,
            })
          : ToolResultEnvelope.success(spilled, {
              truncated: true,
              idempotencyKey: origEnv.idempotency_key,
            });
      return createToolResult({
        ...result,
        envelope: spilledEnv,
        is_error: result.is_error || !spilledEnv.ok,
      });
    }
    return result;
  }
}
