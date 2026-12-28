/**
 * Stage 4 Part 4: Standalone `ContextGuard`, `trimMessages()` & `GraphContextGuardMiddleware`.
 *
 * 1:1 mirror of `MeowAI-python/MeowFlow/src/meowflow/harness/context_guard.py`.
 * Decouples 100% full audit/Checkpointer history in `State["messages"]` from the projected
 * model-input view for explicit `StateGraph` LLM nodes, preserving atomic `tool_calls <-> tool_result`
 * pairing, compaction boundaries, deterministic `<untrusted_data>` XML delimiters, and byte/token budgets.
 */

import {
  type ContextBuilder,
  type StaticPrefixAudit,
  enforcePayloadByteBudget,
  estimateMessagesTokensCjk,
  lintStaticPrefixVolatility,
  wrapUntrustedData,
} from "@meowai/core";

import {
  IntegrityLabel,
  type Message,
  TaintLabels,
  createMessage,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { ToolResultEnvelope } from "../domain/errors.js";
import { sha256Hex } from "../domain/ports.js";
import { GraphNodeMiddleware } from "../graph/middleware.js";
import type { NodeContext } from "../graph/runtime.js";
import {
  type SpillStore,
  projectToolPairClosure,
  truncateToLastCompaction,
} from "./capabilities/compaction.js";

function applyUntrustedDelimiters(
  messages: readonly Message[],
  options: { nonce?: string | null } = {},
): Message[] {
  return messages.map((msg) => {
    if (
      msg.role === "tool" &&
      msg.taint.integrity === IntegrityLabel.UNTRUSTED &&
      !msg.content.includes("<untrusted_data")
    ) {
      const srcName = msg.tool_result !== null ? msg.tool_result.tool_name : "tool";
      const stableNonce = options.nonce ?? sha256Hex(`${msg.message_id}:${srcName}`).slice(0, 16);
      const wrapped = wrapUntrustedData(msg.content, `tool:${srcName}`, { nonce: stableNonce });
      return createMessage({ ...msg, content: wrapped });
    }
    return msg;
  });
}

function coerceMessage(raw: unknown): Message | null {
  if (raw === null || raw === undefined || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj["message_id"] !== "string" || typeof obj["role"] !== "string") {
    return null;
  }
  const rawTaint = obj["taint"] as Record<string, unknown> | undefined;
  const taint =
    rawTaint instanceof TaintLabels
      ? rawTaint
      : rawTaint && typeof rawTaint === "object"
        ? new TaintLabels({
            integrity:
              rawTaint["integrity"] === IntegrityLabel.UNTRUSTED
                ? IntegrityLabel.UNTRUSTED
                : IntegrityLabel.TRUSTED,
            source: typeof rawTaint["source"] === "string" ? rawTaint["source"] : "system",
          })
        : new TaintLabels();

  const rawTcs = Array.isArray(obj["tool_calls"]) ? obj["tool_calls"] : [];
  const toolCalls = rawTcs
    .filter((tc): tc is Record<string, unknown> => tc !== null && typeof tc === "object")
    .map((tc) =>
      createToolCall({
        call_id: String(tc["call_id"] ?? ""),
        name: String(tc["name"] ?? ""),
        arguments:
          tc["arguments"] !== null &&
          typeof tc["arguments"] === "object" &&
          !Array.isArray(tc["arguments"])
            ? (tc["arguments"] as Record<string, unknown>)
            : {},
      }),
    );

  const rawTr = obj["tool_result"] as Record<string, unknown> | null | undefined;
  let toolResult = null;
  if (rawTr && typeof rawTr === "object") {
    const rawEnv = rawTr["envelope"] as Record<string, unknown> | ToolResultEnvelope | undefined;
    const envelope =
      rawEnv instanceof ToolResultEnvelope
        ? rawEnv
        : rawEnv && typeof rawEnv === "object"
          ? new ToolResultEnvelope({
              status:
                rawEnv["status"] === "error"
                  ? "error"
                  : rawEnv["status"] === "partial"
                    ? "partial"
                    : "success",
              ok: rawEnv["ok"] !== false,
              data: rawEnv["data"] ?? null,
              error_code:
                typeof rawEnv["error_code"] === "string" ? rawEnv["error_code"] : null,
              hint: typeof rawEnv["hint"] === "string" ? rawEnv["hint"] : null,
            })
          : ToolResultEnvelope.success(null);
    toolResult = createToolResult({
      call_id: String(rawTr["call_id"] ?? ""),
      tool_name: String(rawTr["tool_name"] ?? "tool"),
      envelope,
      is_error: Boolean(rawTr["is_error"] ?? false),
      taint,
    });
  }

  return createMessage({
    message_id: String(obj["message_id"]),
    role: obj["role"] as Message["role"],
    content: typeof obj["content"] === "string" ? obj["content"] : "",
    tool_calls: toolCalls,
    tool_result: toolResult,
    taint,
    pinned: Boolean(obj["pinned"] ?? false),
  });
}

export function trimMessages(
  messages: readonly Message[],
  options: {
    maxTokens?: number | null;
    targetMessages?: number;
    keepRecentResults?: number;
    spillStore?: SpillStore | null;
    maxPayloadBytes?: number;
    wrapUntrusted?: boolean;
    wrapNonce?: string | null;
    tools?: readonly unknown[] | null;
  } = {},
): Message[] {
  if (messages.length === 0) return [];
  const targetMessages = Math.max(2, options.targetMessages ?? 30);
  const keepRecentResults = Math.max(1, options.keepRecentResults ?? 3);
  const maxPayloadBytes = Math.max(4096, options.maxPayloadBytes ?? 28 * 1024 * 1024);
  const maxTokens = options.maxTokens ?? null;
  const estOpts = options.tools && options.tools.length > 0 ? { tools: options.tools } : {};

  let working = truncateToLastCompaction(messages);

  const overTokens =
    maxTokens !== null && estimateMessagesTokensCjk(working, estOpts) > maxTokens;
  if (overTokens || working.length > targetMessages) {
    const toolIndices: number[] = [];
    working.forEach((m, idx) => {
      if (m.role === "tool" && !m.pinned) toolIndices.push(idx);
    });
    if (toolIndices.length > keepRecentResults) {
      const foldTargets = new Set(toolIndices.slice(0, -keepRecentResults));
      working = working.map((msg, idx) => {
        if (foldTargets.has(idx) && msg.content.length > 200) {
          const replacement = options.spillStore
            ? `[micro-compacted tool output sha256=${String(options.spillStore.spill(msg.content, { previewChars: 120 })["sha256"]).slice(0, 12)}]`
            : `[micro-compacted tool output original_chars=${msg.content.length}]`;
          return createMessage({ ...msg, content: replacement });
        }
        return msg;
      });
    }
  }

  if (working.length > targetMessages) {
    working = projectToolPairClosure(working, { targetCount: targetMessages });
  }

  if (maxTokens !== null && maxTokens > 0) {
    let curTarget = working.length;
    while (curTarget > 2 && estimateMessagesTokensCjk(working, estOpts) > maxTokens) {
      const nextTarget = Math.max(2, curTarget - Math.max(1, Math.floor((curTarget - 2) / 2)));
      const projected = projectToolPairClosure(working, { targetCount: nextTarget });
      if (projected.length >= working.length) break;
      working = projected;
      curTarget = working.length;
    }
  }

  if (options.wrapUntrusted !== false) {
    working = applyUntrustedDelimiters(working, { nonce: options.wrapNonce ?? null });
  }

  const byteLen = Buffer.byteLength(JSON.stringify(working), "utf8");
  if (byteLen > maxPayloadBytes) {
    const rawItems = working.map((m) => ({
      message_id: m.message_id,
      role: m.role,
      content: m.content,
      pinned: m.pinned,
    }));
    const [trimmed, didTrim] = enforcePayloadByteBudget(rawItems, { maxBytes: maxPayloadBytes });
    if (didTrim) {
      const byId = new Map(working.map((m) => [m.message_id, m]));
      const rebuilt: Message[] = [];
      for (const item of trimmed) {
        const orig = byId.get(item.message_id);
        if (orig) {
          rebuilt.push(
            item.content !== orig.content
              ? createMessage({ ...orig, content: item.content })
              : orig,
          );
        }
      }
      if (rebuilt.length > 0) working = rebuilt;
    }
  }

  return working;
}

export interface ContextViewProjection {
  readonly messages: readonly Message[];
  readonly original_count: number;
  readonly projected_count: number;
  readonly estimated_tokens: number;
  readonly trimmed: boolean;
  readonly volatility_warnings: readonly string[];
  readonly prefix_audit: StaticPrefixAudit | null;
}

export class ContextGuard {
  public readonly max_tokens: number | null;
  public readonly target_messages: number;
  public readonly keep_recent_results: number;
  public readonly max_payload_bytes: number;
  public readonly wrap_untrusted_tool_outputs: boolean;
  public readonly wrap_nonce: string | null;
  public readonly spill_store: SpillStore | null;
  public readonly context_builder: ContextBuilder | null;

  public constructor(
    options: {
      maxTokens?: number | null;
      targetMessages?: number;
      keepRecentResults?: number;
      maxPayloadBytes?: number;
      wrapUntrustedToolOutputs?: boolean;
      wrapNonce?: string | null;
      spillStore?: SpillStore | null;
      contextBuilder?: ContextBuilder | null;
    } = {},
  ) {
    this.max_tokens = options.maxTokens !== undefined ? options.maxTokens : 80_000;
    this.target_messages = Math.max(2, options.targetMessages ?? 30);
    this.keep_recent_results = Math.max(1, options.keepRecentResults ?? 3);
    this.max_payload_bytes = Math.max(4096, options.maxPayloadBytes ?? 28 * 1024 * 1024);
    this.wrap_untrusted_tool_outputs = options.wrapUntrustedToolOutputs ?? true;
    this.wrap_nonce = options.wrapNonce ?? null;
    this.spill_store = options.spillStore ?? null;
    this.context_builder = options.contextBuilder ?? null;
  }

  public projectView(
    messages: readonly Message[],
    options: { tools?: readonly unknown[] | null } = {},
  ): ContextViewProjection {
    const projected = trimMessages(messages, {
      maxTokens: this.max_tokens,
      targetMessages: this.target_messages,
      keepRecentResults: this.keep_recent_results,
      spillStore: this.spill_store,
      maxPayloadBytes: this.max_payload_bytes,
      wrapUntrusted: this.wrap_untrusted_tool_outputs,
      wrapNonce: this.wrap_nonce,
      tools: options.tools ?? null,
    });
    const est =
      projected.length > 0
        ? estimateMessagesTokensCjk(
            projected,
            options.tools && options.tools.length > 0 ? { tools: options.tools } : {},
          )
        : 0;
    const sysText = projected
      .filter((m) => m.role === "system")
      .map((m) => m.content)
      .join("\n");
    const volWarnings = [...lintStaticPrefixVolatility(sysText)];
    let prefixAudit: StaticPrefixAudit | null = null;
    if (this.context_builder !== null) {
      prefixAudit = this.context_builder.auditStaticPrefix({
        tools: options.tools ?? [],
      });
      for (const w of prefixAudit.volatility_warnings) {
        if (!volWarnings.includes(w)) volWarnings.push(w);
      }
    }
    return Object.freeze({
      messages: Object.freeze(projected),
      original_count: messages.length,
      projected_count: projected.length,
      estimated_tokens: est,
      trimmed: projected.length < messages.length,
      volatility_warnings: Object.freeze(volWarnings),
      prefix_audit: prefixAudit,
    });
  }
}

export class GraphContextGuardMiddleware extends GraphNodeMiddleware {
  public override readonly middleware_id = "graph_context_guard";
  public override readonly role = "middleware" as const;
  private readonly guard: ContextGuard;
  private readonly messagesKey: string;
  private readonly viewKey: string;
  private readonly targetNodes: ReadonlySet<string> | null;

  public constructor(
    guard?: ContextGuard | null,
    options: {
      messagesKey?: string;
      viewKey?: string;
      targetNodes?: readonly string[] | null;
    } = {},
  ) {
    super();
    this.guard = guard ?? new ContextGuard();
    this.messagesKey = options.messagesKey ?? "messages";
    this.viewKey = options.viewKey ?? "model_messages";
    this.targetNodes = options.targetNodes ? new Set(options.targetNodes) : null;
  }

  public override async beforeNode(
    state: Record<string, unknown>,
    ctx: NodeContext,
  ): Promise<Record<string, unknown>> {
    if (this.targetNodes !== null && !this.targetNodes.has(ctx.node_name)) {
      return state;
    }
    const rawMessages = state[this.messagesKey];
    if (!Array.isArray(rawMessages)) {
      return state;
    }
    const coerced: Message[] = [];
    for (const item of rawMessages) {
      const m = coerceMessage(item);
      if (m !== null) coerced.push(m);
    }
    if (coerced.length === 0) {
      return state;
    }
    const projection = this.guard.projectView(coerced);
    ctx.emitEvent("graph_context_view_projected", {
      node: ctx.node_name,
      original_count: projection.original_count,
      projected_count: projection.projected_count,
      estimated_tokens: projection.estimated_tokens,
      trimmed: projection.trimmed,
    });
    if (projection.volatility_warnings.length > 0) {
      ctx.emitEvent("static_prefix_volatility_warning", {
        node: ctx.node_name,
        warnings: [...projection.volatility_warnings],
      });
    }
    return {
      ...state,
      [this.viewKey]: [...projection.messages],
      [`${this.viewKey}_projection`]: {
        original_count: projection.original_count,
        projected_count: projection.projected_count,
        estimated_tokens: projection.estimated_tokens,
        trimmed: projection.trimmed,
      },
    };
  }
}
