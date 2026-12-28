/**
 * Stage 3 `ProviderHistoryCompat`: Same-Vendor Reasoning Fidelity & Cross-Vendor Failover Sanitizer.
 */

import {
  cleanMessagesForFallback,
  cleanOptionsForFallback,
} from "@meowai/core";

const CROSS_VENDOR_OPTION_KEYS = new Set([
  "cache_control",
  "cache-control",
  "cachepoint",
  "enable_prefix_cache",
  "prompt_cache_key",
  "prompt_cache_retention",
  "anthropic-beta",
  "x-session-affinity",
  "x-openai-organization",
  "thinking",
  "reasoning",
  "reasoning_effort",
]);

export interface HistoryCompatOutput {
  readonly messages: Array<Record<string, unknown>>;
  readonly options: Record<string, unknown>;
  readonly cross_vendor_sanitized: boolean;
  readonly stripped_options: readonly string[];
  readonly stripped_reasoning_blocks: number;
  readonly dropped_unpaired_tool_calls: number;
  readonly dropped_orphan_tool_results: number;
}

function extractToolCallId(tc: Record<string, unknown>): string {
  return String(tc["id"] ?? tc["call_id"] ?? "").trim();
}

function pruneUnpairedToolMessages(
  messages: ReadonlyArray<Record<string, unknown>>,
): {
  messages: Array<Record<string, unknown>>;
  droppedCalls: number;
  droppedResults: number;
} {
  const assistantIds = new Set<string>();
  const toolResultIds = new Set<string>();

  for (const msg of messages) {
    const role = String(msg["role"] ?? "").toLowerCase();
    if (role === "assistant" && Array.isArray(msg["tool_calls"])) {
      for (const tc of msg["tool_calls"] as unknown[]) {
        if (tc && typeof tc === "object" && !Array.isArray(tc)) {
          const cid = extractToolCallId(tc as Record<string, unknown>);
          if (cid) assistantIds.add(cid);
        }
      }
    } else if (role === "tool") {
      const cid = String(msg["tool_call_id"] ?? msg["call_id"] ?? "").trim();
      if (cid) toolResultIds.add(cid);
    }
  }

  const matched = new Set<string>();
  for (const id of assistantIds) {
    if (toolResultIds.has(id)) matched.add(id);
  }

  let droppedCalls = 0;
  let droppedResults = 0;
  const cleaned: Array<Record<string, unknown>> = [];

  for (const raw of messages) {
    const msg: Record<string, unknown> = { ...raw };
    const role = String(msg["role"] ?? "").toLowerCase();
    if (role === "assistant" && Array.isArray(msg["tool_calls"])) {
      const kept: Array<Record<string, unknown>> = [];
      for (const tc of msg["tool_calls"] as unknown[]) {
        if (
          tc &&
          typeof tc === "object" &&
          !Array.isArray(tc) &&
          matched.has(extractToolCallId(tc as Record<string, unknown>))
        ) {
          kept.push({ ...(tc as Record<string, unknown>) });
        } else {
          droppedCalls += 1;
        }
      }
      if (kept.length > 0) {
        msg["tool_calls"] = kept;
      } else {
        delete msg["tool_calls"];
        if (!String(msg["content"] ?? "").trim()) {
          continue;
        }
      }
    } else if (role === "tool") {
      const cid = String(msg["tool_call_id"] ?? msg["call_id"] ?? "").trim();
      if (!cid || !matched.has(cid)) {
        droppedResults += 1;
        continue;
      }
    }
    cleaned.push(msg);
  }
  return { messages: cleaned, droppedCalls, droppedResults };
}

export class ProviderHistoryCompat {
  private static family(provider: string): string {
    const p = provider.trim().toLowerCase();
    if (p === "anthropic" || p === "claude" || p === "bedrock_anthropic") return "anthropic";
    if (p === "openai" || p === "openai_responses" || p === "azure_openai") return "openai";
    if (p === "gemini" || p === "google" || p === "vertex_gemini") return "gemini";
    return p || "generic";
  }

  public adapt(input: {
    source_provider: string;
    target_provider: string;
    messages: ReadonlyArray<Record<string, unknown>>;
    options?: Record<string, unknown>;
  }): HistoryCompatOutput {
    const srcFam = ProviderHistoryCompat.family(input.source_provider);
    const dstFam = ProviderHistoryCompat.family(input.target_provider);
    const rawOpts = { ...(input.options ?? {}) };

    if (srcFam === dstFam) {
      return Object.freeze({
        messages: input.messages.map((m) => ({ ...m })),
        options: rawOpts,
        cross_vendor_sanitized: false,
        stripped_options: [],
        stripped_reasoning_blocks: 0,
        dropped_unpaired_tool_calls: 0,
        dropped_orphan_tool_results: 0,
      });
    }

    const strippedOptions = Object.keys(rawOpts)
      .filter((k) => CROSS_VENDOR_OPTION_KEYS.has(k.toLowerCase()))
      .sort();
    const baseOpts: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rawOpts)) {
      if (!CROSS_VENDOR_OPTION_KEYS.has(k.toLowerCase())) {
        baseOpts[k] = v;
      }
    }
    const [cleanedOpts] = cleanOptionsForFallback(baseOpts);
    const baseMsgs = cleanMessagesForFallback(input.messages, dstFam);

    let strippedReasoning = 0;
    const sanitizedMsgs = baseMsgs.map((raw) => {
      const msg: Record<string, unknown> = { ...raw };
      for (const fk of [
        "thinking",
        "thinking_blocks",
        "encrypted_content",
        "thought_signature",
        "thinking_signature",
        "reasoning_content",
      ]) {
        if (fk in msg) {
          delete msg[fk];
          strippedReasoning += 1;
        }
      }
      if (Array.isArray(msg["content"])) {
        const nextParts: unknown[] = [];
        for (const part of msg["content"] as unknown[]) {
          if (part && typeof part === "object" && !Array.isArray(part)) {
            const pt = String((part as Record<string, unknown>)["type"] ?? "").toLowerCase();
            if (
              pt === "thinking" ||
              pt === "redacted_thinking" ||
              pt === "reasoning" ||
              pt === "thought"
            ) {
              strippedReasoning += 1;
              continue;
            }
          }
          nextParts.push(part);
        }
        msg["content"] = nextParts;
      }
      return msg;
    });

    const paired = pruneUnpairedToolMessages(sanitizedMsgs);
    return Object.freeze({
      messages: paired.messages,
      options: cleanedOpts,
      cross_vendor_sanitized: true,
      stripped_options: strippedOptions,
      stripped_reasoning_blocks: strippedReasoning,
      dropped_unpaired_tool_calls: paired.droppedCalls,
      dropped_orphan_tool_results: paired.droppedResults,
    });
  }
}
