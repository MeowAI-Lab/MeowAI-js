/**
 * 4-Step Deterministic-First Context Compaction (Ch 5 / Ch 17 / Ch 22 / Stage 6D).
 *
 * 1. Spill >30KB tool outputs to TTL BlobSpillStore (keep pointer + preview).
 * 2. Micro-compact (`microCompactToolHistory`) older bulky retrieval tool payloads down to
 *    compact `chunk_id` / `handle` pointers at the 65% soft watermark.
 * 3. Sawtooth `sawtoothSnipCompact` (80% high watermark -> 50% low watermark) strictly preserving
 *    pinned L1 system prompts AND atomic `(assistant tool_calls, tool results)` pairs!
 * 4. Structured read-only summary checkpoint (`truncateToLastCompaction`).
 */

import crypto from "node:crypto";

import type { Message } from "../domain/models.js";
import type { BlobSpillStore } from "../domain/protocols.js";

export function estimateTextTokens(text: string): number {
  if (!text) return 0;
  let cjk = 0;
  for (const ch of text) {
    if (ch >= "\u4e00" && ch <= "\u9fff") cjk += 1;
  }
  const other = text.length - cjk;
  return Math.max(1, Math.trunc(cjk * 1.5 + other * 0.35));
}

export function estimateMessageTokens(msg: Message): number {
  let total = estimateTextTokens(msg.content);
  for (const tc of msg.tool_calls) {
    total += estimateTextTokens(tc.name) + estimateTextTokens(JSON.stringify(tc.arguments));
  }
  for (const tb of msg.thinking_blocks) {
    total += estimateTextTokens(JSON.stringify(tb));
  }
  return Math.max(4, total + 4);
}

export async function spillLargeToolOutput(options: {
  toolName: string;
  content: string;
  spillStore: BlobSpillStore;
  thresholdBytes?: number;
  previewChars?: number;
}): Promise<[string, boolean, string | null]> {
  const thresholdBytes = options.thresholdBytes ?? 30720;
  const previewChars = options.previewChars ?? 1200;
  const encodedLen = Buffer.byteLength(options.content, "utf8");
  if (encodedLen <= thresholdBytes) {
    return [options.content, false, null];
  }

  const key = `${options.toolName}_${crypto.randomBytes(6).toString("hex")}.txt`;
  const uri = await options.spillStore.putSpill(key, options.content);
  const preview = options.content.slice(0, previewChars);
  const stub = JSON.stringify({
    spilled: true,
    spill_uri: uri,
    original_bytes: encodedLen,
    preview,
    note: "Output exceeded 30KB and was offloaded to TTL blob storage.",
  });
  return [stub, true, uri];
}

function tryCompactToolJson(raw: string, toolName: string): string | null {
  let stripped = raw.trim();
  if (stripped.startsWith("<untrusted_")) {
    const lines = stripped.split(/\r?\n/);
    if (lines.length >= 3) {
      stripped = lines.slice(1, -1).join("\n").trim();
    }
  }
  if (!stripped.startsWith("{")) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(stripped);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (obj["micro_compacted"]) return null;

  const items = Array.isArray(obj["items"])
    ? obj["items"]
    : Array.isArray(obj["matches"])
      ? obj["matches"]
      : [];
  if (items.length === 0) return null;

  const pointers: Array<Record<string, unknown>> = [];
  for (const it of items) {
    if (!it || typeof it !== "object" || Array.isArray(it)) continue;
    const rec = it as Record<string, unknown>;
    const ptr: Record<string, unknown> = {};
    for (const k of ["handle", "doc_id", "chunk_id", "score", "line_range", "page_no"]) {
      if (rec[k] !== undefined && rec[k] !== null) {
        ptr[k] = rec[k];
      }
    }
    if (Object.keys(ptr).length > 0) pointers.push(ptr);
  }
  if (pointers.length === 0) return null;
  return JSON.stringify({
    micro_compacted: true,
    tool: toolName,
    count: pointers.length,
    pointers,
    note: "Older tool payload micro-compacted to chunk pointers; use kb_fetch(handle) if needed.",
  });
}

export function microCompactToolHistory(
  messages: readonly Message[],
  options: {
    contextLimitTokens: number;
    observedContextTokens?: number | null;
    softWatermark?: number;
    keepRecentToolMessages?: number;
    minCompactChars?: number;
  },
): Message[] {
  const softWatermark = options.softWatermark ?? 0.65;
  const keepRecent = options.keepRecentToolMessages ?? 2;
  const minCompactChars = options.minCompactChars ?? 600;
  const estimatedTotal = messages.reduce((acc, m) => acc + estimateMessageTokens(m), 0);
  const currentTokens = Math.max(options.observedContextTokens ?? 0, estimatedTotal);
  if (currentTokens < Math.trunc(options.contextLimitTokens * softWatermark)) {
    return [...messages];
  }

  const toolIndices: number[] = [];
  for (let i = 0; i < messages.length; i += 1) {
    if (messages[i]!.role === "tool") toolIndices.push(i);
  }
  if (toolIndices.length <= keepRecent) {
    return [...messages];
  }
  const compactable = new Set(toolIndices.slice(0, -keepRecent));

  return messages.map((msg, idx) => {
    if (!compactable.has(idx) || msg.content.length < minCompactChars) {
      return msg;
    }
    const stub = tryCompactToolJson(msg.content, msg.tool_name ?? "tool");
    if (stub === null) return msg;
    return {
      ...msg,
      content: stub,
      metadata: { ...msg.metadata, micro_compacted: true },
    };
  });
}

function groupAtomicUnits(messages: readonly Message[]): Message[][] {
  const units: Message[][] = [];
  let i = 0;
  while (i < messages.length) {
    const msg = messages[i]!;
    if (msg.role === "assistant" && msg.tool_calls.length > 0) {
      const group: Message[] = [msg];
      const expectedIds = new Set(msg.tool_calls.map((tc) => tc.call_id));
      let j = i + 1;
      while (j < messages.length && messages[j]!.role === "tool") {
        const toolMsg = messages[j]!;
        group.push(toolMsg);
        if (toolMsg.tool_call_id) {
          expectedIds.delete(toolMsg.tool_call_id);
        }
        j += 1;
      }
      units.push(group);
      i = j;
    } else {
      units.push([msg]);
      i += 1;
    }
  }
  return units;
}

export function sawtoothSnipCompact(
  messages: readonly Message[],
  options: {
    contextLimitTokens: number;
    observedContextTokens?: number | null;
    highWatermark?: number;
    lowWatermark?: number;
  },
): Message[] {
  const highWatermark = options.highWatermark ?? 0.8;
  const lowWatermark = options.lowWatermark ?? 0.5;
  const estimatedTotal = messages.reduce((acc, m) => acc + estimateMessageTokens(m), 0);
  const currentTokens = Math.max(options.observedContextTokens ?? 0, estimatedTotal);
  if (currentTokens < Math.trunc(options.contextLimitTokens * highWatermark)) {
    return [...messages];
  }

  const targetTokens = Math.trunc(options.contextLimitTokens * lowWatermark);
  const units = groupAtomicUnits(messages);

  const pinnedPrefix: Message[][] = [];
  let idx = 0;
  while (idx < units.length && units[idx]!.every((m) => m.pinned || m.role === "system")) {
    pinnedPrefix.push(units[idx]!);
    idx += 1;
  }

  const remaining = units.slice(idx);
  if (remaining.length <= 2) {
    return [...messages];
  }

  const droppable = remaining.slice(0, -2);
  const protectedTail = remaining.slice(-2);

  let runningTokens = currentTokens;
  const keptMiddle = [...droppable];
  while (keptMiddle.length > 0 && runningTokens > targetTokens) {
    const dropped = keptMiddle.shift()!;
    runningTokens -= dropped.reduce((acc, m) => acc + estimateMessageTokens(m), 0);
  }

  const compacted: Message[] = [];
  for (const grp of [...pinnedPrefix, ...keptMiddle, ...protectedTail]) {
    compacted.push(...grp);
  }
  return compacted;
}

export function truncateToLastCompaction(messages: readonly Message[]): Message[] {
  const pinned = messages.filter((m) => m.pinned || m.role === "system");
  let lastCpIdx = -1;
  for (let i = 0; i < messages.length; i += 1) {
    if (messages[i]!.compaction_checkpoint) {
      lastCpIdx = i;
    }
  }
  if (lastCpIdx === -1) {
    return [...messages];
  }
  const tail = messages.slice(lastCpIdx).filter((m) => !(m.pinned || m.role === "system"));
  return [...pinned, ...tail];
}
