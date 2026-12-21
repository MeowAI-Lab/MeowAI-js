/**
 * 4-Step Deterministic-First Context Compaction (Ch 5 / Ch 17 / Ch 22).
 *
 * 1. Spill >30KB tool outputs to TTL BlobSpillStore (keep pointer + preview).
 * 2. Sawtooth `sawtoothSnipCompact` (high watermark -> low watermark) strictly preserving
 *    pinned L1 system prompts AND atomic `(assistant tool_calls, tool results)` pairs!
 * 3. Micro-compact old raw retrieval payloads down to concise chunk_id pointers.
 * 4. Structured read-only summary checkpoint (`truncateToLastCompaction`).
 */

import crypto from "node:crypto";

import type { Message } from "../domain/models.js";
import type { BlobSpillStore } from "../domain/protocols.js";

export function estimateMessageTokens(msg: Message): number {
  const tcSize = msg.tool_calls.reduce(
    (acc, tc) => acc + JSON.stringify(tc.arguments).length + tc.name.length,
    0,
  );
  const size = msg.content.length + tcSize;
  return Math.max(4, Math.trunc(size * 1.1));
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
