/**
 * Wave A-02: Fence-Aware, CJK Token-Aware Recursive Markdown Chunking & Embedding Fail-Fast Probe.
 */

import { estimateCjkAwareTokens } from "@meowai/core";

import { EmbeddingDimensionMismatchError } from "../domain/errors.js";
import { createChunk, type Chunk, type Document } from "../domain/models.js";
import type { EmbeddingProvider } from "../domain/protocols.js";
import { splitLines } from "../storage/memory-store.js";

const SENTENCE_SPLIT_RE = /(?<=[。！？!?；;])|(?<=[.!?])\s+/;
const TABLE_SEP_RE = /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/;

export async function validateEmbeddingProvider(provider: EmbeddingProvider): Promise<void> {
  const vecs = await provider.embed(["ping"], { role: "query" });
  if (vecs.length !== 1 || !vecs[0] || vecs[0].length !== provider.dimension) {
    const actual = vecs[0]?.length ?? 0;
    throw new EmbeddingDimensionMismatchError(
      `Embedding provider '${provider.model_id}' returned dimension ${actual}, expected ${provider.dimension}.`,
    );
  }
  if (!vecs[0].every((v) => Number.isFinite(v))) {
    throw new EmbeddingDimensionMismatchError(
      `Embedding provider '${provider.model_id}' produced non-finite values on ping.`,
    );
  }
}

function measureUnits(text: string, useTokens: boolean): number {
  return useTokens ? estimateCjkAwareTokens(text) : text.length;
}

function sliceHardWindow(
  text: string,
  budget: number,
  overlap: number,
  useTokens: boolean,
): string[] {
  if (measureUnits(text, useTokens) <= budget) return [text];
  const codePoints = Array.from(text);
  const out: string[] = [];
  const n = codePoints.length;
  let pos = 0;
  const safeBudget = Math.max(1, budget);
  const safeOverlap = Math.max(0, Math.min(overlap, Math.floor(safeBudget / 2)));

  while (pos < n) {
    let lo = 1;
    let hi = n - pos;
    let best = 1;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (measureUnits(codePoints.slice(pos, pos + mid).join(""), useTokens) <= safeBudget) {
        best = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    const pieceCodePoints = codePoints.slice(pos, pos + best);
    const piece = pieceCodePoints.join("");
    out.push(piece);
    if (pos + best >= n) break;
    let step = best;
    if (safeOverlap > 0) {
      let ovLen = 0;
      for (let k = 1; k < best; k += 1) {
        if (measureUnits(pieceCodePoints.slice(-k).join(""), useTokens) <= safeOverlap) {
          ovLen = k;
        } else {
          break;
        }
      }
      step = Math.max(1, best - ovLen);
    }
    pos += step;
  }
  return out;
}

type BlockTuple = readonly [string, number, number, string];

function splitOversizedCodeFence(
  sectionPath: string,
  startLine: number,
  text: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] {
  const lines = splitLines(text);
  if (lines.length < 3) {
    return [[sectionPath, startLine, startLine + Math.max(0, lines.length - 1), text]];
  }
  const openFence = lines[0]!;
  const hasClosing = lines[lines.length - 1]!.trim().startsWith("```");
  const closeFence = hasClosing ? lines[lines.length - 1]! : "```";
  const bodyLines = hasClosing ? lines.slice(1, -1) : lines.slice(1);
  const wrapperCost = measureUnits(`${openFence}\n\n${closeFence}`, useTokens);
  const innerBudget = Math.max(16, budget - wrapperCost);

  const out: BlockTuple[] = [];
  let buf: string[] = [];
  let chunkStart = startLine;
  for (let i = 0; i < bodyLines.length; i += 1) {
    const idx = i + 1;
    const line = bodyLines[i]!;
    const cand = [...buf, line];
    if (buf.length > 0 && measureUnits(cand.join("\n"), useTokens) > innerBudget) {
      out.push([
        sectionPath,
        chunkStart,
        startLine + idx - 1,
        [openFence, ...buf, closeFence].join("\n"),
      ]);
      buf = [];
      chunkStart = startLine + idx;
    }
    if (measureUnits(line, useTokens) > innerBudget) {
      if (buf.length > 0) {
        out.push([
          sectionPath,
          chunkStart,
          startLine + idx - 1,
          [openFence, ...buf, closeFence].join("\n"),
        ]);
        buf = [];
      }
      for (const seg of sliceHardWindow(line, innerBudget, 0, useTokens)) {
        out.push([
          sectionPath,
          startLine + idx,
          startLine + idx,
          [openFence, seg, closeFence].join("\n"),
        ]);
      }
      chunkStart = startLine + idx + 1;
    } else {
      buf.push(line);
    }
  }
  if (buf.length > 0) {
    out.push([
      sectionPath,
      chunkStart,
      startLine + lines.length - 1,
      [openFence, ...buf, closeFence].join("\n"),
    ]);
  }
  return out;
}

function splitOversizedTable(
  sectionPath: string,
  startLine: number,
  text: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] {
  const lines = splitLines(text);
  if (lines.length < 3 || !TABLE_SEP_RE.test(lines[1]!)) return [];
  const header = lines[0]!;
  const sep = lines[1]!;
  const bodyRows = lines.slice(2);
  const headerCost = measureUnits(`${header}\n${sep}\n`, useTokens);
  const rowBudget = Math.max(16, budget - headerCost);

  const out: BlockTuple[] = [];
  let buf: string[] = [];
  let chunkStart = startLine;
  for (let i = 0; i < bodyRows.length; i += 1) {
    const idx = i + 2;
    const row = bodyRows[i]!;
    if (buf.length > 0 && measureUnits([...buf, row].join("\n"), useTokens) > rowBudget) {
      out.push([sectionPath, chunkStart, startLine + idx - 1, [header, sep, ...buf].join("\n")]);
      buf = [];
      chunkStart = startLine + idx;
    }
    buf.push(row);
  }
  if (buf.length > 0) {
    out.push([
      sectionPath,
      chunkStart,
      startLine + lines.length - 1,
      [header, sep, ...buf].join("\n"),
    ]);
  }
  return out;
}

function splitOversizedProse(
  sectionPath: string,
  startLine: number,
  endLine: number,
  text: string,
  budget: number,
  overlap: number,
  useTokens: boolean,
): BlockTuple[] {
  const lines = splitLines(text);
  if (lines.length > 1) {
    const lineChunks: BlockTuple[] = [];
    let buf: string[] = [];
    let bufStart = startLine;
    for (let offset = 0; offset < lines.length; offset += 1) {
      const ln = lines[offset]!;
      const lnNo = startLine + offset;
      if (measureUnits(ln, useTokens) > budget) {
        if (buf.length > 0) {
          lineChunks.push([sectionPath, bufStart, lnNo - 1, buf.join("\n")]);
          buf = [];
        }
        lineChunks.push(
          ...splitOversizedProse(sectionPath, lnNo, lnNo, ln, budget, overlap, useTokens),
        );
        bufStart = lnNo + 1;
        continue;
      }
      if (buf.length > 0 && measureUnits([...buf, ln].join("\n"), useTokens) > budget) {
        lineChunks.push([sectionPath, bufStart, lnNo - 1, buf.join("\n")]);
        buf = [ln];
        bufStart = lnNo;
      } else {
        if (buf.length === 0) bufStart = lnNo;
        buf.push(ln);
      }
    }
    if (buf.length > 0) {
      lineChunks.push([sectionPath, bufStart, endLine, buf.join("\n")]);
    }
    return lineChunks;
  }

  const rawSents = text.split(SENTENCE_SPLIT_RE).filter(Boolean);
  const units: string[] = [];
  for (const s of rawSents) {
    if (measureUnits(s, useTokens) <= budget) {
      units.push(s);
    } else {
      units.push(...sliceHardWindow(s, budget, overlap, useTokens));
    }
  }
  if (units.length === 1) {
    return [[sectionPath, startLine, endLine, units[0]!]];
  }
  const packed: BlockTuple[] = [];
  let cur = "";
  for (const u of units) {
    if (!cur) cur = u;
    else if (measureUnits(cur + u, useTokens) <= budget) cur += u;
    else {
      packed.push([sectionPath, startLine, endLine, cur]);
      cur = u;
    }
  }
  if (cur) packed.push([sectionPath, startLine, endLine, cur]);
  return packed;
}

function normalizeBlockToBudget(
  sectionPath: string,
  startLine: number,
  endLine: number,
  text: string,
  budget: number,
  overlap: number,
  useTokens: boolean,
): BlockTuple[] {
  if (measureUnits(text, useTokens) <= budget) {
    return [[sectionPath, startLine, endLine, text]];
  }
  if (text.trimStart().startsWith("```")) {
    return splitOversizedCodeFence(sectionPath, startLine, text, budget, useTokens);
  }
  const tableParts = splitOversizedTable(sectionPath, startLine, text, budget, useTokens);
  if (tableParts.length > 0) return tableParts;
  return splitOversizedProse(sectionPath, startLine, endLine, text, budget, overlap, useTokens);
}

export function chunkMarkdownDocument(
  doc: Document,
  options: {
    maxChars?: number;
    maxTokens?: number | null;
    overlapTokens?: number;
  } = {},
): Chunk[] {
  const lines = splitLines(doc.content);
  if (lines.length === 0) return [];

  const useTokens = options.maxTokens != null;
  const budget = Math.max(32, options.maxTokens ?? options.maxChars ?? 420);
  const overlap = Math.max(0, options.overlapTokens ?? 0);

  const rawBlocks: BlockTuple[] = [];
  const headingStack: Array<[number, string]> = [];
  let curLines: string[] = [];
  let curStart = 1;
  let inFence = false;

  const currentSectionPath = (): string => {
    if (headingStack.length === 0) return doc.title;
    return [doc.title, ...headingStack.map(([, h]) => h)].join(" › ");
  };

  const flushBlock = (endLine: number): void => {
    if (curLines.length === 0) return;
    const text = curLines.join("\n").trim();
    if (text) {
      rawBlocks.push([currentSectionPath(), curStart, endLine, text]);
    }
    curLines = [];
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i]!;
    const stripped = line.trim();
    if (stripped.startsWith("```")) {
      if (curLines.length === 0) curStart = lineNo;
      curLines.push(line);
      inFence = !inFence;
      if (!inFence) flushBlock(lineNo);
      continue;
    }
    if (inFence) {
      curLines.push(line);
      continue;
    }
    const headingMatch = /^(#{1,6})\s+(.+?)\s*$/.exec(line);
    if (headingMatch) {
      flushBlock(lineNo - 1);
      const level = headingMatch[1]!.length;
      const headingText = headingMatch[2]!;
      while (headingStack.length > 0 && headingStack[headingStack.length - 1]![0] >= level) {
        headingStack.pop();
      }
      headingStack.push([level, headingText]);
      curStart = lineNo;
      curLines = [line];
      continue;
    }
    if (!stripped) {
      flushBlock(lineNo - 1);
      continue;
    }
    if (curLines.length === 0) curStart = lineNo;
    curLines.push(line);
  }
  flushBlock(lines.length);

  const blocks: BlockTuple[] = [];
  for (const [sp, sl, el, txt] of rawBlocks) {
    blocks.push(...normalizeBlockToBudget(sp, sl, el, txt, budget, overlap, useTokens));
  }

  const chunks: Chunk[] = [];
  let bufTexts: string[] = [];
  let bufSection = "";
  let bufStart = 1;
  let bufEnd = 1;

  const emitChunk = (): void => {
    if (bufTexts.length === 0) return;
    const idx = chunks.length + 1;
    const body = bufTexts.join("\n\n");
    const contextualIndexText = `[上下文路径: ${bufSection}]\n${body}`;
    chunks.push(
      createChunk({
        chunk_id: `${doc.doc_id}::c${String(idx).padStart(3, "0")}`,
        doc_id: doc.doc_id,
        tenant_id: doc.tenant_id,
        title: doc.title,
        section_path: bufSection,
        content: body,
        index_text: contextualIndexText,
        start_line: bufStart,
        end_line: bufEnd,
        acl_roles: doc.acl_roles,
        updated_at: doc.updated_at,
        taint_level: doc.taint_level,
        metadata: { ...doc.metadata, category: doc.category },
      }),
    );
    bufTexts = [];
  };

  for (const [sectionPath, startLine, endLine, text] of blocks) {
    const candidate = bufTexts.length > 0 ? [...bufTexts, text].join("\n\n") : text;
    if (
      bufTexts.length > 0 &&
      (sectionPath !== bufSection || measureUnits(candidate, useTokens) > budget)
    ) {
      emitChunk();
    }
    if (bufTexts.length === 0) {
      bufSection = sectionPath;
      bufStart = startLine;
    }
    bufTexts.push(text);
    bufEnd = endLine;
  }
  emitChunk();
  return chunks;
}
