/**
 * Wave A-02 + Phase A3: Fence-Aware, CJK Token-Aware Recursive Markdown Chunking & Embedding Fail-Fast Probe.
 *
 * - Extracts `<!-- page:N -->` comments into `Chunk.page_no` without polluting `Chunk.content`.
 * - Keeps fenced code blocks, HTML/Markdown tables, and contiguous numbered steps intact when within budget.
 * - Recursively splits oversized blocks (prose/code/tables), repeating table unit lines and headers.
 * - Separates verbatim `content` from contextual breadcrumb `index_text`.
 */

import { estimateCjkAwareTokens } from "@meowai/core";

import { createChunk, type Chunk, type Document } from "../domain/models.js";
import { splitLines } from "../storage/memory-store.js";
import { validateEmbeddingProvider } from "./embedding-guard.js";

export { validateEmbeddingProvider };

const SENTENCE_SPLIT_RE = /(?<=[。！？!?；;])|(?<=[.!?])\s+/;
const COMMA_SPLIT_RE = /(?<=[，、])|(?<=,)\s+/;
const TABLE_SEP_RE = /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/;
const PAGE_MARKER_RE = /^\s*<!--\s*page:(\d+)\s*-->\s*$/i;
const TABLE_UNIT_RE =
  /^\s*[（(]?\s*(?:单位|计量单位|金额单位|Unit|Units)\s*[:：]\s*\S+.*$/i;
const STEP_LINE_RE =
  /^\s*(?:(\d+)[.、)）]\s+\S|(?:步骤|Step)\s*(\d+)\s*[:：.、\s]\s*\S)/i;
const HTML_TABLE_OPEN_RE = /<table\b[^>]*>/i;
const HTML_TABLE_CLOSE_RE = /<\/table>/i;
const HTML_THEAD_RE = /<thead\b[^>]*>[\s\S]*?<\/thead>/i;
const HTML_TR_RE = /<tr\b[^>]*>[\s\S]*?<\/tr>/gi;
const LATEX_BEGIN_RE = /^\s*\\begin\{(equation|align|gather|multline|eqnarray)\*?\}/;
const LATEX_END_RE = /\\end\{(equation|align|gather|multline|eqnarray)\*?\}\s*$/;
const STRUCTURED_CODE_DECL_RE =
  /^(?:(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|enum)\b|(?:async\s+)?def\s+\w+|class\s+\w+|@\w+)/;

function extractStepNumber(line: string): number | null {
  const m = STEP_LINE_RE.exec(line);
  if (!m) return null;
  const raw = m[1] ?? m[2];
  return raw !== undefined ? Number.parseInt(raw, 10) : null;
}

function lastStepNumber(lines: readonly string[]): number | null {
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const s = extractStepNumber(lines[i]!);
    if (s !== null) return s;
  }
  return null;
}

function isMarkdownTableStart(lines: readonly string[], idx: number): boolean {
  return idx + 1 < lines.length && lines[idx]!.includes("|") && TABLE_SEP_RE.test(lines[idx + 1]!);
}

function isTableBlockText(text: string): boolean {
  const lines = splitLines(text);
  if (lines.length >= 2 && TABLE_SEP_RE.test(lines[1]!)) return true;
  return HTML_TABLE_OPEN_RE.test(text) && HTML_TABLE_CLOSE_RE.test(text);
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
type PagedBlockTuple = readonly [string, number, number, string, number | null];

function splitCodeByTopLevelDecls(
  sectionPath: string,
  startLine: number,
  openFence: string,
  bodyLines: readonly string[],
  closeFence: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] | null {
  const declIndices: number[] = [];
  for (let i = 0; i < bodyLines.length; i += 1) {
    const ln = bodyLines[i]!;
    if (ln.length > 0 && !/^\s/.test(ln) && STRUCTURED_CODE_DECL_RE.test(ln)) {
      // Avoid splitting immediately after a decorator line belonging to the same def/class
      const prev = i > 0 ? bodyLines[i - 1]! : "";
      if (prev.startsWith("@")) continue;
      declIndices.push(i);
    }
  }
  if (declIndices.length < 2) return null;

  const segments: Array<[number, number]> = [];
  if (declIndices[0]! > 0 && bodyLines.slice(0, declIndices[0]!).some((l) => l.trim())) {
    segments.push([0, declIndices[0]!]);
  }
  for (let idx = 0; idx < declIndices.length; idx += 1) {
    const s = declIndices[idx]!;
    const e = idx + 1 < declIndices.length ? declIndices[idx + 1]! : bodyLines.length;
    segments.push([s, e]);
  }

  const wrapperCost = measureUnits(`${openFence}\n\n${closeFence}`, useTokens);
  const innerBudget = Math.max(16, budget - wrapperCost);
  const out: BlockTuple[] = [];
  let bufSegs: Array<[number, number]> = [];

  const flushSegs = (): void => {
    if (bufSegs.length === 0) return;
    const s = bufSegs[0]![0];
    const e = bufSegs[bufSegs.length - 1]![1];
    const snippet = bodyLines.slice(s, e).join("\n").replace(/\n+$/, "");
    if (snippet) {
      out.push([
        sectionPath,
        startLine + s + 1,
        startLine + e,
        `${openFence}\n${snippet}\n${closeFence}`,
      ]);
    }
    bufSegs = [];
  };

  for (const [s, e] of segments) {
    const segLines = bodyLines.slice(s, e);
    const segText = segLines.join("\n").replace(/\n+$/, "");
    if (!segText) continue;
    if (measureUnits(segText, useTokens) > innerBudget) {
      flushSegs();
      out.push(
        ...splitOversizedCodeFenceLines(
          sectionPath,
          startLine + s,
          openFence,
          segLines,
          closeFence,
          budget,
          useTokens,
        ),
      );
      continue;
    }
    if (bufSegs.length > 0) {
      const candText = bodyLines.slice(bufSegs[0]![0], e).join("\n").replace(/\n+$/, "");
      if (measureUnits(candText, useTokens) > innerBudget) {
        flushSegs();
      }
    }
    bufSegs.push([s, e]);
  }
  flushSegs();
  return out.length > 0 ? out : null;
}

function splitOversizedCodeFenceLines(
  sectionPath: string,
  startLine: number,
  openFence: string,
  bodyLines: readonly string[],
  closeFence: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] {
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
      startLine + bodyLines.length,
      [openFence, ...buf, closeFence].join("\n"),
    ]);
  }
  return out;
}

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

  const declChunks = splitCodeByTopLevelDecls(
    sectionPath,
    startLine,
    openFence,
    bodyLines,
    closeFence,
    budget,
    useTokens,
  );
  if (declChunks) return declChunks;

  return splitOversizedCodeFenceLines(
    sectionPath,
    startLine,
    openFence,
    bodyLines,
    closeFence,
    budget,
    useTokens,
  );
}

function splitOversizedLatexBlock(
  sectionPath: string,
  startLine: number,
  endLine: number,
  text: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] {
  const lines = splitLines(text);
  if (lines.length <= 1) {
    return sliceHardWindow(text, budget, 0, useTokens).map((seg) => [
      sectionPath,
      startLine,
      endLine,
      seg,
    ]);
  }
  const out: BlockTuple[] = [];
  let buf: string[] = [];
  let bufStart = startLine;
  for (let offset = 0; offset < lines.length; offset += 1) {
    const lnNo = startLine + offset;
    const ln = lines[offset]!;
    const cand = [...buf, ln].join("\n");
    if (buf.length > 0 && measureUnits(cand, useTokens) > budget) {
      out.push([sectionPath, bufStart, lnNo - 1, buf.join("\n")]);
      buf = [ln];
      bufStart = lnNo;
    } else {
      if (buf.length === 0) bufStart = lnNo;
      buf.push(ln);
    }
  }
  if (buf.length > 0) {
    out.push([sectionPath, bufStart, endLine, buf.join("\n")]);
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
  let unitLine: string | null = null;
  let headerIdx = 0;
  if (lines.length >= 4 && TABLE_UNIT_RE.test(lines[0]!) && TABLE_SEP_RE.test(lines[2]!)) {
    unitLine = lines[0]!;
    headerIdx = 1;
  } else if (lines.length < 3 || !TABLE_SEP_RE.test(lines[1]!)) {
    return [];
  }

  const header = lines[headerIdx]!;
  const sep = lines[headerIdx + 1]!;
  const bodyRows = lines.slice(headerIdx + 2);
  const prefixLines = unitLine !== null ? [unitLine, header, sep] : [header, sep];
  const headerCost = measureUnits(`${prefixLines.join("\n")}\n`, useTokens);
  const rowBudget = Math.max(16, budget - headerCost);

  const out: BlockTuple[] = [];
  let buf: string[] = [];
  let chunkStart = startLine;
  const bodyOffset = headerIdx + 2;
  for (let i = 0; i < bodyRows.length; i += 1) {
    const idx = i + bodyOffset;
    const row = bodyRows[i]!;
    if (buf.length > 0 && measureUnits([...buf, row].join("\n"), useTokens) > rowBudget) {
      out.push([
        sectionPath,
        chunkStart,
        startLine + idx - 1,
        [...prefixLines, ...buf].join("\n"),
      ]);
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
      [...prefixLines, ...buf].join("\n"),
    ]);
  }
  return out;
}

function splitOversizedHtmlTable(
  sectionPath: string,
  startLine: number,
  endLine: number,
  text: string,
  budget: number,
  useTokens: boolean,
): BlockTuple[] {
  const openMatch = HTML_TABLE_OPEN_RE.exec(text);
  if (!openMatch || !HTML_TABLE_CLOSE_RE.test(text)) return [];
  const leading = text.slice(0, openMatch.index).trim();
  const tableOpen = openMatch[0];
  const theadMatch = HTML_THEAD_RE.exec(text);
  const theadHtml = theadMatch ? theadMatch[0] : "";
  const bodyStart = theadMatch ? theadMatch.index + theadMatch[0].length : openMatch.index + openMatch[0].length;
  const rest = text.slice(bodyStart);
  const closeMatch = HTML_TABLE_CLOSE_RE.exec(rest);
  if (!closeMatch) return [];

  const bodySlice = rest.slice(0, closeMatch.index);
  const rows: string[] = [];
  const trRe = new RegExp(HTML_TR_RE.source, "gi");
  let m: RegExpExecArray | null;
  while ((m = trRe.exec(bodySlice)) !== null) {
    rows.push(m[0].trim());
  }
  if (rows.length === 0) return [[sectionPath, startLine, endLine, text]];

  let headerPrefixRows = theadHtml;
  let dataRows = rows;
  if (!headerPrefixRows && rows[0]!.toLowerCase().includes("<th") && rows.length > 1) {
    headerPrefixRows = rows[0]!;
    dataRows = rows.slice(1);
  }

  const wrapperPrefix = [leading, tableOpen, headerPrefixRows].filter(Boolean).join("\n");
  const wrapperSuffix = "</table>";
  const wrapperCost = measureUnits(`${wrapperPrefix}\n\n${wrapperSuffix}`, useTokens);
  const rowBudget = Math.max(32, budget - wrapperCost);

  const out: BlockTuple[] = [];
  let buf: string[] = [];
  for (const row of dataRows) {
    if (buf.length > 0 && measureUnits([...buf, row].join("\n"), useTokens) > rowBudget) {
      out.push([sectionPath, startLine, endLine, `${wrapperPrefix}\n${buf.join("\n")}\n${wrapperSuffix}`]);
      buf = [];
    }
    buf.push(row);
  }
  if (buf.length > 0) {
    out.push([sectionPath, startLine, endLine, `${wrapperPrefix}\n${buf.join("\n")}\n${wrapperSuffix}`]);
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
      const clauses = s.split(COMMA_SPLIT_RE).filter(Boolean);
      for (const clause of clauses) {
        if (measureUnits(clause, useTokens) <= budget) {
          units.push(clause);
        } else {
          units.push(...sliceHardWindow(clause, budget, overlap, useTokens));
        }
      }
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

function isLatexBlockText(text: string): boolean {
  const stripped = text.trim();
  if (stripped.startsWith("$$") && stripped.endsWith("$$") && stripped.length >= 4) {
    return true;
  }
  return LATEX_BEGIN_RE.test(stripped) && LATEX_END_RE.test(stripped);
}

function isNoOverlapBlock(text: string): boolean {
  const stripped = text.trimStart();
  if (stripped.startsWith("```")) return true;
  if (isTableBlockText(stripped)) return true;
  return isLatexBlockText(stripped);
}

function extractOverlapTail(text: string, overlap: number, useTokens: boolean): string {
  if (overlap <= 0 || !text || isNoOverlapBlock(text)) return "";
  const sents = text
    .split(SENTENCE_SPLIT_RE)
    .map((s) => s.trim())
    .filter(Boolean);
  if (sents.length === 0) return "";
  const picked: string[] = [];
  for (let i = sents.length - 1; i >= 0; i -= 1) {
    const s = sents[i]!;
    const cand = picked.length > 0 ? [s, ...picked].join(" ") : s;
    if (measureUnits(cand, useTokens) <= overlap) {
      picked.unshift(s);
    } else {
      break;
    }
  }
  if (picked.length > 0) return picked.join(" ");
  const tailCps = Array.from(sents[sents.length - 1]!);
  let lo = 1;
  let hi = tailCps.length;
  let best = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (measureUnits(tailCps.slice(-mid).join(""), useTokens) <= overlap) {
      best = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best > 0 ? tailCps.slice(-best).join("").trim() : "";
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
  const trimmed = text.trimStart();
  if (trimmed.startsWith("```")) {
    return splitOversizedCodeFence(sectionPath, startLine, text, budget, useTokens);
  }
  if (isLatexBlockText(trimmed)) {
    return splitOversizedLatexBlock(sectionPath, startLine, endLine, text, budget, useTokens);
  }
  if (HTML_TABLE_OPEN_RE.test(trimmed) && HTML_TABLE_CLOSE_RE.test(trimmed)) {
    const htmlParts = splitOversizedHtmlTable(sectionPath, startLine, endLine, text, budget, useTokens);
    if (htmlParts.length > 0) return htmlParts;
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
    splitOnPageBoundary?: boolean;
  } = {},
): Chunk[] {
  const lines = splitLines(doc.content);
  if (lines.length === 0) return [];

  const useTokens = options.maxTokens != null;
  const budget = Math.max(32, options.maxTokens ?? options.maxChars ?? 420);
  const overlap = Math.max(0, Math.min(options.overlapTokens ?? 0, Math.floor(budget / 2)));
  const splitOnPageBoundary = options.splitOnPageBoundary ?? true;

  const rawBlocks: PagedBlockTuple[] = [];
  const headingStack: Array<[number, string]> = [];
  let curLines: string[] = [];
  let curStart = 1;
  let currentPage: number | null = null;
  let inFence = false;
  let inHtmlTable = false;
  let inLatexDollar = false;
  let inLatexEnv = false;

  const currentSectionPath = (): string => {
    if (headingStack.length === 0) return doc.title;
    return [doc.title, ...headingStack.map(([, h]) => h)].join(" › ");
  };

  const flushBlock = (endLine: number): void => {
    if (curLines.length === 0) return;
    const text = curLines.join("\n").trim();
    if (text) {
      rawBlocks.push([currentSectionPath(), curStart, endLine, text, currentPage]);
    }
    curLines = [];
  };

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const line = lines[i]!;
    const stripped = line.trim();

    if (stripped.startsWith("```") && !inHtmlTable && !inLatexDollar && !inLatexEnv) {
      if (!inFence && curLines.length > 0) flushBlock(lineNo - 1);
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
    if (inLatexDollar) {
      curLines.push(line);
      if (stripped.endsWith("$$")) {
        inLatexDollar = false;
        flushBlock(lineNo);
      }
      continue;
    }
    if (inLatexEnv) {
      curLines.push(line);
      if (LATEX_END_RE.test(stripped)) {
        inLatexEnv = false;
        flushBlock(lineNo);
      }
      continue;
    }
    if (inHtmlTable) {
      curLines.push(line);
      if (HTML_TABLE_CLOSE_RE.test(line)) {
        inHtmlTable = false;
        flushBlock(lineNo);
      }
      continue;
    }

    const pageMatch = PAGE_MARKER_RE.exec(stripped);
    if (pageMatch) {
      flushBlock(lineNo - 1);
      currentPage = Number.parseInt(pageMatch[1]!, 10);
      continue;
    }

    if (stripped.startsWith("$$")) {
      flushBlock(lineNo - 1);
      curStart = lineNo;
      curLines = [line];
      if (stripped.length > 2 && stripped.endsWith("$$")) {
        flushBlock(lineNo);
      } else {
        inLatexDollar = true;
      }
      continue;
    }

    if (LATEX_BEGIN_RE.test(stripped)) {
      flushBlock(lineNo - 1);
      curStart = lineNo;
      curLines = [line];
      if (LATEX_END_RE.test(stripped)) {
        flushBlock(lineNo);
      } else {
        inLatexEnv = true;
      }
      continue;
    }

    if (HTML_TABLE_OPEN_RE.test(stripped)) {
      flushBlock(lineNo - 1);
      curStart = lineNo;
      curLines = [line];
      if (HTML_TABLE_CLOSE_RE.test(stripped)) {
        flushBlock(lineNo);
      } else {
        inHtmlTable = true;
      }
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

    if (
      curLines.length > 0 &&
      isMarkdownTableStart(lines, i) &&
      !(curLines.length === 1 && TABLE_UNIT_RE.test(curLines[0]!))
    ) {
      flushBlock(lineNo - 1);
    }

    if (!stripped) {
      const lastStep = curLines.length > 0 ? lastStepNumber(curLines) : null;
      if (lastStep !== null) {
        let look = i + 1;
        while (look < lines.length && !lines[look]!.trim()) look += 1;
        if (look < lines.length) {
          const nxt = lines[look]!;
          const nxtStep = extractStepNumber(nxt);
          if (nxtStep !== null && nxtStep === lastStep + 1 && !PAGE_MARKER_RE.test(nxt.trim())) {
            curLines.push(line);
            continue;
          }
        }
      }
      flushBlock(lineNo - 1);
      continue;
    }
    if (curLines.length === 0) curStart = lineNo;
    curLines.push(line);
  }
  flushBlock(lines.length);

  // Bind standalone preceding unit line (e.g. `单位：万元`) to an immediately following table in the same section/page
  const mergedRawBlocks: PagedBlockTuple[] = [];
  for (const blk of rawBlocks) {
    const [sectionPath, , endLine, text, pageNo] = blk;
    const prev = mergedRawBlocks[mergedRawBlocks.length - 1];
    if (
      prev &&
      isTableBlockText(text) &&
      prev[0] === sectionPath &&
      prev[4] === pageNo &&
      !prev[3].includes("\n") &&
      TABLE_UNIT_RE.test(prev[3])
    ) {
      mergedRawBlocks.pop();
      mergedRawBlocks.push([prev[0], prev[1], endLine, `${prev[3]}\n${text}`, prev[4]]);
    } else {
      mergedRawBlocks.push(blk);
    }
  }

  const blocks: PagedBlockTuple[] = [];
  for (const [sp, sl, el, txt, pno] of mergedRawBlocks) {
    for (const [bsp, bsl, bel, btxt] of normalizeBlockToBudget(
      sp,
      sl,
      el,
      txt,
      budget,
      overlap,
      useTokens,
    )) {
      blocks.push([bsp, bsl, bel, btxt, pno]);
    }
  }

  const chunks: Chunk[] = [];
  let bufTexts: string[] = [];
  let bufSection = "";
  let bufStart = 1;
  let bufEnd = 1;
  let bufPage: number | null = null;
  let bufPageEnd: number | null = null;

  const emitChunk = (): void => {
    if (bufTexts.length === 0) return;
    const idx = chunks.length + 1;
    const body = bufTexts.join("\n\n");
    const contextualIndexText = `[上下文路径: ${bufSection}]\n${body}`;
    const chMeta: Record<string, unknown> = { ...doc.metadata, category: doc.category };
    if (bufPage !== null && bufPageEnd !== null && bufPageEnd !== bufPage) {
      chMeta["page_end"] = bufPageEnd;
    }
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
        page_no: bufPage,
        acl_roles: doc.acl_roles,
        updated_at: doc.updated_at,
        taint_level: doc.taint_level,
        metadata: chMeta,
      }),
    );
    bufTexts = [];
  };

  for (const [sectionPath, startLine, endLine, text, pageNo] of blocks) {
    const candidate = bufTexts.length > 0 ? [...bufTexts, text].join("\n\n") : text;
    const pageChanged = splitOnPageBoundary && pageNo !== bufPage;
    if (
      bufTexts.length > 0 &&
      (sectionPath !== bufSection || pageChanged || measureUnits(candidate, useTokens) > budget)
    ) {
      const prevLastBlock = bufTexts[bufTexts.length - 1]!;
      const prevSection = bufSection;
      emitChunk();
      if (
        overlap > 0 &&
        sectionPath === prevSection &&
        !isNoOverlapBlock(prevLastBlock) &&
        !isNoOverlapBlock(text)
      ) {
        const tail = extractOverlapTail(prevLastBlock, overlap, useTokens);
        if (tail && measureUnits(`${tail}\n\n${text}`, useTokens) <= budget) {
          bufSection = sectionPath;
          bufStart = startLine;
          bufPage = pageNo;
          bufPageEnd = pageNo;
          bufTexts = [tail];
        }
      }
    }
    if (bufTexts.length === 0) {
      bufSection = sectionPath;
      bufStart = startLine;
      bufPage = pageNo;
      bufPageEnd = pageNo;
    } else if (pageNo !== null) {
      bufPageEnd = pageNo;
    }
    bufTexts.push(text);
    bufEnd = endLine;
  }
  emitChunk();
  return chunks;
}
