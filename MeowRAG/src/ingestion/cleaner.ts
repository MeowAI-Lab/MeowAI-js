/**
 * Phase B1: Standalone Document Cleaner & Structured Format Converters (Zero Extra Dependencies).
 *
 * - `cleanHtmlToMarkdown`: Structured HTML tokenizer preserving headings, lists, code fences,
 *   simple Markdown tables, AND merged-cell HTML `<table>` (rowspan/colspan), plus inferring
 *   implicit headings from bold/numbered short paragraphs (e.g. mammoth DOCX output).
 * - `cleanPaginatedPages`: Cross-page repeating header/footer detector, standalone page-number
 *   & watermark stripper, and optional ToC / copyright page filter.
 * - `parseLatexSource`: Source-first `.tex` converter preserving sections and math formulas.
 */

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  nbsp: " ",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  amp: "&",
};

export function decodeHtmlEntities(text: string): string {
  return text.replace(
    /&(?:#x([0-9a-fA-F]+)|#(\d+)|([a-zA-Z]+));/g,
    (full, hex?: string, dec?: string, named?: string) => {
      if (hex !== undefined) {
        const cp = Number.parseInt(hex, 16);
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
      }
      if (dec !== undefined) {
        const cp = Number.parseInt(dec, 10);
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
      }
      if (named !== undefined) {
        const key = named.toLowerCase();
        if (Object.hasOwn(NAMED_ENTITIES, key)) return NAMED_ENTITIES[key]!;
      }
      return full;
    },
  );
}

const PAGE_NUMBER_LINE_RE =
  /^\s*(?:[-—–~·•\s]*\d{1,5}[-—–~·•\s]*|第\s*\d{1,5}\s*页(?:\s*[/／共]\s*(?:共\s*)?\d{1,5}\s*页?)?|Page\s+\d{1,5}(?:\s*(?:of|\/)\s*\d{1,5})?|\d{1,5}\s*\/\s*\d{1,5})\s*$/i;

const WATERMARK_LINE_RE =
  /^\s*(?:机密|绝密|秘密|内部资料|内部文件|仅供内部使用|严禁外传|草稿|样本|水印|CONFIDENTIAL|INTERNAL\s+USE\s+ONLY|DO\s+NOT\s+DISTRIBUTE|DRAFT|WATERMARK)\s*$/i;

const TOC_ENTRY_RE = /^.+?(?:\.{3,}|…{2,}|·{3,})\s*\d{1,5}\s*$/;
const COPYRIGHT_RE =
  /(?:版权所有|All\s+Rights\s+Reserved|Copyright\s*[©(c)]|ISBN\s*[:：]?\s*[0-9X-]{10,})/i;

function normalizeHeaderFooterKey(line: string): string {
  return line.trim().replace(/\d+/g, "#").replace(/\s+/g, " ").toLowerCase();
}

function isTocPage(text: string): boolean {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return false;
  const tocHits = lines.filter((l) => TOC_ENTRY_RE.test(l)).length;
  if (tocHits >= 3) return true;
  const head = lines.slice(0, 3).join(" ").toLowerCase();
  return (head.includes("目录") || head.includes("table of contents")) && tocHits >= 2;
}

function isCopyrightPage(text: string): boolean {
  const stripped = text.trim();
  if (!stripped || stripped.length > 800) return false;
  return COPYRIGHT_RE.test(stripped) && stripped.split(/\r?\n/).length <= 20;
}

export interface PaginatedCleanStats {
  removed_headers_footers: number;
  removed_page_numbers: number;
  removed_watermarks: number;
  dropped_pages: number[];
}

export function cleanPaginatedPages(
  pages: ReadonlyArray<readonly [number, string]>,
  options: {
    stripHeadersFooters?: boolean;
    stripPageNumbers?: boolean;
    stripWatermarks?: boolean;
    dropTocAndCopyright?: boolean;
    minPagesForRepeatDetection?: number;
    repeatRatioThreshold?: number;
  } = {},
): [Array<[number, string]>, PaginatedCleanStats] {
  const stripHF = options.stripHeadersFooters ?? true;
  const stripPN = options.stripPageNumbers ?? true;
  const stripWM = options.stripWatermarks ?? true;
  const dropToc = options.dropTocAndCopyright ?? false;
  const minPages = options.minPagesForRepeatDetection ?? 3;
  const repeatRatio = options.repeatRatioThreshold ?? 0.6;

  if (pages.length === 0) {
    return [
      [],
      {
        removed_headers_footers: 0,
        removed_page_numbers: 0,
        removed_watermarks: 0,
        dropped_pages: [],
      },
    ];
  }

  const topCounts = new Map<string, number>();
  const bottomCounts = new Map<string, number>();
  const splitPages: Array<[number, string[]]> = [];

  for (const [pageNo, text] of pages) {
    const lines = text.split(/\r?\n/).map((ln) => ln.replace(/[ \t]+$/, ""));
    const nonEmpty = lines.map((l) => l.trim()).filter(Boolean);
    splitPages.push([pageNo, lines]);
    if (stripHF && pages.length >= minPages) {
      for (const cand of nonEmpty.slice(0, 2)) {
        if (cand.length <= 120) {
          const k = normalizeHeaderFooterKey(cand);
          topCounts.set(k, (topCounts.get(k) ?? 0) + 1);
        }
      }
      for (const cand of nonEmpty.slice(-2)) {
        if (cand.length <= 120) {
          const k = normalizeHeaderFooterKey(cand);
          bottomCounts.set(k, (bottomCounts.get(k) ?? 0) + 1);
        }
      }
    }
  }

  const minHits = Math.max(2, Math.ceil(pages.length * repeatRatio));
  const repeatingTops = new Set<string>(
    [...topCounts.entries()].filter(([, v]) => v >= minHits).map(([k]) => k),
  );
  const repeatingBottoms = new Set<string>(
    [...bottomCounts.entries()].filter(([, v]) => v >= minHits).map(([k]) => k),
  );

  const cleanedPages: Array<[number, string]> = [];
  let removedHf = 0;
  let removedPn = 0;
  let removedWm = 0;
  const droppedPages: number[] = [];

  for (const [pageNo, lines] of splitPages) {
    const rawJoined = lines.join("\n").trim();
    if (dropToc && (isTocPage(rawJoined) || isCopyrightPage(rawJoined))) {
      droppedPages.push(pageNo);
      continue;
    }

    const nonEmptyIndices: number[] = [];
    for (let i = 0; i < lines.length; i += 1) {
      if (lines[i]!.trim().length > 0) nonEmptyIndices.push(i);
    }
    const topEdge = new Set(nonEmptyIndices.slice(0, 2));
    const bottomEdge = new Set(nonEmptyIndices.slice(-2));

    const outLines: string[] = [];
    for (let idx = 0; idx < lines.length; idx += 1) {
      const ln = lines[idx]!;
      const s = ln.trim();
      if (!s) {
        outLines.push("");
        continue;
      }
      if (stripWM && WATERMARK_LINE_RE.test(s)) {
        removedWm += 1;
        continue;
      }
      if (stripPN && PAGE_NUMBER_LINE_RE.test(s)) {
        removedPn += 1;
        continue;
      }
      if (stripHF && s.length <= 120) {
        const normK = normalizeHeaderFooterKey(s);
        if (
          (topEdge.has(idx) && repeatingTops.has(normK)) ||
          (bottomEdge.has(idx) && repeatingBottoms.has(normK))
        ) {
          removedHf += 1;
          continue;
        }
      }
      outLines.push(ln);
    }

    const cleanedText = outLines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
    cleanedPages.push([pageNo, cleanedText]);
  }

  return [
    cleanedPages,
    {
      removed_headers_footers: removedHf,
      removed_page_numbers: removedPn,
      removed_watermarks: removedWm,
      dropped_pages: droppedPages,
    },
  ];
}

const IMPLICIT_CHAPTER_RE = /^第[一二三四五六七八九十百千0-9]+[章节篇部](?:\s|$)/;
const IMPLICIT_CN_SECTION_RE = /^[一二三四五六七八九十]+[、.．]\s*\S/;
const IMPLICIT_NUM_H2_RE = /^\d+\.\d+\s+\S/;
const IMPLICIT_NUM_H3_RE = /^\d+\.\d+\.\d+(?:\.\d+)*\s+\S/;
const IMPLICIT_STEP_TITLE_RE = /^(?:步骤\s*\d+|Step\s+\d+)\s*[:：.、\s]\s*\S/i;
const TERMINAL_PUNCT_RE = /[。！？；.!?;]$/;

export function inferImplicitHeadingLevel(
  text: string,
  options: { isBoldParagraph?: boolean } = {},
): number | null {
  const s = text.trim();
  if (!s || s.length > 80 || TERMINAL_PUNCT_RE.test(s) || s.startsWith("#")) {
    return null;
  }
  if (IMPLICIT_CHAPTER_RE.test(s) || IMPLICIT_CN_SECTION_RE.test(s)) return 2;
  if (IMPLICIT_NUM_H3_RE.test(s)) return 4;
  if (IMPLICIT_NUM_H2_RE.test(s)) return 3;
  if (options.isBoldParagraph && (IMPLICIT_STEP_TITLE_RE.test(s) || s.length <= 40)) {
    return 3;
  }
  return null;
}

interface ParsedCell {
  tag: "th" | "td";
  text: string;
  rowspan: number;
  colspan: number;
}

function parseTagAttrs(attrStr: string): Record<string, string> {
  const map: Record<string, string> = {};
  const attrRe = /([a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(attrStr)) !== null) {
    map[m[1]!.toLowerCase()] = m[2] ?? m[3] ?? m[4] ?? "";
  }
  return map;
}

function renderHtmlTableBlock(tableInner: string): string {
  const rows: ParsedCell[][] = [];
  let hasSpan = false;
  const trRe = /<tr\b[^>]*>([\s\S]*?)<\/tr>/gi;
  let trMatch: RegExpExecArray | null;
  while ((trMatch = trRe.exec(tableInner)) !== null) {
    const row: ParsedCell[] = [];
    const cellRe = /<(th|td)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
    let cellMatch: RegExpExecArray | null;
    while ((cellMatch = cellRe.exec(trMatch[1]!)) !== null) {
      const tag = cellMatch[1]!.toLowerCase() === "th" ? "th" : "td";
      const attrs = parseTagAttrs(cellMatch[2] ?? "");
      const rs = Math.max(1, Number.parseInt(attrs["rowspan"] ?? "1", 10) || 1);
      const cs = Math.max(1, Number.parseInt(attrs["colspan"] ?? "1", 10) || 1);
      if (rs > 1 || cs > 1) hasSpan = true;
      const cellText = decodeHtmlEntities(
        cellMatch[3]!.replace(/<br\s*\/?>/gi, " ").replace(/<[^>]+>/g, " "),
      )
        .replace(/\s+/g, " ")
        .trim();
      row.push({ tag, text: cellText, rowspan: rs, colspan: cs });
    }
    if (row.some((c) => c.text.length > 0)) {
      rows.push(row);
    }
  }
  if (rows.length === 0) return "";

  if (hasSpan) {
    const htmlLines = ["<table>"];
    for (let rIdx = 0; rIdx < rows.length; rIdx += 1) {
      const row = rows[rIdx]!;
      const cellsHtml = row
        .map((c) => {
          const rsAttr = c.rowspan > 1 ? ` rowspan="${c.rowspan}"` : "";
          const csAttr = c.colspan > 1 ? ` colspan="${c.colspan}"` : "";
          return `<${c.tag}${rsAttr}${csAttr}>${c.text}</${c.tag}>`;
        })
        .join("");
      const trHtml = `<tr>${cellsHtml}</tr>`;
      if (rIdx === 0 && row.every((c) => c.tag === "th")) {
        htmlLines.push(`<thead>${trHtml}</thead>`);
      } else {
        htmlLines.push(trHtml);
      }
    }
    htmlLines.push("</table>");
    return htmlLines.join("\n");
  }

  const hdr = rows[0]!.map((c) => c.text.replace(/\n/g, " "));
  const mdLines = [
    `| ${hdr.join(" | ")} |`,
    `| ${hdr.map(() => "---").join(" | ")} |`,
  ];
  for (const row of rows.slice(1)) {
    const vals = row.map((c) => c.text.replace(/\n/g, " "));
    const padded = [...vals, ...Array<string>(Math.max(0, hdr.length - vals.length)).fill("")];
    mdLines.push(`| ${padded.slice(0, hdr.length).join(" | ")} |`);
  }
  return mdLines.join("\n");
}

/**
 * Convert HTML to structured Markdown, preserving headings, lists, code fences,
 * regular Markdown tables, AND merged-cell HTML `<table>` (rowspan/colspan).
 */
export function cleanHtmlToMarkdown(
  rawHtml: string,
  options: { inferImplicitHeadings?: boolean } = {},
): string {
  const inferHeadings = options.inferImplicitHeadings ?? false;
  // Strip non-content tags first
  let src = rawHtml.replace(/<(script|style|noscript|svg|head)\b[^>]*>[\s\S]*?<\/\1>/gi, "");

  // Extract atomic blocks (<table> and <pre>) into ordered placeholders so inner structure is preserved verbatim
  const placeholders = new Map<string, string>();
  let phIdx = 0;
  const putPh = (rendered: string): string => {
    const key = `__MEOW_HTML_BLOCK_${phIdx}__`;
    phIdx += 1;
    placeholders.set(key, rendered);
    return `\n\n${key}\n\n`;
  };

  src = src.replace(/<table\b[^>]*>([\s\S]*?)<\/table>/gi, (_full, inner: string) => {
    const rendered = renderHtmlTableBlock(inner);
    return rendered ? putPh(rendered) : "\n";
  });

  src = src.replace(/<pre\b[^>]*>([\s\S]*?)<\/pre>/gi, (_full, inner: string) => {
    const codeText = decodeHtmlEntities(inner.replace(/<\/?code\b[^>]*>/gi, "")).trim();
    return codeText ? putPh(`\`\`\`\n${codeText}\n\`\`\``) : "\n";
  });

  // Headings h1..h6
  src = src.replace(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi, (_m, lvl: string, inner: string) => {
    const clean = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "))
      .replace(/\s+/g, " ")
      .trim();
    return clean ? `\n\n${"#".repeat(Number(lvl))} ${clean}\n\n` : "\n";
  });

  // Bold-only short paragraphs (common in Word docs without Heading styles via mammoth)
  if (inferHeadings) {
    src = src.replace(
      /<p\b[^>]*>\s*<(?:strong|b)\b[^>]*>([\s\S]*?)<\/(?:strong|b)>\s*<\/p>/gi,
      (_m, inner: string) => {
        const clean = decodeHtmlEntities(inner.replace(/<[^>]+>/g, " "))
          .replace(/\s+/g, " ")
          .trim();
        const lvl = inferImplicitHeadingLevel(clean, { isBoldParagraph: true });
        return lvl !== null ? `\n\n${"#".repeat(lvl)} ${clean}\n\n` : `\n\n${clean}\n\n`;
      },
    );
  }

  // Ordered lists
  src = src.replace(/<ol\b[^>]*>([\s\S]*?)<\/ol>/gi, (_m, inner: string) => {
    let n = 0;
    const items = inner.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_li, body: string) => {
      n += 1;
      const clean = decodeHtmlEntities(body.replace(/<[^>]+>/g, " "))
        .replace(/\s+/g, " ")
        .trim();
      return clean ? `\n${n}. ${clean}` : "";
    });
    return `\n\n${items}\n\n`;
  });

  // Unordered lists
  src = src.replace(/<ul\b[^>]*>([\s\S]*?)<\/ul>/gi, (_m, inner: string) => {
    const items = inner.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_li, body: string) => {
      const clean = decodeHtmlEntities(body.replace(/<[^>]+>/g, " "))
        .replace(/\s+/g, " ")
        .trim();
      return clean ? `\n- ${clean}` : "";
    });
    return `\n\n${items}\n\n`;
  });

  // Remaining block breaks
  src = src.replace(/<br\s*\/?>/gi, "\n");
  src = src.replace(/<\/?(?:p|div|section|article|blockquote|li|tr)\b[^>]*>/gi, "\n\n");
  src = src.replace(/<[^>]+>/g, " ");
  src = decodeHtmlEntities(src);

  const rawBlocks = src
    .split(/\n{2,}/)
    .map((blk) =>
      blk
        .split(/\r?\n/)
        .map((ln) => ln.replace(/[ \t]+/g, " ").trim())
        .filter(Boolean)
        .join("\n"),
    )
    .filter(Boolean);

  const outBlocks: string[] = [];
  for (const blk of rawBlocks) {
    const restored = placeholders.get(blk);
    if (restored !== undefined) {
      outBlocks.push(restored);
      continue;
    }
    if (inferHeadings && !blk.includes("\n")) {
      const lvl = inferImplicitHeadingLevel(blk, { isBoldParagraph: false });
      if (lvl !== null) {
        outBlocks.push(`${"#".repeat(lvl)} ${blk}`);
        continue;
      }
    }
    outBlocks.push(blk);
  }

  return outBlocks.join("\n\n").trim();
}

export function parseLatexSource(rawTex: string): string {
  let text = rawTex
    .split(/\r?\n/)
    .map((ln) => ln.replace(/(?<!\\)%.*$/, ""))
    .join("\n");

  const titleMatch = /\\title\*?\{([^{}]*)\}/.exec(text);
  const titleLine = titleMatch && titleMatch[1]!.trim() ? `# ${titleMatch[1]!.trim()}` : "";

  const beginM = /\\begin\{document\}/i.exec(text);
  if (beginM) text = text.slice(beginM.index + beginM[0].length);
  const endM = /\\end\{document\}/i.exec(text);
  if (endM) text = text.slice(0, endM.index);

  text = text.replace(
    /\\(chapter|section|subsection|subsubsection)\*?\{([^{}]*)\}/g,
    (_m, kind: string, heading: string) => {
      const lvl =
        kind === "chapter" ? 1 : kind === "section" ? 2 : kind === "subsection" ? 3 : 4;
      return `\n\n${"#".repeat(lvl)} ${heading.trim()}\n\n`;
    },
  );
  text = text.replace(/\\(?:textbf|textit|emph|texttt|underline)\{([^{}]*)\}/g, "$1");
  text = text.replace(/\\(?:maketitle|tableofcontents|newpage|clearpage|noindent)\b/g, "");
  text = text.replace(/\\(?:label|ref|cite)\{[^{}]*\}/g, "");
  text = text.replace(/\\(?:begin|end)\{(?:itemize|enumerate|abstract)\}/g, "");
  text = text.replace(/^\s*\\item\s+/gm, "- ");
  text = text.replace(/\n{3,}/g, "\n\n").trim();

  if (titleLine && !text.startsWith("# ")) {
    return `${titleLine}\n\n${text}`.trim();
  }
  return text;
}
