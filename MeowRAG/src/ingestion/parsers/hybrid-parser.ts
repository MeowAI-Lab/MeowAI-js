/**
 * Runnable Optional Module #3: Hybrid Page-Level Document Parser (`DocumentParserProtocol` & `StreamingDocumentParserProtocol`).
 *
 * - Outbound metadata/EXIF stripping before external VLM/OCR calls.
 * - Dual-metric page-level PDF probe (`charCount` + `imageAreaRatio`): fast digital extraction
 *   via optional `pdf-parse`, routing scanned/image-heavy pages to `vlmOcrHook`.
 * - Lightweight layout restoration: font-size heading clustering (H1/H2/H3), two-column Δx reordering,
 *   pluggable table extractors with bbox deduplication, and cross-page header/footer/watermark cleaning.
 * - Source-first format support: `.md`, `.txt`, `.html`, `.csv`, `.tex`, `.docx`, `.pptx`, `.pdf`.
 * - Streaming `iterParsePages` async generator and `lazyLoadDirectory` generator.
 */

import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { ContentStatus, type ParsedPage } from "../../domain/models.js";
import type {
  DocumentParserProtocol,
  StreamingDocumentParserProtocol,
} from "../../domain/protocols.js";
import {
  cleanHtmlToMarkdown,
  cleanPaginatedPages,
  parseLatexSource,
} from "../cleaner.js";
import { stripDocumentMetadata } from "../security.js";
import {
  DefaultPageTableExtractor,
  rowsToMarkdownTable,
  type BBox,
  type TableExtractorProtocol,
} from "./table-extractors.js";

export type VLMPageOCRHook = (pageBytes: Buffer, pageNo: number) => Promise<string>;
export type PptxToPdfHook = (pptxBytes: Buffer) => Promise<Buffer>;

export interface PositionedTextBlock {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
  text: string;
  fontSize?: number;
}

export type PdfParseFn = (
  buf: Buffer,
  options?: { pagerender?: (pageData: unknown) => Promise<string> | string },
) => Promise<{ text?: string; numpages?: number }>;

interface PdfParseV2Instance {
  getText(): Promise<{
    text?: string;
    pages?: Array<{ num?: number; text?: string }>;
    total?: number;
  }>;
  destroy?(): Promise<void> | void;
}

type PdfParseV2Ctor = new (options: { data: Buffer | Uint8Array }) => PdfParseV2Instance;

/**
 * Normalize either `pdf-parse` v2 (`PDFParse` class) or v1 (default/CJS function) into `PdfParseFn`.
 */
export function adaptPdfParseModule(mod: unknown): PdfParseFn | null {
  if (!mod) {
    return null;
  }
  if (typeof mod === "function") {
    const maybeCtor = mod as { prototype?: { getText?: unknown } };
    if (typeof maybeCtor.prototype?.getText === "function") {
      return wrapPdfParseV2(mod as PdfParseV2Ctor);
    }
    return mod as PdfParseFn;
  }
  if (typeof mod === "object") {
    const obj = mod as { PDFParse?: unknown; default?: unknown };
    if (typeof obj.PDFParse === "function") {
      return wrapPdfParseV2(obj.PDFParse as PdfParseV2Ctor);
    }
    if (obj.default && typeof obj.default === "object") {
      const defObj = obj.default as { PDFParse?: unknown };
      if (typeof defObj.PDFParse === "function") {
        return wrapPdfParseV2(defObj.PDFParse as PdfParseV2Ctor);
      }
    }
    if (typeof obj.default === "function") {
      const defCtor = obj.default as { prototype?: { getText?: unknown } };
      if (typeof defCtor.prototype?.getText === "function") {
        return wrapPdfParseV2(obj.default as PdfParseV2Ctor);
      }
      return obj.default as PdfParseFn;
    }
  }
  return null;
}

function wrapPdfParseV2(PDFParseCtor: PdfParseV2Ctor): PdfParseFn {
  return async (buf, options) => {
    const instance = new PDFParseCtor({ data: buf });
    try {
      const result = await instance.getText();
      if (Array.isArray(result.pages) && result.pages.length > 0) {
        if (options?.pagerender) {
          for (const pg of result.pages) {
            await options.pagerender(pg.text ?? "");
          }
        }
        return {
          text: result.pages.map((pg) => pg.text ?? "").join("\f"),
          numpages: result.total ?? result.pages.length,
        };
      }
      return {
        text: result.text ?? "",
        numpages: result.total ?? 1,
      };
    } finally {
      await instance.destroy?.();
    }
  };
}

/**
 * Load optional `pdf-parse` supporting BOTH v1 (`pdf-parse@1.x`) and v2 (`pdf-parse@2.x`).
 */
export async function loadOptionalPdfParse(
  options: { resolveFromDir?: string } = {},
): Promise<PdfParseFn | null> {
  const baseDirs = options.resolveFromDir ? [options.resolveFromDir] : [process.cwd()];

  for (const dir of baseDirs) {
    try {
      const req = createRequire(path.join(dir, "package.json"));
      const directV1: unknown = req("pdf-parse/lib/pdf-parse.js");
      const adapted = adaptPdfParseModule(directV1);
      if (adapted) return adapted;
    } catch {
      // continue
    }
  }
  if (!options.resolveFromDir) {
    try {
      const localReq = createRequire(import.meta.url);
      const directV1: unknown = localReq("pdf-parse/lib/pdf-parse.js");
      const adapted = adaptPdfParseModule(directV1);
      if (adapted) return adapted;
    } catch {
      // continue
    }
  }

  for (const dir of baseDirs) {
    try {
      const req = createRequire(path.join(dir, "package.json"));
      const resolved = req.resolve("pdf-parse");
      const mod: unknown = await import(pathToFileURL(resolved).href);
      const adapted = adaptPdfParseModule(mod);
      if (adapted) return adapted;
    } catch {
      // continue
    }
  }
  if (!options.resolveFromDir) {
    try {
      const pkg = "pdf-parse";
      const mod: unknown = await import(pkg);
      const adapted = adaptPdfParseModule(mod);
      if (adapted) return adapted;
    } catch {
      // optional dependency not installed
    }
  }
  return null;
}

const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });
const TERMINAL_PUNCT_RE = /[。！？；.!?;]$/;

export function bboxCoveredByAny(
  blockBbox: BBox,
  tableBboxes: readonly BBox[],
  minOverlapRatio = 0.5,
): boolean {
  const [bx0, by0, bx1, by1] = blockBbox;
  const bArea = Math.max(0, bx1 - bx0) * Math.max(0, by1 - by0);
  if (bArea <= 0) return false;
  for (const [tx0, ty0, tx1, ty1] of tableBboxes) {
    const ix0 = Math.max(bx0, tx0);
    const iy0 = Math.max(by0, ty0);
    const ix1 = Math.min(bx1, tx1);
    const iy1 = Math.min(by1, ty1);
    if (ix1 <= ix0 || iy1 <= iy0) continue;
    const inter = (ix1 - ix0) * (iy1 - iy0);
    if (inter / bArea >= minOverlapRatio) return true;
  }
  return false;
}

export function computePageImageAreaRatio(page: unknown): number {
  if (!page || typeof page !== "object") return 0;
  const p = page as {
    imageAreaRatio?: number;
    rect?: { width?: number; height?: number };
    getImageInfo?: () => Array<{ bbox?: number[] }>;
  };
  if (typeof p.imageAreaRatio === "number" && Number.isFinite(p.imageAreaRatio)) {
    return Math.max(0, Math.min(1, p.imageAreaRatio));
  }
  const w = Number(p.rect?.width ?? 0);
  const h = Number(p.rect?.height ?? 0);
  const area = w * h;
  if (area <= 0 || typeof p.getImageInfo !== "function") return 0;
  let totalImg = 0;
  for (const info of p.getImageInfo() ?? []) {
    if (Array.isArray(info.bbox) && info.bbox.length === 4) {
      const iw = Math.max(0, Number(info.bbox[2]) - Number(info.bbox[0]));
      const ih = Math.max(0, Number(info.bbox[3]) - Number(info.bbox[1]));
      totalImg += iw * ih;
    }
  }
  return Math.min(1, totalImg / area);
}

export function reorderMulticolumnBlocks(
  blocks: readonly PositionedTextBlock[],
  pageWidth: number,
): PositionedTextBlock[] {
  const byPos = (a: PositionedTextBlock, b: PositionedTextBlock): number => {
    const dy = Math.round(a.y0 * 10) - Math.round(b.y0 * 10);
    return dy !== 0 ? dy : Math.round(a.x0 * 10) - Math.round(b.x0 * 10);
  };
  if (blocks.length < 4 || pageWidth <= 0) {
    return [...blocks].sort(byPos);
  }

  const midX = pageWidth / 2;
  const margin = pageWidth * 0.06;
  const narrowThreshold = pageWidth * 0.56;

  const leftCol: PositionedTextBlock[] = [];
  const rightCol: PositionedTextBlock[] = [];
  const fullWidth: PositionedTextBlock[] = [];

  for (const blk of blocks) {
    const w = Math.max(0, blk.x1 - blk.x0);
    if (w <= narrowThreshold && blk.x1 <= midX + margin) {
      leftCol.push(blk);
    } else if (w <= narrowThreshold && blk.x0 >= midX - margin) {
      rightCol.push(blk);
    } else {
      fullWidth.push(blk);
    }
  }

  if (leftCol.length < 2 || rightCol.length < 2) {
    return [...blocks].sort(byPos);
  }

  const avgLeftX = leftCol.reduce((acc, b) => acc + b.x0, 0) / leftCol.length;
  const avgRightX = rightCol.reduce((acc, b) => acc + b.x0, 0) / rightCol.length;
  if (avgRightX - avgLeftX < pageWidth * 0.25) {
    return [...blocks].sort(byPos);
  }

  const colTopY = Math.min(...[...leftCol, ...rightCol].map((b) => b.y0));
  const colBottomY = Math.max(...[...leftCol, ...rightCol].map((b) => b.y1));

  const topFull = fullWidth.filter((b) => b.y1 <= colTopY + 10).sort(byPos);
  const bottomFull = fullWidth.filter((b) => b.y0 >= colBottomY - 10).sort(byPos);
  const topSet = new Set(topFull);
  const bottomSet = new Set(bottomFull);
  const midFull = fullWidth.filter((b) => !topSet.has(b) && !bottomSet.has(b)).sort(byPos);

  return [
    ...topFull,
    ...[...leftCol].sort(byPos),
    ...[...rightCol].sort(byPos),
    ...midFull,
    ...bottomFull,
  ];
}

export function inferHeadingFromFontSize(
  text: string,
  maxPt: number,
  bodyMedianPt: number,
): string {
  const stripped = text.trim();
  if (
    !stripped ||
    stripped.includes("\n") ||
    stripped.startsWith("#") ||
    stripped.length > 80 ||
    TERMINAL_PUNCT_RE.test(stripped) ||
    bodyMedianPt <= 0
  ) {
    return text;
  }
  const ratio = maxPt / bodyMedianPt;
  if (ratio >= 1.45) return `# ${stripped}`;
  if (ratio >= 1.25) return `## ${stripped}`;
  if (ratio >= 1.12) return `### ${stripped}`;
  return text;
}

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
}

function parseCsvRows(rawCsv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let inQuotes = false;

  for (let i = 0; i < rawCsv.length; i += 1) {
    const ch = rawCsv[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (rawCsv[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(cell);
      cell = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && rawCsv[i + 1] === "\n") i += 1;
      row.push(cell);
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
      cell = "";
    } else {
      cell += ch;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    if (row.some((c) => c.trim().length > 0)) rows.push(row);
  }
  return rows;
}

function csvToMarkdownTable(rawCsv: string): string {
  const rows = parseCsvRows(rawCsv);
  if (rows.length === 0) return "";
  return rowsToMarkdownTable(rows);
}

interface RawExtractedPdfPage {
  pageNo: number;
  text: string | null;
  imageAreaRatio: number;
  failed: boolean;
}

export class HybridDocumentParser implements DocumentParserProtocol, StreamingDocumentParserProtocol {
  public readonly parser_name: string;
  private readonly minDigitalChars: number;
  private readonly maxImageAreaRatio: number;
  private readonly vlmOcrHook: VLMPageOCRHook | null;
  private readonly pptxToPdfHook: PptxToPdfHook | null;
  private readonly pdfParseImpl: PdfParseFn | null;
  private readonly tableExtractor: TableExtractorProtocol;
  private readonly cleanNoise: boolean;
  private readonly dropTocAndCopyright: boolean;

  public constructor(options: {
    parserName?: string;
    minDigitalCharsPerPage?: number;
    maxImageAreaRatio?: number;
    vlmOcrHook?: VLMPageOCRHook | null;
    pptxToPdfHook?: PptxToPdfHook | null;
    pdfParseImpl?: PdfParseFn | null;
    tableExtractor?: TableExtractorProtocol | null;
    cleanNoise?: boolean;
    dropTocAndCopyright?: boolean;
  } = {}) {
    this.parser_name = options.parserName ?? "hybrid_page_probe_v2";
    this.minDigitalChars = options.minDigitalCharsPerPage ?? 40;
    this.maxImageAreaRatio = options.maxImageAreaRatio ?? 0.65;
    this.vlmOcrHook = options.vlmOcrHook ?? null;
    this.pptxToPdfHook = options.pptxToPdfHook ?? null;
    this.pdfParseImpl = options.pdfParseImpl ?? null;
    this.tableExtractor = options.tableExtractor ?? new DefaultPageTableExtractor();
    this.cleanNoise = options.cleanNoise ?? true;
    this.dropTocAndCopyright = options.dropTocAndCopyright ?? false;
  }

  public async parseBytes(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): Promise<[string, Record<string, unknown>]> {
    const buf = Buffer.from(rawBytes);
    const meta: Record<string, unknown> = {
      parser: this.parser_name,
      filename: options.filename,
      metadata_stripped: false,
      failed_pages: [] as number[],
      status: ContentStatus.READY,
    };
    let payload: Buffer = buf;
    if (options.stripMetadata ?? true) {
      const [cleaned, stripInfo] = stripDocumentMetadata(buf, { filename: options.filename });
      payload = cleaned;
      meta["metadata_stripped"] = stripInfo.stripped;
    }

    const lower = options.filename.toLowerCase();
    if (lower.endsWith(".md") || lower.endsWith(".markdown") || lower.endsWith(".txt")) {
      return [payload.toString("utf8").trim(), meta];
    }
    if (lower.endsWith(".html") || lower.endsWith(".htm")) {
      meta["route"] = "html_structured";
      return [cleanHtmlToMarkdown(payload.toString("utf8")), meta];
    }
    if (lower.endsWith(".csv")) {
      meta["route"] = "csv_markdown_table";
      return [csvToMarkdownTable(payload.toString("utf8")), meta];
    }
    if (lower.endsWith(".tex")) {
      meta["route"] = "latex_source_direct";
      return [parseLatexSource(payload.toString("utf8")), meta];
    }
    if (lower.endsWith(".docx")) {
      return await this.parseDocxBytes(payload, meta);
    }
    if (lower.endsWith(".pptx")) {
      if (this.pptxToPdfHook) {
        const pdfBytes = await this.pptxToPdfHook(payload);
        meta["converted_from"] = "pptx";
        return await this.parsePdfPages(pdfBytes, meta);
      }
      if (
        payload.length >= 4 &&
        payload[0] === 0x50 &&
        payload[1] === 0x4b &&
        payload[2] === 0x03 &&
        payload[3] === 0x04
      ) {
        throw new Error(
          "PPTX_PARSER_UNAVAILABLE: `pptxToPdfHook` is required to parse binary .pptx files.",
        );
      }
      meta["route"] = "pptx_fallback_utf8_text";
      return [STRICT_UTF8_DECODER.decode(payload).trim(), meta];
    }
    if (lower.endsWith(".pdf")) {
      return await this.parsePdfPages(payload, meta);
    }
    return [payload.toString("utf8").trim(), meta];
  }

  public async *iterParsePages(
    rawBytes: Buffer | Uint8Array,
    options: { filename: string; stripMetadata?: boolean },
  ): AsyncIterable<ParsedPage> {
    const lower = options.filename.toLowerCase();
    if (!lower.endsWith(".pdf")) {
      const [text, meta] = await this.parseBytes(rawBytes, options);
      yield {
        page_no: 1,
        text,
        route: String(meta["route"] ?? "digital"),
        failed: false,
        image_area_ratio: 0,
        metadata: meta,
      };
      return;
    }

    const buf = Buffer.from(rawBytes);
    let payload: Buffer = buf;
    if (options.stripMetadata ?? true) {
      const [cleaned] = stripDocumentMetadata(buf, { filename: options.filename });
      payload = cleaned;
    }

    const pdfParseFn = this.pdfParseImpl ?? (await loadOptionalPdfParse());
    if (!pdfParseFn) {
      if (this.vlmOcrHook) {
        const text = await this.vlmOcrHook(payload, 1);
        yield { page_no: 1, text: text.trim(), route: "vlm_ocr", failed: false, image_area_ratio: 0 };
        return;
      }
      const head = payload.subarray(0, Math.min(1024, payload.length));
      if (head.toString("latin1").trimStart().startsWith("%PDF") || head.includes(0x00)) {
        throw new Error(
          "PDF_PARSER_UNAVAILABLE: optional `pdf-parse` or `vlmOcrHook` is required to parse binary PDF documents.",
        );
      }
      yield {
        page_no: 1,
        text: STRICT_UTF8_DECODER.decode(payload).trim(),
        route: "pdf_fallback_utf8_text",
        failed: false,
        image_area_ratio: 0,
      };
      return;
    }

    const extractedPages = await this.extractRawPdfPages(payload, pdfParseFn);
    for (const entry of extractedPages) {
      // Yield back to event loop between pages to keep Fastify SSE/MCP responsive
      await new Promise<void>((resolve) => setImmediate(resolve));
      if (entry.failed || entry.text === null) {
        yield { page_no: entry.pageNo, text: "", route: "failed", failed: true, image_area_ratio: entry.imageAreaRatio };
        continue;
      }
      const extracted = entry.text.trim();
      const needsOcr =
        (extracted.length < this.minDigitalChars || entry.imageAreaRatio >= this.maxImageAreaRatio) &&
        this.vlmOcrHook !== null;
      if (needsOcr && this.vlmOcrHook) {
        try {
          const ocrText = await this.vlmOcrHook(payload, entry.pageNo);
          yield {
            page_no: entry.pageNo,
            text: ocrText.trim(),
            route: "vlm_ocr",
            failed: false,
            image_area_ratio: entry.imageAreaRatio,
          };
        } catch {
          yield { page_no: entry.pageNo, text: "", route: "failed", failed: true, image_area_ratio: entry.imageAreaRatio };
        }
      } else {
        yield {
          page_no: entry.pageNo,
          text: extracted,
          route: "digital",
          failed: false,
          image_area_ratio: entry.imageAreaRatio,
        };
      }
    }
  }

  private async parseDocxBytes(
    docxBytes: Buffer,
    meta: Record<string, unknown>,
  ): Promise<[string, Record<string, unknown>]> {
    interface MammothApi {
      convertToHtml?: (input: { buffer: Buffer }) => Promise<{ value?: string }>;
      extractRawText?: (input: { buffer: Buffer }) => Promise<{ value?: string }>;
      default?: MammothApi;
    }

    let mammothMod: MammothApi | null = null;
    try {
      const pkg = "mammoth";
      mammothMod = (await import(pkg)) as MammothApi;
    } catch {
      mammothMod = null;
    }

    if (mammothMod) {
      const api =
        typeof mammothMod.convertToHtml === "function" ||
        typeof mammothMod.extractRawText === "function"
          ? mammothMod
          : mammothMod.default;
      if (api && typeof api.convertToHtml === "function") {
        const res = await api.convertToHtml({ buffer: docxBytes });
        meta["route"] = "docx_mammoth";
        return [cleanHtmlToMarkdown(res.value ?? "", { inferImplicitHeadings: true }), meta];
      }
      if (api && typeof api.extractRawText === "function") {
        const res = await api.extractRawText({ buffer: docxBytes });
        meta["route"] = "docx_mammoth";
        return [(res.value ?? "").trim(), meta];
      }
    }

    if (
      docxBytes.length >= 4 &&
      docxBytes[0] === 0x50 &&
      docxBytes[1] === 0x4b &&
      docxBytes[2] === 0x03 &&
      docxBytes[3] === 0x04
    ) {
      throw new Error(
        "DOCX_PARSER_UNAVAILABLE: optional `mammoth` package is required to parse binary .docx files.",
      );
    }
    meta["route"] = "docx_fallback_utf8_text";
    return [STRICT_UTF8_DECODER.decode(docxBytes).trim(), meta];
  }

  private extractStructuredPageText(
    pageData: unknown,
    pageIndex: number,
    pdfBytes: Buffer,
  ): { text: string; imageAreaRatio: number } | null {
    if (!pageData || typeof pageData !== "object") return null;
    const p = pageData as {
      rect?: { width?: number; height?: number };
      blocks?: PositionedTextBlock[];
      getBlocks?: () => PositionedTextBlock[];
    };
    const imageAreaRatio = computePageImageAreaRatio(pageData);
    const pageWidth = Number(p.rect?.width ?? 0);
    const extractedTables = this.tableExtractor.extractPageTables(pageData, {
      pdfBytes,
      pageIndex,
    });
    const tableBboxes: BBox[] = extractedTables
      .map((t) => t.bbox)
      .filter((b): b is BBox => b !== null);
    const tableBlocks: PositionedTextBlock[] = extractedTables.map((t, i) => ({
      x0: t.bbox ? t.bbox[0] : 0,
      y0: t.bbox ? t.bbox[1] : 1e9 + i,
      x1: t.bbox ? t.bbox[2] : pageWidth,
      y1: t.bbox ? t.bbox[3] : 1e9 + i + 1,
      text: t.content,
    }));

    const rawBlocks =
      typeof p.getBlocks === "function"
        ? p.getBlocks()
        : Array.isArray(p.blocks)
          ? p.blocks
          : null;

    if (rawBlocks && (rawBlocks.length > 0 || tableBlocks.length > 0)) {
      const fontSizes = rawBlocks
        .map((b) => b.fontSize ?? 0)
        .filter((s) => Number.isFinite(s) && s > 0);
      const bodyMedianPt = median(fontSizes);

      const dedupedTextBlocks: PositionedTextBlock[] = [];
      for (const blk of rawBlocks) {
        if (!blk.text.trim()) continue;
        if (tableBboxes.length > 0 && bboxCoveredByAny([blk.x0, blk.y0, blk.x1, blk.y1], tableBboxes)) {
          continue;
        }
        const formattedText =
          bodyMedianPt > 0 && (blk.fontSize ?? 0) > 0
            ? inferHeadingFromFontSize(blk.text, blk.fontSize!, bodyMedianPt)
            : blk.text.trim();
        dedupedTextBlocks.push({ ...blk, text: formattedText });
      }
      const ordered = reorderMulticolumnBlocks([...dedupedTextBlocks, ...tableBlocks], pageWidth);
      return {
        text: ordered.map((b) => b.text).join("\n\n").trim(),
        imageAreaRatio,
      };
    }

    if (tableBlocks.length > 0) {
      return {
        text: tableBlocks.map((b) => b.text).join("\n\n").trim(),
        imageAreaRatio,
      };
    }
    return null;
  }

  private async extractRawPdfPages(
    pdfBytes: Buffer,
    pdfParseFn: PdfParseFn,
  ): Promise<RawExtractedPdfPage[]> {
    const rawPages: RawExtractedPdfPage[] = [];
    let pageCounter = 0;

    const parsed = await pdfParseFn(pdfBytes, {
      pagerender: async (pageData: unknown) => {
        pageCounter += 1;
        const pageNo = pageCounter;
        try {
          const structured = this.extractStructuredPageText(pageData, pageNo - 1, pdfBytes);
          if (structured !== null) {
            rawPages.push({
              pageNo,
              text: structured.text,
              imageAreaRatio: structured.imageAreaRatio,
              failed: false,
            });
            return structured.text;
          }

          const imageAreaRatio = computePageImageAreaRatio(pageData);
          const getter = pageData as {
            getTextContent?: () => Promise<{ items?: Array<{ str?: string }> }>;
          };
          if (typeof getter?.getTextContent === "function") {
            const tc = await getter.getTextContent();
            const txt = (tc.items ?? []).map((it) => it.str ?? "").join(" ").trim();
            rawPages.push({ pageNo, text: txt, imageAreaRatio, failed: false });
            return txt;
          }
          const txt = String(pageData ?? "").trim();
          rawPages.push({ pageNo, text: txt, imageAreaRatio, failed: false });
          return txt;
        } catch {
          rawPages.push({ pageNo, text: null, imageAreaRatio: 0, failed: true });
          return "";
        }
      },
    });

    if (rawPages.length > 0) {
      return rawPages;
    }
    return (parsed.text ?? "").split("\f").map((t, i) => ({
      pageNo: i + 1,
      text: t.trim(),
      imageAreaRatio: 0,
      failed: false,
    }));
  }

  private async parsePdfPages(
    pdfBytes: Buffer,
    meta: Record<string, unknown>,
  ): Promise<[string, Record<string, unknown>]> {
    let pdfParseFn: PdfParseFn | null = this.pdfParseImpl;
    if (!pdfParseFn) {
      pdfParseFn = await loadOptionalPdfParse();
    }

    if (!pdfParseFn) {
      if (this.vlmOcrHook) {
        const text = await this.vlmOcrHook(pdfBytes, 1);
        meta["route"] = "pdf_vlm_ocr";
        meta["vlm_pages"] = 1;
        return [text, meta];
      }

      const head = pdfBytes.subarray(0, Math.min(1024, pdfBytes.length));
      const headLatin = head.toString("latin1").trimStart();
      if (headLatin.startsWith("%PDF") || head.includes(0x00)) {
        throw new Error(
          "PDF_PARSER_UNAVAILABLE: optional `pdf-parse` or `vlmOcrHook` is required to parse binary PDF documents.",
        );
      }
      meta["route"] = "pdf_fallback_utf8_text";
      return [STRICT_UTF8_DECODER.decode(pdfBytes).trim(), meta];
    }

    const failedPages: number[] = [];
    let digitalPages = 0;
    let vlmPages = 0;
    let imageRoutedPages = 0;

    let pagesToProcess: RawExtractedPdfPage[];
    try {
      pagesToProcess = await this.extractRawPdfPages(pdfBytes, pdfParseFn);
    } catch {
      const pageOutputs: string[] = [];
      if (this.vlmOcrHook) {
        try {
          const ocrText = await this.vlmOcrHook(pdfBytes, 1);
          vlmPages += 1;
          pageOutputs.push(`<!-- page:1 -->\n${ocrText.trim()}`);
        } catch {
          failedPages.push(1);
        }
      } else {
        failedPages.push(1);
      }
      meta["route"] = vlmPages > 0 ? "pdf_vlm_ocr" : "pdf_parse";
      meta["digital_pages"] = digitalPages;
      meta["vlm_pages"] = vlmPages;
      meta["image_routed_pages"] = imageRoutedPages;
      meta["failed_pages"] = failedPages;
      if (failedPages.length > 0) {
        meta["status"] = pageOutputs.length > 0 ? ContentStatus.PARTIAL : ContentStatus.FAILED;
      }
      return [pageOutputs.filter((p) => p.trim()).join("\n\n"), meta];
    }

    let rawPages: Array<[number, string]> = [];
    for (const entry of pagesToProcess) {
      if (entry.failed || entry.text === null) {
        failedPages.push(entry.pageNo);
        continue;
      }
      try {
        const extracted = entry.text.trim();
        const lowText = extracted.length < this.minDigitalChars;
        const imageHeavy = entry.imageAreaRatio >= this.maxImageAreaRatio;
        if ((lowText || imageHeavy) && this.vlmOcrHook) {
          const ocrText = await this.vlmOcrHook(pdfBytes, entry.pageNo);
          vlmPages += 1;
          if (imageHeavy && !lowText) imageRoutedPages += 1;
          rawPages.push([entry.pageNo, ocrText.trim()]);
        } else {
          digitalPages += 1;
          rawPages.push([entry.pageNo, extracted]);
        }
      } catch {
        failedPages.push(entry.pageNo);
      }
    }

    if (this.cleanNoise && rawPages.length > 0) {
      const [cleaned, cleanStats] = cleanPaginatedPages(rawPages, {
        dropTocAndCopyright: this.dropTocAndCopyright,
      });
      rawPages = cleaned;
      meta["noise_cleaning"] = cleanStats;
    }

    const pageOutputs = rawPages
      .filter(([, txt]) => txt.trim().length > 0)
      .map(([pageNo, txt]) => `<!-- page:${pageNo} -->\n${txt}`);

    meta["route"] = vlmPages > 0 && digitalPages === 0 ? "pdf_vlm_ocr" : "pdf_parse";
    meta["digital_pages"] = digitalPages;
    meta["vlm_pages"] = vlmPages;
    meta["image_routed_pages"] = imageRoutedPages;
    meta["failed_pages"] = failedPages;
    if (failedPages.length > 0) {
      meta["status"] = pageOutputs.length > 0 ? ContentStatus.PARTIAL : ContentStatus.FAILED;
    }
    return [pageOutputs.join("\n\n"), meta];
  }
}

export function* lazyLoadDirectory(
  rootDir: string,
  options: { extensions?: readonly string[] } = {},
): Generator<[string, Buffer], void, void> {
  const exts = new Set(
    (options.extensions ?? [".md", ".txt", ".csv", ".html", ".tex"]).map((e) => e.toLowerCase()),
  );
  const walk = (dir: string): string[] => {
    const out: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out.push(...walk(full));
      else if (entry.isFile()) out.push(full);
    }
    return out;
  };
  for (const filePath of walk(rootDir).sort()) {
    if (exts.has(path.extname(filePath).toLowerCase())) {
      yield [path.basename(filePath), fs.readFileSync(filePath)];
    }
  }
}
