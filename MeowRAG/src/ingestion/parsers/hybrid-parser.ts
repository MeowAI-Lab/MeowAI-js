/**
 * Runnable Optional Module #3: Hybrid Page-Level Document Parser (`DocumentParserProtocol`).
 *
 * - Outbound metadata/EXIF stripping before external VLM/OCR calls.
 * - Zero-dependency local support for Markdown, plain text, CSV/TSV tables, and HTML.
 * - Optional dynamic `pdf-parse` / `mammoth` binary parsing with Fail-Closed binary guard
 *   (NEVER blindly UTF-8-decodes raw `%PDF` or `PK\x03\x04` binary bytes!).
 * - Streaming `lazyLoadDirectory` generator.
 */

import fs from "node:fs";
import path from "node:path";

import { ContentStatus } from "../../domain/models.js";
import type { DocumentParserProtocol } from "../../domain/protocols.js";
import { stripDocumentMetadata } from "../security.js";

export type VLMPageOCRHook = (pageBytes: Buffer, pageNo: number) => Promise<string>;

export type PdfParseFn = (
  buf: Buffer,
  options?: { pagerender?: (pageData: unknown) => Promise<string> | string },
) => Promise<{ text?: string; numpages?: number }>;

const STRICT_UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const NAMED_HTML_ENTITIES: Readonly<Record<string, string>> = {
  nbsp: " ",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  amp: "&",
};

function decodeHtmlEntities(text: string): string {
  return text.replace(
    /&(?:#x([0-9a-fA-F]+)|#(\d+)|([a-zA-Z]+));/g,
    (full, hex?: string, dec?: string, named?: string) => {
      if (hex !== undefined) {
        const cp = Number.parseInt(hex, 16);
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff
          ? String.fromCodePoint(cp)
          : full;
      }
      if (dec !== undefined) {
        const cp = Number.parseInt(dec, 10);
        return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff
          ? String.fromCodePoint(cp)
          : full;
      }
      if (named !== undefined) {
        const key = named.toLowerCase();
        if (Object.hasOwn(NAMED_HTML_ENTITIES, key)) {
          return NAMED_HTML_ENTITIES[key]!;
        }
      }
      return full;
    },
  );
}

function htmlToMarkdown(rawHtml: string): string {
  let text = rawHtml.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, "");
  text = text.replace(
    /<h([1-6])[^>]*>([\s\S]*?)<\/h\1>/gi,
    (_m, lvl: string, inner: string) => `\n${"#".repeat(Number(lvl))} ${inner}\n`,
  );
  text = text.replace(/<(?:br|p|div|li|tr)[^>]*>/gi, "\n");
  text = text.replace(/<[^>]+>/g, " ");
  text = decodeHtmlEntities(text);
  return text
    .split(/\r?\n/)
    .map((ln) => ln.replace(/[ \t]+/g, " ").trim())
    .filter(Boolean)
    .join("\n");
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
  const header = rows[0]!;
  const lines = [
    `| ${header.map((h) => h.trim()).join(" | ")} |`,
    `| ${header.map(() => "---").join(" | ")} |`,
  ];
  for (const r of rows.slice(1)) {
    const padded = [...r, ...Array<string>(Math.max(0, header.length - r.length)).fill("")];
    lines.push(`| ${padded.slice(0, header.length).map((c) => c.trim()).join(" | ")} |`);
  }
  return lines.join("\n");
}

export class HybridDocumentParser implements DocumentParserProtocol {
  public readonly parser_name: string;
  private readonly minDigitalChars: number;
  private readonly vlmOcrHook: VLMPageOCRHook | null;
  private readonly pdfParseImpl: PdfParseFn | null;

  public constructor(options: {
    parserName?: string;
    minDigitalCharsPerPage?: number;
    vlmOcrHook?: VLMPageOCRHook | null;
    pdfParseImpl?: PdfParseFn | null;
  } = {}) {
    this.parser_name = options.parserName ?? "hybrid_page_probe_v1";
    this.minDigitalChars = options.minDigitalCharsPerPage ?? 40;
    this.vlmOcrHook = options.vlmOcrHook ?? null;
    this.pdfParseImpl = options.pdfParseImpl ?? null;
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
      return [htmlToMarkdown(payload.toString("utf8")), meta];
    }
    if (lower.endsWith(".csv")) {
      return [csvToMarkdownTable(payload.toString("utf8")), meta];
    }
    if (lower.endsWith(".docx")) {
      return await this.parseDocxBytes(payload, meta);
    }
    if (lower.endsWith(".pdf")) {
      return await this.parsePdfPages(payload, meta);
    }
    return [payload.toString("utf8").trim(), meta];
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
        return [htmlToMarkdown(res.value ?? ""), meta];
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

  private async parsePdfPages(
    pdfBytes: Buffer,
    meta: Record<string, unknown>,
  ): Promise<[string, Record<string, unknown>]> {
    let pdfParseFn: PdfParseFn | null = this.pdfParseImpl;
    if (!pdfParseFn) {
      try {
        const pkg = "pdf-parse";
        const pdfMod = (await import(pkg)) as { default?: PdfParseFn };
        if (typeof pdfMod.default === "function") {
          pdfParseFn = pdfMod.default;
        }
      } catch {
        pdfParseFn = null;
      }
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

    const pageOutputs: string[] = [];
    const failedPages: number[] = [];
    let digitalPages = 0;
    let vlmPages = 0;

    const rawPageTexts: Array<{ pageNo: number; text: string | null; failed: boolean }> = [];
    let pageCounter = 0;
    let parsed: { text?: string; numpages?: number };
    try {
      parsed = await pdfParseFn(pdfBytes, {
        pagerender: async (pageData: unknown) => {
          pageCounter += 1;
          const pageNo = pageCounter;
          try {
            const getter = pageData as {
              getTextContent?: () => Promise<{ items?: Array<{ str?: string }> }>;
            };
            if (typeof getter?.getTextContent === "function") {
              const tc = await getter.getTextContent();
              const txt = (tc.items ?? []).map((it) => it.str ?? "").join(" ").trim();
              rawPageTexts.push({ pageNo, text: txt, failed: false });
              return txt;
            }
            const txt = String(pageData ?? "").trim();
            rawPageTexts.push({ pageNo, text: txt, failed: false });
            return txt;
          } catch {
            rawPageTexts.push({ pageNo, text: null, failed: true });
            return "";
          }
        },
      });
    } catch {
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
      meta["failed_pages"] = failedPages;
      if (failedPages.length > 0) {
        meta["status"] = pageOutputs.length > 0 ? ContentStatus.PARTIAL : ContentStatus.FAILED;
      }
      return [pageOutputs.filter((p) => p.trim()).join("\n\n"), meta];
    }

    const pagesToProcess: Array<{ pageNo: number; text: string | null; failed: boolean }> =
      rawPageTexts.length > 0
        ? rawPageTexts
        : (parsed.text ?? "").split("\f").map((t, i) => ({
            pageNo: i + 1,
            text: t.trim(),
            failed: false,
          }));

    for (const entry of pagesToProcess) {
      if (entry.failed || entry.text === null) {
        failedPages.push(entry.pageNo);
        continue;
      }
      try {
        const extracted = entry.text.trim();
        if (extracted.length >= this.minDigitalChars) {
          digitalPages += 1;
          pageOutputs.push(`<!-- page:${entry.pageNo} -->\n${extracted}`);
        } else if (this.vlmOcrHook) {
          const ocrText = await this.vlmOcrHook(pdfBytes, entry.pageNo);
          vlmPages += 1;
          pageOutputs.push(`<!-- page:${entry.pageNo} -->\n${ocrText.trim()}`);
        } else {
          digitalPages += 1;
          pageOutputs.push(`<!-- page:${entry.pageNo} -->\n${extracted}`);
        }
      } catch {
        failedPages.push(entry.pageNo);
      }
    }

    meta["route"] = vlmPages > 0 && digitalPages === 0 ? "pdf_vlm_ocr" : "pdf_parse";
    meta["digital_pages"] = digitalPages;
    meta["vlm_pages"] = vlmPages;
    meta["failed_pages"] = failedPages;
    if (failedPages.length > 0) {
      meta["status"] = pageOutputs.length > 0 ? ContentStatus.PARTIAL : ContentStatus.FAILED;
    }
    return [pageOutputs.filter((p) => p.trim()).join("\n\n"), meta];
  }
}

export function* lazyLoadDirectory(
  rootDir: string,
  options: { extensions?: readonly string[] } = {},
): Generator<[string, Buffer], void, void> {
  const exts = new Set((options.extensions ?? [".md", ".txt", ".csv", ".html"]).map((e) => e.toLowerCase()));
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
