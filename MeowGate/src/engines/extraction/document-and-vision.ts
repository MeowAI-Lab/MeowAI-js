/**
 * Engine 1A: Deterministic-first document routing, Path A absolute-pixel crop, EXIF/PDF strip & invoice math.
 */

import { Rational } from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError } from "../../domain/errors.js";

export type ExtractionTier = "flash_text" | "basic_table_ocr" | "vlm_crop" | "vlm_full_page";

const SOFT_BLOCK_PATTERNS: readonly RegExp[] = [
  /\bcaptcha\b/i,
  /\bcloudflare\b/i,
  /\baccess\s+denied\b/i,
  /\bverify\s+you\s+are\s+human\b/i,
  /\b403\s+forbidden\b/i,
];

const PDF_META_KEYS = new Set(["Author", "Creator", "Producer", "Subject", "Keywords", "Title"]);
const PDF_META_HEX_RE =
  /\/(Author|Creator|Producer|Subject|Keywords|Title)\s*<[0-9A-Fa-f\s]*>/g;
const PDF_XMP_RE = /<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/gi;
const PDF_ANNOT_RE = /\/Annots\s*\[[^\]]*\]/g;

export function normalizeMimeType(mimeType: string): string {
  return (mimeType.split(";")[0] ?? "").trim().toLowerCase();
}

export function isRealSuccess(text: string): [boolean, string] {
  const stripped = text.trim();
  if (!stripped) {
    return [false, "empty_payload"];
  }
  for (const pat of SOFT_BLOCK_PATTERNS) {
    const m = pat.exec(stripped);
    if (m !== null) {
      return [false, `soft_block_matched:${m[0].toLowerCase()}`];
    }
  }
  return [true, "ok"];
}

export interface PageProbeResult {
  readonly page_index: number;
  readonly tier: ExtractionTier;
  readonly text_chars: number;
  readonly image_area_ratio: number;
  readonly has_merged_financial_table: boolean;
  readonly reason: string;
}

export type PageProbeTuple = readonly [number, number, boolean];

export class MimeAndPageCostRouter {
  /**
   * Deterministic MIME + page text/image probe skipping OCR/VLM on clean digital pages (~90% savings).
   */
  public routeDocument(options: {
    mimeType: string;
    pageProbes?: readonly PageProbeTuple[] | null;
  }): PageProbeResult[] {
    const low = normalizeMimeType(options.mimeType);
    if (
      low === "text/plain" ||
      low === "text/markdown" ||
      low === "text/csv" ||
      low === "application/json"
    ) {
      return [
        Object.freeze({
          page_index: 0,
          tier: "flash_text",
          text_chars: 1,
          image_area_ratio: 0.0,
          has_merged_financial_table: false,
          reason: "native_text_mime",
        }),
      ];
    }
    if (low.startsWith("image/")) {
      return [
        Object.freeze({
          page_index: 0,
          tier: "vlm_crop",
          text_chars: 0,
          image_area_ratio: 1.0,
          has_merged_financial_table: false,
          reason: "raw_image_mime",
        }),
      ];
    }

    const probes: readonly PageProbeTuple[] =
      options.pageProbes && options.pageProbes.length > 0
        ? options.pageProbes
        : [[500, 0.05, false]];
    const results: PageProbeResult[] = [];
    for (let idx = 0; idx < probes.length; idx += 1) {
      const [chars, imgRatio, mergedTbl] = probes[idx]!;
      if (mergedTbl) {
        results.push(
          Object.freeze({
            page_index: idx,
            tier: "vlm_full_page",
            text_chars: chars,
            image_area_ratio: imgRatio,
            has_merged_financial_table: true,
            reason: "cross_col_merged_table_png",
          }),
        );
      } else if (chars >= 80 && imgRatio < 0.35) {
        results.push(
          Object.freeze({
            page_index: idx,
            tier: "flash_text",
            text_chars: chars,
            image_area_ratio: imgRatio,
            has_merged_financial_table: false,
            reason: "digital_pdf_skip_ocr",
          }),
        );
      } else if (chars >= 20 && imgRatio < 0.7) {
        results.push(
          Object.freeze({
            page_index: idx,
            tier: "basic_table_ocr",
            text_chars: chars,
            image_area_ratio: imgRatio,
            has_merged_financial_table: false,
            reason: "hybrid_local_ocr",
          }),
        );
      } else {
        results.push(
          Object.freeze({
            page_index: idx,
            tier: "vlm_crop",
            text_chars: chars,
            image_area_ratio: imgRatio,
            has_merged_financial_table: false,
            reason: "scanned_sparse_vlm_crop",
          }),
        );
      }
    }
    return results;
  }
}

export function estimateVitTokens(
  width: number,
  height: number,
  options: { patchSize?: number } = {},
): number {
  const patchSize = options.patchSize ?? 28;
  if (width <= 0 || height <= 0 || patchSize <= 0) {
    throw new RangeError("width, height, and patch_size must be positive");
  }
  return Math.ceil(width / patchSize) * Math.ceil(height / patchSize);
}

export function computeServerResizedSize(
  width: number,
  height: number,
  options: { maxEdge?: number; maxTokens?: number; patchSize?: number } = {},
): [number, number] {
  const maxEdge = options.maxEdge ?? 1568;
  const maxTokens = options.maxTokens ?? 1568;
  const patchSize = options.patchSize ?? 28;
  if (width <= 0 || height <= 0) {
    throw new RangeError("Image dimensions must be positive");
  }
  if (
    Math.max(width, height) <= maxEdge &&
    estimateVitTokens(width, height, { patchSize }) <= maxTokens
  ) {
    return [width, height];
  }

  let lo = 0.01;
  let hi = Math.min(1.0, maxEdge / Math.max(width, height));
  let best: [number, number] = [
    Math.max(1, Math.trunc(width * lo)),
    Math.max(1, Math.trunc(height * lo)),
  ];
  for (let i = 0; i < 30; i += 1) {
    const mid = (lo + hi) / 2.0;
    const w = Math.max(1, Math.round(width * mid));
    const h = Math.max(1, Math.round(height * mid));
    if (Math.max(w, h) <= maxEdge && estimateVitTokens(w, h, { patchSize }) <= maxTokens) {
      best = [w, h];
      lo = mid;
    } else {
      hi = mid;
    }
  }
  return best;
}

export function mapCropToOriginal(options: {
  cropBoxAbs: readonly [number, number, number, number];
  resizedDims: readonly [number, number];
  originalDims: readonly [number, number];
}): [number, number, number, number] {
  const vals: readonly unknown[] = options.cropBoxAbs;
  if (vals.some((v) => typeof v === "boolean" || typeof v !== "number" || !Number.isFinite(v))) {
    throw new TerminalBusinessError("Crop coordinates cannot be booleans.", {
      errorCode: "INVALID_CROP_COORDS",
    });
  }
  const [x1, y1, x2, y2] = options.cropBoxAbs;
  const [rw, rh] = options.resizedDims;
  const [ow, oh] = options.originalDims;

  if (
    !Number.isFinite(rw) ||
    !Number.isFinite(rh) ||
    !Number.isFinite(ow) ||
    !Number.isFinite(oh) ||
    rw <= 0 ||
    rh <= 0 ||
    ow <= 0 ||
    oh <= 0
  ) {
    throw new TerminalBusinessError("Image dimensions must be finite positive numbers.", {
      errorCode: "INVALID_IMAGE_DIMS",
    });
  }

  const allInUnit = options.cropBoxAbs.every((v) => v >= 0.0 && v <= 1.0);
  const hasFractional = options.cropBoxAbs.some((v) => !Number.isInteger(v));
  const fullUnitBoxOnMultiPixel =
    x1 === 0 && y1 === 0 && x2 === 1 && y2 === 1 && (rw > 1 || rh > 1);
  if (allInUnit && x2 <= 1.0 && y2 <= 1.0 && (hasFractional || fullUnitBoxOnMultiPixel)) {
    throw new TerminalBusinessError(
      "Normalized [0,1] float crop coordinates are FORBIDDEN; use absolute pixels aligned to resized_dims.",
      { errorCode: "NORMALIZED_COORDS_FORBIDDEN" },
    );
  }
  if (x2 <= x1 || y2 <= y1) {
    throw new TerminalBusinessError("Crop box must satisfy x2 > x1 and y2 > y1.", {
      errorCode: "INVALID_CROP_BOX",
    });
  }

  const sx = ow / rw;
  const sy = oh / rh;
  const ox1 = Math.max(0, Math.min(ow - 1, Math.round(x1 * sx)));
  const oy1 = Math.max(0, Math.min(oh - 1, Math.round(y1 * sy)));
  const ox2 = Math.min(ow, Math.max(ox1 + 1, Math.round(x2 * sx)));
  const oy2 = Math.min(oh, Math.max(oy1 + 1, Math.round(y2 * sy)));
  return [ox1, oy1, ox2, oy2];
}

export function injectVlmPlaceholderText(userText: string): string {
  return userText.trim()
    ? userText
    : "Inspect the attached image and return the requested structured output.";
}

export function stripJpegExifAndComments(raw: Buffer): [Buffer, number] {
  if (raw.length < 4 || raw[0] !== 0xff || raw[1] !== 0xd8) {
    return [raw, 0];
  }
  const chunks: Buffer[] = [Buffer.from([0xff, 0xd8])];
  let idx = 2;
  let stripped = 0;
  const n = raw.length;
  while (idx < n) {
    if (raw[idx] !== 0xff) {
      chunks.push(raw.subarray(idx));
      break;
    }
    while (idx < n && raw[idx] === 0xff) {
      idx += 1;
    }
    if (idx >= n) {
      break;
    }
    const marker = raw[idx]!;
    idx += 1;
    if (marker === 0xd9) {
      chunks.push(Buffer.from([0xff, 0xd9]));
      // Strip any hidden metadata/trailer bytes appended after EOI (0xFFD9)
      if (idx < n) {
        stripped += 1;
      }
      break;
    }
    if (marker === 0xda) {
      // Start of Scan (SOS): copy header + entropy-coded data and resume scanning so
      // multi-scan / progressive JPEG metadata segments & post-EOI trailers are stripped.
      chunks.push(Buffer.from([0xff, 0xda]));
      if (idx + 2 <= n) {
        const sosLen = raw.readUInt16BE(idx);
        if (sosLen >= 2 && idx + sosLen <= n) {
          chunks.push(raw.subarray(idx, idx + sosLen));
          idx += sosLen;
        }
      }
      const scanStart = idx;
      let nextMarkerPos = n;
      while (idx < n) {
        if (raw[idx] !== 0xff) {
          idx += 1;
          continue;
        }
        const ffPos = idx;
        while (idx < n && raw[idx] === 0xff) {
          idx += 1;
        }
        if (idx >= n) {
          break;
        }
        const b = raw[idx]!;
        // Byte-stuffed 0xFF00 and restart markers 0xFFD0..0xFFD7 belong to the entropy stream
        if (b === 0x00 || (b >= 0xd0 && b <= 0xd7)) {
          idx += 1;
          continue;
        }
        nextMarkerPos = ffPos;
        idx = ffPos;
        break;
      }
      if (nextMarkerPos > scanStart) {
        chunks.push(raw.subarray(scanStart, nextMarkerPos));
      }
      continue;
    }
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      chunks.push(Buffer.from([0xff, marker]));
      continue;
    }
    if (idx + 2 > n) {
      break;
    }
    const segLen = raw.readUInt16BE(idx);
    if (segLen < 2 || idx + segLen > n) {
      break;
    }
    const segEnd = idx + segLen;
    if (marker === 0xe1 || marker === 0xed || marker === 0xfe) {
      stripped += 1;
    } else {
      chunks.push(Buffer.from([0xff, marker]));
      chunks.push(raw.subarray(idx, segEnd));
    }
    idx = segEnd;
  }
  return [Buffer.concat(chunks), stripped];
}

function padReplacementToByteLength(replacement: string, targetLength: number): string {
  if (replacement.length >= targetLength) {
    return replacement.slice(0, targetLength);
  }
  return replacement + " ".repeat(targetLength - replacement.length);
}

function stripBalancedPdfMetaStrings(latin: string): [string, number] {
  const out: string[] = [];
  let count = 0;
  let i = 0;
  const n = latin.length;
  const keyRe = /\/(Author|Creator|Producer|Subject|Keywords|Title)\s*\(/g;
  while (i < n) {
    keyRe.lastIndex = i;
    const m = keyRe.exec(latin);
    if (!m) {
      out.push(latin.slice(i));
      break;
    }
    const key = m[1]!;
    if (!PDF_META_KEYS.has(key)) {
      out.push(latin.slice(i, m.index + m[0].length));
      i = m.index + m[0].length;
      continue;
    }
    out.push(latin.slice(i, m.index));
    let j = m.index + m[0].length;
    let depth = 1;
    let escaped = false;
    while (j < n && depth > 0) {
      const ch = latin[j]!;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === "(") {
        depth += 1;
      } else if (ch === ")") {
        depth -= 1;
      }
      j += 1;
    }
    if (depth === 0) {
      count += 1;
      out.push(padReplacementToByteLength(`/${key}()`, j - m.index));
      i = j;
    } else {
      out.push(latin.slice(m.index, m.index + m[0].length));
      i = m.index + m[0].length;
    }
  }
  return [out.join(""), count];
}

export function stripPdfMetadataAnnotations(raw: Buffer): [Buffer, number] {
  if (raw.length < 4 || raw.subarray(0, 4).toString("latin1") !== "%PDF") {
    return [raw, 0];
  }
  const latin = raw.toString("latin1");
  // Preserve exact byte lengths via space-padding so PDF xref table offsets stay valid.
  const [cleaned1, parenCount] = stripBalancedPdfMetaStrings(latin);
  let count = parenCount;
  const cleaned2 = cleaned1.replace(PDF_META_HEX_RE, (match: string, key: string) => {
    count += 1;
    return padReplacementToByteLength(`/${key}<>`, match.length);
  });
  const cleaned3 = cleaned2.replace(PDF_XMP_RE, (match: string) => {
    count += 1;
    return " ".repeat(match.length);
  });
  const cleaned4 = cleaned3.replace(PDF_ANNOT_RE, (match: string) => {
    count += 1;
    return padReplacementToByteLength("/Annots[]", match.length);
  });
  return [Buffer.from(cleaned4, "latin1"), count];
}

export function stripEgressFileMetadata(options: {
  mimeType: string;
  raw: Buffer;
}): [Buffer, number] {
  const low = normalizeMimeType(options.mimeType);
  if (low === "image/jpeg" || low === "image/jpg") {
    return stripJpegExifAndComments(options.raw);
  }
  if (low === "application/pdf") {
    return stripPdfMetadataAnnotations(options.raw);
  }
  if (low === "application/dicom") {
    throw new PolicyDeniedError(
      "Raw DICOM headers contain protected patient PII; convert to stripped bitmap first.",
      { ruleId: "DICOM_EGRESS_BLOCK" },
    );
  }
  return [options.raw, 0];
}

export interface InvoiceLineItem {
  readonly sku: string;
  readonly description: string;
  readonly quantity: number;
  readonly unit_price: string;
  readonly subtotal: string;
}

export interface ParsedInvoiceRecord {
  readonly invoice_id: string | null;
  readonly vendor_name: string | null;
  readonly buyer_name: string | null;
  readonly currency: string;
  readonly lines: readonly InvoiceLineItem[];
  readonly net_amount: string | null;
  readonly tax_rate: string | null;
  readonly tax_amount: string | null;
  readonly gross_amount: string | null;
  readonly payment_terms_days: number | null;
  readonly contract_clauses: readonly string[];
}

export function createEmptyInvoiceRecord(): ParsedInvoiceRecord {
  return Object.freeze({
    invoice_id: null,
    vendor_name: null,
    buyer_name: null,
    currency: "CNY",
    lines: Object.freeze([]),
    net_amount: null,
    tax_rate: null,
    tax_amount: null,
    gross_amount: null,
    payment_terms_days: null,
    contract_clauses: Object.freeze([]),
  });
}

const KV_PATTERNS: Readonly<Record<string, RegExp>> = {
  invoice_id: /(?:发票号|Invoice\s*ID|合同编号)\s*[:：]\s*([A-Za-z0-9_-]+)/i,
  vendor_name: /(?:卖方|供应商|Vendor)\s*[:：]\s*([^\n]+)/i,
  buyer_name: /(?:买方|采购方|Buyer)\s*[:：]\s*([^\n]+)/i,
  tax_rate: /(?:税率|Tax\s*Rate)\s*[:：]\s*([0-9.]+)\s*%?/i,
  tax_amount: /(?:税额|Tax\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)/i,
  net_amount: /(?:不含税合计|未税金额|Net\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)/i,
  gross_amount: /(?:价税合计|总金额|Gross\s*Amount)\s*[:：]\s*[¥$]?\s*([0-9.,]+)/i,
  payment_terms_days: /(?:账期|付款周期|Payment\s*Terms)\s*[:：]\s*(\d+)\s*(?:天|days?)?/i,
};

const TABLE_LINE_RE =
  /^\|\s*([A-Za-z0-9_-]+)\s*\|\s*([^|]+?)\s*\|\s*(\d+)\s*\|\s*([0-9.,]+)\s*\|\s*([0-9.,]+)\s*\|$/;

const CLAUSE_KEYWORDS = ["违约", "质保", "验收", "自动续约", "无限责任", "penalty", "warranty"];
const ONE_CENT = Rational.of(1, 100);

const STRICT_DECIMAL_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/;

function normalizeDecimalString(raw: string): string {
  const cleaned = raw.replace(/,/g, "").trim();
  if (!STRICT_DECIMAL_RE.test(cleaned)) {
    throw new SyntaxError(`Invalid decimal amount: ${raw}`);
  }
  // Validate via Rational.fromString so malformed numbers throw synchronously
  Rational.fromString(cleaned);
  return cleaned;
}

function absRational(r: Rational): Rational {
  return r.numerator < 0n ? Rational.of(-r.numerator, r.denominator) : r;
}

export function quantizeTwoDecimals(r: Rational): Rational {
  // Exact banker's rounding (round-half-to-even) to two decimal places (cents)
  const scaled = r.mul(Rational.of(100));
  const num = scaled.numerator;
  const den = scaled.denominator;
  const absNum = num < 0n ? -num : num;
  const quot = absNum / den;
  const rem = absNum % den;
  const rounded =
    rem * 2n > den || (rem * 2n === den && quot % 2n === 1n) ? quot + 1n : quot;
  return Rational.of(num < 0n ? -rounded : rounded, 100n);
}

function formatCents(r: Rational): string {
  const q = quantizeTwoDecimals(r);
  const cents = (q.numerator * 100n) / q.denominator;
  const neg = cents < 0n;
  const absCents = neg ? -cents : cents;
  const whole = absCents / 100n;
  const frac = (absCents % 100n).toString().padStart(2, "0");
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}

function formatDecimalRational(r: Rational): string {
  if (r.denominator === 1n) {
    return r.numerator.toString();
  }
  const num = r.toNumber();
  return String(num);
}

export class DeterministicInvoiceTableParser {
  /**
   * 0-LLM deterministic extractor + exact Rational decimal arithmetic reconciliation.
   */
  public parseText(text: string): [ParsedInvoiceRecord, string[]] {
    const [ok, softReason] = isRealSuccess(text);
    if (!ok) {
      return [createEmptyInvoiceRecord(), [`SOFT_BLOCK:${softReason}`]];
    }

    let invoiceId: string | null = null;
    let vendorName: string | null = null;
    let buyerName: string | null = null;
    let taxRate: string | null = null;
    let taxAmount: string | null = null;
    let netAmount: string | null = null;
    let grossAmount: string | null = null;
    let paymentTermsDays: number | null = null;

    for (const [fieldName, pat] of Object.entries(KV_PATTERNS)) {
      const m = pat.exec(text);
      if (m !== null && m[1] !== undefined) {
        const val = m[1].trim();
        if (fieldName === "tax_amount") {
          try {
            taxAmount = normalizeDecimalString(val);
          } catch {
            // ignore malformed numeric field
          }
        } else if (fieldName === "net_amount") {
          try {
            netAmount = normalizeDecimalString(val);
          } catch {
            // ignore malformed numeric field
          }
        } else if (fieldName === "gross_amount") {
          try {
            grossAmount = normalizeDecimalString(val);
          } catch {
            // ignore malformed numeric field
          }
        } else if (fieldName === "tax_rate") {
          try {
            const norm = normalizeDecimalString(val);
            const r = Rational.fromString(norm);
            taxRate = r.gt(Rational.ONE) ? formatDecimalRational(r.div(Rational.of(100))) : norm;
          } catch {
            // ignore malformed numeric field
          }
        } else if (fieldName === "payment_terms_days") {
          paymentTermsDays = Number.parseInt(val, 10);
        } else if (fieldName === "invoice_id") {
          invoiceId = val;
        } else if (fieldName === "vendor_name") {
          vendorName = val;
        } else if (fieldName === "buyer_name") {
          buyerName = val;
        }
      }
    }

    const lines: InvoiceLineItem[] = [];
    const parseErrors: string[] = [];
    const textLines = text.split(/\r?\n/);
    for (const rawLine of textLines) {
      const m = TABLE_LINE_RE.exec(rawLine.trim());
      if (m !== null) {
        try {
          lines.push(
            Object.freeze({
              sku: m[1]!.trim(),
              description: m[2]!.trim(),
              quantity: Number.parseInt(m[3]!, 10),
              unit_price: normalizeDecimalString(m[4]!),
              subtotal: normalizeDecimalString(m[5]!),
            }),
          );
        } catch {
          parseErrors.push(
            `LINE_AMOUNT_MALFORMED[${lines.length}:${m[1]!.trim()}]: unit_price=${m[4]!} subtotal=${m[5]!}`,
          );
        }
      }
    }

    const clauses = textLines
      .filter((ln) => CLAUSE_KEYWORDS.some((k) => ln.includes(k)))
      .map((ln) => ln.trim());

    const rec: ParsedInvoiceRecord = Object.freeze({
      invoice_id: invoiceId,
      vendor_name: vendorName,
      buyer_name: buyerName,
      currency: "CNY",
      lines: Object.freeze(lines),
      net_amount: netAmount,
      tax_rate: taxRate,
      tax_amount: taxAmount,
      gross_amount: grossAmount,
      payment_terms_days: paymentTermsDays,
      contract_clauses: Object.freeze(clauses),
    });

    const errors = [...parseErrors, ...DeterministicInvoiceTableParser.verifyArithmetic(rec)];
    return [rec, errors];
  }

  public static verifyArithmetic(rec: ParsedInvoiceRecord): string[] {
    const errors: string[] = [];
    let lineSum = Rational.ZERO;
    for (let idx = 0; idx < rec.lines.length; idx += 1) {
      const ln = rec.lines[idx]!;
      const unitR = Rational.fromString(ln.unit_price);
      const subR = Rational.fromString(ln.subtotal);
      const expected = quantizeTwoDecimals(unitR.mul(Rational.of(ln.quantity)));
      if (absRational(expected.sub(subR)).gt(ONE_CENT)) {
        errors.push(
          `LINE_MATH_MISMATCH[${idx}:${ln.sku}]: ${ln.unit_price} * ${ln.quantity} = ${formatCents(expected)} != ${ln.subtotal}`,
        );
      }
      lineSum = lineSum.add(subR);
    }

    if (rec.lines.length > 0 && rec.net_amount !== null) {
      const netR = Rational.fromString(rec.net_amount);
      if (absRational(lineSum.sub(netR)).gt(ONE_CENT)) {
        errors.push(
          `NET_SUM_MISMATCH: sum(lines)=${formatCents(lineSum)} != net_amount=${rec.net_amount}`,
        );
      }
    }

    if (rec.net_amount !== null && rec.tax_amount !== null && rec.gross_amount !== null) {
      const netR = Rational.fromString(rec.net_amount);
      const taxR = Rational.fromString(rec.tax_amount);
      const grossR = Rational.fromString(rec.gross_amount);
      const expectedGross = quantizeTwoDecimals(netR.add(taxR));
      if (absRational(expectedGross.sub(grossR)).gt(ONE_CENT)) {
        errors.push(
          `GROSS_MATH_MISMATCH: net(${rec.net_amount}) + tax(${rec.tax_amount}) = ${formatCents(expectedGross)} != gross(${rec.gross_amount})`,
        );
      }
    }
    return errors;
  }
}
