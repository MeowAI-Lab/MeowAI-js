/**
 * Engine 1A: Deterministic-first document routing, Path A absolute-pixel crop, EXIF/PDF strip & invoice math.
 */

import {
  Rational,
  VisionCropValidationError as CoreVisionCropError,
  computeServerResizedSize as coreComputeServerResizedSize,
  estimateVitTokens as coreEstimateVitTokens,
  mapCropToOriginal as coreMapCropToOriginal,
  stripEgressFileMetadata as coreStripEgressFileMetadata,
} from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError } from "../../domain/errors.js";

export type ExtractionTier = "flash_text" | "basic_table_ocr" | "vlm_crop" | "vlm_full_page";

const SOFT_BLOCK_PATTERNS: readonly RegExp[] = [
  /\bcaptcha\b/i,
  /\bcloudflare\b/i,
  /\baccess\s+denied\b/i,
  /\bverify\s+you\s+are\s+human\b/i,
  /\b403\s+forbidden\b/i,
];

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
  return coreEstimateVitTokens(width, height, patchSize);
}

export function computeServerResizedSize(
  width: number,
  height: number,
  options: { maxEdge?: number; maxTokens?: number; patchSize?: number } = {},
): [number, number] {
  if (width <= 0 || height <= 0) {
    throw new RangeError("Image dimensions must be positive");
  }
  const [w, h] = coreComputeServerResizedSize(width, height, options);
  return [w, h];
}

export function mapCropToOriginal(options: {
  cropBoxAbs: readonly [number, number, number, number];
  resizedDims: readonly [number, number];
  originalDims: readonly [number, number];
}): [number, number, number, number] {
  const [x1, y1, x2, y2] = options.cropBoxAbs;
  const [rw, rh] = options.resizedDims;
  if (x1 === 0 && y1 === 0 && x2 === 1 && y2 === 1 && (rw > 1 || rh > 1)) {
    throw new TerminalBusinessError(
      "Normalized [0,1] float crop coordinates are FORBIDDEN; use absolute pixels aligned to resized_dims.",
      { errorCode: "NORMALIZED_COORDS_FORBIDDEN" },
    );
  }
  try {
    const [ox1, oy1, ox2, oy2] = coreMapCropToOriginal(options);
    return [ox1, oy1, ox2, oy2];
  } catch (err) {
    if (err instanceof CoreVisionCropError) {
      throw new TerminalBusinessError(err.message, { errorCode: err.errorCode });
    }
    throw err;
  }
}

export function injectVlmPlaceholderText(userText: string): string {
  return userText.trim()
    ? userText
    : "Inspect the attached image and return the requested structured output.";
}

function mapMetadataError(err: unknown): PolicyDeniedError {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes("DICOM")) {
    return new PolicyDeniedError(
      "Raw DICOM headers contain protected patient PII; convert to stripped bitmap first.",
      { ruleId: "DICOM_EGRESS_BLOCK" },
    );
  }
  if (msg.includes("JPEG")) {
    return new PolicyDeniedError(msg, { ruleId: "MALFORMED_JPEG_EGRESS_BLOCK" });
  }
  if (msg.includes("PNG")) {
    return new PolicyDeniedError(msg, { ruleId: "MALFORMED_PNG_EGRESS_BLOCK" });
  }
  if (msg.includes("DOCX")) {
    return new PolicyDeniedError(msg, { ruleId: "MALFORMED_DOCX_EGRESS_BLOCK" });
  }
  return new PolicyDeniedError(msg, { ruleId: "EGRESS_METADATA_POLICY_BLOCK" });
}

export function stripJpegExifAndComments(
  raw: Buffer,
  options: { strictJpeg?: boolean } = {},
): [Buffer, number] {
  if (raw.length < 4 || raw[0] !== 0xff || raw[1] !== 0xd8) {
    throw new PolicyDeniedError(
      "Invalid JPEG magic header (expected SOI 0xFF 0xD8); refusing fail-open passthrough.",
      { ruleId: "MALFORMED_JPEG_EGRESS_BLOCK" },
    );
  }
  try {
    const [cleaned, count] = coreStripEgressFileMetadata({
      mimeType: "image/jpeg",
      raw,
      strictJpeg: options.strictJpeg ?? true,
    });
    return [Buffer.from(cleaned), count];
  } catch (err) {
    throw mapMetadataError(err);
  }
}

export function stripPdfMetadataAnnotations(raw: Buffer): [Buffer, number] {
  const searchWindow = raw.subarray(0, Math.min(raw.length, 1024));
  const pdfIdx = searchWindow.indexOf("%PDF-", 0, "latin1");
  if (pdfIdx < 0) {
    throw new PolicyDeniedError(
      "Invalid PDF magic header (%PDF- not found within first 1024 bytes); refusing fail-open passthrough.",
      { ruleId: "MALFORMED_PDF_EGRESS_BLOCK" },
    );
  }
  const normalizedRaw = pdfIdx > 0 ? raw.subarray(pdfIdx) : raw;
  try {
    const [cleaned, count] = coreStripEgressFileMetadata({
      mimeType: "application/pdf",
      raw: normalizedRaw,
    });
    return [Buffer.from(cleaned), count + (pdfIdx > 0 ? 1 : 0)];
  } catch (err) {
    throw mapMetadataError(err);
  }
}

export function stripEgressFileMetadata(options: {
  mimeType: string;
  raw: Buffer;
  filename?: string;
  strictJpeg?: boolean;
}): [Buffer, number] {
  const normMime = normalizeMimeType(options.mimeType);
  if (normMime === "application/pdf") {
    return stripPdfMetadataAnnotations(options.raw);
  }
  if (normMime === "image/jpeg" || normMime === "image/jpg") {
    return stripJpegExifAndComments(options.raw, { strictJpeg: options.strictJpeg ?? true });
  }
  try {
    const [cleaned, count] = coreStripEgressFileMetadata({
      mimeType: options.mimeType,
      raw: options.raw,
      filename: options.filename,
      strictJpeg: options.strictJpeg ?? true,
    });
    return [Buffer.from(cleaned), count];
  } catch (err) {
    throw mapMetadataError(err);
  }
}

export interface InvoiceLineItem {
  readonly sku: string;
  readonly description: string;
  readonly quantity: number;
  readonly quantity_raw?: string;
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
  tax_rate: /(?:税率|Tax\s*Rate)\s*[:：]\s*([0-9.]+)\s*(%?)/i,
  tax_amount: /(?:税额|Tax\s*Amount)\s*[:：]\s*[¥$]?\s*(-?[0-9.,]+)/i,
  net_amount: /(?:不含税合计|未税金额|Net\s*Amount)\s*[:：]\s*[¥$]?\s*(-?[0-9.,]+)/i,
  gross_amount: /(?:价税合计|总金额|Gross\s*Amount)\s*[:：]\s*[¥$]?\s*(-?[0-9.,]+)/i,
  payment_terms_days: /(?:账期|付款周期|Payment\s*Terms)\s*[:：]\s*(\d+)\s*(?:天|days?)?/i,
};

const TABLE_LINE_RE =
  /^\|\s*([A-Za-z0-9_-]+)\s*\|\s*([^|]+?)\s*\|\s*(-?[0-9.,]+)\s*\|\s*(-?[0-9.,]+)\s*\|\s*(-?[0-9.,]+)\s*\|$/;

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
  let d = r.denominator;
  let twos = 0;
  let fives = 0;
  while (d % 2n === 0n) {
    d /= 2n;
    twos += 1;
  }
  while (d % 5n === 0n) {
    d /= 5n;
    fives += 1;
  }
  if (d === 1n) {
    const scale = Math.max(twos, fives);
    const neg = r.numerator < 0n;
    const absNum = neg ? -r.numerator : r.numerator;
    const scaled = (absNum * 10n ** BigInt(scale)) / r.denominator;
    const raw = scaled.toString().padStart(scale + 1, "0");
    const intPart = raw.slice(0, raw.length - scale);
    const fracPart = raw.slice(raw.length - scale).replace(/0+$/, "");
    return `${neg ? "-" : ""}${fracPart ? `${intPart}.${fracPart}` : intPart}`;
  }
  return r.toString();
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

    const parseErrors: string[] = [];

    for (const [fieldName, pat] of Object.entries(KV_PATTERNS)) {
      const m = pat.exec(text);
      if (m !== null && m[1] !== undefined) {
        const val = m[1].trim();
        if (fieldName === "tax_amount") {
          try {
            taxAmount = normalizeDecimalString(val);
          } catch {
            parseErrors.push(`FIELD_AMOUNT_MALFORMED[tax_amount]: ${val}`);
          }
        } else if (fieldName === "net_amount") {
          try {
            netAmount = normalizeDecimalString(val);
          } catch {
            parseErrors.push(`FIELD_AMOUNT_MALFORMED[net_amount]: ${val}`);
          }
        } else if (fieldName === "gross_amount") {
          try {
            grossAmount = normalizeDecimalString(val);
          } catch {
            parseErrors.push(`FIELD_AMOUNT_MALFORMED[gross_amount]: ${val}`);
          }
        } else if (fieldName === "tax_rate") {
          try {
            const norm = normalizeDecimalString(val);
            const r = Rational.fromString(norm);
            const hasPercentSign = m[2] === "%";
            taxRate =
              hasPercentSign || r.gt(Rational.ONE)
                ? formatDecimalRational(r.div(Rational.of(100)))
                : norm;
          } catch {
            parseErrors.push(`FIELD_AMOUNT_MALFORMED[tax_rate]: ${val}`);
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
    const textLines = text.split(/\r?\n/);
    for (const rawLine of textLines) {
      const m = TABLE_LINE_RE.exec(rawLine.trim());
      if (m !== null) {
        try {
          const qtyStr = normalizeDecimalString(m[3]!);
          lines.push(
            Object.freeze({
              sku: m[1]!.trim(),
              description: m[2]!.trim(),
              quantity: Number(qtyStr),
              quantity_raw: qtyStr,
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

  public static verifyArithmetic(
    rec: ParsedInvoiceRecord,
    options: { tolerance?: Rational } = {},
  ): string[] {
    const errors: string[] = [];
    const tol = options.tolerance ?? ONE_CENT;
    let lineSum = Rational.ZERO;
    for (let idx = 0; idx < rec.lines.length; idx += 1) {
      const ln = rec.lines[idx]!;
      const unitR = Rational.fromString(ln.unit_price);
      const qtyR = Rational.fromString(ln.quantity_raw ?? String(ln.quantity));
      const subR = Rational.fromString(ln.subtotal);
      const expected = quantizeTwoDecimals(unitR.mul(qtyR));
      if (absRational(expected.sub(subR)).gt(tol)) {
        errors.push(
          `LINE_MATH_MISMATCH[${idx}:${ln.sku}]: ${ln.unit_price} * ${ln.quantity} = ${formatCents(expected)} != ${ln.subtotal}`,
        );
      }
      lineSum = lineSum.add(subR);
    }

    if (rec.lines.length > 0 && rec.net_amount === null && rec.gross_amount === null) {
      errors.push("MISSING_SUMMARY_TOTALS: line items parsed without net_amount or gross_amount.");
    }

    if (rec.lines.length > 0 && rec.net_amount !== null) {
      const netR = Rational.fromString(rec.net_amount);
      if (absRational(lineSum.sub(netR)).gt(tol)) {
        errors.push(
          `NET_SUM_MISMATCH: sum(lines)=${formatCents(lineSum)} != net_amount=${rec.net_amount}`,
        );
      }
    }

    if (rec.net_amount !== null && rec.tax_rate !== null && rec.tax_amount !== null) {
      const netR = Rational.fromString(rec.net_amount);
      const rateR = Rational.fromString(rec.tax_rate);
      const taxR = Rational.fromString(rec.tax_amount);
      const expectedTax = quantizeTwoDecimals(netR.mul(rateR));
      if (absRational(expectedTax.sub(taxR)).gt(tol)) {
        errors.push(
          `TAX_RATE_MATH_MISMATCH: net(${rec.net_amount}) * tax_rate(${rec.tax_rate}) = ${formatCents(expectedTax)} != tax(${rec.tax_amount})`,
        );
      }
    }

    if (rec.net_amount !== null && rec.tax_amount !== null && rec.gross_amount !== null) {
      const netR = Rational.fromString(rec.net_amount);
      const taxR = Rational.fromString(rec.tax_amount);
      const grossR = Rational.fromString(rec.gross_amount);
      const expectedGross = quantizeTwoDecimals(netR.add(taxR));
      if (absRational(expectedGross.sub(grossR)).gt(tol)) {
        errors.push(
          `GROSS_MATH_MISMATCH: net(${rec.net_amount}) + tax(${rec.tax_amount}) = ${formatCents(expectedGross)} != gross(${rec.gross_amount})`,
        );
      }
    }
    return errors;
  }
}
