/**
 * M4 Shared Foundation: FIDES Dual-Axis Taint Lattice, Markdown Image Exfil Guard,
 * Untrusted Data Framing, Reviewer Anonymizer & Binary Egress Metadata Stripping.
 */

import crypto from "node:crypto";

import { FailClosedPiiRedactor, buildZipArchive, safeExtractZipBytes } from "./security.js";

export enum IntegrityLabel {
  TRUSTED = "TRUSTED",
  UNTRUSTED = "UNTRUSTED",
}

export enum ConfidentialityLabel {
  PUBLIC = "PUBLIC",
  INTERNAL = "INTERNAL",
  SECRET = "SECRET",
}

export interface TaintLabels {
  readonly integrity: IntegrityLabel;
  readonly confidentiality: ConfidentialityLabel;
}

const EXTERNAL_IMG_SCHEME_RE = /^(?:https?:\/\/|\/\/|data:image\/)/i;

function isExternalImageUrl(raw: string): boolean {
  let cleaned = raw.trim();
  if (cleaned.startsWith("<") && cleaned.includes(">")) {
    cleaned = cleaned.slice(1, cleaned.indexOf(">")).trim();
  } else {
    cleaned = (cleaned.split(/\s+/, 1)[0] ?? "").trim();
  }
  cleaned = cleaned.replace(/^['"]|['"]$/g, "");
  // Strip ASCII control characters / whitespace that browsers ignore inside schemes
  const stripped = cleaned.replace(/[\u0000-\u0020]+/g, "");
  if (EXTERNAL_IMG_SCHEME_RE.test(stripped)) return true;
  try {
    const decoded = decodeURIComponent(stripped).replace(/[\u0000-\u0020]+/g, "");
    if (EXTERNAL_IMG_SCHEME_RE.test(decoded)) return true;
  } catch {
    // ignore malformed URI encoding
  }
  return false;
}

export function checkEgressMarkdownImages(text: string): string[] {
  const blocked: string[] = [];
  const seen = new Set<string>();
  const add = (url: string): void => {
    const u = url.trim();
    if (u && !seen.has(u)) {
      seen.add(u);
      blocked.push(u);
    }
  };

  // 1. Inline Markdown images: ![alt](url)
  const inlineRe = /!\[[^\]]*\]\(([^)]+)\)/g;
  let m: RegExpExecArray | null;
  while ((m = inlineRe.exec(text)) !== null) {
    const raw = (m[1] ?? "").trim();
    const cleaned =
      raw.startsWith("<") && raw.includes(">")
        ? raw.slice(1, raw.indexOf(">")).trim()
        : (raw.split(/\s+/, 1)[0] ?? "").trim();
    if (isExternalImageUrl(cleaned)) {
      add(cleaned);
    }
  }

  // 2. Reference-style Markdown images: ![alt][ref] + [ref]: url
  const refDefs = new Map<string, string>();
  const refDefRe = /^\s*\[([^\]]+)\]:\s*(\S+)/gm;
  while ((m = refDefRe.exec(text)) !== null) {
    refDefs.set((m[1] ?? "").trim().toLowerCase(), (m[2] ?? "").trim());
  }
  if (refDefs.size > 0) {
    const refImgRe = /!\[([^\]]*)\](?:\[([^\]]*)\])?/g;
    while ((m = refImgRe.exec(text)) !== null) {
      const refKey = ((m[2] ?? m[1]) ?? "").trim().toLowerCase();
      const target = refDefs.get(refKey);
      if (target && isExternalImageUrl(target)) {
        add(target);
      }
    }
  }

  // 3. HTML <img src=...> / <source srcset=...>
  const htmlImgRe = /<(?:img|source|svg)\b[^>]*(?:src|srcset|xlink:href|href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi;
  while ((m = htmlImgRe.exec(text)) !== null) {
    const attrVal = (m[1] ?? m[2] ?? m[3] ?? "").trim();
    for (const part of attrVal.split(",")) {
      const candidate = (part.trim().split(/\s+/, 1)[0] ?? "").trim();
      if (candidate && isExternalImageUrl(candidate)) {
        add(candidate);
      }
    }
  }

  return blocked;
}

const UNTRUSTED_CLOSE_RE = /<\s*\/\s*untrusted_data(?:\s*-\s*[A-Za-z0-9_-]+)?\s*>/gi;

export function wrapUntrustedData(
  text: string,
  source = "external",
  options: { useNonce?: boolean; nonce?: string | null } = {},
): string {
  const safeSrc = source.replace(/[^a-zA-Z0-9._:-]/g, "_").slice(0, 64);
  const escaped = text.replace(UNTRUSTED_CLOSE_RE, "&lt;/untrusted_data&gt;");
  const useNonce = options.useNonce ?? true;
  if (useNonce) {
    const cleaned = options.nonce ? options.nonce.replace(/[^a-fA-F0-9]/g, "") : "";
    const tok = cleaned || crypto.randomBytes(16).toString("hex");
    const tag = `untrusted_data-${tok}`;
    return `<${tag} source="${safeSrc}">\n${escaped}\n</${tag}>`;
  }
  return `<untrusted_data source="${safeSrc}">\n${escaped}\n</untrusted_data>`;
}

export function anonymizeForHumanReviewer(
  value: unknown,
  redactor = new FailClosedPiiRedactor(),
): unknown {
  if (typeof value === "string") {
    return redactor.redact(value).redacted_text;
  }
  if (Array.isArray(value)) {
    return value.map((item) => anonymizeForHumanReviewer(item, redactor));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = anonymizeForHumanReviewer(v, redactor);
    }
    return out;
  }
  return value;
}

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_METADATA_CHUNKS = new Set(["tEXt", "zTXt", "iTXt", "eXIf"]);
const DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const JPEG_SOF_MARKERS = new Set([
  0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf,
]);

export interface ImageDimensions {
  readonly format: "png" | "jpeg" | "webp";
  readonly width: number;
  readonly height: number;
  readonly pixel_count: number;
}

function startsWithBytes(raw: Uint8Array, prefix: Uint8Array): boolean {
  if (raw.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (raw[i] !== prefix[i]) return false;
  }
  return true;
}

export function inspectImageDimensions(raw: Uint8Array): ImageDimensions | null {
  const buf = Buffer.from(raw);
  if (buf.length >= 24 && startsWithBytes(buf, PNG_SIG) && buf.subarray(12, 16).toString("ascii") === "IHDR") {
    const width = buf.readUInt32BE(16);
    const height = buf.readUInt32BE(20);
    return { format: "png", width, height, pixel_count: width * height };
  }

  if (buf.length >= 4 && buf[0] === 0xff && buf[1] === 0xd8) {
    let i = 2;
    const n = buf.length;
    while (i < n) {
      if (buf[i] !== 0xff) return null;
      while (i < n && buf[i] === 0xff) i += 1;
      if (i >= n) return null;
      const marker = buf[i]!;
      i += 1;
      if (marker === 0xd9 || marker === 0xda) return null;
      if (marker === 0x01 || marker === 0xd8 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (i + 2 > n) return null;
      const segLen = buf.readUInt16BE(i);
      if (segLen < 2 || i + segLen > n) return null;
      if (JPEG_SOF_MARKERS.has(marker)) {
        if (segLen < 7) return null;
        const height = buf.readUInt16BE(i + 3);
        const width = buf.readUInt16BE(i + 5);
        return { format: "jpeg", width, height, pixel_count: width * height };
      }
      i += segLen;
    }
    return null;
  }

  if (
    buf.length >= 30 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    const chunkType = buf.subarray(12, 16).toString("ascii");
    if (chunkType === "VP8X" && buf.length >= 30) {
      const width = 1 + (buf[24]! | (buf[25]! << 8) | (buf[26]! << 16));
      const height = 1 + (buf[27]! | (buf[28]! << 8) | (buf[29]! << 16));
      return { format: "webp", width, height, pixel_count: width * height };
    }
    if (chunkType === "VP8 " && buf.length >= 30 && buf[23] === 0x9d && buf[24] === 0x01 && buf[25] === 0x2a) {
      const width = buf.readUInt16LE(26) & 0x3fff;
      const height = buf.readUInt16LE(28) & 0x3fff;
      return { format: "webp", width, height, pixel_count: width * height };
    }
    if (chunkType === "VP8L" && buf.length >= 25 && buf[20] === 0x2f) {
      const bits = buf.readUInt32LE(21);
      const width = (bits & 0x3fff) + 1;
      const height = ((bits >>> 14) & 0x3fff) + 1;
      return { format: "webp", width, height, pixel_count: width * height };
    }
  }

  return null;
}

export function assertSafeImageDimensions(
  raw: Uint8Array,
  options: { maxPixels?: number; maxEdge?: number } = {},
): ImageDimensions | null {
  const maxPixels = options.maxPixels ?? 40_000_000;
  const maxEdge = options.maxEdge ?? 16384;
  const dims = inspectImageDimensions(raw);
  if (!dims) return null;
  if (
    dims.width <= 0 ||
    dims.height <= 0 ||
    dims.width > maxEdge ||
    dims.height > maxEdge ||
    dims.pixel_count > maxPixels
  ) {
    throw new Error(
      `IMAGE_DECOMPRESSION_BOMB_BLOCKED:${dims.format}:${dims.width}x${dims.height}(max_pixels=${maxPixels},max_edge=${maxEdge})`,
    );
  }
  return dims;
}

function stripPngMetadata(raw: Uint8Array): [Uint8Array, number] {
  if (!startsWithBytes(raw, PNG_SIG)) {
    throw new Error("EGRESS_MALFORMED_PNG_BLOCKED");
  }
  const chunks: Uint8Array[] = [PNG_SIG];
  let i = PNG_SIG.length;
  let stripped = 0;
  let sawIend = false;
  while (i < raw.length) {
    if (i + 12 > raw.length) {
      throw new Error("EGRESS_MALFORMED_PNG_BLOCKED");
    }
    const len =
      (((raw[i]! << 24) >>> 0) | (raw[i + 1]! << 16) | (raw[i + 2]! << 8) | raw[i + 3]!) >>> 0;
    const type = String.fromCharCode(raw[i + 4]!, raw[i + 5]!, raw[i + 6]!, raw[i + 7]!);
    const end = i + 12 + len;
    if (end > raw.length) {
      throw new Error("EGRESS_MALFORMED_PNG_BLOCKED");
    }
    if (PNG_METADATA_CHUNKS.has(type)) {
      stripped += 1;
    } else {
      chunks.push(raw.subarray(i, end));
    }
    if (type === "IEND") {
      sawIend = true;
      break;
    }
    i = end;
  }
  if (!sawIend) {
    throw new Error("EGRESS_MALFORMED_PNG_BLOCKED");
  }
  const totalLen = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return [out, stripped];
}

const PDF_META_KEYS = new Set(["Author", "Creator", "Producer", "Subject", "Keywords", "Title"]);

function blankBalancedPdfMetaPreserveLen(latin: string): [string, number] {
  const out: string[] = [];
  let count = 0;
  let i = 0;
  const n = latin.length;
  const keyRe = /\/(Author|Creator|Producer|Subject|Keywords|Title)(\s*)(\(|<)/g;

  while (i < n) {
    keyRe.lastIndex = i;
    const m = keyRe.exec(latin);
    if (!m) {
      out.push(latin.slice(i));
      break;
    }
    const key = m[1]!;
    const ws = m[2]!;
    const delim = m[3]!;
    if (!PDF_META_KEYS.has(key)) {
      out.push(latin.slice(i, m.index + m[0].length));
      i = m.index + m[0].length;
      continue;
    }
    if (delim === "(") {
      const valStart = m.index + m[0].length;
      let j = valStart;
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
        const innerLen = j - 1 - valStart;
        out.push(latin.slice(i, valStart));
        out.push(" ".repeat(innerLen));
        out.push(")");
        if (innerLen > 0) count += 1;
        i = j;
        continue;
      }
    } else if (delim === "<" && latin[m.index + m[0].length] !== "<") {
      const valStart = m.index + m[0].length;
      const endHex = latin.indexOf(">", valStart);
      if (endHex !== -1) {
        const innerLen = endHex - valStart;
        const pairs = Math.floor(innerLen / 2);
        const rem = innerLen - pairs * 2;
        out.push(latin.slice(i, m.index));
        out.push(`/${key}${ws}<${"20".repeat(pairs)}${" ".repeat(rem)}>`);
        if (innerLen > 0) count += 1;
        i = endHex + 1;
        continue;
      }
    }
    out.push(latin.slice(i, m.index + m[0].length));
    i = m.index + m[0].length;
  }
  return [out.join(""), count];
}

function stripPdfMetadata(raw: Uint8Array): [Uint8Array, number] {
  if (raw.length < 4 || Buffer.from(raw.subarray(0, 4)).toString("latin1") !== "%PDF") {
    return [new Uint8Array(raw), 0];
  }
  const original = Buffer.from(raw).toString("latin1");
  // Strict equal-length in-place blanking preserves PDF `xref` byte offsets!
  const [afterMeta, metaCount] = blankBalancedPdfMetaPreserveLen(original);
  let count = metaCount;

  const replaceAnnots = (match: string): string => {
    const base = "/Annots []";
    if (match.length <= base.length) return match;
    count += 1;
    return base + " ".repeat(match.length - base.length);
  };

  const cleaned = afterMeta
    .replace(/<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/gi, (match) => {
      count += 1;
      return " ".repeat(match.length);
    })
    .replace(/\/Metadata\s+\d+\s+\d+\s+R/g, (match) => {
      count += 1;
      return " ".repeat(match.length);
    })
    .replace(/\/Annots\s*\[[^\]]*\]/g, replaceAnnots)
    .replace(/\/Annots\s+\d+\s+\d+\s+R/g, replaceAnnots);

  return [new Uint8Array(Buffer.from(cleaned, "latin1")), count];
}

function isDocxZipBytes(raw: Uint8Array): boolean {
  if (raw.length < 4 || raw[0] !== 0x50 || raw[1] !== 0x4b || raw[2] !== 0x03 || raw[3] !== 0x04) {
    return false;
  }
  return Buffer.from(raw).includes(Buffer.from("word/document.xml", "utf8"));
}

function stripDocxMetadata(raw: Uint8Array): [Uint8Array, number] {
  let entries: Record<string, Buffer>;
  try {
    entries = safeExtractZipBytes(raw, {
      maxMembers: 2000,
      maxTotalUncompressedBytes: 64 * 1024 * 1024,
      maxSingleFileBytes: 16 * 1024 * 1024,
      maxCompressionRatio: 100.0,
      allowNestedZip: false,
    });
  } catch (err) {
    throw new Error(
      `EGRESS_MALFORMED_DOCX_BLOCKED:${err instanceof Error ? err.message : String(err)}`,
    );
  }
  let stripped = 0;
  const kept: Record<string, Buffer> = Object.create(null) as Record<string, Buffer>;
  for (const [name, content] of Object.entries(entries)) {
    const norm = name.replaceAll("\\", "/").toLowerCase();
    if (norm.startsWith("docprops/") && norm.endsWith(".xml")) {
      stripped += 1;
      continue;
    }
    kept[name] = content;
  }
  if (stripped === 0) {
    return [new Uint8Array(raw), 0];
  }
  return [new Uint8Array(buildZipArchive(kept)), stripped];
}

function stripJpegSegments(raw: Uint8Array, strictJpeg = true): [Uint8Array, number] {
  if (raw.length < 2 || raw[0] !== 0xff || raw[1] !== 0xd8) {
    throw new Error("MALFORMED_JPEG_STREAM_FAIL_CLOSED");
  }
  const chunks: Uint8Array[] = [new Uint8Array([0xff, 0xd8])];
  let i = 2;
  let stripped = 0;
  const n = raw.length;
  while (i < n) {
    if (raw[i] !== 0xff) {
      if (strictJpeg) {
        throw new Error("MALFORMED_JPEG_STREAM_FAIL_CLOSED");
      }
      chunks.push(raw.subarray(i));
      break;
    }
    while (i < n && raw[i] === 0xff) i += 1;
    if (i >= n) {
      if (strictJpeg) throw new Error("TRUNCATED_JPEG_MARKER");
      break;
    }
    const marker = raw[i]!;
    i += 1;
    if (marker === 0xd9) {
      chunks.push(new Uint8Array([0xff, 0xd9]));
      // Strip any hidden metadata/trailer bytes appended after EOI (0xFFD9)
      if (i < n) {
        stripped += 1;
      }
      break;
    }
    if (marker === 0xda) {
      // Start of Scan (SOS): preserve header + entropy-coded data and continue scanning for multi-scan/post-EOI
      chunks.push(new Uint8Array([0xff, 0xda]));
      if (i + 2 <= n) {
        const sosLen = (raw[i]! << 8) | raw[i + 1]!;
        if (sosLen >= 2 && i + sosLen <= n) {
          chunks.push(raw.subarray(i, i + sosLen));
          i += sosLen;
        }
      }
      const scanStart = i;
      let nextMarkerPos = n;
      while (i < n) {
        if (raw[i] !== 0xff) {
          i += 1;
          continue;
        }
        const ffPos = i;
        while (i < n && raw[i] === 0xff) i += 1;
        if (i >= n) break;
        const b = raw[i]!;
        if (b === 0x00 || (b >= 0xd0 && b <= 0xd7)) {
          i += 1;
          continue;
        }
        nextMarkerPos = ffPos;
        i = ffPos;
        break;
      }
      if (nextMarkerPos > scanStart) {
        chunks.push(raw.subarray(scanStart, nextMarkerPos));
      }
      continue;
    }
    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      chunks.push(new Uint8Array([0xff, marker]));
      continue;
    }
    if (i + 2 > n) {
      if (strictJpeg) throw new Error("TRUNCATED_JPEG_SEGMENT_LENGTH");
      break;
    }
    const segLen = (raw[i]! << 8) | raw[i + 1]!;
    if (segLen < 2 || i + segLen > n) {
      if (strictJpeg) throw new Error("INVALID_JPEG_SEGMENT_LENGTH");
      break;
    }
    const segEnd = i + segLen;
    if (marker === 0xe1 || marker === 0xed || marker === 0xfe) {
      stripped += 1;
    } else {
      chunks.push(new Uint8Array([0xff, marker]));
      chunks.push(raw.subarray(i, segEnd));
    }
    i = segEnd;
  }
  const totalLen = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(totalLen);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return [out, stripped];
}

export function stripEgressFileMetadata(params: {
  mimeType: string;
  raw: Uint8Array;
  filename?: string;
  strictJpeg?: boolean;
}): [Uint8Array, number] {
  const raw = params.raw;
  const strictJpeg = params.strictJpeg ?? true;
  const lowMime = (params.mimeType.split(";")[0] ?? "").trim().toLowerCase();
  const lowerFn = (params.filename ?? "").trim().toLowerCase();
  // DICOM magic bytes ("DICM" at offset 128) or MIME: fail-closed block
  if (
    lowMime === "application/dicom" ||
    (raw.length >= 132 &&
      raw[128] === 0x44 &&
      raw[129] === 0x49 &&
      raw[130] === 0x43 &&
      raw[131] === 0x4d)
  ) {
    throw new Error("DICOM_MEDICAL_IMAGE_BLOCKED_FAIL_CLOSED");
  }
  if (
    lowMime === "image/jpeg" ||
    lowMime === "image/jpg" ||
    lowerFn.endsWith(".jpg") ||
    lowerFn.endsWith(".jpeg") ||
    (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xd8)
  ) {
    return stripJpegSegments(raw, strictJpeg);
  }
  if (lowMime === "image/png" || lowerFn.endsWith(".png") || startsWithBytes(raw, PNG_SIG)) {
    return stripPngMetadata(raw);
  }
  if (
    lowMime === "application/pdf" ||
    lowerFn.endsWith(".pdf") ||
    (raw.length >= 4 && Buffer.from(raw.subarray(0, 4)).toString("latin1") === "%PDF")
  ) {
    return stripPdfMetadata(raw);
  }
  if (lowMime === DOCX_MIME || lowerFn.endsWith(".docx") || isDocxZipBytes(raw)) {
    return stripDocxMetadata(raw);
  }
  if (
    (lowMime === "text/markdown" || lowMime === "text/plain" || lowMime === "") &&
    (lowerFn.endsWith(".md") || lowerFn.endsWith(".txt"))
  ) {
    const text = Buffer.from(raw).toString("utf8");
    let count = 0;
    const cleaned = text.replace(/^(author|email|creator|internal_reviewer)\s*:.*$/gim, () => {
      count += 1;
      return "";
    });
    return [new Uint8Array(Buffer.from(cleaned, "utf8")), count];
  }
  return [new Uint8Array(raw), 0];
}

export class FidesTaintGuard {
  private current: TaintLabels = {
    integrity: IntegrityLabel.TRUSTED,
    confidentiality: ConfidentialityLabel.PUBLIC,
  };
  private readonly userMentionedUrls = new Set<string>();

  public get state(): TaintLabels {
    return this.current;
  }

  public recordUserText(text: string): void {
    const urls = text.match(/https?:\/\/[^\s"'<>)]+/gi) ?? [];
    for (const u of urls) this.userMentionedUrls.add(u);
  }

  public absorb(other: TaintLabels): TaintLabels {
    const integrity =
      this.current.integrity === IntegrityLabel.UNTRUSTED ||
      other.integrity === IntegrityLabel.UNTRUSTED
        ? IntegrityLabel.UNTRUSTED
        : IntegrityLabel.TRUSTED;
    const rank = { PUBLIC: 0, INTERNAL: 1, SECRET: 2 } as const;
    const confidentiality =
      rank[other.confidentiality] > rank[this.current.confidentiality]
        ? other.confidentiality
        : this.current.confidentiality;
    this.current = { integrity, confidentiality };
    return this.current;
  }

  public checkEgressAllowed(params: { targetUrl?: string | null; text?: string }): {
    allowed: boolean;
    reason: string;
  } {
    if (params.text && checkEgressMarkdownImages(params.text).length > 0) {
      return { allowed: false, reason: "EXTERNAL_MARKDOWN_IMAGE_EXFIL_BLOCKED" };
    }
    const lethalTrifecta =
      this.current.integrity === IntegrityLabel.UNTRUSTED &&
      this.current.confidentiality !== ConfidentialityLabel.PUBLIC;
    if (lethalTrifecta && params.targetUrl && !this.userMentionedUrls.has(params.targetUrl)) {
      return {
        allowed: false,
        reason: `FIDES_LETHAL_TRIFECTA_BLOCKED:${params.targetUrl}`,
      };
    }
    return { allowed: true, reason: "ok" };
  }
}
