/**
 * M4 Shared Foundation: FIDES Dual-Axis Taint Lattice, Markdown Image Exfil Guard,
 * Untrusted Data Framing, Reviewer Anonymizer & Binary Egress Metadata Stripping.
 */

import { FailClosedPiiRedactor } from "./security.js";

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

const MD_IMAGE_RE = /!\[[^\]]*\]\(([^)]+)\)/g;

export function checkEgressMarkdownImages(text: string): string[] {
  const blocked: string[] = [];
  MD_IMAGE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MD_IMAGE_RE.exec(text)) !== null) {
    const raw = (m[1] ?? "").trim();
    const cleaned =
      raw.startsWith("<") && raw.includes(">")
        ? raw.slice(1, raw.indexOf(">")).trim()
        : (raw.split(/\s+/, 1)[0] ?? "").trim();
    if (/^(?:https?:\/\/|\/\/)/i.test(cleaned)) {
      blocked.push(cleaned);
    }
  }
  return blocked;
}

export function wrapUntrustedData(text: string, source = "external"): string {
  const escaped = text.replaceAll("</untrusted_data>", "&lt;/untrusted_data&gt;");
  return `<untrusted_data source="${source.replace(/[^a-zA-Z0-9._-]/g, "_")}">${escaped}</untrusted_data>`;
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

export function stripEgressFileMetadata(params: {
  mimeType: string;
  raw: Uint8Array;
}): [Uint8Array, number] {
  const raw = params.raw;
  // DICOM magic bytes ("DICM" at offset 128): fail-closed block
  if (
    raw.length >= 132 &&
    raw[128] === 0x44 &&
    raw[129] === 0x49 &&
    raw[130] === 0x43 &&
    raw[131] === 0x4d
  ) {
    throw new Error("DICOM_MEDICAL_IMAGE_BLOCKED_FAIL_CLOSED");
  }
  // JPEG EXIF/XMP/IPTC/COM stripping (APP1=0xE1, APP13=0xED, COM=0xFE)
  if (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xd8) {
    const out: number[] = [0xff, 0xd8];
    let i = 2;
    let stripped = 0;
    while (i < raw.length) {
      if (raw[i] !== 0xff) {
        throw new Error("MALFORMED_JPEG_STREAM_FAIL_CLOSED");
      }
      while (i < raw.length && raw[i] === 0xff) i += 1;
      if (i >= raw.length) throw new Error("TRUNCATED_JPEG_MARKER");
      const marker = raw[i]!;
      i += 1;
      if (marker === 0xd9) {
        out.push(0xff, 0xd9);
        break;
      }
      if (marker === 0xda) {
        out.push(0xff, 0xda);
        for (let k = i; k < raw.length; k += 1) out.push(raw[k]!);
        break;
      }
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        out.push(0xff, marker);
        continue;
      }
      if (i + 2 > raw.length) throw new Error("TRUNCATED_JPEG_SEGMENT_LENGTH");
      const segLen = (raw[i]! << 8) | raw[i + 1]!;
      if (segLen < 2 || i + segLen > raw.length) throw new Error("INVALID_JPEG_SEGMENT_LENGTH");
      const segEnd = i + segLen;
      if (marker === 0xe1 || marker === 0xed || marker === 0xfe) {
        stripped += 1;
      } else {
        out.push(0xff, marker);
        for (let k = i; k < segEnd; k += 1) out.push(raw[k]!);
      }
      i = segEnd;
    }
    return [new Uint8Array(out), stripped];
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
