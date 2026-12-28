/**
 * Stage-1 Multimodal & Document Security Ingress Gate:
 * - Magic-byte MIME sniffing (defeats spoofed Content-Type)
 * - Image Decompression Bomb guard (zero-dep JPEG/PNG/WebP header bounds)
 * - Outbound privacy metadata scrubbing (JPEG/PNG/DOCX docProps/PDF xref-preserving + DICOM block)
 * - Dial-time DNS-Pinning SSRF URL fetcher (blocks private/IMDS/3xx/oversize streams)
 * - Streaming Anti-Zip-Bomb & Zip-Slip batch archive unpacker (real post-inflate bytes + ratio + symlink check)
 * - Multimodal cost routing via `MimeAndPageCostRouter`
 */

import {
  type AsyncIpResolver,
  type ImageDimensions,
  type PinnedFetchImpl,
  type PinnedHttpResponse,
  SandboxSecurityError,
  SsrfBlockedError,
  assertSafeImageDimensions,
  pinnedHttpFetch,
  safeExtractZipBytes,
  stripEgressFileMetadata as coreStripEgressFileMetadata,
} from "@meowai/core";

import { PolicyDeniedError } from "../../domain/errors.js";
import {
  MimeAndPageCostRouter,
  type PageProbeResult,
  type PageProbeTuple,
  normalizeMimeType,
} from "../extraction/document-and-vision.js";
import { sanitizeIngressText } from "./sanitizer.js";

const DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

export function sniffMimeType(
  raw: Buffer | Uint8Array,
  options: { declaredMime?: string; filename?: string } = {},
): string {
  const buf = Buffer.from(raw);
  const normDeclared = options.declaredMime
    ? normalizeMimeType(options.declaredMime)
    : "application/octet-stream";
  const lowerFn = (options.filename ?? "").trim().toLowerCase();

  if (
    buf.length >= 132 &&
    buf[128] === 0x44 &&
    buf[129] === 0x49 &&
    buf[130] === 0x43 &&
    buf[131] === 0x4d
  ) {
    return "application/dicom";
  }
  if (normDeclared === "application/dicom" || lowerFn.endsWith(".dcm")) {
    return "application/dicom";
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8) {
    return "image/jpeg";
  }
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  if (buf.length >= 4 && buf.subarray(0, 4).toString("latin1") === "%PDF") {
    return "application/pdf";
  }
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    if (
      normDeclared === DOCX_MIME ||
      lowerFn.endsWith(".docx") ||
      buf.includes(Buffer.from("word/document.xml", "utf8"))
    ) {
      return DOCX_MIME;
    }
    return "application/zip";
  }

  if (normDeclared && normDeclared !== "application/octet-stream") {
    return normDeclared;
  }
  if (lowerFn.endsWith(".pdf")) return "application/pdf";
  if (lowerFn.endsWith(".docx")) return DOCX_MIME;
  if (lowerFn.endsWith(".jpg") || lowerFn.endsWith(".jpeg")) return "image/jpeg";
  if (lowerFn.endsWith(".png")) return "image/png";
  if (lowerFn.endsWith(".webp")) return "image/webp";
  if (lowerFn.endsWith(".zip")) return "application/zip";
  if (lowerFn.endsWith(".md")) return "text/markdown";
  if (lowerFn.endsWith(".csv")) return "text/csv";
  if (lowerFn.endsWith(".json")) return "application/json";
  if (lowerFn.endsWith(".txt")) return "text/plain";
  return normDeclared;
}

export interface PreparedDocumentIngress {
  readonly effective_mime: string;
  readonly cleaned_bytes: Buffer;
  readonly metadata_segments_stripped: number;
  readonly image_dimensions: ImageDimensions | null;
  readonly page_routes: readonly PageProbeResult[];
}

export class SafeIngressGate {
  private readonly costRouter: MimeAndPageCostRouter;
  public readonly max_image_pixels: number;
  public readonly max_image_edge: number;

  public constructor(
    options: {
      costRouter?: MimeAndPageCostRouter | null;
      maxImagePixels?: number;
      maxImageEdge?: number;
    } = {},
  ) {
    this.costRouter = options.costRouter ?? new MimeAndPageCostRouter();
    this.max_image_pixels = options.maxImagePixels ?? 40_000_000;
    this.max_image_edge = options.maxImageEdge ?? 16384;
  }

  public sanitizeText(text: string): string {
    return sanitizeIngressText(text);
  }

  public async fetchUrlSafely(
    url: string,
    options: {
      method?: string;
      headers?: Record<string, string>;
      body?: string | Buffer | Uint8Array;
      allowedDomains?: Iterable<string> | null;
      resolverOverride?: Record<string, string[]>;
      resolver?: AsyncIpResolver | null;
      allowHttpPlain?: boolean;
      timeoutMs?: number;
      maxResponseBytes?: number;
      fetchImpl?: PinnedFetchImpl | null;
    } = {},
  ): Promise<PinnedHttpResponse> {
    try {
      return await pinnedHttpFetch(url, options);
    } catch (err) {
      if (err instanceof SsrfBlockedError) {
        throw new PolicyDeniedError(err.message, { ruleId: "SSRF_BLOCKED" });
      }
      throw err;
    }
  }

  public unpackZipSafely(
    rawZip: Buffer | Uint8Array,
    options: {
      maxMembers?: number;
      maxTotalUncompressedBytes?: number;
      maxSingleFileBytes?: number;
      maxCompressionRatio?: number;
      allowNestedZip?: boolean;
    } = {},
  ): Record<string, Buffer> {
    try {
      return safeExtractZipBytes(rawZip, {
        maxMembers: options.maxMembers ?? 200,
        maxTotalUncompressedBytes: options.maxTotalUncompressedBytes ?? 32 * 1024 * 1024,
        maxSingleFileBytes: options.maxSingleFileBytes ?? 8 * 1024 * 1024,
        maxCompressionRatio: options.maxCompressionRatio ?? 50.0,
        allowNestedZip: options.allowNestedZip ?? false,
      });
    } catch (err) {
      if (err instanceof SandboxSecurityError) {
        throw new PolicyDeniedError(err.message, { ruleId: "ZIP_SECURITY_BLOCKED" });
      }
      throw err;
    }
  }

  public prepareDocumentForExtraction(
    raw: Buffer | Uint8Array,
    options: {
      mimeType?: string;
      filename?: string;
      pageProbes?: readonly PageProbeTuple[] | null;
      strictJpeg?: boolean;
    } = {},
  ): PreparedDocumentIngress {
    const rawBuf = Buffer.from(raw);
    const effectiveMime = sniffMimeType(rawBuf, {
      declaredMime: options.mimeType,
      filename: options.filename,
    });

    let dims: ImageDimensions | null = null;
    try {
      dims = assertSafeImageDimensions(rawBuf, {
        maxPixels: this.max_image_pixels,
        maxEdge: this.max_image_edge,
      });
    } catch (err) {
      throw new PolicyDeniedError(err instanceof Error ? err.message : String(err), {
        ruleId: "IMAGE_DECOMPRESSION_BOMB_BLOCKED",
      });
    }

    let cleanedUint8: Uint8Array;
    let strippedCount: number;
    try {
      [cleanedUint8, strippedCount] = coreStripEgressFileMetadata({
        mimeType: effectiveMime,
        raw: rawBuf,
        filename: options.filename,
        strictJpeg: options.strictJpeg ?? true,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      let ruleId = "EGRESS_METADATA_POLICY_BLOCK";
      if (msg.includes("DICOM")) ruleId = "DICOM_EGRESS_BLOCK";
      else if (msg.includes("JPEG")) ruleId = "MALFORMED_JPEG_EGRESS_BLOCK";
      else if (msg.includes("PNG")) ruleId = "MALFORMED_PNG_EGRESS_BLOCK";
      else if (msg.includes("DOCX")) ruleId = "MALFORMED_DOCX_EGRESS_BLOCK";
      throw new PolicyDeniedError(msg, { ruleId });
    }

    const routes = this.costRouter.routeDocument({
      mimeType: effectiveMime,
      pageProbes: options.pageProbes ?? null,
    });

    return Object.freeze({
      effective_mime: effectiveMime,
      cleaned_bytes: Buffer.from(cleanedUint8),
      metadata_segments_stripped: strippedCount,
      image_dimensions: dims,
      page_routes: Object.freeze(routes),
    });
  }
}
