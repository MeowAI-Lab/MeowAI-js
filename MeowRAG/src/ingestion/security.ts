/**
 * Ingestion security gates: DNS-Pinning SSRF, Zip-Slip/Bomb, and outbound metadata stripping.
 */

import path from "node:path";
import zlib from "node:zlib";

import {
  SsrfBlockedError,
  isForbiddenIp as coreIsForbiddenIp,
  validateUrlSsrf as coreValidateUrlSsrf,
  validateUrlSsrfAsync as coreValidateUrlSsrfAsync,
  type AsyncIpResolver,
  type SyncIpResolver,
} from "@meowai/core";

import { MeowRAGError } from "../domain/errors.js";

export class IngestionSecurityError extends MeowRAGError {
  public override readonly code = "INGESTION_SECURITY_VIOLATION";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "Uploaded document or URL rejected by ingestion security policy.",
    });
  }
}

export interface PinnedURLTarget {
  readonly url: string;
  readonly hostname: string;
  readonly port: number;
  readonly pinned_ip: string;
}

export function isForbiddenIpBool(ipStr: string): boolean {
  return coreIsForbiddenIp(ipStr)[0];
}

export function validateIngestionUrlSsrf(
  url: string,
  options: {
    allowedHosts?: Iterable<string> | null;
    resolver?: SyncIpResolver | null;
  } = {},
): PinnedURLTarget {
  try {
    const pinned = coreValidateUrlSsrf(url, {
      allowedHosts: options.allowedHosts ?? null,
      resolver: options.resolver ?? null,
    });
    return {
      url,
      hostname: pinned.hostname,
      port: pinned.port,
      pinned_ip: pinned.pinned_ip,
    };
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw new IngestionSecurityError(err.message);
    }
    throw new IngestionSecurityError(err instanceof Error ? err.message : String(err));
  }
}

export const validateUrlSsrf = validateIngestionUrlSsrf;

export async function validateIngestionUrlSsrfAsync(
  url: string,
  options: {
    allowedHosts?: Iterable<string> | null;
    resolver?: AsyncIpResolver | null;
  } = {},
): Promise<PinnedURLTarget> {
  try {
    const pinned = await coreValidateUrlSsrfAsync(url, {
      allowedHosts: options.allowedHosts ?? null,
      resolver: options.resolver ?? null,
    });
    return {
      url,
      hostname: pinned.hostname,
      port: pinned.port,
      pinned_ip: pinned.pinned_ip,
    };
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      throw new IngestionSecurityError(err.message);
    }
    throw new IngestionSecurityError(err instanceof Error ? err.message : String(err));
  }
}

export const validateUrlSsrfAsync = validateIngestionUrlSsrfAsync;

export function safeExtractZipBytes(
  rawZip: Buffer | Uint8Array,
  options: {
    maxFiles?: number;
    maxTotalUncompressedBytes?: number;
    maxSingleFileBytes?: number;
    maxCompressionRatio?: number;
  } = {},
): Record<string, Buffer> {
  const maxFiles = options.maxFiles ?? 100;
  const maxTotal = options.maxTotalUncompressedBytes ?? 20 * 1024 * 1024;
  const maxSingle = options.maxSingleFileBytes ?? 5 * 1024 * 1024;
  const maxRatio = options.maxCompressionRatio ?? 50.0;

  const buf = Buffer.from(rawZip);
  // Locate EOCD
  const minEocd = 22;
  const maxComment = Math.min(buf.length - minEocd, 0xffff);
  let eocdOffset = -1;
  for (let i = buf.length - minEocd; i >= Math.max(0, buf.length - minEocd - maxComment); i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new IngestionSecurityError("Invalid or corrupted ZIP archive.");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  if (totalEntries > maxFiles) {
    throw new IngestionSecurityError(`ZIP exceeds maximum file count (${maxFiles}).`);
  }

  const extracted = Object.create(null) as Record<string, Buffer>;
  let totalBytes = 0;
  let cursor = buf.readUInt32LE(eocdOffset + 16);

  for (let i = 0; i < totalEntries; i += 1) {
    if (cursor + 46 > buf.length || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new IngestionSecurityError("Invalid or corrupted ZIP archive.");
    }
    const cdGpFlag = buf.readUInt16LE(cursor + 8);
    const method = buf.readUInt16LE(cursor + 10);
    const compSize = buf.readUInt32LE(cursor + 20);
    const uncompSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const extAttr = buf.readUInt32LE(cursor + 38);
    const lfhOffset = buf.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > buf.length) {
      throw new IngestionSecurityError("Invalid or truncated ZIP central directory entry.");
    }
    const filename = buf.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    if ((cdGpFlag & 1) !== 0) {
      throw new IngestionSecurityError(`Encrypted ZIP entry blocked: '${filename}'`);
    }

    if (filename.endsWith("/")) continue;

    if (filename.includes("\\") || filename.startsWith("/")) {
      throw new IngestionSecurityError(`Zip-Slip blocked unsafe path: '${filename}'`);
    }
    const parts = filename.split("/");
    if (parts.includes("..") || path.posix.isAbsolute(filename)) {
      throw new IngestionSecurityError(`Zip-Slip blocked traversal path: '${filename}'`);
    }

    const unixMode = (extAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      throw new IngestionSecurityError(`Symlink entry blocked in ZIP: '${filename}'`);
    }

    if (uncompSize > maxSingle) {
      throw new IngestionSecurityError(
        `ZIP entry '${filename}' exceeds single file limit (${maxSingle} bytes).`,
      );
    }
    if (compSize > 0 && uncompSize / compSize > maxRatio) {
      throw new IngestionSecurityError(
        `Zip-Bomb detected: abnormal compression ratio on '${filename}'.`,
      );
    }

    if (lfhOffset + 30 > buf.length || buf.readUInt32LE(lfhOffset) !== 0x04034b50) {
      throw new IngestionSecurityError("Invalid or corrupted ZIP archive.");
    }
    const gpFlag = buf.readUInt16LE(lfhOffset + 6);
    if ((gpFlag & 1) !== 0) {
      throw new IngestionSecurityError(`Encrypted ZIP entry blocked: '${filename}'`);
    }
    const lfhNameLen = buf.readUInt16LE(lfhOffset + 26);
    const lfhExtraLen = buf.readUInt16LE(lfhOffset + 28);
    const dataStart = lfhOffset + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart > buf.length || dataStart + compSize > buf.length) {
      throw new IngestionSecurityError(
        `Invalid or truncated ZIP entry data for '${filename}'.`,
      );
    }
    const rawSlice = buf.subarray(dataStart, dataStart + compSize);

    const allowedForEntry = Math.min(maxSingle, maxTotal - totalBytes);
    let data: Buffer;
    if (method === 0) {
      if (rawSlice.length > allowedForEntry) {
        throw new IngestionSecurityError(
          `Zip-Bomb detected: actual stream exceeds limit for '${filename}'.`,
        );
      }
      data = Buffer.from(rawSlice);
    } else if (method === 8) {
      try {
        data = zlib.inflateRawSync(rawSlice, { maxOutputLength: Math.max(1, allowedForEntry) });
      } catch {
        throw new IngestionSecurityError(
          `Zip-Bomb detected: actual stream exceeds limit for '${filename}'.`,
        );
      }
      if (data.length > allowedForEntry) {
        throw new IngestionSecurityError(
          `Zip-Bomb detected: actual stream exceeds limit for '${filename}'.`,
        );
      }
      if (compSize > 0 && data.length / compSize > maxRatio) {
        throw new IngestionSecurityError(
          `Zip-Bomb detected: actual post-inflate compression ratio exceeds ${maxRatio}x on '${filename}'.`,
        );
      }
    } else {
      throw new IngestionSecurityError(`Unsupported ZIP compression method: ${method}`);
    }

    totalBytes += data.length;
    if (totalBytes > maxTotal) {
      throw new IngestionSecurityError(
        `Zip-Bomb detected: total extracted bytes exceed ${maxTotal}.`,
      );
    }
    extracted[path.posix.normalize(filename)] = data;
  }

  return extracted;
}

const SENSITIVE_PDF_META_PAREN_RE =
  /(\/(?:Author|Creator|Producer|Title|Subject|Keywords)\s*\()((?:\\.|[^\\)])*)(\))/gi;
const SENSITIVE_PDF_META_HEX_RE =
  /(\/(?:Author|Creator|Producer|Title|Subject|Keywords)\s*<)([0-9A-Fa-f\s]*)(>)/gi;
const SENSITIVE_PDF_XMP_RE = /<x:xmpmeta\b[\s\S]*?<\/x:xmpmeta>/gi;

export function stripDocumentMetadata(
  rawBytes: Buffer | Uint8Array,
  options: { filename: string },
): [Buffer, { stripped: boolean }] {
  const buf = Buffer.from(rawBytes);
  const lower = options.filename.toLowerCase();
  const strippedInfo = { stripped: false };

  if (lower.endsWith(".pdf")) {
    const latin = buf.toString("latin1");
    // Space-pad replaced PDF metadata & XMP values to preserve exact byte lengths so PDF `xref` offsets remain valid!
    let cleanedStr = latin.replace(
      SENSITIVE_PDF_META_PAREN_RE,
      (_full, prefix: string, value: string, suffix: string) =>
        `${prefix}${" ".repeat(value.length)}${suffix}`,
    );
    cleanedStr = cleanedStr.replace(
      SENSITIVE_PDF_META_HEX_RE,
      (_full, prefix: string, hexValue: string, suffix: string) => {
        const pairs = Math.floor(hexValue.length / 2);
        const rem = hexValue.length - pairs * 2;
        return `${prefix}${"20".repeat(pairs)}${" ".repeat(rem)}${suffix}`;
      },
    );
    cleanedStr = cleanedStr.replace(SENSITIVE_PDF_XMP_RE, (full) => " ".repeat(full.length));
    const cleaned = Buffer.from(cleanedStr, "latin1");
    strippedInfo.stripped = !cleaned.equals(buf);
    return [cleaned, strippedInfo];
  }

  if (
    (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) &&
    buf.length >= 2 &&
    buf[0] === 0xff &&
    buf[1] === 0xd8
  ) {
    const chunks: Buffer[] = [buf.subarray(0, 2)];
    let idx = 2;
    const n = buf.length;
    while (idx < n) {
      if (buf[idx] !== 0xff) {
        chunks.push(buf.subarray(idx));
        break;
      }
      const markerStart = idx;
      while (idx < n && buf[idx] === 0xff) {
        idx += 1;
      }
      if (idx >= n) {
        chunks.push(buf.subarray(markerStart));
        break;
      }
      const marker = buf[idx]!;
      idx += 1;
      if (marker === 0xda) {
        chunks.push(buf.subarray(markerStart));
        break;
      }
      if (marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
        chunks.push(buf.subarray(markerStart, idx));
        continue;
      }
      if (idx + 2 > n) {
        chunks.push(buf.subarray(markerStart));
        break;
      }
      const segLen = buf.readUInt16BE(idx);
      if (segLen < 2 || idx + segLen > n) {
        chunks.push(buf.subarray(markerStart));
        break;
      }
      const segEnd = idx + segLen;
      if (marker === 0xe1 || marker === 0xfe) {
        strippedInfo.stripped = true;
      } else {
        chunks.push(Buffer.concat([Buffer.from([0xff, marker]), buf.subarray(idx, segEnd)]));
      }
      idx = segEnd;
    }
    return [Buffer.concat(chunks), strippedInfo];
  }

  if (lower.endsWith(".md") || lower.endsWith(".txt")) {
    const text = buf.toString("utf8");
    const cleanedText = text.replace(/^(author|email|creator|internal_reviewer)\s*:.*$/gim, "");
    strippedInfo.stripped = cleanedText !== text;
    return [Buffer.from(cleanedText, "utf8"), strippedInfo];
  }

  return [buf, strippedInfo];
}
