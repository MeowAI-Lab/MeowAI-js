/**
 * Ingestion security gates: DNS-Pinning SSRF, Zip-Slip/Bomb, Image Bomb & outbound metadata stripping.
 *
 * Delegates canonical primitives to Layer-0 `@meowai/core` while preserving `IngestionSecurityError`
 * envelopes and backward-compatible MeowRAG APIs.
 */

import {
  SandboxSecurityError,
  SsrfBlockedError,
  assertSafeImageDimensions,
  isForbiddenIp as coreIsForbiddenIp,
  safeExtractZipBytes as coreSafeExtractZipBytes,
  stripEgressFileMetadata as coreStripEgressFileMetadata,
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
  try {
    return coreSafeExtractZipBytes(rawZip, {
      maxMembers: options.maxFiles ?? 100,
      maxTotalUncompressedBytes: options.maxTotalUncompressedBytes ?? 20 * 1024 * 1024,
      maxSingleFileBytes: options.maxSingleFileBytes ?? 5 * 1024 * 1024,
      maxCompressionRatio: options.maxCompressionRatio ?? 50.0,
      allowNestedZip: false,
    });
  } catch (err) {
    const msg =
      err instanceof SandboxSecurityError
        ? err.message
        : err instanceof Error
          ? err.message
          : String(err);
    if (msg.includes("ZIP_SLIP")) {
      throw new IngestionSecurityError(`Zip-Slip blocked unsafe path: ${msg}`);
    }
    if (msg.includes("ZIP_BOMB_COMPRESSION_RATIO_EXCEEDED")) {
      throw new IngestionSecurityError(
        `Zip-Bomb detected: actual post-inflate compression ratio exceeded (${msg})`,
      );
    }
    if (msg.includes("ZIP_BOMB")) {
      throw new IngestionSecurityError(`Zip-Bomb detected: ${msg}`);
    }
    if (msg.includes("ZIP_SYMLINK")) {
      throw new IngestionSecurityError(`Symlink entry blocked in ZIP: ${msg}`);
    }
    if (msg.includes("ZIP_ENCRYPTED")) {
      throw new IngestionSecurityError(`Encrypted ZIP entry blocked: ${msg}`);
    }
    throw new IngestionSecurityError(msg);
  }
}

export function stripDocumentMetadata(
  rawBytes: Buffer | Uint8Array,
  options: { filename: string },
): [Buffer, { stripped: boolean }] {
  const buf = Buffer.from(rawBytes);
  try {
    assertSafeImageDimensions(buf);
    const [cleaned, count] = coreStripEgressFileMetadata({
      mimeType: "",
      raw: buf,
      filename: options.filename,
    });
    return [Buffer.from(cleaned), { stripped: count > 0 }];
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new IngestionSecurityError(msg);
  }
}
