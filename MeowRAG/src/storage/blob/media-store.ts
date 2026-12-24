/**
 * Binary media asset storage for multimodal document images (Phase D).
 *
 * Provides:
 * - `InMemoryMediaAssetStore`: zero-disk in-memory store for offline tests & demos.
 * - `LocalFileMediaAssetStore`: atomic temp-file + rename local filesystem store
 *   with strict tenant/asset segment validation to prevent path traversal.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { IngestionSecurityError } from "../../ingestion/security.js";
import type { MediaAssetStore } from "../../domain/protocols.js";

const SAFE_SEGMENT_RE = /^[A-Za-z0-9_.-]{1,128}$/;

function assertSafeSegment(label: string, value: string): string {
  if (!value || !SAFE_SEGMENT_RE.test(value) || value === "." || value === ".." || value.includes("..")) {
    throw new IngestionSecurityError(
      `Invalid ${label} segment '${value}': must match ${SAFE_SEGMENT_RE.source} without '..'.`,
    );
  }
  return value;
}

function buildPublicUrl(baseUrl: string | null, tenantId: string, assetId: string): string | null {
  if (!baseUrl) return null;
  const trimmed = baseUrl.replace(/\/+$/, "");
  return `${trimmed}/${encodeURIComponent(tenantId)}/${encodeURIComponent(assetId)}`;
}

interface StoredMemoryAsset {
  data: Buffer;
  mimeType: string;
  metadata: Record<string, unknown>;
}

export class InMemoryMediaAssetStore implements MediaAssetStore {
  private readonly assets = new Map<string, StoredMemoryAsset>();
  private readonly publicBaseUrl: string | null;

  public constructor(options: { publicBaseUrl?: string | null } = {}) {
    this.publicBaseUrl = options.publicBaseUrl ?? null;
  }

  private static makeKey(tenantId: string, assetId: string): string {
    return `${assertSafeSegment("tenantId", tenantId)}\0${assertSafeSegment("assetId", assetId)}`;
  }

  public async putAsset(
    tenantId: string,
    assetId: string,
    data: Buffer | Uint8Array,
    options: { mimeType?: string; metadata?: Record<string, unknown> } = {},
  ): Promise<[string, string | null]> {
    const safeTenant = assertSafeSegment("tenantId", tenantId);
    const safeAsset = assertSafeSegment("assetId", assetId);
    const key = InMemoryMediaAssetStore.makeKey(safeTenant, safeAsset);
    const mimeType = options.mimeType ?? "application/octet-stream";
    this.assets.set(key, {
      data: Buffer.from(data),
      mimeType,
      metadata: { ...(options.metadata ?? {}) },
    });
    const assetUri = `media://memory/${safeTenant}/${safeAsset}`;
    return [assetUri, buildPublicUrl(this.publicBaseUrl, safeTenant, safeAsset)];
  }

  public async getAsset(tenantId: string, assetId: string): Promise<[Buffer, string] | null> {
    const key = InMemoryMediaAssetStore.makeKey(tenantId, assetId);
    const entry = this.assets.get(key);
    if (!entry) return null;
    return [Buffer.from(entry.data), entry.mimeType];
  }

  public async deleteAsset(tenantId: string, assetId: string): Promise<boolean> {
    const key = InMemoryMediaAssetStore.makeKey(tenantId, assetId);
    return this.assets.delete(key);
  }
}

export class LocalFileMediaAssetStore implements MediaAssetStore {
  private readonly rootDir: string;
  private readonly publicBaseUrl: string | null;

  public constructor(rootDir: string, options: { publicBaseUrl?: string | null } = {}) {
    this.rootDir = path.resolve(rootDir);
    this.publicBaseUrl = options.publicBaseUrl ?? null;
    fs.mkdirSync(this.rootDir, { recursive: true });
  }

  private resolveAssetPaths(tenantId: string, assetId: string): {
    tenantDir: string;
    dataPath: string;
    metaPath: string;
    safeTenant: string;
    safeAsset: string;
  } {
    const safeTenant = assertSafeSegment("tenantId", tenantId);
    const safeAsset = assertSafeSegment("assetId", assetId);
    const tenantDir = path.resolve(this.rootDir, safeTenant);
    const dataPath = path.resolve(tenantDir, safeAsset);
    const metaPath = path.resolve(tenantDir, `${safeAsset}.meta.json`);
    const rootPrefix = this.rootDir.endsWith(path.sep) ? this.rootDir : `${this.rootDir}${path.sep}`;
    if (!dataPath.startsWith(rootPrefix) || !metaPath.startsWith(rootPrefix)) {
      throw new IngestionSecurityError("Media asset path escaped configured root directory.");
    }
    return { tenantDir, dataPath, metaPath, safeTenant, safeAsset };
  }

  public async putAsset(
    tenantId: string,
    assetId: string,
    data: Buffer | Uint8Array,
    options: { mimeType?: string; metadata?: Record<string, unknown> } = {},
  ): Promise<[string, string | null]> {
    const { tenantDir, dataPath, metaPath, safeTenant, safeAsset } = this.resolveAssetPaths(
      tenantId,
      assetId,
    );
    fs.mkdirSync(tenantDir, { recursive: true });
    const mimeType = options.mimeType ?? "application/octet-stream";
    const tmpSuffix = `${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const tmpData = `${dataPath}.${tmpSuffix}`;
    const tmpMeta = `${metaPath}.${tmpSuffix}`;

    fs.writeFileSync(tmpData, Buffer.from(data));
    fs.renameSync(tmpData, dataPath);

    const metaPayload = JSON.stringify(
      {
        tenant_id: safeTenant,
        asset_id: safeAsset,
        mime_type: mimeType,
        size_bytes: data.byteLength,
        metadata: options.metadata ?? {},
      },
      null,
      2,
    );
    fs.writeFileSync(tmpMeta, metaPayload, "utf8");
    fs.renameSync(tmpMeta, metaPath);

    const assetUri = `media://local/${safeTenant}/${safeAsset}`;
    return [assetUri, buildPublicUrl(this.publicBaseUrl, safeTenant, safeAsset)];
  }

  public async getAsset(tenantId: string, assetId: string): Promise<[Buffer, string] | null> {
    const { dataPath, metaPath } = this.resolveAssetPaths(tenantId, assetId);
    if (!fs.existsSync(dataPath)) return null;
    const raw = fs.readFileSync(dataPath);
    let mimeType = "application/octet-stream";
    if (fs.existsSync(metaPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(metaPath, "utf8")) as Record<string, unknown>;
        if (typeof parsed.mime_type === "string" && parsed.mime_type) {
          mimeType = parsed.mime_type;
        }
      } catch {
        // Fallback to default mime type if sidecar is corrupt.
      }
    }
    return [raw, mimeType];
  }

  public async deleteAsset(tenantId: string, assetId: string): Promise<boolean> {
    const { dataPath, metaPath } = this.resolveAssetPaths(tenantId, assetId);
    let removed = false;
    if (fs.existsSync(dataPath)) {
      fs.unlinkSync(dataPath);
      removed = true;
    }
    if (fs.existsSync(metaPath)) {
      fs.unlinkSync(metaPath);
    }
    return removed;
  }
}
