/**
 * S3 / MinIO BlobSpillStore & MediaAssetStore adapters (Stage 3, zero mandatory npm deps).
 *
 * Accepts any duck-typed async S3 client (`putObject`, `getObject`, `deleteObject`) so
 * production deployments can inject `@aws-sdk/client-s3` or MinIO adapters while unit tests
 * run 100% offline.
 */

import type { BlobSpillStore, MediaAssetStore } from "../../domain/protocols.js";
import { IngestionSecurityError } from "../../ingestion/security.js";

const SAFE_SEGMENT_RE = /^[A-Za-z0-9_.-]{1,128}$/;

function assertSafeSegment(label: string, value: string): string {
  if (!value || !SAFE_SEGMENT_RE.test(value) || value === "." || value === ".." || value.includes("..")) {
    throw new IngestionSecurityError(
      `Invalid ${label} segment '${value}': must match ${SAFE_SEGMENT_RE.source} without '..'.`,
    );
  }
  return value;
}

export interface S3PutObjectInput {
  Bucket: string;
  Key: string;
  Body: Buffer | Uint8Array | string;
  ContentType?: string;
  Metadata?: Record<string, string>;
}

export interface S3GetObjectOutput {
  Body?: Buffer | Uint8Array | string | { transformToByteArray?: () => Promise<Uint8Array> } | null;
  ContentType?: string;
  Metadata?: Record<string, string>;
}

export interface S3ClientLike {
  putObject(params: S3PutObjectInput): Promise<unknown>;
  getObject(params: { Bucket: string; Key: string }): Promise<S3GetObjectOutput | null>;
  deleteObject(params: { Bucket: string; Key: string }): Promise<unknown>;
}

async function bodyToBuffer(body: S3GetObjectOutput["Body"]): Promise<Buffer | null> {
  if (body == null) return null;
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (typeof body.transformToByteArray === "function") {
    return Buffer.from(await body.transformToByteArray());
  }
  return null;
}

export class S3BlobSpillStore implements BlobSpillStore {
  private readonly client: S3ClientLike;
  private readonly bucket: string;
  private readonly prefix: string;

  public constructor(
    client: S3ClientLike,
    options: { bucket: string; prefix?: string },
  ) {
    this.client = client;
    this.bucket = options.bucket;
    this.prefix = (options.prefix ?? "meowrag/spill").replace(/^\/+|\/+$/g, "");
  }

  private objectKey(key: string): string {
    const safe = assertSafeSegment("spillKey", key);
    return this.prefix ? `${this.prefix}/${safe}` : safe;
  }

  public async putSpill(
    key: string,
    content: string,
    options: { ttlSeconds?: number } = {},
  ): Promise<string> {
    const objKey = this.objectKey(key);
    const expiresAt = String(Math.floor(Date.now() / 1000) + (options.ttlSeconds ?? 604800));
    await this.client.putObject({
      Bucket: this.bucket,
      Key: objKey,
      Body: Buffer.from(content, "utf8"),
      ContentType: "text/plain; charset=utf-8",
      Metadata: { expires_at: expiresAt },
    });
    return `s3://${this.bucket}/${objKey}`;
  }

  public async getSpill(
    spillUri: string,
    options: { expectedTenantPrefix?: string | null } = {},
  ): Promise<string | null> {
    const expectedPrefix = this.prefix
      ? `s3://${this.bucket}/${this.prefix}/`
      : `s3://${this.bucket}/`;
    if (!spillUri.startsWith(expectedPrefix)) {
      return null;
    }
    const rawKey = spillUri.slice(expectedPrefix.length);
    if (rawKey.includes("/") || rawKey.includes("\\")) {
      throw new IngestionSecurityError(
        `Invalid spillKey segment '${rawKey}': nested path traversal is forbidden.`,
      );
    }
    const safeKey = assertSafeSegment("spillKey", rawKey);
    if (options.expectedTenantPrefix) {
      const safeTenant = assertSafeSegment("tenantId", options.expectedTenantPrefix);
      if (safeKey !== safeTenant && !safeKey.startsWith(`${safeTenant}_`) && !safeKey.startsWith(`${safeTenant}-`) && !safeKey.startsWith(`${safeTenant}.`)) {
        return null;
      }
    }
    const objKey = this.prefix ? `${this.prefix}/${safeKey}` : safeKey;
    const res = await this.client.getObject({ Bucket: this.bucket, Key: objKey });
    if (!res) return null;
    const expiresRaw = res.Metadata?.["expires_at"];
    if (expiresRaw && Date.now() / 1000 > Number(expiresRaw)) {
      await this.client.deleteObject({ Bucket: this.bucket, Key: objKey });
      return null;
    }
    const buf = await bodyToBuffer(res.Body);
    return buf ? buf.toString("utf8") : null;
  }
}

export class S3MediaAssetStore implements MediaAssetStore {
  private readonly client: S3ClientLike;
  private readonly bucket: string;
  private readonly prefix: string;
  private readonly publicBaseUrl: string | null;

  public constructor(
    client: S3ClientLike,
    options: { bucket: string; prefix?: string; publicBaseUrl?: string | null },
  ) {
    this.client = client;
    this.bucket = options.bucket;
    this.prefix = (options.prefix ?? "meowrag/media").replace(/^\/+|\/+$/g, "");
    this.publicBaseUrl = options.publicBaseUrl ?? null;
  }

  private objectKey(tenantId: string, assetId: string): {
    key: string;
    safeTenant: string;
    safeAsset: string;
  } {
    const safeTenant = assertSafeSegment("tenantId", tenantId);
    const safeAsset = assertSafeSegment("assetId", assetId);
    const key = this.prefix
      ? `${this.prefix}/${safeTenant}/${safeAsset}`
      : `${safeTenant}/${safeAsset}`;
    return { key, safeTenant, safeAsset };
  }

  public async putAsset(
    tenantId: string,
    assetId: string,
    data: Buffer | Uint8Array,
    options: { mimeType?: string; metadata?: Record<string, unknown> } = {},
  ): Promise<[string, string | null]> {
    const { key, safeTenant, safeAsset } = this.objectKey(tenantId, assetId);
    const mimeType = options.mimeType ?? "application/octet-stream";
    const stringMeta: Record<string, string> = {};
    for (const [k, v] of Object.entries(options.metadata ?? {})) {
      stringMeta[k] = String(v);
    }
    await this.client.putObject({
      Bucket: this.bucket,
      Key: key,
      Body: Buffer.from(data),
      ContentType: mimeType,
      Metadata: stringMeta,
    });
    const assetUri = `s3://${this.bucket}/${key}`;
    const publicUrl = this.publicBaseUrl
      ? `${this.publicBaseUrl.replace(/\/+$/, "")}/${encodeURIComponent(safeTenant)}/${encodeURIComponent(safeAsset)}`
      : null;
    return [assetUri, publicUrl];
  }

  public async getAsset(tenantId: string, assetId: string): Promise<[Buffer, string] | null> {
    const { key } = this.objectKey(tenantId, assetId);
    const res = await this.client.getObject({ Bucket: this.bucket, Key: key });
    if (!res) return null;
    const buf = await bodyToBuffer(res.Body);
    if (!buf) return null;
    return [buf, res.ContentType ?? "application/octet-stream"];
  }

  public async deleteAsset(tenantId: string, assetId: string): Promise<boolean> {
    const { key } = this.objectKey(tenantId, assetId);
    await this.client.deleteObject({ Bucket: this.bucket, Key: key });
    return true;
  }
}
