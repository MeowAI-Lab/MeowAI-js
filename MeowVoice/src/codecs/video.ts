/**
 * Low-FPS multimodal video frame sampler with pHash dedup, 4-layer DoS caps, and evidence isolation.
 */

import crypto from "node:crypto";

import { type VideoFrameArtifact, VisualAssetOrigin, utcNowIso } from "../models.js";

export class VideoFrameDoSError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "VideoFrameDoSError";
  }
}

const JPEG_STRIP_MARKERS = new Set([0xe1, 0xe2, 0xed, 0xfe]); // APP1, APP2, APP13, COM
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_STRIP_CHUNKS = new Set(["eXIf", "tEXt", "iTXt", "zTXt"]);

/**
 * Zero-dependency binary EXIF/XMP/IPTC/comment metadata stripper for outbound JPEG & PNG frames.
 */
export function stripImageMetadata(
  frameBytes: Uint8Array,
  mimeType: string,
): readonly [Buffer, boolean] {
  const buf = Buffer.from(frameBytes);
  if (buf.length === 0) return [buf, false];

  const isJpegSig = buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xd8;
  if ((mimeType === "image/jpeg" || mimeType === "video/jpeg" || isJpegSig) && isJpegSig) {
    const parts: Buffer[] = [Buffer.from([0xff, 0xd8])];
    let pos = 2;
    let stripped = false;
    while (pos < buf.length) {
      if (buf[pos] !== 0xff) return [buf, false];
      const markerStart = pos;
      while (pos < buf.length && buf[pos] === 0xff) pos += 1;
      if (pos >= buf.length) return [buf, false];
      const marker = buf[pos]!;
      pos += 1;
      if (marker === 0xd9) {
        parts.push(Buffer.from([0xff, 0xd9]));
        break;
      }
      if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        parts.push(buf.subarray(markerStart, pos));
        continue;
      }
      if (marker === 0xda) {
        parts.push(buf.subarray(markerStart));
        break;
      }
      if (pos + 2 > buf.length) return [buf, false];
      const segLen = buf.readUInt16BE(pos);
      if (segLen < 2 || pos + segLen > buf.length) return [buf, false];
      const segEnd = pos + segLen;
      if (JPEG_STRIP_MARKERS.has(marker)) {
        stripped = true;
      } else {
        parts.push(buf.subarray(markerStart, segEnd));
      }
      pos = segEnd;
    }
    return stripped ? [Buffer.concat(parts), true] : [buf, false];
  }

  const isPngSig = buf.length >= 8 && buf.subarray(0, 8).equals(PNG_SIGNATURE);
  if ((mimeType === "image/png" || isPngSig) && isPngSig) {
    const parts: Buffer[] = [PNG_SIGNATURE];
    let pos = 8;
    let stripped = false;
    while (pos < buf.length) {
      if (pos + 12 > buf.length) return [buf, false];
      const chunkLen = buf.readUInt32BE(pos);
      const chunkType = buf.subarray(pos + 4, pos + 8).toString("ascii");
      const chunkEnd = pos + 12 + chunkLen;
      if (chunkEnd > buf.length) return [buf, false];
      if (PNG_STRIP_CHUNKS.has(chunkType)) {
        stripped = true;
      } else {
        parts.push(buf.subarray(pos, chunkEnd));
      }
      pos = chunkEnd;
      if (chunkType === "IEND") break;
    }
    return stripped ? [Buffer.concat(parts), true] : [buf, false];
  }

  return [buf, false];
}

/**
 * Compute a fast deterministic 64-bit grayscale average hash over raw image bytes.
 */
export function computePerceptualHash(
  frameBytes: Uint8Array,
  bits = 64,
  options: { lumaPixels?: readonly number[] | null } = {},
): string {
  const source: ArrayLike<number> =
    options.lumaPixels && options.lumaPixels.length > 0 ? options.lumaPixels : frameBytes;
  if (source.length === 0) {
    return "0".repeat(Math.floor(bits / 4));
  }
  const n = source.length;
  const buckets: number[] = [];
  for (let i = 0; i < bits; i += 1) {
    const start = Math.floor((i * n) / bits);
    const end = Math.max(start + 1, Math.floor(((i + 1) * n) / bits));
    let sum = 0;
    for (let j = start; j < end; j += 1) {
      sum += source[j]!;
    }
    buckets.push(sum / (end - start));
  }
  const meanVal = buckets.reduce((a, b) => a + b, 0) / buckets.length;
  let value = 0n;
  for (let i = 0; i < buckets.length; i += 1) {
    if (buckets[i]! >= meanVal) {
      value |= 1n << BigInt(i);
    }
  }
  return value.toString(16).padStart(16, "0");
}

function popcountBigInt(v: bigint): number {
  let x = v;
  let count = 0;
  while (x > 0n) {
    x &= x - 1n;
    count += 1;
  }
  return count;
}

/**
 * Return similarity in [0.0, 1.0] based on Hamming distance of 64-bit hex hashes.
 */
export function phashSimilarity(hashA: string, hashB: string): number {
  if (hashA.length !== hashB.length) return 0.0;
  const xorVal = BigInt(`0x${hashA}`) ^ BigInt(`0x${hashB}`);
  const diffBits = popcountBigInt(xorVal);
  const totalBits = hashA.length * 4;
  return 1.0 - diffBits / Math.max(1, totalBits);
}

export class VideoFrameSampler {
  public static readonly ALLOWED_MIMES = new Set([
    "image/jpeg",
    "image/png",
    "image/webp",
    "video/jpeg",
  ]);

  public readonly session_id: string;
  public readonly min_interval_ms: number;
  public readonly phash_dedup_threshold: number;
  public readonly scene_change_threshold: number;
  public readonly enable_auto_scene_change: boolean;
  public readonly max_frame_bytes: number;
  public readonly max_dimension: number;
  public readonly max_decode_ms: number;
  public readonly max_frames_per_session: number;
  public readonly pii_media_ttl_seconds: number;
  private readonly slidingWindowFrames: number;

  private lastAcceptedMs: number | null = null;
  private lastPhash: string | null = null;
  private totalAccepted = 0;
  private readonly window: VideoFrameArtifact[] = [];
  private evictedFrameSummaries: string[] = [];
  private evidenceGallery: VideoFrameArtifact[] = [];
  private aiDiagrams: VideoFrameArtifact[] = [];
  private readonly aiDiagramCacheByRevision = new Map<number, VideoFrameArtifact>();
  private readonly frameExpiresAtS = new Map<string, number>();

  public constructor(
    sessionId: string,
    options: {
      targetFps?: number;
      phashDedupThreshold?: number;
      sceneChangeThreshold?: number;
      enableAutoSceneChange?: boolean;
      slidingWindowFrames?: number;
      maxFrameBytes?: number;
      maxDimension?: number;
      maxDecodeMs?: number;
      maxFramesPerSession?: number;
      piiMediaTtlSeconds?: number;
    } = {},
  ) {
    this.session_id = sessionId;
    this.min_interval_ms = 1000.0 / Math.max(0.25, options.targetFps ?? 1.0);
    this.phash_dedup_threshold = options.phashDedupThreshold ?? 0.98;
    this.scene_change_threshold = options.sceneChangeThreshold ?? 0.7;
    this.enable_auto_scene_change = options.enableAutoSceneChange ?? false;
    this.slidingWindowFrames = Math.max(1, options.slidingWindowFrames ?? 2);
    this.max_frame_bytes = options.maxFrameBytes ?? 512 * 1024;
    this.max_dimension = options.maxDimension ?? 1920;
    this.max_decode_ms = options.maxDecodeMs ?? 150.0;
    this.max_frames_per_session = options.maxFramesPerSession ?? 300;
    this.pii_media_ttl_seconds = Math.max(60, options.piiMediaTtlSeconds ?? 900);
  }

  public ingestFrame(options: {
    frameBytes: Uint8Array;
    width: number;
    height: number;
    timestampMs: number;
    mimeType?: string;
    origin?: VisualAssetOrigin;
    decodeDurationMs?: number;
    caption?: string;
    forceSceneChange?: boolean;
    lumaPixels?: readonly number[] | null;
    businessKey?: string | null;
    revision?: number;
  }): VideoFrameArtifact | null {
    const mimeType = options.mimeType ?? "image/jpeg";
    const origin = options.origin ?? VisualAssetOrigin.EVIDENCE_SNAPSHOT;
    const decodeDurationMs = options.decodeDurationMs ?? 2.0;
    const forceSceneChange = options.forceSceneChange ?? false;

    if (!VideoFrameSampler.ALLOWED_MIMES.has(mimeType)) {
      throw new VideoFrameDoSError(`Unsupported visual MIME type: ${mimeType}`);
    }
    if (options.frameBytes.length > this.max_frame_bytes) {
      throw new VideoFrameDoSError(
        `Frame byte cap exceeded: ${options.frameBytes.length} > ${this.max_frame_bytes}`,
      );
    }
    if (
      options.width <= 0 ||
      options.height <= 0 ||
      options.width > this.max_dimension ||
      options.height > this.max_dimension
    ) {
      throw new VideoFrameDoSError(
        `Frame dimension cap exceeded: ${options.width}x${options.height} (max ${this.max_dimension})`,
      );
    }
    if (decodeDurationMs > this.max_decode_ms) {
      throw new VideoFrameDoSError(
        `Frame decode timeout exceeded: ${decodeDurationMs.toFixed(1)}ms > ${this.max_decode_ms.toFixed(1)}ms`,
      );
    }
    if (this.totalAccepted >= this.max_frames_per_session) {
      throw new VideoFrameDoSError(
        `Session frame cap reached: ${this.max_frames_per_session}`,
      );
    }

    const [cleanBytes, exifStripped] = stripImageMetadata(options.frameBytes, mimeType);
    const phash = computePerceptualHash(cleanBytes, 64, {
      lumaPixels: options.lumaPixels,
    });
    const similarity = this.lastPhash !== null ? phashSimilarity(this.lastPhash, phash) : null;
    const autoSceneChange = similarity !== null && similarity < this.scene_change_threshold;
    const sceneChanged = forceSceneChange || (this.enable_auto_scene_change && autoSceneChange);

    if (
      !sceneChanged &&
      this.lastAcceptedMs !== null &&
      options.timestampMs - this.lastAcceptedMs < this.min_interval_ms
    ) {
      return null;
    }

    if (!sceneChanged && similarity !== null && similarity >= this.phash_dedup_threshold) {
      return null;
    }

    const artifact: VideoFrameArtifact = Object.freeze({
      frame_id: `frm_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
      session_id: this.session_id,
      origin,
      mime_type: mimeType,
      width: options.width,
      height: options.height,
      phash,
      size_bytes: cleanBytes.length,
      captured_at: utcNowIso(),
      captured_ts_ms: Number(options.timestampMs.toFixed(2)),
      business_key: options.businessKey ?? null,
      scene_changed: sceneChanged,
      revision: options.revision ?? 0,
      caption: options.caption ?? "",
      data_sha256: crypto.createHash("sha256").update(cleanBytes).digest("hex"),
      exif_stripped: exifStripped,
    });
    this.frameExpiresAtS.set(artifact.frame_id, Date.now() / 1000 + this.pii_media_ttl_seconds);

    this.lastAcceptedMs = options.timestampMs;
    this.lastPhash = phash;
    this.totalAccepted += 1;
    this.window.push(artifact);
    while (this.window.length > this.slidingWindowFrames) {
      const evicted = this.window.shift()!;
      this.evictedFrameSummaries.push(
        `[${evicted.frame_id}] ${evicted.caption || evicted.mime_type} (${evicted.width}x${evicted.height}, phash=${evicted.phash.slice(0, 8)})`,
      );
      if (this.evictedFrameSummaries.length > 128) {
        this.evictedFrameSummaries = this.evictedFrameSummaries.slice(-128);
      }
    }

    if (origin === VisualAssetOrigin.EVIDENCE_SNAPSHOT) {
      this.evidenceGallery.push(artifact);
    } else {
      this.aiDiagrams.push(artifact);
      this.aiDiagramCacheByRevision.set(artifact.revision, artifact);
    }
    return artifact;
  }

  /**
   * Cache async AI schematic diagrams per revision, strictly segregated from real evidence photos.
   */
  public getOrCacheAiDiagram(options: {
    revision: number;
    frameBytes: Uint8Array;
    width: number;
    height: number;
    timestampMs: number;
    mimeType?: string;
    caption?: string;
    businessKey?: string | null;
  }): readonly [VideoFrameArtifact, boolean] {
    const cached = this.aiDiagramCacheByRevision.get(options.revision);
    if (cached) {
      return [cached, true];
    }
    const mimeType = options.mimeType ?? "image/png";
    if (!VideoFrameSampler.ALLOWED_MIMES.has(mimeType)) {
      throw new VideoFrameDoSError(`Unsupported visual MIME type: ${mimeType}`);
    }
    if (options.frameBytes.length > this.max_frame_bytes) {
      throw new VideoFrameDoSError(
        `Frame byte cap exceeded: ${options.frameBytes.length} > ${this.max_frame_bytes}`,
      );
    }
    if (
      options.width <= 0 ||
      options.height <= 0 ||
      options.width > this.max_dimension ||
      options.height > this.max_dimension
    ) {
      throw new VideoFrameDoSError(
        `Frame dimension cap exceeded: ${options.width}x${options.height} (max ${this.max_dimension})`,
      );
    }
    const artifact: VideoFrameArtifact = Object.freeze({
      frame_id: `dia_${crypto.randomUUID().replace(/-/g, "").slice(0, 10)}`,
      session_id: this.session_id,
      origin: VisualAssetOrigin.AI_DIAGRAM,
      mime_type: mimeType,
      width: options.width,
      height: options.height,
      phash: computePerceptualHash(options.frameBytes),
      size_bytes: options.frameBytes.length,
      captured_at: utcNowIso(),
      captured_ts_ms: Number(options.timestampMs.toFixed(2)),
      business_key: options.businessKey ?? null,
      scene_changed: false,
      revision: options.revision,
      caption: options.caption ?? "",
      data_sha256: crypto.createHash("sha256").update(options.frameBytes).digest("hex"),
    });
    this.aiDiagramCacheByRevision.set(options.revision, artifact);
    this.aiDiagrams.push(artifact);
    return [artifact, false];
  }

  public get active_window(): VideoFrameArtifact[] {
    return [...this.window];
  }

  public get evicted_frame_summaries(): string[] {
    return [...this.evictedFrameSummaries];
  }

  public get evidence_snapshots(): VideoFrameArtifact[] {
    return [...this.evidenceGallery];
  }

  public get ai_diagrams(): VideoFrameArtifact[] {
    return [...this.aiDiagrams];
  }

  public purgeExpired(options: { now_s?: number | null } = {}): number {
    const now = options.now_s ?? Date.now() / 1000;
    const expiredIds = new Set<string>();
    for (const [fid, exp] of this.frameExpiresAtS.entries()) {
      if (exp <= now) expiredIds.add(fid);
    }
    if (expiredIds.size === 0) return 0;
    for (const fid of expiredIds) {
      this.frameExpiresAtS.delete(fid);
    }
    const keptWin = this.window.filter((f) => !expiredIds.has(f.frame_id));
    this.window.length = 0;
    this.window.push(...keptWin);
    this.evidenceGallery = this.evidenceGallery.filter((f) => !expiredIds.has(f.frame_id));
    this.aiDiagrams = this.aiDiagrams.filter((f) => !expiredIds.has(f.frame_id));
    for (const [rev, art] of this.aiDiagramCacheByRevision.entries()) {
      if (expiredIds.has(art.frame_id)) this.aiDiagramCacheByRevision.delete(rev);
    }
    return expiredIds.size;
  }

  public clearEphemeralWindow(): number {
    const count = this.window.length;
    this.window.length = 0;
    return count;
  }
}
