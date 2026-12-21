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

/**
 * Compute a fast deterministic 64-bit grayscale average hash over raw image bytes.
 */
export function computePerceptualHash(frameBytes: Uint8Array, bits = 64): string {
  if (frameBytes.length === 0) {
    return "0".repeat(Math.floor(bits / 4));
  }
  const n = frameBytes.length;
  const buckets: number[] = [];
  for (let i = 0; i < bits; i += 1) {
    const start = Math.floor((i * n) / bits);
    const end = Math.max(start + 1, Math.floor(((i + 1) * n) / bits));
    let sum = 0;
    for (let j = start; j < end; j += 1) {
      sum += frameBytes[j]!;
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
  public readonly max_frame_bytes: number;
  public readonly max_dimension: number;
  public readonly max_decode_ms: number;
  public readonly max_frames_per_session: number;
  private readonly slidingWindowFrames: number;

  private lastAcceptedMs: number | null = null;
  private lastPhash: string | null = null;
  private totalAccepted = 0;
  private readonly window: VideoFrameArtifact[] = [];
  private readonly evidenceGallery: VideoFrameArtifact[] = [];
  private readonly aiDiagrams: VideoFrameArtifact[] = [];

  public constructor(
    sessionId: string,
    options: {
      targetFps?: number;
      phashDedupThreshold?: number;
      slidingWindowFrames?: number;
      maxFrameBytes?: number;
      maxDimension?: number;
      maxDecodeMs?: number;
      maxFramesPerSession?: number;
    } = {},
  ) {
    this.session_id = sessionId;
    this.min_interval_ms = 1000.0 / Math.max(0.25, options.targetFps ?? 1.0);
    this.phash_dedup_threshold = options.phashDedupThreshold ?? 0.98;
    this.slidingWindowFrames = Math.max(1, options.slidingWindowFrames ?? 2);
    this.max_frame_bytes = options.maxFrameBytes ?? 512 * 1024;
    this.max_dimension = options.maxDimension ?? 1920;
    this.max_decode_ms = options.maxDecodeMs ?? 150.0;
    this.max_frames_per_session = options.maxFramesPerSession ?? 300;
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

    if (
      !forceSceneChange &&
      this.lastAcceptedMs !== null &&
      options.timestampMs - this.lastAcceptedMs < this.min_interval_ms
    ) {
      return null;
    }

    const phash = computePerceptualHash(options.frameBytes);
    if (
      !forceSceneChange &&
      this.lastPhash !== null &&
      phashSimilarity(this.lastPhash, phash) >= this.phash_dedup_threshold
    ) {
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
      size_bytes: options.frameBytes.length,
      captured_at: utcNowIso(),
      caption: options.caption ?? "",
      data_sha256: crypto.createHash("sha256").update(options.frameBytes).digest("hex"),
    });

    this.lastAcceptedMs = options.timestampMs;
    this.lastPhash = phash;
    this.totalAccepted += 1;
    this.window.push(artifact);
    while (this.window.length > this.slidingWindowFrames) {
      this.window.shift();
    }

    if (origin === VisualAssetOrigin.EVIDENCE_SNAPSHOT) {
      this.evidenceGallery.push(artifact);
    } else {
      this.aiDiagrams.push(artifact);
    }
    return artifact;
  }

  public get active_window(): VideoFrameArtifact[] {
    return [...this.window];
  }

  public get evidence_snapshots(): VideoFrameArtifact[] {
    return [...this.evidenceGallery];
  }

  public get ai_diagrams(): VideoFrameArtifact[] {
    return [...this.aiDiagrams];
  }
}
