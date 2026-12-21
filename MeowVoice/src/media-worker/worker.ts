/**
 * Isolated Media & DSP Worker with strict packet + byte backpressure and RSS recycle recommendation.
 */

import { convertAudioBytes, pcm16RmsLevel } from "../codecs/audio.js";
import { AudioCodec, AudioFormat } from "../models.js";

export class BackpressureRejectedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "BackpressureRejectedError";
  }
}

export interface TranscodeResult {
  readonly data: Buffer;
  readonly rms_level: number;
  readonly dst_format: AudioFormat;
  readonly worker_rss_mb: number;
  readonly recycling_recommended: boolean;
}

function currentRssMb(): number {
  return Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
}

export class IsolatedMediaWorker {
  public readonly max_inflight_packets: number;
  public readonly max_inflight_bytes: number;
  public readonly rss_restart_mb: number;
  private inflightPackets = 0;
  private inflightBytes = 0;
  private recycledCount = 0;

  public constructor(
    options: {
      maxInflightPackets?: number;
      maxInflightBytes?: number;
      rssRestartMb?: number;
      openblasThreads?: number;
    } = {},
  ) {
    const threads = String(options.openblasThreads ?? 1);
    if (!process.env["OPENBLAS_NUM_THREADS"]) process.env["OPENBLAS_NUM_THREADS"] = threads;
    if (!process.env["OMP_NUM_THREADS"]) process.env["OMP_NUM_THREADS"] = threads;

    this.max_inflight_packets = options.maxInflightPackets ?? 64;
    this.max_inflight_bytes = options.maxInflightBytes ?? 2 * 1024 * 1024;
    this.rss_restart_mb = options.rssRestartMb ?? 400;
  }

  public async transcode(
    data: Uint8Array,
    srcFmt: AudioFormat,
    dstFmt: AudioFormat,
  ): Promise<TranscodeResult> {
    const payloadLen = data.length;
    if (
      this.inflightPackets >= this.max_inflight_packets ||
      this.inflightBytes + payloadLen > this.max_inflight_bytes
    ) {
      throw new BackpressureRejectedError(
        `Media worker backpressure saturated: packets=${this.inflightPackets}/` +
          `${this.max_inflight_packets}, bytes=${this.inflightBytes + payloadLen}/` +
          `${this.max_inflight_bytes}`,
      );
    }

    this.inflightPackets += 1;
    this.inflightBytes += payloadLen;

    try {
      // Yield to event loop so concurrent callers observe real in-flight backpressure
      await new Promise((resolve) => setImmediate(resolve));
      const out = convertAudioBytes(data, srcFmt, dstFmt);
      const pcmForRms =
        dstFmt.codec === AudioCodec.PCM16
          ? out
          : convertAudioBytes(
              out,
              dstFmt,
              new AudioFormat({ sample_rate_hz: dstFmt.sample_rate_hz }),
            );
      const rms = pcm16RmsLevel(pcmForRms);
      const rssMb = currentRssMb();
      return Object.freeze({
        data: out,
        rms_level: rms,
        dst_format: dstFmt,
        worker_rss_mb: rssMb,
        recycling_recommended: rssMb > this.rss_restart_mb,
      });
    } finally {
      this.inflightPackets = Math.max(0, this.inflightPackets - 1);
      this.inflightBytes = Math.max(0, this.inflightBytes - payloadLen);
    }
  }

  public recycleIfIdle(): boolean {
    if (this.inflightPackets > 0) return false;
    this.recycledCount += 1;
    return true;
  }

  public close(): void {
    // No persistent worker handles to dispose in Node native mode
  }

  public get stats(): Record<string, number> {
    return {
      inflight_packets: this.inflightPackets,
      inflight_bytes: this.inflightBytes,
      max_inflight_packets: this.max_inflight_packets,
      max_inflight_bytes: this.max_inflight_bytes,
      recycled_count: this.recycledCount,
      rss_mb: currentRssMb(),
    };
  }
}
