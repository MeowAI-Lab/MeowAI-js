/**
 * Isolated Media & DSP Worker with strict packet + byte backpressure, genuine compiled ESM
 * `node:worker_threads` off-main-loop execution, per-job timeouts, and RSS auto-recycling.
 */

import fs from "node:fs";
import { Worker } from "node:worker_threads";

import { convertAudioBytes, pcm16RmsLevel } from "../codecs/audio.js";
import { AudioCodec, AudioFormat } from "../models.js";
import type {
  SerializedAudioFormat,
  TranscodeWorkerJobRequest,
  TranscodeWorkerReplyOk,
  TranscodeWorkerResponseMessage,
} from "./transcode-worker.js";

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

export interface IsolatedMediaWorkerOptions {
  maxInflightPackets?: number;
  maxInflightBytes?: number;
  rssRestartMb?: number;
  useWorkerThread?: boolean;
  jobTimeoutMs?: number;
  workerUrlOverride?: URL;
}

interface PendingWorkerJob {
  readonly worker: Worker;
  readonly timer: NodeJS.Timeout;
  readonly resolve: (value: TranscodeWorkerReplyOk) => void;
  readonly reject: (reason: Error) => void;
}

function currentRssMb(): number {
  return Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
}

function serializeAudioFormat(fmt: AudioFormat): SerializedAudioFormat {
  return {
    codec: fmt.codec,
    sample_rate_hz: fmt.sample_rate_hz,
    channels: fmt.channels,
  };
}

function resolveWorkerScriptUrl(override?: URL): URL {
  if (override) {
    return override;
  }
  const siblingJs = new URL("./transcode-worker.js", import.meta.url);
  if (fs.existsSync(siblingJs)) {
    return siblingJs;
  }
  const distJs = new URL("../../dist/media-worker/transcode-worker.js", import.meta.url);
  if (fs.existsSync(distJs)) {
    return distJs;
  }
  throw new Error(
    "Compiled ESM media worker module not found (expected transcode-worker.js). Run `npm run build` first.",
  );
}

export class IsolatedMediaWorker {
  public readonly max_inflight_packets: number;
  public readonly max_inflight_bytes: number;
  public readonly rss_restart_mb: number;
  public readonly use_worker_thread: boolean;
  public readonly job_timeout_ms: number;
  private readonly workerUrlOverride?: URL;
  private inflightPackets = 0;
  private inflightBytes = 0;
  private recycledCount = 0;
  private worker: Worker | null = null;
  private workerSpawnCount = 0;
  private nextJobId = 1;
  private closed = false;
  private readonly pending = new Map<number, PendingWorkerJob>();

  public constructor(options: IsolatedMediaWorkerOptions = {}) {
    this.max_inflight_packets = options.maxInflightPackets ?? 64;
    this.max_inflight_bytes = options.maxInflightBytes ?? 2 * 1024 * 1024;
    this.rss_restart_mb = options.rssRestartMb ?? 400;
    this.use_worker_thread = options.useWorkerThread ?? false;
    this.job_timeout_ms = Math.max(10, Math.trunc(options.jobTimeoutMs ?? 10_000));
    this.workerUrlOverride = options.workerUrlOverride;
  }

  public get worker_thread_id(): number | null {
    return this.worker?.threadId ?? null;
  }

  public get is_closed(): boolean {
    return this.closed;
  }

  private countPendingForWorker(target: Worker): number {
    let count = 0;
    for (const entry of this.pending.values()) {
      if (entry.worker === target) count += 1;
    }
    return count;
  }

  private failPendingForWorker(target: Worker, reason: Error): void {
    if (this.worker === target) {
      this.worker = null;
    }
    for (const [id, entry] of [...this.pending.entries()]) {
      if (entry.worker === target) {
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.reject(reason);
      }
    }
  }

  private ensureWorker(): Worker {
    if (this.closed) {
      throw new Error("Media worker is closed");
    }
    if (this.worker !== null) {
      return this.worker;
    }

    const scriptUrl = resolveWorkerScriptUrl(this.workerUrlOverride);
    const w = new Worker(scriptUrl);
    w.unref();
    this.worker = w;
    this.workerSpawnCount += 1;

    w.on("message", (msg: TranscodeWorkerResponseMessage) => {
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      clearTimeout(entry.timer);
      this.pending.delete(msg.id);
      if (this.countPendingForWorker(w) === 0) {
        w.unref();
      }
      if (msg.ok) {
        entry.resolve(msg);
      } else {
        entry.reject(new Error(msg.error || "Media worker transcode failed"));
      }
    });

    w.on("error", (err) => {
      this.failPendingForWorker(w, err instanceof Error ? err : new Error(String(err)));
    });

    w.on("exit", (code) => {
      this.failPendingForWorker(w, new Error(`Media worker exited with code ${code}`));
    });

    return w;
  }

  private dispatchToWorker(
    data: Uint8Array,
    srcFmt: AudioFormat,
    dstFmt: AudioFormat,
  ): Promise<TranscodeWorkerReplyOk> {
    const w = this.ensureWorker();
    const id = this.nextJobId;
    this.nextJobId += 1;

    const payloadCopy = new Uint8Array(data.byteLength);
    payloadCopy.set(data);
    const req: TranscodeWorkerJobRequest = {
      id,
      data: payloadCopy,
      srcFmt: serializeAudioFormat(srcFmt),
      dstFmt: serializeAudioFormat(dstFmt),
    };

    return new Promise<TranscodeWorkerReplyOk>((resolve, reject) => {
      const timer = setTimeout(() => {
        const timedOutEntry = this.pending.get(id);
        if (!timedOutEntry) return;
        this.pending.delete(id);
        const timeoutErr = new Error(
          `Media worker job ${id} timed out after ${this.job_timeout_ms}ms`,
        );
        timedOutEntry.reject(timeoutErr);
        // Terminate wedged worker so subsequent jobs spawn a healthy thread
        if (this.worker === w) {
          this.worker = null;
        }
        this.failPendingForWorker(w, timeoutErr);
        w.unref();
        void w.terminate().catch(() => undefined);
      }, this.job_timeout_ms);
      timer.unref?.();

      this.pending.set(id, { worker: w, timer, resolve, reject });
      w.ref();
      try {
        w.postMessage(req, [payloadCopy.buffer]);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        if (this.countPendingForWorker(w) === 0) {
          w.unref();
        }
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  public async transcode(
    data: Uint8Array,
    srcFmt: AudioFormat,
    dstFmt: AudioFormat,
  ): Promise<TranscodeResult> {
    if (this.closed) {
      throw new Error("Media worker is closed");
    }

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
    let shouldAutoRecycle = false;

    try {
      if (this.use_worker_thread) {
        const reply = await this.dispatchToWorker(data, srcFmt, dstFmt);
        const outBuf = Buffer.from(
          reply.data.buffer,
          reply.data.byteOffset,
          reply.data.byteLength,
        );
        const recyclingRecommended = reply.rssMb > this.rss_restart_mb;
        shouldAutoRecycle = recyclingRecommended;
        return Object.freeze({
          data: outBuf,
          rms_level: reply.rms,
          dst_format: dstFmt,
          worker_rss_mb: reply.rssMb,
          recycling_recommended: recyclingRecommended,
        });
      }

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
      const recyclingRecommended = rssMb > this.rss_restart_mb;
      shouldAutoRecycle = recyclingRecommended;
      return Object.freeze({
        data: out,
        rms_level: rms,
        dst_format: dstFmt,
        worker_rss_mb: rssMb,
        recycling_recommended: recyclingRecommended,
      });
    } finally {
      this.inflightPackets = Math.max(0, this.inflightPackets - 1);
      this.inflightBytes = Math.max(0, this.inflightBytes - payloadLen);
      if (shouldAutoRecycle && !this.closed && this.inflightPackets === 0) {
        const nowMs = Date.now();
        if (nowMs - this.lastRecycleAtMs >= this.recycleCooldownMs) {
          this.recycleIfIdle();
        }
      }
    }
  }

  private lastRecycleAtMs = 0;
  private readonly recycleCooldownMs = 30_000;

  public recycleIfIdle(): boolean {
    if (this.closed || this.inflightPackets > 0) return false;
    if (this.worker !== null) {
      const w = this.worker;
      this.worker = null;
      w.unref();
      void w.terminate().catch(() => undefined);
    }
    this.lastRecycleAtMs = Date.now();
    this.recycledCount += 1;
    return true;
  }

  public close(): void {
    this.closed = true;
    if (this.worker !== null) {
      const w = this.worker;
      this.worker = null;
      this.failPendingForWorker(w, new Error("Media worker closed"));
      w.unref();
      void w.terminate().catch(() => undefined);
    } else {
      for (const [id, entry] of [...this.pending.entries()]) {
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.reject(new Error("Media worker closed"));
      }
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    this.closed = true;
    if (this.worker !== null) {
      const w = this.worker;
      this.worker = null;
      this.failPendingForWorker(w, new Error("Media worker closed"));
      w.unref();
      await w.terminate().catch(() => undefined);
    } else {
      for (const [id, entry] of [...this.pending.entries()]) {
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.reject(new Error("Media worker closed"));
      }
    }
  }

  public get stats(): Record<string, number> {
    return {
      inflight_packets: this.inflightPackets,
      inflight_bytes: this.inflightBytes,
      max_inflight_packets: this.max_inflight_packets,
      max_inflight_bytes: this.max_inflight_bytes,
      recycled_count: this.recycledCount,
      rss_mb: currentRssMb(),
      worker_thread_enabled: this.use_worker_thread ? 1 : 0,
      worker_thread_active: this.worker !== null ? 1 : 0,
      worker_spawn_count: this.workerSpawnCount,
      job_timeout_ms: this.job_timeout_ms,
    };
  }
}
