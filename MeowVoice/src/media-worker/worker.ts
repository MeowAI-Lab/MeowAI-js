/**
 * Isolated Media & DSP Worker with strict packet + byte backpressure, optional genuine
 * `node:worker_threads` off-main-loop execution, and RSS recycle termination.
 */

import { Worker } from "node:worker_threads";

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

export interface IsolatedMediaWorkerOptions {
  maxInflightPackets?: number;
  maxInflightBytes?: number;
  rssRestartMb?: number;
  openblasThreads?: number;
  useWorkerThread?: boolean;
}

interface SerializedAudioFormat {
  readonly codec: AudioCodec;
  readonly sample_rate_hz: number;
  readonly channels: number;
}

interface WorkerJobRequest {
  readonly id: number;
  readonly data: Uint8Array;
  readonly srcFmt: SerializedAudioFormat;
  readonly dstFmt: SerializedAudioFormat;
}

interface WorkerReplyOk {
  readonly id: number;
  readonly ok: true;
  readonly data: Uint8Array;
  readonly rms: number;
  readonly rssMb: number;
  readonly threadId: number;
}

interface WorkerReplyError {
  readonly id: number;
  readonly ok: false;
  readonly error: string;
}

type WorkerResponseMessage = WorkerReplyOk | WorkerReplyError;

interface PendingWorkerJob {
  readonly worker: Worker;
  readonly resolve: (value: WorkerReplyOk) => void;
  readonly reject: (reason: Error) => void;
}

/**
 * Self-contained inline worker script executed via `new Worker(TRANSCODE_WORKER_JS, { eval: true })`.
 * Works identically under Vitest TypeScript execution and compiled `dist/` ESM without external file paths.
 */
const TRANSCODE_WORKER_JS = `"use strict";
const { parentPort, threadId } = require("node:worker_threads");

const OPUS_SILENCE_FRAME = Buffer.from([0xf8, 0xff, 0xfe]);
const ULAW_BIAS = 0x84;
const ULAW_CLIP = 32635;

function encodeUlawSample(rawSample) {
  let sample = rawSample;
  const sign = sample < 0 ? 0x80 : 0x00;
  if (sample < 0) sample = -sample;
  if (sample > ULAW_CLIP) sample = ULAW_CLIP;
  sample += ULAW_BIAS;
  let exponent = 7;
  let mask = 0x4000;
  while (exponent > 0 && (sample & mask) === 0) {
    exponent -= 1;
    mask >>= 1;
  }
  const mantissa = (sample >> (exponent + 3)) & 0x0f;
  return ~(sign | (exponent << 4) | mantissa) & 0xff;
}

function decodeUlawSample(uByte) {
  const uVal = ~uByte & 0xff;
  const sign = uVal & 0x80;
  const exponent = (uVal >> 4) & 0x07;
  const mantissa = uVal & 0x0f;
  let sample = ((mantissa << 3) + ULAW_BIAS) << exponent;
  sample -= ULAW_BIAS;
  return sign ? -sample : sample;
}

function encodeAlawSample(rawSample) {
  let sample = rawSample;
  const sign = sample >= 0 ? 0x00 : 0x80;
  if (sample < 0) sample = -sample - 1;
  if (sample > 32767) sample = 32767;
  let alaw;
  if (sample >= 256) {
    let exponent = 7;
    let mask = 0x4000;
    while (exponent > 1 && (sample & mask) === 0) {
      exponent -= 1;
      mask >>= 1;
    }
    const mantissa = (sample >> (exponent + 3)) & 0x0f;
    alaw = (exponent << 4) | mantissa;
  } else {
    alaw = sample >> 4;
  }
  return (alaw | sign) ^ 0x55;
}

function decodeAlawSample(aByte) {
  const aVal = aByte ^ 0x55;
  const sign = aVal & 0x80;
  const exponent = (aVal >> 4) & 0x07;
  const mantissa = aVal & 0x0f;
  const sample =
    exponent === 0 ? (mantissa << 4) + 8 : ((mantissa << 4) + 0x108) << (exponent - 1);
  return sign ? -sample : sample;
}

const ULAW_DECODE_TABLE = new Int16Array(256);
const ALAW_DECODE_TABLE = new Int16Array(256);
for (let i = 0; i < 256; i += 1) {
  ULAW_DECODE_TABLE[i] = decodeUlawSample(i);
  ALAW_DECODE_TABLE[i] = decodeAlawSample(i);
}

function pcm16ToUlaw(pcmBytes) {
  const buf = Buffer.from(pcmBytes.buffer, pcmBytes.byteOffset, pcmBytes.byteLength);
  const sampleCount = Math.floor(buf.length / 2);
  const out = Buffer.allocUnsafe(sampleCount);
  for (let i = 0; i < sampleCount; i += 1) {
    out[i] = encodeUlawSample(buf.readInt16LE(i * 2));
  }
  return out;
}

function ulawToPcm16(ulawBytes) {
  const out = Buffer.allocUnsafe(ulawBytes.length * 2);
  for (let i = 0; i < ulawBytes.length; i += 1) {
    out.writeInt16LE(ULAW_DECODE_TABLE[ulawBytes[i]], i * 2);
  }
  return out;
}

function pcm16ToAlaw(pcmBytes) {
  const buf = Buffer.from(pcmBytes.buffer, pcmBytes.byteOffset, pcmBytes.byteLength);
  const sampleCount = Math.floor(buf.length / 2);
  const out = Buffer.allocUnsafe(sampleCount);
  for (let i = 0; i < sampleCount; i += 1) {
    out[i] = encodeAlawSample(buf.readInt16LE(i * 2));
  }
  return out;
}

function alawToPcm16(alawBytes) {
  const out = Buffer.allocUnsafe(alawBytes.length * 2);
  for (let i = 0; i < alawBytes.length; i += 1) {
    out.writeInt16LE(ALAW_DECODE_TABLE[alawBytes[i]], i * 2);
  }
  return out;
}

function resamplePcm16(pcmBytes, srcRateHz, dstRateHz) {
  const buf = Buffer.from(pcmBytes.buffer, pcmBytes.byteOffset, pcmBytes.byteLength);
  const usable = buf.length - (buf.length % 2);
  if (srcRateHz === dstRateHz || usable < 2) {
    return Buffer.from(buf.subarray(0, usable));
  }
  const nSrc = usable / 2;
  if (nSrc === 0) return Buffer.alloc(0);
  const nDst = Math.max(1, Math.round(nSrc * (dstRateHz / srcRateHz)));
  const out = Buffer.allocUnsafe(nDst * 2);
  const ratio = nDst > 1 ? (nSrc - 1) / Math.max(1, nDst - 1) : 0.0;
  for (let i = 0; i < nDst; i += 1) {
    const pos = i * ratio;
    const idx = Math.floor(pos);
    const frac = pos - idx;
    const s0 = buf.readInt16LE(idx * 2);
    const val =
      idx + 1 < nSrc
        ? Math.round(s0 * (1.0 - frac) + buf.readInt16LE((idx + 1) * 2) * frac)
        : s0;
    out.writeInt16LE(Math.max(-32768, Math.min(32767, val)), i * 2);
  }
  return out;
}

function pcm16RmsLevel(pcmBytes) {
  const buf = Buffer.from(pcmBytes.buffer, pcmBytes.byteOffset, pcmBytes.byteLength);
  const sampleCount = Math.floor(buf.length / 2);
  if (sampleCount === 0) return 0.0;
  let sumSq = 0;
  for (let i = 0; i < sampleCount; i += 1) {
    const s = buf.readInt16LE(i * 2);
    sumSq += s * s;
  }
  const meanSq = sumSq / sampleCount;
  return Math.min(1.0, Number((Math.sqrt(meanSq) / 32768.0).toFixed(4)));
}

function formatsEqual(a, b) {
  return a.codec === b.codec && a.sample_rate_hz === b.sample_rate_hz && a.channels === b.channels;
}

function convertAudio(data, srcFmt, dstFmt) {
  const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  if (formatsEqual(srcFmt, dstFmt)) {
    return Buffer.from(buf);
  }
  if (dstFmt.codec === "opus_frame" && buf.length === 0) {
    return Buffer.from(OPUS_SILENCE_FRAME);
  }

  let pcm;
  if (srcFmt.codec === "pcm16") {
    pcm = buf.subarray(0, buf.length - (buf.length % 2));
  } else if (srcFmt.codec === "g711_ulaw") {
    pcm = ulawToPcm16(buf);
  } else if (srcFmt.codec === "g711_alaw") {
    pcm = alawToPcm16(buf);
  } else {
    pcm = Buffer.alloc(Math.max(1, Math.trunc(srcFmt.sample_rate_hz * 0.02)) * 2, 0);
  }

  if (srcFmt.sample_rate_hz !== dstFmt.sample_rate_hz) {
    pcm = resamplePcm16(pcm, srcFmt.sample_rate_hz, dstFmt.sample_rate_hz);
  }

  if (dstFmt.codec === "pcm16") return pcm;
  if (dstFmt.codec === "g711_ulaw") return pcm16ToUlaw(pcm);
  if (dstFmt.codec === "g711_alaw") return pcm16ToAlaw(pcm);

  const rms = pcm16RmsLevel(pcm);
  if (rms < 0.001) {
    return Buffer.from(OPUS_SILENCE_FRAME);
  }
  const header = Buffer.alloc(3);
  header.writeUInt8(0xf8, 0);
  header.writeUInt16BE(Math.min(65535, pcm.length), 1);
  return Buffer.concat([header, pcm.subarray(0, Math.min(60, pcm.length))]);
}

parentPort.on("message", (msg) => {
  try {
    const out = convertAudio(msg.data, msg.srcFmt, msg.dstFmt);
    const pcmForRms =
      msg.dstFmt.codec === "pcm16"
        ? out
        : convertAudio(out, msg.dstFmt, {
            codec: "pcm16",
            sample_rate_hz: msg.dstFmt.sample_rate_hz,
            channels: 1,
          });
    const rms = pcm16RmsLevel(pcmForRms);
    const rssMb = Number((process.memoryUsage().rss / (1024 * 1024)).toFixed(2));
    const copied = new Uint8Array(out.byteLength);
    copied.set(out);
    parentPort.postMessage(
      { id: msg.id, ok: true, data: copied, rms, rssMb, threadId },
      [copied.buffer],
    );
  } catch (err) {
    parentPort.postMessage({
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
`;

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

export class IsolatedMediaWorker {
  public readonly max_inflight_packets: number;
  public readonly max_inflight_bytes: number;
  public readonly rss_restart_mb: number;
  public readonly use_worker_thread: boolean;
  private inflightPackets = 0;
  private inflightBytes = 0;
  private recycledCount = 0;
  private worker: Worker | null = null;
  private workerSpawnCount = 0;
  private nextJobId = 1;
  private readonly pending = new Map<number, PendingWorkerJob>();

  public constructor(options: IsolatedMediaWorkerOptions = {}) {
    const threads = String(options.openblasThreads ?? 1);
    if (!process.env["OPENBLAS_NUM_THREADS"]) process.env["OPENBLAS_NUM_THREADS"] = threads;
    if (!process.env["OMP_NUM_THREADS"]) process.env["OMP_NUM_THREADS"] = threads;

    this.max_inflight_packets = options.maxInflightPackets ?? 64;
    this.max_inflight_bytes = options.maxInflightBytes ?? 2 * 1024 * 1024;
    this.rss_restart_mb = options.rssRestartMb ?? 400;
    this.use_worker_thread = options.useWorkerThread ?? false;
  }

  public get worker_thread_id(): number | null {
    return this.worker?.threadId ?? null;
  }

  private countPendingForWorker(target: Worker): number {
    let count = 0;
    for (const entry of this.pending.values()) {
      if (entry.worker === target) count += 1;
    }
    return count;
  }

  private ensureWorker(): Worker {
    if (this.worker !== null) {
      return this.worker;
    }

    const w = new Worker(TRANSCODE_WORKER_JS, { eval: true });
    w.unref();
    this.worker = w;
    this.workerSpawnCount += 1;

    const failPendingForWorker = (reason: Error): void => {
      if (this.worker === w) {
        this.worker = null;
      }
      for (const [id, entry] of [...this.pending.entries()]) {
        if (entry.worker === w) {
          this.pending.delete(id);
          entry.reject(reason);
        }
      }
    };

    w.on("message", (msg: WorkerResponseMessage) => {
      const entry = this.pending.get(msg.id);
      if (!entry) return;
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
      failPendingForWorker(err instanceof Error ? err : new Error(String(err)));
    });

    w.on("exit", (code) => {
      failPendingForWorker(new Error(`Media worker exited with code ${code}`));
    });

    return w;
  }

  private dispatchToWorker(
    data: Uint8Array,
    srcFmt: AudioFormat,
    dstFmt: AudioFormat,
  ): Promise<WorkerReplyOk> {
    const w = this.ensureWorker();
    const id = this.nextJobId;
    this.nextJobId += 1;

    const payloadCopy = new Uint8Array(data.byteLength);
    payloadCopy.set(data);
    const req: WorkerJobRequest = {
      id,
      data: payloadCopy,
      srcFmt: serializeAudioFormat(srcFmt),
      dstFmt: serializeAudioFormat(dstFmt),
    };

    return new Promise<WorkerReplyOk>((resolve, reject) => {
      this.pending.set(id, { worker: w, resolve, reject });
      w.ref();
      try {
        w.postMessage(req, [payloadCopy.buffer]);
      } catch (err) {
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
      if (this.use_worker_thread) {
        const reply = await this.dispatchToWorker(data, srcFmt, dstFmt);
        const outBuf = Buffer.from(
          reply.data.buffer,
          reply.data.byteOffset,
          reply.data.byteLength,
        );
        return Object.freeze({
          data: outBuf,
          rms_level: reply.rms,
          dst_format: dstFmt,
          worker_rss_mb: reply.rssMb,
          recycling_recommended: reply.rssMb > this.rss_restart_mb,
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
    if (this.worker !== null) {
      const w = this.worker;
      this.worker = null;
      w.unref();
      void w.terminate().catch(() => undefined);
    }
    this.recycledCount += 1;
    return true;
  }

  public close(): void {
    if (this.worker !== null) {
      const w = this.worker;
      this.worker = null;
      for (const [id, entry] of [...this.pending.entries()]) {
        if (entry.worker === w) {
          this.pending.delete(id);
          entry.reject(new Error("Media worker closed"));
        }
      }
      w.unref();
      void w.terminate().catch(() => undefined);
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
    };
  }
}
