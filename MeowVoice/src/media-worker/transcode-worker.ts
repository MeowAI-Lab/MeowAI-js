/**
 * Compiled ESM worker thread entrypoint for off-main-loop audio transcoding and RMS metering.
 *
 * Reuses canonical codec implementations from `../codecs/audio.js` (zero duplicated codec code).
 */

import { parentPort, threadId } from "node:worker_threads";

import { convertAudioBytes, pcm16RmsLevel } from "../codecs/audio.js";
import { AudioCodec, AudioFormat } from "../models.js";

export interface SerializedAudioFormat {
  readonly codec: AudioCodec;
  readonly sample_rate_hz: number;
  readonly channels: number;
}

export interface TranscodeWorkerJobRequest {
  readonly id: number;
  readonly data: Uint8Array;
  readonly srcFmt: SerializedAudioFormat;
  readonly dstFmt: SerializedAudioFormat;
}

export interface TranscodeWorkerReplyOk {
  readonly id: number;
  readonly ok: true;
  readonly data: Uint8Array;
  readonly rms: number;
  readonly rssMb: number;
  readonly threadId: number;
}

export interface TranscodeWorkerReplyError {
  readonly id: number;
  readonly ok: false;
  readonly error: string;
}

export type TranscodeWorkerResponseMessage = TranscodeWorkerReplyOk | TranscodeWorkerReplyError;

if (parentPort) {
  const port = parentPort;
  port.on("message", (msg: TranscodeWorkerJobRequest) => {
    try {
      const srcFmt = new AudioFormat(msg.srcFmt);
      const dstFmt = new AudioFormat(msg.dstFmt);
      const out = convertAudioBytes(msg.data, srcFmt, dstFmt);
      const pcmForRms =
        dstFmt.codec === AudioCodec.PCM16
          ? out
          : convertAudioBytes(
              out,
              dstFmt,
              new AudioFormat({
                codec: AudioCodec.PCM16,
                sample_rate_hz: dstFmt.sample_rate_hz,
                channels: dstFmt.channels,
              }),
            );
      const rms = pcm16RmsLevel(pcmForRms);
      // Track worker-local V8 heapUsed (not shared process-wide RSS) so main-thread memory never causes worker thrash
      const rssMb = Number((process.memoryUsage().heapUsed / (1024 * 1024)).toFixed(2));
      const copied = new Uint8Array(out.byteLength);
      copied.set(out);
      const reply: TranscodeWorkerReplyOk = {
        id: msg.id,
        ok: true,
        data: copied,
        rms,
        rssMb,
        threadId,
      };
      port.postMessage(reply, [copied.buffer]);
    } catch (err) {
      const reply: TranscodeWorkerReplyError = {
        id: msg.id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      port.postMessage(reply);
    }
  });
}
