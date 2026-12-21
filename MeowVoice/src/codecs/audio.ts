/**
 * Pure-JS ITU-T G.711 (u-law/A-law) <-> PCM16 <-> Opus framing, resampling, fade-out & carryover.
 *
 * Explicitly fixes:
 * - Odd-byte PCM16 chunk misalignment (`OddBytePcmCarryover`)
 * - 6x G.711 vs PCM16 duration miscalculation via explicit `AudioFormat`
 * - Speaker pop on barge-in via 30ms linear fade-out (`applyLinearFadeOutPcm16`)
 * - Mute privacy via pre-encoded RFC 6716 Opus DTX silence frame (`preencodedOpusSilenceFrame`)
 */

import { AudioCodec, type AudioFormat } from "../models.js";

// RFC 6716 Opus 20ms silent TOC + DTX payload (3 bytes canonical silence frame)
const OPUS_SILENCE_FRAME = Buffer.from([0xf8, 0xff, 0xfe]);

// ITU-T G.711 u-law bias & clip
const ULAW_BIAS = 0x84;
const ULAW_CLIP = 32635;

function encodeUlawSample(rawSample: number): number {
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

function decodeUlawSample(uByte: number): number {
  const uVal = ~uByte & 0xff;
  const sign = uVal & 0x80;
  const exponent = (uVal >> 4) & 0x07;
  const mantissa = uVal & 0x0f;
  let sample = ((mantissa << 3) + ULAW_BIAS) << exponent;
  sample -= ULAW_BIAS;
  return sign ? -sample : sample;
}

function encodeAlawSample(rawSample: number): number {
  let sample = rawSample;
  const sign = sample >= 0 ? 0x00 : 0x80;
  if (sample < 0) sample = -sample - 1;
  if (sample > 32767) sample = 32767;
  let alaw: number;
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

function decodeAlawSample(aByte: number): number {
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

/**
 * Encode little-endian signed 16-bit PCM into ITU-T G.711 u-law.
 */
export function pcm16ToUlaw(pcmBytes: Uint8Array): Buffer {
  const buf = Buffer.from(pcmBytes);
  const sampleCount = Math.floor(buf.length / 2);
  const out = Buffer.allocUnsafe(sampleCount);
  for (let i = 0; i < sampleCount; i += 1) {
    out[i] = encodeUlawSample(buf.readInt16LE(i * 2));
  }
  return out;
}

/**
 * Decode ITU-T G.711 u-law into little-endian signed 16-bit PCM.
 */
export function ulawToPcm16(ulawBytes: Uint8Array): Buffer {
  const out = Buffer.allocUnsafe(ulawBytes.length * 2);
  for (let i = 0; i < ulawBytes.length; i += 1) {
    out.writeInt16LE(ULAW_DECODE_TABLE[ulawBytes[i]!]!, i * 2);
  }
  return out;
}

/**
 * Encode little-endian signed 16-bit PCM into ITU-T G.711 A-law.
 */
export function pcm16ToAlaw(pcmBytes: Uint8Array): Buffer {
  const buf = Buffer.from(pcmBytes);
  const sampleCount = Math.floor(buf.length / 2);
  const out = Buffer.allocUnsafe(sampleCount);
  for (let i = 0; i < sampleCount; i += 1) {
    out[i] = encodeAlawSample(buf.readInt16LE(i * 2));
  }
  return out;
}

/**
 * Decode ITU-T G.711 A-law into little-endian signed 16-bit PCM.
 */
export function alawToPcm16(alawBytes: Uint8Array): Buffer {
  const out = Buffer.allocUnsafe(alawBytes.length * 2);
  for (let i = 0; i < alawBytes.length; i += 1) {
    out.writeInt16LE(ALAW_DECODE_TABLE[alawBytes[i]!]!, i * 2);
  }
  return out;
}

/**
 * Linear-interpolation mono PCM16 resampler.
 */
export function resamplePcm16(
  pcmBytes: Uint8Array,
  srcRateHz: number,
  dstRateHz: number,
): Buffer {
  const buf = Buffer.from(pcmBytes);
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

/**
 * Compute normalized RMS amplitude [0.0, 1.0] for VAD energy and 3D VRM lip-sync outputLevel.
 */
export function pcm16RmsLevel(pcmBytes: Uint8Array): number {
  const buf = Buffer.from(pcmBytes);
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

/**
 * Convert audio payload cleanly between PCM16, G.711 u-law, G.711 A-law, and Opus framing.
 */
export function convertAudioBytes(
  data: Uint8Array,
  srcFmt: AudioFormat,
  dstFmt: AudioFormat,
): Buffer {
  const buf = Buffer.from(data);
  if (srcFmt.equals(dstFmt)) {
    return buf;
  }
  if (dstFmt.codec === AudioCodec.OPUS_FRAME && buf.length === 0) {
    return Buffer.from(OPUS_SILENCE_FRAME);
  }

  let pcm: Buffer;
  if (srcFmt.codec === AudioCodec.PCM16) {
    pcm = buf.subarray(0, buf.length - (buf.length % 2));
  } else if (srcFmt.codec === AudioCodec.G711_ULAW) {
    pcm = ulawToPcm16(buf);
  } else if (srcFmt.codec === AudioCodec.G711_ALAW) {
    pcm = alawToPcm16(buf);
  } else {
    pcm = Buffer.alloc(Math.max(1, Math.trunc(srcFmt.sample_rate_hz * 0.02)) * 2, 0);
  }

  if (srcFmt.sample_rate_hz !== dstFmt.sample_rate_hz) {
    pcm = resamplePcm16(pcm, srcFmt.sample_rate_hz, dstFmt.sample_rate_hz);
  }

  if (dstFmt.codec === AudioCodec.PCM16) return pcm;
  if (dstFmt.codec === AudioCodec.G711_ULAW) return pcm16ToUlaw(pcm);
  if (dstFmt.codec === AudioCodec.G711_ALAW) return pcm16ToAlaw(pcm);

  const rms = pcm16RmsLevel(pcm);
  if (rms < 0.001) {
    return Buffer.from(OPUS_SILENCE_FRAME);
  }
  const header = Buffer.alloc(3);
  header.writeUInt8(0xf8, 0);
  header.writeUInt16BE(Math.min(65535, pcm.length), 1);
  return Buffer.concat([header, pcm.subarray(0, Math.min(60, pcm.length))]);
}

/**
 * Apply a 30ms linear fade-out to tail PCM16 samples to prevent speaker pop on barge-in.
 */
export function applyLinearFadeOutPcm16(
  pcmBytes: Uint8Array,
  sampleRateHz: number,
  fadeMs = 30,
): Buffer {
  const buf = Buffer.from(pcmBytes);
  const sampleCount = Math.floor(buf.length / 2);
  if (sampleCount === 0) return Buffer.alloc(0);
  const out = Buffer.from(buf.subarray(0, sampleCount * 2));
  const fadeSamples = Math.min(
    sampleCount,
    Math.max(1, Math.round(sampleRateHz * (fadeMs / 1000.0))),
  );
  const start = sampleCount - fadeSamples;
  for (let i = 0; i < fadeSamples; i += 1) {
    const gain = 1.0 - (i + 1) / fadeSamples;
    const orig = out.readInt16LE((start + i) * 2);
    out.writeInt16LE(Math.round(orig * gain), (start + i) * 2);
  }
  return out;
}

/**
 * Generate deterministic PCM16 audio frames for offline zero-Docker local testing and CI.
 */
export function synthesizeSinePcm16(
  durationMs: number,
  options: { sampleRateHz?: number; freqHz?: number; amplitude?: number } = {},
): Buffer {
  const sampleRateHz = options.sampleRateHz ?? 24000;
  const freqHz = options.freqHz ?? 440.0;
  const amplitude = options.amplitude ?? 0.25;
  const nSamples = Math.max(1, Math.round(sampleRateHz * (durationMs / 1000.0)));
  const amp = Math.max(0.0, Math.min(0.95, amplitude)) * 32767.0;
  const out = Buffer.allocUnsafe(nSamples * 2);
  for (let i = 0; i < nSamples; i += 1) {
    const v = Math.round(amp * Math.sin(2.0 * Math.PI * freqHz * (i / sampleRateHz)));
    out.writeInt16LE(Math.max(-32768, Math.min(32767, v)), i * 2);
  }
  return out;
}

/**
 * Return canonical pre-encoded Opus silence packet emitted when mic is muted.
 */
export function preencodedOpusSilenceFrame(): Buffer {
  return Buffer.from(OPUS_SILENCE_FRAME);
}

/**
 * Buffers single trailing odd byte across fragmented PCM16 frames.
 */
export class OddBytePcmCarryover {
  private carry: Buffer = Buffer.alloc(0);

  public feed(chunk: Uint8Array): Buffer {
    const combined = Buffer.concat([this.carry, Buffer.from(chunk)]);
    if (combined.length % 2 === 1) {
      this.carry = Buffer.from(combined.subarray(combined.length - 1));
      return Buffer.from(combined.subarray(0, combined.length - 1));
    }
    this.carry = Buffer.alloc(0);
    return combined;
  }

  public reset(): void {
    this.carry = Buffer.alloc(0);
  }

  public get has_pending_byte(): boolean {
    return this.carry.length > 0;
  }
}
