/**
 * Crawl TTS Synthesizer Protocol, Walk Real-Recording Fixtures & Deterministic Acoustic Impairments.
 */

import fs from "node:fs";

import { convertAudioBytes, synthesizeSinePcm16 } from "../codecs/audio.js";
import { AudioCodec, AudioFormat } from "../models.js";

export interface TtsSynthesizerProtocol {
  synthesize(text: string, audioFormat: AudioFormat): Buffer;
}

export class OfflineTtsSynthesizer implements TtsSynthesizerProtocol {
  public synthesize(text: string, audioFormat: AudioFormat): Buffer {
    const durationMs = Math.max(240.0, Math.min(2000.0, text.trim().length * 45.0));
    const pcm = synthesizeSinePcm16(durationMs, {
      sampleRateHz: audioFormat.sample_rate_hz,
      amplitude: 0.25,
    });
    if (audioFormat.codec === AudioCodec.PCM16) {
      return pcm;
    }
    const pcmFmt = new AudioFormat({
      codec: AudioCodec.PCM16,
      sample_rate_hz: audioFormat.sample_rate_hz,
      channels: audioFormat.channels,
    });
    return convertAudioBytes(pcm, pcmFmt, audioFormat);
  }
}

function createMulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Deterministically inject white noise, zeroed packet-loss frames, and tail truncation into PCM16. */
export function injectAcousticImpairments(
  pcmBytes: Uint8Array,
  options: {
    noise_amp?: number;
    packet_loss_pct?: number;
    tail_truncate_ratio?: number;
    frame_bytes?: number;
    seed?: number;
  } = {},
): Buffer {
  if (pcmBytes.byteLength === 0) return Buffer.alloc(0);
  const buf = Buffer.from(pcmBytes);
  const rand = createMulberry32(options.seed ?? 42);
  const noiseAmp = options.noise_amp ?? 0.0;
  const packetLossPct = options.packet_loss_pct ?? 0.0;
  const tailTruncateRatio = options.tail_truncate_ratio ?? 0.0;
  const frameBytes = options.frame_bytes ?? 320;

  if (noiseAmp > 0.0) {
    const maxDelta = Math.round(Math.min(1.0, noiseAmp) * 32767.0);
    const sampleCount = Math.floor(buf.length / 2);
    for (let i = 0; i < sampleCount; i += 1) {
      const offset = i * 2;
      const sample = buf.readInt16LE(offset);
      const delta = Math.floor((rand() * 2 - 1) * maxDelta);
      const clamped = Math.max(-32768, Math.min(32767, sample + delta));
      buf.writeInt16LE(clamped, offset);
    }
  }

  if (packetLossPct > 0.0 && frameBytes >= 2) {
    const lossProb = Math.max(0.0, Math.min(1.0, packetLossPct / 100.0));
    const step = frameBytes - (frameBytes % 2);
    for (let start = 0; start < buf.length; start += step) {
      if (rand() < lossProb) {
        const end = Math.min(buf.length, start + step);
        buf.fill(0, start, end);
      }
    }
  }

  if (tailTruncateRatio > 0.0) {
    const keepRatio = Math.max(0.05, 1.0 - Math.min(0.95, tailTruncateRatio));
    let keepLen = Math.floor(buf.length * keepRatio);
    keepLen -= keepLen % 2;
    return Buffer.from(buf.subarray(0, keepLen));
  }

  return buf;
}

export interface WalkRecordingFixtureData {
  readonly fixture_id: string;
  readonly utterance_text: string;
  readonly audio_bytes: Buffer;
  readonly audio_format: AudioFormat;
  readonly accent_tag: string;
  readonly dialect_tag: string;
  readonly expected_tool: string | null;
  readonly expected_db_key: string | null;
  readonly asr_homophone_variant: string | null;
}

export class WalkRecordingFixture implements WalkRecordingFixtureData {
  public readonly fixture_id: string;
  public readonly utterance_text: string;
  public readonly audio_bytes: Buffer;
  public readonly audio_format: AudioFormat;
  public readonly accent_tag: string;
  public readonly dialect_tag: string;
  public readonly expected_tool: string | null;
  public readonly expected_db_key: string | null;
  public readonly asr_homophone_variant: string | null;

  public constructor(input: {
    fixture_id: string;
    utterance_text: string;
    audio_bytes: Uint8Array;
    audio_format: AudioFormat;
    accent_tag?: string;
    dialect_tag?: string;
    expected_tool?: string | null;
    expected_db_key?: string | null;
    asr_homophone_variant?: string | null;
  }) {
    this.fixture_id = input.fixture_id;
    this.utterance_text = input.utterance_text;
    this.audio_bytes = Buffer.from(input.audio_bytes);
    this.audio_format = input.audio_format;
    this.accent_tag = input.accent_tag ?? "standard";
    this.dialect_tag = input.dialect_tag ?? "mandarin";
    this.expected_tool = input.expected_tool ?? null;
    this.expected_db_key = input.expected_db_key ?? null;
    this.asr_homophone_variant = input.asr_homophone_variant ?? null;
  }

  /** Parse PCM16 data and sample rate from a sanitized standard RIFF/WAVE byte buffer. */
  public static fromWavBytes(
    wavBytes: Uint8Array,
    meta: {
      fixture_id: string;
      utterance_text: string;
      accent_tag?: string;
      dialect_tag?: string;
      expected_tool?: string | null;
      expected_db_key?: string | null;
      asr_homophone_variant?: string | null;
    },
  ): WalkRecordingFixture {
    const buf = Buffer.from(wavBytes);
    if (
      buf.length < 44 ||
      buf.subarray(0, 4).toString("ascii") !== "RIFF" ||
      buf.subarray(8, 12).toString("ascii") !== "WAVE"
    ) {
      throw new Error("INVALID_WAV_HEADER");
    }
    let channels = 1;
    let sampleRate = 8000;
    let pcmData: Buffer = Buffer.alloc(0);
    let offset = 12;
    while (offset + 8 <= buf.length) {
      const chunkId = buf.subarray(offset, offset + 4).toString("ascii");
      const chunkSize = buf.readUInt32LE(offset + 4);
      const dataStart = offset + 8;
      const dataEnd = Math.min(buf.length, dataStart + chunkSize);
      if (chunkId === "fmt " && chunkSize >= 16) {
        channels = buf.readUInt16LE(dataStart + 2);
        sampleRate = buf.readUInt32LE(dataStart + 4);
      } else if (chunkId === "data") {
        pcmData = Buffer.from(buf.subarray(dataStart, dataEnd));
      }
      offset = dataStart + chunkSize + (chunkSize % 2);
    }
    return new WalkRecordingFixture({
      fixture_id: meta.fixture_id,
      utterance_text: meta.utterance_text,
      audio_bytes: pcmData,
      audio_format: new AudioFormat({
        codec: AudioCodec.PCM16,
        sample_rate_hz: sampleRate,
        channels,
      }),
      accent_tag: meta.accent_tag ?? "regional",
      dialect_tag: meta.dialect_tag ?? "mixed",
      expected_tool: meta.expected_tool ?? null,
      expected_db_key: meta.expected_db_key ?? null,
      asr_homophone_variant: meta.asr_homophone_variant ?? null,
    });
  }

  public static fromWavFile(
    filePath: string,
    meta: {
      fixture_id: string;
      utterance_text: string;
      accent_tag?: string;
      dialect_tag?: string;
      expected_tool?: string | null;
      expected_db_key?: string | null;
      asr_homophone_variant?: string | null;
    },
  ): WalkRecordingFixture {
    return WalkRecordingFixture.fromWavBytes(fs.readFileSync(filePath), meta);
  }
}
