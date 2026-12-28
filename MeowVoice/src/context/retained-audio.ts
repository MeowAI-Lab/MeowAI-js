/**
 * Bounded Retained Audio Budget (64 MiB byte cap + exact BigInt cross-sample-rate duration cap).
 */

export interface RetainedAudioEntry {
  readonly item_id: string;
  readonly direction: string;
  readonly sample_rate_hz: number;
  readonly bytes_per_sample: number;
  transcript: string;
  audio_bytes: Buffer | null;
}

export class RetainedAudioBudget {
  public readonly max_bytes: number;
  public readonly max_seconds: number;
  public readonly input_sample_rate_hz: number;
  public readonly output_sample_rate_hz: number;

  private readonly weightUnit: bigint;
  private readonly maxWeightedBudget: bigint;
  private currentBytes = 0;
  private currentWeighted = 0n;
  private readonly entries: RetainedAudioEntry[] = [];
  private evictedCount = 0;

  public constructor(
    options: {
      maxBytes?: number;
      maxSeconds?: number;
      inputSampleRateHz?: number;
      outputSampleRateHz?: number;
    } = {},
  ) {
    this.max_bytes = options.maxBytes ?? 64 * 1024 * 1024;
    this.max_seconds = options.maxSeconds ?? 180;
    this.input_sample_rate_hz = options.inputSampleRateHz ?? 16000;
    this.output_sample_rate_hz = options.outputSampleRateHz ?? 24000;

    this.weightUnit =
      2n * BigInt(this.input_sample_rate_hz) * BigInt(this.output_sample_rate_hz);
    this.maxWeightedBudget = BigInt(this.max_seconds) * this.weightUnit;
  }

  private entryWeight(byteLen: number, sampleRateHz: number, bytesPerSample: number): bigint {
    const denom = BigInt(Math.max(1, bytesPerSample * sampleRateHz));
    return (BigInt(byteLen) * this.weightUnit) / denom;
  }

  public append(options: {
    itemId: string;
    direction: string;
    audioBytes: Uint8Array;
    sampleRateHz: number;
    bytesPerSample?: number;
    transcript?: string;
  }): RetainedAudioEntry {
    const buf = Buffer.from(options.audioBytes);
    const bps = options.bytesPerSample ?? 2;
    const entry: RetainedAudioEntry = {
      item_id: options.itemId,
      direction: options.direction,
      sample_rate_hz: options.sampleRateHz,
      bytes_per_sample: bps,
      transcript: options.transcript ?? "",
      audio_bytes: buf,
    };
    this.entries.push(entry);
    this.currentBytes += buf.length;
    this.currentWeighted += this.entryWeight(buf.length, options.sampleRateHz, bps);
    this.evictOldestAudioOnly();
    return entry;
  }

  private evictOldestAudioOnly(): void {
    for (const entry of this.entries) {
      if (
        this.currentBytes <= this.max_bytes &&
        this.currentWeighted <= this.maxWeightedBudget
      ) {
        break;
      }
      if (entry.audio_bytes === null) continue;
      const byteLen = entry.audio_bytes.length;
      this.currentBytes = Math.max(0, this.currentBytes - byteLen);
      const w = this.entryWeight(byteLen, entry.sample_rate_hz, entry.bytes_per_sample);
      this.currentWeighted = this.currentWeighted > w ? this.currentWeighted - w : 0n;
      entry.audio_bytes = null;
      this.evictedCount += 1;
    }
  }

  public updateTranscript(itemId: string, transcript: string): boolean {
    let updated = false;
    for (const entry of this.entries) {
      if (entry.item_id === itemId) {
        entry.transcript = transcript;
        updated = true;
      }
    }
    return updated;
  }

  public get current_bytes(): number {
    return this.currentBytes;
  }

  public get current_seconds(): number {
    return Number((Number(this.currentWeighted) / Math.max(1, Number(this.weightUnit))).toFixed(3));
  }

  public get evicted_audio_count(): number {
    return this.evictedCount;
  }

  public get all_transcripts(): string[] {
    return this.entries.filter((e) => e.transcript.length > 0).map((e) => e.transcript);
  }

  public getLatestOutputAudio(): Buffer {
    for (let i = this.entries.length - 1; i >= 0; i -= 1) {
      const e = this.entries[i]!;
      if (e.direction === "output" && e.audio_bytes && e.audio_bytes.byteLength > 0) {
        return e.audio_bytes;
      }
    }
    return Buffer.alloc(0);
  }

  public clearRawAudio(): number {
    let cleared = 0;
    for (const entry of this.entries) {
      if (entry.audio_bytes !== null) {
        entry.audio_bytes = null;
        cleared += 1;
      }
    }
    this.currentBytes = 0;
    this.currentWeighted = 0n;
    return cleared;
  }
}
