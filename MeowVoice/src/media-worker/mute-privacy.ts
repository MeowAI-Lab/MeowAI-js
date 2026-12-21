/**
 * Mute-Toggle Privacy Redline & Bluetooth Audio Profile Reset.
 */

import { OddBytePcmCarryover, preencodedOpusSilenceFrame } from "../codecs/audio.js";

export class MuteControlQueueSaturatedError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "MuteControlQueueSaturatedError";
  }
}

export interface MuteToggleResult {
  readonly generation: number;
  readonly is_muted: boolean;
  readonly buffers_reset: boolean;
  readonly capture_boundary_seq: number;
}

const VALID_BT_RATES = new Set([8000, 16000, 24000, 44100, 48000]);

export class MutePrivacyController {
  private gen = 0; // even = unmuted, odd = muted
  private captureBoundarySeq = 0;
  private controlQueueDepth = 0;
  private readonly maxControlQueue: number;
  private readonly carryover = new OddBytePcmCarryover();
  private readonly pendingMicBuffer: Buffer[] = [];
  private outputRateHz: number;
  private terminated = false;
  private dspResets = 0;

  public constructor(options: { maxControlQueue?: number; outputSampleRateHz?: number } = {}) {
    this.maxControlQueue = options.maxControlQueue ?? 16;
    this.outputRateHz = options.outputSampleRateHz ?? 24000;
  }

  public get is_muted(): boolean {
    return this.gen % 2 === 1;
  }

  public get generation(): number {
    return this.gen;
  }

  public get session_terminated(): boolean {
    return this.terminated;
  }

  public get output_sample_rate_hz(): number {
    return this.outputRateHz;
  }

  public get dsp_reset_count(): number {
    return this.dspResets;
  }

  public simulateControlQueueBacklog(depth: number): void {
    this.controlQueueDepth = Math.max(0, depth);
  }

  public setMuted(muted: boolean, currentSeq: number): MuteToggleResult {
    if (this.controlQueueDepth >= this.maxControlQueue) {
      this.terminated = true;
      this.pendingMicBuffer.length = 0;
      this.carryover.reset();
      throw new MuteControlQueueSaturatedError(
        "PRIVACY REDLINE: Mute control queue saturated; terminating voice session immediately",
      );
    }
    const currentlyMuted = this.gen % 2 === 1;
    if (muted !== currentlyMuted) {
      this.gen += 1;
      this.captureBoundarySeq = currentSeq;
      this.resetDsp();
    }
    return Object.freeze({
      generation: this.gen,
      is_muted: this.gen % 2 === 1,
      buffers_reset: true,
      capture_boundary_seq: this.captureBoundarySeq,
    });
  }

  public filterOutboundMicFrame(
    seq: number,
    frameBytes: Uint8Array,
  ): readonly [Buffer, boolean] {
    if (this.terminated) {
      return [preencodedOpusSilenceFrame(), true];
    }
    if (this.gen % 2 === 1 || seq <= this.captureBoundarySeq) {
      return [preencodedOpusSilenceFrame(), true];
    }
    const aligned = this.carryover.feed(frameBytes);
    if (aligned.length === 0) {
      return [Buffer.alloc(0), false];
    }
    return [aligned, false];
  }

  public handleBluetoothProfileSwitch(queriedOutputSampleRateHz: number): number {
    if (!VALID_BT_RATES.has(queriedOutputSampleRateHz)) {
      throw new Error(`Unsupported Bluetooth output sample rate: ${queriedOutputSampleRateHz}`);
    }
    this.outputRateHz = queriedOutputSampleRateHz;
    this.resetDsp();
    return this.outputRateHz;
  }

  private resetDsp(): void {
    this.pendingMicBuffer.length = 0;
    this.carryover.reset();
    this.dspResets += 1;
  }
}
