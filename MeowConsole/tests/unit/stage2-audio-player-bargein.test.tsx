// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { RealtimeAudioPlayer } from "@/client/transport/audio-player";

describe("Stage 2: Browser RealtimeAudioPlayer <200ms Barge-In Flush & Hardware Latency Calibration", () => {
  it("calibrates played_ms minus baseLatency+outputLatency, pauses provisionally & flushes under 50ms", () => {
    const player = new RealtimeAudioPlayer({
      baseLatencyS: 0.015,
      outputLatencyS: 0.025,
    });
    // 24kHz PCM16: 1000ms = 24000 samples = 48000 bytes
    const pcm1000ms = new Uint8Array(48_000);
    expect(player.enqueuePcm16("s2s_turn_1", pcm1000ms, 24_000)).toBe(1);
    expect(player.isPlaying).toBe(true);

    // Advance 500ms rendered (12000 samples); hardware latency = 40ms -> calibrated = 460ms
    player.advanceRenderedSamples(12_000);
    const cursor = player.getPlaybackCursor();
    expect(cursor).not.toBeNull();
    expect(cursor!.calibrated_played_ms).toBe(460);
    expect(cursor!.rendered_samples).toBe(12_000);

    // Provisional pause freezes playback cursor without dropping queue
    player.pauseProvisional();
    expect(player.isProvisionallyPaused).toBe(true);
    expect(player.isPlaying).toBe(false);
    player.advanceRenderedSamples(2_400);
    expect(player.getPlaybackCursor()!.rendered_samples).toBe(12_000);

    // False alarm recovery resumes seamlessly
    player.resumeProvisional();
    expect(player.isPlaying).toBe(true);

    // Confirmed Barge-in flushes queue atomically in <50ms and emits calibrated cursor
    const receipt = player.flushImmediate();
    expect(receipt.itemId).toBe("s2s_turn_1");
    expect(receipt.flushedChunks).toBe(1);
    expect(receipt.flushLatencyMs).toBeLessThan(50);
    expect(receipt.cursor?.calibrated_played_ms).toBe(460);
    expect(player.queuedChunkCount).toBe(0);
    expect(player.isPlaying).toBe(false);
  });
});
