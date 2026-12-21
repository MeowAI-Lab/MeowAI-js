/**
 * Unit & invariant tests for codecs, VideoFrameSampler, Provisional VAD, PlaybackTracker, MutePrivacy & MediaWorker.
 */

import { describe, expect, it } from "vitest";

import {
  alawToPcm16,
  applyLinearFadeOutPcm16,
  convertAudioBytes,
  OddBytePcmCarryover,
  pcm16RmsLevel,
  pcm16ToAlaw,
  pcm16ToUlaw,
  preencodedOpusSilenceFrame,
  resamplePcm16,
  synthesizeSinePcm16,
  ulawToPcm16,
} from "../src/codecs/audio.js";
import { VideoFrameDoSError, VideoFrameSampler } from "../src/codecs/video.js";
import {
  MuteControlQueueSaturatedError,
  MutePrivacyController,
} from "../src/media-worker/mute-privacy.js";
import { ProvisionalVadEngine } from "../src/media-worker/vad.js";
import { BackpressureRejectedError, IsolatedMediaWorker } from "../src/media-worker/worker.js";
import { AudioCodec, AudioFormat, VisualAssetOrigin } from "../src/models.js";
import { PlaybackTracker } from "../src/playback/tracker.js";
import { truncateTranscriptCjkSafe } from "../src/playback/truncation.js";

describe("Codecs, VideoFrameSampler, VAD, PlaybackTracker, MutePrivacy & MediaWorker", () => {
  it("g711 u-law/A-law roundtrip and 6x duration immunity", () => {
    const g711Fmt = new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000, channels: 1 });
    const pcm24Fmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 24000, channels: 1 });
    expect(g711Fmt.msForBytes(160)).toBe(20.0);
    expect(pcm24Fmt.msForBytes(960)).toBe(20.0);

    const pcm8k = synthesizeSinePcm16(40.0, {
      sampleRateHz: 8000,
      freqHz: 440.0,
      amplitude: 0.4,
    });
    const ulaw = pcm16ToUlaw(pcm8k);
    expect(ulaw.byteLength).toBe(320);
    const decU = ulawToPcm16(ulaw);
    expect(decU.byteLength).toBe(pcm8k.byteLength);
    expect(pcm16RmsLevel(decU)).toBeGreaterThan(0.2);

    const alaw = pcm16ToAlaw(pcm8k);
    const decA = alawToPcm16(alaw);
    expect(decA.byteLength).toBe(pcm8k.byteLength);
    expect(pcm16RmsLevel(decA)).toBeGreaterThan(0.2);

    const pcm24k = resamplePcm16(pcm8k, 8000, 24000);
    expect(Math.abs(pcm24Fmt.msForBytes(pcm24k.byteLength) - 40.0)).toBeLessThanOrEqual(1.0);
    const backUlaw = convertAudioBytes(pcm24k, pcm24Fmt, g711Fmt);
    expect(Math.abs(g711Fmt.msForBytes(backUlaw.byteLength) - 40.0)).toBeLessThanOrEqual(1.0);
  });

  it("odd-byte PCM carryover and 30ms linear fade-out", () => {
    const carry = new OddBytePcmCarryover();
    const raw = synthesizeSinePcm16(40.0, { sampleRateHz: 16000, amplitude: 0.5 });
    const out1 = carry.feed(raw.subarray(0, 101));
    expect(out1.byteLength).toBe(100);
    expect(carry.has_pending_byte).toBe(true);
    const out2 = carry.feed(raw.subarray(101));
    expect(carry.has_pending_byte).toBe(false);
    expect(Buffer.concat([out1, out2])).toEqual(raw);

    const faded = applyLinearFadeOutPcm16(raw, 16000, 30);
    expect(faded.byteLength).toBe(raw.byteLength);
    expect(pcm16RmsLevel(faded.subarray(faded.byteLength - 64))).toBeLessThan(
      pcm16RmsLevel(raw.subarray(raw.byteLength - 64)),
    );
  });

  it("video sampler FPS throttle, pHash dedup, 4-layer DoS & evidence segregation", () => {
    const sampler = new VideoFrameSampler("vs_vid", {
      targetFps: 1.0,
      phashDedupThreshold: 0.98,
      slidingWindowFrames: 2,
      maxFrameBytes: 4096,
      maxDimension: 1280,
      maxDecodeMs: 100.0,
      maxFramesPerSession: 3,
    });
    const asc = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const desc = Buffer.from(Array.from({ length: 256 }, (_, i) => 255 - i));
    const frameA = Buffer.concat([asc, asc, asc, asc]);
    const frameB = Buffer.concat([desc, desc, desc, desc]);

    const f1 = sampler.ingestFrame({
      frameBytes: frameA,
      width: 640,
      height: 480,
      timestampMs: 0.0,
      origin: VisualAssetOrigin.EVIDENCE_SNAPSHOT,
    });
    expect(f1).not.toBeNull();
    expect(
      sampler.ingestFrame({ frameBytes: frameB, width: 640, height: 480, timestampMs: 200.0 }),
    ).toBeNull();
    expect(
      sampler.ingestFrame({ frameBytes: frameA, width: 640, height: 480, timestampMs: 1500.0 }),
    ).toBeNull();

    const diag = sampler.ingestFrame({
      frameBytes: frameB,
      width: 640,
      height: 480,
      timestampMs: 2500.0,
      origin: VisualAssetOrigin.AI_DIAGRAM,
    });
    expect(diag).not.toBeNull();
    expect(sampler.evidence_snapshots).toHaveLength(1);
    expect(sampler.ai_diagrams).toHaveLength(1);
    expect(sampler.evidence_snapshots[0]?.origin).toBe(VisualAssetOrigin.EVIDENCE_SNAPSHOT);

    expect(() =>
      sampler.ingestFrame({
        frameBytes: Buffer.alloc(5000, 0x78),
        width: 640,
        height: 480,
        timestampMs: 4000.0,
      }),
    ).toThrow(VideoFrameDoSError);
    expect(() =>
      sampler.ingestFrame({
        frameBytes: frameB,
        width: 4096,
        height: 480,
        timestampMs: 4000.0,
      }),
    ).toThrow(VideoFrameDoSError);
    expect(() =>
      sampler.ingestFrame({
        frameBytes: frameB,
        width: 640,
        height: 480,
        timestampMs: 4000.0,
        decodeDurationMs: 250.0,
      }),
    ).toThrow(VideoFrameDoSError);
  });

  it("provisional VAD pre-roll, cough recovery & CJK-safe truncation", () => {
    const fmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 16000 });
    const vad = new ProvisionalVadEngine({ audioFormat: fmt, onsetPaddingSeconds: 0.25 });

    const quiet = synthesizeSinePcm16(125.0, { sampleRateHz: 16000, amplitude: 0.005 });
    vad.pushAudioFrame(quiet, { provisionalItemId: "p0", assistantIsPlaying: true });
    vad.pushAudioFrame(quiet, { provisionalItemId: "p0", assistantIsPlaying: true });

    const loud = synthesizeSinePcm16(80.0, { sampleRateHz: 16000, amplitude: 0.35 });
    const d1 = vad.pushAudioFrame(loud, { provisionalItemId: "p1", assistantIsPlaying: true });
    expect(d1.action).toBe("provisional_pause");
    expect(d1.onset_padded_audio.byteLength).toBeGreaterThan(loud.byteLength);

    const d2 = vad.resolveProvisionalTranscript("[cough]");
    expect(d2.action).toBe("resume_playback_and_delete_item");
    expect(d2.false_alarm_recovered).toBe(true);

    const d3 = vad.pushAudioFrame(loud, { provisionalItemId: "p2", assistantIsPlaying: true });
    expect(d3.action).toBe("provisional_pause");
    const d4 = vad.resolveProvisionalTranscript("等一下我直接报故障码");
    expect(d4.action).toBe("commit_barge_in");

    const cn = "请先断开二号支路空开确认电源指示灯是否恢复常绿，然后回报给我。";
    const [heard, tail] = truncateTranscriptCjkSafe(cn, {
      audioEndMs: 1200.0,
      totalAudioMs: 3000.0,
    });
    expect(heard.length).toBeGreaterThanOrEqual(6);
    expect(tail.length).toBeGreaterThanOrEqual(6);
    expect(heard + tail).toBe(cn);
  });

  it("playback tracker carrier marks, content_index preservation, bounds & immediate GC", () => {
    const tracker = new PlaybackTracker({ carrierMarkIntervalMs: 160, fadeOutMs: 30 });
    const g711 = new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 });
    const marks = tracker.registerSentAudio({
      itemId: "a1",
      contentIndex: 1,
      audioBytes: Buffer.alloc(3840, 0x7f),
      audioFormat: g711,
      transcriptDelta: "您好，MeowVoice 语音助手正在为您查询服务状态。",
    });
    expect(marks).toEqual(["a1:m1", "a1:m2", "a1:m3"]);
    expect(tracker.acknowledgeCarrierMark("a1:m2")).toBe(320.0);

    const [rec] = tracker.commitBargeInTruncation({ revision: 5 });
    expect(rec).not.toBeNull();
    expect(rec?.content_index).toBe(1);
    expect(rec!.audio_end_ms).toBeGreaterThanOrEqual(0.0);
    expect(rec!.audio_end_ms).toBeLessThanOrEqual(rec!.server_sent_ms);
    expect(rec!.audio_end_ms).toBe(320.0);
    expect(rec!.heard_text).not.toBe("");
    expect(tracker.tracked_item_count).toBe(0);
    expect(tracker.active_item_id).toBeNull();
  });

  it("mute privacy hard reset, queue saturation & media worker backpressure", async () => {
    const mute = new MutePrivacyController({ maxControlQueue: 4, outputSampleRateHz: 24000 });
    const res = mute.setMuted(true, 10);
    expect(res.is_muted).toBe(true);
    expect(res.generation).toBe(1);
    expect(res.buffers_reset).toBe(true);

    const sample = Buffer.alloc(80, 0x01);
    const [payload, isSil] = mute.filterOutboundMicFrame(11, sample);
    expect(isSil).toBe(true);
    expect(payload).toEqual(preencodedOpusSilenceFrame());

    mute.setMuted(false, 12);
    const [, stillSil] = mute.filterOutboundMicFrame(12, sample);
    expect(stillSil).toBe(true);
    const [, liveSil] = mute.filterOutboundMicFrame(13, sample);
    expect(liveSil).toBe(false);

    expect(mute.handleBluetoothProfileSwitch(48000)).toBe(48000);
    expect(mute.output_sample_rate_hz).toBe(48000);

    mute.simulateControlQueueBacklog(4);
    expect(() => mute.setMuted(true, 14)).toThrow(MuteControlQueueSaturatedError);
    expect(mute.session_terminated).toBe(true);

    const worker = new IsolatedMediaWorker({ maxInflightPackets: 2, maxInflightBytes: 200 });
    try {
      const src = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 8000 });
      const dst = new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 });
      const ok = await worker.transcode(Buffer.alloc(100, 0), src, dst);
      expect(ok.data.byteLength).toBe(50);
      await expect(worker.transcode(Buffer.alloc(400, 0), src, dst)).rejects.toThrow(
        BackpressureRejectedError,
      );
    } finally {
      worker.close();
    }
  });

  it("IsolatedMediaWorker with useWorkerThread=true transcodes PCM16 <-> u-law/A-law off-thread, recycles & closes cleanly", async () => {
    const worker = new IsolatedMediaWorker({
      useWorkerThread: true,
      maxInflightPackets: 8,
      maxInflightBytes: 64 * 1024,
    });
    try {
      const pcm24Fmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 24000 });
      const pcm8Fmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 8000 });
      const ulaw8Fmt = new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 });
      const alaw8Fmt = new AudioFormat({ codec: AudioCodec.G711_ALAW, sample_rate_hz: 8000 });

      const pcm24k = synthesizeSinePcm16(40.0, {
        sampleRateHz: 24000,
        freqHz: 440.0,
        amplitude: 0.4,
      });

      const resUlaw = await worker.transcode(pcm24k, pcm24Fmt, ulaw8Fmt);
      const expectedUlaw = convertAudioBytes(pcm24k, pcm24Fmt, ulaw8Fmt);
      expect(resUlaw.data).toEqual(expectedUlaw);
      expect(resUlaw.rms_level).toBe(pcm16RmsLevel(ulawToPcm16(expectedUlaw)));
      expect(resUlaw.rms_level).toBeGreaterThan(0.2);
      expect(resUlaw.worker_rss_mb).toBeGreaterThan(0);

      const firstThreadId = worker.worker_thread_id;
      expect(firstThreadId).not.toBeNull();
      expect(firstThreadId!).toBeGreaterThan(0);
      expect(worker.stats["worker_thread_enabled"]).toBe(1);
      expect(worker.stats["worker_thread_active"]).toBe(1);
      expect(worker.stats["worker_spawn_count"]).toBe(1);

      const resPcm = await worker.transcode(resUlaw.data, ulaw8Fmt, pcm8Fmt);
      const expectedPcm = ulawToPcm16(resUlaw.data);
      expect(resPcm.data).toEqual(expectedPcm);
      expect(resPcm.rms_level).toBe(pcm16RmsLevel(expectedPcm));

      const resAlaw = await worker.transcode(pcm24k, pcm24Fmt, alaw8Fmt);
      expect(resAlaw.data).toEqual(convertAudioBytes(pcm24k, pcm24Fmt, alaw8Fmt));

      // Genuine worker termination & handle reset on idle recycle
      expect(worker.recycleIfIdle()).toBe(true);
      expect(worker.worker_thread_id).toBeNull();
      expect(worker.stats["worker_thread_active"]).toBe(0);
      expect(worker.stats["recycled_count"]).toBe(1);

      // Subsequent transcode spawns a fresh worker thread
      const resAfterRecycle = await worker.transcode(pcm24k, pcm24Fmt, ulaw8Fmt);
      expect(resAfterRecycle.data).toEqual(expectedUlaw);
      expect(resAfterRecycle.rms_level).toBe(resUlaw.rms_level);
      expect(worker.stats["worker_spawn_count"]).toBe(2);
      expect(worker.worker_thread_id).not.toBeNull();
      expect(worker.worker_thread_id).not.toBe(firstThreadId);
    } finally {
      worker.close();
      expect(worker.worker_thread_id).toBeNull();
      expect(worker.stats["worker_thread_active"]).toBe(0);
    }
  });
});
