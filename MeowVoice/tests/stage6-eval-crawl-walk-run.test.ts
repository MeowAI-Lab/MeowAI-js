/**
 * Stage 6 tests: Crawl-Walk-Run voice evals, JointGroundTruthJudge (False-Fail/False-Pass),
 * Walk real WAV fixture + impairment injection, AdversarialCallerSimulator, and --stage CLI/REST.
 */

import { describe, expect, it } from "vitest";

import {
  AdversarialCallerSimulator,
  AudioCodec,
  AudioFormat,
  injectAcousticImpairments,
  inspectAudioFidelity,
  JointGroundTruthJudge,
  MeowVoiceRuntime,
  synthesizeSinePcm16,
  VoiceEvalHarness,
  VoiceSettings,
  WalkRecordingFixture,
} from "../src/index.js";
import { createApp } from "../src/server-entry.js";
import { main as cliMain } from "../src/cli.js";

function makeWavBytes(pcm16: Buffer, sampleRateHz = 8000): Buffer {
  const header = Buffer.alloc(44);
  header.write("RIFF", 0, "ascii");
  header.writeUInt32LE(36 + pcm16.length, 4);
  header.write("WAVE", 8, "ascii");
  header.write("fmt ", 12, "ascii");
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(1, 22);
  header.writeUInt32LE(sampleRateHz, 24);
  header.writeUInt32LE(sampleRateHz * 2, 28);
  header.writeUInt16LE(2, 32);
  header.writeUInt16LE(16, 34);
  header.write("data", 36, "ascii");
  header.writeUInt32LE(pcm16.length, 40);
  return Buffer.concat([header, pcm16]);
}

describe("Stage 6: Crawl -> Walk -> Run Voice Evals & Joint Ground-Truth Judge", () => {
  it("prevents False-Pass on truncated audio and prevents False-Fail on ASR mismatch when audio+tool+DB succeed", () => {
    const fmt = new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 24000 });
    const fullAudio = synthesizeSinePcm16(400.0, { sampleRateHz: 24000, amplitude: 0.25 });
    const truncatedAudio = injectAcousticImpairments(fullAudio, { tail_truncate_ratio: 0.7 });
    const judge = new JointGroundTruthJudge();

    const truncCheck = inspectAudioFidelity(truncatedAudio, fmt, { expected_min_ms: 380.0 });
    expect(truncCheck.truncated).toBe(true);
    const fpVerdict = judge.evaluate({
      audio_check: truncCheck,
      transcript_score: 1.0,
      tool_trajectory_ok: true,
      backend_final_state_ok: true,
    });
    expect(fpVerdict.passed).toBe(false);
    expect(fpVerdict.audio_truncated).toBe(true);
    expect(fpVerdict.reason).toContain("FALSE_PASS_BLOCKED");

    const okCheck = inspectAudioFidelity(fullAudio, fmt, { expected_min_ms: 380.0 });
    expect(okCheck.fidelity_ok).toBe(true);
    const ffVerdict = judge.evaluate({
      audio_check: okCheck,
      transcript_score: 0.6,
      tool_trajectory_ok: true,
      backend_final_state_ok: true,
      asr_transcript_mismatch: true,
    });
    expect(ffVerdict.passed).toBe(true);
    expect(ffVerdict.asr_transcript_mismatch_tolerated).toBe(true);
    expect(ffVerdict.reason).toContain("FALSE_FAIL_AVOIDED");
  });

  it("replays Walk WAV fixtures with impairments, runs AdversarialCallerSimulator, and supports --stage crawl", async () => {
    const pcm8k = synthesizeSinePcm16(320.0, { sampleRateHz: 8000, amplitude: 0.3 });
    const impaired = injectAcousticImpairments(pcm8k, {
      noise_amp: 0.05,
      packet_loss_pct: 15.0,
    });
    expect(impaired.length).toBe(pcm8k.length);
    expect(impaired.equals(pcm8k)).toBe(false);

    const wavBytes = makeWavBytes(pcm8k, 8000);
    const fx = WalkRecordingFixture.fromWavBytes(wavBytes, {
      fixture_id: "fx_regional_1",
      utterance_text: "查询工单处理进度",
      asr_homophone_variant: "查询公单处理进度",
    });
    expect(fx.audio_format.sample_rate_hz).toBe(8000);

    const harness = new VoiceEvalHarness(new VoiceSettings(), { walk_fixtures: [fx] });
    const walkV = await harness.runWalkStage();
    expect(walkV.passed).toBe(true);
    expect(walkV.audio_fidelity_ok).toBe(true);
    expect(walkV.details).toContain("replayed_fixtures=1");

    const rt = new MeowVoiceRuntime(new VoiceSettings(), {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const obs = await new AdversarialCallerSimulator().runAdversarialSuite(rt);
      expect(obs.passed).toBe(true);
      expect(obs.score).toBe(1.0);
      expect(obs.scenario_checks).toEqual({
        mid_turn_barge_in: true,
        mid_flight_mind_change: true,
        conditional_counteroffer: true,
        packet_loss_and_echo_burst: true,
      });
    } finally {
      await rt.close();
    }

    const crawlReport = await harness.runStage("crawl", 2);
    expect(crawlReport.stage).toBe("crawl");
    expect(crawlReport.all_passed).toBe(true);
    expect(crawlReport.pass_hat_k).toEqual({ crawl: 1.0 });

    const cliExit = await cliMain(["eval", "--stage", "crawl", "--runs", "1"]);
    expect(cliExit).toBe(0);

    const app = createApp(new MeowVoiceRuntime(new VoiceSettings()));
    try {
      const resp = await app.inject({
        method: "POST",
        url: "/v1/eval/run",
        headers: { Authorization: `Bearer ${new VoiceSettings().auth_bearer_token}` },
        payload: { stage: "crawl", runs_per_case: 1 },
      });
      expect(resp.statusCode).toBe(200);
      const body = resp.json() as Record<string, unknown>;
      expect(body["stage"]).toBe("crawl");
      expect(body["all_passed"]).toBe(true);
    } finally {
      await app.close();
    }
  });
});
