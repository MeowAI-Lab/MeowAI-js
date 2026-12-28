/**
 * Stage 5 tests: Voice consent counter-offer blocking, ASR homophone normalization,
 * ephemeral speaker diarization (<=4 voiceprints), EXIF/PNG metadata stripping, and dual-track audit.
 */

import zlib from "node:zlib";
import { describe, expect, it } from "vitest";

import {
  AsrHomophoneNormalizer,
  ComplianceViolationError,
  ConsentVerdict,
  EngineMode,
  EphemeralSpeakerDiarizer,
  MAX_REFERENCE_VOICEPRINTS,
  MeowVoiceRuntime,
  stripImageMetadata,
  VideoFrameSampler,
  VoiceConsentVerifier,
  VoiceDomainConfig,
  VoiceSettings,
} from "../src/index.js";
import { createApp } from "../src/server-entry.js";

function buildJpegWithExif(exifSecret: Buffer): Buffer {
  const app0Body = Buffer.from("JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00", "latin1");
  const app0Len = Buffer.alloc(2);
  app0Len.writeUInt16BE(app0Body.length + 2, 0);
  const app0 = Buffer.concat([Buffer.from([0xff, 0xe0]), app0Len, app0Body]);

  const app1Body = Buffer.concat([Buffer.from("Exif\x00\x00", "latin1"), exifSecret]);
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(app1Body.length + 2, 0);
  const app1 = Buffer.concat([Buffer.from([0xff, 0xe1]), app1Len, app1Body]);

  const comBody = Buffer.from("CameraModel=SecretUnit", "ascii");
  const comLen = Buffer.alloc(2);
  comLen.writeUInt16BE(comBody.length + 2, 0);
  const com = Buffer.concat([Buffer.from([0xff, 0xfe]), comLen, comBody]);

  const sos = Buffer.from([
    0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x11, 0x22, 0x33, 0x44, 0xff, 0xd9,
  ]);
  return Buffer.concat([Buffer.from([0xff, 0xd8]), app0, app1, com, sos]);
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(0x12345678, 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

function buildPngWithTextAndExif(secretText: Buffer): Buffer {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(1, 0);
  ihdr.writeUInt32BE(1, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const idat = zlib.deflateSync(Buffer.from([0x00, 0xff, 0x00, 0x00]));
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("tEXt", Buffer.concat([Buffer.from("GPS\x00", "latin1"), secretText])),
    pngChunk("eXIf", Buffer.concat([Buffer.from("EXIF_GPS_", "ascii"), secretText])),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

describe("Stage 5: Voice compliance, diarization, ASR homophone & EXIF stripping", () => {
  it("blocks conditional counter-offers in VoiceConsentVerifier", () => {
    const verifier = new VoiceConsentVerifier();

    const r1 = verifier.verify("嗯好吧但我明天不在家", { echo_brief_read_back: true });
    expect(r1.verdict).toBe(ConsentVerdict.REJECTED_OR_COUNTEROFFER);
    expect(r1.consent_category).toBe("conditional_counteroffer");
    expect(r1.verified_without_tools).toBe(true);

    const r2 = verifier.verify("同意，前提是不收手续费", { echo_brief_read_back: true });
    expect(r2.verdict).toBe(ConsentVerdict.REJECTED_OR_COUNTEROFFER);
    expect(r2.consent_category).toBe("conditional_counteroffer");

    const r3 = verifier.verify("yes confirm provided there is no fee", {
      echo_brief_read_back: true,
    });
    expect(r3.verdict).toBe(ConsentVerdict.REJECTED_OR_COUNTEROFFER);
    expect(r3.consent_category).toBe("conditional_counteroffer");

    const rOk = verifier.verify("确认无误，就这样办", { echo_brief_read_back: true });
    expect(rOk.verdict).toBe(ConsentVerdict.CONFIRMED_CONSENT);
    expect(rOk.consent_category).toBe("unconditional_consent");
  });

  it("normalizes ASR homophones and enforces <=4 ephemeral voiceprints in diarizer", () => {
    const norm = new AsrHomophoneNormalizer({ 退狂: "退款", 公单: "工单", 审皮: "审批" });
    const res = norm.normalize("请帮我把公单1001的退狂审皮提交一下");
    expect(res.modified).toBe(true);
    expect(res.normalized_text).toBe("请帮我把工单1001的退款审批提交一下");
    expect(res.raw_text).toBe("请帮我把公单1001的退狂审皮提交一下");

    const diarizer = new EphemeralSpeakerDiarizer("vs_dia_test");
    for (let idx = 0; idx < MAX_REFERENCE_VOICEPRINTS; idx += 1) {
      diarizer.registerReferenceVoiceprint({
        speaker_id: `spk_${idx}`,
        speaker_role: idx === 0 ? "caller" : "third_party",
        sample_audio_bytes: Buffer.from(`sample_audio_${idx}`),
      });
    }
    expect(diarizer.reference_count).toBe(MAX_REFERENCE_VOICEPRINTS);
    expect(() =>
      diarizer.registerReferenceVoiceprint({
        speaker_id: "spk_overflow",
        speaker_role: "third_party",
        sample_audio_bytes: Buffer.from("fifth_voiceprint_must_fail"),
      }),
    ).toThrow(ComplianceViolationError);

    diarizer.appendSegment({
      speaker_id: "spk_0",
      speaker_role: "caller",
      start_ms: 0.0,
      end_ms: 950.0,
      text: "确认无误，我的手机号是13800138000",
      is_commitment_or_consent: true,
    });
    const dj = diarizer.toDiarizedJson();
    expect(dj["format"]).toBe("diarized_json");
    const commitments = dj["commitments"] as Array<Record<string, unknown>>;
    expect(commitments.length).toBe(1);
    expect(String(commitments[0]!["text"])).not.toContain("13800138000");
    expect(diarizer.destroyEphemeralVoiceprints()).toBe(MAX_REFERENCE_VOICEPRINTS);
    expect(diarizer.reference_count).toBe(0);
  });

  it("strips JPEG APP1 EXIF/COM and PNG tEXt/eXIf metadata and purges expired frames", () => {
    const jpgSecret = Buffer.from("GPS_COORD_31.2304_121.4737");
    const rawJpg = buildJpegWithExif(jpgSecret);
    const [cleanJpg, jpgStripped] = stripImageMetadata(rawJpg, "image/jpeg");
    expect(jpgStripped).toBe(true);
    expect(cleanJpg.includes(jpgSecret)).toBe(false);
    expect(cleanJpg.includes(Buffer.from("CameraModel"))).toBe(false);
    expect(cleanJpg[0]).toBe(0xff);
    expect(cleanJpg[1]).toBe(0xd8);

    const pngSecret = Buffer.from("LAT39.9042_LON116.4074");
    const rawPng = buildPngWithTextAndExif(pngSecret);
    const [cleanPng, pngStripped] = stripImageMetadata(rawPng, "image/png");
    expect(pngStripped).toBe(true);
    expect(cleanPng.includes(pngSecret)).toBe(false);
    expect(cleanPng.includes(Buffer.from("tEXt"))).toBe(false);
    expect(cleanPng.includes(Buffer.from("eXIf"))).toBe(false);

    const sampler = new VideoFrameSampler("vs_exif", { piiMediaTtlSeconds: 60 });
    const art = sampler.ingestFrame({
      frameBytes: rawJpg,
      width: 640,
      height: 480,
      timestampMs: 1000.0,
      mimeType: "image/jpeg",
      caption: "evidence",
    });
    expect(art).not.toBeNull();
    expect(art!.exif_stripped).toBe(true);
    expect(art!.size_bytes).toBe(cleanJpg.length);
    expect(sampler.evidence_snapshots.length).toBe(1);

    const purged = sampler.purgeExpired({ now_s: Date.now() / 1000 + 120 });
    expect(purged).toBe(1);
    expect(sampler.evidence_snapshots.length).toBe(0);
  });

  it("enforces runtime consent gate, ASR normalizer, audit endpoint, and ZDR cleanup", async () => {
    const rt = new MeowVoiceRuntime(
      new VoiceSettings({ pii_media_ttl_seconds: 120, zero_data_retention: true }),
      {
        domain_config: new VoiceDomainConfig({
          asr_alias_map: { 公单: "工单", 审皮: "审批" },
        }),
      },
    );
    const app = createApp(rt);
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      ctx.diarizer.registerReferenceVoiceprint({
        speaker_id: "caller_primary",
        speaker_role: "caller",
        sample_audio_bytes: Buffer.from("caller_sample_pcm"),
      });

      const t1 = await rt.processUserTurn(ctx.session_id, {
        utterance: "先按公单不对改成紧急审皮，联系电话13912345678",
        front_brain_delegated: true,
      });
      const asr1 = t1["asr_normalization"] as Record<string, unknown>;
      expect(asr1["replacements"]).toEqual(
        expect.arrayContaining([
          ["公单", "工单"],
          ["审皮", "审批"],
        ]),
      );
      expect(ctx.pending_echo_brief).not.toBeNull();

      const t2 = await rt.processUserTurn(ctx.session_id, {
        utterance: "嗯好吧但我明天不在家，先发运审批",
        front_brain_delegated: true,
      });
      expect(t2["consent_blocked"]).toBe(true);
      expect(t2["echo_brief_confirmed"]).toBe(false);
      const cRes2 = t2["consent_result"] as Record<string, unknown>;
      expect(cRes2["verdict"]).toBe(ConsentVerdict.REJECTED_OR_COUNTEROFFER);
      expect(cRes2["consent_category"]).toBe("conditional_counteroffer");
      expect(t2["pending_approval"]).toBeNull();

      const t3 = await rt.processUserTurn(ctx.session_id, {
        utterance: "确认无误，就这样办",
        front_brain_delegated: true,
      });
      expect(t3["consent_blocked"]).toBe(false);
      expect(t3["echo_brief_confirmed"]).toBe(true);
      expect(ctx.pending_echo_brief).toBeNull();
      const dst = await rt.dst_store.getOrCreate(ctx.session_id);
      expect(dst.consent_records.length).toBe(1);

      const res = await app.inject({
        method: "GET",
        url: `/v1/sessions/${ctx.session_id}/audit`,
        headers: { Authorization: `Bearer ${rt.settings.auth_bearer_token}` },
      });
      expect(res.statusCode).toBe(200);
      const body = res.json() as Record<string, unknown>;
      const dj = body["diarized_json"] as Record<string, unknown>;
      expect(dj["format"]).toBe("diarized_json");
      const tracks = body["dual_track_audit"] as Array<Record<string, unknown>>;
      expect(tracks.length).toBeGreaterThanOrEqual(6);
      const userTracks = tracks.filter((e) => e["role"] === "user");
      expect(userTracks.some((e) => Boolean(e["audio_sha256"]))).toBe(true);
      expect(userTracks.every((e) => !String(e["redacted_transcript"]).includes("13912345678"))).toBe(
        true,
      );

      const expired = await rt.getSessionAudit(ctx.session_id, {
        now_s: Date.now() / 1000 + 300,
      });
      expect(Number(expired["purged_expired_audit_entries"])).toBeGreaterThanOrEqual(6);
      expect((expired["dual_track_audit"] as unknown[]).length).toBe(0);

      await rt.closeSession(ctx.session_id);
      expect(ctx.diarizer.reference_count).toBe(0);
      expect(ctx.audio_budget.current_bytes).toBe(0);
    } finally {
      await app.close();
      await rt.close();
    }
  });
});
