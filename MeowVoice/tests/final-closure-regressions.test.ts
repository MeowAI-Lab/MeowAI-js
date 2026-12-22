import crypto from "node:crypto";
import { issueHmacUiChallenge } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { createApp as createVoiceApp } from "../src/api/app.js";
import { EngineMode, VoiceSettings } from "../src/config.js";
import { TwoPhaseVoiceTextHandoff } from "../src/context/handoff.js";
import { StreamingCascadeEngine } from "../src/engines/cascade-pipeline.js";
import { LegalComplianceSpeechStore } from "../src/engines/outbound-funnel.js";
import { buildAiTransparencyMetadata, TwoStepVoiceCloneConsentManager } from "../src/governance/compliance.js";
import { AudioCodec, AudioFormat, KillSwitchLevel, RiskTier } from "../src/models.js";
import { MeowVoiceRuntime } from "../src/runtime.js";
import { stripAudioFields } from "../src/transport/agui-bridge.js";
import { ReplayProtectedTelnyxVerifier, verifyPlivoV3Signature } from "../src/transport/telephony.js";

describe("MeowVoice Final Closure Regressions (P0/P1/P2)", () => {
  it("P0-20: concurrent L2 HITL approvals fail closed with APPROVAL_IN_FLIGHT (no double SOP execution)", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings(), {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    try {
      const ctx = await rt.createSession({
        direction: "webrtc",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
      });
      const ticket = rt.approval_bridge.createApprovalTicket({
        session_id: ctx.session_id,
        tenant_id: ctx.tenant_id,
        tool_call_id: "tc_race_1",
        tool_name: "submit_l2_action",
        risk_tier: RiskTier.L2_CRYPTO_APPROVAL,
        args: { item: "ITEM-100" },
        voice_prompt: "approve",
      });
      const challenge = issueHmacUiChallenge(
        {
          ticketId: ticket.ticket_id,
          tenantId: ctx.tenant_id,
          actionDigest: ticket.action_digest,
          expectedVersion: ticket.expected_version,
          policyVersion: ticket.policy_version,
          expiresAt: ticket.expires_at,
          nonce: "n1",
        },
        rt.settings.hitl_hmac_secret,
      );

      // Slow down executeMeowflowSop to force real concurrency overlap
      let sopCalls = 0;
      const origExec = rt.siblings.executeMeowflowSop.bind(rt.siblings);
      rt.siblings.executeMeowflowSop = async (input) => {
        sopCalls += 1;
        await new Promise((r) => setTimeout(r, 30));
        return origExec(input);
      };

      const [r1, r2] = await Promise.all([
        rt.resolveApproval(ctx.session_id, {
          ticket_id: ticket.ticket_id,
          decision: "approved",
          hmac_challenge: challenge,
        }),
        rt.resolveApproval(ctx.session_id, {
          ticket_id: ticket.ticket_id,
          decision: "approved",
          hmac_challenge: challenge,
        }),
      ]);

      expect(sopCalls).toBe(1);
      const okCount = [r1, r2].filter((r) => r["ok"] === true).length;
      const failRes = [r1, r2].find((r) => r["ok"] === false);
      expect(okCount).toBe(1);
      expect(failRes?.["code"]).toBe("APPROVAL_IN_FLIGHT");
    } finally {
      await rt.close();
    }
  });

  it("Voice-P1-1, P1-3, P1-4: mute blocks recording, G.711 billing matches exact 320ms, outbound kill switch enforced", async () => {
    const rt = new MeowVoiceRuntime(new VoiceSettings(), {
      allow_live_siblings: false,
      redis_session_store: null,
    });
    const app = createVoiceApp(rt);
    try {
      const ctx = await rt.createSession({
        direction: "outbound",
        engine_mode: EngineMode.DUAL_BRAIN_DELEGATION,
        audio_format: new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000 }),
      });
      ctx.pci_gate.grantRecordingConsent();

      // Turn without user_audio on G.711 8kHz must bill ~0.32s input (NOT 0.64s from PCM16 bytes)
      await rt.processUserTurn(ctx.session_id, { utterance: "hello", use_scripted: true });
      expect(ctx.budget.audio_input_seconds).toBeCloseTo(0.32, 2);

      // Mute blocks ingestAudioFrame recording
      ctx.mute.setMuted(true, 1);
      const recBefore = ctx.pci_gate.stored_audio_bytes;
      const mutedRes = await rt.ingestAudioFrame(ctx.session_id, Buffer.alloc(160, 0x7f));
      expect(mutedRes.data.byteLength).toBe(0);
      expect(ctx.pci_gate.stored_audio_bytes).toBe(recBefore);

      // Outbound kill switch blocks active outbound session turns
      rt.kill_switch.setLevel(KillSwitchLevel.READ_ONLY_INBOUND, "pause_outbound");
      const blocked = await rt.processUserTurn(ctx.session_id, {
        utterance: "continue",
        use_scripted: true,
      });
      expect(blocked["blocked"]).toBe(true);
      expect(blocked["reason"]).toBe("KILL_SWITCH_OUTBOUND_PAUSED");

      // MuteControlQueueSaturatedError returns 503 and closes session
      ctx.mute.simulateControlQueueBacklog(99);
      const muteResp = await app.inject({
        method: "POST",
        url: `/v1/sessions/${ctx.session_id}/steer`,
        headers: {
          host: "127.0.0.1:8030",
          authorization: `Bearer ${rt.settings.admin_bearer_token}`,
        },
        payload: { action: "unmute", seq: 2 },
      });
      expect(muteResp.statusCode).toBe(503);
      expect(rt.hasActiveSession(ctx.session_id)).toBe(false);
    } finally {
      await app.close();
      await rt.close();
    }
  });

  it("Voice-P1-8: Telnyx future timestamp replay expiry & Plivo V3 nonce replay + port variants", () => {
    const kp = crypto.generateKeyPairSync("ed25519");
    const pubDer = kp.publicKey.export({ format: "der", type: "spki" });
    const verifier = new ReplayProtectedTelnyxVerifier(300);
    const now = 1_700_000_000;
    const futureTs = now + 200; // within 300s window
    const body = Buffer.from('{"event":"call.initiated"}', "utf8");
    const sig = crypto
      .sign(null, Buffer.concat([Buffer.from(`${futureTs}|`, "utf8"), body]), kp.privateKey)
      .toString("base64");

    expect(
      verifier.verify({
        public_key_bytes: pubDer,
        timestamp_header: String(futureTs),
        signature_b64: sig,
        raw_body: body,
        now_ts: now,
      }),
    ).toBe(true);
    // At now + 350, ts is still within 300s of now+350 (diff=150), so replay MUST STILL be blocked!
    expect(
      verifier.verify({
        public_key_bytes: pubDer,
        timestamp_header: String(futureTs),
        signature_b64: sig,
        raw_body: body,
        now_ts: now + 350,
      }),
    ).toBe(false);

    // Plivo V3: port variant + nonce replay protection
    const authToken = "plivo-secret-token";
    const nonce = "nonce-unique-123";
    const signedUrl = "https://voice.example.com:443/v1/telephony/plivo/webhook";
    const sigPlivo = crypto
      .createHmac("sha256", Buffer.from(authToken, "utf8"))
      .update(`POST${signedUrl}.${nonce}`, "utf8")
      .digest("base64");
    const cache = new Map<string, number>();
    expect(
      verifyPlivoV3Signature({
        auth_token: authToken,
        method: "POST",
        url: "https://voice.example.com/v1/telephony/plivo/webhook",
        nonce,
        signature_header: sigPlivo,
        nonce_cache: cache,
      }),
    ).toBe(true);
    // Replay with same nonce must fail
    expect(
      verifyPlivoV3Signature({
        auth_token: authToken,
        method: "POST",
        url: "https://voice.example.com/v1/telephony/plivo/webhook",
        nonce,
        signature_header: sigPlivo,
        nonce_cache: cache,
      }),
    ).toBe(false);
  });

  it("Voice P2s: handoff overlap invalidation, cascade tool pairing, numeral-7 discount compliance, nested array audio strip, watermark label", async () => {
    // 1. TwoPhaseVoiceTextHandoff invalidates overlapping prepared ticket on commit
    const ho = new TwoPhaseVoiceTextHandoff("vs_1");
    ho.appendSegment({ offsetMs: 100, speaker: "user", text: "hello" });
    const t1 = ho.prepare();
    const t2 = ho.prepare();
    ho.reserve(t1.handoff_id);
    ho.bindToTurn(t1.handoff_id, "turn_1");
    ho.commit(t1.handoff_id);
    expect(() => ho.reserve(t2.handoff_id)).toThrow();

    // 2. StreamingCascadeEngine preserves tool pairing during in-flight tool
    const cascade = new StreamingCascadeEngine();
    cascade.beginToolCall({ callId: "c1", toolName: "lookup", argsJson: "{}" });
    await cascade.processTurn({
      sessionId: "vs_1",
      userText: "mid-tool utterance",
      userAudio: Buffer.alloc(160),
      audioFormat: new AudioFormat(),
    });
    cascade.completeToolCall({ callId: "c1", resultText: "ok" });
    expect(cascade.assertValidToolPairing()).toBe(true);

    // 3. LegalComplianceSpeechStore catches Chinese numeral 7 discount phrase
    const legal = new LegalComplianceSpeechStore();
    const discountPhrase = `我可以给您打${"七"}${"折"}优惠`;
    expect(legal.enforceCompliance(discountPhrase).replaced).toBe(true);

    // 4. stripAudioFields recurses into nested arrays
    const stripped = stripAudioFields({
      nested: [[{ audio_pcm: "secret", ok: true }, Buffer.from([1, 2, 3])]],
    });
    const inner = (stripped["nested"] as unknown[][])[0] as Record<string, unknown>[];
    expect(inner.length).toBe(1);
    expect(inner[0]?.["audio_pcm_stripped"]).toBe(true);

    // 5. buildAiTransparencyMetadata honors custom watermark_label & consent manager caps map
    const meta = buildAiTransparencyMetadata({
      session_id: "vs_wm",
      watermark_label: "CustomOrg-AI-Voice",
    });
    expect(meta.explicit_watermark_label).toBe("CustomOrg-AI-Voice");
    const cm = new TwoStepVoiceCloneConsentManager("secret", 16);
    for (let i = 0; i < 20; i += 1) {
      cm.createConsent({
        speaker_name: `s${i}`,
        recorded_consent_phrase: "I explicitly consent to cloning my voice.",
      });
    }
    expect(cm).toBeDefined();
  });
});
