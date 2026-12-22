/**
 * Enterprise Voice Compliance: PCI-DSS Pause-Recording Gate, Fail-Closed PII & Voiceprint Isolation,
 * EU AI Act Disclosure + China Watermark Hooks, and 2-Step Voice Cloning Consent.
 */

import crypto from "node:crypto";
import { FailClosedPiiRedactor as CorePiiRedactor, timingSafeEqualStr } from "@meowai/core";

export class ComplianceViolationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ComplianceViolationError";
  }
}

const SENSITIVE_TRIGGER_RE =
  /(?:银行卡|信用卡|cvv|安全码|支付密码|身份证号|验证码|对公账户|card\s+number|pin\s+code)/i;

/**
 * Hard gate pausing audio storage & model retention whenever PCI/sensitive input is active.
 */
export class PciPauseRecordingGate {
  public static readonly SENSITIVE_TRIGGER_RE = SENSITIVE_TRIGGER_RE;

  public readonly session_id: string;
  public recording_consented = false;
  public paused_for_pci = false;
  public paused_reason = "";
  public stored_audio_bytes = 0;
  public blocked_pci_bytes = 0;
  private readonly _audit_events: string[] = [];
  private readonly _max_audit_events = 2_000;

  public constructor(sessionId: string) {
    this.session_id = sessionId;
  }

  private recordAuditEvent(event: string): void {
    this._audit_events.push(event);
    if (this._audit_events.length > this._max_audit_events) {
      this._audit_events.splice(0, this._audit_events.length - this._max_audit_events);
    }
  }

  public grantRecordingConsent(): void {
    this.recording_consented = true;
    this.recordAuditEvent("recording_consent_granted");
  }

  /** Automatically engage PCI-DSS pause gate when sensitive financial/ID data is mentioned. */
  public inspectAndMaybePause(utterance: string): boolean {
    if (SENSITIVE_TRIGGER_RE.test(utterance)) {
      this.pause("pci_sensitive_capture");
      return true;
    }
    return false;
  }

  public pause(reason = "pci_sensitive_capture"): void {
    this.paused_for_pci = true;
    this.paused_reason = reason;
    this.recordAuditEvent(`pci_recording_paused:${reason}`);
  }

  public resume(): void {
    this.paused_for_pci = false;
    this.paused_reason = "";
    this.recordAuditEvent("pci_recording_resumed");
  }

  /** Write audio chunk ONLY when consent is granted AND PCI pause gate is inactive. */
  public writeRecordingChunk(audioBytes: Uint8Array | Buffer): number {
    if (!this.recording_consented || this.paused_for_pci) {
      this.blocked_pci_bytes += audioBytes.byteLength;
      return 0;
    }
    this.stored_audio_bytes += audioBytes.byteLength;
    return audioBytes.byteLength;
  }

  public get audit_events(): string[] {
    return [...this._audit_events];
  }
}

const SHARED_CORE_PII_REDACTOR = new CorePiiRedactor();

/**
 * Streaming Fail-Closed PII redactor delegated to singleton `@meowai/core` FailClosedPiiRedactor.
 */
export class FailClosedPiiRedactor {
  public static redact(text: string): string {
    return SHARED_CORE_PII_REDACTOR.redact(text).redacted_text;
  }
}

/**
 * Prohibits cross-session biometric voiceprint extraction or unauthorized reuse.
 */
export class VoiceprintIsolationGuard {
  public readonly allowed_purpose = "ephemeral_in_session_diarization_only";

  public assertBiometricPolicy(input: {
    persist_voiceprint: boolean;
    cross_session_match: boolean;
  }): void {
    if (input.persist_voiceprint || input.cross_session_match) {
      throw new ComplianceViolationError(
        "COMPLIANCE REDLINE: Persisting or cross-session matching biometric voiceprints " +
          "is forbidden without explicit biometric privacy vault authorization.",
      );
    }
  }
}

export interface VoiceCloneConsentRecord {
  readonly consent_id: string;
  readonly speaker_name: string;
  readonly verification_phrase_sha256: string;
  readonly signed_token: string;
  readonly verified: boolean;
}

/**
 * OpenAI-style 2-step voice cloning consent (`createConsent` -> verified clone creation).
 */
export class TwoStepVoiceCloneConsentManager {
  private readonly _secret: string;
  private readonly _consents = new Map<string, VoiceCloneConsentRecord>();
  private readonly _max_consents: number;

  public constructor(secret: string, maxConsents = 5_000) {
    this._secret = secret;
    this._max_consents = Math.max(16, maxConsents);
  }

  public createConsent(input: {
    speaker_name: string;
    recorded_consent_phrase: string;
  }): VoiceCloneConsentRecord {
    const trimmed = input.recorded_consent_phrase.trim();
    if (trimmed.length < 10) {
      throw new ComplianceViolationError(
        "Voice cloning consent phrase too short to verify identity",
      );
    }
    const cid = `vconsent_${crypto.randomBytes(5).toString("hex")}`;
    const phraseHash = crypto.createHash("sha256").update(trimmed, "utf8").digest("hex");
    const token = crypto
      .createHmac("sha256", Buffer.from(this._secret, "utf8"))
      .update(`${cid}:${input.speaker_name}:${phraseHash}`, "utf8")
      .digest("hex");
    const rec: VoiceCloneConsentRecord = Object.freeze({
      consent_id: cid,
      speaker_name: input.speaker_name,
      verification_phrase_sha256: phraseHash,
      signed_token: token,
      verified: true,
    });
    while (this._consents.size >= this._max_consents) {
      const oldest = this._consents.keys().next().value;
      if (oldest === undefined) break;
      this._consents.delete(oldest);
    }
    this._consents.set(cid, rec);
    return rec;
  }

  public authorizeVoiceClone(input: { consent_id: string; signed_token: string }): boolean {
    const rec = this._consents.get(input.consent_id);
    if (!rec || !rec.verified) {
      throw new ComplianceViolationError(
        `Unverified or missing voice cloning consent: ${input.consent_id}`,
      );
    }
    if (!timingSafeEqualStr(rec.signed_token, input.signed_token)) {
      throw new ComplianceViolationError("Voice cloning consent token mismatch");
    }
    return true;
  }
}

export interface AiTransparencyMetadata {
  session_id: string;
  eu_ai_act_ai_voice_disclosed: boolean;
  explicit_watermark_label: string | null;
  implicit_watermark_payload: string | null;
  inference_geo: string;
  zero_data_retention: boolean;
}

/** Generate EU AI Act disclosure + China explicit/implicit synthesis watermark metadata. */
export function buildAiTransparencyMetadata(input: {
  session_id: string;
  disclosure_enabled?: boolean;
  watermark_enabled?: boolean;
  watermark_label?: string | null;
  inference_geo?: string;
  zero_data_retention?: boolean;
}): AiTransparencyMetadata {
  const disclosureEnabled = input.disclosure_enabled ?? true;
  const watermarkEnabled = input.watermark_enabled ?? true;
  const watermarkLabel = input.watermark_label?.trim() || "AI生成语音/MeowVoice";
  const inferenceGeo = input.inference_geo ?? "cn-shanghai";
  const zdr = input.zero_data_retention ?? true;

  return {
    session_id: input.session_id,
    eu_ai_act_ai_voice_disclosed: disclosureEnabled,
    explicit_watermark_label: watermarkEnabled ? watermarkLabel : null,
    implicit_watermark_payload: watermarkEnabled
      ? crypto
          .createHash("sha256")
          .update(`meowvoice-wm:${input.session_id}`, "utf8")
          .digest("hex")
          .slice(0, 16)
      : null,
    inference_geo: inferenceGeo,
    zero_data_retention: zdr,
  };
}
