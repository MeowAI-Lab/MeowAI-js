/**
 * Telephony (SIP/PSTN) Webhook Signature Verification, Anti-Replay, Codec Negotiation & DTMF.
 *
 * Incorporates OpenClaw + OpenAI Agents SDK + Google ADK LiveKit SIP audit findings:
 * - Twilio HMAC-SHA1 with multi-port URL variant retry + TwiML `<Parameter>` token pass-through
 *   (Twilio strips WebSocket query params when opening Media Streams!)
 * - Telnyx Ed25519 signature verification + 5-minute anti-replay timestamp & nonce window
 * - Plivo HMAC-SHA256 V3 signature verification
 * - Strict Host / X-Forwarded-Host allowlist rejecting `@` userinfo injection
 * - Dynamic SIP session payload honoring negotiated G.711 u-law/A-law (fixes OpenAI SIP forced-PCM16 bug)
 * - DTMF digit accumulator with 1.5s idle timeout flush & `#` terminator
 */

import crypto from "node:crypto";
import { timingSafeEqualStr } from "@meowai/core";

import { AudioCodec, AudioFormat } from "../models.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export class TelephonySecurityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "TelephonySecurityError";
  }
}

/** Strictly validate Host / X-Forwarded-Host header (rejects `@` userinfo spoofing). */
export function validateHostHeader(hostHeader: string, allowedHosts: readonly string[]): string {
  const cleaned = hostHeader.trim();
  if (
    !cleaned ||
    cleaned.includes("@") ||
    cleaned.includes("/") ||
    cleaned.includes("\\") ||
    cleaned.includes(" ")
  ) {
    throw new TelephonySecurityError(`Invalid or spoofed Host header: ${JSON.stringify(hostHeader)}`);
  }
  const hostname = cleaned.split(":")[0]!.toLowerCase();
  const allowedLower = new Set(allowedHosts.map((h) => h.toLowerCase()));
  if (!allowedLower.has(hostname)) {
    throw new TelephonySecurityError(`Host ${JSON.stringify(hostname)} not in allowed_hosts`);
  }
  return cleaned;
}

function twilioSignatureForUrl(
  authToken: string,
  url: string,
  params: Record<string, string>,
): string {
  const sortedKeys = Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const data = url + sortedKeys.map((k) => `${k}${params[k] ?? ""}`).join("");
  return crypto
    .createHmac("sha1", Buffer.from(authToken, "utf8"))
    .update(data, "utf8")
    .digest("base64");
}

function urlPortVariants(rawUrl: string): string[] {
  const match = /^(https?):\/\/([^/?#]+)(\/[^?#]*)?(\?[^#]*)?/i.exec(rawUrl);
  if (!match) {
    return [rawUrl];
  }
  const scheme = match[1]!.toLowerCase();
  const netloc = match[2]!;
  const path = match[3] ?? "";
  const query = match[4] ?? "";
  const variants = new Set<string>([rawUrl]);

  if (netloc.includes(":")) {
    const idx = netloc.lastIndexOf(":");
    const hostOnly = netloc.slice(0, idx);
    variants.add(`${scheme}://${hostOnly}${path}${query}`);
  } else {
    const defaultPort = scheme === "https" ? "443" : "80";
    variants.add(`${scheme}://${netloc}:${defaultPort}${path}${query}`);
  }
  return Array.from(variants);
}

/** Verify Twilio X-Twilio-Signature (HMAC-SHA1) across proxy port variants. */
export function verifyTwilioSignature(input: {
  auth_token: string;
  url: string;
  params: Record<string, string>;
  signature_header: string;
}): boolean {
  if (!input.signature_header) {
    return false;
  }
  const sigTrimmed = input.signature_header.trim();
  for (const candidateUrl of urlPortVariants(input.url)) {
    const expected = twilioSignatureForUrl(input.auth_token, candidateUrl, input.params);
    if (timingSafeEqualStr(expected, sigTrimmed)) {
      return true;
    }
  }
  return false;
}

/** Emit TwiML passing auth token inside `<Parameter>` (Twilio strips WS query strings!). */
export function buildTwimlStreamResponse(input: {
  wss_url: string;
  session_id: string;
  stream_token: string;
}): string {
  return (
    '<?xml version="1.0" encoding="UTF-8"?>' +
    "<Response><Connect>" +
    `<Stream url="${input.wss_url}">` +
    `<Parameter name="session_id" value="${input.session_id}" />` +
    `<Parameter name="stream_token" value="${input.stream_token}" />` +
    "</Stream>" +
    "</Connect></Response>"
  );
}

/** Verify Plivo V3 HMAC-SHA256 signature. */
export function verifyPlivoV3Signature(input: {
  auth_token: string;
  method: string;
  url: string;
  nonce: string;
  signature_header: string;
  params?: Record<string, string> | null;
}): boolean {
  if (!input.signature_header || !input.nonce) {
    return false;
  }
  const baseUrl = input.url.split("?")[0] ?? input.url;
  const p = input.params ?? {};
  const sortedKeys = Object.keys(p).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const sortedParams = sortedKeys.map((k) => `${k}${p[k] ?? ""}`).join("");
  const payload = `${input.method.toUpperCase()}${baseUrl}${sortedParams}.${input.nonce}`;
  const expected = crypto
    .createHmac("sha256", Buffer.from(input.auth_token, "utf8"))
    .update(payload, "utf8")
    .digest("base64");
  return timingSafeEqualStr(expected, input.signature_header.trim());
}

/**
 * Telnyx Ed25519 webhook verifier with 5-minute timestamp window + replay cache.
 */
export class ReplayProtectedTelnyxVerifier {
  public readonly replay_window_seconds: number;
  private readonly _seen_signatures = new Map<string, number>();

  public constructor(replayWindowSeconds = 300) {
    this.replay_window_seconds = replayWindowSeconds;
  }

  public verify(input: {
    public_key_bytes: Uint8Array | Buffer;
    timestamp_header: string;
    signature_b64: string;
    raw_body: Uint8Array | Buffer;
    now_ts?: number | null;
  }): boolean {
    const now = input.now_ts ?? Date.now() / 1000;
    this.prune(now);

    if (!/^-?\d+$/.test(input.timestamp_header.trim())) {
      return false;
    }
    const ts = Number.parseInt(input.timestamp_header.trim(), 10);
    if (Number.isNaN(ts) || Math.abs(now - ts) > this.replay_window_seconds) {
      return false;
    }

    const replayKey = `${input.timestamp_header}:${input.signature_b64}`;
    if (this._seen_signatures.has(replayKey)) {
      return false;
    }

    const signedPayload = Buffer.concat([
      Buffer.from(`${input.timestamp_header}|`, "utf8"),
      Buffer.from(input.raw_body),
    ]);

    try {
      const keyBuf = Buffer.from(input.public_key_bytes);
      const spki =
        keyBuf.length === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, keyBuf]) : keyBuf;
      const pub = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
      const sigBytes = Buffer.from(input.signature_b64, "base64");
      const ok = crypto.verify(null, signedPayload, pub, sigBytes);
      if (!ok) {
        return false;
      }
    } catch {
      return false;
    }

    this._seen_signatures.set(replayKey, now + this.replay_window_seconds);
    return true;
  }

  private prune(now: number): void {
    for (const [k, exp] of this._seen_signatures.entries()) {
      if (exp <= now) {
        this._seen_signatures.delete(k);
      }
    }
  }
}

/** Build SIP session payload honoring G.711 codec (fixes OpenAI SDK forced-PCM16 SIP bug). */
export function buildSipInitialSessionPayload(input: {
  call_id: string;
  carrier_codec?: AudioCodec;
  sample_rate_hz?: number;
  voice?: string;
  instructions?: string;
}): Record<string, unknown> {
  const carrierCodec = input.carrier_codec ?? AudioCodec.G711_ULAW;
  const codecWireMap: Record<AudioCodec, string> = {
    [AudioCodec.G711_ULAW]: "g711_ulaw",
    [AudioCodec.G711_ALAW]: "g711_alaw",
    [AudioCodec.PCM16]: "pcm16",
    [AudioCodec.OPUS_FRAME]: "opus",
  };
  const codecWire = codecWireMap[carrierCodec];
  return {
    call_id: input.call_id,
    voice: input.voice ?? "alloy",
    instructions: input.instructions ?? "",
    input_audio_format: codecWire,
    output_audio_format: codecWire,
    sample_rate_hz: input.sample_rate_hz ?? 8000,
    turn_detection: {
      type: "server_vad",
      interrupt_response: false,
      create_response: false,
    },
  };
}

/** Return canonical carrier wire format for SIP/PSTN providers. */
export function negotiatedTelephonyFormat(provider: string): AudioFormat {
  const norm = provider.toLowerCase();
  if (norm === "twilio" || norm === "telnyx" || norm === "plivo") {
    return new AudioFormat({ codec: AudioCodec.G711_ULAW, sample_rate_hz: 8000, channels: 1 });
  }
  if (norm === "livekit_sip") {
    return new AudioFormat({ codec: AudioCodec.PCM16, sample_rate_hz: 16000, channels: 1 });
  }
  return new AudioFormat({ codec: AudioCodec.G711_ALAW, sample_rate_hz: 8000, channels: 1 });
}

export interface DtmfFlushEvent {
  readonly digits: string;
  readonly terminated_by_hash: boolean;
  readonly flushed_at_ms: number;
}

/**
 * DTMF tone accumulator flushing after 1.5s idle gap or immediate `#` terminator.
 */
export class DtmfBuffer {
  public static readonly VALID_DIGITS: ReadonlySet<string> = new Set(
    "0123456789*#ABCD".split(""),
  );

  public readonly idle_flush_ms: number;
  public readonly max_digits: number;
  private readonly _digits: string[] = [];
  private _last_digit_ms: number | null = null;

  public constructor(options: { idle_flush_ms?: number; max_digits?: number } = {}) {
    this.idle_flush_ms = options.idle_flush_ms ?? 1500.0;
    this.max_digits = options.max_digits ?? 32;
  }

  public push(digit: string, nowMs: number): DtmfFlushEvent | null {
    const d = digit.trim().toUpperCase();
    if (!DtmfBuffer.VALID_DIGITS.has(d)) {
      return null;
    }
    if (d === "#") {
      if (this._digits.length === 0) {
        return null;
      }
      const out = this._digits.join("");
      this._digits.length = 0;
      this._last_digit_ms = null;
      return { digits: out, terminated_by_hash: true, flushed_at_ms: nowMs };
    }
    if (this._digits.length < this.max_digits) {
      this._digits.push(d);
    }
    this._last_digit_ms = nowMs;
    return null;
  }

  public pollIdleFlush(nowMs: number): DtmfFlushEvent | null {
    if (this._digits.length === 0 || this._last_digit_ms === null) {
      return null;
    }
    if (nowMs - this._last_digit_ms >= this.idle_flush_ms) {
      const out = this._digits.join("");
      this._digits.length = 0;
      this._last_digit_ms = null;
      return { digits: out, terminated_by_hash: false, flushed_at_ms: nowMs };
    }
    return null;
  }
}
