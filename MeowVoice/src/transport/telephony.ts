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
import net from "node:net";
import { timingSafeEqualStr } from "@meowai/core";

import { AudioCodec, AudioFormat } from "../models.js";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const RFC3986_HOSTNAME_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const STRICT_PORT_RE = /^[1-9]\d{0,4}$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function escapeXmlAttr(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function parseStrictPort(portStr: string, rawHeader: string): string {
  if (!STRICT_PORT_RE.test(portStr)) {
    throw new TelephonySecurityError(`Invalid port in Host header: ${JSON.stringify(rawHeader)}`);
  }
  const portNum = Number.parseInt(portStr, 10);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new TelephonySecurityError(`Out-of-range port in Host header: ${JSON.stringify(rawHeader)}`);
  }
  return String(portNum);
}

export class TelephonySecurityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "TelephonySecurityError";
  }
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Strictly validate Host / X-Forwarded-Host header against RFC 3986 syntax (hostname/IPv4 or
 * bracketed IPv6 like `[::1]`, plus optional numeric port `1..65535`) and `allowedHosts`.
 */
export function validateHostHeader(hostHeader: string, allowedHosts: readonly string[]): string {
  const cleaned = hostHeader.trim();
  if (!cleaned || hasControlChar(cleaned) || /[\s@/\\?#"'<>&,]/.test(cleaned)) {
    throw new TelephonySecurityError(`Invalid or spoofed Host header: ${JSON.stringify(hostHeader)}`);
  }

  const allowedLower = new Set(
    allowedHosts.map((h) => h.trim().toLowerCase().replace(/^\[|\]$/g, "")),
  );

  // Bracketed IPv6 literal with optional port: `[::1]` or `[::1]:8030`
  if (cleaned.startsWith("[")) {
    const ipv6Match = /^\[([0-9a-fA-F:]+)\](?::(.+))?$/.exec(cleaned);
    if (!ipv6Match) {
      throw new TelephonySecurityError(`Invalid IPv6 Host header: ${JSON.stringify(hostHeader)}`);
    }
    const ipv6Inner = ipv6Match[1]!.toLowerCase();
    if (!net.isIPv6(ipv6Inner)) {
      throw new TelephonySecurityError(`Invalid IPv6 literal in Host header: ${JSON.stringify(hostHeader)}`);
    }
    const portSuffix =
      ipv6Match[2] !== undefined ? `:${parseStrictPort(ipv6Match[2], hostHeader)}` : "";
    if (!allowedLower.has(ipv6Inner)) {
      throw new TelephonySecurityError(`Host ${JSON.stringify(ipv6Inner)} not in allowed_hosts`);
    }
    return `[${ipv6Inner}]${portSuffix}`;
  }

  // Hostname / IPv4 with optional single `:port`
  const colonIdx = cleaned.indexOf(":");
  let hostname = cleaned;
  let portSuffix = "";
  if (colonIdx !== -1) {
    if (cleaned.indexOf(":", colonIdx + 1) !== -1) {
      throw new TelephonySecurityError(`Malformed Host header: ${JSON.stringify(hostHeader)}`);
    }
    hostname = cleaned.slice(0, colonIdx);
    portSuffix = `:${parseStrictPort(cleaned.slice(colonIdx + 1), hostHeader)}`;
  }

  const lowerHost = hostname.toLowerCase();
  if (!lowerHost || lowerHost.length > 253 || !RFC3986_HOSTNAME_RE.test(lowerHost)) {
    throw new TelephonySecurityError(`Invalid hostname in Host header: ${JSON.stringify(hostHeader)}`);
  }
  if (!allowedLower.has(lowerHost)) {
    throw new TelephonySecurityError(`Host ${JSON.stringify(lowerHost)} not in allowed_hosts`);
  }
  return `${lowerHost}${portSuffix}`;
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
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return [rawUrl];
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return [rawUrl];
  }
  const defaultPort = scheme === "https" ? "443" : "80";
  const hostBracketed = parsed.hostname;
  const pathAndQuery = `${parsed.pathname}${parsed.search}`;
  const variants = new Set<string>([rawUrl]);

  const escapedHost = hostBracketed.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hasExplicitPort =
    parsed.port.length > 0 || new RegExp(`^https?://${escapedHost}:\\d+`, "i").test(rawUrl);

  if (hasExplicitPort) {
    variants.add(`${scheme}://${hostBracketed}${pathAndQuery}`);
  } else {
    variants.add(`${scheme}://${hostBracketed}:${defaultPort}${pathAndQuery}`);
  }
  return Array.from(variants);
}

const TWILIO_REPLAY_WINDOW_MS = 300_000;
const TWILIO_REPLAY_MAX_ENTRIES = 10_000;
const DEFAULT_TWILIO_REPLAY_CACHE = new Map<string, number>();

function pruneExpiringCache(cache: Map<string, number>, nowMs: number): void {
  for (const [k, exp] of cache.entries()) {
    if (exp <= nowMs) {
      cache.delete(k);
    }
  }
}

/** Verify Twilio X-Twilio-Signature (HMAC-SHA1) across proxy port variants with anti-replay & non-empty key check. */
export function verifyTwilioSignature(input: {
  auth_token: string;
  url: string;
  params: Record<string, string>;
  signature_header: string;
  replay_cache?: Map<string, number> | null;
  now_ms?: number;
}): boolean {
  if (!input.auth_token || !input.auth_token.trim() || !input.signature_header) {
    return false;
  }
  const sigTrimmed = input.signature_header.trim();
  if (!sigTrimmed) {
    return false;
  }
  const cache = input.replay_cache === undefined ? DEFAULT_TWILIO_REPLAY_CACHE : input.replay_cache;
  const nowMs = input.now_ms ?? Date.now();
  const callSid = input.params["CallSid"] ?? "";
  const seqNum = input.params["SequenceNumber"] ?? "";
  const replayKey =
    callSid && seqNum
      ? `twilio:${callSid}:${seqNum}:${sigTrimmed}`
      : `twilio:${sigTrimmed}:${input.url}`;
  if (cache) {
    pruneExpiringCache(cache, nowMs);
    if (cache.has(replayKey)) {
      return false;
    }
  }
  let matched = false;
  for (const candidateUrl of urlPortVariants(input.url)) {
    const expected = twilioSignatureForUrl(input.auth_token, candidateUrl, input.params);
    if (timingSafeEqualStr(expected, sigTrimmed)) {
      matched = true;
      break;
    }
  }
  if (!matched) {
    return false;
  }
  if (cache) {
    while (cache.size >= TWILIO_REPLAY_MAX_ENTRIES) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
    cache.set(replayKey, nowMs + TWILIO_REPLAY_WINDOW_MS);
  }
  return true;
}

/** Emit XML-escaped TwiML passing auth token inside `<Parameter>` (Twilio strips WS query strings!). */
export function buildTwimlStreamResponse(input: {
  wss_url: string;
  session_id: string;
  stream_token: string;
}): string {
  const safeUrl = escapeXmlAttr(input.wss_url);
  const safeSessionId = escapeXmlAttr(input.session_id);
  const safeStreamToken = escapeXmlAttr(input.stream_token);
  return (
    '<?xml version="1.0" encoding="UTF-8"?>' +
    "<Response><Connect>" +
    `<Stream url="${safeUrl}">` +
    `<Parameter name="session_id" value="${safeSessionId}" />` +
    `<Parameter name="stream_token" value="${safeStreamToken}" />` +
    "</Stream>" +
    "</Connect></Response>"
  );
}

const PLIVO_NONCE_REPLAY_WINDOW_MS = 300_000;
const PLIVO_NONCE_MAX_ENTRIES = 10_000;
const DEFAULT_PLIVO_NONCE_CACHE = new Map<string, number>();

function prunePlivoNonceCache(cache: Map<string, number>, nowMs: number): void {
  for (const [k, exp] of cache.entries()) {
    if (exp <= nowMs) {
      cache.delete(k);
    }
  }
}

/** Verify Plivo V3 HMAC-SHA256 signature with port-variant retry, query-param preservation & nonce replay protection. */
export function verifyPlivoV3Signature(input: {
  auth_token: string;
  method: string;
  url: string;
  nonce: string;
  signature_header: string;
  params?: Record<string, string> | null;
  nonce_cache?: Map<string, number> | null;
  now_ms?: number;
  timestamp_header?: string | null;
  replay_window_ms?: number;
}): boolean {
  if (
    !input.auth_token ||
    !input.auth_token.trim() ||
    !input.signature_header ||
    !input.nonce ||
    !input.nonce.trim()
  ) {
    return false;
  }
  const sigTrimmed = input.signature_header.trim();
  const nonceTrimmed = input.nonce.trim();
  const nowMs = input.now_ms ?? Date.now();
  const windowMs = input.replay_window_ms ?? PLIVO_NONCE_REPLAY_WINDOW_MS;

  if (input.timestamp_header != null) {
    const tsRaw = input.timestamp_header.trim();
    if (!/^\d+$/.test(tsRaw)) {
      return false;
    }
    const tsNum = Number.parseInt(tsRaw, 10);
    const tsMs = tsRaw.length <= 10 ? tsNum * 1000 : tsNum;
    if (!Number.isFinite(tsMs) || Math.abs(nowMs - tsMs) > windowMs) {
      return false;
    }
  }

  const cache = input.nonce_cache === undefined ? DEFAULT_PLIVO_NONCE_CACHE : input.nonce_cache;
  const nonceKey = `${nonceTrimmed}:${sigTrimmed}`;
  if (cache) {
    prunePlivoNonceCache(cache, nowMs);
    if (cache.has(nonceKey)) {
      return false;
    }
  }

  const methodUpper = input.method.toUpperCase();
  let matched = false;
  for (const candidateUrl of urlPortVariants(input.url)) {
    // Preserve URL port & query parameters per Plivo V3 spec: merge query params with body params before sorting
    const mergedParams = Object.create(null) as Record<string, string>;
    const baseUrl = candidateUrl.split("?")[0] ?? candidateUrl;
    try {
      const parsed = new URL(candidateUrl);
      parsed.searchParams.forEach((v, k) => {
        if (k === "__proto__" || k === "constructor" || k === "prototype") return;
        mergedParams[k] = v;
      });
    } catch {
      // ignore invalid URL query parse
    }
    if (input.params) {
      for (const [k, v] of Object.entries(input.params)) {
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        mergedParams[k] = v;
      }
    }
    const sortedKeys = Object.keys(mergedParams).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const sortedParams = sortedKeys.map((k) => `${k}${mergedParams[k] ?? ""}`).join("");
    const payload = `${methodUpper}${baseUrl}${sortedParams}.${nonceTrimmed}`;
    const expected = crypto
      .createHmac("sha256", Buffer.from(input.auth_token, "utf8"))
      .update(payload, "utf8")
      .digest("base64");
    if (timingSafeEqualStr(expected, sigTrimmed)) {
      matched = true;
      break;
    }
  }
  if (!matched) {
    return false;
  }
  if (cache) {
    while (cache.size >= PLIVO_NONCE_MAX_ENTRIES) {
      const oldest = cache.keys().next().value;
      if (oldest === undefined) break;
      cache.delete(oldest);
    }
    cache.set(nonceKey, nowMs + windowMs);
  }
  return true;
}

/**
 * Telnyx Ed25519 webhook verifier with 5-minute timestamp window + bounded canonical replay cache.
 */
export class ReplayProtectedTelnyxVerifier {
  public readonly replay_window_seconds: number;
  public readonly max_cache_entries: number;
  private readonly _seen_signatures = new Map<string, number>();

  public constructor(replayWindowSeconds = 300, maxCacheEntries = 10_000) {
    this.replay_window_seconds = replayWindowSeconds;
    this.max_cache_entries = Math.max(16, maxCacheEntries);
  }

  public get cache_size(): number {
    return this._seen_signatures.size;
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

    const tsRaw = input.timestamp_header;
    if (!tsRaw || tsRaw.trim() !== tsRaw || !/^\d+$/.test(tsRaw)) {
      return false;
    }
    const ts = Number.parseInt(tsRaw, 10);
    if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > this.replay_window_seconds) {
      return false;
    }

    const sigRaw = input.signature_b64;
    if (!sigRaw || !STRICT_BASE64_RE.test(sigRaw)) {
      return false;
    }
    const sigBytes = Buffer.from(sigRaw, "base64");
    if (sigBytes.length !== 64) {
      return false;
    }
    const canonicalSig = sigBytes.toString("base64");
    if (canonicalSig !== sigRaw) {
      return false;
    }

    const replayKey = `${ts}:${canonicalSig}`;
    if (this._seen_signatures.has(replayKey)) {
      return false;
    }

    const signedPayload = Buffer.concat([
      Buffer.from(`${tsRaw}|`, "utf8"),
      Buffer.from(input.raw_body),
    ]);

    try {
      const keyBuf = Buffer.from(input.public_key_bytes);
      const spki =
        keyBuf.length === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, keyBuf]) : keyBuf;
      const pub = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
      const ok = crypto.verify(null, signedPayload, pub, sigBytes);
      if (!ok) {
        return false;
      }
    } catch {
      return false;
    }

    while (this._seen_signatures.size >= this.max_cache_entries) {
      const oldestKey = this._seen_signatures.keys().next().value;
      if (oldestKey === undefined) break;
      this._seen_signatures.delete(oldestKey);
    }
    this._seen_signatures.set(replayKey, Math.max(now, ts) + this.replay_window_seconds);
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
  vad_mode?: "semantic_vad" | "server_vad";
  eagerness?: "low" | "auto" | "high";
}): Record<string, unknown> {
  const carrierCodec = input.carrier_codec ?? AudioCodec.G711_ULAW;
  const codecWireMap: Record<AudioCodec, string> = {
    [AudioCodec.G711_ULAW]: "g711_ulaw",
    [AudioCodec.G711_ALAW]: "g711_alaw",
    [AudioCodec.PCM16]: "pcm16",
    [AudioCodec.OPUS_FRAME]: "opus",
  };
  const codecWire = codecWireMap[carrierCodec];
  const vadMode = input.vad_mode ?? "semantic_vad";
  const turnDetection: Record<string, unknown> = {
    type: vadMode,
    interrupt_response: false,
    create_response: false,
  };
  if (vadMode === "semantic_vad") {
    turnDetection["eagerness"] = input.eagerness ?? "auto";
  }
  return {
    call_id: input.call_id,
    voice: input.voice ?? "alloy",
    instructions: input.instructions ?? "",
    input_audio_format: codecWire,
    output_audio_format: codecWire,
    sample_rate_hz: input.sample_rate_hz ?? 8000,
    turn_detection: turnDetection,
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
