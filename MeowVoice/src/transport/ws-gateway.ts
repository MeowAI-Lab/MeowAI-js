/**
 * Hardened Realtime WebSocket Gateway Guardrails (OpenClaw + Open WebUI + Google ADK audit).
 *
 * Enforces:
 * - Pre-auth max payload size (128 KiB) & per-IP pending connection cap
 * - Frame pause / bounded `pending_frames` buffer during async auth check
 * - Periodic 60s dynamic `check_auth()` re-verification + 1h hard session cap
 * - Strict `CallProtocol` client allowlist (NEVER forwards raw client `session.update` to upstream LLM!)
 * - UTF-8 byte-safe <= 120B close-frame truncation with error code sanitization (fixes ADK `str(e)[:123]` bug)
 */

import crypto from "node:crypto";
import {
  b64urlDecode,
  b64urlEncode,
  canonicalizeJcs,
  timingSafeEqualStr,
  verifySignedBearerToken,
} from "@meowai/core";

export class WsSecurityError extends Error {
  public readonly code: string;
  public readonly ws_close_code: number;

  public constructor(code: string, message: string, wsCloseCode = 1008) {
    super(message);
    this.name = "WsSecurityError";
    this.code = code;
    this.ws_close_code = wsCloseCode;
  }
}

/** Truncate WebSocket close reason strictly by UTF-8 bytes <= 120B (fixes ADK 123-byte overflow). */
export function sanitizeWsCloseReason(
  errorCode: string,
  detail = "",
  maxUtf8Bytes = 120,
): string {
  const safeCode = errorCode.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40);
  const raw = detail ? `${safeCode}: ${detail}` : safeCode;
  const encoded = Buffer.from(raw, "utf8");
  if (encoded.byteLength <= maxUtf8Bytes) {
    return raw;
  }
  let end = maxUtf8Bytes;
  // Back off cleanly so we never split a multi-byte UTF-8 sequence
  while (end > 0 && (encoded[end - 1]! & 0xc0) === 0x80) {
    end -= 1;
  }
  // If we landed on the lead byte of an incomplete multi-byte character, drop it too
  if (end > 0) {
    const last = encoded[end - 1]!;
    let expectedLen = 1;
    if ((last & 0xe0) === 0xc0) expectedLen = 2;
    else if ((last & 0xf0) === 0xe0) expectedLen = 3;
    else if ((last & 0xf8) === 0xf0) expectedLen = 4;
    if (expectedLen > 1 && end - 1 + expectedLen > maxUtf8Bytes) {
      end -= 1;
    }
  }
  return encoded.subarray(0, end).toString("utf8");
}

/**
 * Strict allowlist of client-to-server realtime commands (blocks raw `session.update`).
 */
export class CallProtocolAllowlist {
  public static readonly ALLOWED_CLIENT_TYPES: ReadonlySet<string> = new Set([
    "audio.append",
    "audio.commit",
    "audio.clear",
    "playback.cursor",
    "client.mute",
    "client.unmute",
    "client.interrupt",
    "client.text",
    "client.video_frame",
    "client.dtmf",
    "client.transport_stats",
    "client.avatar_degraded",
    "client.avatar_recovered",
    "client.aec_status",
    "client.audio_device_changed",
    "client.vad_provisional_transcript",
    "client.interim_transcript",
    "client.ping",
  ]);

  public static readonly FORBIDDEN_PRIVILEGED_TYPES: ReadonlySet<string> = new Set([
    "session.update",
    "response.create",
    "conversation.item.create",
    "system.instructions",
    "tool.override",
  ]);

  public static validate(msgType: string): void {
    if (CallProtocolAllowlist.FORBIDDEN_PRIVILEGED_TYPES.has(msgType)) {
      throw new WsSecurityError(
        "FORBIDDEN_CLIENT_CONTROL_EVENT",
        `Client is forbidden from sending privileged upstream event ${JSON.stringify(msgType)}`,
        1008,
      );
    }
    if (!CallProtocolAllowlist.ALLOWED_CLIENT_TYPES.has(msgType)) {
      throw new WsSecurityError(
        "UNKNOWN_CALL_PROTOCOL_EVENT",
        `Event type ${JSON.stringify(msgType)} is not in CallProtocol allowlist`,
        1008,
      );
    }
  }
}

export interface WsConnectionGuardState {
  readonly client_ip: string;
  authenticated: boolean;
  connected_at: number;
  last_reauth_at: number;
  paused: boolean;
  pending_released: boolean;
  readonly pending_frames: Buffer[];
}

const MONOTONIC_EPOCH_NS = process.hrtime.bigint();

export function nowMonotonicSeconds(): number {
  return Number(process.hrtime.bigint() - MONOTONIC_EPOCH_NS) / 1e9;
}

/**
 * Tracks per-IP pending pre-auth connections, payload limits, live re-auth, and 1h cap.
 */
export class WsConnectionGovernor {
  public readonly expected_bearer_token: string;
  private readonly _admin_bearer_token: string | null;
  private readonly _signed_bearer_secret: string | null;
  private readonly _stream_token_secret: string;
  public readonly preauth_max_payload_bytes: number;
  public readonly max_pending_per_ip: number;
  public readonly max_pending_frames: number;
  public readonly reauth_interval_seconds: number;
  public readonly hard_session_max_seconds: number;
  private readonly _pending_by_ip = new Map<string, number>();
  private readonly _revoked_tokens = new Set<string>();

  public constructor(options: {
    expected_bearer_token: string;
    admin_bearer_token?: string | null;
    signed_bearer_secret?: string | null;
    stream_token_secret?: string | null;
    preauth_max_payload_bytes?: number;
    max_pending_per_ip?: number;
    max_pending_frames?: number;
    reauth_interval_seconds?: number;
    hard_session_max_seconds?: number;
  }) {
    this.expected_bearer_token = options.expected_bearer_token;
    this._admin_bearer_token = options.admin_bearer_token ?? null;
    this._signed_bearer_secret = options.signed_bearer_secret ?? null;
    const rawStreamSecret =
      options.stream_token_secret ||
      crypto
        .createHash("sha256")
        .update(`meowvoice-stream:${options.expected_bearer_token}`, "utf8")
        .digest("hex");
    // Explicit domain-separated key derivation so vst1 stream tokens NEVER share raw HMAC key with v1.* Bearer tokens
    this._stream_token_secret = crypto
      .createHmac("sha256", Buffer.from(rawStreamSecret, "utf8"))
      .update("meowvoice:vst1-stream-token:v1", "utf8")
      .digest("hex");
    this.preauth_max_payload_bytes = options.preauth_max_payload_bytes ?? 128 * 1024;
    this.max_pending_per_ip = options.max_pending_per_ip ?? 8;
    this.max_pending_frames = options.max_pending_frames ?? 16;
    this.reauth_interval_seconds = options.reauth_interval_seconds ?? 60;
    this.hard_session_max_seconds = options.hard_session_max_seconds ?? 3600;
  }

  public get tracked_pending_ip_count(): number {
    return this._pending_by_ip.size;
  }

  private static tokenDigest(token: string): string {
    return crypto.createHash("sha256").update(token, "utf8").digest("hex");
  }

  private static isCanonicalToken(token: string): boolean {
    return token.length > 0 && token === token.trim() && !/\s/.test(token);
  }

  private isRevoked(token: string): boolean {
    const normalized = token.trim();
    if (!normalized) return true;
    return this._revoked_tokens.has(WsConnectionGovernor.tokenDigest(normalized));
  }

  /** Issue a short-lived, session-bound HMAC stream token with domain separation (NEVER exposes master auth_bearer_token). */
  public issueEphemeralStreamToken(input: {
    session_id: string;
    tenant_id?: string | null;
    ttl_seconds?: number;
    now_ts?: number | null;
  }): string {
    const sessionId = input.session_id.trim();
    if (!sessionId) {
      throw new WsSecurityError("INVALID_SESSION_ID", "session_id must be non-empty", 1008);
    }
    const ttlSeconds = input.ttl_seconds ?? 300;
    const now = input.now_ts ?? Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {
      sid: sessionId,
      exp: now + ttlSeconds,
      jti: crypto.randomBytes(8).toString("hex"),
      ...(input.tenant_id ? { tid: input.tenant_id } : {}),
    };
    const payloadB64 = b64urlEncode(canonicalizeJcs(payload));
    const sig = crypto
      .createHmac("sha256", Buffer.from(this._stream_token_secret, "utf8"))
      .update(`vst1.${payloadB64}`, "ascii")
      .digest();
    const sigB64 = b64urlEncode(sig);
    return `vst1.${payloadB64}.${sigB64}`;
  }

  private verifyEphemeralStreamToken(
    token: string,
    options: {
      session_id?: string | null;
      tenant_id?: string | null;
      now_ts?: number | null;
      ignore_expiry_for_live_stream?: boolean;
    } = {},
  ): boolean {
    if (!WsConnectionGovernor.isCanonicalToken(token)) {
      return false;
    }
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "vst1") {
      return false;
    }
    const payloadB64 = parts[1]!;
    const sigB64 = parts[2]!;
    const expectedSig = b64urlEncode(
      crypto
        .createHmac("sha256", Buffer.from(this._stream_token_secret, "utf8"))
        .update(`vst1.${payloadB64}`, "ascii")
        .digest(),
    );
    if (!timingSafeEqualStr(sigB64, expectedSig)) {
      return false;
    }
    let data: Record<string, unknown>;
    try {
      const parsed = JSON.parse(b64urlDecode(payloadB64).toString("utf8")) as unknown;
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        return false;
      }
      data = parsed as Record<string, unknown>;
    } catch {
      return false;
    }
    if (typeof data["sid"] !== "string" || data["sid"].trim().length === 0) {
      return false;
    }
    if (typeof data["jti"] !== "string" || data["jti"].trim().length === 0) {
      return false;
    }
    const now = options.now_ts ?? Math.floor(Date.now() / 1000);
    if (typeof data["exp"] !== "number" || !Number.isInteger(data["exp"])) {
      return false;
    }
    if (!options.ignore_expiry_for_live_stream && now >= data["exp"]) {
      return false;
    }
    // Fail-closed: session_id MUST be supplied and strictly match the token's bound sid
    if (typeof options.session_id !== "string" || options.session_id.trim().length === 0) {
      return false;
    }
    if (data["sid"] !== options.session_id) {
      return false;
    }
    if (
      options.tenant_id != null &&
      data["tid"] !== undefined &&
      data["tid"] !== options.tenant_id
    ) {
      return false;
    }
    return true;
  }

  public beginHandshake(clientIp: string, nowMono?: number | null): WsConnectionGuardState {
    const current = this._pending_by_ip.get(clientIp) ?? 0;
    if (current >= this.max_pending_per_ip) {
      throw new WsSecurityError(
        "PREAUTH_IP_LIMIT_EXCEEDED",
        `Too many pending pre-auth WS connections from ${clientIp}`,
        1008,
      );
    }
    this._pending_by_ip.set(clientIp, current + 1);
    const ts = nowMono ?? nowMonotonicSeconds();
    return {
      client_ip: clientIp,
      authenticated: false,
      connected_at: ts,
      last_reauth_at: ts,
      paused: true,
      pending_released: false,
      pending_frames: [],
    };
  }

  /** Idempotently decrement pending counter for IP and delete zero-count keys to prevent leaks. */
  public releasePending(state: WsConnectionGuardState): void {
    if (state.pending_released) {
      return;
    }
    state.pending_released = true;
    const pending = this._pending_by_ip.get(state.client_ip) ?? 0;
    if (pending <= 1) {
      this._pending_by_ip.delete(state.client_ip);
    } else {
      this._pending_by_ip.set(state.client_ip, pending - 1);
    }
  }

  public bufferPreauthFrame(state: WsConnectionGuardState, frame: Uint8Array | Buffer): void {
    if (frame.byteLength > this.preauth_max_payload_bytes) {
      throw new WsSecurityError(
        "PREAUTH_PAYLOAD_TOO_LARGE",
        `Pre-auth frame ${frame.byteLength}B > ${this.preauth_max_payload_bytes}B`,
        1009,
      );
    }
    if (state.pending_frames.length >= this.max_pending_frames) {
      throw new WsSecurityError(
        "PREAUTH_FRAME_BUFFER_OVERFLOW",
        "Too many frames received before authentication completed",
        1008,
      );
    }
    state.pending_frames.push(Buffer.from(frame));
  }

  public authenticate(
    state: WsConnectionGuardState,
    presentedToken: string,
    options: { now_mono?: number | null; session_id?: string | null; tenant_id?: string | null } = {},
  ): Buffer[] {
    try {
      if (
        !this.checkTokenValid(presentedToken, {
          session_id: options.session_id,
          tenant_id: options.tenant_id,
        })
      ) {
        throw new WsSecurityError(
          "WS_AUTH_FAILED",
          "Invalid or revoked bearer/stream token",
          4401,
        );
      }
      state.authenticated = true;
      state.paused = false;
      state.last_reauth_at = options.now_mono ?? nowMonotonicSeconds();
      const buffered = [...state.pending_frames];
      state.pending_frames.length = 0;
      return buffered;
    } finally {
      this.releasePending(state);
    }
  }

  /** Enforce 1-hour hard session cap and periodic 60s dynamic re-authentication. */
  public checkLiveSession(
    state: WsConnectionGuardState,
    presentedToken: string,
    options: {
      now_mono?: number | null;
      now_ts?: number | null;
      session_id?: string | null;
      tenant_id?: string | null;
      allow_live_carrier_stream?: boolean;
      is_session_active?: (() => boolean) | null;
    } = {},
  ): void {
    const ts = options.now_mono ?? nowMonotonicSeconds();
    if (ts - state.connected_at >= this.hard_session_max_seconds) {
      throw new WsSecurityError(
        "WS_HARD_SESSION_CAP_REACHED",
        "Hard 1-hour WebSocket session duration reached; rotate session",
        4408,
      );
    }
    if (options.is_session_active && !options.is_session_active()) {
      throw new WsSecurityError(
        "WS_SESSION_INACTIVE_OR_KILLED",
        "Voice session closed or kill switch active",
        4401,
      );
    }
    if (ts - state.last_reauth_at >= this.reauth_interval_seconds) {
      const isLiveCarrierStreamToken =
        Boolean(options.allow_live_carrier_stream) &&
        state.authenticated &&
        presentedToken.startsWith("vst1.");
      const tokenStillValid = isLiveCarrierStreamToken
        ? WsConnectionGovernor.isCanonicalToken(presentedToken) &&
          !this.isRevoked(presentedToken) &&
          this.verifyEphemeralStreamToken(presentedToken, {
            session_id: options.session_id,
            tenant_id: options.tenant_id,
            now_ts: options.now_ts,
            ignore_expiry_for_live_stream: true,
          })
        : this.checkTokenValid(presentedToken, {
            session_id: options.session_id,
            tenant_id: options.tenant_id,
            now_ts: options.now_ts,
          });
      if (!tokenStillValid) {
        throw new WsSecurityError(
          "WS_REAUTH_FAILED",
          "Session token revoked during periodic live check_auth()",
          4401,
        );
      }
      state.last_reauth_at = ts;
    }
  }

  public revokeToken(token: string): void {
    const normalized = token.trim();
    if (!normalized) {
      return;
    }
    this._revoked_tokens.add(WsConnectionGovernor.tokenDigest(normalized));
  }

  public clearRevokedTokens(): void {
    this._revoked_tokens.clear();
  }

  public checkTokenValid(
    presentedToken: string,
    options: { session_id?: string | null; tenant_id?: string | null; now_ts?: number | null } = {},
  ): boolean {
    if (!WsConnectionGovernor.isCanonicalToken(presentedToken) || this.isRevoked(presentedToken)) {
      return false;
    }
    if (timingSafeEqualStr(presentedToken, this.expected_bearer_token)) {
      return true;
    }
    if (
      this._admin_bearer_token &&
      timingSafeEqualStr(presentedToken, this._admin_bearer_token)
    ) {
      return true;
    }
    if (presentedToken.startsWith("vst1.")) {
      return this.verifyEphemeralStreamToken(presentedToken, options);
    }
    if (this._signed_bearer_secret && presentedToken.startsWith("v1.")) {
      try {
        const claims = verifySignedBearerToken(`Bearer ${presentedToken}`, {
          secret: this._signed_bearer_secret,
          expectedAudience: "meowvoice",
          nowTs: options.now_ts,
        });
        const isAdmin = claims.roles.some((r) => r.toLowerCase() === "admin");
        if (options.tenant_id != null && !isAdmin && claims.tenant_id !== options.tenant_id) {
          return false;
        }
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }
}
