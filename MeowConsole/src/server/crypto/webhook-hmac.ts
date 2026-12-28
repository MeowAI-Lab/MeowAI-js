/**
 * Constant-time HMAC-SHA256 Webhook Signer & Anti-Replay Verifier.
 * Matches `MeowFlow` `WebhookHmacVerifier` (`${timestamp}.${rawBody}`, ±300s window).
 */

import { createHmac, timingSafeEqual } from "node:crypto";
import { getHmacSecret, requireRuntimeSecret } from "@/server/auth/session";

export const MAX_WEBHOOK_REPLAY_WINDOW_SECONDS = 300;

export function resolveWebhookHmacSecret(): string {
  if (process.env.MEOWCONSOLE_WEBHOOK_SECRET) {
    return requireRuntimeSecret(process.env.MEOWCONSOLE_WEBHOOK_SECRET, {
      name: "MEOWCONSOLE_WEBHOOK_SECRET",
      devDefault: getHmacSecret(),
      minLength: 32,
    });
  }
  return getHmacSecret();
}

export function signApprovalWebhookPayload(
  rawBody: string | Buffer | Uint8Array,
  timestampUnixSeconds: number,
  secret = resolveWebhookHmacSecret(),
): string {
  const prefix = Buffer.from(`${Math.trunc(timestampUnixSeconds)}.`, "utf8");
  const bodyBuf =
    typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(Buffer.concat([prefix, bodyBuf]))
    .digest("hex");
}

export function verifyApprovalWebhookHeaders(params: {
  readonly rawBody: string | Buffer | Uint8Array;
  readonly rawTimestamp: string;
  readonly rawSignature: string;
  readonly nowUnixSeconds?: number;
  readonly secret?: string;
}):
  | { readonly ok: true; readonly timestampSec: number }
  | { readonly ok: false; readonly error: string; readonly message: string } {
  const trimmedTs = params.rawTimestamp.trim();
  if (!trimmedTs) {
    return {
      ok: false,
      error: "WEBHOOK_TIMESTAMP_MISSING",
      message: "Missing x-meow-timestamp header.",
    };
  }
  if (!/^\d{9,12}$/.test(trimmedTs)) {
    return {
      ok: false,
      error: "WEBHOOK_TIMESTAMP_INVALID",
      message: "x-meow-timestamp must be integer Unix seconds.",
    };
  }
  const timestampSec = Number.parseInt(trimmedTs, 10);
  const nowSec = params.nowUnixSeconds ?? Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - timestampSec) > MAX_WEBHOOK_REPLAY_WINDOW_SECONDS) {
    return {
      ok: false,
      error: "WEBHOOK_TIMESTAMP_EXPIRED",
      message: `Webhook timestamp outside ±${MAX_WEBHOOK_REPLAY_WINDOW_SECONDS}s anti-replay window.`,
    };
  }

  const trimmedSig = params.rawSignature.trim();
  const normalizedSig = trimmedSig.startsWith("sha256=") ? trimmedSig.slice(7).trim() : trimmedSig;
  if (!/^[0-9a-f]{64}$/i.test(normalizedSig)) {
    return {
      ok: false,
      error: "WEBHOOK_HMAC_INVALID",
      message: "Invalid x-meow-signature format.",
    };
  }

  const expectedSig = signApprovalWebhookPayload(
    params.rawBody,
    timestampSec,
    params.secret ?? resolveWebhookHmacSecret(),
  );
  const a = Buffer.from(normalizedSig.toLowerCase(), "hex");
  const b = Buffer.from(expectedSig, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return {
      ok: false,
      error: "WEBHOOK_HMAC_INVALID",
      message: "Webhook HMAC-SHA256 verification failed.",
    };
  }
  return { ok: true, timestampSec };
}
