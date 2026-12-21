/**
 * Ed25519 Challenge-Response Sandbox Bridge Authentication (Vercel AI SDK `HBAUTH-1`/`HBAUTH-2`).
 *
 * Security invariant:
 * - A fresh Ed25519 keypair is generated per sandbox session on the host control plane.
 * - ONLY the base64url public key enters the sandbox (`MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY`).
 * - The private key NEVER leaves the host!
 * - When the host connects to the in-sandbox bridge WebSocket, the bridge issues a random nonce
 *   challenge; the host signs it with its private key, and the bridge verifies using the injected
 *   public key before emitting `bridge-hello`.
 */

import crypto, { type KeyObject } from "node:crypto";
import { b64urlDecode, b64urlEncode } from "./jcs-receipts.js";

export const BRIDGE_AUTH_PUBLIC_KEY_ENV = "MEOWHUB_BRIDGE_AUTH_PUBLIC_KEY";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

/** Host retains private_key; only public_key_b64url is injected into sandbox env. */
export class HostBridgeKeyPair {
  public readonly session_id: string;
  public readonly public_key_b64url: string;
  public readonly private_key: KeyObject;

  public constructor(input: {
    session_id: string;
    public_key_b64url: string;
    private_key: KeyObject;
  }) {
    this.session_id = input.session_id;
    this.public_key_b64url = input.public_key_b64url;
    this.private_key = input.private_key;
    Object.freeze(this);
  }

  /** Safe env map exported into sandbox — ZERO private key material. */
  public sandboxEnvFragment(): Record<string, string> {
    return { [BRIDGE_AUTH_PUBLIC_KEY_ENV]: this.public_key_b64url };
  }

  public signBridgeChallenge(challengeNonce: string): string {
    const msg = Buffer.from(
      `meowhub-bridge-auth-v1:${this.session_id}:${challengeNonce}`,
      "utf8",
    );
    return b64urlEncode(crypto.sign(null, msg, this.private_key));
  }
}

export function createBridgeAuthKeypair(sessionId: string): HostBridgeKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const pubRaw32 = spki.subarray(spki.length - 32);
  return new HostBridgeKeyPair({
    session_id: sessionId,
    public_key_b64url: b64urlEncode(pubRaw32),
    private_key: privateKey,
  });
}

/**
 * Runs inside sandbox bridge holding ONLY the public key; gates `bridge-hello`.
 */
export class SandboxBridgeAuthenticator {
  public readonly session_id: string;
  private readonly _pubkey: KeyObject;
  private _active_nonce: string | null = null;
  private _authenticated = false;

  public constructor(input: { session_id: string; public_key_b64url: string }) {
    this.session_id = input.session_id;
    const rawPub = b64urlDecode(input.public_key_b64url);
    const spki =
      rawPub.byteLength === 32 ? Buffer.concat([ED25519_SPKI_PREFIX, rawPub]) : rawPub;
    this._pubkey = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
  }

  public issueChallenge(): string {
    this._active_nonce = crypto.randomBytes(24).toString("base64url");
    return this._active_nonce;
  }

  public verifyHostResponse(signatureB64url: string): boolean {
    if (this._active_nonce === null) {
      return false;
    }
    const msg = Buffer.from(
      `meowhub-bridge-auth-v1:${this.session_id}:${this._active_nonce}`,
      "utf8",
    );
    try {
      const sigBytes = b64urlDecode(signatureB64url);
      const ok = crypto.verify(null, msg, this._pubkey, sigBytes);
      if (!ok) {
        return false;
      }
      this._authenticated = true;
      this._active_nonce = null; // One-shot nonce prevents replay
      return true;
    } catch {
      return false;
    }
  }

  public get authenticated(): boolean {
    return this._authenticated;
  }
}
