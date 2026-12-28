/**
 * Shared Cryptographic Primitives: UTF-16 RFC 8785 JCS, HMAC-SHA256 UI Challenge & Array, Ed25519, AES-256-GCM.
 *
 * Guaranteed byte-for-byte wire consistency between backend services and `MeowConsole`:
 * 1. `canonicalizeJcs`: UTF-16 code-unit key sort, rejects `NaN`/`Infinity`, normalizes `-0` -> `"0"`,
 *    exact ECMAScript ES2015 `Number::toString` per RFC 8785 §3.2.2.3.
 * 2. `issueHmacUiChallenge` / `verifyHmacUiChallenge`: exact stateless `<b64url(jcs)>.<hex_hmac>`.
 * 3. `signApprovalHmacArray` / `verifyApprovalHmacArray`: injective JSON-array HMAC-SHA256.
 * 4. `Aes256GcmVaultCipher`: AEAD AES-256-GCM (`v1.<b64url(nonce)>.<b64url(ct||tag)>`) with random 96-bit nonce.
 * 5. `PinnedKeyRegistry` + `SignedExecutionReceipt` + `signDualAuthorityReceipt` / `verifyDualAuthorityReceipt`.
 */

import crypto, { type KeyObject } from "node:crypto";

export type KeyRole = "human_approver" | "agent_executor";
export type ReceiptType = "human.approval.v1" | "agent.action.v1";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export class InvalidTagError extends Error {
  public constructor(message = "AES-256-GCM authentication tag verification failed") {
    super(message);
    this.name = "InvalidTagError";
  }
}

export function utcNowIso(): string {
  return new Date().toISOString();
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/** RFC 8785 deterministic canonical JSON with UTF-16 code-unit key ordering. */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("JCS_NON_FINITE_NUMBER: NaN/Infinity forbidden in RFC 8785 JCS");
    }
    if (Object.is(value, -0) || value === 0) {
      return "0";
    }
    return String(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJcs(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const proto = Object.getPrototypeOf(value) as unknown;
    if (proto !== Object.prototype && proto !== null) {
      throw new TypeError(`JCS_UNSUPPORTED_TYPE: ${Object.prototype.toString.call(value)}`);
    }
    const obj = value as Record<string, unknown>;
    // JS default lexicographical sort orders strings by UTF-16 code units (exact RFC 8785 §3.2.3)
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const items = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${items.join(",")}}`;
  }
  throw new TypeError(`JCS_UNSUPPORTED_TYPE: ${typeof value}`);
}

export function sha256JcsHex(value: unknown): string {
  return crypto.createHash("sha256").update(canonicalizeJcs(value), "utf8").digest("hex");
}

export function b64urlEncode(raw: Buffer | Uint8Array | string): string {
  const buf = typeof raw === "string" ? Buffer.from(raw, "utf8") : Buffer.from(raw);
  return buf.toString("base64url");
}

export function b64urlDecode(encoded: string): Buffer {
  if (!B64URL_RE.test(encoded) || encoded.length % 4 === 1) {
    throw new Error("INVALID_BASE64URL: padding or illegal character detected");
  }
  const buf = Buffer.from(encoded, "base64url");
  if (buf.toString("base64url") !== encoded) {
    throw new Error("INVALID_BASE64URL: non-canonical padding bits detected");
  }
  return buf;
}

export function issueHmacUiChallenge(
  payload: Record<string, unknown>,
  hmacSecret: string,
): string {
  const encoded = b64urlEncode(canonicalizeJcs(payload));
  const mac = crypto
    .createHmac("sha256", Buffer.from(hmacSecret, "utf8"))
    .update(encoded, "utf8")
    .digest("hex");
  return `${encoded}.${mac}`;
}

export interface VerifyHmacUiChallengeOptions {
  expectedTicketId?: string | null;
  expectedTenantId?: string | null;
  expectedActionDigest?: string | null;
  expectedVersion?: number | null;
  expectedPolicyVersion?: string | null;
  now?: Date | null;
}

export type VerifyHmacUiChallengeResult = [boolean, string, Record<string, unknown> | null];

export function verifyHmacUiChallenge(
  challenge: string,
  hmacSecret: string,
  options: VerifyHmacUiChallengeOptions = {},
): VerifyHmacUiChallengeResult {
  const parts = challenge.split(".");
  if (parts.length !== 2) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  const [encoded, macHex] = parts;
  if (!encoded || !macHex || !HEX64_RE.test(macHex)) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  const expectedMac = crypto
    .createHmac("sha256", Buffer.from(hmacSecret, "utf8"))
    .update(encoded, "utf8")
    .digest("hex");
  if (!timingSafeEqualStr(macHex.toLowerCase(), expectedMac.toLowerCase())) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(b64urlDecode(encoded).toString("utf8"));
  } catch {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  if (parsedRaw === null || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  const parsed = parsedRaw as Record<string, unknown>;

  const ticketVal = parsed["ticketId"] ?? parsed["ticket_id"];
  const tenantVal = parsed["tenantId"] ?? parsed["tenant_id"];
  const digestVal = parsed["actionDigest"] ?? parsed["payload_sha256"];
  const expiresAtRaw = parsed["expiresAt"] ?? parsed["expires_at"];

  if (options.expectedTicketId != null && ticketVal !== options.expectedTicketId) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  if (options.expectedTenantId != null && tenantVal !== options.expectedTenantId) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  if (options.expectedVersion != null && parsed["expectedVersion"] !== options.expectedVersion) {
    return [false, "HMAC_CHALLENGE_TAMPERED", null];
  }
  if (options.expectedActionDigest != null && digestVal !== options.expectedActionDigest) {
    return [false, "CONFUSED_DEPUTY_DIGEST_MISMATCH", null];
  }
  if (
    options.expectedPolicyVersion != null &&
    parsed["policyVersion"] !== options.expectedPolicyVersion
  ) {
    return [false, "STALE_POLICY_VERSION", null];
  }
  if (typeof expiresAtRaw !== "string" || !expiresAtRaw.trim()) {
    return [false, "TICKET_EXPIRED_FAIL_CLOSED", null];
  }
  const ts = options.now ?? new Date();
  const exp = new Date(expiresAtRaw);
  if (Number.isNaN(exp.getTime()) || ts.getTime() > exp.getTime()) {
    return [false, "TICKET_EXPIRED_FAIL_CLOSED", null];
  }
  return [true, "VERIFIED", parsed];
}

export interface ApprovalHmacArrayParams {
  hmacSecret: string;
  approvalId: string;
  toolCallId: string;
  toolName: string;
  inputDigest: string;
  planHash: string;
  domainTag?: string;
}

export function signApprovalHmacArray(params: ApprovalHmacArrayParams): string {
  const payload = canonicalizeJcs([
    params.domainTag ?? "meowhub-tool-approval-v2",
    params.approvalId,
    params.toolCallId,
    params.toolName,
    params.inputDigest,
    params.planHash,
  ]);
  return crypto
    .createHmac("sha256", Buffer.from(params.hmacSecret, "utf8"))
    .update(payload, "utf8")
    .digest("hex");
}

export function verifyApprovalHmacArray(
  params: ApprovalHmacArrayParams & { signatureHex: string },
): boolean {
  const expected = signApprovalHmacArray(params);
  return timingSafeEqualStr(params.signatureHex.toLowerCase(), expected.toLowerCase());
}

export class Aes256GcmVaultCipher {
  private readonly key: Buffer;

  public constructor(key32Bytes: Buffer | Uint8Array) {
    const keyBuf = Buffer.from(key32Bytes);
    if (keyBuf.length !== 32 || keyBuf.every((b) => b === 0)) {
      throw new Error("AES-256-GCM requires a non-zero 32-byte master key");
    }
    this.key = keyBuf;
  }

  public encrypt(plaintext: string, options: { aad?: string } = {}): string {
    const nonce = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.key, nonce);
    if (options.aad) {
      cipher.setAAD(Buffer.from(options.aad, "utf8"));
    }
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    // Standard AES-256-GCM wire format: ciphertext || 16-byte authentication tag
    const combined = Buffer.concat([encrypted, tag]);
    return `v1.${b64urlEncode(nonce)}.${b64urlEncode(combined)}`;
  }

  public decrypt(ciphertext: string, options: { aad?: string } = {}): string {
    const parts = ciphertext.split(".");
    if (parts.length !== 3 || parts[0] !== "v1") {
      throw new Error("Malformed AES-256-GCM envelope");
    }
    const nonce = b64urlDecode(parts[1]!);
    const combined = b64urlDecode(parts[2]!);
    if (nonce.length !== 12 || combined.length < 16) {
      throw new Error("Malformed AES-256-GCM envelope");
    }
    const ct = combined.subarray(0, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.key, nonce);
    if (options.aad) {
      decipher.setAAD(Buffer.from(options.aad, "utf8"));
    }
    decipher.setAuthTag(tag);
    try {
      const plain = Buffer.concat([decipher.update(ct), decipher.final()]);
      return plain.toString("utf8");
    } catch {
      throw new InvalidTagError();
    }
  }
}

export interface PinnedKeyEntry {
  key_id: string;
  role: KeyRole;
  public_key: KeyObject;
  private_key?: KeyObject | null;
  revoked: boolean;
  expires_at: Date;
}

export class PinnedKeyRegistry {
  private readonly keys = new Map<string, PinnedKeyEntry>();

  public register(entry: Omit<PinnedKeyEntry, "revoked" | "expires_at"> & Partial<Pick<PinnedKeyEntry, "revoked" | "expires_at">>): void {
    this.keys.set(entry.key_id, {
      key_id: entry.key_id,
      role: entry.role,
      public_key: entry.public_key,
      private_key: entry.private_key ?? null,
      revoked: entry.revoked ?? false,
      expires_at: entry.expires_at ?? new Date(Date.now() + 365 * 24 * 60 * 60 * 1000),
    });
  }

  public revoke(keyId: string): void {
    const entry = this.keys.get(keyId);
    if (entry) {
      entry.revoked = true;
    }
  }

  public getVerifiedPublicKey(
    keyId: string,
    expectedRole: KeyRole,
    options: { now?: Date | null } = {},
  ): KeyObject | null {
    const entry = this.keys.get(keyId);
    if (!entry || entry.role !== expectedRole || entry.revoked) {
      return null;
    }
    const ts = options.now ?? new Date();
    if (ts.getTime() > entry.expires_at.getTime()) {
      return null;
    }
    return entry.public_key;
  }

  public getSigningPrivateKey(
    keyId: string,
    expectedRole: KeyRole,
    options: { now?: Date | null } = {},
  ): KeyObject {
    const entry = this.keys.get(keyId);
    if (!entry || entry.role !== expectedRole || entry.revoked || !entry.private_key) {
      throw new Error(`UNPINNED_OR_REVOKED_KEY:${keyId}`);
    }
    const ts = options.now ?? new Date();
    if (ts.getTime() > entry.expires_at.getTime()) {
      throw new Error(`KEY_EXPIRED:${keyId}`);
    }
    return entry.private_key;
  }

  public static createDefaultDevRegistry(): PinnedKeyRegistry {
    const reg = new PinnedKeyRegistry();
    const approver = crypto.generateKeyPairSync("ed25519");
    const agent = crypto.generateKeyPairSync("ed25519");
    reg.register({
      key_id: "approver-ed25519-k1",
      role: "human_approver",
      public_key: approver.publicKey,
      private_key: approver.privateKey,
    });
    reg.register({
      key_id: "agent-ed25519-k1",
      role: "agent_executor",
      public_key: agent.publicKey,
      private_key: agent.privateKey,
    });
    return reg;
  }

  public static fromEd25519KeyMaterial(input: {
    approverPrivateKeyMaterial: string;
    agentPrivateKeyMaterial: string;
    approverKeyId?: string;
    agentKeyId?: string;
  }): PinnedKeyRegistry {
    const parsePrivateKey = (raw: string, label: string): KeyObject => {
      const cleaned = raw.trim();
      if (!cleaned) {
        throw new Error(`FAIL_CLOSED_PINNED_KEY_MISSING:${label}`);
      }
      if (cleaned.includes("BEGIN")) {
        const normalized = cleaned.includes("\\n") ? cleaned.replace(/\\n/g, "\n") : cleaned;
        const priv = crypto.createPrivateKey(normalized);
        if (priv.asymmetricKeyType !== "ed25519") {
          throw new Error(`FAIL_CLOSED_PINNED_KEY_NOT_ED25519:${label}`);
        }
        return priv;
      }
      const rawBytes = b64urlDecode(cleaned);
      if (rawBytes.byteLength !== 32) {
        throw new Error(`FAIL_CLOSED_PINNED_KEY_INVALID_LENGTH:${label}`);
      }
      // RFC 8410 Ed25519 PKCS#8 DER prefix for a 32-byte private key seed
      const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
      return crypto.createPrivateKey({
        key: Buffer.concat([pkcs8Prefix, rawBytes]),
        format: "der",
        type: "pkcs8",
      });
    };

    const approverPriv = parsePrivateKey(input.approverPrivateKeyMaterial, "approver");
    const agentPriv = parsePrivateKey(input.agentPrivateKeyMaterial, "agent");
    const approverPub = crypto.createPublicKey(approverPriv);
    const agentPub = crypto.createPublicKey(agentPriv);
    if (
      approverPub.export({ type: "spki", format: "der" }).equals(
        agentPub.export({ type: "spki", format: "der" }),
      )
    ) {
      throw new Error(
        "FAIL_CLOSED_PINNED_KEY_SEPARATION_VIOLATION: approver and agent keys must differ",
      );
    }

    const reg = new PinnedKeyRegistry();
    reg.register({
      key_id: input.approverKeyId ?? "approver-ed25519-k1",
      role: "human_approver",
      public_key: approverPub,
      private_key: approverPriv,
    });
    reg.register({
      key_id: input.agentKeyId ?? "agent-ed25519-k1",
      role: "agent_executor",
      public_key: agentPub,
      private_key: agentPriv,
    });
    return reg;
  }
}

export interface SignedExecutionReceipt {
  readonly receipt_type: ReceiptType;
  readonly receipt_id: string;
  readonly key_id: string;
  readonly ticket_id: string;
  readonly org_id: string;
  readonly policy_version: string;
  readonly action_digest: string;
  readonly plan_hash: string;
  readonly idempotency_key: string;
  readonly parent_approval_ref: string | null;
  readonly previous_receipt_hash: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly signature_b64url: string;
  readonly receipt_hash: string;
}

export interface SignDualAuthorityReceiptParams {
  receiptType: ReceiptType;
  keyId: string;
  ticketId: string;
  orgId: string;
  policyVersion: string;
  actionDigest: string;
  planHash: string;
  idempotencyKey: string;
  parentApprovalRef: string | null;
  previousReceiptHash: string;
  ttlSeconds?: number;
}

export function signDualAuthorityReceipt(
  registry: PinnedKeyRegistry,
  params: SignDualAuthorityReceiptParams,
): SignedExecutionReceipt {
  const role: KeyRole =
    params.receiptType === "human.approval.v1" ? "human_approver" : "agent_executor";
  const priv = registry.getSigningPrivateKey(params.keyId, role);
  const now = new Date();
  const ttlMs = (params.ttlSeconds ?? 900) * 1000;
  const receiptId = `rcpt_${crypto.randomBytes(7).toString("hex")}`;
  const issuedAt = now.toISOString();
  const expiresAt = new Date(now.getTime() + ttlMs).toISOString();

  const unsigned: Record<string, unknown> = {
    receipt_type: params.receiptType,
    receipt_id: receiptId,
    key_id: params.keyId,
    ticket_id: params.ticketId,
    org_id: params.orgId,
    policy_version: params.policyVersion,
    action_digest: params.actionDigest,
    plan_hash: params.planHash,
    idempotency_key: params.idempotencyKey,
    parent_approval_ref: params.parentApprovalRef,
    previous_receipt_hash: params.previousReceiptHash,
    issued_at: issuedAt,
    expires_at: expiresAt,
  };

  const canonical = Buffer.from(canonicalizeJcs(unsigned), "utf8");
  const sig = b64urlEncode(crypto.sign(null, canonical, priv));
  const rcptHash = sha256JcsHex({ ...unsigned, signature_b64url: sig });

  return {
    receipt_type: params.receiptType,
    receipt_id: receiptId,
    key_id: params.keyId,
    ticket_id: params.ticketId,
    org_id: params.orgId,
    policy_version: params.policyVersion,
    action_digest: params.actionDigest,
    plan_hash: params.planHash,
    idempotency_key: params.idempotencyKey,
    parent_approval_ref: params.parentApprovalRef,
    previous_receipt_hash: params.previousReceiptHash,
    issued_at: issuedAt,
    expires_at: expiresAt,
    signature_b64url: sig,
    receipt_hash: rcptHash,
  };
}

export function verifyDualAuthorityReceipt(
  registry: PinnedKeyRegistry,
  receipt: SignedExecutionReceipt,
  options: {
    expectedActionDigest: string;
    expectedPlanHash: string;
    expectedPolicyVersion: string;
    expectedReceiptType?: ReceiptType | null;
    expectedOrgId?: string | null;
    expectedTicketId?: string | null;
    expectedIdempotencyKey?: string | null;
    now?: Date | null;
  },
): [boolean, string] {
  if (
    receipt.receipt_type !== "human.approval.v1" &&
    receipt.receipt_type !== "agent.action.v1"
  ) {
    return [false, "INVALID_RECEIPT_TYPE"];
  }
  if (
    options.expectedReceiptType != null &&
    receipt.receipt_type !== options.expectedReceiptType
  ) {
    return [false, "RECEIPT_TYPE_MISMATCH"];
  }
  if (
    options.expectedOrgId != null &&
    (!receipt.org_id || !timingSafeEqualStr(receipt.org_id, options.expectedOrgId))
  ) {
    return [false, "RECEIPT_ORG_MISMATCH"];
  }
  if (
    options.expectedTicketId != null &&
    (!receipt.ticket_id || !timingSafeEqualStr(receipt.ticket_id, options.expectedTicketId))
  ) {
    return [false, "RECEIPT_TICKET_MISMATCH"];
  }
  if (
    options.expectedIdempotencyKey != null &&
    (!receipt.idempotency_key ||
      !timingSafeEqualStr(receipt.idempotency_key, options.expectedIdempotencyKey))
  ) {
    return [false, "RECEIPT_IDEMPOTENCY_MISMATCH"];
  }
  const role: KeyRole =
    receipt.receipt_type === "human.approval.v1" ? "human_approver" : "agent_executor";
  const ts = options.now ?? new Date();
  if (receipt.policy_version !== options.expectedPolicyVersion) {
    return [false, "STALE_POLICY_VERSION"];
  }
  const expMs = new Date(receipt.expires_at).getTime();
  if (Number.isNaN(expMs) || ts.getTime() > expMs) {
    return [false, "RECEIPT_EXPIRED_FAIL_CLOSED"];
  }
  if (!timingSafeEqualStr(receipt.action_digest, options.expectedActionDigest)) {
    return [false, "CONFUSED_DEPUTY_ACTION_DIGEST_MISMATCH"];
  }
  if (!timingSafeEqualStr(receipt.plan_hash, options.expectedPlanHash)) {
    return [false, "PLAN_HASH_TAMPERED"];
  }

  const pub = registry.getVerifiedPublicKey(receipt.key_id, role, { now: ts });
  if (!pub) {
    return [false, "UNPINNED_OR_REVOKED_KEY"];
  }

  const unsigned: Record<string, unknown> = {
    receipt_type: receipt.receipt_type,
    receipt_id: receipt.receipt_id,
    key_id: receipt.key_id,
    ticket_id: receipt.ticket_id,
    org_id: receipt.org_id,
    policy_version: receipt.policy_version,
    action_digest: receipt.action_digest,
    plan_hash: receipt.plan_hash,
    idempotency_key: receipt.idempotency_key,
    parent_approval_ref: receipt.parent_approval_ref,
    previous_receipt_hash: receipt.previous_receipt_hash,
    issued_at: receipt.issued_at,
    expires_at: receipt.expires_at,
  };

  const expectedReceiptHash = sha256JcsHex({
    ...unsigned,
    signature_b64url: receipt.signature_b64url,
  });
  if (
    typeof receipt.receipt_hash !== "string" ||
    !timingSafeEqualStr(receipt.receipt_hash, expectedReceiptHash)
  ) {
    return [false, "RECEIPT_HASH_MISMATCH"];
  }

  try {
    const sigBytes = b64urlDecode(receipt.signature_b64url);
    const ok = crypto.verify(null, Buffer.from(canonicalizeJcs(unsigned), "utf8"), pub, sigBytes);
    return ok ? [true, "VERIFIED"] : [false, "ED25519_SIGNATURE_INVALID"];
  } catch {
    return [false, "ED25519_SIGNATURE_INVALID"];
  }
}
