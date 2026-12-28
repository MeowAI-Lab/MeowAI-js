/**
 * Stage 6 Part 7: Independent Dual-Authority JCS (RFC 8785) + Ed25519 Receipt Verifier & ApprovalPlugin.
 */

import crypto, { type KeyObject } from "node:crypto";

import {
  type SignedExecutionReceipt,
  SqliteTombstoneRecordStore,
  b64urlDecode,
  canonicalizeJcs,
  sha256JcsHex,
  timingSafeEqualStr,
} from "@meowai/core";

import { ReceiptVerificationError } from "../../domain/errors.js";
import { PermissionTier } from "../../domain/models.js";
import {
  type ClockPort,
  SystemClock,
  canonicalJsonBytes,
  sha256Hex,
} from "../../domain/ports.js";
import { GateAction, type GateDecision, createGateDecision } from "../../domain/protocols.js";
import type { RunContext, ToolExecutionRequest } from "../context.js";
import { PolicyGate } from "../protocols.js";

const TIER_ORDER: Readonly<Record<PermissionTier, number>> = {
  [PermissionTier.L0_READ]: 0,
  [PermissionTier.L1_REVERSIBLE_WRITE]: 1,
  [PermissionTier.L2_HIGH_RISK_WRITE]: 2,
  [PermissionTier.L3_FORBIDDEN]: 3,
};

function formatUtcIsoCompat(d: Date): string {
  const iso = d.toISOString();
  if (iso.endsWith(".000Z")) {
    return `${iso.slice(0, -5)}+00:00`;
  }
  return iso.replace(/\.(\d{3})Z$/, ".$1000+00:00");
}

export class SignedReceipt {
  public readonly receipt_type: "human.approval.v1" | "agent.action.v1";
  public readonly receipt_id: string;
  public readonly key_id: string;
  public readonly policy_version: string;
  public readonly action_digest: string;
  public readonly idempotency_key: string;
  public readonly issued_at_utc: Date;
  public readonly expires_at_utc: Date;
  public readonly parent_approval_ref: string | null;
  public readonly previous_receipt_hash: string;
  public readonly signature_b64: string;
  public readonly inline_public_key_b64: string | null;
  public readonly tenant_id: string | null;
  public readonly ticket_id: string | null;
  public readonly plan_hash: string | null;
  /** Optional raw @meowai/core SignedExecutionReceipt wire object for cross-repo JCS+base64url verification. */
  public readonly core_wire_receipt: SignedExecutionReceipt | null;

  public constructor(input: {
    receipt_type: "human.approval.v1" | "agent.action.v1";
    receipt_id: string;
    key_id: string;
    policy_version: string;
    action_digest: string;
    idempotency_key: string;
    issued_at_utc: Date;
    expires_at_utc: Date;
    parent_approval_ref?: string | null;
    previous_receipt_hash?: string;
    signature_b64: string;
    inline_public_key_b64?: string | null;
    tenant_id?: string | null;
    ticket_id?: string | null;
    plan_hash?: string | null;
    core_wire_receipt?: SignedExecutionReceipt | null;
  }) {
    if (!input.receipt_id || !input.key_id || !input.policy_version || !input.idempotency_key) {
      throw new Error("SignedReceipt required fields must be non-empty");
    }
    if (input.action_digest.length !== 64) {
      throw new Error("SignedReceipt action_digest must be a 64-char SHA-256 hex string");
    }
    if (!input.signature_b64) {
      throw new Error("SignedReceipt signature_b64 must be non-empty");
    }
    this.receipt_type = input.receipt_type;
    this.receipt_id = input.receipt_id;
    this.key_id = input.key_id;
    this.policy_version = input.policy_version;
    this.action_digest = input.action_digest;
    this.idempotency_key = input.idempotency_key;
    this.issued_at_utc = input.issued_at_utc;
    this.expires_at_utc = input.expires_at_utc;
    this.parent_approval_ref = input.parent_approval_ref ?? null;
    this.previous_receipt_hash = input.previous_receipt_hash ?? "";
    this.signature_b64 = input.signature_b64;
    this.inline_public_key_b64 = input.inline_public_key_b64 ?? null;
    this.tenant_id = input.tenant_id ?? null;
    this.ticket_id = input.ticket_id ?? null;
    this.plan_hash = input.plan_hash ?? null;
    this.core_wire_receipt = input.core_wire_receipt ?? null;
    Object.freeze(this);
  }

  public static isCoreWireReceipt(value: unknown): value is SignedExecutionReceipt {
    if (value === null || typeof value !== "object") return false;
    const rec = value as Record<string, unknown>;
    return (
      (rec["receipt_type"] === "human.approval.v1" || rec["receipt_type"] === "agent.action.v1") &&
      typeof rec["receipt_id"] === "string" &&
      typeof rec["key_id"] === "string" &&
      typeof rec["signature_b64url"] === "string" &&
      typeof rec["issued_at"] === "string" &&
      typeof rec["expires_at"] === "string" &&
      typeof rec["action_digest"] === "string" &&
      typeof rec["idempotency_key"] === "string"
    );
  }

  public static fromCoreReceipt(wire: SignedExecutionReceipt): SignedReceipt {
    const issued = new Date(wire.issued_at);
    const expires = new Date(wire.expires_at);
    if (Number.isNaN(issued.getTime()) || Number.isNaN(expires.getTime())) {
      throw new ReceiptVerificationError("Invalid ISO timestamp in SignedExecutionReceipt", {
        errorCode: "INVALID_RECEIPT_TIMESTAMP",
      });
    }
    return new SignedReceipt({
      receipt_type: wire.receipt_type,
      receipt_id: wire.receipt_id,
      key_id: wire.key_id,
      policy_version: wire.policy_version,
      action_digest: wire.action_digest,
      idempotency_key: wire.idempotency_key,
      issued_at_utc: issued,
      expires_at_utc: expires,
      parent_approval_ref: wire.parent_approval_ref,
      previous_receipt_hash: wire.previous_receipt_hash,
      signature_b64: wire.signature_b64url,
      tenant_id: wire.org_id,
      ticket_id: wire.ticket_id,
      plan_hash: wire.plan_hash,
      core_wire_receipt: wire,
    });
  }

  public canonicalSignableBytes(): Buffer {
    if (this.core_wire_receipt !== null) {
      const w = this.core_wire_receipt;
      const unsigned: Record<string, unknown> = {
        receipt_type: w.receipt_type,
        receipt_id: w.receipt_id,
        key_id: w.key_id,
        ticket_id: w.ticket_id,
        org_id: w.org_id,
        policy_version: w.policy_version,
        action_digest: w.action_digest,
        plan_hash: w.plan_hash,
        idempotency_key: w.idempotency_key,
        parent_approval_ref: w.parent_approval_ref,
        previous_receipt_hash: w.previous_receipt_hash,
        issued_at: w.issued_at,
        expires_at: w.expires_at,
      };
      return Buffer.from(canonicalizeJcs(unsigned), "utf8");
    }
    const payload: Record<string, unknown> = {
      receipt_type: this.receipt_type,
      receipt_id: this.receipt_id,
      key_id: this.key_id,
      policy_version: this.policy_version,
      action_digest: this.action_digest,
      idempotency_key: this.idempotency_key,
      issued_at_utc: formatUtcIsoCompat(this.issued_at_utc),
      expires_at_utc: formatUtcIsoCompat(this.expires_at_utc),
      parent_approval_ref: this.parent_approval_ref,
      previous_receipt_hash: this.previous_receipt_hash,
    };
    if (this.tenant_id !== null) {
      payload["tenant_id"] = this.tenant_id;
    }
    if (this.ticket_id !== null) {
      payload["ticket_id"] = this.ticket_id;
    }
    if (this.plan_hash !== null) {
      payload["plan_hash"] = this.plan_hash;
    }
    return canonicalJsonBytes(payload);
  }

  public receiptHash(): string {
    if (this.core_wire_receipt !== null) {
      const w = this.core_wire_receipt;
      const withSig: Record<string, unknown> = {
        receipt_type: w.receipt_type,
        receipt_id: w.receipt_id,
        key_id: w.key_id,
        ticket_id: w.ticket_id,
        org_id: w.org_id,
        policy_version: w.policy_version,
        action_digest: w.action_digest,
        plan_hash: w.plan_hash,
        idempotency_key: w.idempotency_key,
        parent_approval_ref: w.parent_approval_ref,
        previous_receipt_hash: w.previous_receipt_hash,
        issued_at: w.issued_at,
        expires_at: w.expires_at,
        signature_b64url: w.signature_b64url,
      };
      return sha256JcsHex(withSig);
    }
    return sha256Hex(
      Buffer.concat([this.canonicalSignableBytes(), Buffer.from(this.signature_b64, "utf8")]),
    );
  }

  public withUpdates(
    updates: Partial<{
      receipt_type: "human.approval.v1" | "agent.action.v1";
      receipt_id: string;
      key_id: string;
      policy_version: string;
      action_digest: string;
      idempotency_key: string;
      issued_at_utc: Date;
      expires_at_utc: Date;
      parent_approval_ref: string | null;
      previous_receipt_hash: string;
      signature_b64: string;
      inline_public_key_b64: string | null;
      tenant_id: string | null;
      ticket_id: string | null;
      plan_hash: string | null;
    }>,
  ): SignedReceipt {
    return new SignedReceipt({
      receipt_type: updates.receipt_type ?? this.receipt_type,
      receipt_id: updates.receipt_id ?? this.receipt_id,
      key_id: updates.key_id ?? this.key_id,
      policy_version: updates.policy_version ?? this.policy_version,
      action_digest: updates.action_digest ?? this.action_digest,
      idempotency_key: updates.idempotency_key ?? this.idempotency_key,
      issued_at_utc: updates.issued_at_utc ?? this.issued_at_utc,
      expires_at_utc: updates.expires_at_utc ?? this.expires_at_utc,
      parent_approval_ref:
        updates.parent_approval_ref !== undefined
          ? updates.parent_approval_ref
          : this.parent_approval_ref,
      previous_receipt_hash: updates.previous_receipt_hash ?? this.previous_receipt_hash,
      signature_b64: updates.signature_b64 ?? this.signature_b64,
      inline_public_key_b64:
        updates.inline_public_key_b64 !== undefined
          ? updates.inline_public_key_b64
          : this.inline_public_key_b64,
      tenant_id: updates.tenant_id !== undefined ? updates.tenant_id : this.tenant_id,
      ticket_id: updates.ticket_id !== undefined ? updates.ticket_id : this.ticket_id,
      plan_hash: updates.plan_hash !== undefined ? updates.plan_hash : this.plan_hash,
    });
  }
}

export function generateEd25519KeyPair(): {
  privateKey: KeyObject;
  publicKey: KeyObject;
} {
  return crypto.generateKeyPairSync("ed25519");
}

export class PinnedKeyRegistry {
  public readonly approver_keys = new Map<string, KeyObject>();
  public readonly agent_keys = new Map<string, KeyObject>();
  public readonly revoked_keys = new Set<string>();
  public readonly key_expirations = new Map<string, Date>();

  public registerApproverKey(
    keyId: string,
    publicKey: KeyObject,
    options: { expiresAtUtc?: Date | null } = {},
  ): void {
    this.approver_keys.set(keyId, publicKey);
    this.revoked_keys.delete(keyId);
    if (options.expiresAtUtc) {
      this.key_expirations.set(keyId, new Date(options.expiresAtUtc.getTime()));
    }
  }

  public registerAgentKey(
    keyId: string,
    publicKey: KeyObject,
    options: { expiresAtUtc?: Date | null } = {},
  ): void {
    this.agent_keys.set(keyId, publicKey);
    this.revoked_keys.delete(keyId);
    if (options.expiresAtUtc) {
      this.key_expirations.set(keyId, new Date(options.expiresAtUtc.getTime()));
    }
  }

  public revokeKey(keyId: string): void {
    this.revoked_keys.add(keyId);
  }

  public isRevoked(keyId: string): boolean {
    return this.revoked_keys.has(keyId);
  }

  public resolveKey(
    keyId: string,
    options: {
      expectedType: "human.approval.v1" | "agent.action.v1";
      nowUtc: Date;
    },
  ): KeyObject {
    const keyPool =
      options.expectedType === "human.approval.v1"
        ? this.approver_keys
        : this.agent_keys;
    const pinnedKey = keyPool.get(keyId);
    if (!pinnedKey) {
      throw new ReceiptVerificationError(
        `Key '${keyId}' is not pinned in ${options.expectedType} registry (forged or Confused Deputy rejected).`,
        { errorCode: "UNPINNED_OR_CONFUSED_KEY" },
      );
    }
    if (this.revoked_keys.has(keyId)) {
      throw new ReceiptVerificationError(
        `Key '${keyId}' has been revoked in PinnedKeyRegistry.`,
        { errorCode: "KEY_REVOKED" },
      );
    }
    const exp = this.key_expirations.get(keyId);
    if (exp && exp.getTime() <= options.nowUtc.getTime()) {
      throw new ReceiptVerificationError(
        `Key '${keyId}' expired at ${exp.toISOString()}.`,
        { errorCode: "KEY_EXPIRED" },
      );
    }
    return pinnedKey;
  }
}

export function signReceipt(options: {
  privateKey: KeyObject;
  receiptType: "human.approval.v1" | "agent.action.v1";
  receiptId: string;
  keyId: string;
  policyVersion: string;
  actionDigest: string;
  idempotencyKey: string;
  issuedAtUtc: Date;
  ttlSeconds?: number;
  parentApprovalRef?: string | null;
  previousReceiptHash?: string;
  tenantId?: string | null;
  ticketId?: string | null;
  planHash?: string | null;
}): SignedReceipt {
  const ttl = options.ttlSeconds ?? 300.0;
  const unsigned = new SignedReceipt({
    receipt_type: options.receiptType,
    receipt_id: options.receiptId,
    key_id: options.keyId,
    policy_version: options.policyVersion,
    action_digest: options.actionDigest,
    idempotency_key: options.idempotencyKey,
    issued_at_utc: options.issuedAtUtc,
    expires_at_utc: new Date(options.issuedAtUtc.getTime() + ttl * 1000),
    parent_approval_ref: options.parentApprovalRef ?? null,
    previous_receipt_hash: options.previousReceiptHash ?? "",
    signature_b64: "pending",
    tenant_id: options.tenantId ?? null,
    ticket_id: options.ticketId ?? null,
    plan_hash: options.planHash ?? null,
  });
  const sig = crypto.sign(null, unsigned.canonicalSignableBytes(), options.privateKey);
  return unsigned.withUpdates({ signature_b64: sig.toString("base64") });
}

export class DualAuthorityReceiptVerifier {
  public readonly registry: PinnedKeyRegistry;
  public readonly expected_policy_version: string;
  public readonly require_tenant_binding: boolean;
  public readonly require_hash_chain: boolean;
  private readonly clock: ClockPort;
  private readonly maxConsumedKeys: number;
  private readonly consumedIdempotencyKeys = new Map<string, number>();
  private backingStore: SqliteTombstoneRecordStore | null;
  private readonly ownsStore: boolean;

  public constructor(options: {
    registry: PinnedKeyRegistry;
    expectedPolicyVersion?: string;
    clock?: ClockPort | null;
    maxConsumedKeys?: number;
    requireTenantBinding?: boolean;
    requireHashChain?: boolean;
    sqlitePath?: string | null;
    backingStore?: SqliteTombstoneRecordStore | null;
  }) {
    this.registry = options.registry;
    this.expected_policy_version = options.expectedPolicyVersion ?? "1.0";
    this.clock = options.clock ?? new SystemClock();
    this.maxConsumedKeys = Math.max(100, options.maxConsumedKeys ?? 50_000);
    this.require_tenant_binding = options.requireTenantBinding ?? true;
    this.require_hash_chain = options.requireHashChain ?? false;
    if (options.backingStore) {
      this.backingStore = options.backingStore;
      this.ownsStore = false;
    } else if (options.sqlitePath) {
      this.backingStore = new SqliteTombstoneRecordStore(options.sqlitePath);
      this.ownsStore = true;
    } else {
      this.backingStore = null;
      this.ownsStore = false;
    }
  }

  public close(): void {
    if (this.backingStore !== null && this.ownsStore) {
      this.backingStore.close();
      this.backingStore = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private pruneConsumedKeys(nowMs: number): void {
    if (this.consumedIdempotencyKeys.size < this.maxConsumedKeys) return;
    for (const [k, expMs] of this.consumedIdempotencyKeys.entries()) {
      if (expMs <= nowMs) {
        this.consumedIdempotencyKeys.delete(k);
      }
    }
    while (this.consumedIdempotencyKeys.size >= this.maxConsumedKeys) {
      const oldest = this.consumedIdempotencyKeys.keys().next().value;
      if (oldest === undefined) break;
      this.consumedIdempotencyKeys.delete(oldest);
    }
  }

  private verifySingle(
    receipt: SignedReceipt,
    options: {
      expectedType: "human.approval.v1" | "agent.action.v1";
      expectedActionDigest: string;
      expectedTenantId?: string | null;
      expectedTicketId?: string | null;
      expectedPlanHash?: string | null;
      expectedIdempotencyKey?: string | null;
    },
  ): void {
    if (receipt.receipt_type !== options.expectedType) {
      throw new ReceiptVerificationError(
        `Expected receipt_type='${options.expectedType}', got '${receipt.receipt_type}'`,
        { errorCode: "RECEIPT_TYPE_MISMATCH" },
      );
    }
    if (!timingSafeEqualStr(receipt.policy_version, this.expected_policy_version)) {
      throw new ReceiptVerificationError(
        `Stale policy_version '${receipt.policy_version}' != '${this.expected_policy_version}'`,
        { errorCode: "STALE_POLICY_VERSION" },
      );
    }
    const now = this.clock.nowUtc();
    if (receipt.expires_at_utc.getTime() <= now.getTime()) {
      throw new ReceiptVerificationError(
        `Receipt '${receipt.receipt_id}' expired at ${receipt.expires_at_utc.toISOString()}`,
        { errorCode: "RECEIPT_EXPIRED" },
      );
    }
    if (!timingSafeEqualStr(receipt.action_digest, options.expectedActionDigest)) {
      throw new ReceiptVerificationError(
        "Action digest substitution detected: receipt digest does not match execution payload.",
        { errorCode: "ACTION_DIGEST_MISMATCH" },
      );
    }
    if (
      options.expectedPlanHash != null &&
      (receipt.plan_hash === null || !timingSafeEqualStr(receipt.plan_hash, options.expectedPlanHash))
    ) {
      throw new ReceiptVerificationError(
        `Plan hash mismatch (TOCTOU): expected '${options.expectedPlanHash}', got '${String(receipt.plan_hash)}'.`,
        { errorCode: "PLAN_HASH_MISMATCH" },
      );
    }
    if (this.require_tenant_binding) {
      if (
        options.expectedTenantId == null ||
        options.expectedTenantId.trim().length === 0 ||
        receipt.tenant_id === null ||
        receipt.tenant_id.trim().length === 0 ||
        !timingSafeEqualStr(receipt.tenant_id, options.expectedTenantId)
      ) {
        throw new ReceiptVerificationError(
          `Receipt tenant_id binding required and must match: expected '${String(options.expectedTenantId)}', got '${String(receipt.tenant_id)}'.`,
          { errorCode: "RECEIPT_TENANT_MISMATCH" },
        );
      }
    } else if (
      options.expectedTenantId != null &&
      (receipt.tenant_id === null || !timingSafeEqualStr(receipt.tenant_id, options.expectedTenantId))
    ) {
      throw new ReceiptVerificationError(
        `Receipt tenant_id mismatch: expected '${options.expectedTenantId}', got '${String(receipt.tenant_id)}'.`,
        { errorCode: "RECEIPT_TENANT_MISMATCH" },
      );
    }
    if (
      options.expectedTicketId != null &&
      (receipt.ticket_id === null || !timingSafeEqualStr(receipt.ticket_id, options.expectedTicketId))
    ) {
      throw new ReceiptVerificationError(
        `Receipt ticket_id mismatch: expected '${options.expectedTicketId}', got '${String(receipt.ticket_id)}'.`,
        { errorCode: "RECEIPT_TICKET_MISMATCH" },
      );
    }
    if (
      options.expectedIdempotencyKey != null &&
      !timingSafeEqualStr(receipt.idempotency_key, options.expectedIdempotencyKey)
    ) {
      throw new ReceiptVerificationError(
        `Receipt idempotency_key mismatch: expected '${options.expectedIdempotencyKey}', got '${receipt.idempotency_key}'.`,
        { errorCode: "IDEMPOTENCY_KEY_MISMATCH" },
      );
    }
    const pinnedKey = this.registry.resolveKey(receipt.key_id, {
      expectedType: options.expectedType,
      nowUtc: now,
    });

    let sigBytes: Buffer;
    if (receipt.core_wire_receipt !== null) {
      if (!/^[A-Za-z0-9_-]+$/.test(receipt.signature_b64)) {
        throw new ReceiptVerificationError(
          `Ed25519 signature verification failed for receipt '${receipt.receipt_id}'`,
          { errorCode: "INVALID_SIGNATURE" },
        );
      }
      sigBytes = b64urlDecode(receipt.signature_b64);
    } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(receipt.signature_b64)) {
      sigBytes = Buffer.from(receipt.signature_b64, "base64");
    } else if (/^[A-Za-z0-9_-]+$/.test(receipt.signature_b64)) {
      sigBytes = b64urlDecode(receipt.signature_b64);
    } else {
      throw new ReceiptVerificationError(
        `Ed25519 signature verification failed for receipt '${receipt.receipt_id}'`,
        { errorCode: "INVALID_SIGNATURE" },
      );
    }
    const verified =
      sigBytes.length === 64 &&
      crypto.verify(null, receipt.canonicalSignableBytes(), pinnedKey, sigBytes);
    if (!verified) {
      throw new ReceiptVerificationError(
        `Ed25519 signature verification failed for receipt '${receipt.receipt_id}'`,
        { errorCode: "INVALID_SIGNATURE" },
      );
    }
  }

  public verifyAndConsumePair(options: {
    approvalReceipt: SignedReceipt | SignedExecutionReceipt;
    actionReceipt: SignedReceipt | SignedExecutionReceipt;
    toolName: string;
    arguments: Record<string, unknown>;
    expectedTenantId?: string | null;
    expectedTicketId?: string | null;
    expectedPlanHash?: string | null;
    expectedIdempotencyKey?: string | null;
  }): void {
    const approvalReceipt =
      options.approvalReceipt instanceof SignedReceipt
        ? options.approvalReceipt
        : SignedReceipt.fromCoreReceipt(options.approvalReceipt);
    const actionReceipt =
      options.actionReceipt instanceof SignedReceipt
        ? options.actionReceipt
        : SignedReceipt.fromCoreReceipt(options.actionReceipt);
    const expectedDigest = sha256Hex({
      tool_name: options.toolName,
      arguments: options.arguments,
    });
    this.verifySingle(approvalReceipt, {
      expectedType: "human.approval.v1",
      expectedActionDigest: expectedDigest,
      expectedTenantId: options.expectedTenantId,
      expectedTicketId: options.expectedTicketId,
      expectedPlanHash: options.expectedPlanHash,
      expectedIdempotencyKey: options.expectedIdempotencyKey,
    });
    this.verifySingle(actionReceipt, {
      expectedType: "agent.action.v1",
      expectedActionDigest: expectedDigest,
      expectedTenantId: options.expectedTenantId,
      expectedTicketId: options.expectedTicketId,
      expectedPlanHash: options.expectedPlanHash,
      expectedIdempotencyKey: options.expectedIdempotencyKey,
    });
    if (approvalReceipt.plan_hash !== actionReceipt.plan_hash) {
      throw new ReceiptVerificationError(
        "Plan hash mismatch between approval and action receipts.",
        { errorCode: "PLAN_HASH_MISMATCH" },
      );
    }
    if (approvalReceipt.tenant_id !== actionReceipt.tenant_id) {
      throw new ReceiptVerificationError(
        "Tenant ID mismatch between approval and action receipts.",
        { errorCode: "RECEIPT_TENANT_MISMATCH" },
      );
    }
    if (approvalReceipt.ticket_id !== actionReceipt.ticket_id) {
      throw new ReceiptVerificationError(
        "Ticket ID mismatch between approval and action receipts.",
        { errorCode: "RECEIPT_TICKET_MISMATCH" },
      );
    }
    if (actionReceipt.parent_approval_ref !== approvalReceipt.receipt_id) {
      throw new ReceiptVerificationError(
        "agent.action.v1 parent_approval_ref does not match human.approval.v1 receipt_id",
        { errorCode: "BROKEN_APPROVAL_CHAIN" },
      );
    }
    if (this.require_hash_chain || actionReceipt.previous_receipt_hash.length > 0) {
      const expectedPrev = approvalReceipt.receiptHash();
      if (!timingSafeEqualStr(actionReceipt.previous_receipt_hash, expectedPrev)) {
        throw new ReceiptVerificationError(
          "agent.action.v1 previous_receipt_hash does not match human.approval.v1 receiptHash()",
          { errorCode: "BROKEN_RECEIPT_HASH_CHAIN" },
        );
      }
    }
    if (!timingSafeEqualStr(actionReceipt.idempotency_key, approvalReceipt.idempotency_key)) {
      throw new ReceiptVerificationError(
        "Idempotency key mismatch between approval and action receipts",
        { errorCode: "IDEMPOTENCY_KEY_MISMATCH" },
      );
    }
    const replayScopeKey = `${actionReceipt.tenant_id ?? ""}\0${actionReceipt.idempotency_key}`;
    if (this.backingStore !== null) {
      const firstConsumption = this.backingStore.markDedupOnce({
        namespace: "meowflow_dual_authority_receipts",
        markerId: replayScopeKey,
      });
      if (!firstConsumption) {
        throw new ReceiptVerificationError(
          `Receipt idempotency_key '${actionReceipt.idempotency_key}' already consumed (durable replay blocked).`,
          { errorCode: "RECEIPT_REPLAY" },
        );
      }
    }
    if (this.consumedIdempotencyKeys.has(replayScopeKey)) {
      throw new ReceiptVerificationError(
        `Receipt idempotency_key '${actionReceipt.idempotency_key}' already consumed (replay blocked).`,
        { errorCode: "RECEIPT_REPLAY" },
      );
    }
    const nowMs = this.clock.nowUtc().getTime();
    this.pruneConsumedKeys(nowMs);
    const maxExpMs = Math.max(
      approvalReceipt.expires_at_utc.getTime(),
      actionReceipt.expires_at_utc.getTime(),
    );
    this.consumedIdempotencyKeys.set(replayScopeKey, maxExpMs);
  }
}

export class ApprovalPlugin extends PolicyGate {
  public override readonly capability_id = "approval_receipts";
  public override readonly runs_after = ["security_guardrails", "policy_authz"] as const;
  public override readonly runs_before = ["verifier_gate"] as const;

  public readonly receipt_verifier: DualAuthorityReceiptVerifier;
  public readonly protected_tools: ReadonlySet<string>;
  public readonly min_permission_tier: PermissionTier;
  public readonly require_for_egress: boolean;

  public constructor(options: {
    receiptVerifier: DualAuthorityReceiptVerifier;
    protectedTools?: Iterable<string>;
    minPermissionTier?: PermissionTier;
    requireForEgress?: boolean;
  }) {
    super();
    this.receipt_verifier = options.receiptVerifier;
    this.protected_tools = new Set(options.protectedTools ?? []);
    this.min_permission_tier = options.minPermissionTier ?? PermissionTier.L2_HIGH_RISK_WRITE;
    this.require_for_egress = options.requireForEgress ?? false;
  }

  private requiresReceipt(toolReq: ToolExecutionRequest): boolean {
    if (this.protected_tools.has(toolReq.call.name)) return true;
    if (this.require_for_egress && toolReq.spec.is_egress) return true;
    return TIER_ORDER[toolReq.spec.permission_tier] >= TIER_ORDER[this.min_permission_tier];
  }

  public override async evaluateToolGate(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<GateDecision> {
    if (!this.requiresReceipt(toolReq)) {
      return createGateDecision({
        action: GateAction.ALLOW,
        rule_id: "APPROVAL_PLUGIN_NOT_REQUIRED",
        reason: `Tool '${toolReq.call.name}' below dual-authority receipt threshold.`,
      });
    }
    const approvalReceipt = toolReq.metadata["approval_receipt"];
    const actionReceipt = toolReq.metadata["action_receipt"];
    const expectedPlanHash =
      typeof toolReq.metadata["expected_plan_hash"] === "string"
        ? toolReq.metadata["expected_plan_hash"]
        : typeof ctx.metadata["expected_plan_hash"] === "string"
          ? ctx.metadata["expected_plan_hash"]
          : null;

    const expectedTicketId =
      typeof toolReq.metadata["ticket_id"] === "string" && toolReq.metadata["ticket_id"].trim().length > 0
        ? toolReq.metadata["ticket_id"].trim()
        : typeof ctx.metadata["ticket_id"] === "string" && ctx.metadata["ticket_id"].trim().length > 0
          ? ctx.metadata["ticket_id"].trim()
          : null;
    const expectedIdempotencyKey =
      typeof toolReq.metadata["idempotency_key"] === "string" &&
      toolReq.metadata["idempotency_key"].trim().length > 0
        ? toolReq.metadata["idempotency_key"].trim()
        : null;

    const validApproval =
      approvalReceipt instanceof SignedReceipt || SignedReceipt.isCoreWireReceipt(approvalReceipt);
    const validAction =
      actionReceipt instanceof SignedReceipt || SignedReceipt.isCoreWireReceipt(actionReceipt);

    if (validApproval && validAction) {
      this.receipt_verifier.verifyAndConsumePair({
        approvalReceipt,
        actionReceipt,
        toolName: toolReq.call.name,
        arguments: toolReq.call.arguments,
        expectedTenantId: ctx.principal.tenant_id,
        expectedTicketId,
        expectedPlanHash,
        expectedIdempotencyKey,
      });
      ctx.emitEvent("dual_authority_receipt_verified", {
        tool_name: toolReq.call.name,
        approval_id: approvalReceipt.receipt_id,
        plugin: this.capability_id,
      });
      return createGateDecision({
        action: GateAction.ALLOW,
        rule_id: "DUAL_AUTHORITY_RECEIPT_VERIFIED",
        reason: "Dual-authority JCS+Ed25519 receipt pair verified and consumed.",
      });
    }

    return createGateDecision({
      action: GateAction.REQUIRE_APPROVAL,
      rule_id: "DUAL_AUTHORITY_APPROVAL_REQUIRED",
      reason: `Tool '${toolReq.call.name}' requires verified dual-authority approval receipt pair.`,
    });
  }
}
