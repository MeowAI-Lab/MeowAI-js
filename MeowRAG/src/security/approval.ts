/**
 * HITL L2 Approval, Stateless HMAC Challenge, JCS (RFC 8785) + Ed25519 Dual-Authority Receipts.
 *
 * 5-Check Atomic `resumeApproval`:
 * 1. Kill Switch check
 * 2. Capability Shedding check
 * 3. Dual-Authority Ed25519 + Pinned Key + expiry + payload binding verification
 * 4. Optimistic Lock (`expected_version`) conflict check
 * 5. Atomic `UNIQUE(tenant_id, idempotency_key)` deduplication
 */

import crypto, { type KeyObject } from "node:crypto";

import {
  canonicalizeJcs as coreCanonicalizeJcs,
  issueHmacUiChallenge,
  verifyHmacUiChallenge,
} from "@meowai/core";

import type { RequestContext } from "../domain/context.js";
import { MeowRAGError, OptimisticLockConflictError } from "../domain/errors.js";
import type { RuntimeControlPlane } from "./kill-switch.js";

export class ReceiptVerificationError extends MeowRAGError {
  public override readonly code = "RECEIPT_VERIFICATION_FAILED";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "Cryptographic approval receipt verification failed (Fail-Closed).",
    });
  }
}

export function canonicalizeJcsBytes(payload: unknown): Buffer {
  return Buffer.from(coreCanonicalizeJcs(payload), "utf8");
}

export function createHmacChallenge(params: {
  secretKey: Buffer | string;
  ticketId: string;
  tenantId: string;
  payloadSha256: string;
  expiresAt: Date;
}): string {
  const secretStr =
    typeof params.secretKey === "string" ? params.secretKey : params.secretKey.toString("utf8");
  return issueHmacUiChallenge(
    {
      ticket_id: params.ticketId,
      tenant_id: params.tenantId,
      payload_sha256: params.payloadSha256,
      expires_at: params.expiresAt.toISOString(),
    },
    secretStr,
  );
}

export function verifyHmacChallenge(
  token: string,
  params: {
    secretKey: Buffer | string;
    expectedTicketId: string;
    expectedTenantId: string;
    expectedPayloadSha256: string;
    now?: Date | null;
  },
): void {
  const secretStr =
    typeof params.secretKey === "string" ? params.secretKey : params.secretKey.toString("utf8");
  const [ok, code] = verifyHmacUiChallenge(token, secretStr, {
    expectedTicketId: params.expectedTicketId,
    expectedTenantId: params.expectedTenantId,
    expectedActionDigest: params.expectedPayloadSha256,
    now: params.now ?? null,
  });
  if (!ok) {
    throw new ReceiptVerificationError(`HMAC challenge verification failed (${code}).`);
  }
}

export type ApprovalKeyRole = "human_approver" | "agent_executor";
export type ReceiptSchemaVersion = "human.approval.v1" | "agent.action.v1";

export interface PinnedKeyRecord {
  readonly key_id: string;
  readonly role: ApprovalKeyRole;
  readonly public_key: KeyObject;
  readonly expires_at: Date | null;
  readonly revoked: boolean;
}

function publicKeySpkiFingerprint(key: KeyObject): string {
  return key.export({ type: "spki", format: "der" }).toString("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class RAGPinnedKeyRegistry {
  private readonly keys = new Map<string, PinnedKeyRecord>();
  private readonly spkiRoleMap = new Map<string, { role: ApprovalKeyRole; keyId: string }>();

  public registerKey(params: {
    keyId: string;
    role: ApprovalKeyRole;
    publicKey: KeyObject;
    expiresAt?: Date | null;
    revoked?: boolean;
  }): void {
    const spkiHex = publicKeySpkiFingerprint(params.publicKey);
    const existingRoleEntry = this.spkiRoleMap.get(spkiHex);
    if (existingRoleEntry && existingRoleEntry.role !== params.role) {
      throw new ReceiptVerificationError(
        `SoD violation: public key for '${params.keyId}' (${params.role}) is already registered under opposite role '${existingRoleEntry.role}' ('${existingRoleEntry.keyId}').`,
      );
    }
    this.spkiRoleMap.set(spkiHex, { role: params.role, keyId: params.keyId });
    this.keys.set(params.keyId, {
      key_id: params.keyId,
      role: params.role,
      public_key: params.publicKey,
      expires_at: params.expiresAt ?? null,
      revoked: params.revoked ?? false,
    });
  }

  public revokeKey(keyId: string): void {
    const rec = this.keys.get(keyId);
    if (rec) {
      this.keys.set(keyId, { ...rec, revoked: true });
    }
  }

  public requireValidKey(
    keyId: string,
    options: { expectedRole: ApprovalKeyRole; now?: Date | null },
  ): KeyObject {
    const rec = this.keys.get(keyId);
    if (!rec) {
      throw new ReceiptVerificationError(
        `Unknown key_id '${keyId}' not in PinnedKeyRegistry (Fail-Closed).`,
      );
    }
    if (rec.revoked) {
      throw new ReceiptVerificationError(`Pinned key '${keyId}' has been revoked.`);
    }
    if (rec.role !== options.expectedRole) {
      throw new ReceiptVerificationError(
        `Key '${keyId}' role mismatch: expected '${options.expectedRole}', got '${rec.role}'.`,
      );
    }
    if (rec.public_key.asymmetricKeyType !== "ed25519") {
      throw new ReceiptVerificationError(
        `Pinned key '${keyId}' must be Ed25519, got '${String(rec.public_key.asymmetricKeyType)}'.`,
      );
    }
    if (
      rec.expires_at !== null &&
      (Number.isNaN(rec.expires_at.getTime()) ||
        (options.now ?? new Date()).getTime() > rec.expires_at.getTime())
    ) {
      throw new ReceiptVerificationError(`Pinned key '${keyId}' has expired.`);
    }
    return rec.public_key;
  }
}

export interface SignedReceipt {
  readonly schema_version: ReceiptSchemaVersion;
  readonly key_id: string;
  readonly ticket_id: string;
  readonly tenant_id: string;
  readonly idempotency_key: string;
  readonly expected_version: number;
  readonly payload_sha256: string;
  readonly action_type?: string;
  readonly target_resource_id?: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly signature_b64: string;
}

function receiptSignablePayload(receipt: SignedReceipt): Record<string, unknown> {
  const out: Record<string, unknown> = {
    schema_version: receipt.schema_version,
    key_id: receipt.key_id,
    ticket_id: receipt.ticket_id,
    tenant_id: receipt.tenant_id,
    idempotency_key: receipt.idempotency_key,
    expected_version: receipt.expected_version,
    payload_sha256: receipt.payload_sha256,
    issued_at: receipt.issued_at,
    expires_at: receipt.expires_at,
  };
  if (receipt.action_type !== undefined) {
    out["action_type"] = receipt.action_type;
  }
  if (receipt.target_resource_id !== undefined) {
    out["target_resource_id"] = receipt.target_resource_id;
  }
  return out;
}

export function computeApprovalPayloadSha256(params: {
  action_type: string;
  target_resource_id: string;
  payload: Record<string, unknown>;
  requester_user_id?: string | null;
}): string {
  const envelope: Record<string, unknown> = {
    action_type: params.action_type,
    target_resource_id: params.target_resource_id,
    payload: params.payload,
  };
  if (params.requester_user_id) {
    envelope["requester_user_id"] = params.requester_user_id;
  }
  return crypto.createHash("sha256").update(canonicalizeJcsBytes(envelope)).digest("hex");
}

export function signReceipt(params: {
  privateKey: KeyObject;
  schemaVersion: ReceiptSchemaVersion;
  keyId: string;
  ticketId: string;
  tenantId: string;
  idempotencyKey: string;
  expectedVersion: number;
  payloadSha256: string;
  actionType?: string;
  targetResourceId?: string;
  ttlSeconds?: number;
  now?: Date | null;
}): SignedReceipt {
  const issued = params.now ?? new Date();
  const expires = new Date(issued.getTime() + (params.ttlSeconds ?? 900) * 1000);
  const unsigned: Record<string, unknown> = {
    schema_version: params.schemaVersion,
    key_id: params.keyId,
    ticket_id: params.ticketId,
    tenant_id: params.tenantId,
    idempotency_key: params.idempotencyKey,
    expected_version: params.expectedVersion,
    payload_sha256: params.payloadSha256,
    issued_at: issued.toISOString(),
    expires_at: expires.toISOString(),
  };
  if (params.actionType !== undefined) {
    unsigned["action_type"] = params.actionType;
  }
  if (params.targetResourceId !== undefined) {
    unsigned["target_resource_id"] = params.targetResourceId;
  }
  const sigBytes = crypto.sign(null, canonicalizeJcsBytes(unsigned), params.privateKey);
  return {
    schema_version: params.schemaVersion,
    key_id: params.keyId,
    ticket_id: params.ticketId,
    tenant_id: params.tenantId,
    idempotency_key: params.idempotencyKey,
    expected_version: params.expectedVersion,
    payload_sha256: params.payloadSha256,
    ...(params.actionType !== undefined ? { action_type: params.actionType } : {}),
    ...(params.targetResourceId !== undefined
      ? { target_resource_id: params.targetResourceId }
      : {}),
    issued_at: issued.toISOString(),
    expires_at: expires.toISOString(),
    signature_b64: sigBytes.toString("base64"),
  };
}

export interface ApprovalTicket {
  ticket_id: string;
  tenant_id: string;
  idempotency_key: string;
  target_resource_id: string;
  expected_version: number;
  action_type: string;
  requester_user_id?: string | null;
  payload: Record<string, unknown>;
  payload_sha256: string;
  status: "PENDING" | "EXECUTED" | "REJECTED" | "EXPIRED";
  expires_at: Date;
  execution_result: Record<string, unknown> | null;
}

export function createApprovalTicket(params: {
  ticket_id?: string;
  tenant_id: string;
  idempotency_key: string;
  target_resource_id: string;
  expected_version: number;
  action_type: string;
  requester_user_id?: string | null;
  payload: Record<string, unknown>;
  expires_at: Date;
}): ApprovalTicket {
  return {
    ticket_id: params.ticket_id ?? `apr_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: params.tenant_id,
    idempotency_key: params.idempotency_key,
    target_resource_id: params.target_resource_id,
    expected_version: params.expected_version,
    action_type: params.action_type,
    requester_user_id: params.requester_user_id ?? null,
    payload: params.payload,
    payload_sha256: computeApprovalPayloadSha256({
      action_type: params.action_type,
      target_resource_id: params.target_resource_id,
      payload: params.payload,
      requester_user_id: params.requester_user_id ?? null,
    }),
    status: "PENDING",
    expires_at: params.expires_at,
    execution_result: null,
  };
}

export function verifyReceipt(
  receipt: SignedReceipt,
  params: {
    registry: RAGPinnedKeyRegistry;
    expectedSchema: ReceiptSchemaVersion;
    expectedRole: ApprovalKeyRole;
    ticket: ApprovalTicket;
    now?: Date | null;
  },
): void {
  if (receipt.schema_version !== params.expectedSchema) {
    throw new ReceiptVerificationError(
      `Schema mismatch: expected '${params.expectedSchema}', got '${receipt.schema_version}'.`,
    );
  }
  if (
    receipt.ticket_id !== params.ticket.ticket_id ||
    receipt.tenant_id !== params.ticket.tenant_id ||
    receipt.idempotency_key !== params.ticket.idempotency_key ||
    receipt.expected_version !== params.ticket.expected_version ||
    !timingSafeHexEqual(receipt.payload_sha256, params.ticket.payload_sha256)
  ) {
    throw new ReceiptVerificationError("Receipt payload binding does not match approval ticket.");
  }
  if (
    receipt.action_type !== undefined &&
    receipt.action_type !== params.ticket.action_type
  ) {
    throw new ReceiptVerificationError("Receipt action_type does not match approval ticket.");
  }
  if (
    receipt.target_resource_id !== undefined &&
    receipt.target_resource_id !== params.ticket.target_resource_id
  ) {
    throw new ReceiptVerificationError(
      "Receipt target_resource_id does not match approval ticket.",
    );
  }

  const refNow = params.now ?? new Date();
  const issuedMs = new Date(receipt.issued_at).getTime();
  const expMs = new Date(receipt.expires_at).getTime();
  if (
    Number.isNaN(issuedMs) ||
    Number.isNaN(expMs) ||
    issuedMs > expMs ||
    issuedMs > refNow.getTime() + 60_000
  ) {
    throw new ReceiptVerificationError(
      `Receipt '${params.expectedSchema}' has invalid issued_at/expires_at timestamps.`,
    );
  }
  if (refNow.getTime() > expMs) {
    throw new ReceiptVerificationError(
      `Receipt '${params.expectedSchema}' has invalid or expired expires_at.`,
    );
  }

  const pub = params.registry.requireValidKey(receipt.key_id, {
    expectedRole: params.expectedRole,
    now: refNow,
  });
  let ok = false;
  try {
    const sigBytes = Buffer.from(receipt.signature_b64, "base64");
    ok = crypto.verify(
      null,
      canonicalizeJcsBytes(receiptSignablePayload(receipt)),
      pub,
      sigBytes,
    );
  } catch (err) {
    throw new ReceiptVerificationError(
      `Ed25519 signature verification failed on '${params.expectedSchema}': ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!ok) {
    throw new ReceiptVerificationError(`Invalid Ed25519 signature on '${params.expectedSchema}'.`);
  }
}

export type VersionGetter = (tenantId: string, resourceId: string) => Promise<number>;
export type WriteExecutor = (ticket: ApprovalTicket) => Promise<Record<string, unknown>>;

export class ApprovalManager {
  private readonly registry: RAGPinnedKeyRegistry;
  private readonly control: RuntimeControlPlane;
  private readonly tickets = new Map<string, ApprovalTicket>();
  private readonly byIdempotency = new Map<string, ApprovalTicket>();
  private readonly maxTickets: number;
  private lockChain: Promise<void> = Promise.resolve();

  public constructor(options: {
    registry: RAGPinnedKeyRegistry;
    controlPlane: RuntimeControlPlane;
    maxTickets?: number;
  }) {
    this.registry = options.registry;
    this.control = options.controlPlane;
    this.maxTickets = Math.max(16, Math.trunc(options.maxTickets ?? 5000));
  }

  private evictIfNeeded(nowMs: number): void {
    if (this.tickets.size < this.maxTickets && this.byIdempotency.size < this.maxTickets) {
      return;
    }
    for (const [k, t] of this.tickets.entries()) {
      if (t.status !== "EXECUTED" && t.expires_at.getTime() <= nowMs) {
        this.tickets.delete(k);
      }
    }
    for (const [k, t] of this.byIdempotency.entries()) {
      if (t.status !== "EXECUTED" && t.expires_at.getTime() <= nowMs) {
        this.byIdempotency.delete(k);
      }
    }
    while (this.tickets.size >= this.maxTickets) {
      const oldest = this.tickets.keys().next();
      if (oldest.done) break;
      this.tickets.delete(oldest.value);
    }
    while (this.byIdempotency.size >= this.maxTickets) {
      const oldest = this.byIdempotency.keys().next();
      if (oldest.done) break;
      this.byIdempotency.delete(oldest.value);
    }
  }

  private async withLock<T>(fn: () => T | Promise<T>): Promise<T> {
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const prev = this.lockChain;
    this.lockChain = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  public async createTicket(
    ctx: RequestContext,
    params: {
      idempotencyKey: string;
      targetResourceId: string;
      expectedVersion: number;
      actionType: string;
      payload: Record<string, unknown>;
      ttlSeconds?: number;
    },
  ): Promise<ApprovalTicket> {
    return this.withLock(() => {
      const nowMs = Date.now();
      const payloadSha = computeApprovalPayloadSha256({
        action_type: params.actionType,
        target_resource_id: params.targetResourceId,
        payload: params.payload,
        requester_user_id: ctx.user_id,
      });
      const idemKey = `${ctx.tenant_id}\0${ctx.user_id}\0${params.targetResourceId}\0${payloadSha}\0${params.idempotencyKey}`;
      const existing = this.byIdempotency.get(idemKey);
      if (existing) {
        if (
          (existing.status === "PENDING" || existing.status === "EXPIRED") &&
          existing.expires_at.getTime() <= nowMs
        ) {
          existing.status = "EXPIRED";
          this.tickets.delete(`${existing.tenant_id}\0${existing.ticket_id}`);
          this.byIdempotency.delete(idemKey);
        } else {
          return existing;
        }
      }
      this.evictIfNeeded(nowMs);
      const ticket = createApprovalTicket({
        tenant_id: ctx.tenant_id,
        idempotency_key: params.idempotencyKey,
        target_resource_id: params.targetResourceId,
        expected_version: params.expectedVersion,
        action_type: params.actionType,
        requester_user_id: ctx.user_id,
        payload: params.payload,
        expires_at: new Date(nowMs + (params.ttlSeconds ?? 900) * 1000),
      });
      this.tickets.set(`${ctx.tenant_id}\0${ticket.ticket_id}`, ticket);
      this.byIdempotency.set(idemKey, ticket);
      return ticket;
    });
  }

  public async rejectTicket(ctx: RequestContext, ticketId: string): Promise<ApprovalTicket> {
    return this.withLock(() => {
      const ticket = this.tickets.get(`${ctx.tenant_id}\0${ticketId}`);
      if (!ticket) {
        throw new ReceiptVerificationError(
          `Approval ticket '${ticketId}' not found in tenant scope.`,
        );
      }
      if (ticket.status === "EXECUTED") {
        throw new ReceiptVerificationError(
          `Approval ticket '${ticketId}' has already been executed and cannot be rejected.`,
        );
      }
      ticket.status = "REJECTED";
      return ticket;
    });
  }

  public async resumeApproval(
    ctx: RequestContext,
    params: {
      ticketId: string;
      humanReceipt: SignedReceipt;
      agentReceipt: SignedReceipt;
      getCurrentVersion: VersionGetter;
      executeWrite: WriteExecutor;
      now?: Date | null;
    },
  ): Promise<Record<string, unknown>> {
    this.control.assertWriteAllowed();

    return this.withLock(async () => {
      // Re-check Kill-Switch inside lock to eliminate TOCTOU race while queued!
      this.control.assertWriteAllowed();

      const ticket = this.tickets.get(`${ctx.tenant_id}\0${params.ticketId}`);
      if (!ticket) {
        throw new ReceiptVerificationError(
          `Approval ticket '${params.ticketId}' not found in tenant scope.`,
        );
      }

      this.control.assertToolAvailable(ticket.action_type);

      const refNow = params.now ?? new Date();

      // Always verify both cryptographic receipts BEFORE returning cached EXECUTED results
      // so forged/unauthorized callers cannot retrieve execution results via replay!
      verifyReceipt(params.humanReceipt, {
        registry: this.registry,
        expectedSchema: "human.approval.v1",
        expectedRole: "human_approver",
        ticket,
        now: refNow,
      });
      verifyReceipt(params.agentReceipt, {
        registry: this.registry,
        expectedSchema: "agent.action.v1",
        expectedRole: "agent_executor",
        ticket,
        now: refNow,
      });

      if (ticket.status === "EXECUTED" && ticket.execution_result !== null) {
        return { ...ticket.execution_result, deduplicated: true };
      }
      if (ticket.status !== "PENDING") {
        throw new ReceiptVerificationError(
          `Approval ticket '${params.ticketId}' is in non-executable status '${ticket.status}'.`,
        );
      }

      const ticketExpMs = ticket.expires_at.getTime();
      if (Number.isNaN(ticketExpMs) || refNow.getTime() > ticketExpMs) {
        ticket.status = "EXPIRED";
        throw new ReceiptVerificationError(`Approval ticket '${params.ticketId}' has expired.`);
      }

      const currentVersion = await params.getCurrentVersion(
        ctx.tenant_id,
        ticket.target_resource_id,
      );
      if (currentVersion !== ticket.expected_version) {
        throw new OptimisticLockConflictError(
          `Version conflict on '${ticket.target_resource_id}': ` +
            `expected ${ticket.expected_version}, actual ${currentVersion}.`,
        );
      }

      const result = await params.executeWrite(ticket);
      ticket.status = "EXECUTED";
      ticket.execution_result = { ...result };
      return { ...result, deduplicated: false };
    });
  }
}
