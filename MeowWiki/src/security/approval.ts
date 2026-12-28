/**
 * HITL L2 Approval, Stateless HMAC Challenge, JCS (RFC 8785) + Ed25519 Dual-Authority Receipts.
 */

import crypto, { type KeyObject } from "node:crypto";

import {
  canonicalizeJcs as meowcoreJcsStr,
  issueHmacUiChallenge as meowcoreIssueHmac,
  verifyHmacUiChallenge as meowcoreVerifyHmac,
} from "@meowai/core";
import { z } from "zod";

import type { RequestContext } from "../domain/context.js";
import { MeowWikiError, OptimisticLockConflictError } from "../domain/errors.js";
import type { RuntimeControlPlane } from "./kill-switch.js";

export class ReceiptVerificationError extends MeowWikiError {
  public override readonly code = "RECEIPT_VERIFICATION_FAILED";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "Cryptographic approval receipt verification failed (Fail-Closed).",
    });
  }
}

export function canonicalizeJcs(payload: unknown): Buffer {
  return Buffer.from(meowcoreJcsStr(payload), "utf8");
}

export function createHmacChallenge(options: {
  secretKey: Buffer | string;
  ticketId: string;
  tenantId: string;
  payloadSha256: string;
  expiresAt: Date;
}): string {
  const secretStr =
    typeof options.secretKey === "string" ? options.secretKey : options.secretKey.toString("utf8");
  return meowcoreIssueHmac(
    {
      ticket_id: options.ticketId,
      tenant_id: options.tenantId,
      payload_sha256: options.payloadSha256,
      expires_at: options.expiresAt.toISOString(),
    },
    secretStr,
  );
}

export function verifyHmacChallenge(
  token: string,
  options: {
    secretKey: Buffer | string;
    expectedTicketId: string;
    expectedTenantId: string;
    expectedPayloadSha256: string;
    now?: Date | null;
  },
): void {
  const secretStr =
    typeof options.secretKey === "string" ? options.secretKey : options.secretKey.toString("utf8");
  const [ok, code] = meowcoreVerifyHmac(token, secretStr, {
    expectedTicketId: options.expectedTicketId,
    expectedTenantId: options.expectedTenantId,
    expectedActionDigest: options.expectedPayloadSha256,
    now: options.now ?? null,
  });
  if (!ok) {
    throw new ReceiptVerificationError(`HMAC challenge verification failed (${code}).`);
  }
}

export type PinnedKeyRole = "human_approver" | "agent_executor";
export type ReceiptSchemaVersion = "human.approval.v1" | "agent.action.v1";

export interface PinnedKeyRecord {
  readonly key_id: string;
  readonly role: PinnedKeyRole;
  readonly public_key: KeyObject;
  readonly expires_at: Date | null;
  readonly revoked: boolean;
}

export class PinnedKeyRegistry {
  private readonly keys = new Map<string, PinnedKeyRecord>();
  private readonly fingerprintToRole = new Map<string, PinnedKeyRole>();

  private static computeKeyFingerprint(publicKey: KeyObject): string {
    if (publicKey.type !== "public" || publicKey.asymmetricKeyType !== "ed25519") {
      throw new ReceiptVerificationError(
        "PinnedKeyRegistry only accepts Ed25519 public keys.",
      );
    }
    const der = publicKey.export({ type: "spki", format: "der" });
    return crypto.createHash("sha256").update(der).digest("hex");
  }

  public registerKey(options: {
    keyId: string;
    role: PinnedKeyRole;
    publicKey: KeyObject;
    expiresAt?: Date | null;
    revoked?: boolean;
  }): void {
    const existing = this.keys.get(options.keyId);
    if (existing?.revoked) {
      throw new ReceiptVerificationError(
        `Cannot overwrite revoked key_id ${JSON.stringify(options.keyId)}.`,
      );
    }
    const fp = PinnedKeyRegistry.computeKeyFingerprint(options.publicKey);
    const boundRole = this.fingerprintToRole.get(fp);
    if (boundRole && boundRole !== options.role) {
      throw new ReceiptVerificationError(
        `Separation of Duties (SoD) violation: Ed25519 public key is already bound to role ${JSON.stringify(boundRole)} and cannot be reused for ${JSON.stringify(options.role)}.`,
      );
    }
    this.fingerprintToRole.set(fp, options.role);
    this.keys.set(
      options.keyId,
      Object.freeze({
        key_id: options.keyId,
        role: options.role,
        public_key: options.publicKey,
        expires_at: options.expiresAt ?? null,
        revoked: options.revoked ?? false,
      }),
    );
  }

  public revokeKey(keyId: string): void {
    const rec = this.keys.get(keyId);
    if (rec) {
      this.keys.set(keyId, Object.freeze({ ...rec, revoked: true }));
    }
  }

  public requireValidKey(
    keyId: string,
    options: { expectedRole: PinnedKeyRole; now?: Date | null },
  ): KeyObject {
    const rec = this.keys.get(keyId);
    if (!rec) {
      throw new ReceiptVerificationError(
        `Unknown key_id ${JSON.stringify(keyId)} not in PinnedKeyRegistry (Fail-Closed).`,
      );
    }
    if (rec.revoked) {
      throw new ReceiptVerificationError(`Pinned key ${JSON.stringify(keyId)} has been revoked.`);
    }
    if (rec.role !== options.expectedRole) {
      throw new ReceiptVerificationError(
        `Key ${JSON.stringify(keyId)} role mismatch: expected ${JSON.stringify(options.expectedRole)}, got ${JSON.stringify(rec.role)}.`,
      );
    }
    const refNow = options.now ?? new Date();
    if (rec.expires_at !== null) {
      const keyExpMs = rec.expires_at.getTime();
      if (Number.isNaN(keyExpMs) || refNow.getTime() > keyExpMs) {
        throw new ReceiptVerificationError(`Pinned key ${JSON.stringify(keyId)} has expired.`);
      }
    }
    return rec.public_key;
  }
}

export const SignedReceiptSchema = z
  .object({
    schema_version: z.enum(["human.approval.v1", "agent.action.v1"]),
    key_id: z.string().min(1),
    ticket_id: z.string().min(1),
    tenant_id: z.string().min(1),
    idempotency_key: z.string().min(1),
    expected_version: z.number().int().min(1),
    payload_sha256: z.string().regex(/^[0-9a-f]{64}$/),
    issued_at: z.string(),
    expires_at: z.string(),
    signature_b64: z.string().min(1),
  })
  .strict();

export type SignedReceipt = z.infer<typeof SignedReceiptSchema>;

export function receiptSignablePayload(receipt: SignedReceipt): Record<string, unknown> {
  return {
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
}

export function signReceipt(options: {
  privateKey: KeyObject;
  schemaVersion: ReceiptSchemaVersion;
  keyId: string;
  ticketId: string;
  tenantId: string;
  idempotencyKey: string;
  expectedVersion: number;
  payloadSha256: string;
  ttlSeconds?: number;
  now?: Date | null;
}): SignedReceipt {
  const issued = options.now ?? new Date();
  const expires = new Date(issued.getTime() + (options.ttlSeconds ?? 900) * 1000);
  const unsigned = {
    schema_version: options.schemaVersion,
    key_id: options.keyId,
    ticket_id: options.ticketId,
    tenant_id: options.tenantId,
    idempotency_key: options.idempotencyKey,
    expected_version: options.expectedVersion,
    payload_sha256: options.payloadSha256,
    issued_at: issued.toISOString(),
    expires_at: expires.toISOString(),
  };
  const sigBytes = crypto.sign(null, canonicalizeJcs(unsigned), options.privateKey);
  return SignedReceiptSchema.parse({
    ...unsigned,
    signature_b64: sigBytes.toString("base64"),
  });
}

export interface ApprovalTicket {
  ticket_id: string;
  tenant_id: string;
  idempotency_key: string;
  target_resource_id: string;
  expected_version: number;
  action_type: string;
  payload: Record<string, unknown>;
  payload_sha256: string;
  status: "PENDING" | "EXECUTED" | "REJECTED" | "EXPIRED";
  expires_at: Date;
  execution_result: Record<string, unknown> | null;
}

export function createApprovalTicket(input: {
  ticket_id?: string;
  tenant_id: string;
  idempotency_key: string;
  target_resource_id: string;
  expected_version: number;
  action_type: string;
  payload: Record<string, unknown>;
  payload_sha256?: string;
  status?: "PENDING" | "EXECUTED" | "REJECTED" | "EXPIRED";
  expires_at: Date;
  execution_result?: Record<string, unknown> | null;
}): ApprovalTicket {
  const payloadSha =
    input.payload_sha256 ||
    crypto.createHash("sha256").update(canonicalizeJcs(input.payload)).digest("hex");
  return {
    ticket_id: input.ticket_id ?? `apr_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    idempotency_key: input.idempotency_key,
    target_resource_id: input.target_resource_id,
    expected_version: input.expected_version,
    action_type: input.action_type,
    payload: input.payload,
    payload_sha256: payloadSha,
    status: input.status ?? "PENDING",
    expires_at: input.expires_at,
    execution_result: input.execution_result ?? null,
  };
}

const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_ISSUED_AT_SKEW_MS = 60_000;

function decodeStrictEd25519Sig(rawSig: string): Buffer {
  let buf: Buffer;
  if (STRICT_BASE64_RE.test(rawSig) && rawSig.length % 4 === 0) {
    buf = Buffer.from(rawSig, "base64");
  } else if (STRICT_BASE64URL_RE.test(rawSig)) {
    buf = Buffer.from(rawSig, "base64url");
  } else {
    throw new ReceiptVerificationError("Malformed Ed25519 signature encoding.");
  }
  if (buf.length !== 64) {
    throw new ReceiptVerificationError("Invalid Ed25519 signature length (expected 64 bytes).");
  }
  return buf;
}

export function verifyReceipt(
  receipt: SignedReceipt,
  options: {
    registry: PinnedKeyRegistry;
    expectedSchema: ReceiptSchemaVersion;
    expectedRole: PinnedKeyRole;
    ticket: ApprovalTicket;
    now?: Date | null;
  },
): void {
  if (receipt.schema_version !== options.expectedSchema) {
    throw new ReceiptVerificationError(
      `Schema mismatch: expected ${JSON.stringify(options.expectedSchema)}, got ${JSON.stringify(receipt.schema_version)}.`,
    );
  }
  const { ticket } = options;
  const providedShaBuf = Buffer.from(receipt.payload_sha256, "utf8");
  const expectedShaBuf = Buffer.from(ticket.payload_sha256, "utf8");
  const shaMatches =
    providedShaBuf.length === expectedShaBuf.length &&
    crypto.timingSafeEqual(providedShaBuf, expectedShaBuf);
  if (
    receipt.ticket_id !== ticket.ticket_id ||
    receipt.tenant_id !== ticket.tenant_id ||
    receipt.idempotency_key !== ticket.idempotency_key ||
    receipt.expected_version !== ticket.expected_version ||
    !shaMatches
  ) {
    throw new ReceiptVerificationError("Receipt payload binding does not match approval ticket.");
  }

  const refNow = options.now ?? new Date();
  const issuedAt = new Date(receipt.issued_at);
  const expiresAt = new Date(receipt.expires_at);
  if (Number.isNaN(issuedAt.getTime())) {
    throw new ReceiptVerificationError(
      `Receipt ${JSON.stringify(options.expectedSchema)} has invalid issued_at timestamp.`,
    );
  }
  if (Number.isNaN(expiresAt.getTime()) || refNow.getTime() > expiresAt.getTime()) {
    throw new ReceiptVerificationError(`Receipt ${JSON.stringify(options.expectedSchema)} has expired.`);
  }
  if (issuedAt.getTime() > expiresAt.getTime()) {
    throw new ReceiptVerificationError(
      `Receipt ${JSON.stringify(options.expectedSchema)} issued_at exceeds expires_at.`,
    );
  }
  if (issuedAt.getTime() > refNow.getTime() + MAX_ISSUED_AT_SKEW_MS) {
    throw new ReceiptVerificationError(
      `Receipt ${JSON.stringify(options.expectedSchema)} issued_at is in the future.`,
    );
  }

  const pub = options.registry.requireValidKey(receipt.key_id, {
    expectedRole: options.expectedRole,
    now: refNow,
  });

  try {
    const sigBytes = decodeStrictEd25519Sig(receipt.signature_b64);
    const ok = crypto.verify(
      null,
      canonicalizeJcs(receiptSignablePayload(receipt)),
      pub,
      sigBytes,
    );
    if (!ok) {
      throw new ReceiptVerificationError(
        `Invalid Ed25519 signature on ${JSON.stringify(options.expectedSchema)}.`,
      );
    }
  } catch (err) {
    if (err instanceof ReceiptVerificationError) {
      throw err;
    }
    throw new ReceiptVerificationError(
      `Invalid Ed25519 signature on ${JSON.stringify(options.expectedSchema)}.`,
    );
  }
}

export type VersionGetter = (tenantId: string, resourceId: string) => Promise<number>;
export type WriteExecutor = (ticket: ApprovalTicket) => Promise<Record<string, unknown>>;

export class ApprovalManager {
  private readonly registry: PinnedKeyRegistry;
  private readonly control: RuntimeControlPlane;
  private readonly tickets = new Map<string, ApprovalTicket>();
  private readonly byIdempotency = new Map<string, ApprovalTicket>();
  private readonly maxTickets: number;
  private lockTail: Promise<void> = Promise.resolve();

  public constructor(options: {
    registry: PinnedKeyRegistry;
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

  private async withLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.lockTail;
    let release!: () => void;
    this.lockTail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  public async createTicket(
    ctx: RequestContext,
    options: {
      idempotencyKey: string;
      targetResourceId: string;
      expectedVersion: number;
      actionType: string;
      payload: Record<string, unknown>;
      ttlSeconds?: number;
    },
  ): Promise<ApprovalTicket> {
    return this.withLock(async () => {
      const nowMs = Date.now();
      const payloadSha = crypto
        .createHash("sha256")
        .update(canonicalizeJcs(options.payload))
        .digest("hex");
      const idemKey = `${ctx.tenant_id}\0${ctx.user_id}\0${options.targetResourceId}\0${payloadSha}\0${options.idempotencyKey}`;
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
        idempotency_key: options.idempotencyKey,
        target_resource_id: options.targetResourceId,
        expected_version: options.expectedVersion,
        action_type: options.actionType,
        payload: options.payload,
        payload_sha256: payloadSha,
        expires_at: new Date(nowMs + (options.ttlSeconds ?? 900) * 1000),
      });
      this.tickets.set(`${ctx.tenant_id}\0${ticket.ticket_id}`, ticket);
      this.byIdempotency.set(idemKey, ticket);
      return ticket;
    });
  }

  public async rejectTicket(ctx: RequestContext, ticketId: string): Promise<ApprovalTicket> {
    return this.withLock(async () => {
      const ticket = this.tickets.get(`${ctx.tenant_id}\0${ticketId}`);
      if (!ticket) {
        throw new ReceiptVerificationError(
          `Approval ticket ${JSON.stringify(ticketId)} not found in tenant scope.`,
        );
      }
      if (ticket.status === "EXECUTED") {
        throw new ReceiptVerificationError(
          `Cannot reject already EXECUTED approval ticket ${JSON.stringify(ticketId)}.`,
        );
      }
      ticket.status = "REJECTED";
      return ticket;
    });
  }

  public async resumeApproval(
    ctx: RequestContext,
    options: {
      ticketId: string;
      humanReceipt: SignedReceipt;
      agentReceipt: SignedReceipt;
      getCurrentVersion: VersionGetter;
      executeWrite: WriteExecutor;
      now?: Date | null;
    },
  ): Promise<Record<string, unknown>> {
    this.control.assertServiceAvailable();

    return this.withLock(async () => {
      const ticket = this.tickets.get(`${ctx.tenant_id}\0${options.ticketId}`);
      if (!ticket) {
        throw new ReceiptVerificationError(
          `Approval ticket ${JSON.stringify(options.ticketId)} not found in tenant scope.`,
        );
      }

      this.control.assertWriteAllowed(ticket.action_type);

      // Verify dual-authority Ed25519 signatures BEFORE returning any result (including deduplicated EXECUTED)
      const refNow = options.now ?? new Date();
      verifyReceipt(options.humanReceipt, {
        registry: this.registry,
        expectedSchema: "human.approval.v1",
        expectedRole: "human_approver",
        ticket,
        now: refNow,
      });
      verifyReceipt(options.agentReceipt, {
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
          `Approval ticket ${JSON.stringify(options.ticketId)} is not PENDING (status=${ticket.status}).`,
        );
      }

      const expMs = ticket.expires_at.getTime();
      if (Number.isNaN(expMs) || refNow.getTime() > expMs) {
        ticket.status = "EXPIRED";
        throw new ReceiptVerificationError(
          `Approval ticket ${JSON.stringify(options.ticketId)} has expired.`,
        );
      }

      const currentVersion = await options.getCurrentVersion(
        ctx.tenant_id,
        ticket.target_resource_id,
      );
      if (currentVersion !== ticket.expected_version) {
        throw new OptimisticLockConflictError(
          `Version conflict on ${JSON.stringify(ticket.target_resource_id)}: ` +
            `expected ${ticket.expected_version}, actual ${currentVersion}.`,
        );
      }

      const result = await options.executeWrite(ticket);
      ticket.status = "EXECUTED";
      ticket.execution_result = { ...result };
      return { ...result, deduplicated: false };
    });
  }
}
