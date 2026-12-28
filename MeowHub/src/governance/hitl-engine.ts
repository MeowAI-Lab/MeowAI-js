/**
 * Server-Authoritative 8-State Cryptographic HITL Approval Engine (MAF AG-UI + MeowConsole Bridge).
 */

import crypto from "node:crypto";

import {
  PinnedKeyRegistry,
  sha256JcsHex,
  signApprovalHmacArray,
  signDualAuthorityReceipt,
  type SignedExecutionReceipt,
  verifyApprovalHmacArray,
  verifyDualAuthorityReceipt,
} from "../crypto/jcs-receipts.js";
import { ApprovalStatus, utcNowIso } from "../models.js";
import type { HubStateStoreProtocol } from "../storage/protocol.js";

export interface ApprovalTicket {
  readonly ticket_id: string;
  readonly session_id: string;
  readonly org_id: string;
  readonly tool_call_id: string;
  readonly tool_name: string;
  readonly args: Record<string, unknown>;
  readonly input_digest: string;
  readonly action_digest: string;
  readonly plan_hash: string;
  readonly assignment_version: number;
  readonly policy_version: string;
  readonly hmac_signature: string;
  status: ApprovalStatus;
  readonly expires_at: string;
  readonly created_at: string;
  human_receipt: SignedExecutionReceipt | null;
  agent_receipt: SignedExecutionReceipt | null;
}

const DEFAULT_MAX_TICKETS = 50_000;
const DEFAULT_MAX_IDEMPOTENCY_KEYS = 50_000;

/**
 * 8-state cryptographic approval engine synchronized with MeowConsole control plane.
 */
export class ServerAuthoritativeHitlEngine {
  private readonly _hmac_secret: string;
  public readonly key_registry: PinnedKeyRegistry;
  public readonly policy_version: string;
  public readonly max_tickets: number;
  public readonly max_idempotency_keys: number;
  private readonly _state_store: HubStateStoreProtocol | null;
  private readonly _tickets = new Map<string, ApprovalTicket>();
  private readonly _session_assignment_version = new Map<string, number>();
  private readonly _consumed_idempotency_keys = new Set<string>();
  private _receipt_chain_head = "0".repeat(64);

  public constructor(input: {
    hmac_secret: string;
    key_registry?: PinnedKeyRegistry | null;
    policy_version?: string;
    max_tickets?: number;
    max_idempotency_keys?: number;
    state_store?: HubStateStoreProtocol | null;
  }) {
    this._hmac_secret = input.hmac_secret;
    this.key_registry = input.key_registry ?? PinnedKeyRegistry.createDefaultDevRegistry();
    this.policy_version = input.policy_version ?? "v1";
    this.max_tickets = Math.max(100, input.max_tickets ?? DEFAULT_MAX_TICKETS);
    this.max_idempotency_keys = Math.max(
      100,
      input.max_idempotency_keys ?? DEFAULT_MAX_IDEMPOTENCY_KEYS,
    );
    this._state_store = input.state_store ?? null;
  }

  private persistTicket(ticket: ApprovalTicket): void {
    if (!this._state_store) return;
    this._state_store.saveHitlTicket(ticket.ticket_id, ticket.session_id, ticket.org_id, {
      ticket_id: ticket.ticket_id,
      session_id: ticket.session_id,
      org_id: ticket.org_id,
      tool_call_id: ticket.tool_call_id,
      tool_name: ticket.tool_name,
      args: ticket.args,
      input_digest: ticket.input_digest,
      action_digest: ticket.action_digest,
      plan_hash: ticket.plan_hash,
      assignment_version: ticket.assignment_version,
      policy_version: ticket.policy_version,
      hmac_signature: ticket.hmac_signature,
      status: ticket.status,
      expires_at: ticket.expires_at,
      created_at: ticket.created_at,
      human_receipt: ticket.human_receipt,
      agent_receipt: ticket.agent_receipt,
    });
  }

  private hydrateTicketFromStore(ticketId: string): ApprovalTicket | undefined {
    if (!this._state_store) return undefined;
    const raw = this._state_store.getHitlTicket(ticketId);
    if (!raw) return undefined;
    const ticket: ApprovalTicket = {
      ticket_id: String(raw["ticket_id"]),
      session_id: String(raw["session_id"]),
      org_id: String(raw["org_id"]),
      tool_call_id: String(raw["tool_call_id"]),
      tool_name: String(raw["tool_name"]),
      args: structuredClone((raw["args"] as Record<string, unknown>) ?? {}),
      input_digest: String(raw["input_digest"]),
      action_digest: String(raw["action_digest"]),
      plan_hash: String(raw["plan_hash"]),
      assignment_version: Number(raw["assignment_version"] ?? 1),
      policy_version: String(raw["policy_version"] ?? this.policy_version),
      hmac_signature: String(raw["hmac_signature"] ?? ""),
      status: (raw["status"] as ApprovalStatus) ?? ApprovalStatus.PENDING,
      expires_at: String(raw["expires_at"]),
      created_at: String(raw["created_at"]),
      human_receipt: (raw["human_receipt"] as SignedExecutionReceipt | null) ?? null,
      agent_receipt: (raw["agent_receipt"] as SignedExecutionReceipt | null) ?? null,
    };
    this._tickets.set(ticket.ticket_id, ticket);
    return ticket;
  }

  public getTicket(ticketId: string): ApprovalTicket | undefined {
    if (this._state_store) {
      const fromStore = this.hydrateTicketFromStore(ticketId);
      if (fromStore) return fromStore;
    }
    return this._tickets.get(ticketId);
  }

  public createTicket(input: {
    session_id: string;
    org_id: string;
    tool_call_id: string;
    tool_name: string;
    args: Record<string, unknown>;
    ttl_seconds?: number;
  }): ApprovalTicket {
    const ttlSeconds = input.ttl_seconds ?? 900;
    const tid = `mhapr_${crypto.randomBytes(6).toString("hex")}`;
    const assignVer = this._session_assignment_version.get(input.session_id) ?? 1;
    const clonedArgs = structuredClone(input.args);
    const inputDigest = sha256JcsHex(clonedArgs);
    const actionDigest = sha256JcsHex({ tool_name: input.tool_name, args: clonedArgs });
    const planHash = sha256JcsHex({
      session_id: input.session_id,
      tool_call_id: input.tool_call_id,
      action_digest: actionDigest,
      assignment_version: assignVer,
    });
    const mac = signApprovalHmacArray({
      hmacSecret: this._hmac_secret,
      approvalId: tid,
      toolCallId: input.tool_call_id,
      toolName: input.tool_name,
      inputDigest,
      planHash,
    });
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
    const ticket: ApprovalTicket = {
      ticket_id: tid,
      session_id: input.session_id,
      org_id: input.org_id,
      tool_call_id: input.tool_call_id,
      tool_name: input.tool_name,
      args: clonedArgs,
      input_digest: inputDigest,
      action_digest: actionDigest,
      plan_hash: planHash,
      assignment_version: assignVer,
      policy_version: this.policy_version,
      hmac_signature: mac,
      status: ApprovalStatus.PENDING,
      expires_at: expiresAt,
      created_at: utcNowIso(),
      human_receipt: null,
      agent_receipt: null,
    };
    if (this._tickets.size >= this.max_tickets) {
      // Only evict terminal (non-PENDING) tickets so active pending approvals are never dropped
      for (const [k, existing] of this._tickets.entries()) {
        if (this._tickets.size < this.max_tickets) break;
        if (existing.status !== ApprovalStatus.PENDING) {
          this._tickets.delete(k);
        }
      }
    }
    this._tickets.set(tid, ticket);
    this.persistTicket(ticket);
    return ticket;
  }

  /** Atomically verify session binding, HMAC, TTL, arg immutability, Ed25519 dual receipts & idempotency. */
  public claimAndSettleApproval(input: {
    ticket_id: string;
    decision: string;
    hmac_signature: string;
    expected_session_id?: string | null;
    presented_args?: Record<string, unknown> | null;
    approver_key_id?: string;
    agent_key_id?: string;
    idempotency_key?: string | null;
    now?: Date | null;
  }): [boolean, string, ApprovalTicket | null] {
    if (input.decision !== "approved" && input.decision !== "rejected") {
      return [false, `INVALID_DECISION:${input.decision}`, null];
    }
    const approverKeyId = input.approver_key_id ?? "approver-ed25519-k1";
    const agentKeyId = input.agent_key_id ?? "agent-ed25519-k1";

    const ticket = this.getTicket(input.ticket_id) ?? null;
    if (!ticket) {
      return [false, "TICKET_NOT_FOUND", null];
    }
    if (
      input.expected_session_id != null &&
      ticket.session_id !== input.expected_session_id
    ) {
      return [false, "TICKET_SESSION_MISMATCH", ticket];
    }
    if (ticket.status !== ApprovalStatus.PENDING) {
      return [false, `INVALID_STATE:${ticket.status}`, ticket];
    }

    const currentVer = this._session_assignment_version.get(ticket.session_id) ?? 1;
    if (ticket.assignment_version !== currentVer) {
      ticket.status = ApprovalStatus.CANCELLED;
      this.persistTicket(ticket);
      return [false, "STALE_ASSIGNMENT_VERSION", ticket];
    }

    const ts = input.now ?? new Date();
    if (ts.getTime() > new Date(ticket.expires_at).getTime()) {
      ticket.status = ApprovalStatus.EXPIRED;
      this.persistTicket(ticket);
      return [false, "TICKET_EXPIRED_FAIL_CLOSED", ticket];
    }

    if (
      input.presented_args != null &&
      sha256JcsHex(input.presented_args) !== ticket.input_digest
    ) {
      return [false, "FUNCTION_ARGUMENTS_CHANGED_AFTER_APPROVAL", ticket];
    }

    const validHmac = verifyApprovalHmacArray({
      hmacSecret: this._hmac_secret,
      signatureHex: input.hmac_signature,
      approvalId: ticket.ticket_id,
      toolCallId: ticket.tool_call_id,
      toolName: ticket.tool_name,
      inputDigest: ticket.input_digest,
      planHash: ticket.plan_hash,
    });
    if (!validHmac) {
      return [false, "HMAC_SIGNATURE_TAMPERED", ticket];
    }

    const idem = input.idempotency_key || `idem_${ticket.ticket_id}`;
    const alreadyConsumed = this._state_store
      ? this._state_store.hasIdempotencyKey(idem)
      : this._consumed_idempotency_keys.has(idem);
    if (alreadyConsumed) {
      return [false, "IDEMPOTENCY_KEY_REPLAY_BLOCKED", ticket];
    }

    ticket.status = ApprovalStatus.CLAIMED;
    if (input.decision !== "approved") {
      ticket.status = ApprovalStatus.REJECTED;
      this._session_assignment_version.set(ticket.session_id, currentVer + 1);
      this.persistTicket(ticket);
      return [true, "REJECTED_AND_VERSION_BUMPED", ticket];
    }

    ticket.status = ApprovalStatus.EXECUTING;
    this.persistTicket(ticket);
    try {
      const humanRcpt = signDualAuthorityReceipt(this.key_registry, {
        receiptType: "human.approval.v1",
        keyId: approverKeyId,
        ticketId: ticket.ticket_id,
        orgId: ticket.org_id,
        policyVersion: ticket.policy_version,
        actionDigest: ticket.action_digest,
        planHash: ticket.plan_hash,
        idempotencyKey: idem,
        parentApprovalRef: null,
        previousReceiptHash: this._receipt_chain_head,
      });
      const [okH, codeH] = verifyDualAuthorityReceipt(this.key_registry, humanRcpt, {
        expectedActionDigest: ticket.action_digest,
        expectedPlanHash: ticket.plan_hash,
        expectedPolicyVersion: this.policy_version,
        now: ts,
      });
      if (!okH) {
        ticket.status = ApprovalStatus.REJECTED;
        this.persistTicket(ticket);
        return [false, codeH, ticket];
      }

      const agentRcpt = signDualAuthorityReceipt(this.key_registry, {
        receiptType: "agent.action.v1",
        keyId: agentKeyId,
        ticketId: ticket.ticket_id,
        orgId: ticket.org_id,
        policyVersion: ticket.policy_version,
        actionDigest: ticket.action_digest,
        planHash: ticket.plan_hash,
        idempotencyKey: idem,
        parentApprovalRef: humanRcpt.receipt_id,
        previousReceiptHash: humanRcpt.receipt_hash,
      });
      const [okA, codeA] = verifyDualAuthorityReceipt(this.key_registry, agentRcpt, {
        expectedActionDigest: ticket.action_digest,
        expectedPlanHash: ticket.plan_hash,
        expectedPolicyVersion: this.policy_version,
        now: ts,
      });
      if (!okA) {
        ticket.status = ApprovalStatus.INDETERMINATE;
        this.persistTicket(ticket);
        return [false, codeA, ticket];
      }

      // Record idempotency key atomically BEFORE advancing _receipt_chain_head so replays never pollute the chain!
      if (this._state_store) {
        if (!this._state_store.recordIdempotencyKeyOnce(idem, ticket.org_id)) {
          ticket.status = ApprovalStatus.REJECTED;
          this.persistTicket(ticket);
          return [false, "IDEMPOTENCY_KEY_REPLAY_BLOCKED", ticket];
        }
      } else {
        if (this._consumed_idempotency_keys.has(idem)) {
          ticket.status = ApprovalStatus.REJECTED;
          return [false, "IDEMPOTENCY_KEY_REPLAY_BLOCKED", ticket];
        }
        while (this._consumed_idempotency_keys.size >= this.max_idempotency_keys) {
          const oldest = this._consumed_idempotency_keys.values().next().value;
          if (oldest === undefined) break;
          this._consumed_idempotency_keys.delete(oldest);
        }
        this._consumed_idempotency_keys.add(idem);
      }

      ticket.human_receipt = humanRcpt;
      ticket.agent_receipt = agentRcpt;
      this._receipt_chain_head = agentRcpt.receipt_hash;
      ticket.status = ApprovalStatus.SETTLED;
      this.persistTicket(ticket);
      return [true, "SETTLED_DUAL_AUTHORITY", ticket];
    } catch (err) {
      ticket.status = ApprovalStatus.REJECTED;
      this.persistTicket(ticket);
      return [false, err instanceof Error ? err.message : String(err), ticket];
    }
  }

  public markIndeterminateOnCrash(ticketId: string): void {
    const ticket = this.getTicket(ticketId);
    if (ticket && ticket.status === ApprovalStatus.EXECUTING) {
      ticket.status = ApprovalStatus.INDETERMINATE;
      this.persistTicket(ticket);
    }
  }

  public get receipt_chain_head(): string {
    return this._receipt_chain_head;
  }
}
