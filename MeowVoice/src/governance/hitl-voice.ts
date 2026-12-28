/**
 * Dual-Track Voice HITL Governance:
 * 1. Tool-free `VoiceConsentVerifier` (Ch13 §13.2): distinguishes genuine consent vs counter-offers,
 *    hesitation, or rhetorical questions before L1/L2 actions.
 * 2. Cryptographic L2/L3 Approval Bridge to `MeowConsole` (HMAC-SHA256 UI challenge over JCS RFC 8785
 *    + immutable `plan_hash` / `action_digest` + optional Ed25519 receipt verification), so high-risk
 *    voice writes pause with `bridge.status='approval'` while supervisors approve cryptographically.
 */

import crypto, { type KeyObject } from "node:crypto";
import {
  b64urlDecode,
  canonicalizeJcs,
  issueHmacUiChallenge,
  sha256JcsHex as sha256CanonicalHex,
  timingSafeEqualStr,
  verifyHmacUiChallenge,
} from "@meowai/core";

import {
  ConsentVerdict,
  type PendingApprovalRequest,
  type RiskTier,
  type VoiceConsentResult,
} from "../models.js";

export { canonicalizeJcs, sha256CanonicalHex };

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function toEd25519PublicKey(key: KeyObject | Uint8Array | Buffer): KeyObject {
  if (key instanceof Uint8Array) {
    if (key.byteLength === 32) {
      return crypto.createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(key)]),
        format: "der",
        type: "spki",
      });
    }
    return crypto.createPublicKey({
      key: Buffer.from(key),
      format: "der",
      type: "spki",
    });
  }
  return key;
}

/**
 * Independent tool-free consent verifier (Ch13 §13.2).
 *
 * NEVER possesses tool execution rights; strictly classifies whether a spoken utterance is an
 * unconditional confirmation vs a counter-offer, hesitation, question, or refusal.
 */
export class VoiceConsentVerifier {
  public static readonly COUNTEROFFER_OR_REFUSAL_MARKERS: readonly string[] = [
    "先等等",
    "等一下",
    "先问问",
    "多少钱",
    "能便宜",
    "便宜点",
    "打折",
    "再想想",
    "再确认一下",
    "先别",
    "不同意",
    "不确认",
    "不批准",
    "不行",
    "不可以",
    "不能",
    "不允许",
    "拒绝",
    "否认",
    "禁止",
    "没确认",
    "没同意",
    "不要",
    "不用",
    "取消",
    "算了",
    "不太确定",
    "商量",
    "wait",
    "cancel",
    "how much",
    "discount",
    "hold on",
    "not yet",
    "not approved",
    "do not",
  ];

  private static readonly CJK_NEGATION_RE =
    /(?:不|没|别|勿|拒绝|否认|禁止)\s*(?:要|用|行|可以|能|同意|确认|批准|提交|执行|办|发)/;

  private static readonly EN_NEGATION_RE =
    /\b(?:no|not|never|don'?t|do\s+not|cannot|can'?t|won'?t|reject(?:ed)?|deny|denied|refuse[ds]?|cancel(?:led|ed)?|abort|disapprove[ds]?)\b/i;

  public static readonly CONDITIONAL_MARKERS: readonly string[] = [
    "但是",
    "但",
    "不过",
    "前提",
    "前提是",
    "除非",
    "只要",
    "如果",
    "要是",
    "but ",
    "however",
    "provided",
    "unless",
    "as long as",
    "if ",
  ];

  public static readonly EXPLICIT_CONFIRM_MARKERS: readonly string[] = [
    "确认",
    "同意",
    "立刻发",
    "马上发",
    "就这样办",
    "提交吧",
    "批准",
    "没问题请执行",
    "好的确认",
    "是的确认",
    "yes confirm",
    "go ahead",
    "approved",
  ];

  /** Fail-closed consent classification: any question/counter-offer/condition/negation MUST reject execution. */
  public verify(
    utterance: string,
    options: { echo_brief_read_back?: boolean } = {},
  ): VoiceConsentResult {
    const echoBriefReadBack = options.echo_brief_read_back ?? true;
    const text = utterance.normalize("NFKC").trim();
    const lower = text.toLowerCase();

    if (!text) {
      return {
        verdict: ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
        reason: "Empty utterance cannot grant consent",
        quoted_utterance: text,
        requires_echo_brief: !echoBriefReadBack,
        verified_without_tools: true,
        consent_category: "ambiguous",
      };
    }

    // Priority 1: Conditional markers (still REJECTED_OR_COUNTEROFFER, preserves conditional_counteroffer category)
    if (VoiceConsentVerifier.CONDITIONAL_MARKERS.some((c) => lower.includes(c))) {
      return {
        verdict: ConsentVerdict.REJECTED_OR_COUNTEROFFER,
        reason: "Utterance attaches a condition or caveat; unconditional consent not granted",
        quoted_utterance: text,
        requires_echo_brief: true,
        verified_without_tools: true,
        consent_category: "conditional_counteroffer",
      };
    }

    // Priority 2: Explicit Chinese/English negation or refusal MUST block before any confirm substring match
    if (
      VoiceConsentVerifier.CJK_NEGATION_RE.test(text) ||
      VoiceConsentVerifier.EN_NEGATION_RE.test(lower)
    ) {
      return {
        verdict: ConsentVerdict.REJECTED_OR_COUNTEROFFER,
        reason: "Utterance contains explicit negation or refusal; action blocked",
        quoted_utterance: text,
        requires_echo_brief: true,
        verified_without_tools: true,
        consent_category: "explicit_refusal",
      };
    }

    if (
      text.includes("?") ||
      text.includes("？") ||
      VoiceConsentVerifier.COUNTEROFFER_OR_REFUSAL_MARKERS.some((m) => lower.includes(m))
    ) {
      const isRefusal = [
        "不要",
        "不用",
        "取消",
        "算了",
        "先别",
        "不同意",
        "不确认",
        "不批准",
        "不行",
        "拒绝",
        "cancel",
        "not approved",
        "do not",
      ].some((r) => lower.includes(r));
      return {
        verdict: ConsentVerdict.REJECTED_OR_COUNTEROFFER,
        reason: "Utterance contains counter-offer, question, hesitation, or refusal; action blocked",
        quoted_utterance: text,
        requires_echo_brief: true,
        verified_without_tools: true,
        consent_category: isRefusal ? "explicit_refusal" : "hesitation_or_question",
      };
    }

    if (!echoBriefReadBack) {
      return {
        verdict: ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
        reason: "Echo Brief read-back must occur before accepting spoken consent",
        quoted_utterance: text,
        requires_echo_brief: true,
        verified_without_tools: true,
        consent_category: "ambiguous",
      };
    }

    if (VoiceConsentVerifier.EXPLICIT_CONFIRM_MARKERS.some((m) => lower.includes(m))) {
      return {
        verdict: ConsentVerdict.CONFIRMED_CONSENT,
        reason: "Explicit unconditional spoken consent verified after Echo Brief",
        quoted_utterance: text,
        requires_echo_brief: false,
        verified_without_tools: true,
        consent_category: "unconditional_consent",
      };
    }

    return {
      verdict: ConsentVerdict.AMBIGUOUS_NEED_CLARIFICATION,
      reason: "Weak or ambiguous reply (fail-closed); ask for explicit '确认执行'",
      quoted_utterance: text,
      requires_echo_brief: true,
      verified_without_tools: true,
      consent_category: "ambiguous",
    };
  }
}

/**
 * Serialize a `PendingApprovalRequest` for untrusted/control-plane emission (NEVER exposes `hmac_challenge`).
 * Supervisors (e.g. `MeowConsole`) independently compute the HMAC challenge using the shared secret.
 */
export function toPublicApprovalSummary(ticket: PendingApprovalRequest): Record<string, unknown> {
  return {
    ticket_id: ticket.ticket_id,
    session_id: ticket.session_id,
    tenant_id: ticket.tenant_id,
    tool_call_id: ticket.tool_call_id,
    tool_name: ticket.tool_name,
    risk_tier: ticket.risk_tier,
    args: { ...ticket.args },
    plan_hash: ticket.plan_hash,
    action_digest: ticket.action_digest,
    expected_version: ticket.expected_version,
    policy_version: ticket.policy_version,
    expires_at: ticket.expires_at,
    voice_prompt: ticket.voice_prompt,
    status: ticket.status,
  };
}

interface PinnedApproverKeyRecord {
  readonly key: KeyObject;
  revoked: boolean;
  readonly expires_at_ms: number | null;
}

const VALID_APPROVAL_DECISIONS: ReadonlySet<string> = new Set([
  "approved",
  "rejected",
  "edit_and_approve",
]);

/**
 * Issues & re-verifies MeowConsole-compatible HMAC-SHA256 / Ed25519 L2/L3 approval tickets.
 */
export class CryptoApprovalBridge {
  private readonly _hmac_secret: string;
  private readonly _max_tickets: number;
  private readonly _require_ed25519: boolean;
  private readonly _tickets = new Map<string, PendingApprovalRequest>();
  private readonly _pinned_approver_pubkeys = new Map<string, PinnedApproverKeyRecord>();

  public constructor(
    hmacSecret: string,
    options: { maxTickets?: number; requireEd25519?: boolean } = {},
  ) {
    if (!hmacSecret || !hmacSecret.trim()) {
      throw new Error("CryptoApprovalBridge requires a non-empty hmacSecret");
    }
    this._hmac_secret = hmacSecret;
    this._max_tickets = Math.max(16, options.maxTickets ?? 5_000);
    this._require_ed25519 = options.requireEd25519 ?? false;
  }

  public registerPinnedApproverPubkey(
    keyId: string,
    publicKey: KeyObject | Uint8Array | Buffer,
    options: { expires_at?: string | Date | null } = {},
  ): void {
    const expMs =
      options.expires_at instanceof Date
        ? options.expires_at.getTime()
        : typeof options.expires_at === "string" && options.expires_at.trim()
          ? new Date(options.expires_at).getTime()
          : null;
    this._pinned_approver_pubkeys.set(keyId, {
      key: toEd25519PublicKey(publicKey),
      revoked: false,
      expires_at_ms: expMs !== null && Number.isFinite(expMs) ? expMs : null,
    });
  }

  public revokeApproverPubkey(keyId: string): void {
    const rec = this._pinned_approver_pubkeys.get(keyId);
    if (rec) {
      rec.revoked = true;
    }
  }

  private evictIfFull(): void {
    if (this._tickets.size < this._max_tickets) {
      return;
    }
    const nowMs = Date.now();
    for (const [k, existing] of this._tickets.entries()) {
      if (existing.status !== "pending" || new Date(existing.expires_at).getTime() <= nowMs) {
        this._tickets.delete(k);
      }
    }
    while (this._tickets.size >= this._max_tickets) {
      const oldestKey = this._tickets.keys().next().value;
      if (oldestKey === undefined) break;
      this._tickets.delete(oldestKey);
    }
  }

  public issueDecisionChallenge(
    ticket: PendingApprovalRequest,
    decision: "approved" | "rejected" | "edit_and_approve",
    options: { action_digest?: string } = {},
  ): string {
    const challengePayload: Record<string, unknown> = {
      ticketId: ticket.ticket_id,
      tenantId: ticket.tenant_id,
      actionDigest: options.action_digest ?? ticket.action_digest,
      expectedVersion: ticket.expected_version,
      policyVersion: ticket.policy_version,
      expiresAt: ticket.expires_at,
      decision,
      nonce: crypto.randomBytes(8).toString("hex"),
    };
    return issueHmacUiChallenge(challengePayload, this._hmac_secret);
  }

  public createApprovalTicket(input: {
    session_id: string;
    tenant_id: string;
    requester_user_id?: string | null;
    tool_call_id: string;
    tool_name: string;
    risk_tier: RiskTier;
    args: Record<string, unknown>;
    voice_prompt: string;
    ttl_seconds?: number;
  }): PendingApprovalRequest {
    const ttlSeconds = input.ttl_seconds ?? 900;
    const ticketId = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const actionDigest = sha256CanonicalHex({ tool_name: input.tool_name, args: input.args });
    const planHash = sha256CanonicalHex({
      session_id: input.session_id,
      tool_call_id: input.tool_call_id,
      action_digest: actionDigest,
    });
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000).toISOString();
    const challengePayload: Record<string, unknown> = {
      ticketId,
      tenantId: input.tenant_id,
      actionDigest,
      expectedVersion: 1,
      policyVersion: "v1",
      expiresAt,
      decision: "approved",
      nonce: crypto.randomBytes(8).toString("hex"),
    };
    const challengeStr = issueHmacUiChallenge(challengePayload, this._hmac_secret);
    const ticket: PendingApprovalRequest = {
      ticket_id: ticketId,
      session_id: input.session_id,
      tenant_id: input.tenant_id,
      requester_user_id: input.requester_user_id ?? null,
      tool_call_id: input.tool_call_id,
      tool_name: input.tool_name,
      risk_tier: input.risk_tier,
      args: { ...input.args },
      plan_hash: planHash,
      action_digest: actionDigest,
      expected_version: 1,
      policy_version: "v1",
      hmac_challenge: challengeStr,
      expires_at: expiresAt,
      voice_prompt: input.voice_prompt,
      status: "pending",
    };
    this.evictIfFull();
    this._tickets.set(ticketId, ticket);
    return ticket;
  }

  public getTicket(ticketId: string): PendingApprovalRequest | undefined {
    return this._tickets.get(ticketId);
  }

  public hydrateTicket(ticket: PendingApprovalRequest): void {
    if (!this._tickets.has(ticket.ticket_id)) {
      this.evictIfFull();
      this._tickets.set(ticket.ticket_id, { ...ticket, args: { ...ticket.args } });
    }
  }

  public commitTicketStatus(
    ticketId: string,
    status: PendingApprovalRequest["status"],
  ): PendingApprovalRequest | null {
    const ticket = this._tickets.get(ticketId) ?? null;
    if (!ticket) return null;
    ticket.status = status;
    return ticket;
  }

  /** Verify HMAC challenge (bound to decision), session/tenant binding, TTL, plan_hash, and mandatory Ed25519 when pinned keys exist. */
  public verifyAndResolve(input: {
    ticket_id: string;
    decision: string;
    hmac_challenge: string;
    expected_session_id?: string | null;
    expected_tenant_id?: string | null;
    expected_plan_hash?: string | null;
    edited_arguments?: Record<string, unknown> | null;
    approver_key_id?: string | null;
    ed25519_signature_b64url?: string | null;
    now_utc?: Date | null;
    defer_approve_commit?: boolean;
  }): [boolean, string, PendingApprovalRequest | null] {
    if (!VALID_APPROVAL_DECISIONS.has(input.decision)) {
      return [false, "INVALID_APPROVAL_DECISION", null];
    }
    const ticket = this._tickets.get(input.ticket_id) ?? null;
    if (!ticket) {
      return [false, "APPROVAL_TICKET_NOT_FOUND", null];
    }
    if (input.expected_session_id != null && ticket.session_id !== input.expected_session_id) {
      return [false, "APPROVAL_SESSION_MISMATCH", ticket];
    }
    if (input.expected_tenant_id != null && ticket.tenant_id !== input.expected_tenant_id) {
      return [false, "APPROVAL_TENANT_MISMATCH", ticket];
    }
    if (ticket.status === "in_flight") {
      return [false, "APPROVAL_IN_FLIGHT", ticket];
    }
    if (ticket.status !== "pending" && ticket.status !== "indeterminate") {
      return [false, "APPROVAL_TICKET_ALREADY_RESOLVED", ticket];
    }

    if (
      input.expected_plan_hash != null &&
      !timingSafeEqualStr(input.expected_plan_hash, ticket.plan_hash)
    ) {
      return [false, "PLAN_HASH_TAMPERED", ticket];
    }

    const now = input.now_utc ?? new Date();
    const ticketExpMs = new Date(ticket.expires_at).getTime();
    if (Number.isNaN(ticketExpMs) || now.getTime() > ticketExpMs) {
      ticket.status = "expired";
      return [false, "TICKET_EXPIRED_FAIL_CLOSED", ticket];
    }

    const effectiveActionDigest =
      input.decision === "edit_and_approve" && input.edited_arguments
        ? sha256CanonicalHex({ tool_name: ticket.tool_name, args: input.edited_arguments })
        : ticket.action_digest;

    let [okHmac, hmacCode, decodedChallenge] = verifyHmacUiChallenge(
      input.hmac_challenge,
      this._hmac_secret,
      {
        expectedTicketId: ticket.ticket_id,
        expectedTenantId: ticket.tenant_id,
        expectedActionDigest: effectiveActionDigest,
        expectedVersion: ticket.expected_version,
        expectedPolicyVersion: ticket.policy_version,
        now,
      },
    );
    // Allow edit_and_approve challenges signed against the original ticket action_digest
    if (
      !okHmac &&
      input.decision === "edit_and_approve" &&
      effectiveActionDigest !== ticket.action_digest
    ) {
      [okHmac, hmacCode, decodedChallenge] = verifyHmacUiChallenge(
        input.hmac_challenge,
        this._hmac_secret,
        {
          expectedTicketId: ticket.ticket_id,
          expectedTenantId: ticket.tenant_id,
          expectedActionDigest: ticket.action_digest,
          expectedVersion: ticket.expected_version,
          expectedPolicyVersion: ticket.policy_version,
          now,
        },
      );
    }
    if (!okHmac) {
      if (hmacCode === "TICKET_EXPIRED_FAIL_CLOSED") {
        ticket.status = "expired";
      }
      return [false, hmacCode, ticket];
    }

    if (decodedChallenge && decodedChallenge["decision"] !== undefined) {
      if (
        typeof decodedChallenge["decision"] !== "string" ||
        !timingSafeEqualStr(decodedChallenge["decision"], input.decision)
      ) {
        return [false, "HMAC_DECISION_MISMATCH", ticket];
      }
    }

    const mustVerifyEd25519 =
      this._require_ed25519 ||
      this._pinned_approver_pubkeys.size > 0 ||
      input.approver_key_id != null ||
      input.ed25519_signature_b64url != null;

    if (mustVerifyEd25519) {
      if (!input.approver_key_id || !input.ed25519_signature_b64url) {
        return [false, "ED25519_INCOMPLETE_RECEIPT", ticket];
      }
      const keyRec = this._pinned_approver_pubkeys.get(input.approver_key_id);
      if (!keyRec) {
        return [false, "UNPINNED_APPROVER_KEY", ticket];
      }
      if (keyRec.revoked) {
        return [false, "APPROVER_KEY_REVOKED", ticket];
      }
      if (keyRec.expires_at_ms !== null && now.getTime() > keyRec.expires_at_ms) {
        return [false, "APPROVER_KEY_EXPIRED", ticket];
      }
      const boundMsg = Buffer.from(
        canonicalizeJcs({
          ticket_id: ticket.ticket_id,
          tenant_id: ticket.tenant_id,
          plan_hash: ticket.plan_hash,
          action_digest: effectiveActionDigest,
          expected_version: ticket.expected_version,
          policy_version: ticket.policy_version,
          expires_at: ticket.expires_at,
          decision: input.decision,
        }),
        "utf8",
      );
      try {
        const sigBytes = b64urlDecode(input.ed25519_signature_b64url);
        const verified = crypto.verify(null, boundMsg, keyRec.key, sigBytes);
        if (!verified) {
          return [false, "ED25519_SIGNATURE_INVALID", ticket];
        }
      } catch {
        return [false, "ED25519_SIGNATURE_INVALID", ticket];
      }
    }

    if (input.decision === "approved" || input.decision === "edit_and_approve") {
      ticket.status = input.defer_approve_commit ? "in_flight" : "approved";
      return [true, "APPROVED", ticket];
    }
    ticket.status = "rejected";
    return [true, "REJECTED", ticket];
  }

  public listPending(sessionId?: string | null): PendingApprovalRequest[] {
    return Array.from(this._tickets.values()).filter(
      (t) =>
        (t.status === "pending" || t.status === "indeterminate") &&
        (sessionId == null || t.session_id === sessionId),
    );
  }

  public get ticket_count(): number {
    return this._tickets.size;
  }
}
