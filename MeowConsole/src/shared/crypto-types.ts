/**
 * Cryptographic HITL Approval, Dual-Authority Signed Receipt & EMILIA Indeterminate State Schemas.
 *
 * Bridges BOTH:
 * 1) MeowRAG / MeowWiki schema (`schema_version`, `ticket_id`, `payload_sha256`, `expected_version`)
 * 2) MeowFlow / MeowHarness IETF `draft-farley-acta-signed-receipts` schema (`receipt_type`, `action_digest`, `parent_approval_ref`)
 */

import { z } from "zod";

export const RiskTierSchema = z.enum([
  "L0_READ",
  "L1_REVERSIBLE_WRITE",
  "L2_HIGH_RISK_WRITE",
  "L3_CRITICAL_RESTRICTED",
]);
export type RiskTier = z.infer<typeof RiskTierSchema>;

export const ApprovalDecisionSchema = z.enum([
  "approve",
  "edit_and_approve",
  "reject",
  "respond",
  "clarify",
]);
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const ApprovalStatusSchema = z.enum([
  "PENDING",
  "EXECUTED",
  "REJECTED",
  "RESPONDED_BY_HUMAN",
  "EXPIRED_CANCELLED",
  "INDETERMINATE_RECONCILE_REQUIRED",
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const DiffHunkSchema = z.object({
  fieldOrPath: z.string(),
  before: z.string(),
  after: z.string(),
  irreversible: z.boolean().default(false),
});
export type DiffHunk = z.infer<typeof DiffHunkSchema>;

/** Objective backend Verifier constraints for `edit_and_approve` fields */
export const FieldConstraintSchema = z.object({
  min: z.number().optional(),
  max: z.number().optional(),
  maxDeltaPercent: z.number().positive().optional(),
  enumValues: z.array(z.union([z.string(), z.number(), z.boolean()])).optional(),
  pattern: z.string().optional(),
});
export type FieldConstraint = z.infer<typeof FieldConstraintSchema>;

/** Structured Clarify mini-form field descriptor */
export const ClarifyFieldSchema = z.object({
  name: z.string(),
  label: z.string(),
  type: z.enum(["text", "number", "select"]).default("text"),
  required: z.boolean().default(false),
  placeholder: z.string().optional(),
  options: z.array(z.string()).optional(),
});
export type ClarifyField = z.infer<typeof ClarifyFieldSchema>;

/** 3-Tier Async SLA Escalation State Machine (T+4h remind -> T+12h escalate -> T+24h fail-closed cancel) */
export const SlaStageSchema = z.enum([
  "none",
  "reminded_4h",
  "escalated_12h",
  "expired_24h",
]);
export type SlaStage = z.infer<typeof SlaStageSchema>;

export const SlaEventSchema = z.object({
  stage: SlaStageSchema,
  at: z.string(),
  detail: z.string(),
});
export type SlaEvent = z.infer<typeof SlaEventSchema>;

/** Regulated domains requiring licensed human sign-off (e.g. clinical, financial, legal) */
export const RegulatedDomainSchema = z.enum(["none", "healthcare", "finance", "legal"]);
export type RegulatedDomain = z.infer<typeof RegulatedDomainSchema>;

export const PiiMaskTierSchema = z.enum(["full_mask", "partial_verify", "audit_view"]);
export type PiiMaskTier = z.infer<typeof PiiMaskTierSchema>;

export const PiiAccessLogEntrySchema = z.object({
  logId: z.string(),
  tenantId: z.string(),
  viewerId: z.string(),
  viewerRoles: z.array(z.string()),
  maskTier: PiiMaskTierSchema,
  ticketIds: z.array(z.string()),
  accessedAt: z.string(),
});
export type PiiAccessLogEntry = z.infer<typeof PiiAccessLogEntrySchema>;

/** Browser-safe approval ticket view (NEVER contains unmasked PII or signing secrets!) */
export const ApprovalTicketViewSchema = z.object({
  ticketId: z.string(),
  runId: z.string(),
  sessionId: z.string(),
  backend: z.string(),
  tenantId: z.string(),
  requesterId: z.string(),
  actionType: z.string(),
  toolName: z.string(),
  targetResourceId: z.string(),
  riskTier: RiskTierSchema,
  irreversible: z.boolean().default(false),
  reversibleRollbackHint: z.string().optional(),
  summaryRedacted: z.string(),
  blastRadiusSummary: z.string(),
  /** Redacted structured args for display & optional schema-validated editing */
  proposedArgsRedacted: z.record(z.string(), z.unknown()),
  editableFields: z.array(z.string()).default([]),
  diffs: z.array(DiffHunkSchema).default([]),
  expectedVersion: z.number().int().nonnegative(),
  policyVersion: z.string(),
  assignmentVersion: z.number().int().positive().default(1),
  actionDigest: z.string(),
  planHash: z.string().optional(),
  idempotencyKey: z.string(),
  status: ApprovalStatusSchema,
  createdAt: z.string(),
  expiresAt: z.string(),
  /** Stateless tamper-proof HMAC-SHA256 challenge issued by BFF over JCS(ticket snapshot) */
  hmacChallenge: z.string(),
  piiFieldsRedacted: z.array(z.string()).default([]),
  piiMaskTier: PiiMaskTierSchema.optional(),
  emiliaReconcileHint: z.string().optional(),
  slaTier: z.enum(["sync", "async_4h", "async_12h", "async_24h"]).default("sync"),
  slaStage: SlaStageSchema.optional(),
  escalatedTo: z.string().optional(),
  slaHistory: z.array(SlaEventSchema).optional(),
  fieldConstraints: z.record(z.string(), FieldConstraintSchema).optional(),
  regulatedDomain: RegulatedDomainSchema.optional(),
  requiredLicense: z.string().optional(),
  impactAmountDisplay: z.string().optional(),
  clarifyFields: z.array(ClarifyFieldSchema).optional(),
  undoTicketId: z.string().optional(),
  traceId: z.string().optional(),
});
export type ApprovalTicketView = z.infer<typeof ApprovalTicketViewSchema>;

export const ApprovalSubmitRequestSchema = z.object({
  ticketId: z.string(),
  decision: ApprovalDecisionSchema,
  hmacChallenge: z.string().min(16),
  editedArgs: z.record(z.string(), z.unknown()).optional(),
  responseText: z.string().max(4000).optional(),
  clarifyAnswers: z.record(z.string(), z.unknown()).optional(),
  reason: z.string().max(1000).default(""),
  expectedPlanHash: z.string().optional(),
  /** Optional explicit reconciliation confirmation for EMILIA indeterminate states */
  reconcileAction: z.enum(["verify_remote_status", "compensate_rollback"]).optional(),
});
export type ApprovalSubmitRequest = z.infer<typeof ApprovalSubmitRequestSchema>;

/** Dual-Authority Signed Execution Receipt (JCS RFC 8785 + PureEdDSA Ed25519 RFC 8032) */
export const DualAuthorityReceiptSchema = z.object({
  receiptType: z.enum(["human.approval.v1", "agent.action.v1"]),
  receiptId: z.string(),
  keyId: z.string(),
  ticketId: z.string(),
  tenantId: z.string(),
  policyVersion: z.string(),
  expectedVersion: z.number().int().nonnegative(),
  actionDigest: z.string(),
  idempotencyKey: z.string(),
  parentApprovalRef: z.string().nullable().default(null),
  previousReceiptHash: z.string(),
  issuedAtUtc: z.string(),
  expiresAtUtc: z.string(),
  /** Unpadded base64url PureEdDSA Ed25519 signature computed over JCS(body without signature) */
  signatureB64Url: z.string(),
});
export type DualAuthorityReceipt = z.infer<typeof DualAuthorityReceiptSchema>;

export const ApprovalRejectionCodeSchema = z.enum([
  "KILL_SWITCH_ACTIVE",
  "TOOL_DEGRADED",
  "HMAC_CHALLENGE_TAMPERED",
  "SIGNATURE_INVALID",
  "UNPINNED_KEY_ID",
  "CONFUSED_DEPUTY_DIGEST_MISMATCH",
  "STALE_POLICY_VERSION",
  "TICKET_EXPIRED_FAIL_CLOSED",
  "OPTIMISTIC_LOCK_CONFLICT",
  "DENIED_SELF_APPROVAL",
  "DENIED_APPROVER_ROLE",
  "DENIED_REGULATED_LICENSE",
  "IDEMPOTENCY_ALREADY_CONSUMED",
  "PLAN_HASH_DRIFT",
  "EDITED_ARGS_VALIDATION_FAILED",
  "EDITED_ARGS_VERIFIER_REJECTED",
  "EDIT_AND_APPROVE_UNSUPPORTED",
  "RESPOND_UNSUPPORTED",
  "HUMAN_RESPONSE_REQUIRED",
  "INDETERMINATE_RECONCILE_REQUIRED",
  "RECONCILIATION_UNCONFIRMED",
]);
export type ApprovalRejectionCode = z.infer<typeof ApprovalRejectionCodeSchema>;
