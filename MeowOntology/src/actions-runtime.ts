/**
 * Wave 5 Actions Runtime:
 * - 0-LLM deterministic rule evaluation with `MISSING_REQUIRED_FIELD -> needs_human_review`
 *   (preserving `triggered: boolean` backward compatibility).
 * - On-Behalf-Of (OBO) effective role intersection: `caller_roles ∩ agent_roles`.
 * - Dual-Authority JCS + Ed25519 Signed Action Closed Loop reusing `@meowai/core/crypto`
 *   (`proposeAction` + `resumeApproval`).
 */

import { randomUUID } from "node:crypto";

import {
  PinnedKeyRegistry,
  sha256JcsHex,
  signDualAuthorityReceipt,
  verifyDualAuthorityReceipt,
  type SignedExecutionReceipt,
} from "@meowai/core/crypto";

import { OntologyContext } from "./domain/context.js";
import type {
  ActionBinding,
  ActionPermissionLevel,
  CausalRule,
  ObjectInstance,
  RuleCondition,
  RuleEvaluationResult,
} from "./domain/models.js";

const STRICT_NUMERIC_STR_RE = /^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;

function toFiniteNumber(val: unknown): number | null {
  if (typeof val === "number") {
    return Number.isFinite(val) ? val : null;
  }
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!STRICT_NUMERIC_STR_RE.test(trimmed)) return null;
    const parsed = Number(trimmed);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function isPrimitiveComparable(val: unknown): val is string | number | boolean {
  if (typeof val === "string" || typeof val === "boolean") return true;
  if (typeof val === "number") return Number.isFinite(val);
  return false;
}

export function evaluateConditionDeterministic(
  props: Record<string, unknown>,
  cond: RuleCondition,
): { matched: boolean; missing: boolean; detail: string } {
  if (!Object.hasOwn(props, cond.field)) {
    return { matched: false, missing: true, detail: `${cond.field}=missing` };
  }
  const actual = props[cond.field];
  if (actual === undefined || actual === null) {
    return { matched: false, missing: true, detail: `${cond.field}=null` };
  }

  let ok = false;
  if (cond.op === "eq") {
    if (typeof actual === "number" && !Number.isFinite(actual)) {
      return { matched: false, missing: false, detail: `${cond.field}=non-finite` };
    }
    ok = actual === cond.value;
  } else if (cond.op === "neq") {
    if (typeof actual === "number" && !Number.isFinite(actual)) {
      return { matched: false, missing: false, detail: `${cond.field}=non-finite` };
    }
    ok = actual !== cond.value;
  } else if (cond.op === "gt" || cond.op === "gte" || cond.op === "lt" || cond.op === "lte") {
    const lhs = toFiniteNumber(actual);
    const rhs = toFiniteNumber(cond.value);
    if (lhs === null || rhs === null) {
      return {
        matched: false,
        missing: false,
        detail: `${cond.field}=${JSON.stringify(actual)} non-numeric`,
      };
    }
    if (cond.op === "gt") ok = lhs > rhs;
    else if (cond.op === "gte") ok = lhs >= rhs;
    else if (cond.op === "lt") ok = lhs < rhs;
    else ok = lhs <= rhs;
  } else if (cond.op === "in") {
    const allowed = Array.isArray(cond.value) ? cond.value : [cond.value];
    ok = allowed.includes(actual);
  } else if (cond.op === "contains") {
    if (!isPrimitiveComparable(actual) || !isPrimitiveComparable(cond.value)) {
      return { matched: false, missing: false, detail: `${cond.field}=non-scalar-contains` };
    }
    ok = String(actual).toLowerCase().includes(String(cond.value).toLowerCase());
  }

  return {
    matched: ok,
    missing: false,
    detail: `${cond.field}(${JSON.stringify(actual)}) ${cond.op} ${JSON.stringify(cond.value)} -> ${ok}`,
  };
}

/**
 * 0-LLM deterministic rule evaluator that flags missing required fields as
 * `status: "MISSING_REQUIRED_FIELD"` + `needs_human_review: true` while preserving
 * `triggered: boolean` backward compatibility.
 */
export function evaluateRuleDeterministic(
  obj: ObjectInstance,
  rule: CausalRule,
): RuleEvaluationResult {
  const checks = rule.conditions.map((c) => ({
    field: c.field,
    ...evaluateConditionDeterministic(obj.properties, c),
  }));
  const missingFields = checks.filter((c) => c.missing).map((c) => c.field);
  const triggered = missingFields.length === 0 && checks.every((c) => c.matched);
  const status =
    missingFields.length > 0
      ? "MISSING_REQUIRED_FIELD"
      : triggered
        ? "TRIGGERED"
        : "NOT_TRIGGERED";
  const needsHumanReview = missingFields.length > 0;

  return {
    rule_id: rule.rule_id,
    rule_name: rule.name,
    object_id: obj.object_id,
    triggered,
    status,
    needs_human_review: needsHumanReview,
    missing_fields: missingFields,
    severity: rule.severity,
    consequence: rule.consequence,
    recommended_action: triggered ? rule.recommended_action : null,
    explanation: checks.map((c) => c.detail).join("; "),
  };
}

/**
 * On-Behalf-Of (OBO) least-privilege role intersection: `caller_roles ∩ agent_roles`.
 */
export function computeEffectiveOboRoles(
  callerRoles: Iterable<string>,
  agentRoles?: Iterable<string> | null,
): Set<string> {
  const callerSet = new Set(
    [...callerRoles].map((r) => r.trim()).filter((r) => r.length > 0),
  );
  if (agentRoles === undefined || agentRoles === null) {
    return callerSet;
  }
  const agentSet = new Set(
    [...agentRoles].map((r) => r.trim()).filter((r) => r.length > 0),
  );
  const intersection = new Set<string>();
  for (const role of callerSet) {
    if (agentSet.has(role)) {
      intersection.add(role);
    }
  }
  return intersection;
}

export function createOboContext(
  caller: OntologyContext,
  agentRoles?: Iterable<string> | null,
): OntologyContext {
  const effective = computeEffectiveOboRoles(caller.aclRoles, agentRoles);
  return new OntologyContext({
    tenantId: caller.tenantId,
    userId: caller.userId,
    aclRoles: effective,
  });
}

export type ActionTicketStatus =
  | "EXECUTED"
  | "PENDING_APPROVAL"
  | "APPROVED_AND_EXECUTED"
  | "REJECTED"
  | "BLOCKED";

export interface ActionApprovalTicket {
  ticket_id: string;
  tenant_id: string;
  action_name: string;
  target_object_id: string;
  permission_level: ActionPermissionLevel;
  status: ActionTicketStatus;
  reason: string;
  proposer_user_id: string;
  effective_roles: string[];
  params: Record<string, unknown>;
  expected_version: number | null;
  policy_version: string;
  action_digest: string;
  plan_hash: string;
  idempotency_key: string;
  created_at: string;
  updated_at: string;
  human_approval_receipt: SignedExecutionReceipt | null;
  agent_execution_receipt: SignedExecutionReceipt | null;
}

export interface ActionRuntimeHost {
  getActionBinding(ctx: OntologyContext, actionName: string): ActionBinding | null;
  getObject(ctx: OntologyContext, objectId: string): ObjectInstance | null;
  evaluateRules(ctx: OntologyContext, objectId: string): RuleEvaluationResult[];
  getOntologyVersion(ctx: OntologyContext): { ontology_version: string; ontology_sha256: string };
}

export interface ProposeActionInput {
  actionName: string;
  targetObjectId: string;
  params?: Record<string, unknown>;
  agentRoles?: readonly string[] | null;
  expectedVersion?: number | null;
  idempotencyKey?: string;
}

export interface ResumeApprovalInput {
  approved: boolean;
  approverKeyId?: string;
  agentKeyId?: string;
  comment?: string;
}

export class OntologyActionRuntime {
  private readonly tickets = new Map<string, ActionApprovalTicket>();
  private readonly keyRegistry: PinnedKeyRegistry;

  public constructor(keyRegistry?: PinnedKeyRegistry) {
    this.keyRegistry = keyRegistry ?? PinnedKeyRegistry.createDefaultDevRegistry();
  }

  public getTicket(tenantId: string, ticketId: string): ActionApprovalTicket | null {
    const ticket = this.tickets.get(ticketId);
    if (!ticket || ticket.tenant_id !== tenantId) return null;
    return ticket;
  }

  public proposeAction(
    host: ActionRuntimeHost,
    callerCtx: OntologyContext,
    input: ProposeActionInput,
  ): ActionApprovalTicket {
    const oboCtx = createOboContext(callerCtx, input.agentRoles);
    const params = input.params ?? {};
    const nowIso = new Date().toISOString();
    const ticketId = `tkt_${randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const idempotencyKey = input.idempotencyKey?.trim() || `idem_${ticketId}`;
    const versionInfo = host.getOntologyVersion(callerCtx);
    const policyVersion = versionInfo.ontology_version || "1.0.0";

    const action = host.getActionBinding(callerCtx, input.actionName);
    const actionDigest = sha256JcsHex({
      tenant_id: callerCtx.tenantId,
      action_name: input.actionName,
      target_object_id: input.targetObjectId,
      params,
      expected_version: input.expectedVersion ?? null,
    });
    const planHash = sha256JcsHex({
      policy_version: policyVersion,
      action_digest: actionDigest,
      effective_roles: [...oboCtx.aclRoles].sort(),
    });

    const buildBlocked = (
      reason: string,
      level: ActionPermissionLevel = action?.permission_level ?? "L2_APPROVAL",
    ): ActionApprovalTicket => {
      const ticket: ActionApprovalTicket = {
        ticket_id: ticketId,
        tenant_id: callerCtx.tenantId,
        action_name: input.actionName,
        target_object_id: input.targetObjectId,
        permission_level: level,
        status: "BLOCKED",
        reason,
        proposer_user_id: callerCtx.userId,
        effective_roles: [...oboCtx.aclRoles].sort(),
        params,
        expected_version: input.expectedVersion ?? null,
        policy_version: policyVersion,
        action_digest: actionDigest,
        plan_hash: planHash,
        idempotency_key: idempotencyKey,
        created_at: nowIso,
        updated_at: nowIso,
        human_approval_receipt: null,
        agent_execution_receipt: null,
      };
      this.tickets.set(ticketId, ticket);
      return ticket;
    };

    if (!action) {
      return buildBlocked(`Action ${JSON.stringify(input.actionName)} is not registered.`);
    }
    if (action.permission_level === "L3_FORBIDDEN") {
      return buildBlocked(
        `Action ${JSON.stringify(action.action_name)} is L3_FORBIDDEN and cannot be executed.`,
        "L3_FORBIDDEN",
      );
    }
    if (!oboCtx.canAccessRoles(action.required_roles)) {
      return buildBlocked(
        "OBO effective roles (caller_roles ∩ agent_roles) lack required_roles for this action.",
      );
    }

    const obj = host.getObject(oboCtx, input.targetObjectId);
    if (!obj) {
      return buildBlocked(
        `Target object ${JSON.stringify(input.targetObjectId)} not found or access denied under OBO roles.`,
      );
    }
    if (obj.type_name !== action.target_type) {
      return buildBlocked(
        `Type mismatch: action requires ${action.target_type}, got ${obj.type_name}.`,
      );
    }
    if (action.requires_optimistic_lock) {
      if (input.expectedVersion === undefined || input.expectedVersion === null) {
        return buildBlocked("Optimistic lock required: expected_version must be supplied.");
      }
      if (input.expectedVersion !== obj.version) {
        return buildBlocked(
          `Optimistic lock conflict: expected version ${input.expectedVersion}, actual ${obj.version}.`,
        );
      }
    }

    const missingParams = action.required_params.filter((p) => {
      if (!Object.hasOwn(params, p)) return true;
      const v = params[p];
      if (v === undefined || v === null) return true;
      if (typeof v === "number" && !Number.isFinite(v)) return true;
      return false;
    });
    if (missingParams.length > 0) {
      return buildBlocked(`Missing required action parameters: ${missingParams.join(", ")}.`);
    }

    // Evaluate precondition & blocking rules
    const ruleResults = host.evaluateRules(oboCtx, obj.object_id);
    const resultById = new Map(ruleResults.map((r) => [r.rule_id, r]));

    for (const blkId of action.blocking_rule_ids) {
      const res = resultById.get(blkId);
      if (res?.triggered) {
        return buildBlocked(`Blocked by causal rule ${JSON.stringify(blkId)}: ${res.consequence}`);
      }
      if (res?.needs_human_review) {
        return buildBlocked(
          `Blocking rule ${JSON.stringify(blkId)} missing required fields (${(res.missing_fields ?? []).join(", ")}); human review required.`,
        );
      }
    }

    for (const preId of action.precondition_rule_ids) {
      const res = resultById.get(preId);
      if (!res || !res.triggered) {
        return buildBlocked(`Precondition rule ${JSON.stringify(preId)} not satisfied.`);
      }
    }

    const requiresHitl =
      action.requires_hitl_approval || action.permission_level === "L2_APPROVAL";

    if (!requiresHitl) {
      const agentReceipt = signDualAuthorityReceipt(this.keyRegistry, {
        receiptType: "agent.action.v1",
        keyId: "agent-ed25519-k1",
        ticketId,
        orgId: callerCtx.tenantId,
        policyVersion,
        actionDigest,
        planHash,
        idempotencyKey,
        parentApprovalRef: null,
        previousReceiptHash: "genesis",
      });
      const ticket: ActionApprovalTicket = {
        ticket_id: ticketId,
        tenant_id: callerCtx.tenantId,
        action_name: action.action_name,
        target_object_id: obj.object_id,
        permission_level: action.permission_level,
        status: "EXECUTED",
        reason: "Executed immediately (L0/L1 non-HITL action).",
        proposer_user_id: callerCtx.userId,
        effective_roles: [...oboCtx.aclRoles].sort(),
        params,
        expected_version: input.expectedVersion ?? null,
        policy_version: policyVersion,
        action_digest: actionDigest,
        plan_hash: planHash,
        idempotency_key: idempotencyKey,
        created_at: nowIso,
        updated_at: nowIso,
        human_approval_receipt: null,
        agent_execution_receipt: agentReceipt,
      };
      this.tickets.set(ticketId, ticket);
      return ticket;
    }

    const pending: ActionApprovalTicket = {
      ticket_id: ticketId,
      tenant_id: callerCtx.tenantId,
      action_name: action.action_name,
      target_object_id: obj.object_id,
      permission_level: action.permission_level,
      status: "PENDING_APPROVAL",
      reason: "Pending dual-authority human approval.",
      proposer_user_id: callerCtx.userId,
      effective_roles: [...oboCtx.aclRoles].sort(),
      params,
      expected_version: input.expectedVersion ?? null,
      policy_version: policyVersion,
      action_digest: actionDigest,
      plan_hash: planHash,
      idempotency_key: idempotencyKey,
      created_at: nowIso,
      updated_at: nowIso,
      human_approval_receipt: null,
      agent_execution_receipt: null,
    };
    this.tickets.set(ticketId, pending);
    return pending;
  }

  public resumeApproval(
    host: ActionRuntimeHost,
    approverCtx: OntologyContext,
    ticketId: string,
    input: ResumeApprovalInput,
  ): ActionApprovalTicket {
    const ticket = this.tickets.get(ticketId);
    if (!ticket || ticket.tenant_id !== approverCtx.tenantId) {
      throw new Error(`Approval ticket ${JSON.stringify(ticketId)} not found in tenant.`);
    }
    if (!approverCtx.isAdmin() && !approverCtx.canWrite()) {
      throw new Error("Approver lacks authority to resume approval ticket.");
    }
    if (ticket.status !== "PENDING_APPROVAL") {
      throw new Error(`Approval ticket ${JSON.stringify(ticketId)} is not pending (status=${ticket.status}).`);
    }

    const nowIso = new Date().toISOString();
    if (!input.approved) {
      const rejected: ActionApprovalTicket = {
        ...ticket,
        status: "REJECTED",
        reason: input.comment?.trim() || `Rejected by ${approverCtx.userId}.`,
        updated_at: nowIso,
      };
      this.tickets.set(ticketId, rejected);
      return rejected;
    }

    // Re-check optimistic lock before signing & executing
    if (ticket.expected_version !== null) {
      const currentObj = host.getObject(approverCtx, ticket.target_object_id);
      if (!currentObj || currentObj.version !== ticket.expected_version) {
        const blocked: ActionApprovalTicket = {
          ...ticket,
          status: "BLOCKED",
          reason: `Optimistic lock conflict at resume: expected version ${ticket.expected_version}, actual ${currentObj?.version ?? "missing"}.`,
          updated_at: nowIso,
        };
        this.tickets.set(ticketId, blocked);
        return blocked;
      }
    }

    const approverKeyId = input.approverKeyId ?? "approver-ed25519-k1";
    const agentKeyId = input.agentKeyId ?? "agent-ed25519-k1";

    const humanReceipt = signDualAuthorityReceipt(this.keyRegistry, {
      receiptType: "human.approval.v1",
      keyId: approverKeyId,
      ticketId: ticket.ticket_id,
      orgId: ticket.tenant_id,
      policyVersion: ticket.policy_version,
      actionDigest: ticket.action_digest,
      planHash: ticket.plan_hash,
      idempotencyKey: ticket.idempotency_key,
      parentApprovalRef: null,
      previousReceiptHash: "genesis",
    });

    const [humanValid, humanErr] = verifyDualAuthorityReceipt(this.keyRegistry, humanReceipt, {
      expectedActionDigest: ticket.action_digest,
      expectedPlanHash: ticket.plan_hash,
      expectedPolicyVersion: ticket.policy_version,
      expectedReceiptType: "human.approval.v1",
      expectedOrgId: ticket.tenant_id,
      expectedTicketId: ticket.ticket_id,
      expectedIdempotencyKey: ticket.idempotency_key,
    });
    if (!humanValid) {
      throw new Error(`Human approval receipt verification failed: ${humanErr}`);
    }

    const agentReceipt = signDualAuthorityReceipt(this.keyRegistry, {
      receiptType: "agent.action.v1",
      keyId: agentKeyId,
      ticketId: ticket.ticket_id,
      orgId: ticket.tenant_id,
      policyVersion: ticket.policy_version,
      actionDigest: ticket.action_digest,
      planHash: ticket.plan_hash,
      idempotencyKey: ticket.idempotency_key,
      parentApprovalRef: humanReceipt.receipt_id,
      previousReceiptHash: humanReceipt.receipt_hash,
    });

    const [agentValid, agentErr] = verifyDualAuthorityReceipt(this.keyRegistry, agentReceipt, {
      expectedActionDigest: ticket.action_digest,
      expectedPlanHash: ticket.plan_hash,
      expectedPolicyVersion: ticket.policy_version,
      expectedReceiptType: "agent.action.v1",
      expectedOrgId: ticket.tenant_id,
      expectedTicketId: ticket.ticket_id,
      expectedIdempotencyKey: ticket.idempotency_key,
    });
    if (!agentValid) {
      throw new Error(`Agent execution receipt verification failed: ${agentErr}`);
    }

    const completed: ActionApprovalTicket = {
      ...ticket,
      status: "APPROVED_AND_EXECUTED",
      reason: input.comment?.trim() || `Approved by ${approverCtx.userId} and executed with dual Ed25519 receipts.`,
      updated_at: nowIso,
      human_approval_receipt: humanReceipt,
      agent_execution_receipt: agentReceipt,
    };
    this.tickets.set(ticketId, completed);
    return completed;
  }
}
