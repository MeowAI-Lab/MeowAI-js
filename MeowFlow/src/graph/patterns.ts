/**
 * Domain-neutral reusable graph topology helpers (zero business examples, pure StateGraph builders).
 */

import {
  type SchemaFlowPostGuards,
  compressSubagentOutput,
  formatLinterPrompt,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import { ApprovalDecisionType } from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
import {
  type ModelContextHandleRegistry,
  VerbatimCitationGate,
} from "../harness/extensions/knowledge-mcp-slot.js";
import type { SharedOntologyRegistry } from "../harness/extensions/multi-agent-slot.js";
import type { StateGraph } from "./engine.js";
import { Command, END, Send } from "./primitives.js";
import type { NodeFn } from "./runtime.js";
import { LastValue, Overwrite } from "./state.js";

export function tagSender(
  senderName: string,
  fn: NodeFn,
  options: { senderKey?: string } = {},
): NodeFn {
  const senderKey = options.senderKey ?? "sender";
  return async (state, ctx) => {
    const out = await fn(state, ctx);
    if (out instanceof Command) {
      const updated = { ...out.update };
      if (!(senderKey in updated)) updated[senderKey] = senderName;
      return new Command({
        update: updated,
        goto: out.goto,
        graph: out.graph,
        resume: out.resume,
      });
    }
    if (out && typeof out === "object") {
      const updated = { ...out };
      if (!(senderKey in updated)) updated[senderKey] = senderName;
      return updated;
    }
    return { [senderKey]: senderName };
  };
}

export function attachSenderRoutedExecutor(
  graph: StateGraph,
  options: {
    expertNodes: readonly string[];
    executorNode: string;
    senderKey?: string;
    fallbackTarget?: string;
  },
): StateGraph {
  const senderKey = options.senderKey ?? "sender";
  const fallbackTarget = options.fallbackTarget ?? END;
  if (!(senderKey in graph.schema.channels)) {
    throw new Error(
      `Channel '${senderKey}' must be registered in StateSchema before calling attachSenderRoutedExecutor().`,
    );
  }
  const allowedExperts = new Set(options.expertNodes);
  if (allowedExperts.size === 0) {
    throw new Error("expertNodes must contain at least one registered node name");
  }
  const registered = graph.nodes;
  if (!registered.has(options.executorNode)) {
    throw new Error(`Shared executorNode '${options.executorNode}' is not registered in StateGraph`);
  }
  for (const exp of allowedExperts) {
    if (!registered.has(exp)) {
      throw new Error(`Expert node '${exp}' is not registered in StateGraph`);
    }
  }
  if (fallbackTarget !== END && !registered.has(fallbackTarget)) {
    throw new Error(`Fallback target '${fallbackTarget}' is not registered in StateGraph`);
  }

  graph.addConditionalEdges(options.executorNode, (state) => {
    const sender = state[senderKey];
    if (typeof sender === "string" && allowedExperts.has(sender)) {
      return sender;
    }
    return fallbackTarget;
  });
  return graph;
}

export function attachSlotCollectionGate(
  graph: StateGraph,
  options: {
    collectorNode: string;
    targetNode: string;
    readyPredicate: (state: Record<string, unknown>) => boolean;
    summaryProjector: (state: Record<string, unknown>) => unknown;
    historyKey?: string;
    summaryKey?: string;
    summaryMessageBuilder?: ((projected: unknown) => unknown[]) | null;
    incompleteTarget?: string;
    handoffNodeName?: string | null;
  },
): StateGraph {
  const historyKey = options.historyKey ?? "messages";
  const summaryKey = options.summaryKey ?? "requirement_summary";
  const incompleteTarget = options.incompleteTarget ?? END;
  const registered = graph.nodes;

  if (!registered.has(options.collectorNode)) {
    throw new Error(`collectorNode '${options.collectorNode}' is not registered in StateGraph`);
  }
  if (!registered.has(options.targetNode)) {
    throw new Error(`targetNode '${options.targetNode}' is not registered in StateGraph`);
  }
  if (incompleteTarget !== END && !registered.has(incompleteTarget)) {
    throw new Error(`incompleteTarget '${incompleteTarget}' is not registered in StateGraph`);
  }
  if (!(historyKey in graph.schema.channels)) {
    throw new Error(`historyKey '${historyKey}' must be registered in StateSchema`);
  }
  if (!(summaryKey in graph.schema.channels)) {
    throw new Error(`summaryKey '${summaryKey}' must be registered in StateSchema`);
  }

  const handoffName = options.handoffNodeName ?? `${options.collectorNode}__handoff`;
  graph.addNode(handoffName, (state) => {
    const projected = options.summaryProjector(state);
    const cleanHistory = options.summaryMessageBuilder
      ? options.summaryMessageBuilder(projected)
      : [];
    return {
      [summaryKey]: projected,
      [historyKey]: new Overwrite(cleanHistory),
    };
  });
  graph.addConditionalEdges(options.collectorNode, (state) =>
    options.readyPredicate(state) ? handoffName : incompleteTarget,
  );
  graph.addEdge(handoffName, options.targetNode);
  return graph;
}

export type EditVerifierFn = (
  state: Record<string, unknown>,
  editedPayload: Record<string, unknown>,
) => Promise<readonly [boolean, string]> | readonly [boolean, string];

export function attachHitlApprovalFlow(
  graph: StateGraph,
  options: {
    sourceNode: string;
    executeNode: string;
    payloadBuilder: (state: Record<string, unknown>) => Record<string, unknown>;
    replanNode?: string | null;
    gateNodeName?: string;
    editVerifier?: EditVerifierFn | null;
    decisionKey?: string;
    assignmentVersionKey?: string;
    planHashKey?: string;
    idempotencyKeyField?: string;
    editedArgsKey?: string;
  },
): StateGraph {
  const gateNodeName = options.gateNodeName ?? "approval_gate";
  const decisionKey = options.decisionKey ?? "approval_decision";
  const assignmentVersionKey = options.assignmentVersionKey ?? "assignment_version";
  const planHashKey = options.planHashKey ?? "plan_hash";
  const idempotencyKeyField = options.idempotencyKeyField ?? "execute_idempotency_key";
  const editedArgsKey = options.editedArgsKey ?? "edited_arguments";
  const replanNode = options.replanNode ?? null;

  const registered = graph.nodes;
  if (!registered.has(options.sourceNode)) {
    throw new Error(`sourceNode '${options.sourceNode}' is not registered in StateGraph`);
  }
  if (!registered.has(options.executeNode)) {
    throw new Error(`executeNode '${options.executeNode}' is not registered in StateGraph`);
  }
  if (replanNode !== null && !registered.has(replanNode)) {
    throw new Error(`replanNode '${replanNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [decisionKey, assignmentVersionKey, planHashKey, idempotencyKeyField]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachHitlApprovalFlow().`,
      );
    }
  }

  graph.addNode(gateNodeName, async (state, ctx) => {
    const payload = { ...options.payloadBuilder(state) };
    const rawVer = Number(state[assignmentVersionKey] ?? 1);
    const curVer = Number.isFinite(rawVer) && rawVer >= 1 ? Math.trunc(rawVer) : 1;
    const initialPlanHash = sha256Hex(payload);
    const cmd = ctx.interrupt(payload, {
      actionDigest: initialPlanHash,
      assignmentVersion: curVer,
      planHash: initialPlanHash,
    });
    const idemKey = `${ctx.thread_id}:v${curVer}:${initialPlanHash}:${options.executeNode}`;
    if (cmd.decision === ApprovalDecisionType.EDIT) {
      if (!(editedArgsKey in graph.schema.channels)) {
        throw new PolicyDeniedError(
          `Edit & Approve requires channel '${editedArgsKey}' to be registered in StateSchema.`,
          { ruleId: "HITL_EDITED_ARGS_CHANNEL_MISSING" },
        );
      }
      const editedArgs = { ...(cmd.edited_arguments ?? {}) };
      const mergedPayload = { ...payload, ...editedArgs };
      if (options.editVerifier) {
        const [ok, reason] = await options.editVerifier(state, mergedPayload);
        if (!ok) {
          throw new PolicyDeniedError(`Edit & Approve rejected by verifier: ${reason}`, {
            ruleId: "HITL_EDIT_VERIFIER_REJECTED",
          });
        }
      }
      const refreshedPlanHash = sha256Hex(mergedPayload);
      ctx.emitEvent("approval_edit_verified", {
        previous_plan_hash: initialPlanHash,
        refreshed_plan_hash: refreshedPlanHash,
        assignment_version: curVer,
      });
      return {
        [decisionKey]: ApprovalDecisionType.EDIT,
        [planHashKey]: refreshedPlanHash,
        [idempotencyKeyField]: idemKey,
        [editedArgsKey]: editedArgs,
      };
    }

    if (cmd.decision === ApprovalDecisionType.REJECT) {
      const nextVer = curVer + 1;
      ctx.emitEvent("approval_rejected_replan", {
        previous_assignment_version: curVer,
        next_assignment_version: nextVer,
        reason: cmd.reason,
      });
      return {
        [decisionKey]: ApprovalDecisionType.REJECT,
        [assignmentVersionKey]: nextVer,
        [planHashKey]: "",
      };
    }

    if (cmd.decision === ApprovalDecisionType.RESPOND) {
      const updates: Record<string, unknown> = {
        [decisionKey]: ApprovalDecisionType.RESPOND,
        [planHashKey]: initialPlanHash,
        [idempotencyKeyField]: idemKey,
      };
      if ("human_response" in graph.schema.channels) {
        updates["human_response"] = String(cmd.response_text || cmd.reason || "");
      }
      return updates;
    }

    if (cmd.decision === ApprovalDecisionType.APPROVE) {
      return {
        [decisionKey]: ApprovalDecisionType.APPROVE,
        [planHashKey]: initialPlanHash,
        [idempotencyKeyField]: idemKey,
      };
    }

    throw new PolicyDeniedError(
      `Unsupported HITL approval decision '${String(cmd.decision)}' (fail-closed).`,
      { ruleId: "HITL_UNKNOWN_DECISION" },
    );
  });

  graph.addEdge(options.sourceNode, gateNodeName);
  graph.addConditionalEdges(gateNodeName, (state) => {
    const decision = String(state[decisionKey] ?? "");
    if (
      decision === ApprovalDecisionType.APPROVE ||
      decision === ApprovalDecisionType.EDIT
    ) {
      return options.executeNode;
    }
    if (
      decision === ApprovalDecisionType.REJECT ||
      decision === ApprovalDecisionType.RESPOND
    ) {
      return replanNode !== null ? replanNode : END;
    }
    throw new PolicyDeniedError(
      `HITL approval gate refused unknown decision '${decision}' (fail-closed).`,
      { ruleId: "HITL_UNKNOWN_DECISION" },
    );
  });
  return graph;
}

export type LethalTrifectaCapability = "private_read" | "untrusted_read" | "external_egress";

const LETHAL_TRIFECTA_CAPS: readonly LethalTrifectaCapability[] = [
  "private_read",
  "untrusted_read",
  "external_egress",
];

export function auditLethalTrifecta(
  graph: StateGraph,
  nodeCapabilities: Readonly<Record<string, Iterable<LethalTrifectaCapability>>>,
  options: { raiseOnViolation?: boolean } = {},
): string[] {
  const violations: string[] = [];
  const registered = graph.nodes;
  for (const [nodeName, caps] of Object.entries(nodeCapabilities)) {
    if (!registered.has(nodeName)) {
      throw new Error(`Node '${nodeName}' in nodeCapabilities is not registered in StateGraph`);
    }
    const norm = new Set(Array.from(caps, (c) => String(c).trim().toLowerCase()));
    if (LETHAL_TRIFECTA_CAPS.every((req) => norm.has(req))) {
      violations.push(
        `Node '${nodeName}' combines all 3 Lethal Trifecta capabilities (private_read + untrusted_read + external_egress); split via attachDualLlmQuarantineFlow().`,
      );
    }
  }
  if (violations.length > 0 && (options.raiseOnViolation ?? true)) {
    throw new PolicyDeniedError(violations.join("; "), {
      ruleId: "GRAPH_LETHAL_TRIFECTA_VIOLATION",
    });
  }
  return violations;
}

export type QuarantinedExtractorFn = (
  rawUntrusted: string,
) => Promise<Record<string, unknown>> | Record<string, unknown>;

export function attachDualLlmQuarantineFlow(
  graph: StateGraph,
  options: {
    sourceNode: string;
    privilegedNode: string;
    quarantinedExtractor: QuarantinedExtractorFn;
    untrustedKey?: string;
    summaryKey?: string;
    quarantinedNodeName?: string;
    allowedSummaryKeys?: readonly string[] | null;
    maxFieldChars?: number;
  },
): StateGraph {
  const untrustedKey = options.untrustedKey ?? "untrusted_content";
  const summaryKey = options.summaryKey ?? "quarantined_summary";
  const quarantinedNodeName = options.quarantinedNodeName ?? "quarantined_llm";
  const registered = graph.nodes;
  if (!registered.has(options.sourceNode)) {
    throw new Error(`sourceNode '${options.sourceNode}' is not registered in StateGraph`);
  }
  if (!registered.has(options.privilegedNode)) {
    throw new Error(`privilegedNode '${options.privilegedNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [untrustedKey, summaryKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachDualLlmQuarantineFlow().`,
      );
    }
  }
  const allowedKeysSet =
    options.allowedSummaryKeys != null ? new Set(options.allowedSummaryKeys.map(String)) : null;
  const charCap = Math.max(32, Math.trunc(options.maxFieldChars ?? 500));

  graph.addNode(quarantinedNodeName, async (state, ctx) => {
    const rawUntrusted = String(state[untrustedKey] ?? "");
    const extracted = await options.quarantinedExtractor(rawUntrusted);
    if (extracted === null || typeof extracted !== "object" || Array.isArray(extracted)) {
      throw new PolicyDeniedError(
        "Quarantined LLM node must return a structured JSON dict summary.",
        { ruleId: "DUAL_LLM_INVALID_SUMMARY" },
      );
    }
    const sanitized: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(extracted)) {
      if (allowedKeysSet !== null && !allowedKeysSet.has(k)) {
        throw new PolicyDeniedError(
          `Quarantined summary emitted undeclared field '${k}' outside allowedSummaryKeys.`,
          { ruleId: "DUAL_LLM_UNDECLARED_FIELD" },
        );
      }
      if (typeof v === "string") {
        sanitized[k] = v.slice(0, charCap);
      } else if (typeof v === "number" || typeof v === "boolean" || v === null) {
        sanitized[k] = v;
      } else {
        throw new PolicyDeniedError(
          `Quarantined summary field '${k}' must be a scalar primitive (string/number/boolean/null).`,
          { ruleId: "DUAL_LLM_NON_SCALAR_FIELD" },
        );
      }
    }
    ctx.emitEvent("dual_llm_quarantine_sanitized", {
      quarantined_node: quarantinedNodeName,
      summary_keys: Object.keys(sanitized).sort(),
    });
    return {
      [summaryKey]: sanitized,
      [untrustedKey]: new Overwrite(""),
    };
  });

  graph.addEdge(options.sourceNode, quarantinedNodeName);
  graph.addEdge(quarantinedNodeName, options.privilegedNode);
  return graph;
}

export type GraphVerifierCheckResult =
  | readonly [boolean, string, string]
  | readonly [boolean, string, string, string]
  | { readonly ok: boolean; readonly violation?: string; readonly fix?: string; readonly doc?: string };

export type GraphVerifierFn = (
  state: Record<string, unknown>,
) => Promise<GraphVerifierCheckResult> | GraphVerifierCheckResult;

function normalizeVerifierResult(
  raw: GraphVerifierCheckResult,
): readonly [boolean, string, string, string] {
  if (Array.isArray(raw)) {
    return [
      Boolean(raw[0]),
      String(raw[1] ?? ""),
      String(raw[2] ?? ""),
      raw.length >= 4 ? String(raw[3] ?? "") : "",
    ];
  }
  const obj = raw as { ok: boolean; violation?: string; fix?: string; doc?: string };
  return [
    Boolean(obj.ok),
    String(obj.violation ?? ""),
    String(obj.fix ?? ""),
    String(obj.doc ?? ""),
  ];
}

export function attachEvaluatorOptimizerFlow(
  graph: StateGraph,
  options: {
    generatorNode: string;
    verifierFn?: GraphVerifierFn | null;
    softJudgeFn?: GraphVerifierFn | null;
    postGuards?: SchemaFlowPostGuards | null;
    ontology?: SharedOntologyRegistry | null;
    payloadKey?: string;
    feedbackKey?: string;
    retriesKey?: string;
    statusKey?: string;
    lessonsKey?: string;
    draftHistoryKey?: string | null;
    maxVerifyRetries?: number;
    defaultDocRef?: string;
    interruptOnMaxRetries?: boolean;
    verifierNodeName?: string;
    passTarget?: string;
    escalationTarget?: string | null;
  },
): StateGraph {
  const payloadKey = options.payloadKey ?? "draft";
  const feedbackKey = options.feedbackKey ?? "verifier_feedback";
  const retriesKey = options.retriesKey ?? "verify_retries";
  const statusKey = options.statusKey ?? "verifier_status";
  const lessonsKey = options.lessonsKey ?? "reflection_lessons";
  const draftHistoryKey = options.draftHistoryKey !== undefined ? options.draftHistoryKey : "draft_history";
  const verifierNodeName = options.verifierNodeName ?? "verifier_node";
  const passTarget = options.passTarget ?? END;
  const escalationTarget = options.escalationTarget ?? null;
  const defaultDocRef = options.defaultDocRef ?? "VERIFICATION_SPEC";
  const interruptOnMaxRetries = options.interruptOnMaxRetries ?? true;

  const registered = graph.nodes;
  if (!registered.has(options.generatorNode)) {
    throw new Error(`generatorNode '${options.generatorNode}' is not registered in StateGraph`);
  }
  if (passTarget !== END && !registered.has(passTarget)) {
    throw new Error(`passTarget '${passTarget}' is not registered in StateGraph`);
  }
  if (escalationTarget !== null && escalationTarget !== END && !registered.has(escalationTarget)) {
    throw new Error(`escalationTarget '${escalationTarget}' is not registered in StateGraph`);
  }
  for (const reqCh of [payloadKey, feedbackKey, retriesKey, statusKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachEvaluatorOptimizerFlow().`,
      );
    }
  }

  const retryCap = Math.max(1, Math.min(3, Math.trunc(options.maxVerifyRetries ?? 3)));

  graph.addNode(verifierNodeName, async (state, ctx) => {
    const payload = state[payloadKey];
    const violations: string[] = [];
    let fixHint = "Fix the listed violations strictly and regenerate only the corrected artifact.";
    let docRef = defaultDocRef;

    if (options.postGuards && payload && typeof payload === "object" && !Array.isArray(payload)) {
      violations.push(...options.postGuards.check(payload as Record<string, unknown>));
    }
    if (options.ontology && payload && typeof payload === "object" && !Array.isArray(payload)) {
      violations.push(...options.ontology.validatePayload(payload as Record<string, unknown>));
    }
    if (violations.length === 0 && options.verifierFn) {
      const [ok, vMsg, fMsg, dMsg] = normalizeVerifierResult(await options.verifierFn(state));
      if (!ok) {
        violations.push(vMsg);
        if (fMsg) fixHint = fMsg;
        if (dMsg) docRef = dMsg;
      }
    }
    if (violations.length === 0 && options.softJudgeFn) {
      const [ok, vMsg, fMsg, dMsg] = normalizeVerifierResult(await options.softJudgeFn(state));
      if (!ok) {
        violations.push(vMsg);
        if (fMsg) fixHint = fMsg;
        if (dMsg) docRef = dMsg;
      }
    }

    if (violations.length === 0) {
      ctx.emitEvent("graph_verifier_passed", { node: verifierNodeName });
      return {
        [statusKey]: "passed",
        [feedbackKey]: "",
      };
    }

    const joinedV = violations.join("; ");
    const promptFb = formatLinterPrompt({ violation: joinedV, fix: fixHint, doc: docRef });
    const nextRetries = Number(state[retriesKey] ?? 0) + 1;
    const priorLessons =
      lessonsKey in graph.schema.channels && Array.isArray(state[lessonsKey])
        ? [...(state[lessonsKey] as unknown[])]
        : [];
    const updatedLessons = [...priorLessons, `Attempt ${nextRetries}: ${joinedV.slice(0, 140)}`].slice(-3);

    const updates: Record<string, unknown> = {
      [feedbackKey]: promptFb,
      [retriesKey]: nextRetries,
    };
    if (lessonsKey in graph.schema.channels) {
      updates[lessonsKey] = new Overwrite(updatedLessons);
    }
    if (draftHistoryKey && draftHistoryKey in graph.schema.channels) {
      updates[draftHistoryKey] = new Overwrite([]);
    }

    if (nextRetries >= retryCap) {
      ctx.emitEvent("graph_verifier_escalated", {
        node: verifierNodeName,
        retries: nextRetries,
        violation: joinedV,
      });
      if (interruptOnMaxRetries) {
        const cmd = ctx.interrupt(
          {
            reason: "VERIFIER_MAX_RETRIES_EXCEEDED",
            retries: nextRetries,
            violation: joinedV,
            draft: payload,
          },
          { actionDigest: sha256Hex({ violation: joinedV, retries: nextRetries }) },
        );
        updates[statusKey] =
          cmd.decision === ApprovalDecisionType.APPROVE || cmd.decision === ApprovalDecisionType.EDIT
            ? "passed"
            : "escalated";
        if (cmd.edited_arguments !== null) {
          updates[payloadKey] = cmd.edited_arguments;
        }
        return updates;
      }
      updates[statusKey] = "escalated";
      return updates;
    }

    ctx.emitEvent("graph_verifier_rework", {
      node: verifierNodeName,
      attempt: nextRetries,
      violation: joinedV,
    });
    updates[statusKey] = "rework";
    return updates;
  });

  graph.addEdge(options.generatorNode, verifierNodeName);
  graph.addConditionalEdges(verifierNodeName, (state) => {
    const st = String(state[statusKey] ?? "");
    if (st === "passed") return passTarget;
    if (st === "escalated") return escalationTarget ?? END;
    return options.generatorNode;
  });
  return graph;
}

export interface CrossCheckExtraction {
  readonly model_id: string;
  readonly provider: string;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface FieldConflictDiff {
  readonly field: string;
  readonly primary_value: unknown;
  readonly secondary_value: unknown;
}

export interface CrossCheckVerdict {
  readonly matched: boolean;
  readonly verified_payload: Record<string, unknown> | null;
  readonly conflict_diffs: readonly FieldConflictDiff[];
  readonly arithmetic_errors: readonly string[];
  readonly primary_model: string;
  readonly secondary_model: string;
}

export class DualModelCrossCheckVerifier {
  private static valuesMatch(a: unknown, b: unknown, numericTolerance: number): boolean {
    if (typeof a === "boolean" || typeof b === "boolean") {
      return typeof a === typeof b && a === b;
    }
    if (typeof a === "number" && typeof b === "number") {
      return Math.abs(a - b) <= numericTolerance;
    }
    if (a === b) return true;
    if (a && b && typeof a === "object" && typeof b === "object") {
      return JSON.stringify(a) === JSON.stringify(b);
    }
    return false;
  }

  public static compare(
    primary: CrossCheckExtraction,
    secondary: CrossCheckExtraction,
    options: {
      arithmeticCheck?: ((payload: Record<string, unknown>) => string | null) | null;
      numericTolerance?: number;
      requireDistinctProviders?: boolean;
    } = {},
  ): CrossCheckVerdict {
    const requireDistinct = options.requireDistinctProviders ?? true;
    if (
      requireDistinct &&
      primary.provider.trim().toLowerCase() === secondary.provider.trim().toLowerCase()
    ) {
      throw new PolicyDeniedError(
        `Dual-model cross-check requires heterogeneous providers (both used '${primary.provider}').`,
        { ruleId: "SAME_MODEL_FAMILY_FORBIDDEN" },
      );
    }
    const tol = options.numericTolerance ?? 1e-6;
    const arithErrors: string[] = [];
    if (options.arithmeticCheck) {
      const e1 = options.arithmeticCheck({ ...primary.payload });
      if (e1) arithErrors.push(`${primary.model_id}: ${e1}`);
      const e2 = options.arithmeticCheck({ ...secondary.payload });
      if (e2) arithErrors.push(`${secondary.model_id}: ${e2}`);
    }

    const diffs: FieldConflictDiff[] = [];
    const allKeys = Array.from(
      new Set([...Object.keys(primary.payload), ...Object.keys(secondary.payload)]),
    ).sort();
    for (const k of allKeys) {
      const v1 = primary.payload[k];
      const v2 = secondary.payload[k];
      if (!DualModelCrossCheckVerifier.valuesMatch(v1, v2, tol)) {
        diffs.push(Object.freeze({ field: k, primary_value: v1, secondary_value: v2 }));
      }
    }

    const matched = diffs.length === 0 && arithErrors.length === 0;
    return Object.freeze({
      matched,
      verified_payload: matched ? { ...primary.payload } : null,
      conflict_diffs: Object.freeze(diffs),
      arithmetic_errors: Object.freeze(arithErrors),
      primary_model: `${primary.provider}/${primary.model_id}`,
      secondary_model: `${secondary.provider}/${secondary.model_id}`,
    });
  }
}

export type DualExtractorFn = (
  state: Record<string, unknown>,
) => Promise<CrossCheckExtraction> | CrossCheckExtraction;

export function attachDualModelVerificationFlow(
  graph: StateGraph,
  options: {
    sourceNode: string;
    primaryExtractor: DualExtractorFn;
    secondaryExtractor: DualExtractorFn;
    arithmeticCheck?: ((payload: Record<string, unknown>) => string | null) | null;
    numericTolerance?: number;
    requireDistinctProviders?: boolean;
    verifiedKey?: string;
    conflictsKey?: string;
    statusKey?: string;
    nodeName?: string;
    nextNode?: string;
  },
): StateGraph {
  const verifiedKey = options.verifiedKey ?? "verified_extraction";
  const conflictsKey = options.conflictsKey ?? "conflict_diffs";
  const statusKey = options.statusKey ?? "crosscheck_status";
  const nodeName = options.nodeName ?? "dual_model_crosscheck";
  const nextNode = options.nextNode ?? END;

  const registered = graph.nodes;
  if (!registered.has(options.sourceNode)) {
    throw new Error(`sourceNode '${options.sourceNode}' is not registered in StateGraph`);
  }
  if (nextNode !== END && !registered.has(nextNode)) {
    throw new Error(`nextNode '${nextNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [verifiedKey, conflictsKey, statusKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachDualModelVerificationFlow().`,
      );
    }
  }

  const pendingChannelKey = `__dual_model_pending_${nodeName}`;
  const hitlGateNodeName = `${nodeName}_hitl_gate`;
  graph.schema.registerChannelIfMissing(new LastValue(pendingChannelKey, null));

  // Node 1: Dual-model extraction & comparison (no interrupt() side-effect replay!)
  graph.addNode(nodeName, async (state, ctx) => {
    const [primary, secondary] = await Promise.all([
      options.primaryExtractor(state),
      options.secondaryExtractor(state),
    ]);
    const verdict = DualModelCrossCheckVerifier.compare(primary, secondary, {
      arithmeticCheck: options.arithmeticCheck ?? null,
      numericTolerance: options.numericTolerance ?? 1e-6,
      requireDistinctProviders: options.requireDistinctProviders ?? true,
    });
    if (verdict.matched) {
      ctx.emitEvent("dual_model_crosscheck_matched", {
        primary: verdict.primary_model,
        secondary: verdict.secondary_model,
      });
      return {
        [verifiedKey]: verdict.verified_payload,
        [conflictsKey]: [],
        [statusKey]: "matched",
        [pendingChannelKey]: null,
      };
    }

    const diffDicts = verdict.conflict_diffs.map((d) => ({
      field: d.field,
      primary: d.primary_value,
      secondary: d.secondary_value,
    }));
    const payload = {
      primary_model: verdict.primary_model,
      secondary_model: verdict.secondary_model,
      conflict_diffs: diffDicts,
      arithmetic_errors: [...verdict.arithmetic_errors],
      primary_payload: { ...primary.payload },
      secondary_payload: { ...secondary.payload },
    };
    return {
      [verifiedKey]: null,
      [conflictsKey]: diffDicts,
      [statusKey]: "conflict_pending",
      [pendingChannelKey]: payload,
    };
  });

  // Node 2: Zero-side-effect HITL approval gate (first line is ctx.interrupt() on persisted payload)
  graph.addNode(hitlGateNodeName, async (state, ctx) => {
    const rawPending = state[pendingChannelKey];
    const payload =
      rawPending !== null && typeof rawPending === "object" && !Array.isArray(rawPending)
        ? (rawPending as Record<string, unknown>)
        : {};
    const cmd = ctx.interrupt(payload, { actionDigest: sha256Hex(payload) });
    const primaryPayload =
      payload["primary_payload"] !== null &&
      typeof payload["primary_payload"] === "object" &&
      !Array.isArray(payload["primary_payload"])
        ? (payload["primary_payload"] as Record<string, unknown>)
        : {};
    const resolvedPayload =
      cmd.decision === ApprovalDecisionType.EDIT && cmd.edited_arguments
        ? { ...cmd.edited_arguments }
        : cmd.decision === ApprovalDecisionType.APPROVE
          ? { ...primaryPayload }
          : null;
    return {
      [verifiedKey]: resolvedPayload,
      [conflictsKey]: Array.isArray(payload["conflict_diffs"]) ? payload["conflict_diffs"] : [],
      [statusKey]: resolvedPayload !== null ? "resolved_by_hitl" : "rejected",
      [pendingChannelKey]: null,
    };
  });

  graph.addEdge(options.sourceNode, nodeName);
  graph.addConditionalEdges(nodeName, (state) =>
    state[statusKey] === "conflict_pending" ? hitlGateNodeName : nextNode,
  );
  graph.addEdge(hitlGateNodeName, nextNode);
  return graph;
}

export type ExpertRunnerFn = (subState: Record<string, unknown>) => Promise<string> | string;
export type SynthesizerFn = (
  reports: Array<Record<string, unknown>>,
  state: Record<string, unknown>,
) => Promise<string> | string;

export function attachMultiExpertSynthesisFlow(
  graph: StateGraph,
  options: {
    plannerNode: string;
    expertFn: ExpertRunnerFn;
    synthesizerFn: SynthesizerFn;
    tasksKey?: string;
    reportsKey?: string;
    finalAnswerKey?: string;
    citationViolationsKey?: string;
    citationRegistry?: ModelContextHandleRegistry | null;
    requiredQuotesKey?: string | null;
    maxExperts?: number;
    maxReportBytes?: number;
    expertNodeName?: string;
    synthesizerNodeName?: string;
    nextNode?: string;
  },
): StateGraph {
  const tasksKey = options.tasksKey ?? "expert_tasks";
  const reportsKey = options.reportsKey ?? "expert_reports";
  const finalAnswerKey = options.finalAnswerKey ?? "final_answer";
  const citationViolationsKey = options.citationViolationsKey ?? "citation_violations";
  const expertNodeName = options.expertNodeName ?? "sub_expert";
  const synthesizerNodeName = options.synthesizerNodeName ?? "tool_free_synthesizer";
  const nextNode = options.nextNode ?? END;

  const registered = graph.nodes;
  if (!registered.has(options.plannerNode)) {
    throw new Error(`plannerNode '${options.plannerNode}' is not registered in StateGraph`);
  }
  if (nextNode !== END && !registered.has(nextNode)) {
    throw new Error(`nextNode '${nextNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [tasksKey, reportsKey, finalAnswerKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachMultiExpertSynthesisFlow().`,
      );
    }
  }

  const cap = Math.max(1, Math.min(20, Math.trunc(options.maxExperts ?? 20)));
  const byteCap = Math.max(128, Math.trunc(options.maxReportBytes ?? 900));

  graph.addNode(expertNodeName, async (_state, ctx) => {
    const isolatedState: Record<string, unknown> =
      ctx.send_payload && typeof ctx.send_payload === "object"
        ? { ...ctx.send_payload }
        : { executor_id: "expert_unknown", brief: "" };
    const execId = String(isolatedState["executor_id"] ?? "expert_unknown");
    const raw = await options.expertFn(isolatedState);
    const comp = compressSubagentOutput(String(raw), {
      executorId: execId,
      maxBytes: byteCap,
    });
    ctx.emitEvent("sub_expert_completed", {
      executor_id: execId,
      raw_bytes: comp.raw_bytes,
      compressed: comp.compressed,
    });
    return {
      [reportsKey]: [
        {
          executor_id: execId,
          summary: comp.summary,
          raw_bytes: comp.raw_bytes,
          compressed: comp.compressed,
        },
      ],
    };
  });

  graph.addNode(synthesizerNodeName, async (state, ctx) => {
    const reports = Array.isArray(state[reportsKey])
      ? (state[reportsKey] as Array<Record<string, unknown>>)
      : [];
    let answer = String(await options.synthesizerFn(reports, state));
    let violations: string[] = [];
    if (options.citationRegistry) {
      const reqQuotes =
        options.requiredQuotesKey && Array.isArray(state[options.requiredQuotesKey])
          ? (state[options.requiredQuotesKey] as unknown[]).map((q) => String(q))
          : [];
      const [sanitizedText, foundViolations] = VerbatimCitationGate.verifyResponse({
        text: answer,
        registry: options.citationRegistry,
        requiredQuotes: reqQuotes,
      });
      answer = sanitizedText;
      violations = foundViolations;
      if (violations.length > 0) {
        ctx.emitEvent("synthesizer_citation_violations", { violations });
      }
    }
    const updates: Record<string, unknown> = { [finalAnswerKey]: answer };
    if (citationViolationsKey in graph.schema.channels) {
      updates[citationViolationsKey] = violations;
    }
    return updates;
  });

  graph.addConditionalEdges(options.plannerNode, (state) => {
    const rawTasks = state[tasksKey];
    if (!Array.isArray(rawTasks) || rawTasks.length === 0) {
      return synthesizerNodeName;
    }
    if (rawTasks.length > cap) {
      throw new PolicyDeniedError(
        `Multi-expert fan-out count (${rawTasks.length}) exceeds hard cap (${cap}).`,
        { ruleId: "MULTI_EXPERT_CAP_EXCEEDED" },
      );
    }
    return rawTasks.map((item, idx) => {
      const subTask: Record<string, unknown> =
        item && typeof item === "object" && !Array.isArray(item)
          ? { ...(item as Record<string, unknown>) }
          : { brief: String(item) };
      if (!subTask["executor_id"]) subTask["executor_id"] = `expert_${idx + 1}`;
      return new Send(expertNodeName, subTask);
    });
  });

  graph.addEdge(expertNodeName, synthesizerNodeName);
  graph.addEdge(synthesizerNodeName, nextNode);
  return graph;
}

export interface CrystallizedPathRule {
  readonly rule_id: string;
  readonly matcher: (state: Record<string, unknown>) => boolean;
  readonly executor: (state: Record<string, unknown>) => Promise<unknown> | unknown;
  readonly validator?: ((result: unknown) => boolean) | null;
  enabled: boolean;
}

export function createCrystallizedPathRule(input: {
  rule_id: string;
  matcher: (state: Record<string, unknown>) => boolean;
  executor: (state: Record<string, unknown>) => Promise<unknown> | unknown;
  validator?: ((result: unknown) => boolean) | null;
  enabled?: boolean;
}): CrystallizedPathRule {
  return {
    rule_id: input.rule_id,
    matcher: input.matcher,
    executor: input.executor,
    validator: input.validator ?? null,
    enabled: input.enabled ?? true,
  };
}

export class ExplorationCrystallizer {
  private readonly rules = new Map<string, CrystallizedPathRule>();
  public hits = 0;
  public misses = 0;
  public fallbacks = 0;
  public rule_errors = 0;

  public register(rule: CrystallizedPathRule): void {
    this.rules.set(rule.rule_id, rule);
  }

  public setEnabled(ruleId: string, enabled: boolean): boolean {
    const rule = this.rules.get(ruleId);
    if (!rule) return false;
    rule.enabled = Boolean(enabled);
    return true;
  }

  public async tryExecute(
    state: Record<string, unknown>,
  ): Promise<readonly [boolean, string | null, unknown, string]> {
    for (const rule of this.rules.values()) {
      if (!rule.enabled) continue;
      try {
        if (!rule.matcher(state)) continue;
        const result = await rule.executor(state);
        if (rule.validator && !rule.validator(result)) {
          this.fallbacks += 1;
          return [false, rule.rule_id, null, "validator_rejected"];
        }
        this.hits += 1;
        return [true, rule.rule_id, result, "hit"];
      } catch (err) {
        this.rule_errors += 1;
        this.fallbacks += 1;
        const errName = err instanceof Error ? err.name : "Error";
        return [false, rule.rule_id, null, `rule_exception:${errName}`];
      }
    }
    this.misses += 1;
    return [false, null, null, "no_match"];
  }
}

export function attachCrystallizedFastpathFlow(
  graph: StateGraph,
  options: {
    entryNode: string;
    agentFallbackNode: string;
    crystallizer: ExplorationCrystallizer;
    resultKey?: string;
    modeKey?: string;
    fastpathNodeName?: string;
    nextNode?: string;
  },
): StateGraph {
  const resultKey = options.resultKey ?? "answer";
  const modeKey = options.modeKey ?? "execution_mode";
  const fastpathNodeName = options.fastpathNodeName ?? "crystallized_fastpath";
  const nextNode = options.nextNode ?? END;

  const registered = graph.nodes;
  if (!registered.has(options.entryNode)) {
    throw new Error(`entryNode '${options.entryNode}' is not registered in StateGraph`);
  }
  if (!registered.has(options.agentFallbackNode)) {
    throw new Error(
      `agentFallbackNode '${options.agentFallbackNode}' is not registered in StateGraph`,
    );
  }
  if (nextNode !== END && !registered.has(nextNode)) {
    throw new Error(`nextNode '${nextNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [resultKey, modeKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachCrystallizedFastpathFlow().`,
      );
    }
  }

  graph.addNode(fastpathNodeName, async (state, ctx) => {
    const [matched, ruleId, result, reason] = await options.crystallizer.tryExecute(state);
    if (matched) {
      ctx.emitEvent("crystallized_fastpath_hit", {
        rule_id: ruleId,
        tokens_saved: true,
      });
      return {
        [resultKey]: result,
        [modeKey]: `crystallized:${ruleId}`,
      };
    }
    ctx.emitEvent("crystallized_fallback", {
      rule_id: ruleId,
      reason,
    });
    return { [modeKey]: `fallback_agent:${reason}` };
  });

  graph.addConditionalEdges(fastpathNodeName, (state) => {
    const mode = String(state[modeKey] ?? "");
    return mode.startsWith("crystallized:") ? nextNode : options.agentFallbackNode;
  });

  graph.addEdge(options.entryNode, fastpathNodeName);
  return graph;
}

export interface PlanStepItem {
  readonly step_id: string;
  readonly description: string;
  readonly tool_hint?: string;
  readonly status?: "pending" | "completed" | "failed" | "skipped";
  readonly result?: unknown;
}

export type PlanGeneratorFn = (
  state: Record<string, unknown>,
) => Promise<readonly PlanStepItem[]> | readonly PlanStepItem[];

export type PlanStepExecutorFn = (
  step: Record<string, unknown>,
  state: Record<string, unknown>,
) => Promise<unknown> | unknown;

export type PlanReplannerFn = (
  state: Record<string, unknown>,
  steps: Array<Record<string, unknown>>,
) =>
  | Promise<readonly ["continue" | "replan" | "done", string | null, Array<Record<string, unknown>> | null]>
  | readonly ["continue" | "replan" | "done", string | null, Array<Record<string, unknown>> | null];

export function attachPlanAndExecuteFlow(
  graph: StateGraph,
  options: {
    entryNode: string;
    plannerFn: PlanGeneratorFn;
    stepExecutorFn: PlanStepExecutorFn;
    replannerFn?: PlanReplannerFn | null;
    planStepsKey?: string;
    stepIndexKey?: string;
    replanCountKey?: string;
    planStatusKey?: string;
    finalAnswerKey?: string;
    maxPlanSteps?: number;
    maxReplans?: number;
    plannerNodeName?: string;
    executorNodeName?: string;
    replannerNodeName?: string;
    nextNode?: string;
  },
): StateGraph {
  const planStepsKey = options.planStepsKey ?? "plan_steps";
  const stepIndexKey = options.stepIndexKey ?? "plan_step_index";
  const replanCountKey = options.replanCountKey ?? "replan_count";
  const planStatusKey = options.planStatusKey ?? "plan_status";
  const finalAnswerKey = options.finalAnswerKey ?? "answer";
  const plannerNodeName = options.plannerNodeName ?? "plan_generator";
  const executorNodeName = options.executorNodeName ?? "plan_step_executor";
  const replannerNodeName = options.replannerNodeName ?? "plan_replanner";
  const nextNode = options.nextNode ?? END;

  const registered = graph.nodes;
  if (!registered.has(options.entryNode)) {
    throw new Error(`entryNode '${options.entryNode}' is not registered in StateGraph`);
  }
  if (nextNode !== END && !registered.has(nextNode)) {
    throw new Error(`nextNode '${nextNode}' is not registered in StateGraph`);
  }
  for (const reqCh of [planStepsKey, stepIndexKey, replanCountKey, planStatusKey, finalAnswerKey]) {
    if (!(reqCh in graph.schema.channels)) {
      throw new Error(
        `Channel '${reqCh}' must be registered in StateSchema before calling attachPlanAndExecuteFlow().`,
      );
    }
  }

  const stepCap = Math.max(1, Math.trunc(options.maxPlanSteps ?? 8));
  const replanCap = Math.max(0, Math.trunc(options.maxReplans ?? 2));

  graph.addNode(plannerNodeName, async (state, ctx) => {
    const items = [...(await options.plannerFn(state))].slice(0, stepCap);
    const normalized = items.map((item, idx) => ({
      step_id: item.step_id || `step_${idx + 1}`,
      description: item.description || "",
      tool_hint: item.tool_hint ?? "",
      status: item.status ?? "pending",
      result: item.result ?? null,
    }));
    ctx.emitEvent("plan_updated", {
      step_count: normalized.length,
      replan_count: Number(state[replanCountKey] ?? 0),
    });
    return {
      [planStepsKey]: normalized,
      [stepIndexKey]: 0,
      [planStatusKey]: normalized.length > 0 ? "executing" : "completed",
    };
  });

  graph.addNode(executorNodeName, async (state, ctx) => {
    const steps = Array.isArray(state[planStepsKey])
      ? (state[planStepsKey] as Array<Record<string, unknown>>).map((s) => ({ ...s }))
      : [];
    const idx = Math.trunc(Number(state[stepIndexKey] ?? 0));
    if (idx >= steps.length) {
      return { [planStatusKey]: "completed" };
    }
    const current = { ...steps[idx]! };
    try {
      const stepRes = await options.stepExecutorFn(current, state);
      current["status"] = "completed";
      current["result"] = stepRes;
    } catch (err) {
      const errName = err instanceof Error ? err.name : "Error";
      const errMsg = err instanceof Error ? err.message : String(err);
      current["status"] = "failed";
      current["result"] = `ERROR:${errName}:${errMsg}`;
    }
    steps[idx] = current;
    ctx.emitEvent("plan_step_executed", {
      step_id: current["step_id"],
      index: idx,
      status: current["status"],
    });
    return {
      [planStepsKey]: steps,
      [stepIndexKey]: idx + 1,
    };
  });

  graph.addNode(replannerNodeName, async (state, ctx) => {
    const steps = Array.isArray(state[planStepsKey])
      ? (state[planStepsKey] as Array<Record<string, unknown>>).map((s) => ({ ...s }))
      : [];
    const idx = Math.trunc(Number(state[stepIndexKey] ?? 0));
    const replans = Math.trunc(Number(state[replanCountKey] ?? 0));

    if (options.replannerFn) {
      const [action, finalAns, updatedSteps] = await options.replannerFn(state, steps);
      const nextSteps = updatedSteps !== null ? updatedSteps.slice(0, stepCap) : steps;
      if (action === "done") {
        return {
          [planStepsKey]: nextSteps,
          [planStatusKey]: "completed",
          [finalAnswerKey]: finalAns ?? String(state[finalAnswerKey] ?? ""),
        };
      }
      if (action === "replan") {
        if (replans >= replanCap) {
          ctx.emitEvent("plan_replan_limit_reached", { max_replans: replanCap });
          return {
            [planStepsKey]: nextSteps,
            [planStatusKey]: "limit_reached",
            [finalAnswerKey]:
              finalAns ?? "Plan replan cap reached; returning best-effort result.",
          };
        }
        return {
          [planStepsKey]: nextSteps,
          [replanCountKey]: replans + 1,
          [planStatusKey]: "replanning",
        };
      }
      if (idx >= nextSteps.length || idx >= stepCap) {
        const summary =
          finalAns ??
          nextSteps
            .filter((s) => s["result"] != null)
            .map((s) => String(s["result"]))
            .join("\n");
        return {
          [planStepsKey]: nextSteps,
          [planStatusKey]: "completed",
          [finalAnswerKey]: summary,
        };
      }
      return {
        [planStepsKey]: nextSteps,
        [planStatusKey]: "executing",
      };
    }

    if (idx >= steps.length || idx >= stepCap) {
      const summary = steps
        .filter((s) => s["result"] != null)
        .map((s) => String(s["result"]))
        .join("\n");
      return {
        [planStatusKey]: "completed",
        [finalAnswerKey]: summary,
      };
    }
    return { [planStatusKey]: "executing" };
  });

  graph.addEdge(options.entryNode, plannerNodeName);
  graph.addConditionalEdges(plannerNodeName, (state) => {
    const steps = Array.isArray(state[planStepsKey]) ? state[planStepsKey] : [];
    return steps.length > 0 ? executorNodeName : nextNode;
  });
  graph.addEdge(executorNodeName, replannerNodeName);
  graph.addConditionalEdges(replannerNodeName, (state) => {
    const status = String(state[planStatusKey] ?? "");
    if (status === "replanning") return plannerNodeName;
    if (status === "executing") return executorNodeName;
    return nextNode;
  });
  return graph;
}

export interface TrajectoryObservation {
  readonly intent_signature: string;
  readonly node_sequence: readonly string[];
  readonly tool_sequence?: readonly string[];
  readonly succeeded?: boolean;
  readonly tokens_used?: number;
  readonly latency_ms?: number;
}

export interface CrystallizationCandidate {
  readonly intent_signature: string;
  readonly canonical_node_sequence: readonly string[];
  readonly canonical_tool_sequence: readonly string[];
  readonly sample_count: number;
  readonly success_rate: number;
  readonly consistency_ratio: number;
  readonly avg_tokens_saved: number;
  readonly estimated_total_tokens_saved: number;
  readonly recommended_tier: "0_token_rule" | "l1_deterministic_chain";
}

export class CrystallizationCandidateMiner {
  public static mine(
    observations: readonly TrajectoryObservation[],
    options: {
      minSamples?: number;
      minSuccessRate?: number;
      minConsistency?: number;
    } = {},
  ): CrystallizationCandidate[] {
    const minSamples = Math.max(1, Math.trunc(options.minSamples ?? 5));
    const minSuccessRate = options.minSuccessRate ?? 0.95;
    const minConsistency = options.minConsistency ?? 0.85;

    const grouped = new Map<string, TrajectoryObservation[]>();
    for (const obs of observations) {
      const sig = obs.intent_signature.trim();
      if (!sig) continue;
      const bucket = grouped.get(sig) ?? [];
      bucket.push(obs);
      grouped.set(sig, bucket);
    }

    const candidates: CrystallizationCandidate[] = [];
    for (const [sig, items] of grouped.entries()) {
      const total = items.length;
      if (total < minSamples) continue;
      const succeeded = items.filter((o) => o.succeeded !== false);
      const successRate = succeeded.length / total;
      if (successRate < minSuccessRate || succeeded.length === 0) continue;

      const pathGroups = new Map<
        string,
        { nodes: readonly string[]; tools: readonly string[]; items: TrajectoryObservation[] }
      >();
      for (const o of succeeded) {
        const nodes = [...o.node_sequence];
        const tools = [...(o.tool_sequence ?? [])];
        const key = JSON.stringify([nodes, tools]);
        const entry = pathGroups.get(key) ?? { nodes, tools, items: [] };
        entry.items.push(o);
        pathGroups.set(key, entry);
      }

      let best: { nodes: readonly string[]; tools: readonly string[]; items: TrajectoryObservation[] } | null = null;
      let bestTokens = -1;
      for (const entry of pathGroups.values()) {
        const toks = entry.items.reduce((acc, x) => acc + Math.max(0, x.tokens_used ?? 0), 0);
        if (
          best === null ||
          entry.items.length > best.items.length ||
          (entry.items.length === best.items.length && toks > bestTokens)
        ) {
          best = entry;
          bestTokens = toks;
        }
      }
      if (!best) continue;
      const consistency = best.items.length / succeeded.length;
      if (consistency < minConsistency) continue;

      const avgTokens = bestTokens / best.items.length;
      const recTier: "0_token_rule" | "l1_deterministic_chain" =
        best.tools.length === 0 ? "0_token_rule" : "l1_deterministic_chain";

      candidates.push(
        Object.freeze({
          intent_signature: sig,
          canonical_node_sequence: Object.freeze([...best.nodes]),
          canonical_tool_sequence: Object.freeze([...best.tools]),
          sample_count: total,
          success_rate: Number(successRate.toFixed(4)),
          consistency_ratio: Number(consistency.toFixed(4)),
          avg_tokens_saved: Number(avgTokens.toFixed(2)),
          estimated_total_tokens_saved: bestTokens,
          recommended_tier: recTier,
        }),
      );
    }

    candidates.sort((a, b) => {
      if (b.estimated_total_tokens_saved !== a.estimated_total_tokens_saved) {
        return b.estimated_total_tokens_saved - a.estimated_total_tokens_saved;
      }
      if (b.sample_count !== a.sample_count) return b.sample_count - a.sample_count;
      return a.intent_signature.localeCompare(b.intent_signature);
    });
    return candidates;
  }
}
