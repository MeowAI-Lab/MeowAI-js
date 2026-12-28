/**
 * Zero-side-effect interrupt() gate, 4 HITL resume decisions, and Time-Travel drift guard.
 */

import { MeowFlowError, WorkflowBlockedError } from "../domain/errors.js";
import type { ApprovalDecisionType } from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";

export class ZeroSideEffectGateViolationError extends MeowFlowError {
  public constructor(nodeName: string, sideEffectCount: number) {
    super(
      `Node '${nodeName}' called interrupt() after ${sideEffectCount} side effect(s); ` +
        "place interrupt() on line 1 of a zero-side-effect gate node.",
      {
        errorCode: "INTERRUPT_AFTER_SIDE_EFFECT",
        hint: "Split side effects into a downstream idempotent node after the approval gate.",
        retryable: false,
      },
    );
  }
}

export class InterruptSignal extends Error {
  public readonly payload: Record<string, unknown>;
  public readonly ticket_id: string;
  public readonly action_digest: string;
  public readonly assignment_version: number;
  public readonly plan_hash: string | null;
  public readonly parallel_interrupts: readonly Record<string, unknown>[] | null;

  public constructor(options: {
    payload: Record<string, unknown>;
    ticketId: string;
    actionDigest: string;
    assignmentVersion?: number;
    planHash?: string | null;
    parallelInterrupts?: readonly Record<string, unknown>[] | null;
  }) {
    super(`InterruptSignal(${options.ticketId})`);
    this.name = "InterruptSignal";
    this.payload = { ...options.payload };
    this.ticket_id = options.ticketId;
    this.action_digest = options.actionDigest;
    const rawVer = options.assignmentVersion ?? 1;
    this.assignment_version = Number.isFinite(rawVer) ? Math.max(1, Math.trunc(rawVer)) : 1;
    this.plan_hash = options.planHash ?? options.actionDigest;
    this.parallel_interrupts =
      options.parallelInterrupts && options.parallelInterrupts.length > 0
        ? options.parallelInterrupts.map((entry) => structuredClone(entry))
        : null;
  }
}

export interface ResumeCommand {
  readonly ticket_id: string;
  readonly decision: ApprovalDecisionType;
  readonly approver_id: string;
  readonly edited_arguments: Record<string, unknown> | null;
  readonly response_text: string | null;
  readonly reason: string;
  readonly assignment_version: number;
}

export function createResumeCommand(input: {
  ticket_id: string;
  decision: ApprovalDecisionType;
  approver_id?: string;
  edited_arguments?: Record<string, unknown> | null;
  response_text?: string | null;
  reason?: string;
  assignment_version?: number;
}): ResumeCommand {
  return Object.freeze({
    ticket_id: input.ticket_id,
    decision: input.decision,
    approver_id: input.approver_id ?? "operator",
    edited_arguments: input.edited_arguments ? { ...input.edited_arguments } : null,
    response_text: input.response_text ?? null,
    reason: input.reason ?? "",
    assignment_version: input.assignment_version ?? 1,
  });
}

export class TimeTravelGuard {
  public static computeTopologyHash(options: {
    nodes: readonly string[];
    edges: ReadonlyArray<readonly [string, string]>;
    conditionalSources: readonly string[];
    joinEdges?: ReadonlyArray<readonly [readonly string[], string]> | null;
  }): string {
    const canonical: Record<string, unknown> = {
      nodes: [...options.nodes].sort(),
      edges: options.edges
        .map(([a, b]) => [a, b])
        .sort((x, y) =>
          x[0]! < y[0]! ? -1 : x[0]! > y[0]! ? 1 : x[1]! < y[1]! ? -1 : x[1]! > y[1]! ? 1 : 0,
        ),
      conditional_sources: [...options.conditionalSources].sort(),
    };
    if (options.joinEdges && options.joinEdges.length > 0) {
      canonical["join_edges"] = options.joinEdges
        .map(([srcs, dst]) => [[...srcs].sort(), dst] as const)
        .sort((x, y) => {
          const kx = `${x[0].join(",")}->${x[1]}`;
          const ky = `${y[0].join(",")}->${y[1]}`;
          return kx < ky ? -1 : kx > ky ? 1 : 0;
        });
    }
    return sha256Hex(canonical);
  }

  public static assertTimeTravelMatchesSnapshot(options: {
    currentTopologyHash: string;
    snapshotTopologyHash: string;
    lineageBlocked: boolean;
    threadId: string;
  }): void {
    if (options.lineageBlocked) {
      throw new WorkflowBlockedError(
        `Cannot time-travel or fork thread '${options.threadId}' because its side-effect lineage is blocked`,
      );
    }
    if (options.currentTopologyHash !== options.snapshotTopologyHash) {
      throw new WorkflowBlockedError(
        `Time-travel rejected for thread '${options.threadId}': graph topology drifted ` +
          `(snapshot=${options.snapshotTopologyHash.slice(0, 12)}, current=${options.currentTopologyHash.slice(0, 12)})`,
      );
    }
  }
}
