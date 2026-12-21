import { NextRequest, NextResponse } from "next/server";
import { ApprovalSubmitRequestSchema, type ApprovalDecision } from "@/shared/crypto-types";
import type { BackendKind } from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import {
  buildNormalizedApprovalResumeRequest,
  doesBackendSupportEditAndApprove,
} from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const VALID_BACKENDS: ReadonlySet<string> = new Set<BackendKind>([
  "meowrag",
  "meowwiki",
  "meowflow",
  "meowharness",
  "meowgate",
  "meowvoice",
  "meowhub",
  "agui_external",
]);

const DISPATCHABLE_BACKENDS: ReadonlySet<string> = new Set([
  "meowflow",
  "meowharness",
  "meowvoice",
  "meowhub",
]);

function mapDecisionForUpstream(
  decision: Exclude<ApprovalDecision, "clarify">,
): "approved" | "edit_and_approve" | "rejected" | "respond" {
  switch (decision) {
    case "approve":
      return "approved";
    case "edit_and_approve":
      return "edit_and_approve";
    case "reject":
      return "rejected";
    case "respond":
      return "respond";
    default: {
      const _exhaustive: never = decision;
      throw new Error(`Unsupported upstream approval decision: ${String(_exhaustive)}`);
    }
  }
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ ticketId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const { ticketId } = await context.params;
  const rawBody = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  const parsed = ApprovalSubmitRequestSchema.safeParse({
    ...(rawBody ?? {}),
    ticketId,
  });
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_APPROVAL_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const runtimeSvc = getConsoleRuntime();
  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));

  const existingTicket = runtimeSvc.approvals.getTicket(parsed.data.ticketId, principal.tenantId);
  const preResumeDispatchCtx = runtimeSvc.approvals.getDispatchContext(
    parsed.data.ticketId,
    principal.tenantId,
  );

  // P0-5: Fail-closed BEFORE signing/committing if `edit_and_approve` targets a backend that does NOT support arg mutation!
  if (
    parsed.data.decision === "edit_and_approve" &&
    existingTicket &&
    !doesBackendSupportEditAndApprove(existingTicket.backend)
  ) {
    return NextResponse.json(
      {
        ok: false,
        code: "EDIT_AND_APPROVE_UNSUPPORTED",
        message: `Backend '${existingTicket.backend}' does not support edit_and_approve argument mutation; reject and re-propose with updated arguments instead.`,
        ticket: existingTicket,
      },
      { status: 400 },
    );
  }

  // P0-1: `clarify` NEVER executes, NEVER signs Ed25519 receipts, and NEVER dispatches "approved" upstream!
  if (parsed.data.decision === "clarify") {
    const clarifyRes = runtimeSvc.approvals.resumeApproval({
      request: parsed.data,
      approver: {
        tenantId: principal.tenantId,
        userId: principal.userId,
        roles: principal.roles,
      },
      ops,
      commitMode: "atomic",
    });
    if (!clarifyRes.ok) {
      return NextResponse.json(clarifyRes, { status: clarifyRes.status });
    }
    const ticketBackend: BackendKind = VALID_BACKENDS.has(clarifyRes.ticket.backend)
      ? (clarifyRes.ticket.backend as BackendKind)
      : "meowflow";
    return NextResponse.json(
      {
        ...clarifyRes,
        backendDispatch: { dispatched: false, backend: ticketBackend, ok: true },
      },
      { status: clarifyRes.status },
    );
  }

  const willDispatchUpstream =
    existingTicket !== null &&
    existingTicket.status === "PENDING" &&
    DISPATCHABLE_BACKENDS.has(existingTicket.backend);

  // P0-5: Validate provisionally BEFORE committing terminal EXECUTED receipts when upstream dispatch is required!
  const result = runtimeSvc.approvals.resumeApproval({
    request: parsed.data,
    approver: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      roles: principal.roles,
    },
    ops,
    commitMode: willDispatchUpstream ? "provisional" : "atomic",
  });

  if (!result.ok) {
    return NextResponse.json(result, { status: result.status });
  }

  const ticketBackend: BackendKind = VALID_BACKENDS.has(result.ticket.backend)
    ? (result.ticket.backend as BackendKind)
    : "meowflow";
  const activeRun = runtimeSvc.getActiveRun(result.ticket.runId, principal.tenantId);
  const runMeta = runtimeSvc.getRunMetadata(result.ticket.runId, principal.tenantId);
  const remoteRunId = activeRun?.remoteRunId ?? runMeta?.remoteRunId ?? result.ticket.runId;

  let finalTicket = result.ticket;
  let finalExecutionOutcome = result.executionOutcome;
  let backendDispatch: {
    readonly dispatched: boolean;
    readonly backend: string;
    readonly url?: string;
    readonly ok: boolean;
    readonly status?: number;
    readonly error?: string;
  } = { dispatched: false, backend: ticketBackend, ok: true };

  if (willDispatchUpstream) {
    const decision = parsed.data.decision;
    let dispatchReq: ReturnType<typeof buildNormalizedApprovalResumeRequest>;
    try {
      dispatchReq = buildNormalizedApprovalResumeRequest({
        backend: result.ticket.backend,
        remoteRunId,
        ticketId: result.ticket.ticketId,
        decision: mapDecisionForUpstream(decision),
        hmacChallenge: parsed.data.hmacChallenge,
        reason: parsed.data.reason,
        responseText: parsed.data.responseText,
        editedArgs: decision === "edit_and_approve" ? result.effectiveArgs : undefined,
        updatedActionDigest: decision === "edit_and_approve" ? result.effectiveDigest : undefined,
        expectedPlanHash: parsed.data.expectedPlanHash ?? preResumeDispatchCtx?.planHash,
        remoteHmacChallenge: preResumeDispatchCtx?.remoteHmacChallenge,
        remoteHmacSignature: preResumeDispatchCtx?.remoteHmacSignature,
        tenantId: preResumeDispatchCtx?.remoteTenantId ?? result.ticket.tenantId,
        toolName: result.ticket.toolName,
        toolCallId: preResumeDispatchCtx?.remoteToolCallId,
        args: result.effectiveArgs ?? preResumeDispatchCtx?.rawProposedArgs,
        inputDigest: preResumeDispatchCtx?.remoteInputDigest,
        actionDigest: result.effectiveDigest ?? preResumeDispatchCtx?.remoteActionDigest,
        expectedVersion: preResumeDispatchCtx?.expectedVersion,
        policyVersion: preResumeDispatchCtx?.remotePolicyVersion,
        assignmentVersion: preResumeDispatchCtx?.assignmentVersion,
        expiresAt: preResumeDispatchCtx?.expiresAt,
      });
    } catch (err) {
      runtimeSvc.approvals.releaseProvisionalInFlight(result.ticket.ticketId);
      return NextResponse.json(
        {
          ok: false,
          code: "EDIT_AND_APPROVE_UNSUPPORTED",
          message: err instanceof Error ? err.message : "Unsupported approval dispatch request.",
          ticket: result.ticket,
        },
        { status: 400 },
      );
    }

    if (dispatchReq) {
      try {
        const upstream = await fetch(dispatchReq.url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(dispatchReq.backend, principal, trace.traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(dispatchReq.body),
          redirect: "error",
          signal: AbortSignal.timeout(3000),
        });
        if (!upstream.ok) {
          const errText = await upstream.text().catch(() => "");
          const updatedTicket =
            runtimeSvc.approvals.markIndeterminate(
              result.ticket.ticketId,
              `Backend ${dispatchReq.backend} returned HTTP ${upstream.status}: ${errText.slice(0, 180)}`,
              {
                attemptedDecision: decision,
                provisionalHumanReceipt: result.humanReceipt,
                provisionalAgentReceipt: result.agentReceipt,
                effectiveArgs: result.effectiveArgs,
                effectiveDigest: result.effectiveDigest,
              },
            ) ?? result.ticket;
          return NextResponse.json(
            {
              ok: false,
              code: "BACKEND_RESUME_FAILED",
              message: `Upstream ${dispatchReq.backend} rejected approval resume (HTTP ${upstream.status}).`,
              ticket: updatedTicket,
              backendDispatch: {
                dispatched: true,
                backend: dispatchReq.backend,
                url: dispatchReq.url,
                ok: false,
                status: upstream.status,
                error: errText.slice(0, 180),
              },
            },
            { status: 502 },
          );
        }
        backendDispatch = {
          dispatched: true,
          backend: dispatchReq.backend,
          url: dispatchReq.url,
          ok: true,
          status: upstream.status,
        };
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : "CONNECTION_FAILED";
        const updatedTicket =
          runtimeSvc.approvals.markIndeterminate(
            result.ticket.ticketId,
            `Backend ${dispatchReq.backend} unreachable during resume: ${errMsg}`,
            {
              attemptedDecision: decision,
              provisionalHumanReceipt: result.humanReceipt,
              provisionalAgentReceipt: result.agentReceipt,
              effectiveArgs: result.effectiveArgs,
              effectiveDigest: result.effectiveDigest,
            },
          ) ?? result.ticket;
        return NextResponse.json(
          {
            ok: false,
            code: "BACKEND_UNREACHABLE",
            message: `Upstream ${dispatchReq.backend} unreachable during approval resume: ${errMsg}`,
            ticket: updatedTicket,
            backendDispatch: {
              dispatched: true,
              backend: dispatchReq.backend,
              url: dispatchReq.url,
              ok: false,
              error: errMsg,
            },
          },
          { status: 502 },
        );
      }
    }

    // Commit terminal status & Ed25519 receipts to `auditChain` ONLY after upstream confirmed!
    finalTicket =
      runtimeSvc.approvals.commitProvisionalResolution(result.ticket.ticketId, {
        decision,
        humanReceipt: result.humanReceipt,
        agentReceipt: result.agentReceipt,
        effectiveArgs: result.effectiveArgs,
        effectiveDigest: result.effectiveDigest,
      }) ?? result.ticket;

    if (decision === "approve" || decision === "edit_and_approve") {
      finalExecutionOutcome = {
        ...(result.executionOutcome ?? {}),
        committed: true,
        provisional: false,
      };
    }
  }

  runtimeSvc.eventLog.append({
    runId: finalTicket.runId,
    sessionId: finalTicket.sessionId,
    backend: ticketBackend,
    type: "approval_resolved",
    payload: {
      ticketId: finalTicket.ticketId,
      status: finalTicket.status,
      approverId: principal.userId,
      decision: parsed.data.decision,
      backend: ticketBackend,
      responseText:
        parsed.data.decision === "respond"
          ? parsed.data.responseText ?? parsed.data.reason
          : undefined,
      humanReceiptId: result.humanReceipt?.receiptId,
      agentReceiptId: result.agentReceipt?.receiptId,
    },
    traceparent: trace.traceparent,
    tenantId: principal.tenantId,
    ownerId: principal.userId,
  });

  if (parsed.data.decision === "reject") {
    runtimeSvc.telemetry.recordFeedback({
      traceId: trace.traceId,
      runId: finalTicket.runId,
      tenantId: principal.tenantId,
      kind: "approval_rejection",
      score: 0,
      reason: parsed.data.reason || "Operator rejected high-risk action",
    });
  }

  return NextResponse.json(
    {
      ...result,
      provisional: false,
      ticket: finalTicket,
      executionOutcome: finalExecutionOutcome,
      backendDispatch,
    },
    { status: result.status },
  );
}
