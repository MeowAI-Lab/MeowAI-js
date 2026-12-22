import { randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { ApprovalSubmitRequestSchema, type ApprovalDecision } from "@/shared/crypto-types";
import type { BackendKind } from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
  type SessionPrincipal,
} from "@/server/auth/session";
import {
  buildNormalizedApprovalResumeRequest,
  buildNormalizedStreamUrl,
  doesBackendSupportEditAndApprove,
  doesBackendSupportRespond,
  normalizeBackendSseFrame,
  queryRemoteApprovalReconciliationStatus,
  type RealBackendKind,
  type RemoteReconciliationResult,
} from "@/server/adapters/backend-adapters";
import { computeVoiceActionDigest } from "@/server/crypto/receipts";
import { getConsoleRuntime, type ConsoleRuntime } from "@/server/runtime";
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

function getResumeTimeoutMs(): number {
  const raw = Number(process.env.MEOWCONSOLE_RESUME_TIMEOUT_MS ?? 30_000);
  return Number.isFinite(raw) && raw > 0 ? raw : 30_000;
}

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

function readNonEmptyString(val: unknown): string {
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : "";
}

function extractResumedText(data: Record<string, unknown> | null): string {
  if (!data) return "";
  for (const key of ["answer", "final_output", "response_text", "spoken_text"] as const) {
    const candidate = readNonEmptyString(data[key]);
    if (candidate) return candidate;
  }
  const sopResult = data.sop_result;
  if (typeof sopResult === "string" && sopResult.trim()) {
    return sopResult.trim();
  }
  if (sopResult && typeof sopResult === "object" && !Array.isArray(sopResult)) {
    const obj = sopResult as Record<string, unknown>;
    for (const key of ["answer", "summary", "final_output", "response_text", "message"] as const) {
      const candidate = readNonEmptyString(obj[key]);
      if (candidate) return candidate;
    }
  }
  const flowResult = data.flow_result;
  if (flowResult && typeof flowResult === "object" && !Array.isArray(flowResult)) {
    const obj = flowResult as Record<string, unknown>;
    for (const key of ["summary", "answer", "final_output", "response_text", "message"] as const) {
      const candidate = readNonEmptyString(obj[key]);
      if (candidate) return candidate;
    }
  }
  return "";
}

function consumeResumedSseInBackground(params: {
  readonly runtimeSvc: ConsoleRuntime;
  readonly backend: RealBackendKind;
  readonly remoteRunId: string;
  readonly runId: string;
  readonly sessionId: string;
  readonly principal: SessionPrincipal;
  readonly ownerId: string;
  readonly traceId: string;
  readonly traceparent: string;
}): void {
  const { runtimeSvc, backend, remoteRunId, runId, sessionId, principal, ownerId, traceId, traceparent } = params;
  void (async () => {
    let accumulatedText = "";
    try {
      const streamUrl = buildNormalizedStreamUrl(backend, remoteRunId);
      const res = await fetch(streamUrl, {
        method: "GET",
        headers: {
          ...buildBackendAuthHeaders(backend, principal, traceparent),
          Accept: "text/event-stream",
        },
        redirect: "error",
        signal: AbortSignal.timeout(120_000),
      });
      if (!res.ok || !res.body) {
        throw new Error(`Post-approval stream ${streamUrl} failed with HTTP ${res.status}`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let curEvent = "message";
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += decoder.decode(value, { stream: true });
          const lines = buf.split("\n");
          buf = lines.pop() ?? "";
          for (const ln of lines) {
            const trimmed = ln.trimEnd();
            if (trimmed === "") {
              curEvent = "message";
              continue;
            }
            if (trimmed.startsWith("event:")) {
              curEvent = trimmed.slice(6).trim() || "message";
              continue;
            }
            if (trimmed.startsWith("data:")) {
              const payloadStr = trimmed.slice(5).trim();
              if (!payloadStr || payloadStr === "[DONE]") continue;
              let rawJson: Record<string, unknown>;
              try {
                const parsed = JSON.parse(payloadStr) as unknown;
                if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
                rawJson = parsed as Record<string, unknown>;
              } catch {
                continue;
              }
              const norm = normalizeBackendSseFrame({
                backend,
                eventName: curEvent,
                rawData: rawJson,
              });
              if (norm.type === "text_delta" && typeof norm.payload.delta === "string") {
                accumulatedText += norm.payload.delta;
              }
              runtimeSvc.eventLog.append({
                runId,
                sessionId,
                backend,
                type: norm.type,
                payload: norm.payload,
                traceparent,
                tenantId: principal.tenantId,
                ownerId,
              });
            }
          }
        }
      } finally {
        reader.releaseLock();
      }
      if (accumulatedText.trim()) {
        runtimeSvc.appendRunAssistantMessage(principal.tenantId, sessionId, {
          id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
          role: "assistant",
          createdAt: new Date().toISOString(),
          runId,
          backend,
          traceId,
          parts: [{ type: "text", partId: `txt_${runId}_resumed`, text: accumulatedText.trim(), phase: "final" }],
          citations: [],
          conflicts: [],
          finishReason: "stop",
          refused: false,
          reasoningOnlyEmptyAnswer: false,
          needsHumanVerification: false,
          degradedBadges: [],
        });
      }
      if (!runtimeSvc.eventLog.isTerminal(runId)) {
        runtimeSvc.eventLog.append({
          runId,
          sessionId,
          backend,
          type: "run_completed",
          payload: { finishReason: "stop", reason: "resumed_stream_complete" },
          traceparent,
          tenantId: principal.tenantId,
          ownerId,
        });
      }
    } catch (err) {
      if (!runtimeSvc.eventLog.isTerminal(runId)) {
        runtimeSvc.eventLog.append({
          runId,
          sessionId,
          backend,
          type: "run_error",
          payload: {
            finishReason: "error",
            errorCode: "POST_APPROVAL_STREAM_FAILED",
            message: err instanceof Error ? err.message : "Post-approval stream failed.",
          },
          traceparent,
          tenantId: principal.tenantId,
          ownerId,
        });
      }
    } finally {
      runtimeSvc.finishActiveRun(runId);
    }
  })();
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

  // MCP Apps reverse-tool tickets and explicitly tagged local-only tickets NEVER dispatch to external backends!
  const isLocalOnly =
    Boolean(preResumeDispatchCtx?.localOnly) ||
    existingTicket?.backend === "mcp_app" ||
    existingTicket?.actionType === "mcp_app_reverse_tool" ||
    (existingTicket?.runId.startsWith("run_mcpapp_") ?? false);

  // P0-5: Fail-closed BEFORE signing/committing if `edit_and_approve` targets a backend that does NOT support arg mutation!
  if (
    parsed.data.decision === "edit_and_approve" &&
    existingTicket &&
    !isLocalOnly &&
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

  // Fail-closed BEFORE signing/dispatching if `respond` targets binary-only backends (MeowVoice/MeowHub)
  // so we NEVER send `rejected` upstream while misrecording `RESPONDED_BY_HUMAN` locally!
  if (
    parsed.data.decision === "respond" &&
    existingTicket &&
    existingTicket.status === "PENDING" &&
    !isLocalOnly &&
    DISPATCHABLE_BACKENDS.has(existingTicket.backend) &&
    !doesBackendSupportRespond(existingTicket.backend)
  ) {
    return NextResponse.json(
      {
        ok: false,
        code: "RESPOND_UNSUPPORTED",
        message: `Backend '${existingTicket.backend}' only supports approve/reject and does not natively support 'respond'. Use 'reject' to decline without misrecording RESPONDED_BY_HUMAN.`,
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

  // Honest EMILIA Reconciliation: query the remote backend status before reconciling indeterminate dispatchable tickets!
  let remoteReconciliation: RemoteReconciliationResult | undefined;
  if (
    existingTicket &&
    existingTicket.status === "INDETERMINATE_RECONCILE_REQUIRED" &&
    parsed.data.reconcileAction === "verify_remote_status" &&
    !isLocalOnly &&
    DISPATCHABLE_BACKENDS.has(existingTicket.backend)
  ) {
    const activeRunForReconcile = runtimeSvc.getActiveRun(existingTicket.runId, principal.tenantId);
    const runMetaForReconcile = runtimeSvc.getRunMetadata(existingTicket.runId, principal.tenantId);
    const remoteRunIdForReconcile =
      activeRunForReconcile?.remoteRunId ?? runMetaForReconcile?.remoteRunId ?? existingTicket.runId;
    remoteReconciliation = await queryRemoteApprovalReconciliationStatus({
      backend: existingTicket.backend as RealBackendKind,
      remoteRunId: remoteRunIdForReconcile,
      ticketId: existingTicket.ticketId,
      principal,
      traceparent: trace.traceparent,
    });
  }

  const willDispatchUpstream =
    !isLocalOnly &&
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
    remoteReconciliation,
  });

  if (!result.ok) {
    return NextResponse.json(result, { status: result.status });
  }

  const ticketBackend: BackendKind = VALID_BACKENDS.has(result.ticket.backend)
    ? (result.ticket.backend as BackendKind)
    : "meowharness";
  const activeRun = runtimeSvc.getActiveRun(result.ticket.runId, principal.tenantId);
  const runMeta = runtimeSvc.getRunMetadata(result.ticket.runId, principal.tenantId);
  const remoteRunId = activeRun?.remoteRunId ?? runMeta?.remoteRunId ?? result.ticket.runId;
  const runOwnerId = activeRun?.ownerId ?? runMeta?.ownerId ?? principal.userId;

  let finalTicket = result.ticket;
  let finalExecutionOutcome = result.executionOutcome;
  let upstreamData: Record<string, unknown> | null = null;
  let dispatchedBackend: RealBackendKind | null = null;
  let backendDispatch: {
    readonly dispatched: boolean;
    readonly backend: string;
    readonly url?: string;
    readonly ok: boolean;
    readonly status?: number;
    readonly error?: string;
  } = { dispatched: false, backend: isLocalOnly ? result.ticket.backend : ticketBackend, ok: true };

  if (willDispatchUpstream) {
    const decision = parsed.data.decision;
    // P0-2: For MeowVoice & MeowHub, ALWAYS preserve `remoteActionDigest` or compute `{ tool_name, args }` digest!
    // NEVER overwrite `remoteActionDigest` with Console's internal `{ tool_name, target, arguments }` digest!
    const upstreamActionDigest =
      result.ticket.backend === "meowvoice" || result.ticket.backend === "meowhub"
        ? decision === "edit_and_approve"
          ? computeVoiceActionDigest(result.ticket.toolName, result.effectiveArgs)
          : (preResumeDispatchCtx?.remoteActionDigest ??
            computeVoiceActionDigest(result.ticket.toolName, preResumeDispatchCtx?.rawProposedArgs))
        : decision === "edit_and_approve"
          ? result.effectiveDigest
          : (preResumeDispatchCtx?.remoteActionDigest ?? result.effectiveDigest);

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
        updatedActionDigest: decision === "edit_and_approve" ? upstreamActionDigest : undefined,
        expectedPlanHash: parsed.data.expectedPlanHash ?? preResumeDispatchCtx?.planHash,
        remoteHmacChallenge: preResumeDispatchCtx?.remoteHmacChallenge,
        remoteHmacSignature: preResumeDispatchCtx?.remoteHmacSignature,
        tenantId: preResumeDispatchCtx?.remoteTenantId ?? result.ticket.tenantId,
        toolName: result.ticket.toolName,
        toolCallId: preResumeDispatchCtx?.remoteToolCallId,
        args: result.effectiveArgs ?? preResumeDispatchCtx?.rawProposedArgs,
        inputDigest: preResumeDispatchCtx?.remoteInputDigest,
        actionDigest: upstreamActionDigest,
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
      dispatchedBackend = dispatchReq.backend;
      try {
        const upstream = await fetch(dispatchReq.url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(dispatchReq.backend, principal, trace.traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(dispatchReq.body),
          redirect: "error",
          signal: AbortSignal.timeout(getResumeTimeoutMs()),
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
        const parsedUpstream = (await upstream.json().catch(() => null)) as unknown;
        if (parsedUpstream && typeof parsedUpstream === "object" && !Array.isArray(parsedUpstream)) {
          upstreamData = parsedUpstream as Record<string, unknown>;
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
        ...(upstreamData ? { upstreamResponse: upstreamData } : {}),
      };
    } else if (upstreamData) {
      finalExecutionOutcome = {
        ...(result.executionOutcome ?? {}),
        upstreamResponse: upstreamData,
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
    ownerId: runOwnerId,
  });

  // Post-approval SSE settlement: emit resumed text delta + terminal event + release activeRuns!
  const resumedText =
    extractResumedText(upstreamData) ||
    (parsed.data.decision === "respond"
      ? (parsed.data.responseText ?? parsed.data.reason ?? "").trim()
      : "");

  if (resumedText) {
    runtimeSvc.eventLog.append({
      runId: finalTicket.runId,
      sessionId: finalTicket.sessionId,
      backend: ticketBackend,
      type: "text_delta",
      payload: {
        partId: `txt_${finalTicket.runId}_resumed`,
        delta: resumedText,
      },
      traceparent: trace.traceparent,
      tenantId: principal.tenantId,
      ownerId: runOwnerId,
    });
    runtimeSvc.appendRunAssistantMessage(principal.tenantId, finalTicket.sessionId, {
      id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
      role: "assistant",
      createdAt: new Date().toISOString(),
      runId: finalTicket.runId,
      backend: ticketBackend,
      traceId: trace.traceId,
      parts: [
        {
          type: "text",
          partId: `txt_${finalTicket.runId}_resumed`,
          text: resumedText,
          phase: "final",
        },
      ],
      citations: [],
      conflicts: [],
      finishReason: "stop",
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    });
  }

  const upstreamStatus =
    typeof upstreamData?.status === "string" ? upstreamData.status.trim().toLowerCase() : "";
  const hasChainedInterrupt =
    upstreamStatus === "interrupted" ||
    upstreamStatus === "awaiting_approval" ||
    (upstreamData?.pending_interrupt !== undefined && upstreamData?.pending_interrupt !== null);
  const isStillRunning =
    upstreamStatus === "running" ||
    upstreamStatus === "in_progress" ||
    upstreamStatus === "queued";

  if (willDispatchUpstream && dispatchedBackend && isStillRunning) {
    consumeResumedSseInBackground({
      runtimeSvc,
      backend: dispatchedBackend,
      remoteRunId,
      runId: finalTicket.runId,
      sessionId: finalTicket.sessionId,
      principal,
      ownerId: runOwnerId,
      traceId: trace.traceId,
      traceparent: trace.traceparent,
    });
  } else if (
    !hasChainedInterrupt &&
    (willDispatchUpstream || Boolean(activeRun) || Boolean(parsed.data.reconcileAction))
  ) {
    if (!runtimeSvc.eventLog.isTerminal(finalTicket.runId)) {
      if (upstreamStatus === "failed" || upstreamStatus === "error") {
        runtimeSvc.eventLog.append({
          runId: finalTicket.runId,
          sessionId: finalTicket.sessionId,
          backend: ticketBackend,
          type: "run_error",
          payload: {
            finishReason: "error",
            errorCode: "UPSTREAM_RESUME_FAILED",
            message:
              readNonEmptyString(upstreamData?.error) ||
              readNonEmptyString(upstreamData?.message) ||
              `Resumed ${ticketBackend} run ended with status '${upstreamStatus}'.`,
          },
          traceparent: trace.traceparent,
          tenantId: principal.tenantId,
          ownerId: runOwnerId,
        });
      } else {
        runtimeSvc.eventLog.append({
          runId: finalTicket.runId,
          sessionId: finalTicket.sessionId,
          backend: ticketBackend,
          type: "run_completed",
          payload: {
            finishReason: upstreamStatus === "aborted" ? "user-stop" : "stop",
            status: upstreamStatus || finalTicket.status.toLowerCase(),
            ticketId: finalTicket.ticketId,
          },
          traceparent: trace.traceparent,
          tenantId: principal.tenantId,
          ownerId: runOwnerId,
        });
      }
    }
    runtimeSvc.finishActiveRun(finalTicket.runId);
  }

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
