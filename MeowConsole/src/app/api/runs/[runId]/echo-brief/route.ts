import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { buildNormalizedSteerRequest } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ResolveEchoBriefSchema = z.object({
  briefId: z.string().min(1).max(120),
  action: z.enum(["confirm", "revise", "cancel"]),
  revisedInput: z.string().max(4000).optional(),
});

/**
 * Resolves a pending Echo Brief (confirm / revise / cancel) before executing spoken/oral requests.
 * Enforces CSRF + Origin + Tenant/Owner isolation and prevents unconfirmed execution bypass.
 */
export async function POST(
  req: NextRequest,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = ResolveEchoBriefSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_ECHO_BRIEF_ACTION" }, { status: 400 });
  }

  const { runId } = await context.params;
  const { briefId, action, revisedInput } = parsed.data;
  if (action === "revise" && (!revisedInput || !revisedInput.trim())) {
    return NextResponse.json(
      { error: "REVISED_INPUT_REQUIRED", message: "选择修订重述时必须填写修正后的目标内容。" },
      { status: 400 },
    );
  }

  const runtimeSvc = getConsoleRuntime();
  const existing = runtimeSvc.getEchoBrief(principal, briefId);
  if (!existing || existing.runId !== runId) {
    return NextResponse.json({ error: "ECHO_BRIEF_NOT_FOUND" }, { status: 404 });
  }

  const resolved = runtimeSvc.resolveEchoBrief(principal, briefId, { action, revisedInput });
  if (!resolved) {
    return NextResponse.json({ error: "ECHO_BRIEF_NOT_FOUND" }, { status: 404 });
  }

  // Emit updated echo_brief frame so replaying SSE clients observe the confirmed/cancelled state
  runtimeSvc.eventLog.append({
    runId,
    sessionId: resolved.sessionId,
    backend: resolved.backend,
    type: "echo_brief",
    payload: {
      briefId: resolved.briefId,
      verbatimQuotes: resolved.verbatimQuotes,
      modelInferences: resolved.modelInferences,
      proposedGoal: resolved.revisedInput ?? resolved.proposedGoal,
      constraints: resolved.constraints,
      openQuestions: resolved.openQuestions,
      revisionsDetected: resolved.revisionsDetected,
      confirmed: action !== "cancel",
      confirmedAt: resolved.confirmedAt,
      revisedInput: resolved.revisedInput,
    },
    tenantId: principal.tenantId,
    ownerId: principal.userId,
  });

  // Best-effort forward confirmation steer to active backend if run is still live
  let forwarded = false;
  if (action !== "cancel") {
    const activeRun = runtimeSvc.getActiveRun(runId, principal.tenantId);
    const instruction =
      action === "confirm"
        ? `确认无误，请按 Echo Brief (${briefId}) 执行：${resolved.proposedGoal}`
        : `修订 Echo Brief (${briefId}) 目标并执行：${resolved.revisedInput ?? ""}`;
    if (activeRun && activeRun.remoteRunId && activeRun.backend !== "agui_external") {
      const steerReq = buildNormalizedSteerRequest(
        activeRun.backend,
        activeRun.remoteRunId,
        instruction,
      );
      if (steerReq) {
        const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
        try {
          const upstream = await fetch(steerReq.url, {
            method: "POST",
            headers: {
              ...buildBackendAuthHeaders(activeRun.backend, principal, trace.traceparent),
              "Content-Type": "application/json",
            },
            body: JSON.stringify(steerReq.body),
            redirect: "error",
            signal: AbortSignal.timeout(1500),
          });
          forwarded = upstream.ok;
        } catch {
          // Best-effort live forward; caller can also launch a confirmed follow-up run cleanly
        }
      }
    }
  } else {
    runtimeSvc.abortRun(runId, principal.tenantId);
  }

  return NextResponse.json({
    ok: true,
    brief: resolved,
    forwarded,
  });
}
