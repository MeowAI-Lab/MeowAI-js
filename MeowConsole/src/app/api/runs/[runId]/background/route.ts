import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const BackgroundSchema = z.object({
  title: z.string().max(160).optional(),
  etaSeconds: z.number().nonnegative().max(7200).optional(),
});

/**
 * Promotes an active run into the Ambient Inbox as an `async_task_card` WITHOUT aborting it
 * (`Disconnect != Cancel` invariant — lets users switch away during 1–2 min tasks cleanly).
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

  const parsed = BackgroundSchema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_BACKGROUND_REQUEST" }, { status: 400 });
  }

  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();
  if (!runtimeSvc.canAccessRun(principal, runId)) {
    return NextResponse.json(
      { error: "RUN_NOT_FOUND", message: "Run not found in caller scope." },
      { status: 404 },
    );
  }

  const meta = runtimeSvc.getRunMetadata(runId, principal.tenantId);
  if (!meta) {
    return NextResponse.json({ error: "RUN_NOT_FOUND" }, { status: 404 });
  }

  const isDone = runtimeSvc.eventLog.isTerminal(runId);
  const nowIso = new Date().toISOString();
  const title = parsed.data.title?.trim() || `后台继续执行 (${meta.backend ?? "agent"})`;
  const task = runtimeSvc.upsertAsyncTask({
    taskId: runId,
    runId,
    sessionId: meta.sessionId ?? "sess_bg",
    tenantId: principal.tenantId,
    ownerId: principal.userId,
    backend: meta.backend ?? "meowflow",
    title,
    status: isDone ? "completed" : "running_in_background",
    elapsedSeconds: 0,
    thresholdSeconds: 15,
    statusUrl: `/api/stream/runs/${runId}`,
    streamUrl: `/api/stream/runs/${runId}`,
    cancellable: !isDone,
    optimisticUpdateAllowed: false,
    createdAt: nowIso,
    updatedAt: nowIso,
  });

  if (!isDone) {
    runtimeSvc.eventLog.append({
      runId,
      sessionId: meta.sessionId ?? "sess_bg",
      backend: meta.backend ?? "meowflow",
      type: "async_task_card",
      payload: {
        surfaceId: `async_${runId}`,
        run_id: runId,
        card: {
          surfaceId: `async_${runId}`,
          nodes: [
            {
              id: "root",
              type: "async_task_card",
              title,
              props: {
                task_id: runId,
                status: "running_in_background",
                elapsed_seconds: 0,
                threshold_seconds: 15,
                eta_seconds: parsed.data.etaSeconds,
                status_url: `/api/stream/runs/${runId}`,
                cancellable: true,
                optimistic_update_allowed: false,
              },
              children: [],
            },
          ],
        },
      },
      tenantId: principal.tenantId,
      ownerId: principal.userId,
    });
  }

  return NextResponse.json({
    ok: true,
    promotedToBackground: true,
    disconnectDoesNotCancel: true,
    task,
  });
}
