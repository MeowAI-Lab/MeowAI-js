import { NextRequest, NextResponse } from "next/server";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { buildNormalizedAbortUrl } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();
  const activeRun = runtimeSvc.getActiveRun(runId, principal.tenantId);
  const aborted = runtimeSvc.abortRun(runId, principal.tenantId);

  let remoteForwarded = false;
  if (aborted && activeRun && activeRun.remoteRunId && activeRun.backend !== "agui_external") {
    const abortUrl = buildNormalizedAbortUrl(activeRun.backend, activeRun.remoteRunId);
    if (abortUrl) {
      const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1500);
      try {
        const res = await fetch(abortUrl, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(activeRun.backend, principal, trace.traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ reason: "user_abort" }),
          signal: controller.signal,
        });
        remoteForwarded = res.ok;
      } catch {
        // Best-effort remote abort: never fail local abort if remote is offline
      } finally {
        clearTimeout(timer);
      }
    }
  }

  return NextResponse.json({ runId, aborted, remoteForwarded });
}
