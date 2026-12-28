import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const tasks = getConsoleRuntime().listAsyncTasks(principal);
  const res = NextResponse.json({ tasks });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const CancelTaskSchema = z.object({
  action: z.literal("cancel"),
  taskId: z.string().min(1).max(120),
});

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = CancelTaskSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_TASK_ACTION" }, { status: 400 });
  }

  const cancelled = getConsoleRuntime().cancelAsyncTask(principal, parsed.data.taskId);
  if (!cancelled) {
    return NextResponse.json({ error: "ASYNC_TASK_NOT_FOUND" }, { status: 404 });
  }
  return NextResponse.json({ ok: true, task: cancelled });
}
