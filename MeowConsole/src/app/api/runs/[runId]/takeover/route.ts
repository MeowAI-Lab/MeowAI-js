/**
 * CUA / Browser Human Takeover Control Endpoint (`POST /api/runs/[runId]/takeover`).
 *
 * Supports:
 * - `request_takeover`: inspect current URL; automatically pauses agent on sensitive paths
 *   (`/login`, `/2fa`, `/captcha`, `/checkout`, `/pay`, `/billing`)
 * - `take_control`: human operator claims exclusive control over the live viewport
 * - `return_control`: human hands control back to Agent; strictly scrubs any password/cookie/CVV
 *   fields before emitting `state_delta` so the model NEVER sees plaintext credentials!
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  detectSensitiveTakeoverUrl,
  scrubCredentialsForModel,
  type TakeoverState,
} from "@/shared/takeover-guard";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const TakeoverRequestSchema = z.object({
  action: z.enum(["request_takeover", "take_control", "return_control"]),
  currentUrl: z.string().max(2048).optional(),
  note: z.string().max(500).optional(),
  pageContext: z.record(z.string(), z.unknown()).optional(),
});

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

  const parsed = TakeoverRequestSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_TAKEOVER_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();
  const meta = runtimeSvc.getRunMetadata(runId, principal.tenantId);
  if (!meta || !runtimeSvc.canAccessRun(principal, runId)) {
    return NextResponse.json({ error: "RUN_NOT_FOUND_OR_FORBIDDEN" }, { status: 404 });
  }

  const urlCheck = detectSensitiveTakeoverUrl(parsed.data.currentUrl ?? "");
  const scrubbed = scrubCredentialsForModel(parsed.data.pageContext ?? {});

  let nextState: TakeoverState;
  if (parsed.data.action === "take_control") {
    nextState = "human_in_control";
  } else if (parsed.data.action === "return_control") {
    nextState = "agent_driving";
  } else {
    nextState = urlCheck.sensitive ? "takeover_required" : "agent_driving";
  }

  runtimeSvc.eventLog.append({
    runId: meta.runId,
    sessionId: meta.sessionId ?? "sess_takeover",
    backend: meta.backend ?? "meowharness",
    type: "state_delta",
    payload: {
      takeoverState: nextState,
      currentUrl: parsed.data.currentUrl ?? "",
      sensitiveTrigger: urlCheck,
      actorId: principal.userId,
      note: parsed.data.note ?? "",
      safeContext: scrubbed.safeContext,
      scrubbedCredentialFields: scrubbed.scrubbedKeys,
    },
    tenantId: meta.tenantId,
    ownerId: meta.ownerId,
  });

  return NextResponse.json({
    ok: true,
    runId: meta.runId,
    takeoverState: nextState,
    sensitiveTrigger: urlCheck,
    safeContext: scrubbed.safeContext,
    scrubbedCredentialFields: scrubbed.scrubbedKeys,
  });
}
