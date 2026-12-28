import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { buildNormalizedWebRtcHangupRequest } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const WebRtcHangupBodySchema = z.object({
  sessionId: z.string().min(1).max(120),
  callId: z.string().min(1).max(120).optional(),
});

/**
 * Zero-Secret BFF Hangup Proxy for Browser WebRTC Voice Calls (`POST /api/voice/webrtc/hangup`).
 * Enforces local session ownership and resolves the tenant/owner-mapped remote MeowVoice `session_id`.
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = WebRtcHangupBodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_WEBRTC_HANGUP", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const runtimeSvc = getConsoleRuntime();
  const localSessionId = parsed.data.sessionId;
  if (!runtimeSvc.canUseVoiceSessionId(principal, localSessionId)) {
    return NextResponse.json(
      { error: "VOICE_SESSION_FORBIDDEN", message: "Caller does not own this session." },
      { status: 403 },
    );
  }

  const mappedRemoteId = runtimeSvc.getVoiceRemoteSessionId(
    principal.tenantId,
    principal.userId,
    localSessionId,
  );
  const targetSessionId = mappedRemoteId ?? localSessionId;

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const hangupReq = buildNormalizedWebRtcHangupRequest({
    sessionId: targetSessionId,
    callId: parsed.data.callId,
  });

  try {
    const upstream = await fetch(hangupReq.url, {
      method: "POST",
      headers: {
        ...buildBackendAuthHeaders("meowvoice", principal, trace.traceparent),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(hangupReq.body),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    const body = (await upstream.json().catch(() => ({}))) as Record<string, unknown>;
    if (!upstream.ok) {
      return NextResponse.json(
        {
          error: "MEOWVOICE_HANGUP_REJECTED",
          status: upstream.status,
          detail: body.detail ?? body.error ?? `HTTP_${upstream.status}`,
        },
        { status: upstream.status },
      );
    }
    runtimeSvc.deleteVoiceRemoteSessionId(principal.tenantId, principal.userId, localSessionId);
    return NextResponse.json({ ok: true, remoteSessionId: targetSessionId, ...body }, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        ok: false,
        error: "MEOWVOICE_UNREACHABLE",
        message: err instanceof Error ? err.message : "hangup failed",
      },
      { status: 502 },
    );
  }
}
