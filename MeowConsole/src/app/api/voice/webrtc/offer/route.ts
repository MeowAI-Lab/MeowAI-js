import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
  type SessionPrincipal,
} from "@/server/auth/session";
import {
  buildNormalizedWebRtcOfferRequest,
  getBackendRegistry,
} from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const WebRtcOfferBodySchema = z.object({
  sessionId: z.string().min(1).max(120),
  sdp: z.string().min(10).max(65_536),
  preferredCodec: z.enum(["opus_frame", "pcm16", "g711_ulaw"]).default("opus_frame"),
});

async function provisionRemoteVoiceSession(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<string> {
  const reg = getBackendRegistry().meowvoice;
  const res = await fetch(`${reg.baseUrl}/v1/sessions`, {
    method: "POST",
    headers: {
      ...buildBackendAuthHeaders("meowvoice", principal, traceparent),
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      prompt: "webrtc_voice_session",
      direction: "webrtc",
      tenant_id: principal.tenantId,
    }),
    redirect: "error",
    signal: AbortSignal.timeout(8000),
  });
  const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new Error(
      `MEOWVOICE_SESSION_PROVISION_FAILED: HTTP ${res.status} (${String(body.detail ?? body.error ?? "")})`,
    );
  }
  const remoteId =
    typeof body.session_id === "string" && body.session_id.trim()
      ? body.session_id.trim()
      : typeof body.run_id === "string" && body.run_id.trim()
        ? body.run_id.trim()
        : "";
  if (!remoteId) {
    throw new Error("MEOWVOICE_SESSION_PROVISION_FAILED: Missing session_id in response.");
  }
  return remoteId;
}

/**
 * Zero-Secret BFF Signaling Proxy for Browser WebRTC Voice Calls (`POST /api/voice/webrtc/offer`).
 * Enforces Auth + CSRF + Origin + Kill Switch + Local Session Ownership, provisions & caches
 * a tenant/owner-bound remote MeowVoice session via `POST /v1/sessions`, and retries once on 404.
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const runtimeSvc = getConsoleRuntime();
  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);
  if (ops.killSwitchLevel === "global_kill") {
    return NextResponse.json(
      { error: "KILL_SWITCH_ACTIVE", message: "Global Kill Switch blocks new WebRTC sessions." },
      { status: 503 },
    );
  }

  const parsed = WebRtcOfferBodySchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_WEBRTC_OFFER", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const localSessionId = parsed.data.sessionId;
  if (!runtimeSvc.canUseVoiceSessionId(principal, localSessionId)) {
    return NextResponse.json(
      { error: "VOICE_SESSION_FORBIDDEN", message: "Caller does not own this session." },
      { status: 403 },
    );
  }

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));

  try {
    let remoteSessionId = runtimeSvc.getVoiceRemoteSessionId(
      principal.tenantId,
      principal.userId,
      localSessionId,
    );
    if (!remoteSessionId) {
      remoteSessionId = await provisionRemoteVoiceSession(principal, trace.traceparent);
      runtimeSvc.setVoiceRemoteSessionId(
        principal.tenantId,
        principal.userId,
        localSessionId,
        remoteSessionId,
      );
    }

    const sendOffer = async (targetRemoteId: string) => {
      const offerReq = buildNormalizedWebRtcOfferRequest({
        sessionId: targetRemoteId,
        sdp: parsed.data.sdp,
        preferredCodec: parsed.data.preferredCodec,
      });
      return fetch(offerReq.url, {
        method: "POST",
        headers: {
          ...buildBackendAuthHeaders("meowvoice", principal, trace.traceparent),
          "Content-Type": "application/json",
        },
        body: JSON.stringify(offerReq.body),
        redirect: "error",
        signal: AbortSignal.timeout(8000),
      });
    };

    let upstream = await sendOffer(remoteSessionId);
    // Retry provisioning once if cached remote session expired (404)
    if (upstream.status === 404) {
      await upstream.body?.cancel().catch(() => undefined);
      runtimeSvc.deleteVoiceRemoteSessionId(principal.tenantId, principal.userId, localSessionId);
      remoteSessionId = await provisionRemoteVoiceSession(principal, trace.traceparent);
      runtimeSvc.setVoiceRemoteSessionId(
        principal.tenantId,
        principal.userId,
        localSessionId,
        remoteSessionId,
      );
      upstream = await sendOffer(remoteSessionId);
    }

    const body = (await upstream.json().catch(() => ({}))) as Record<string, unknown>;
    if (!upstream.ok) {
      return NextResponse.json(
        {
          error: "MEOWVOICE_WEBRTC_REJECTED",
          status: upstream.status,
          detail: body.detail ?? body.error ?? `HTTP_${upstream.status}`,
        },
        { status: upstream.status },
      );
    }
    return NextResponse.json({ ok: true, remoteSessionId, ...body }, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        error: "MEOWVOICE_UNREACHABLE",
        fallbackTransport: "ws_with_sse_fallback",
        message: `MeowVoice WebRTC 网关不可达（${err instanceof Error ? err.message : "connection failed"}），可自动降级为 WS/SSE 控制流。`,
      },
      { status: 502 },
    );
  }
}
