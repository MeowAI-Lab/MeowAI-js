import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  createSignedSessionToken,
  getConsoleRuntimeMode,
  isDevPersonaSwitchEnabled,
  resolvePrincipalFromRequest,
} from "@/server/auth/session";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const res = NextResponse.json({
    principal: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      displayName: principal.displayName,
      roles: principal.roles,
    },
    csrfToken: principal.csrfToken,
    runtimeMode: getConsoleRuntimeMode(),
    devPersonaSwitchEnabled: isDevPersonaSwitchEnabled(),
  });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const SwitchSchema = z.object({
  persona: z.enum(["engineer", "approver", "admin"]),
});

function isSameOriginRequest(req: NextRequest): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;
  const host = req.headers.get("host");
  if (!host) return false;
  try {
    return new URL(origin).host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  // W0-04: Fail-closed — NEVER allow persona/admin switching in strict production or by default in dev!
  if (!isDevPersonaSwitchEnabled()) {
    return NextResponse.json(
      {
        error: "DEV_PERSONA_SWITCH_DISABLED",
        message:
          "Persona switching is disabled. Enable MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH=true in local dev or MEOWCONSOLE_RUNTIME_MODE=local_demo for local Compose demos.",
      },
      { status: 403 },
    );
  }
  if (!isSameOriginRequest(req)) {
    return NextResponse.json({ error: "CSRF_ORIGIN_MISMATCH" }, { status: 403 });
  }
  const body = (await req.json().catch(() => null)) as unknown;
  const parsed = SwitchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_PERSONA" }, { status: 400 });
  }
  const { token, principal } = createSignedSessionToken(parsed.data.persona);
  const res = NextResponse.json({
    principal: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      displayName: principal.displayName,
      roles: principal.roles,
    },
    csrfToken: principal.csrfToken,
    runtimeMode: getConsoleRuntimeMode(),
    devPersonaSwitchEnabled: isDevPersonaSwitchEnabled(),
  });
  return attachSessionCookies(res, token, principal.csrfToken);
}
