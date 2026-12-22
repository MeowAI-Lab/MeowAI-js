import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  createSignedSessionToken,
  isStrictProductionMode,
  isWeakProductionSecret,
  timingSafeEqualString,
  verifyOriginHeader,
  type SessionPrincipal,
} from "@/server/auth/session";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type AllowedRole = SessionPrincipal["roles"][number];

const RoleSchema = z.enum(["engineer", "support", "sales", "approver", "admin"]);
const VALID_ROLES: ReadonlySet<string> = new Set<AllowedRole>([
  "engineer",
  "support",
  "sales",
  "approver",
  "admin",
]);

const PasscodeLoginSchema = z.object({
  userId: z.string().trim().min(1).max(128),
  tenantId: z.string().trim().min(1).max(128).optional(),
  displayName: z.string().trim().min(1).max(128).optional(),
  roles: z.array(RoleSchema).min(1).max(5).optional(),
  passcode: z.string().min(1).max(512),
});

function parseOidcRoles(raw: string | null): AllowedRole[] {
  if (!raw) return ["engineer"];
  const parsed = raw
    .split(/[,\s]+/)
    .map((r) => r.trim().toLowerCase())
    .filter((r): r is AllowedRole => VALID_ROLES.has(r));
  return parsed.length > 0 ? Array.from(new Set(parsed)) : ["engineer"];
}

function issueAuthenticatedResponse(
  principalOverrides: {
    readonly userId: string;
    readonly tenantId: string;
    readonly displayName: string;
    readonly roles: readonly AllowedRole[];
  },
  authMethod: "oidc_proxy" | "passcode",
): NextResponse {
  try {
    const { token, principal } = createSignedSessionToken("engineer", principalOverrides);
    const res = NextResponse.json({
      principal: {
        tenantId: principal.tenantId,
        userId: principal.userId,
        displayName: principal.displayName,
        roles: principal.roles,
      },
      csrfToken: principal.csrfToken,
      authMethod,
    });
    return attachSessionCookies(res, token, principal.csrfToken);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Session signing secret is not configured.";
    return NextResponse.json(
      { error: "PRODUCTION_SECRET_REQUIRED", message: msg },
      { status: 503 },
    );
  }
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  // Strict Origin / Sec-Fetch-Site allowlist check (no pre-existing CSRF cookie required for initial login)
  const originCheck = verifyOriginHeader(req);
  if (!originCheck.ok) {
    return NextResponse.json({ error: originCheck.error }, { status: originCheck.status });
  }

  const strictProd = isStrictProductionMode();
  const trustOidc = process.env.MEOWCONSOLE_TRUST_OIDC_HEADERS === "true";
  const configuredProxySecret = (process.env.MEOWCONSOLE_OIDC_PROXY_SECRET ?? "").trim();
  const oidcConfigured =
    trustOidc &&
    (strictProd
      ? !isWeakProductionSecret(configuredProxySecret, 16)
      : configuredProxySecret.length > 0);

  const configuredPasscode = (process.env.MEOWCONSOLE_LOGIN_PASSCODE ?? "").trim();
  const passcodeConfigured = strictProd
    ? !isWeakProductionSecret(configuredPasscode, 16)
    : configuredPasscode.length > 0;

  // Fail closed with 503 if neither auth mechanism is validly configured in strict production
  if (strictProd && !oidcConfigured && !passcodeConfigured) {
    return NextResponse.json(
      {
        error: "AUTH_NOT_CONFIGURED",
        message:
          "Production login requires MEOWCONSOLE_LOGIN_PASSCODE (>= 16 chars) or MEOWCONSOLE_TRUST_OIDC_HEADERS=true with MEOWCONSOLE_OIDC_PROXY_SECRET (>= 16 chars).",
      },
      { status: 503 },
    );
  }

  // 1. Trusted OIDC Reverse-Proxy Header Authentication
  const presentedProxySecret = req.headers.get("x-meowconsole-proxy-secret")?.trim() ?? "";
  const oidcUser = req.headers.get("x-auth-request-user")?.trim() ?? "";
  if (presentedProxySecret || (oidcConfigured && oidcUser)) {
    if (!oidcConfigured) {
      return NextResponse.json(
        {
          error: "OIDC_PROXY_AUTH_DISABLED",
          message:
            "OIDC reverse-proxy header authentication requires MEOWCONSOLE_TRUST_OIDC_HEADERS=true and a configured MEOWCONSOLE_OIDC_PROXY_SECRET.",
        },
        { status: 403 },
      );
    }
    if (!timingSafeEqualString(presentedProxySecret, configuredProxySecret)) {
      return NextResponse.json(
        {
          error: "INVALID_OIDC_PROXY_SECRET",
          message: "X-MeowConsole-Proxy-Secret verification failed.",
        },
        { status: 401 },
      );
    }
    if (!oidcUser) {
      return NextResponse.json(
        {
          error: "OIDC_USER_HEADER_REQUIRED",
          message: "Missing required X-Auth-Request-User header.",
        },
        { status: 400 },
      );
    }
    const tenantId = req.headers.get("x-auth-request-tenant")?.trim() || "tenant_default";
    const displayName = req.headers.get("x-auth-request-name")?.trim() || oidcUser;
    const roles = parseOidcRoles(req.headers.get("x-auth-request-roles"));
    return issueAuthenticatedResponse(
      {
        userId: oidcUser,
        tenantId,
        displayName,
        roles,
      },
      "oidc_proxy",
    );
  }

  // 2. Configured Passcode Login
  if (!passcodeConfigured) {
    return NextResponse.json(
      {
        error: "AUTH_NOT_CONFIGURED",
        message:
          "Passcode login is not configured. Set MEOWCONSOLE_LOGIN_PASSCODE (>= 16 chars in production) or authenticate via trusted OIDC reverse-proxy headers.",
      },
      { status: 503 },
    );
  }

  const rawBody = (await req.json().catch(() => null)) as unknown;
  const parsed = PasscodeLoginSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_LOGIN_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  if (!timingSafeEqualString(parsed.data.passcode, configuredPasscode)) {
    return NextResponse.json(
      { error: "INVALID_CREDENTIALS", message: "Invalid login passcode." },
      { status: 401 },
    );
  }

  const roles: readonly AllowedRole[] = parsed.data.roles ?? ["engineer", "support", "sales"];
  return issueAuthenticatedResponse(
    {
      userId: parsed.data.userId,
      tenantId: parsed.data.tenantId ?? "tenant_default",
      displayName: parsed.data.displayName ?? parsed.data.userId,
      roles,
    },
    "passcode",
  );
}
