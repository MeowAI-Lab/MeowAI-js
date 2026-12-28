import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
  type SessionPrincipal,
} from "@/server/auth/session";
import { getBackendRegistry, isBackendEnabled } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type ComponentBackend = "meowharness" | "meowflow";

const ALLOWED_READ_ROLES = new Set([
  "engineer",
  "approver",
  "admin",
  "platform_admin",
  "support",
  "sales",
]);

const ALLOWED_INVOKE_COMPONENTS: Readonly<Record<ComponentBackend, ReadonlySet<string>>> = {
  meowharness: new Set(["policy-check", "verify", "compact", "skills", "repomap", "garden"]),
  meowflow: new Set(["guard", "policy-check", "compact", "route", "budget-estimate", "verify"]),
};

const InvokeComponentSchema = z.object({
  backend: z.enum(["meowharness", "meowflow"]),
  component: z.string().min(1).max(64).regex(/^[a-z0-9-]+$/),
  payload: z.record(z.string(), z.unknown()).optional().default({}),
});

export interface ComponentBackendSnapshot {
  readonly backend: ComponentBackend;
  readonly enabled: boolean;
  readonly online: boolean;
  readonly status: "connected" | "offline" | "disabled";
  readonly baseUrl: string;
  readonly components: unknown;
  readonly acpManifest?: unknown;
  readonly error?: string;
}

function validateSafeBackendUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

async function fetchJsonSafe(
  url: string,
  headers: Record<string, string>,
): Promise<{ readonly ok: boolean; readonly status: number; readonly data: unknown }> {
  try {
    const res = await fetch(url, {
      method: "GET",
      headers,
      redirect: "error",
      signal: AbortSignal.timeout(2500),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => undefined);
      return { ok: false, status: res.status, data: null };
    }
    const data: unknown = await res.json().catch(() => null);
    return { ok: true, status: res.status, data };
  } catch {
    return { ok: false, status: 0, data: null };
  }
}

async function inspectBackendComponents(
  backend: ComponentBackend,
  principal: SessionPrincipal,
  traceparent: string,
): Promise<ComponentBackendSnapshot> {
  if (!isBackendEnabled(backend)) {
    return {
      backend,
      enabled: false,
      online: false,
      status: "disabled",
      baseUrl: "",
      components: null,
      error: `${backend} is disabled by MEOWCONSOLE_ENABLED_BACKENDS.`,
    };
  }

  const cfg = getBackendRegistry()[backend];
  const baseUrl = cfg ? validateSafeBackendUrl(cfg.baseUrl) : null;
  if (!baseUrl) {
    return {
      backend,
      enabled: true,
      online: false,
      status: "offline",
      baseUrl: "",
      components: null,
      error: "BACKEND_URL_INVALID",
    };
  }

  let headers: Record<string, string>;
  try {
    headers = buildBackendAuthHeaders(backend, principal, traceparent);
  } catch (err) {
    return {
      backend,
      enabled: true,
      online: false,
      status: "offline",
      baseUrl,
      components: null,
      error: err instanceof Error ? err.message : "BACKEND_AUTH_ERROR",
    };
  }

  const componentsRes = await fetchJsonSafe(`${baseUrl}/v1/components`, headers);
  const acpManifestRes =
    backend === "meowharness"
      ? await fetchJsonSafe(`${baseUrl}/acp/manifest`, headers)
      : null;

  const online = componentsRes.ok || Boolean(acpManifestRes?.ok);
  return {
    backend,
    enabled: true,
    online,
    status: online ? "connected" : "offline",
    baseUrl,
    components: componentsRes.ok ? componentsRes.data : null,
    ...(backend === "meowharness"
      ? { acpManifest: acpManifestRes?.ok ? acpManifestRes.data : null }
      : {}),
    ...(!online ? { error: "UPSTREAM_UNREACHABLE" } : {}),
  };
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;

  if (!principal.roles.some((r) => ALLOWED_READ_ROLES.has(r))) {
    return NextResponse.json(
      { error: "FORBIDDEN", message: "Caller lacks permission to inspect atomic components and ACP manifest." },
      { status: 403 },
    );
  }

  const backendParam = (req.nextUrl.searchParams.get("backend") ?? "all").trim().toLowerCase();
  if (backendParam !== "all" && backendParam !== "meowharness" && backendParam !== "meowflow") {
    return NextResponse.json(
      { error: "INVALID_BACKEND", message: "backend must be 'all', 'meowharness', or 'meowflow'." },
      { status: 400 },
    );
  }

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const targets: ComponentBackend[] =
    backendParam === "all" ? ["meowharness", "meowflow"] : [backendParam];

  const snapshots = await Promise.all(
    targets.map((b) => inspectBackendComponents(b, principal, trace.traceparent)),
  );

  const byBackend: Partial<Record<ComponentBackend, ComponentBackendSnapshot>> = {};
  for (const snap of snapshots) {
    byBackend[snap.backend] = snap;
  }

  const res = NextResponse.json(
    {
      ok: true,
      traceparent: trace.traceparent,
      backends: byBackend,
    },
    { headers: { "Cache-Control": "no-store" } },
  );
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;

  // Strict CSRF + Origin verification on mutating component invocations
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) {
    return NextResponse.json({ error: sec.error }, { status: sec.status });
  }

  if (!principal.roles.some((r) => ALLOWED_READ_ROLES.has(r))) {
    return NextResponse.json(
      { error: "FORBIDDEN", message: "Caller lacks permission to invoke atomic components." },
      { status: 403 },
    );
  }

  const ops = getConsoleRuntime().getOpsSnapshot(principal.tenantId);
  if (ops.killSwitchLevel === "global_kill" || ops.killSwitchLevel === "human_fallback") {
    return NextResponse.json(
      { error: "KILL_SWITCH_ACTIVE", message: `Blocked by Kill Switch (${ops.killSwitchLevel}).` },
      { status: 503 },
    );
  }
  if (ops.quotaHardExceeded) {
    return NextResponse.json(
      { error: "QUOTA_HARD_EXCEEDED", message: "Tenant hard quota exceeded." },
      { status: 429 },
    );
  }

  const parsed = InvokeComponentSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_COMPONENT_PAYLOAD" }, { status: 400 });
  }

  const { backend, component, payload } = parsed.data;
  if (!ALLOWED_INVOKE_COMPONENTS[backend].has(component)) {
    return NextResponse.json(
      { error: "COMPONENT_NOT_ALLOWED", message: `Component '${component}' is not allowlisted for ${backend}.` },
      { status: 400 },
    );
  }

  if (!isBackendEnabled(backend)) {
    return NextResponse.json(
      { error: "BACKEND_DISABLED", message: `${backend} is disabled by MEOWCONSOLE_ENABLED_BACKENDS.` },
      { status: 503 },
    );
  }

  const cfg = getBackendRegistry()[backend];
  const baseUrl = cfg ? validateSafeBackendUrl(cfg.baseUrl) : null;
  if (!baseUrl) {
    return NextResponse.json({ error: "BACKEND_URL_INVALID" }, { status: 502 });
  }

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  let headers: Record<string, string>;
  try {
    headers = buildBackendAuthHeaders(backend, principal, trace.traceparent);
  } catch (err) {
    return NextResponse.json(
      { error: "BACKEND_AUTH_ERROR", message: err instanceof Error ? err.message : "Auth error" },
      { status: 503 },
    );
  }

  const isGetOnlyComponent =
    backend === "meowharness" && (component === "skills" || component === "garden");
  const targetUrl = `${baseUrl}/v1/components/${encodeURIComponent(component)}`;

  try {
    const upstream = await fetch(targetUrl, {
      method: isGetOnlyComponent ? "GET" : "POST",
      headers: {
        ...headers,
        ...(!isGetOnlyComponent ? { "Content-Type": "application/json" } : {}),
      },
      ...(!isGetOnlyComponent ? { body: JSON.stringify(payload) } : {}),
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    const data: unknown = await upstream.json().catch(() => null);
    if (!upstream.ok) {
      return NextResponse.json(
        {
          ok: false,
          backend,
          component,
          upstreamStatus: upstream.status,
          data,
        },
        { status: upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502 },
      );
    }
    return NextResponse.json({
      ok: true,
      backend,
      component,
      data,
    });
  } catch {
    return NextResponse.json(
      {
        error: "UPSTREAM_UNREACHABLE",
        message: `Failed to reach ${backend} atomic component '${component}'.`,
      },
      { status: 502 },
    );
  }
}
