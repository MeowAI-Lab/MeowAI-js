import { NextRequest, NextResponse } from "next/server";
import {
  attachSessionCookies,
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  type SessionPrincipal,
} from "@/server/auth/session";
import { isBackendEnabled } from "@/server/adapters/backend-adapters";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export interface OntologyEndpointStatus {
  readonly ok: boolean;
  readonly status: number;
}

export interface OntologyWorkbenchSnapshot {
  readonly online: boolean;
  readonly status: "connected" | "degraded" | "offline" | "disabled";
  readonly baseUrl: string;
  readonly message: string;
  readonly version: Record<string, unknown> | null;
  readonly glossary: ReadonlyArray<Record<string, unknown>>;
  readonly taxonomy: ReadonlyArray<Record<string, unknown>>;
  readonly schemaHints: Record<string, unknown> | null;
  readonly rules: ReadonlyArray<Record<string, unknown>>;
  readonly actions: ReadonlyArray<Record<string, unknown>>;
  readonly endpoints: Readonly<Record<string, OntologyEndpointStatus>>;
}

function getValidatedOntologyBaseUrl(): string | null {
  const raw = (process.env.MEOWONTOLOGY_URL ?? "").trim() || "http://127.0.0.1:8050";
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    return parsed.toString().replace(/\/$/, "");
  } catch {
    return null;
  }
}

function extractRecordList(payload: unknown, keys: readonly string[]): Record<string, unknown>[] {
  if (Array.isArray(payload)) {
    return payload.filter((item): item is Record<string, unknown> =>
      Boolean(item && typeof item === "object" && !Array.isArray(item)),
    );
  }
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    for (const key of keys) {
      const candidate = rec[key];
      if (Array.isArray(candidate)) {
        return candidate.filter((item): item is Record<string, unknown> =>
          Boolean(item && typeof item === "object" && !Array.isArray(item)),
        );
      }
    }
  }
  return [];
}

async function fetchOntologyJson(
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

async function fetchOntologySnapshot(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<OntologyWorkbenchSnapshot> {
  const baseUrl = getValidatedOntologyBaseUrl();
  if (!isBackendEnabled("meowontology")) {
    return {
      online: false,
      status: "disabled",
      baseUrl: baseUrl ?? "http://127.0.0.1:8050",
      message: "MeowOntology backend is disabled by MEOWCONSOLE_ENABLED_BACKENDS.",
      version: null,
      glossary: [],
      taxonomy: [],
      schemaHints: null,
      rules: [],
      actions: [],
      endpoints: {},
    };
  }
  if (!baseUrl) {
    return {
      online: false,
      status: "offline",
      baseUrl: "",
      message: "MEOWONTOLOGY_URL failed SSRF URL validation (must be http/https without credentials).",
      version: null,
      glossary: [],
      taxonomy: [],
      schemaHints: null,
      rules: [],
      actions: [],
      endpoints: {},
    };
  }

  let headers: Record<string, string>;
  try {
    headers = buildBackendAuthHeaders("meowontology", principal, traceparent);
  } catch (err) {
    return {
      online: false,
      status: "offline",
      baseUrl,
      message:
        err instanceof Error
          ? `MeowOntology auth header error: ${err.message}`
          : "MeowOntology auth configuration unavailable.",
      version: null,
      glossary: [],
      taxonomy: [],
      schemaHints: null,
      rules: [],
      actions: [],
      endpoints: {},
    };
  }

  const [versionRes, glossaryRes, taxonomyRes, schemaHintsRes, rulesRes, actionsRes] =
    await Promise.all([
      fetchOntologyJson(`${baseUrl}/v1/ontology/version`, headers),
      fetchOntologyJson(`${baseUrl}/v1/ontology/glossary`, headers),
      fetchOntologyJson(`${baseUrl}/v1/ontology/taxonomy`, headers),
      fetchOntologyJson(`${baseUrl}/v1/ontology/schema-hints`, headers),
      fetchOntologyJson(`${baseUrl}/v1/ontology/rules`, headers),
      fetchOntologyJson(`${baseUrl}/v1/ontology/actions`, headers),
    ]);

  const endpoints: Record<string, OntologyEndpointStatus> = {
    version: { ok: versionRes.ok, status: versionRes.status },
    glossary: { ok: glossaryRes.ok, status: glossaryRes.status },
    taxonomy: { ok: taxonomyRes.ok, status: taxonomyRes.status },
    schemaHints: { ok: schemaHintsRes.ok, status: schemaHintsRes.status },
    rules: { ok: rulesRes.ok, status: rulesRes.status },
    actions: { ok: actionsRes.ok, status: actionsRes.status },
  };

  const okCount = Object.values(endpoints).filter((e) => e.ok).length;
  const anyHttpResponse = Object.values(endpoints).some((e) => e.status > 0);

  if (okCount === 0) {
    return {
      online: false,
      status: "offline",
      baseUrl,
      message: anyHttpResponse
        ? `MeowOntology (${baseUrl}) returned non-OK responses; read-only workbench degraded gracefully.`
        : `MeowOntology (${baseUrl}) is currently offline or unreachable; read-only workbench degraded gracefully.`,
      version: null,
      glossary: [],
      taxonomy: [],
      schemaHints: null,
      rules: [],
      actions: [],
      endpoints,
    };
  }

  const version =
    versionRes.ok && versionRes.data && typeof versionRes.data === "object" && !Array.isArray(versionRes.data)
      ? (versionRes.data as Record<string, unknown>)
      : null;

  const schemaHints =
    schemaHintsRes.ok &&
    schemaHintsRes.data &&
    typeof schemaHintsRes.data === "object" &&
    !Array.isArray(schemaHintsRes.data)
      ? (schemaHintsRes.data as Record<string, unknown>)
      : null;

  const glossary = glossaryRes.ok
    ? extractRecordList(glossaryRes.data, ["glossary", "terms", "items", "entries"])
    : [];
  const taxonomy = taxonomyRes.ok
    ? extractRecordList(taxonomyRes.data, ["taxonomy", "nodes", "classifications", "tiers", "items"])
    : [];
  const rules = rulesRes.ok
    ? extractRecordList(rulesRes.data, ["rules", "items"])
    : [];
  const actions = actionsRes.ok
    ? extractRecordList(actionsRes.data, ["actions", "items"])
    : [];

  const status: OntologyWorkbenchSnapshot["status"] =
    okCount === Object.keys(endpoints).length ? "connected" : "degraded";

  return {
    online: true,
    status,
    baseUrl,
    message:
      status === "connected"
        ? `Connected to MeowOntology (${baseUrl})`
        : `Partially connected to MeowOntology (${okCount}/${Object.keys(endpoints).length} endpoints available)`,
    version,
    glossary,
    taxonomy,
    schemaHints,
    rules,
    actions,
    endpoints,
  };
}

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;

  // Read-only RBAC check: caller must hold at least one recognized workspace role
  const allowedRoles = new Set(["engineer", "approver", "admin", "platform_admin", "support", "sales"]);
  if (!principal.roles.some((r) => allowedRoles.has(r))) {
    return NextResponse.json(
      { error: "FORBIDDEN", message: "Caller lacks read permission for ontology governance workbench." },
      { status: 403 },
    );
  }

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const snapshot = await fetchOntologySnapshot(principal, trace.traceparent);

  const res = NextResponse.json(snapshot, {
    headers: { "Cache-Control": "no-store" },
  });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}
