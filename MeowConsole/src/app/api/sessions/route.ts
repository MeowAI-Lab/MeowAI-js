import { NextRequest, NextResponse } from "next/server";
import { attachSessionCookies, resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const sp = req.nextUrl.searchParams;
  const q = sp.get("q") ?? "";
  const tag = sp.get("tag") ?? "";
  const rawLimit = Number.parseInt(sp.get("limit") ?? "20", 10);
  const rawOffset = Number.parseInt(sp.get("offset") ?? "0", 10);
  const includeHidden = sp.get("includeHidden") === "1" || sp.get("includeHidden") === "true";

  const page = getConsoleRuntime().listSessionsPaginated(principal, {
    q,
    tag,
    limit: Number.isFinite(rawLimit) ? rawLimit : 20,
    offset: Number.isFinite(rawOffset) ? rawOffset : 0,
    includeHidden,
  });
  const res = NextResponse.json(page);
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}
