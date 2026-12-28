import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { ArtifactKindSchema } from "@/shared/interaction-modes";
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
  const sessionId = req.nextUrl.searchParams.get("sessionId")?.trim() || undefined;
  const items = getConsoleRuntime().listArtifacts(principal, sessionId);
  const res = NextResponse.json({ items });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const CreateArtifactSchema = z.object({
  sessionId: z.string().max(120).default("sess_canvas"),
  title: z.string().min(1).max(160),
  kind: ArtifactKindSchema.default("markdown"),
  content: z.string().max(100_000),
  summary: z.string().max(240).optional(),
  createdBy: z.enum(["user", "agent"]).optional(),
});

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = CreateArtifactSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_ARTIFACT_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const artifact = getConsoleRuntime().createArtifact(principal, parsed.data);
  return NextResponse.json({ ok: true, artifact }, { status: 201 });
}
