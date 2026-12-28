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

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ artifactId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const { artifactId } = await context.params;
  const artifact = getConsoleRuntime().getArtifact(principal, artifactId);
  if (!artifact) {
    return NextResponse.json({ error: "ARTIFACT_NOT_FOUND" }, { status: 404 });
  }
  const res = NextResponse.json({ artifact });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const UpdateArtifactSchema = z
  .object({
    title: z.string().min(1).max(160).optional(),
    content: z.string().max(100_000).optional(),
    targetedRewrite: z
      .object({
        lineStart: z.number().int().positive(),
        lineEnd: z.number().int().positive(),
        replacement: z.string().max(20_000),
      })
      .optional(),
    summary: z.string().max(240).optional(),
    createdBy: z.enum(["user", "agent"]).optional(),
  })
  .refine(
    (v) => v.content !== undefined || v.targetedRewrite !== undefined || v.title !== undefined,
    { message: "At least one of title, content, or targetedRewrite must be provided." },
  );

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ artifactId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = UpdateArtifactSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_ARTIFACT_UPDATE", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const { artifactId } = await context.params;
  const result = getConsoleRuntime().updateArtifact(principal, artifactId, parsed.data);
  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: result.status });
  }
  return NextResponse.json({ ok: true, artifact: result.artifact });
}
