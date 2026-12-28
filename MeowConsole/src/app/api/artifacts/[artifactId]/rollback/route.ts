import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const RollbackSchema = z.object({
  targetVersion: z.number().int().positive(),
});

export async function POST(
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

  const parsed = RollbackSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_ROLLBACK_VERSION" }, { status: 400 });
  }

  const { artifactId } = await context.params;
  const result = getConsoleRuntime().rollbackArtifact(
    principal,
    artifactId,
    parsed.data.targetVersion,
  );
  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: result.status });
  }
  return NextResponse.json({ ok: true, artifact: result.artifact });
}
