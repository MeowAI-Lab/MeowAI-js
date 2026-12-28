import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const UndoRequestSchema = z.object({
  reason: z.string().max(400).default(""),
});

/**
 * Generates an audit-safe, HMAC-protected rollback approval ticket for a reversible EXECUTED ticket.
 * Never mutates downstream resources directly without SoD approval!
 */
export async function POST(
  req: NextRequest,
  context: { params: Promise<{ ticketId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = UndoRequestSchema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_UNDO_PAYLOAD" }, { status: 400 });
  }

  const { ticketId } = await context.params;
  const result = getConsoleRuntime().createUndoTicketForExecutedApproval(
    principal,
    ticketId,
    parsed.data.reason,
  );
  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: result.status });
  }
  return NextResponse.json(
    { ok: true, ticket: result.ticket, reused: result.reused },
    { status: result.reused ? 200 : 201 },
  );
}
