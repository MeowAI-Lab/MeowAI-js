/**
 * Golden Evaluation Flywheel JSONL Export Endpoint (`GET /api/telemetry/eval-export`).
 *
 * - Authenticated & strictly tenant-isolated via signed session cookie
 * - Exports correlated OTel GenAI Spans + explicit/implicit feedbacks as `application/x-ndjson`
 * - Strictly enforces `content_mode: "metadata_only"` (zero raw prompts or PII)
 */

import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const rawLimit = Number.parseInt(req.nextUrl.searchParams.get("limit") ?? "200", 10);
  const limit = Number.isFinite(rawLimit) ? Math.max(1, Math.min(500, rawLimit)) : 200;
  const jsonl = getConsoleRuntime().telemetry.exportEvalDatasetJsonl(principal.tenantId, limit);

  return new NextResponse(jsonl ? `${jsonl}\n` : "", {
    status: 200,
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Content-Disposition": 'attachment; filename="meowconsole-golden-eval.jsonl"',
      "Cache-Control": "no-store",
    },
  });
}
