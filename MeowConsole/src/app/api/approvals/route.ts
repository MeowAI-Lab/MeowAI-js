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
  const runtimeSvc = getConsoleRuntime();
  const tickets = runtimeSvc.approvals.listTickets(principal.tenantId, {
    userId: principal.userId,
    roles: principal.roles,
  });
  const auditReceipts = runtimeSvc.approvals.getAuditReceipts(principal.tenantId).slice(-20);
  const roleList: readonly string[] = principal.roles;
  const piiAccessLogs = roleList.includes("admin") || roleList.includes("compliance_auditor")
    ? runtimeSvc.approvals.getPiiAccessLogs(principal.tenantId, 20)
    : undefined;
  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);
  const res = NextResponse.json({
    tickets,
    auditReceipts,
    ...(piiAccessLogs ? { piiAccessLogs } : {}),
    ops: {
      killSwitchLevel: ops.killSwitchLevel,
      sheddedTools: Array.from(ops.sheddedTools),
      activePolicyVersion: ops.activePolicyVersion,
    },
  });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}
