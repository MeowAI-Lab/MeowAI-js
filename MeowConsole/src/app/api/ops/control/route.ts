import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { KillSwitchLevelSchema } from "@/shared/protocol";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import {
  broadcastKillSwitchToBackends,
  broadcastToolSheddingToBackends,
  type BackendBroadcastResult,
} from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ControlActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("set_kill_switch"),
    level: KillSwitchLevelSchema,
    reason: z.string().max(300).default(""),
  }),
  z.object({
    action: z.literal("toggle_tool_shedding"),
    toolName: z.string().min(1).max(120),
    shed: z.boolean(),
  }),
  z.object({
    action: z.literal("update_spend_cap"),
    capMicroUsd: z.string().regex(/^\d+$/),
  }),
  z.object({
    action: z.literal("set_quota_hard_exceeded"),
    exceeded: z.boolean(),
  }),
]);

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  // Strict RBAC gate: ONLY admin or platform_admin role can mutate runtime emergency controls!
  const isPlatformAdmin = principal.roles.includes("platform_admin");
  const isTenantAdmin = principal.roles.includes("admin");
  if (!isPlatformAdmin && !isTenantAdmin) {
    return NextResponse.json(
      {
        error: "ADMIN_ROLE_REQUIRED",
        message: "Only 'admin' or 'platform_admin' role may mutate Kill Switch, Capability Shedding, or Spend Caps.",
      },
      { status: 403 },
    );
  }

  const parsed = ControlActionSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_CONTROL_PAYLOAD" }, { status: 400 });
  }

  const runtimeSvc = getConsoleRuntime();
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const cmd = parsed.data;
  let backendBroadcast: BackendBroadcastResult[] | undefined;

  if (cmd.action === "set_kill_switch") {
    if (isPlatformAdmin) {
      runtimeSvc.setKillSwitch(cmd.level, cmd.reason);
      backendBroadcast = await broadcastKillSwitchToBackends(
        principal,
        trace.traceparent,
        cmd.level,
        cmd.reason,
      );
    } else {
      // Tenant-scoped admin ONLY mutates their own tenantId (never triggers global fleet Kill Switch!)
      runtimeSvc.setKillSwitch(cmd.level, cmd.reason, principal.tenantId);
    }
  } else if (cmd.action === "toggle_tool_shedding") {
    if (isPlatformAdmin) {
      runtimeSvc.toggleToolShedding(cmd.toolName, cmd.shed);
      const shedTools = Array.from(runtimeSvc.getOpsSnapshot(principal.tenantId).sheddedTools);
      backendBroadcast = await broadcastToolSheddingToBackends(
        principal,
        trace.traceparent,
        cmd.toolName,
        cmd.shed,
        shedTools,
      );
    } else {
      // Tenant-scoped admin ONLY mutates their own tenantId tool shedding!
      runtimeSvc.toggleToolShedding(cmd.toolName, cmd.shed, principal.tenantId);
    }
  } else if (cmd.action === "set_quota_hard_exceeded") {
    if (!cmd.exceeded && !isPlatformAdmin) {
      return NextResponse.json(
        {
          error: "PLATFORM_ADMIN_REQUIRED",
          message: "Unlocking hard quota requires 'platform_admin' role.",
        },
        { status: 403 },
      );
    }
    runtimeSvc.setQuotaHardExceeded(cmd.exceeded, principal.tenantId);
  } else if (cmd.action === "update_spend_cap") {
    const res = runtimeSvc.updateSpendCap(principal.tenantId, BigInt(cmd.capMicroUsd));
    if (!res.ok) {
      return NextResponse.json({ error: res.code, message: res.message }, { status: 400 });
    }
  }

  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);
  return NextResponse.json({
    ok: true,
    ops: {
      killSwitchLevel: ops.killSwitchLevel,
      killSwitchReason: ops.killSwitchReason,
      sheddedTools: Array.from(ops.sheddedTools),
      spendCapMicroUsd: ops.spendCapMicroUsd,
      quotaHardExceeded: ops.quotaHardExceeded,
    },
    ...(backendBroadcast !== undefined
      ? {
          backendBroadcast,
          allBackendsAcked: backendBroadcast.every((r) => r.ok),
        }
      : {}),
  });
}
