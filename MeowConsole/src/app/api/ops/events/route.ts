/**
 * Real-Time Ops Control Plane Degradation SSE Push Endpoint (`GET /api/ops/events`).
 *
 * Pushes live `ops_state` frames (`killSwitchLevel`, `killSwitchReason`, `sheddedTools`,
 * `quotaHardExceeded`) to connected workspace tabs so write entries grey out immediately
 * whenever an admin triggers Kill Switch, Tool Shedding, or Hard Quota Cutoffs.
 */

import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime, type OpsControlBroadcastEvent } from "@/server/runtime";
import { SSE_RESPONSE_HEADERS } from "@/server/streaming/event-log";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<Response> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const runtimeSvc = getConsoleRuntime();
  const encoder = new TextEncoder();

  let unsubscribe: (() => void) | null = null;
  let heartbeat: ReturnType<typeof setInterval> | null = null;
  let closed = false;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const cleanup = () => {
        if (closed) return;
        closed = true;
        if (heartbeat) {
          clearInterval(heartbeat);
          heartbeat = null;
        }
        if (unsubscribe) {
          unsubscribe();
          unsubscribe = null;
        }
        try {
          controller.close();
        } catch {
          // Stream already closed
        }
      };

      const pushState = (payload: OpsControlBroadcastEvent) => {
        if (closed) return;
        try {
          controller.enqueue(
            encoder.encode(`event: ops_state\ndata: ${JSON.stringify(payload)}\n\n`),
          );
        } catch {
          cleanup();
        }
      };

      // Initial snapshot immediately on connect
      const snap = runtimeSvc.getOpsSnapshot(principal.tenantId);
      pushState({
        killSwitchLevel: snap.killSwitchLevel,
        killSwitchReason: snap.killSwitchReason,
        sheddedTools: Array.from(snap.sheddedTools),
        quotaHardExceeded: snap.quotaHardExceeded,
        activePolicyVersion: snap.activePolicyVersion,
        updatedAt: new Date().toISOString(),
      });

      unsubscribe = runtimeSvc.subscribeOps(principal.tenantId, pushState);

      heartbeat = setInterval(() => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(": ping\n\n"));
        } catch {
          cleanup();
        }
      }, 20_000);

      req.signal.addEventListener("abort", cleanup, { once: true });
    },
    cancel() {
      if (heartbeat) {
        clearInterval(heartbeat);
        heartbeat = null;
      }
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      closed = true;
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      ...SSE_RESPONSE_HEADERS,
    },
  });
}
