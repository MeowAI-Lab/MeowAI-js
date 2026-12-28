/**
 * Inbound Async HITL Approval Webhook Endpoint (`POST /api/webhooks/approvals`).
 *
 * Mirrors `MeowFlow` `WebhookHmacVerifier` contract:
 * - Constant-time HMAC-SHA256 verification over `${timestamp}.${rawBody}` (`x-meow-signature`)
 * - Strict ±300s anti-replay timestamp window (`x-meow-timestamp`, integer Unix seconds)
 * - Atomic `(turn_id, call_id)` deduplication backed by SQLite `webhook_dedup_keys`
 */

import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import type { BackendKind } from "@/shared/protocol";
import { verifyApprovalWebhookHeaders } from "@/server/crypto/webhook-hmac";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const VALID_BACKENDS: ReadonlySet<string> = new Set<BackendKind>([
  "meowrag",
  "meowwiki",
  "meowflow",
  "meowharness",
  "meowgate",
  "meowvoice",
  "meowhub",
  "meowontology",
  "agui_external",
]);

function firstHeader(req: NextRequest, names: readonly string[]): string {
  for (const name of names) {
    const val = req.headers.get(name)?.trim();
    if (val) return val;
  }
  return "";
}

const WebhookPayloadSchema = z.object({
  turn_id: z.string().min(1).max(128),
  call_id: z.string().min(1).max(128),
  ticket_id: z.string().min(1).max(128),
  tenant_id: z.string().min(1).max(128),
  status: z.enum(["rejected", "expired", "indeterminate", "escalated", "status_update"]),
  detail: z.string().max(1000).optional(),
  escalated_to: z.string().max(128).optional(),
});

export async function POST(req: NextRequest): Promise<NextResponse> {
  // Verify HMAC directly over raw HTTP request body bytes (never re-serialized JSON!)
  const rawBodyBytes = Buffer.from(await req.arrayBuffer());
  const rawTimestamp = firstHeader(req, [
    "x-meow-timestamp",
    "x-meowflow-timestamp",
    "x-meowharness-timestamp",
    "x-meowhub-timestamp",
    "x-meowvoice-timestamp",
  ]);
  const rawSignature = firstHeader(req, [
    "x-meow-signature",
    "x-meowflow-signature",
    "x-meowharness-signature",
    "x-meowhub-signature",
    "x-meowvoice-signature",
  ]);
  const sigCheck = verifyApprovalWebhookHeaders({
    rawBody: rawBodyBytes,
    rawTimestamp,
    rawSignature,
  });
  if (!sigCheck.ok) {
    return NextResponse.json(
      { ok: false, error: sigCheck.error, message: sigCheck.message },
      { status: 401 },
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawBodyBytes.toString("utf8"));
  } catch {
    return NextResponse.json(
      { ok: false, error: "INVALID_WEBHOOK_JSON", message: "Request body is not valid JSON." },
      { status: 400 },
    );
  }
  const headerTurnId = firstHeader(req, [
    "x-meow-turn-id",
    "x-meowflow-turn-id",
    "x-meowharness-turn-id",
    "x-meowhub-turn-id",
  ]);
  const headerCallId = firstHeader(req, [
    "x-meow-call-id",
    "x-meowflow-call-id",
    "x-meowharness-call-id",
    "x-meowhub-call-id",
  ]);
  const mergedInput =
    parsedJson && typeof parsedJson === "object" && !Array.isArray(parsedJson)
      ? {
          ...(headerTurnId ? { turn_id: headerTurnId } : {}),
          ...(headerCallId ? { call_id: headerCallId } : {}),
          ...(parsedJson as Record<string, unknown>),
        }
      : parsedJson;
  const parsed = WebhookPayloadSchema.safeParse(mergedInput);
  if (!parsed.success) {
    return NextResponse.json(
      { ok: false, error: "INVALID_WEBHOOK_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const data = parsed.data;
  const runtimeSvc = getConsoleRuntime();

  if (!runtimeSvc.claimWebhookDedupKey(data.turn_id, data.call_id)) {
    return NextResponse.json(
      {
        ok: false,
        error: "WEBHOOK_REPLAY_DUPLICATE",
        message: `Duplicate webhook callback for (${data.turn_id}, ${data.call_id}).`,
      },
      { status: 409 },
    );
  }

  const existing = runtimeSvc.approvals.getTicket(data.ticket_id, data.tenant_id);
  if (!existing) {
    return NextResponse.json(
      { ok: false, error: "APPROVAL_TICKET_NOT_FOUND", message: "Ticket not found in tenant scope." },
      { status: 404 },
    );
  }

  let updatedTicket = existing;
  if (data.status !== "status_update") {
    updatedTicket =
      runtimeSvc.approvals.applyVerifiedWebhookStatus({
        ticketId: data.ticket_id,
        tenantId: data.tenant_id,
        status: data.status,
        detail: data.detail,
        escalatedTo: data.escalated_to,
      }) ?? existing;
  }

  const eventBackend: BackendKind = VALID_BACKENDS.has(updatedTicket.backend)
    ? (updatedTicket.backend as BackendKind)
    : "meowflow";
  runtimeSvc.eventLog.append({
    runId: updatedTicket.runId,
    sessionId: updatedTicket.sessionId,
    backend: eventBackend,
    type: data.status === "rejected" || data.status === "expired" ? "approval_resolved" : "state_delta",
    payload: {
      source: "webhook_callback",
      turnId: data.turn_id,
      callId: data.call_id,
      ticketId: updatedTicket.ticketId,
      status: updatedTicket.status,
      slaStage: updatedTicket.slaStage,
      escalatedTo: updatedTicket.escalatedTo,
      detail: data.detail ?? "",
    },
    tenantId: updatedTicket.tenantId,
    ownerId: updatedTicket.requesterId,
  });

  return NextResponse.json({
    ok: true,
    ticket: updatedTicket,
    dedupKey: `${data.turn_id}:${data.call_id}`,
  });
}
