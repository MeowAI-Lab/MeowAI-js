// @vitest-environment jsdom

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { NextRequest } from "next/server";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import {
  ApprovalControlPlane,
  classifyActionRiskTier,
  PinnedKeyRegistry,
} from "@/server/crypto/receipts";
import { redactPiiByRole } from "@/server/crypto/pii-gateway";
import { signApprovalWebhookPayload } from "@/server/crypto/webhook-hmac";
import { ConsoleRuntime, getConsoleRuntime } from "@/server/runtime";
import { ConsoleSqliteStore } from "@/server/storage/console-sqlite-store";
import { POST as webhookPost } from "@/app/api/webhooks/approvals/route";

const TEST_SECRET = "stage3-hitl-test-hmac-secret-at-least-32-chars!!";
const DEFAULT_OPS = {
  killSwitchLevel: "normal" as const,
  sheddedTools: new Set<string>(),
  activePolicyVersion: "policy-2026.12-v1",
};

describe("Stage 3: HITL Approval Control Plane Full Lifecycle", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    for (const dir of tempDirs.splice(0)) {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("classifies unknown actions fail-closed as L2_HIGH_RISK_WRITE (never L0_READ)", () => {
    expect(classifyActionRiskTier("mystery_vendor_action")).toBe("L2_HIGH_RISK_WRITE");
    expect(classifyActionRiskTier("")).toBe("L2_HIGH_RISK_WRITE");
    expect(classifyActionRiskTier("get_order_status")).toBe("L0_READ");
    expect(classifyActionRiskTier("draft_ticket_reply")).toBe("L1_REVERSIBLE_WRITE");
    expect(classifyActionRiskTier("wire_transfer_funds")).toBe("L3_CRITICAL_RESTRICTED");
  });

  it("enforces objective Verifier on edit_and_approve and refreshes planHash after valid edit", () => {
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const cp = new ApprovalControlPlane(reg, TEST_SECRET);
    const initialPlanHash = "a".repeat(64);
    const ticket = cp.createTicket({
      runId: "run_edit_1",
      sessionId: "sess_edit_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_eng",
      actionType: "refund",
      toolName: "issue_refund",
      targetResourceId: "order:ORD-500",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Refund order ORD-500",
      blastRadiusSummary: "Single order refund",
      rawProposedArgs: { amount: 100, currency: "USD" },
      editableFields: ["amount"],
      fieldConstraints: {
        amount: { min: 1, max: 500, maxDeltaPercent: 50 },
      },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
      planHash: initialPlanHash,
    });

    // Violates maxDeltaPercent (100 -> 300 is +200% > 50%)
    const rejected = cp.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "edit_and_approve",
        hmacChallenge: ticket.hmacChallenge,
        editedArgs: { amount: 300 },
        reason: "bump amount",
        expectedPlanHash: initialPlanHash,
      },
      approver: { tenantId: "tenant_a", userId: "user_mgr", roles: ["approver"] },
      ops: DEFAULT_OPS,
    });
    expect(rejected.ok).toBe(false);
    expect(rejected.status).toBe(400);
    expect(rejected.code).toBe("EDITED_ARGS_VERIFIER_REJECTED");

    // Valid edit within constraint (100 -> 120 is +20% <= 50%)
    const approved = cp.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "edit_and_approve",
        hmacChallenge: ticket.hmacChallenge,
        editedArgs: { amount: 120 },
        reason: "adjusted within policy",
        expectedPlanHash: initialPlanHash,
      },
      approver: { tenantId: "tenant_a", userId: "user_mgr", roles: ["approver"] },
      ops: DEFAULT_OPS,
    });
    expect(approved.ok).toBe(true);
    expect(approved.ticket.status).toBe("EXECUTED");
    expect(approved.ticket.actionDigest).not.toBe(ticket.actionDigest);
    expect(approved.effectivePlanHash).toBeTruthy();
    expect(approved.effectivePlanHash).not.toBe(initialPlanHash);
    expect(approved.ticket.planHash).toBe(approved.effectivePlanHash);
  });

  it("persists approval tickets, consumed idempotency keys, and Ed25519 receipts across SQLite WAL restarts", () => {
    const dir = mkdtempSync(join(tmpdir(), "meowconsole-stage3-"));
    tempDirs.push(dir);
    const dbPath = join(dir, "console.sqlite");

    const store1 = new ConsoleSqliteStore(dbPath);
    const cp1 = new ApprovalControlPlane(
      PinnedKeyRegistry.createDefaultDevRegistry(),
      TEST_SECRET,
      store1,
    );
    const t = cp1.createTicket({
      runId: "run_persist_1",
      sessionId: "sess_persist_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_eng",
      actionType: "write",
      toolName: "update_quota",
      targetResourceId: "acct:ACC-9",
      rawSummary: "Update quota",
      blastRadiusSummary: "Single account",
      rawProposedArgs: { quota: 50 },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
    });
    const res1 = cp1.resumeApproval({
      request: {
        ticketId: t.ticketId,
        decision: "approve",
        hmacChallenge: t.hmacChallenge,
        reason: "ok",
      },
      approver: { tenantId: "tenant_a", userId: "user_mgr", roles: ["approver"] },
      ops: DEFAULT_OPS,
    });
    expect(res1.ok).toBe(true);

    // Simulate process restart with fresh ApprovalControlPlane backed by same SQLite file
    const store2 = new ConsoleSqliteStore(dbPath);
    const cp2 = new ApprovalControlPlane(
      PinnedKeyRegistry.createDefaultDevRegistry(),
      TEST_SECRET,
      store2,
    );
    const hydrated = cp2.getTicket(t.ticketId, "tenant_a");
    expect(hydrated?.status).toBe("EXECUTED");
    expect(cp2.getAuditReceipts("tenant_a")).toHaveLength(2);

    // Replay MUST fail-closed after restart!
    const replay = cp2.resumeApproval({
      request: {
        ticketId: t.ticketId,
        decision: "approve",
        hmacChallenge: t.hmacChallenge,
        reason: "replay",
      },
      approver: { tenantId: "tenant_a", userId: "user_mgr", roles: ["approver"] },
      ops: DEFAULT_OPS,
    });
    expect(replay.ok).toBe(false);
    expect(replay.code).toBe("IDEMPOTENCY_ALREADY_CONSUMED");
  });

  it("enforces regulated-domain licensed sign-off hard lock", () => {
    const cp = new ApprovalControlPlane(PinnedKeyRegistry.createDefaultDevRegistry(), TEST_SECRET);
    const t = cp.createTicket({
      runId: "run_med_1",
      sessionId: "sess_med_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_nurse",
      actionType: "clinical_order",
      toolName: "prescribe_dosage",
      targetResourceId: "patient:PAT-101",
      regulatedDomain: "healthcare",
      requiredLicense: "license:physician",
      rawSummary: "Prescribe updated dosage",
      blastRadiusSummary: "Patient treatment plan",
      rawProposedArgs: { mg: 10 },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
    });

    // Unlicensed admin is STILL blocked (403 DENIED_REGULATED_LICENSE)
    const denied = cp.resumeApproval({
      request: {
        ticketId: t.ticketId,
        decision: "approve",
        hmacChallenge: t.hmacChallenge,
        reason: "admin override attempt",
      },
      approver: { tenantId: "tenant_a", userId: "user_admin", roles: ["admin", "approver"] },
      ops: DEFAULT_OPS,
    });
    expect(denied.ok).toBe(false);
    expect(denied.status).toBe(403);
    expect(denied.code).toBe("DENIED_REGULATED_LICENSE");

    // Licensed physician succeeds
    const allowed = cp.resumeApproval({
      request: {
        ticketId: t.ticketId,
        decision: "approve",
        hmacChallenge: t.hmacChallenge,
        reason: "clinically verified",
      },
      approver: {
        tenantId: "tenant_a",
        userId: "dr_chen",
        roles: ["approver"],
        licenses: ["license:physician"],
      },
      ops: DEFAULT_OPS,
    });
    expect(allowed.ok).toBe(true);
    expect(allowed.ticket.status).toBe("EXECUTED");
  });

  it("applies role-tiered PII redaction and writes PII access audit logs", () => {
    const raw =
      "Contact 13812345678 card 6222021234567890123 email alice@example.com key sk-1234567890abcdefghij";
    const eng = redactPiiByRole(raw, ["engineer"]);
    expect(eng.maskTier).toBe("full_mask");
    expect(eng.redactedText).toContain("[REDACTED_PHONE]");
    expect(eng.redactedText).toContain("[REDACTED_BANK_CARD]");
    expect(eng.redactedText).toContain("[REDACTED_API_KEY]");

    const apr = redactPiiByRole(raw, ["approver"]);
    expect(apr.maskTier).toBe("partial_verify");
    expect(apr.redactedText).toContain("138****5678");
    expect(apr.redactedText).toContain("****0123");
    expect(apr.redactedText).toContain("[REDACTED_EMAIL]");
    expect(apr.redactedText).toContain("[REDACTED_API_KEY]"); // Secrets NEVER partially unmasked!

    const cp = new ApprovalControlPlane(PinnedKeyRegistry.createDefaultDevRegistry(), TEST_SECRET);
    cp.createTicket({
      runId: "run_pii_1",
      sessionId: "sess_pii_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_eng",
      actionType: "payout",
      toolName: "payout_account",
      targetResourceId: "acct:1",
      rawSummary: raw,
      blastRadiusSummary: "Single payout",
      rawProposedArgs: { phone: "13812345678" },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
    });

    const listForApprover = cp.listTickets("tenant_a", {
      userId: "user_approver",
      roles: ["approver"],
    });
    expect(listForApprover[0]?.piiMaskTier).toBe("partial_verify");
    expect(listForApprover[0]?.proposedArgsRedacted.phone).toBe("138****5678");

    const logs = cp.getPiiAccessLogs("tenant_a");
    expect(logs.length).toBeGreaterThanOrEqual(1);
    expect(logs[0]?.viewerId).toBe("user_approver");
    expect(logs[0]?.maskTier).toBe("partial_verify");
  });

  it("advances 3-tier async SLA state machine: T+4h remind -> T+12h escalate -> T+24h fail-closed cancel", () => {
    const t0 = Date.parse("2026-12-26T00:00:00.000Z");
    const cp = new ApprovalControlPlane(PinnedKeyRegistry.createDefaultDevRegistry(), TEST_SECRET);
    const ticket = cp.createTicket({
      runId: "run_sla_1",
      sessionId: "sess_sla_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_eng",
      actionType: "deploy",
      toolName: "deploy_release",
      targetResourceId: "svc:edge-gateway",
      rawSummary: "Deploy release",
      blastRadiusSummary: "Edge gateway rollout",
      rawProposedArgs: { tag: "v2.4.0" },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
      slaTier: "async_24h",
      escalationTarget: "vp_ops",
      createdAtMs: t0,
      ttlSeconds: 30 * 3600,
    });

    // T+4h -> reminded_4h
    const tr4 = cp.evaluateSlaEscalations(t0 + 4 * 3600 * 1000 + 1000, "tenant_a");
    expect(tr4).toHaveLength(1);
    expect(tr4[0]?.toStage).toBe("reminded_4h");
    expect(cp.getTicket(ticket.ticketId, "tenant_a")?.status).toBe("PENDING");

    // T+12h -> escalated_12h
    const tr12 = cp.evaluateSlaEscalations(t0 + 12 * 3600 * 1000 + 1000, "tenant_a");
    expect(tr12).toHaveLength(1);
    expect(tr12[0]?.toStage).toBe("escalated_12h");
    expect(cp.getTicket(ticket.ticketId, "tenant_a")?.escalatedTo).toBe("vp_ops");

    // T+24h -> EXPIRED_CANCELLED (Fail-Closed, NEVER auto-approved)
    const tr24 = cp.evaluateSlaEscalations(t0 + 24 * 3600 * 1000 + 1000, "tenant_a");
    expect(tr24).toHaveLength(1);
    expect(tr24[0]?.expiredFailClosed).toBe(true);
    const finalTicket = cp.getTicket(ticket.ticketId, "tenant_a");
    expect(finalTicket?.status).toBe("EXPIRED_CANCELLED");
    expect(finalTicket?.slaStage).toBe("expired_24h");
  });

  it("verifies HMAC + ±300s replay window + (turn_id, call_id) dedup on POST /api/webhooks/approvals", async () => {
    const runtimeSvc = getConsoleRuntime();
    const ticket = runtimeSvc.approvals.createTicket({
      runId: "run_wh_1",
      sessionId: "sess_wh_1",
      backend: "meowflow",
      tenantId: "tenant_wh",
      requesterId: "user_eng",
      actionType: "write",
      toolName: "sync_ledger",
      targetResourceId: "ledger:L-1",
      rawSummary: "Sync ledger",
      blastRadiusSummary: "Ledger L-1",
      rawProposedArgs: { amount: 10 },
      expectedVersion: 1,
      policyVersion: DEFAULT_OPS.activePolicyVersion,
    });

    const bodyObj = {
      turn_id: "turn_wh_100",
      call_id: "call_wh_200",
      ticket_id: ticket.ticketId,
      tenant_id: "tenant_wh",
      status: "escalated",
      escalated_to: "director_oncall",
      detail: "Escalated from async workflow",
    };
    const rawBody = JSON.stringify(bodyObj);
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Out-of-window timestamp rejected (401)
    const oldTs = nowSec - 600;
    const oldRes = await webhookPost(
      new NextRequest("http://localhost:3000/api/webhooks/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-meow-timestamp": String(oldTs),
          "x-meow-signature": signApprovalWebhookPayload(rawBody, oldTs),
        },
        body: rawBody,
      }),
    );
    expect(oldRes.status).toBe(401);

    // 2. Tampered signature rejected (401)
    const badSigRes = await webhookPost(
      new NextRequest("http://localhost:3000/api/webhooks/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-meow-timestamp": String(nowSec),
          "x-meow-signature": "0".repeat(64),
        },
        body: rawBody,
      }),
    );
    expect(badSigRes.status).toBe(401);

    // 3. Valid signed webhook accepted (200)
    const validSig = signApprovalWebhookPayload(rawBody, nowSec);
    const okRes = await webhookPost(
      new NextRequest("http://localhost:3000/api/webhooks/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-meow-timestamp": String(nowSec),
          "x-meow-signature": validSig,
        },
        body: rawBody,
      }),
    );
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { ok: boolean; ticket: { escalatedTo?: string } };
    expect(okJson.ok).toBe(true);
    expect(okJson.ticket.escalatedTo).toBe("director_oncall");

    // 4. Replay of same (turn_id, call_id) rejected (409 WEBHOOK_REPLAY_DUPLICATE)
    const dupRes = await webhookPost(
      new NextRequest("http://localhost:3000/api/webhooks/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-meow-timestamp": String(nowSec),
          "x-meow-signature": validSig,
        },
        body: rawBody,
      }),
    );
    expect(dupRes.status).toBe(409);
  });

  it("enforces idempotent Undo ticket creation (no duplicate compensation tickets)", () => {
    const rt = new ConsoleRuntime(":memory:");
    const now = Date.now();
    const principal = {
      userId: "user_eng",
      displayName: "Engineer",
      tenantId: "tenant_undo",
      roles: ["engineer"] as const,
      csrfToken: "csrf_1234",
      issuedAt: now,
      expiresAt: now + 3600_000,
    };
    const ticket = rt.approvals.createTicket({
      runId: "run_undo_1",
      sessionId: "sess_undo_1",
      backend: "meowflow",
      tenantId: "tenant_undo",
      requesterId: "user_eng",
      actionType: "write",
      toolName: "update_price",
      targetResourceId: "sku:SKU-9",
      irreversible: false,
      rawSummary: "Update price",
      blastRadiusSummary: "Single SKU",
      rawProposedArgs: { price: 99 },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_undo").activePolicyVersion,
    });
    rt.approvals.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "approve",
        hmacChallenge: ticket.hmacChallenge,
        reason: "approved",
      },
      approver: { tenantId: "tenant_undo", userId: "user_mgr", roles: ["approver"] },
      ops: rt.getOpsSnapshot("tenant_undo"),
    });

    const u1 = rt.createUndoTicketForExecutedApproval(principal, ticket.ticketId, "revert");
    const u2 = rt.createUndoTicketForExecutedApproval(principal, ticket.ticketId, "revert again");
    expect(u1.ok && u2.ok).toBe(true);
    if (u1.ok && u2.ok) {
      expect(u1.reused).toBe(false);
      expect(u2.reused).toBe(true);
      expect(u2.ticket.ticketId).toBe(u1.ticket.ticketId);
    }
  });

  it("renders approval_id, impactAmount, SLA progress, full-field BiDi alert, and Clarify mini-form in ApprovalCard", async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        ok: true,
        message: "Clarification recorded",
        ticket: { ...ticket },
      }),
    });
    vi.stubGlobal("fetch", fetchMock);

    const ticket = {
      ticketId: "apr_ui_stage3",
      runId: "run_ui_1",
      sessionId: "sess_ui_1",
      backend: "meowflow",
      tenantId: "tenant_a",
      requesterId: "user_eng",
      actionType: "refund",
      toolName: "issue_refund",
      targetResourceId: "order:ORD-1",
      riskTier: "L2_HIGH_RISK_WRITE" as const,
      irreversible: false,
      summaryRedacted: "Refund \u202Eorder ORD-1",
      blastRadiusSummary: "Single order",
      proposedArgsRedacted: { amount: 250 },
      editableFields: ["amount"],
      diffs: [],
      expectedVersion: 1,
      policyVersion: "policy-2026.12-v1",
      assignmentVersion: 1,
      actionDigest: "b".repeat(64),
      idempotencyKey: "idem_ui_1",
      status: "PENDING" as const,
      createdAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
      hmacChallenge: "encoded." + "c".repeat(64),
      piiFieldsRedacted: ["phone"],
      piiMaskTier: "partial_verify" as const,
      slaTier: "async_24h" as const,
      slaStage: "escalated_12h" as const,
      escalatedTo: "vp_ops",
      impactAmountDisplay: "$250.00",
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      clarifyFields: [
        {
          name: "refund_reason_code",
          label: "退款原因码",
          type: "select" as const,
          required: true,
          options: ["damaged", "duplicate"],
        },
      ],
    };

    render(<ApprovalCard ticket={ticket} csrfToken="csrf_tok" currentUserId="user_mgr" />);

    expect(screen.getByTestId("approval-id-apr_ui_stage3").textContent).toBe("apr_ui_stage3");
    expect(screen.getByTestId("approval-impact-amount-apr_ui_stage3").textContent).toBe("$250.00");
    expect(screen.getByTestId("approval-sla-progress-apr_ui_stage3").textContent).toContain("vp_ops");
    expect(screen.getByTestId("trojan-source-bidi-alert")).toBeTruthy();
    expect(screen.getByTestId("approval-trace-link-apr_ui_stage3").getAttribute("href")).toContain(
      "/ops?trace=4bf92f3577b34da6a3ce929d0e0e4736",
    );

    // Open Clarify mini-form and submit
    fireEvent.click(screen.getByTestId("approval-clarify-toggle-apr_ui_stage3"));
    const selectEl = screen.getByRole("combobox");
    fireEvent.change(selectEl, { target: { value: "damaged" } });
    fireEvent.change(screen.getByTestId("approval-clarify-input-apr_ui_stage3"), {
      target: { value: "请提供破损照片单号" },
    });
    fireEvent.click(screen.getByTestId("approval-clarify-submit-apr_ui_stage3"));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
    const sentBody = JSON.parse((fetchMock.mock.calls[0]?.[1] as { body: string }).body) as {
      decision: string;
      clarifyAnswers?: Record<string, unknown>;
    };
    expect(sentBody.decision).toBe("clarify");
    expect(sentBody.clarifyAnswers).toEqual({ refund_reason_code: "damaged" });
  });
});
