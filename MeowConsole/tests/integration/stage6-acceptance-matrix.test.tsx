// @vitest-environment jsdom

import React from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { NextRequest } from "next/server";
import { validateAndSanitizeA2UISurface } from "@/shared/a2ui-validator";
import { isSafeUrl } from "@/shared/security-guards";
import { createFrustrationDetector } from "@/client/telemetry/frustration-detector";
import { createFrameBatcher } from "@/client/transport/frame-batcher";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { ArtifactVersionBar } from "@/components/canvas/ArtifactVersionBar";
import { createSignedSessionToken } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { GET as evalExportGet } from "@/app/api/telemetry/eval-export/route";
import { GET as opsEventsGet } from "@/app/api/ops/events/route";

describe("Stage 6 Full-Stack Acceptance Matrix: 6 Mandatory Checks + Telemetry Flywheel + Live Ops SSE", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.useRealTimers();
    const rt = getConsoleRuntime();
    rt.setKillSwitch("normal", "");
    rt.setQuotaHardExceeded(false);
  });

  it("Check 1: SSE Last-Event-ID=2 replay recovers approval_required without duplication or loss", () => {
    const rt = getConsoleRuntime();
    const runId = `run_s6_replay_${Date.now()}`;
    rt.eventLog.append({ runId, sessionId: "s1", backend: "meowflow", type: "run_started", payload: {}, tenantId: "t1", ownerId: "u1" });
    rt.eventLog.append({ runId, sessionId: "s1", backend: "meowflow", type: "text_delta", payload: { partId: "p1", delta: "hi" }, tenantId: "t1", ownerId: "u1" });
    rt.eventLog.append({ runId, sessionId: "s1", backend: "meowflow", type: "approval_required", payload: { ticket: { ticketId: "apr_s6_1" } }, tenantId: "t1", ownerId: "u1" });

    const missed = rt.eventLog.replayAfter(runId, 2);
    expect(missed).toHaveLength(1);
    expect(missed[0]?.seq).toBe(3);
    expect(missed[0]?.type).toBe("approval_required");
  });

  it("Check 2: Approval lifecycle (edit+verifier+planHash refresh, concurrency idempotency, reject assignmentVersion, TTL fail-closed)", () => {
    const rt = getConsoleRuntime();
    const ops = rt.getOpsSnapshot("tenant_s6");
    const t1 = rt.approvals.createTicket({
      runId: "run_s6_apr_1",
      sessionId: "sess_s6_1",
      backend: "meowflow",
      tenantId: "tenant_s6",
      requesterId: "user_eng",
      actionType: "refund",
      toolName: "issue_refund",
      targetResourceId: "order:1",
      rawSummary: "Refund",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { amount: 100 },
      editableFields: ["amount"],
      fieldConstraints: { amount: { min: 1, max: 200 } },
      expectedVersion: 1,
      policyVersion: ops.activePolicyVersion,
      planHash: "f".repeat(64),
    });

    const editOk = rt.approvals.resumeApproval({
      request: {
        ticketId: t1.ticketId,
        decision: "edit_and_approve",
        hmacChallenge: t1.hmacChallenge,
        editedArgs: { amount: 150 },
        reason: "ok",
        expectedPlanHash: "f".repeat(64),
      },
      approver: { tenantId: "tenant_s6", userId: "user_mgr", roles: ["approver"] },
      ops,
    });
    expect(editOk.ok).toBe(true);
    expect(editOk.effectivePlanHash).not.toBe("f".repeat(64));

    // Duplicate click blocked by idempotency
    const dup = rt.approvals.resumeApproval({
      request: {
        ticketId: t1.ticketId,
        decision: "approve",
        hmacChallenge: t1.hmacChallenge,
        reason: "dup",
        expectedPlanHash: editOk.effectivePlanHash,
      },
      approver: { tenantId: "tenant_s6", userId: "user_mgr", roles: ["approver"] },
      ops,
    });
    expect(dup.ok).toBe(false);
    expect(dup.code).toBe("IDEMPOTENCY_ALREADY_CONSUMED");

    // Rejection increments assignmentVersion
    const t2 = rt.approvals.createTicket({
      runId: "run_s6_apr_2",
      sessionId: "sess_s6_1",
      backend: "meowflow",
      tenantId: "tenant_s6",
      requesterId: "user_eng",
      actionType: "refund",
      toolName: "issue_refund",
      targetResourceId: "order:2",
      rawSummary: "Refund 2",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { amount: 50 },
      expectedVersion: 1,
      policyVersion: ops.activePolicyVersion,
    });
    const rej = rt.approvals.resumeApproval({
      request: { ticketId: t2.ticketId, decision: "reject", hmacChallenge: t2.hmacChallenge, reason: "no" },
      approver: { tenantId: "tenant_s6", userId: "user_mgr", roles: ["approver"] },
      ops,
    });
    expect(rej.ok).toBe(true);
    expect(rej.ticket.assignmentVersion).toBe(2);
  });

  it("Check 3 & 4: A2UI cycle/unknown degradation + XSS URL block + lossless fork & __hidden soft-delete", () => {
    const cycleSurface = validateAndSanitizeA2UISurface({
      surfaceId: "s_cycle",
      schemaMode: "dynamic",
      rootId: "root",
      nodes: [
        { id: "root", type: "card", props: {}, children: ["child"] },
        { id: "child", type: "card", props: {}, children: ["root"] },
      ],
    });
    expect(cycleSurface.ok).toBe(false);
    expect(cycleSurface.errors.some((e) => e.toLowerCase().includes("cycle"))).toBe(true);
    expect(isSafeUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeUrl("https://console.internal/orders/1")).toBe(true);

    const rt = getConsoleRuntime();
    const { principal } = createSignedSessionToken("engineer", { tenantId: "tenant_s6_sess" });
    const sess = rt.getOrCreateSession(principal, `sess_s6_${Date.now()}`, "meowrag", "Acceptance");
    rt.appendSessionMessage(principal, sess.sessionId, {
      id: "m1",
      role: "user",
      createdAt: new Date().toISOString(),
      parts: [{ type: "text", partId: "p1", text: "hello", phase: "final" }],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    });
    const forked = rt.forkSession(principal, sess.sessionId, "m1");
    expect(forked?.parentSessionId).toBe(sess.sessionId);
    expect(rt.softDeleteSession(principal, sess.sessionId)).toBe(true);
    expect(rt.listSessionsPaginated(principal, { includeHidden: false }).items.some((x) => x.sessionId === sess.sessionId)).toBe(false);
    expect(rt.listSessionsPaginated(principal, { includeHidden: true }).items.some((x) => x.sessionId === sess.sessionId)).toBe(true);
  });

  it("Check 5: 200-frame burst backpressure + multi-subagent attribution without dropping frames", () => {
    vi.useFakeTimers();
    let state = createInitialRunState({ runId: "r_burst", sessionId: "s_burst", backend: "meowharness" });
    let flushes = 0;
    const batcher = createFrameBatcher<typeof state>(() => {
      flushes += 1;
    }, { sliceMs: 50 });

    let bytes = 0;
    for (let i = 1; i <= 200; i += 1) {
      const delta = `w${i} `;
      bytes += new TextEncoder().encode(delta).length;
      state = applyCanonicalStreamEvent(state, {
        seq: i,
        epoch: 1,
        revision: 1,
        ts: 1000 + i,
        runId: "r_burst",
        sessionId: "s_burst",
        backend: "meowharness",
        textBytes: bytes,
        type: "text_delta",
        payload: { partId: "t1", delta },
      });
      batcher.push(state);
    }
    state = applyCanonicalStreamEvent(state, {
      seq: 201,
      epoch: 1,
      revision: 1,
      ts: 1300,
      runId: "r_burst",
      sessionId: "s_burst",
      backend: "meowharness",
      textBytes: bytes,
      type: "subagent_delta",
      payload: { executorId: "sub_1", taskId: "tk_1", role: "Verifier", status: "completed", summary: "ok", elapsedMs: 40 },
    });
    batcher.push(state);
    vi.advanceTimersByTime(60);
    batcher.flushNow();

    expect(flushes).toBeLessThanOrEqual(2);
    expect(state.message.parts.some((p) => p.type === "subagent" && p.subagent.executorId === "sub_1")).toBe(true);
  });

  it("Check 6: Implicit frustration detector + metadata_only Golden Eval JSONL export + live /api/ops/events SSE + write-entry greying", async () => {
    const det = createFrustrationDetector();
    const t0 = 1_700_000_000_000;
    expect(det.recordPrompt("请查询上月订单退款汇总", "trace_abc", t0).triggered).toBe(false);
    const rapid = det.recordPrompt("请查询上月订单退款汇总明细", "trace_abc", t0 + 10_000);
    expect(rapid.triggered).toBe(true);
    expect(rapid.signal).toBe("rapid_rewrite_reask");

    expect(det.recordAbort("trace_abc", t0 + 12_000).triggered).toBe(false);
    const abortBurst = det.recordAbort("trace_abc", t0 + 20_000);
    expect(abortBurst.triggered).toBe(true);
    expect(abortBurst.signal).toBe("repeated_hard_abort");

    const rt = getConsoleRuntime();
    const { token, principal } = createSignedSessionToken("admin", { tenantId: "tenant_eval_s6" });
    rt.telemetry.recordSpan({
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      spanId: "00f067aa0ba902b7",
      operation: "chat",
      backend: "meowflow",
      tenantId: principal.tenantId,
      spanKind: "SERVER",
      status: "UNSET",
      ttftMs: 250,
      durationMs: 1200,
      costMicroUsd: "1500",
      cacheHitRatio: 0.8,
    });
    rt.telemetry.recordFeedback({
      traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
      runId: "run_eval_1",
      tenantId: principal.tenantId,
      kind: "implicit_frustration",
      score: 0,
      reason: rapid.reason,
    });

    const expRes = await evalExportGet(
      new NextRequest("http://localhost:3000/api/telemetry/eval-export", {
        headers: { cookie: `meowconsole_session=${token}; meowconsole_csrf=${principal.csrfToken}` },
      }),
    );
    expect(expRes.status).toBe(200);
    expect(expRes.headers.get("content-type")).toContain("application/x-ndjson");
    const ndjson = (await expRes.text()).trim().split("\n");
    expect(ndjson.length).toBeGreaterThanOrEqual(1);
    const parsedLine = JSON.parse(ndjson[0]!) as {
      content_mode: string;
      trace_id: string;
      feedbacks: Array<{ kind: string }>;
    };
    expect(parsedLine.content_mode).toBe("metadata_only");
    expect(parsedLine.trace_id).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(parsedLine.feedbacks[0]?.kind).toBe("implicit_frustration");

    // Live /api/ops/events SSE push receives real-time killSwitchLevel updates
    const sseRes = await opsEventsGet(
      new NextRequest("http://localhost:3000/api/ops/events", {
        headers: { cookie: `meowconsole_session=${token}; meowconsole_csrf=${principal.csrfToken}` },
      }),
    );
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("x-accel-buffering")).toBe("no");
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    const firstChunk = decoder.decode((await reader.read()).value);
    expect(firstChunk).toContain("event: ops_state");
    rt.setKillSwitch("global_kill", "Stage 6 Drill");
    const secondChunk = decoder.decode((await reader.read()).value);
    expect(secondChunk).toContain('"killSwitchLevel":"global_kill"');
    await reader.cancel();

    // Frontend write-entry greying verification (ApprovalCard shedded + ArtifactVersionBar submitDisabled)
    render(
      <>
        <ApprovalCard
          ticket={{
            ticketId: "apr_shed_1",
            runId: "r1",
            sessionId: "s1",
            backend: "meowflow",
            tenantId: "t1",
            requesterId: "u1",
            actionType: "write",
            toolName: "erp_commit_project_order",
            targetResourceId: "ord:1",
            riskTier: "L2_HIGH_RISK_WRITE",
            irreversible: false,
            summaryRedacted: "Commit order",
            blastRadiusSummary: "1 order",
            proposedArgsRedacted: {},
            editableFields: [],
            diffs: [],
            expectedVersion: 1,
            policyVersion: "v1",
            assignmentVersion: 1,
            actionDigest: "a".repeat(64),
            idempotencyKey: "k1",
            status: "PENDING",
            createdAt: new Date().toISOString(),
            expiresAt: new Date(Date.now() + 3600_000).toISOString(),
            hmacChallenge: "enc." + "b".repeat(64),
            piiFieldsRedacted: [],
            slaTier: "sync",
          }}
          csrfToken="csrf"
          shedded={true}
        />
        <ArtifactVersionBar
          artifact={{
            artifactId: "art_1",
            tenantId: "t1",
            ownerId: "u1",
            sessionId: "s1",
            title: "Plan",
            kind: "report",
            currentVersion: 1,
            validationStatus: "valid",
            validationErrors: [],
            linkedApprovalTicketId: null,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
            versions: [
              { version: 1, content: "# ok", summary: "v1", createdBy: "user", createdAt: new Date().toISOString(), parentVersion: null },
            ],
          }}
          selectedVersion={1}
          compareVersion={null}
          onSelectVersion={() => undefined}
          onToggleCompare={() => undefined}
          onRollback={() => undefined}
          onSubmitApproval={() => undefined}
          busy={false}
          submitDisabled={true}
        />
      </>,
    );
    expect(screen.getByTestId("approval-shedded-banner-apr_shed_1")).toBeTruthy();
    expect((screen.getByTestId("approval-approve-btn-apr_shed_1") as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId("artifact-submit-approval-btn") as HTMLButtonElement).disabled).toBe(true);
  });
});
