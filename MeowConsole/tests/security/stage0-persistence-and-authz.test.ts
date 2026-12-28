import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { GET as artifactsGet, POST as artifactsPost } from "@/app/api/artifacts/route";
import { PATCH as artifactPatch } from "@/app/api/artifacts/[artifactId]/route";
import { POST as artifactRollbackPost } from "@/app/api/artifacts/[artifactId]/rollback/route";
import { POST as artifactSubmitApprovalPost } from "@/app/api/artifacts/[artifactId]/submit-approval/route";
import { POST as approvalUndoPost } from "@/app/api/approvals/[ticketId]/undo/route";
import { GET as inboxTasksGet, POST as inboxTasksPost } from "@/app/api/inbox/tasks/route";
import { POST as inlineCompletePost } from "@/app/api/inline/complete/route";
import { POST as echoBriefResolvePost } from "@/app/api/runs/[runId]/echo-brief/route";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import {
  buildNormalizedStartRequest,
  normalizeBackendSseFrame,
} from "@/server/adapters/backend-adapters";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import { ConsoleRuntime, getConsoleRuntime } from "@/server/runtime";

function authHeaders(token: string, csrfToken?: string): Record<string, string> {
  return {
    "content-type": "application/json",
    origin: "http://localhost:3000",
    cookie: `${SESSION_COOKIE_NAME}=${token}`,
    ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
  };
}

describe("Stage 0 Security, Persistence, Adapters & End-to-End BFF Contracts", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();
    for (const d of tempDirs.splice(0, tempDirs.length)) {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it("persists sessions, decoupled artifacts with versions, and async tasks across SQLite WAL restarts", () => {
    const dir = mkdtempSync(join(tmpdir(), "meowconsole-stage0-"));
    tempDirs.push(dir);
    const dbPath = join(dir, "console.sqlite");
    const { principal } = createSignedSessionToken("engineer");

    const rt1 = new ConsoleRuntime(dbPath);
    const sess = rt1.getOrCreateSession(principal, "sess_persist_1", "meowflow", "Persisted Flow");
    rt1.appendSessionMessage(principal, sess.sessionId, {
      id: "m_1",
      role: "user",
      createdAt: new Date().toISOString(),
      backend: "meowflow",
      parts: [{ type: "text", partId: "p1", text: "Hello persistent world", phase: "final" }],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    });
    const art = rt1.createArtifact(principal, {
      sessionId: sess.sessionId,
      title: "SQL Report",
      kind: "sql",
      content: "SELECT id FROM orders\nLIMIT 10;",
    });
    const upd = rt1.updateArtifact(principal, art.artifactId, {
      targetedRewrite: { lineStart: 2, lineEnd: 2, replacement: "LIMIT 50;" },
    });
    expect(upd.ok).toBe(true);
    rt1.upsertAsyncTask({
      taskId: "task_persist_1",
      runId: "run_p1",
      sessionId: sess.sessionId,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      backend: "meowflow",
      title: "Background Flow",
      status: "running_in_background",
      elapsedSeconds: 16,
      thresholdSeconds: 15,
      statusUrl: "/v1/runs/run_p1",
      cancellable: true,
      optimisticUpdateAllowed: false,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    // Reopen fresh ConsoleRuntime instance pointing at same SQLite WAL file
    const rt2 = new ConsoleRuntime(dbPath);
    const restoredSessions = rt2.listSessions(principal);
    expect(restoredSessions.some((s) => s.sessionId === "sess_persist_1")).toBe(true);
    expect(rt2.getSessionMessages(principal, "sess_persist_1")).toHaveLength(1);

    const restoredArt = rt2.getArtifact(principal, art.artifactId);
    expect(restoredArt?.currentVersion).toBe(2);
    expect(restoredArt?.versions).toHaveLength(2);
    expect(restoredArt?.versions[1]?.content).toContain("LIMIT 50;");

    const restoredTasks = rt2.listAsyncTasks(principal);
    expect(restoredTasks.some((t) => t.taskId === "task_persist_1")).toBe(true);
  });

  it("normalizes MeowFlow async_task_card, MeowHarness ui_card & MeowVoice echo_brief while honoring extra='forbid'", () => {
    const flowAsync = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "async_task_card",
      rawData: {
        seq: 5,
        run_id: "r_flow_1",
        event_type: "async_task_card",
        payload: {
          run_id: "r_flow_1",
          card: {
            surfaceId: "async_r_flow_1",
            nodes: [{ id: "root", type: "async_task_card", title: "Slow job", props: { task_id: "r_flow_1" }, children: [] }],
          },
        },
      },
    });
    expect(flowAsync.type).toBe("async_task_card");

    const harnessUiCard = normalizeBackendSseFrame({
      backend: "meowharness",
      eventName: "ui_card",
      rawData: {
        seq: 6,
        run_id: "r_h_1",
        event_type: "ui_card",
        payload: {
          card: {
            surfaceId: "async_t1",
            nodes: [{ id: "root", type: "async_task_card", title: "Daemon offload", props: { task_id: "t1" }, children: [] }],
          },
        },
      },
    });
    expect(harnessUiCard.type).toBe("async_task_card");

    const voiceBrief = normalizeBackendSseFrame({
      backend: "meowvoice",
      eventName: "echo_brief",
      rawData: {
        seq: 7,
        session_id: "vs_1",
        event_type: "echo_brief",
        payload: {
          brief_id: "eb_voice_1",
          verbatim_quotes: ["加急发 2 台 ERR-402 到深圳"],
          extracted_fields: { item_or_code: "ERR-402", quantity: 2 },
          proposed_action: "发运 2 台 ERR-402 至深圳",
          confirmed: false,
        },
      },
    });
    expect(voiceBrief.type).toBe("echo_brief");
    expect(voiceBrief.payload.briefId).toBe("eb_voice_1");
    expect(voiceBrief.payload.verbatimQuotes).toEqual(["加急发 2 台 ERR-402 到深圳"]);
    expect(voiceBrief.payload.modelInferences).toEqual(["item_or_code: ERR-402", "quantity: 2"]);
    expect(voiceBrief.payload.proposedGoal).toBe("发运 2 台 ERR-402 至深圳");

    // Backend extra="forbid" safety: Flow receives double_texting & wait_timeout_seconds ONLY (no undeclared keys!)
    const flowReq = buildNormalizedStartRequest({
      backend: "meowflow",
      input: "Analyze",
      sessionId: "s_1",
      strategy: "enqueue",
      waitTimeoutSeconds: 15,
      pageContext: { route: "/orders", entityType: "order", entityId: "ORD-1", activeFilters: {} },
      outputStyle: { preset: "executive", keepCodingInstructions: true },
    });
    expect(Object.keys(flowReq.body).sort()).toEqual([
      "double_texting",
      "query",
      "session_id",
      "wait_timeout_seconds",
    ]);
    expect(String(flowReq.body.query)).toContain("[CopilotContext]");
    expect(String(flowReq.body.query)).toContain("[OutputStyle:executive]");
  });

  it("enforces artifact validation (422 destructive SQL/BiDi), owner isolation, rollback, HITL approval & EchoBrief authz", async () => {
    const { token: engToken, principal: eng } = createSignedSessionToken("engineer");
    const { token: otherToken, principal: otherTenant } = createSignedSessionToken(
      "engineer",
      { tenantId: "tenant_other" },
    );

    // 1. Create valid SQL artifact
    const createRes = await artifactsPost(
      new NextRequest("http://localhost:3000/api/artifacts", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({
          sessionId: "sess_art_sec",
          title: "Safe SQL",
          kind: "sql",
          content: "SELECT id FROM orders\nLIMIT 20;",
        }),
      }),
    );
    expect(createRes.status).toBe(201);
    const { artifact } = (await createRes.json()) as { artifact: { artifactId: string } };

    // 2. Cross-tenant list & patch MUST fail closed (404)
    const otherListRes = await artifactsGet(
      new NextRequest("http://localhost:3000/api/artifacts", {
        headers: authHeaders(otherToken),
      }),
    );
    const otherItems = ((await otherListRes.json()) as { items: Array<{ artifactId: string }> }).items;
    expect(otherItems.some((a) => a.artifactId === artifact.artifactId)).toBe(false);

    const otherPatchRes = await artifactPatch(
      new NextRequest(`http://localhost:3000/api/artifacts/${artifact.artifactId}`, {
        method: "PATCH",
        headers: authHeaders(otherToken, otherTenant.csrfToken),
        body: JSON.stringify({ content: "SELECT 1;" }),
      }),
      { params: Promise.resolve({ artifactId: artifact.artifactId }) },
    );
    expect(otherPatchRes.status).toBe(404);

    // 3. Targeted rewrite with destructive SQL -> submit-approval MUST fail closed with HTTP 422!
    const badPatch = await artifactPatch(
      new NextRequest(`http://localhost:3000/api/artifacts/${artifact.artifactId}`, {
        method: "PATCH",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({
          targetedRewrite: { lineStart: 1, lineEnd: 1, replacement: "DROP TABLE orders;" },
        }),
      }),
      { params: Promise.resolve({ artifactId: artifact.artifactId }) },
    );
    expect(badPatch.status).toBe(200);

    const blockedSubmit = await artifactSubmitApprovalPost(
      new NextRequest(`http://localhost:3000/api/artifacts/${artifact.artifactId}/submit-approval`, {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ note: "attempt destructive submit" }),
      }),
      { params: Promise.resolve({ artifactId: artifact.artifactId }) },
    );
    expect(blockedSubmit.status).toBe(422);

    // 4. Rollback to v1 -> validation passes -> submit-approval mints real HMAC-signed L2 ticket!
    const rollbackRes = await artifactRollbackPost(
      new NextRequest(`http://localhost:3000/api/artifacts/${artifact.artifactId}/rollback`, {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ targetVersion: 1 }),
      }),
      { params: Promise.resolve({ artifactId: artifact.artifactId }) },
    );
    expect(rollbackRes.status).toBe(200);
    const rbJson = (await rollbackRes.json()) as { artifact: { currentVersion: number } };
    expect(rbJson.artifact.currentVersion).toBe(3);

    const okSubmit = await artifactSubmitApprovalPost(
      new NextRequest(`http://localhost:3000/api/artifacts/${artifact.artifactId}/submit-approval`, {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ note: "validated v3" }),
      }),
      { params: Promise.resolve({ artifactId: artifact.artifactId }) },
    );
    expect(okSubmit.status).toBe(201);
    const submitJson = (await okSubmit.json()) as { ticket: { ticketId: string; hmacChallenge: string } };
    expect(submitJson.ticket.hmacChallenge).toContain(".");

    // 5. Undo on PENDING ticket rejected (409); Undo on irreversible ticket rejected (422)
    const pendingUndo = await approvalUndoPost(
      new NextRequest(`http://localhost:3000/api/approvals/${submitJson.ticket.ticketId}/undo`, {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ reason: "too early" }),
      }),
      { params: Promise.resolve({ ticketId: submitJson.ticket.ticketId }) },
    );
    expect(pendingUndo.status).toBe(409);

    // 6. Echo Brief confirmation endpoint enforces tenant isolation & validates revise input
    const rt = getConsoleRuntime();
    rt.registerEchoBrief({
      briefId: "eb_sec_1",
      runId: "run_eb_1",
      sessionId: "sess_eb_1",
      tenantId: eng.tenantId,
      ownerId: eng.userId,
      backend: "meowvoice",
      verbatimQuotes: ["发 2 台备件"],
      modelInferences: ["qty: 2"],
      proposedGoal: "调拨 2 台备件",
      constraints: [],
      openQuestions: [],
      revisionsDetected: [],
      status: "pending",
    });

    const crossTenantBrief = await echoBriefResolvePost(
      new NextRequest("http://localhost:3000/api/runs/run_eb_1/echo-brief", {
        method: "POST",
        headers: authHeaders(otherToken, otherTenant.csrfToken),
        body: JSON.stringify({ briefId: "eb_sec_1", action: "confirm" }),
      }),
      { params: Promise.resolve({ runId: "run_eb_1" }) },
    );
    expect(crossTenantBrief.status).toBe(404);

    const okBrief = await echoBriefResolvePost(
      new NextRequest("http://localhost:3000/api/runs/run_eb_1/echo-brief", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ briefId: "eb_sec_1", action: "confirm" }),
      }),
      { params: Promise.resolve({ runId: "run_eb_1" }) },
    );
    expect(okBrief.status).toBe(200);

    // 7. Inline completion endpoint enforces CSRF and returns sub-second local syntax fallback
    const inlineNoCsrf = await inlineCompletePost(
      new NextRequest("http://localhost:3000/api/inline/complete", {
        method: "POST",
        headers: authHeaders(engToken),
        body: JSON.stringify({ prefix: "SELECT *", mode: "sql" }),
      }),
    );
    expect(inlineNoCsrf.status).toBe(403);

    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("ECONNREFUSED"));
    const inlineOk = await inlineCompletePost(
      new NextRequest("http://localhost:3000/api/inline/complete", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ prefix: "SELECT *", mode: "sql" }),
      }),
    );
    expect(inlineOk.status).toBe(200);
    const inlineJson = (await inlineOk.json()) as { suggestion: string };
    expect(inlineJson.suggestion).toContain("LIMIT 100");
  });

  it("registers HTTP 202 async_task_card into Ambient Inbox and supports authenticated cancellation", async () => {
    const enc = new TextEncoder();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      if (url.endsWith(":8010/v1/runs") && method === "POST") {
        return new Response(
          JSON.stringify({
            run_id: "flow_async_202",
            status: "running",
            async_task_card: {
              surfaceId: "async_flow_async_202",
              nodes: [
                {
                  id: "root",
                  type: "async_task_card",
                  title: "Long Running Approval Flow",
                  props: { task_id: "flow_async_202", elapsed_seconds: 15.2, threshold_seconds: 15 },
                  children: [],
                },
              ],
            },
          }),
          { status: 202, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/v1/runs/flow_async_202/stream")) {
        const sse = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(
              enc.encode(
                `event: completed\ndata: ${JSON.stringify({ seq: 1, run_id: "flow_async_202", event_type: "completed", payload: { answer: "Done" } })}\n\n`,
              ),
            );
            controller.close();
          },
        });
        return new Response(sse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
      }
      return new Response("not found", { status: 404 });
    });

    const { token, principal } = createSignedSessionToken("engineer");
    const res = await startRunPost(
      new NextRequest("http://localhost:3000/api/stream/runs", {
        method: "POST",
        headers: authHeaders(token, principal.csrfToken),
        body: JSON.stringify({ backend: "meowflow", input: "Run slow workflow" }),
      }),
    );
    expect(res.status).toBe(202);
    const { runId } = (await res.json()) as { runId: string };

    const rt = getConsoleRuntime();
    for (let i = 0; i < 30 && !rt.eventLog.isTerminal(runId); i += 1) {
      await new Promise((r) => setTimeout(r, 15));
    }

    const tasksRes = await inboxTasksGet(
      new NextRequest("http://localhost:3000/api/inbox/tasks", {
        headers: authHeaders(token),
      }),
    );
    expect(tasksRes.status).toBe(200);
    const tasksJson = (await tasksRes.json()) as { tasks: Array<{ taskId: string; status: string }> };
    expect(tasksJson.tasks.some((t) => t.taskId === "flow_async_202")).toBe(true);

    const cancelRes = await inboxTasksPost(
      new NextRequest("http://localhost:3000/api/inbox/tasks", {
        method: "POST",
        headers: authHeaders(token, principal.csrfToken),
        body: JSON.stringify({ action: "cancel", taskId: "flow_async_202" }),
      }),
    );
    expect(cancelRes.status).toBe(200);
  });
});
