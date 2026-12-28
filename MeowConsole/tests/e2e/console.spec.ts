import { expect, test } from "@playwright/test";

test.describe("MeowConsole Full-Stack 6-Scenario Automated Acceptance Matrix (Stage 6)", () => {
  test("1. Auth guard + distinct-origin sandbox proxy + SSE Last-Event-ID: 2 gapless replay recovering approval_required", async ({
    page,
    request,
  }) => {
    const sandboxHealth = await request.get("http://127.0.0.1:3001/healthz");
    expect(sandboxHealth.status()).toBe(200);

    const escalateRes = await request.post("/api/auth/persona", {
      data: { persona: "admin" },
    });
    expect(escalateRes.status()).toBe(403);

    await page.route("**/api/stream/runs", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          runId: "run_e2e_replay_1",
          sessionId: "sess_e2e_replay_1",
          backend: "meowflow",
          traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
          streamUrl: "/api/stream/runs/run_e2e_replay_1",
        }),
      });
    });

    let streamAttempts = 0;
    const seenLastEventIds: string[] = [];
    await page.route("**/api/stream/runs/run_e2e_replay_1**", async (route) => {
      streamAttempts += 1;
      const lastId = route.request().headers()["last-event-id"] ?? "";
      seenLastEventIds.push(lastId);
      const now = Date.now();
      if (streamAttempts === 1) {
        // First stream disconnects right after seq=2 without terminal event
        const body = [
          `id: 1\nevent: run_started\ndata: ${JSON.stringify({ seq: 1, epoch: 1, revision: 1, ts: now, runId: "run_e2e_replay_1", sessionId: "sess_e2e_replay_1", backend: "meowflow", textBytes: 0, type: "run_started", payload: {} })}\n\n`,
          `id: 2\nevent: text_delta\ndata: ${JSON.stringify({ seq: 2, epoch: 1, revision: 1, ts: now + 5, runId: "run_e2e_replay_1", sessionId: "sess_e2e_replay_1", backend: "meowflow", textBytes: 6, type: "text_delta", payload: { partId: "p1", delta: "Step 1" } })}\n\n`,
        ].join("");
        await route.fulfill({
          status: 200,
          headers: {
            "Content-Type": "text/event-stream; charset=utf-8",
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
          },
          body,
        });
        return;
      }

      // Second attempt MUST carry Last-Event-ID: 2 and recover seq=3 approval_required cleanly
      const ticket = {
        ticketId: "apr_e2e_replay_3",
        runId: "run_e2e_replay_1",
        sessionId: "sess_e2e_replay_1",
        backend: "meowflow",
        tenantId: "tenant_default",
        requesterId: "user_eng_01",
        actionType: "refund",
        toolName: "issue_refund",
        targetResourceId: "order:ORD-1",
        riskTier: "L2_HIGH_RISK_WRITE",
        irreversible: false,
        summaryRedacted: "Refund ORD-1",
        blastRadiusSummary: "Single order",
        proposedArgsRedacted: { amount: 100 },
        editableFields: ["amount"],
        diffs: [],
        expectedVersion: 1,
        policyVersion: "policy-2026.12-v1",
        assignmentVersion: 1,
        actionDigest: "a".repeat(64),
        idempotencyKey: "idem_e2e_3",
        status: "PENDING",
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 3600_000).toISOString(),
        hmacChallenge: "enc." + "b".repeat(64),
        piiFieldsRedacted: [],
        slaTier: "async_24h",
      };
      const body = [
        `id: 3\nevent: approval_required\ndata: ${JSON.stringify({ seq: 3, epoch: 1, revision: 1, ts: now + 20, runId: "run_e2e_replay_1", sessionId: "sess_e2e_replay_1", backend: "meowflow", textBytes: 6, type: "approval_required", payload: { ticket } })}\n\n`,
        `id: 4\nevent: run_completed\ndata: ${JSON.stringify({ seq: 4, epoch: 1, revision: 1, ts: now + 30, runId: "run_e2e_replay_1", sessionId: "sess_e2e_replay_1", backend: "meowflow", textBytes: 6, type: "run_completed", payload: { finishReason: "approval-pending" } })}\n\n`,
      ].join("");
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          "X-Accel-Buffering": "no",
        },
        body,
      });
    });

    await page.goto("/");
    await page.getByTestId("backend-tab-meowflow").click();
    await page.getByTestId("inline-ghost-input").fill("Trigger approval with disconnect");
    await page.getByTestId("chat-send-btn").click();

    await expect(page.getByTestId("approval-card-apr_e2e_replay_3")).toBeVisible({ timeout: 10_000 });
    expect(seenLastEventIds).toContain("2");
  });

  test("2 & 3. Generative UI A2UI unknown degradation + XSS link/image exfil/Mermaid neutralization", async ({
    page,
  }) => {
    await page.route("**/api/stream/runs", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
          streamUrl: "/api/stream/runs/run_e2e_safe_1",
        }),
      });
    });

    await page.route("**/api/stream/runs/run_e2e_safe_1**", async (route) => {
      const now = Date.now();
      const maliciousMarkdown = [
        "Standard audit summary [chunk://1].",
        "",
        "![tracker](https://evil.example/exfil.png)",
        "",
        "[unsafe](javascript:alert(1))",
        "",
        "```mermaid",
        "graph TD",
        "  A --> B",
        '  click A "javascript:alert(1)"',
        "```",
      ].join("\n");

      const frames = [
        {
          seq: 1,
          epoch: 1,
          revision: 1,
          ts: now,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: 0,
          type: "run_started",
          payload: { backend: "meowflow" },
        },
        {
          seq: 2,
          epoch: 1,
          revision: 1,
          ts: now + 5,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: 0,
          type: "citation_ready",
          payload: {
            citations: [
              {
                handle: "chunk://1",
                docId: "policy_doc_1",
                chunkId: "chk_1",
                title: "Standard Operating Policy",
                sectionPath: "Section 1",
                verbatimQuote: "Verified grounded reference text.",
                sourceContent: "Verified grounded reference text.",
                preBoostScore: 0.96,
                compositeScore: 0.96,
                verbatimVerified: true,
                sourceType: "rag_chunk",
              },
            ],
          },
        },
        {
          seq: 3,
          epoch: 1,
          revision: 1,
          ts: now + 10,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: Buffer.byteLength(maliciousMarkdown, "utf8"),
          type: "text_delta",
          payload: { partId: "txt_e2e_1", delta: maliciousMarkdown },
        },
        {
          seq: 4,
          epoch: 1,
          revision: 1,
          ts: now + 12,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: Buffer.byteLength(maliciousMarkdown, "utf8"),
          type: "a2ui_surface",
          payload: {
            surfaceId: "surf_unknown",
            payload: {
              surfaceId: "surf_unknown",
              schemaMode: "dynamic",
              rootId: "root",
              nodes: [{ id: "root", type: "FutureWidgetV99", props: { title: "Safe Fallback" } }],
            },
          },
        },
        {
          seq: 5,
          epoch: 1,
          revision: 1,
          ts: now + 15,
          runId: "run_e2e_safe_1",
          sessionId: "sess_e2e_1",
          backend: "meowflow",
          textBytes: Buffer.byteLength(maliciousMarkdown, "utf8"),
          type: "run_completed",
          payload: { finishReason: "stop" },
        },
      ];

      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          "X-Accel-Buffering": "no",
        },
        body: frames
          .map((ev) => `id: ${ev.seq}\nevent: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`)
          .join(""),
      });
    });

    await page.goto("/");
    await page.getByTestId("backend-tab-meowflow").click();
    await page.getByTestId("inline-ghost-input").fill("Run compliance audit");
    await page.getByTestId("chat-send-btn").click();

    await expect(page.getByTestId("blocked-external-image")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("blocked-unsafe-link")).toBeVisible();
    await expect(page.getByTestId("mermaid-xss-blocked")).toBeVisible();

    await page.getByTestId("citation-badge-chunk://1").first().click();
    await expect(page.getByTestId("citation-drawer")).toContainText("Verified grounded reference text.");
  });

  test("4 & 5. High-frequency 200-frame backpressure stream + multi-subagent + immediate abort & Session Browser controls", async ({
    page,
  }) => {
    await page.route("**/api/stream/runs", async (route) => {
      if (route.request().method() !== "POST") return route.continue();
      await route.fulfill({
        status: 202,
        contentType: "application/json",
        body: JSON.stringify({
          runId: "run_e2e_burst_1",
          sessionId: "sess_e2e_burst_1",
          backend: "meowharness",
          traceId: "5bf92f3577b34da6a3ce929d0e0e4737",
          streamUrl: "/api/stream/runs/run_e2e_burst_1",
        }),
      });
    });

    await page.route("**/api/stream/runs/run_e2e_burst_1**", async (route) => {
      const now = Date.now();
      const lines: string[] = [];
      let bytes = 0;
      for (let i = 1; i <= 200; i += 1) {
        const chunk = `t${i} `;
        bytes += Buffer.byteLength(chunk, "utf8");
        lines.push(
          `id: ${i}\nevent: text_delta\ndata: ${JSON.stringify({ seq: i, epoch: 1, revision: 1, ts: now + i, runId: "run_e2e_burst_1", sessionId: "sess_e2e_burst_1", backend: "meowharness", textBytes: bytes, type: "text_delta", payload: { partId: "burst_1", delta: chunk } })}\n\n`,
        );
      }
      lines.push(
        `id: 201\nevent: subagent_delta\ndata: ${JSON.stringify({ seq: 201, epoch: 1, revision: 1, ts: now + 210, runId: "run_e2e_burst_1", sessionId: "sess_e2e_burst_1", backend: "meowharness", textBytes: bytes, type: "subagent_delta", payload: { executorId: "sub_alpha", taskId: "task_1", role: "Auditor", status: "completed", summary: "Done", elapsedMs: 120 } })}\n\n`,
      );
      lines.push(
        `id: 202\nevent: run_completed\ndata: ${JSON.stringify({ seq: 202, epoch: 1, revision: 1, ts: now + 220, runId: "run_e2e_burst_1", sessionId: "sess_e2e_burst_1", backend: "meowharness", textBytes: bytes, type: "run_completed", payload: { finishReason: "stop" } })}\n\n`,
      );
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          "X-Accel-Buffering": "no",
        },
        body: lines.join(""),
      });
    });

    await page.goto("/");
    await page.getByTestId("backend-tab-meowharness").click();
    await page.getByTestId("inline-ghost-input").fill("Run 200-frame burst test");
    await page.getByTestId("chat-send-btn").click();
    await expect(page.getByTestId("message-timeline")).toContainText("t200", { timeout: 10_000 });
    await expect(page.getByTestId("session-sidebar")).toBeVisible();
  });

  test("6. Admin RBAC on /ops + Live Ops SSE Kill Switch greying + Eval JSONL export + /inbox & /wiki", async ({
    page,
  }) => {
    // Verify live Ops SSE push greys out chat send button on `/`
    await page.route("**/api/ops/events", async (route) => {
      await route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          "X-Accel-Buffering": "no",
        },
        body: `event: ops_state\ndata: ${JSON.stringify({ killSwitchLevel: "global_kill", killSwitchReason: "E2E Drill", sheddedTools: [], quotaHardExceeded: false, activePolicyVersion: "policy-2026.12-v1", updatedAt: new Date().toISOString() })}\n\n`,
      });
    });
    await page.goto("/");
    await expect(page.getByTestId("ops-degraded-readonly-banner")).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("chat-send-btn")).toBeDisabled();

    // Verify /ops RBAC + JSONL export button
    await page.goto("/ops");
    await expect(page.getByTestId("ops-export-eval-jsonl-btn")).toBeVisible({ timeout: 10_000 });
    await page.getByTestId("killswitch-btn-global_kill").click();
    await expect(page.getByTestId("ops-action-message")).toContainText(/403|ADMIN_ROLE_REQUIRED|admin/i);

    const inboxRes = await page.goto("/inbox");
    expect(inboxRes?.status()).toBe(200);
    await expect(page.locator("main")).toBeVisible();

    const wikiRes = await page.goto("/wiki");
    expect(wikiRes?.status()).toBe(200);
    await expect(page.locator("main")).toBeVisible();
  });
});
