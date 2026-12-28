/**
 * Stage 8 unit tests: A2UI hardening (`//evil.com`, cycles, dangling children, L2/L3 no-optimistic),
 * SSE Unicode escaping, multi-mode `stream_mode`, live Fastify SSE streaming, Redis Streams `Last-Event-ID` replay,
 * real graph `abort` + `steer`, session-level Double Texting (4 modes), `>15s` async_task_card (HTTP 202),
 * Checkpointer-linked `aforkSession`, soft-delete/restore, `GET /approval-card`, MCP Apps SEP-1865 & `CompiledGraph.astream()`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  UnsafeUiCardError,
  escapeSseData,
  formatAguiSse,
  isSafeUiUrl,
  validateUiCard,
} from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  DoubleTextingStrategy,
  END,
  LastValue,
  MeowFlowService,
  PermissionTier,
  PolicyDeniedError,
  Principal,
  type RedisEventStreamClientLike,
  START,
  StateGraph,
  StateSchema,
  Topic,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

function makePrincipal(userId = "alice", roles: readonly string[] = ["sales"]): Principal {
  return new Principal({
    tenant_id: "tenant_default",
    user_id: userId,
    roles,
    scopes: ["read", "write"],
  });
}

class FakeRedisEventStream implements RedisEventStreamClientLike {
  public readonly streams = new Map<string, Array<[string, string[]]>>();
  private seq = 0;

  public async xadd(stream: string, _id: string, ...args: string[]): Promise<string> {
    this.seq += 1;
    const eid = `${this.seq}-0`;
    const bucket = this.streams.get(stream) ?? [];
    bucket.push([eid, args]);
    this.streams.set(stream, bucket);
    return eid;
  }

  public async xrange(stream: string, _min: string, _max: string): Promise<unknown> {
    return [...(this.streams.get(stream) ?? [])];
  }
}

describe("Stage 8: Interaction Protocol, Frontend Concurrency & Generative UI", () => {
  it("hardens A2UI against `//evil.com`, cycles, dangling children & L2 optimistic UI, and escapes SSE U+2028/U+2029", () => {
    expect(isSafeUiUrl("https://portal.example.com/ok")).toBe(true);
    expect(isSafeUiUrl("/runs/123")).toBe(true);
    expect(isSafeUiUrl("//evil.com/phish")).toBe(false);
    expect(isSafeUiUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeUiUrl("http://insecure.example")).toBe(false);

    const protoRelRes = validateUiCard({
      surfaceId: "s1",
      nodes: [
        {
          id: "root",
          type: "action_link",
          title: "Go",
          props: { href: "//evil.com/steal" },
          children: [],
        },
      ],
    });
    expect(protoRelRes.ok).toBe(false);
    expect(protoRelRes.warnings).toContain("BLOCKED_UNSAFE_ACTION_LINK");
    expect((protoRelRes.surface["nodes"] as Array<{ type: string }>)[0]?.type).toBe(
      "fallback_readonly_card",
    );

    expect(() =>
      validateUiCard(
        {
          surfaceId: "s_cyc",
          nodes: [
            { id: "root", type: "stack", title: "R", props: {}, children: ["a"] },
            { id: "a", type: "card", title: "A", props: {}, children: ["root"] },
          ],
        },
        { strict: true },
      ),
    ).toThrow(UnsafeUiCardError);

    const dangRes = validateUiCard({
      surfaceId: "s_dang",
      nodes: [{ id: "root", type: "stack", title: "R", props: {}, children: ["missing_child"] }],
    });
    expect(dangRes.ok).toBe(false);
    expect(dangRes.warnings.some((w) => w.includes("UI_CARD_DANGLING_CHILD"))).toBe(true);

    const optRes = validateUiCard({
      surfaceId: "s_opt",
      nodes: [
        {
          id: "root",
          type: "card",
          title: "Approve Refund",
          props: { permission_tier: "L2_HIGH_RISK_WRITE", optimistic_update_allowed: true },
          children: [],
        },
      ],
    });
    expect(optRes.ok).toBe(false);
    expect(
      (optRes.surface["nodes"] as Array<{ props: Record<string, unknown> }>)[0]?.props[
        "optimistic_update_allowed"
      ],
    ).toBe(false);

    // Stage 2: DAG exponential render-bomb blocked (>150 expanded visits) + export_card allowed
    const dagNodes: Array<Record<string, unknown>> = [
      { id: "root", type: "stack", props: {}, children: ["n0_a", "n0_b"] },
    ];
    for (let lvl = 0; lvl < 10; lvl += 1) {
      dagNodes.push({
        id: `n${lvl}_a`,
        type: "card",
        props: {},
        children: [`n${lvl + 1}_a`, `n${lvl + 1}_b`],
      });
      dagNodes.push({
        id: `n${lvl}_b`,
        type: "card",
        props: {},
        children: [`n${lvl + 1}_a`, `n${lvl + 1}_b`],
      });
    }
    dagNodes.push({ id: "n10_a", type: "badge", props: { label: "a" }, children: [] });
    dagNodes.push({ id: "n10_b", type: "badge", props: { label: "b" }, children: [] });
    const dagRes = validateUiCard({ surfaceId: "s_dag", nodes: dagNodes });
    expect(dagRes.ok).toBe(false);
    expect(dagRes.warnings.some((w) => w.includes("UI_CARD_DAG_EXPANSION_BUDGET_EXCEEDED"))).toBe(
      true,
    );

    const expRes = validateUiCard({
      surfaceId: "s_exp",
      nodes: [
        {
          id: "root",
          type: "export_card",
          title: "Export CSV",
          props: { filename: "report.csv", format: "csv" },
          children: [],
        },
      ],
    });
    expect(expRes.ok).toBe(true);

    const escaped = escapeSseData('{"text":"a\u2028b\u2029c\u0085d"}');
    expect(escaped).not.toContain("\u2028");
    expect(escaped).not.toContain("\u2029");
    expect(escaped).not.toContain("\u0085");
    const frame = formatAguiSse("token_delta", { delta: "hi\u2028there" }, { seq: 3 });
    expect(frame).toContain("id: 3\n");
    expect(frame).toContain("event: token_delta\n");
    expect(frame).toContain("\\u2028");
  });

  it("wires real abort, steer, session-level Double Texting (REJECT/ROLLBACK_MERGE) & >15s async_task_card (HTTP 202)", async () => {
    let resolveEntered!: () => void;
    let entered = new Promise<void>((r) => {
      resolveEntered = r;
    });
    let resolveRelease!: () => void;
    let release = new Promise<void>((r) => {
      resolveRelease = r;
    });
    const observedSteers: string[] = [];
    let step2Ran = false;

    const g = new StateGraph(
      new StateSchema([
        new LastValue("query", ""),
        new LastValue("tenant_id", ""),
        new LastValue("answer", ""),
        new Topic("trace", { accumulate: true }),
      ]),
    );
    g.addNode("step1", async (_state, ctx) => {
      resolveEntered();
      await release;
      observedSteers.push(...ctx.drainSteers());
      ctx.emitEvent("plan_updated", { step: "step1_done" });
      return { trace: ["step1"] };
    });
    g.addNode("step2", (state) => {
      step2Ran = true;
      return { answer: `DONE:${String(state["query"])}`, trace: ["step2"] };
    });
    g.addEdge(START, "step1");
    g.addEdge("step1", "step2");
    g.addEdge("step2", END);
    const compiled = g.compile();

    const svc = new MeowFlowService({ workflowGraph: compiled, asyncPromotionSeconds: 15.0 });
    const app = createApp(svc);
    try {
      const headers = { host: "localhost", authorization: "Bearer dev-sales-token" };
      const rSlow = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { query: "long task", session_id: "sess_dt", wait_timeout_seconds: 0.05 },
      });
      expect(rSlow.statusCode).toBe(202);
      const body = rSlow.json() as Record<string, unknown>;
      expect(body["status"]).toBe("running");
      const card = body["async_task_card"] as { nodes: Array<{ type: string; props: Record<string, unknown> }> };
      expect(card.nodes[0]?.type).toBe("async_task_card");
      expect(card.nodes[0]?.props["optimistic_update_allowed"]).toBe(false);
      const run1Id = String(body["run_id"]);

      await entered;

      // Session-level Double Texting REJECT -> HTTP 409 Conflict!
      const rRej = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: { query: "second", session_id: "sess_dt", double_texting: "reject" },
      });
      expect(rRej.statusCode).toBe(409);

      // Mid-flight steer reaches live NodeContext.drainSteers()!
      const rSteer = await app.inject({
        method: "POST",
        url: `/v1/runs/${run1Id}/steer`,
        headers,
        payload: { instruction: "focus on Q4" },
      });
      expect(rSteer.statusCode).toBe(200);

      // Real abort cancels graph BEFORE step2 executes!
      const rAbort = await app.inject({
        method: "POST",
        url: `/v1/runs/${run1Id}/abort`,
        headers,
      });
      expect(rAbort.statusCode).toBe(200);
      resolveRelease();
      await new Promise((r) => setTimeout(r, 40));

      expect(observedSteers).toEqual(["focus on Q4"]);
      expect(step2Ran).toBe(false);
      expect(svc.getRun({ principal: makePrincipal(), runId: run1Id }).status).toBe("aborted");

      // Session-level ROLLBACK_MERGE cancels in-flight run, drops stale msg, merges both queries!
      entered = new Promise<void>((r) => {
        resolveEntered = r;
      });
      release = new Promise<void>((r) => {
        resolveRelease = r;
      });
      step2Ran = false;

      const p1 = svc.astartRun({
        principal: makePrincipal(),
        query: "part one",
        sessionId: "sess_merge",
        waitTimeoutSeconds: 5.0,
      });
      await entered;
      const p2 = svc.astartRun({
        principal: makePrincipal(),
        query: "part two",
        sessionId: "sess_merge",
        doubleTexting: DoubleTextingStrategy.ROLLBACK_MERGE,
        waitTimeoutSeconds: 5.0,
      });
      await new Promise((r) => setTimeout(r, 20));
      resolveRelease();
      const [res1, res2] = await Promise.all([p1, p2]);
      expect(res1.status).toBe("aborted");
      expect(res2.status).toBe("completed");
      expect(res2.answer).toBe("DONE:part one\npart two");
      const msgs = svc.getSessionMessages({ principal: makePrincipal(), sessionId: "sess_merge" });
      expect(msgs.filter((m) => m.role === "user").map((m) => m.content)).toEqual([
        "part one\npart two",
      ]);
    } finally {
      await app.close();
      await svc.aclose();
    }
  });

  it("supports multi-mode SSE, Redis Streams replay, approval-card route, SEP-1865 registry, Checkpointer fork & astream()", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-s8-"));
    const dbFile = path.join(tmpDir, "stage8.db");
    const fakeRedis = new FakeRedisEventStream();
    const svc = new MeowFlowService({
      sqlitePath: dbFile,
      eventRedisClient: fakeRedis,
      hostOrigin: "https://console.meowflow.local",
    });
    const app = createApp(svc);
    try {
      const htmlDoc = "<html><body>Plugin Widget</body></html>";
      const goodSha = crypto.createHash("sha256").update(htmlDoc).digest("hex");

      expect(() =>
        svc.mcp_apps.register({
          resource_uri: "mcp-app://bad",
          title: "Same Origin",
          sandbox_origin: "https://console.meowflow.local",
          expected_sha256: goodSha,
        }),
      ).toThrow(PolicyDeniedError);

      svc.mcp_apps.register({
        resource_uri: "mcp-app://billing-widget",
        title: "Billing Widget",
        sandbox_origin: "https://sandbox.meowflow.local",
        expected_sha256: goodSha,
        allowed_tools: ["adjust_price", "preview_quote"],
        read_only_tools: ["preview_quote"],
      });
      expect(() =>
        svc.mcp_apps.register({
          resource_uri: "https://evil.example/app",
          title: "Evil Scheme",
          sandbox_origin: "https://sandbox.meowflow.local",
          expected_sha256: goodSha,
        }),
      ).toThrow(PolicyDeniedError);
      svc.mcp_apps.verifyHtmlIntegrity("mcp-app://billing-widget", htmlDoc);
      expect(() =>
        svc.mcp_apps.verifyHtmlIntegrity("mcp-app://billing-widget", `${htmlDoc}<!--evil-->`),
      ).toThrow(PolicyDeniedError);
      const authzRo = svc.mcp_apps.authorizeReverseToolCall({
        resourceUri: "mcp-app://billing-widget",
        toolName: "preview_quote",
        permissionTier: PermissionTier.L0_READ,
      });
      expect(authzRo["allowed"]).toBe(true);
      expect(authzRo["requires_approval"]).toBe(false);
      const authz = svc.mcp_apps.authorizeReverseToolCall({
        resourceUri: "mcp-app://billing-widget",
        toolName: "adjust_price",
        permissionTier: PermissionTier.L2_HIGH_RISK_WRITE,
      });
      expect(authz["requires_approval"]).toBe(true);
      expect(authz["optimistic_update_allowed"]).toBe(false);

      const headers = { host: "localhost", authorization: "Bearer dev-sales-token" };
      const rRun = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers,
        payload: {
          query: "Submit requires_approval for customer 13812345678",
          session_id: "sess_s8",
        },
      });
      expect(rRun.statusCode).toBe(200);
      const runData = rRun.json() as Record<string, unknown>;
      const runId = String(runData["run_id"]);
      expect(runData["status"]).toBe("interrupted");

      // Role-masked approval card explicitly forbids frontend optimistic UI!
      const rCard = await app.inject({
        method: "GET",
        url: `/v1/runs/${runId}/approval-card`,
        headers,
      });
      expect(rCard.statusCode).toBe(200);
      const cardJson = rCard.json() as Record<string, unknown>;
      expect(cardJson["optimistic_update_allowed"]).toBe(false);
      expect(cardJson["requires_server_confirmation"]).toBe(true);
      expect(JSON.stringify(cardJson["payload"])).not.toContain("13812345678");

      // Emit sanitized A2UI ui_card event
      const uiRes = svc.emitUiCard({
        principal: makePrincipal(),
        runId,
        card: {
          surfaceId: "surf_1",
          nodes: [
            { id: "root", type: "metric", title: "SLA", props: { value: "99.9%" }, children: [] },
          ],
        },
      });
      expect(uiRes.ok).toBe(true);

      // Multi-mode SSE (`updates,custom`) + `format=agui` + `Last-Event-ID` replay!
      const rSse = await app.inject({
        method: "GET",
        url: `/v1/runs/${runId}/stream?stream_mode=updates,custom&format=agui`,
        headers: { ...headers, "last-event-id": "1" },
      });
      expect(rSse.statusCode).toBe(200);
      expect(rSse.headers["cache-control"]).toBe("no-cache, no-transform");
      expect(rSse.headers["x-accel-buffering"]).toBe("no");
      expect(rSse.body).toContain("event: approval_required");
      expect(rSse.body).toContain("event: ui_card");

      // Cross-replica Redis Streams replay succeeds even when local memory cache is cleared!
      await new Promise((r) => setTimeout(r, 20));
      svc.event_store.events.delete(runId);
      const replayed = await svc.agetEventsAfter({
        principal: makePrincipal(),
        runId,
        lastEventId: 1,
      });
      expect(replayed.some((e) => e.event_type === "approval_required")).toBe(true);

      // GET /v1/mcp-apps exposes verified manifests
      const rApps = await app.inject({ method: "GET", url: "/v1/mcp-apps", headers });
      expect(rApps.statusCode).toBe(200);
      expect(
        (rApps.json() as { apps: Array<{ resource_uri: string }> }).apps[0]?.resource_uri,
      ).toBe("mcp-app://billing-widget");

      // Checkpointer-linked session fork copies BOTH messages AND Checkpointer lineage!
      const rFork = await app.inject({
        method: "POST",
        url: "/v1/sessions/sess_s8/fork",
        headers,
        payload: {},
      });
      expect(rFork.statusCode).toBe(200);
      const forked = rFork.json() as { checkpoint_thread_id: string | null };
      expect(forked.checkpoint_thread_id).not.toBeNull();
      const wf = svc.resolveWorkflow("default");
      const forkHistory = await wf.agetStateHistory({ threadId: forked.checkpoint_thread_id! });
      expect(forkHistory.length).toBeGreaterThanOrEqual(1);

      // Soft-delete blocks read/fork until explicitly restored!
      const rDel = await app.inject({
        method: "DELETE",
        url: "/v1/sessions/sess_s8",
        headers,
      });
      expect(rDel.statusCode).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/v1/sessions/sess_s8/messages", headers }))
          .statusCode,
      ).toBe(404);
      const rRest = await app.inject({
        method: "POST",
        url: "/v1/sessions/sess_s8/restore",
        headers,
      });
      expect(rRest.statusCode).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/v1/sessions/sess_s8/messages", headers }))
          .statusCode,
      ).toBe(200);

      // CompiledGraph.astream() multi-mode async generator
      const streamed: string[] = [];
      for await (const ev of wf.astream(
        { query: "hello stream", tenant_id: "tenant_default" },
        { threadId: "th_astream_1", streamMode: ["updates", "custom"] },
      )) {
        streamed.push(ev.event_type);
      }
      expect(streamed).toContain("node_completed");
      expect(streamed[streamed.length - 1]).toBe("completed");
    } finally {
      await app.close();
      await svc.aclose();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
