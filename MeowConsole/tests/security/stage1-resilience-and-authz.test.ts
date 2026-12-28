import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as backgroundPost } from "@/app/api/runs/[runId]/background/route";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { POST as webrtcOfferPost } from "@/app/api/voice/webrtc/offer/route";
import { normalizeBackendSseFrame } from "@/server/adapters/backend-adapters";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { DurableEventLog } from "@/server/streaming/event-log";
import {
  RedisStreamEventLogBackend,
  type RedisStreamClientLike,
} from "@/server/streaming/event-log-backend";

function authHeaders(token: string, csrfToken?: string): Record<string, string> {
  return {
    "content-type": "application/json",
    origin: "http://localhost:3000",
    cookie: `${SESSION_COOKIE_NAME}=${token}`,
    ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
  };
}

function sseStreamFromChunks(chunks: string[]): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) controller.enqueue(enc.encode(c));
      controller.close();
    },
  });
}

describe("Stage 1: Coalescing, Cross-Chunk Think Split, Upstream Last-Event-ID Resume, Distributed Backend & Authz", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    getConsoleRuntime().setKillSwitch("normal", "test reset");
  });

  it("normalizes subagent_delta, event_deltas, mcp_progress, mcp_elicit, preamble & commentary phase", () => {
    const sub = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "event_deltas",
      rawData: {
        seq: 1,
        run_id: "r1",
        event_type: "event_deltas",
        payload: { executor_id: "sub_rag", task_id: "t1", role: "Retriever", status: "running", summary: "Scanning docs" },
      },
    });
    expect(sub.type).toBe("subagent_delta");
    expect(sub.payload.executorId).toBe("sub_rag");

    const prog = normalizeBackendSseFrame({
      backend: "meowharness",
      eventName: "report_progress",
      rawData: {
        seq: 2,
        run_id: "r1",
        event_type: "report_progress",
        payload: { progress_id: "p_1", progress: 2, total: 5, eta_seconds: 60, message: "Step 2" },
      },
    });
    expect(prog.type).toBe("mcp_progress");
    expect(prog.payload.etaSeconds).toBe(60);

    const elicit = normalizeBackendSseFrame({
      backend: "meowharness",
      eventName: "elicit",
      rawData: {
        seq: 3,
        run_id: "r1",
        event_type: "elicit",
        payload: { elicit_id: "el_9", prompt: "Confirm region" },
      },
    });
    expect(elicit.type).toBe("mcp_elicit");
    expect(elicit.payload.elicitId).toBe("el_9");

    const preamble = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "preamble",
      rawData: {
        seq: 4,
        run_id: "r1",
        event_type: "preamble",
        payload: { text: "先调用检索确认最新口径。" },
      },
    });
    expect(preamble).toEqual({
      type: "text_delta",
      payload: { delta: "先调用检索确认最新口径。", phase: "commentary" },
    });
  });

  it("handles multi-line SSE data:, splits cross-chunk <think>, coalesces text, and resumes upstream via Last-Event-ID", async () => {
    const seenLastEventIds: Array<string | null> = [];
    let streamCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      if (url.endsWith(":8010/v1/runs") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "flow_s1_resume", stream_url: "/v1/runs/flow_s1_resume/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8010/v1/runs/flow_s1_resume/stream") && method === "GET") {
        streamCalls += 1;
        const hdrs = new Headers(init?.headers);
        seenLastEventIds.push(hdrs.get("Last-Event-ID"));

        if (streamCalls === 1) {
          // 1st connection: cross-chunk `<thi` + `nk>` + multi-line `data:` JSON, then premature EOF!
          const multiLineJson = JSON.stringify(
            { seq: 2, run_id: "flow_s1_resume", event_type: "token_delta", payload: { delta: "nk>hidden</think>Part1-" } },
            null,
            2,
          )
            .split("\n")
            .map((l) => `data: ${l}`)
            .join("\n");
          return new Response(
            sseStreamFromChunks([
              `id: 1\nevent: token_delta\ndata: ${JSON.stringify({ seq: 1, run_id: "flow_s1_resume", event_type: "token_delta", payload: { delta: "<thi" } })}\n\n`,
              `id: 2\nevent: token_delta\n${multiLineJson}\n\n`,
            ]),
            { status: 200, headers: { "Content-Type": "text/event-stream" } },
          );
        }
        // 2nd connection (reconnected with Last-Event-ID: 2): replays stale seq 2 (must dedup) + seq 3 + completed!
        return new Response(
          sseStreamFromChunks([
            `id: 2\nevent: token_delta\ndata: ${JSON.stringify({ seq: 2, run_id: "flow_s1_resume", event_type: "token_delta", payload: { delta: "STALE_DUP" } })}\n\n`,
            `id: 3\nevent: token_delta\ndata: ${JSON.stringify({ seq: 3, run_id: "flow_s1_resume", event_type: "token_delta", payload: { delta: "Part2" } })}\n\n`,
            `id: 4\nevent: completed\ndata: ${JSON.stringify({ seq: 4, run_id: "flow_s1_resume", event_type: "completed", payload: { finishReason: "stop" } })}\n\n`,
          ]),
          { status: 200, headers: { "Content-Type": "text/event-stream" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const { token, principal } = createSignedSessionToken("engineer");
    const res = await startRunPost(
      new NextRequest("http://localhost:3000/api/stream/runs", {
        method: "POST",
        headers: authHeaders(token, principal.csrfToken),
        body: JSON.stringify({ backend: "meowflow", input: "Test upstream resume" }),
      }),
    );
    expect(res.status).toBe(202);
    const { runId } = (await res.json()) as { runId: string };

    const rt = getConsoleRuntime();
    for (let i = 0; i < 40 && !rt.eventLog.isTerminal(runId); i += 1) {
      await new Promise((r) => setTimeout(r, 15));
    }

    const events = rt.eventLog.replayAfter(runId, 0);
    expect(seenLastEventIds).toEqual([null, "2"]);
    expect(events.some((e) => e.type === "run_completed")).toBe(true);
    expect(events.some((e) => e.type === "thinking_delta" && e.payload.delta === "hidden")).toBe(true);
    const fullText = events
      .filter((e) => e.type === "text_delta")
      .map((e) => String(e.payload.delta ?? ""))
      .join("");
    expect(fullText).toBe("Part1-Part2");
    expect(fullText).not.toContain("STALE_DUP");
  });

  it("merges cross-replica events via pluggable RedisStreamEventLogBackend", async () => {
    const store = new Map<string, Array<[string, string[]]>>();
    const mockRedis: RedisStreamClientLike = {
      async xadd(key, _id, ...args) {
        const list = store.get(key) ?? [];
        list.push([`${list.length + 1}-0`, args]);
        store.set(key, list);
        return `${list.length}-0`;
      },
      async xrange(key) {
        return store.get(key) ?? [];
      },
    };
    const backend = new RedisStreamEventLogBackend(mockRedis);

    const replicaA = new DurableEventLog(":memory:", 50, backend);
    replicaA.append({
      runId: "run_dist_1",
      sessionId: "s_1",
      backend: "meowflow",
      type: "text_delta",
      payload: { delta: "from-replica-A" },
    });
    await new Promise((r) => setTimeout(r, 10));

    // Replica B has an empty local SQLite/memory log, yet recovers Replica A's events via Redis Streams!
    const replicaB = new DurableEventLog(":memory:", 50, backend);
    const replayed = await replicaB.replayAfterAsync("run_dist_1", 0);
    expect(replayed).toHaveLength(1);
    expect(replayed[0]?.payload.delta).toBe("from-replica-A");
  });

  it("promotes active run to background without cancelling it and guards WebRTC offer BFF with CSRF & Kill Switch", async () => {
    const { token: engToken, principal: eng } = createSignedSessionToken("engineer");
    const { token: otherToken, principal: other } = createSignedSessionToken("engineer", {
      tenantId: "tenant_other",
    });

    const rt = getConsoleRuntime();
    rt.registerActiveRun({
      runId: "run_bg_1",
      sessionId: "sess_bg_1",
      tenantId: eng.tenantId,
      ownerId: eng.userId,
      backend: "meowflow",
    });

    // Cross-tenant background promote MUST fail closed (404)
    const crossRes = await backgroundPost(
      new NextRequest("http://localhost:3000/api/runs/run_bg_1/background", {
        method: "POST",
        headers: authHeaders(otherToken, other.csrfToken),
        body: JSON.stringify({ title: "hijack" }),
      }),
      { params: Promise.resolve({ runId: "run_bg_1" }) },
    );
    expect(crossRes.status).toBe(404);

    // Owner promotes to background -> run stays active (Disconnect != Cancel) and appears in Ambient Inbox!
    const okBg = await backgroundPost(
      new NextRequest("http://localhost:3000/api/runs/run_bg_1/background", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ title: "Large Export Job", etaSeconds: 90 }),
      }),
      { params: Promise.resolve({ runId: "run_bg_1" }) },
    );
    expect(okBg.status).toBe(200);
    expect(rt.getActiveRun("run_bg_1", eng.tenantId)).not.toBeNull();
    expect(rt.listAsyncTasks(eng).some((t) => t.taskId === "run_bg_1")).toBe(true);
    rt.finishActiveRun("run_bg_1");

    // WebRTC BFF enforces CSRF (403) and Global Kill Switch (503)
    const noCsrf = await webrtcOfferPost(
      new NextRequest("http://localhost:3000/api/voice/webrtc/offer", {
        method: "POST",
        headers: authHeaders(engToken),
        body: JSON.stringify({ sessionId: "vs_1", sdp: "v=0\r\nm=audio 9" }),
      }),
    );
    expect(noCsrf.status).toBe(403);

    rt.setKillSwitch("global_kill", "incident");
    const ksRes = await webrtcOfferPost(
      new NextRequest("http://localhost:3000/api/voice/webrtc/offer", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ sessionId: "vs_1", sdp: "v=0\r\nm=audio 9" }),
      }),
    );
    expect(ksRes.status).toBe(503);
    rt.setKillSwitch("normal", "recovered");

    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("ECONNREFUSED"));
    const offlineRes = await webrtcOfferPost(
      new NextRequest("http://localhost:3000/api/voice/webrtc/offer", {
        method: "POST",
        headers: authHeaders(engToken, eng.csrfToken),
        body: JSON.stringify({ sessionId: "vs_1", sdp: "v=0\r\nm=audio 9" }),
      }),
    );
    expect(offlineRes.status).toBe(502);
    const offlineBody = (await offlineRes.json()) as { fallbackTransport: string };
    expect(offlineBody.fallbackTransport).toBe("ws_with_sse_fallback");
  });
});
