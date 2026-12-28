import { afterEach, describe, expect, it, vi } from "vitest";
import { applyCanonicalStreamEvent, createInitialRunState } from "@/client/store/stream-reducer";
import { DurableEventLog, TextDeltaCoalescer } from "@/server/streaming/event-log";
import { validateAndSanitizeA2UISurface } from "@/shared/a2ui-validator";

describe("Stage 8 MeowConsole: Coalescer Timer, Deferred Eviction & Async Task Card", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("flushes low-rate text deltas after 100ms timer and supports clean dispose()", () => {
    vi.useFakeTimers();
    const flushed: string[] = [];
    const coalescer = new TextDeltaCoalescer((d) => flushed.push(d), 4096, 100);

    coalescer.pushText("hello ");
    coalescer.pushText("world");
    expect(flushed).toEqual([]);

    vi.advanceTimersByTime(100);
    expect(flushed).toEqual(["hello world"]);

    coalescer.pushText("cancelled");
    coalescer.dispose();
    vi.advanceTimersByTime(200);
    expect(flushed).toEqual(["hello world"]);
  });

  it("defers eviction for runs with active subscribers by re-queueing instead of leaking them", () => {
    const log = new DurableEventLog(":memory:", 10);
    const unsubFirst = log.subscribe("run_0", () => {});

    for (let i = 0; i < 12; i += 1) {
      log.append({
        runId: `run_${i}`,
        sessionId: "sess_1",
        backend: "meowharness",
        type: "run_completed",
        payload: { answer: `done ${i}` },
      });
    }

    // run_0 still has active subscriber so it MUST stay preserved (not evicted yet)
    expect(log.replayAfter("run_0", 0)).toHaveLength(1);

    // Unsubscribe run_0 and complete more runs -> run_0 MUST now be evicted cleanly (never leaked!)
    unsubFirst();
    for (let i = 12; i < 25; i += 1) {
      log.append({
        runId: `run_${i}`,
        sessionId: "sess_1",
        backend: "meowharness",
        type: "run_completed",
        payload: { answer: `done ${i}` },
      });
    }
    expect(log.replayAfter("run_0", 0)).toHaveLength(0);
    expect(log.getTrackedCompletedCount()).toBeLessThanOrEqual(10);
  });

  it("validates async_task_card in A2UI allowlist and reduces async_task_card events into UI parts", () => {
    const res = validateAndSanitizeA2UISurface({
      surfaceId: "async_job_1",
      nodes: [
        {
          id: "root",
          type: "async_task_card",
          title: "Background compile job",
          props: { taskId: "job_1", elapsedSeconds: 16.2, statusUrl: "/v1/tasks/job_1" },
          children: [],
        },
      ],
    });
    expect(res.ok).toBe(true);
    expect(res.surface.nodes[0]?.type).toBe("async_task_card");

    const init = createInitialRunState({
      runId: "r_async",
      sessionId: "s_1",
      backend: "meowharness",
    });
    const next = applyCanonicalStreamEvent(init, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: Date.now(),
      runId: "r_async",
      sessionId: "s_1",
      backend: "meowharness",
      textBytes: 0,
      type: "async_task_card",
      payload: {
        surfaceId: "async_job_1",
        card: res.surface,
      },
    });
    expect(next.message.parts).toHaveLength(1);
    expect(next.message.parts[0]?.type).toBe("a2ui");
  });
});
