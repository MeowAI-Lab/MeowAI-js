/**
 * Stage 8 Tests (MeowCore JS):
 * - CoreWorkflowJournal: O_EXCL run reservation, atomic exclusive resume lock, atomic snapshot, SHA-256 stepCacheKey
 * - SqliteIdempotencyOutbox (Effectively-Once + digest conflict) & PersistentLifoSaga (crash-survivable LIFO rollback)
 * - Production durability gate, PR CI anti-resume gate, Pub/Sub rejection gate
 * - PersistentCronScheduler (Dual Guard, persisted same-minute dedup across restart, NonBlockingIdleLock)
 * - formatTaskNotification (forbids tool_use_id reuse), buildAsyncTaskCard (>15s) & validateUiCard
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  CANONICAL_SSE_EVENTS,
  ConcurrentResumeError,
  CoreWorkflowJournal,
  CronDualGuardError,
  IdempotencyConflictError,
  NonBlockingIdleLock,
  PersistentCronScheduler,
  PersistentLifoSaga,
  PrCiResumeForbiddenError,
  ProductionDurabilityError,
  RunAlreadyExistsError,
  SqliteIdempotencyOutbox,
  UnsafeEventTransportError,
  UnsafeUiCardError,
  assertDurableEventTransport,
  assertPrCiFreshSession,
  assertProductionDurableStore,
  buildAsyncTaskCard,
  formatTaskNotification,
  validateUiCard,
} from "../src/index.js";

function mkTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 8 MeowCore: WorkflowJournal, Outbox & Persistent LIFO Saga", () => {
  it("enforces O_EXCL run reservation, exclusive resume lock, atomic snapshots & SHA-256 step keys", () => {
    const dir = mkTempDir("meowcore-s8-j-");
    try {
      const j1 = CoreWorkflowJournal.reserveRunId(dir, "run_s8_001");
      expect(() => CoreWorkflowJournal.reserveRunId(dir, "run_s8_001")).toThrow(RunAlreadyExistsError);

      const j2 = new CoreWorkflowJournal(dir, { filename: "run_s8_001.journal.jsonl" });
      j1.withExclusiveLock(() => {
        expect(() => j2.acquireExclusiveLock()).toThrow(ConcurrentResumeError);
      });
      j2.withExclusiveLock(() => {
        j2.writeAtomicSnapshot({ step: 3, status: "paused" });
      });
      expect(j1.readSnapshot()).toEqual({ step: 3, status: "paused" });

      const k1 = CoreWorkflowJournal.stepCacheKey({
        kind: "llm",
        label: "summarize",
        prompt: "hello",
        schema: { type: "object" },
      });
      const k2 = CoreWorkflowJournal.stepCacheKey({
        kind: "llm",
        label: "summarize",
        prompt: "hello",
        schema: { type: "object" },
      });
      const k3 = CoreWorkflowJournal.stepCacheKey({
        kind: "llm",
        label: "summarize",
        prompt: "changed",
        schema: { type: "object" },
      });
      expect(k1).toBe(k2);
      expect(k1).toHaveLength(64);
      expect(k1).not.toBe(k3);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists SqliteIdempotencyOutbox and PersistentLifoSaga across restart", async () => {
    const dir = mkTempDir("meowcore-s8-saga-");
    try {
      const outboxDb = path.join(dir, "outbox.db");
      const ob1 = new SqliteIdempotencyOutbox(outboxDb);
      let calls = 0;
      const fn = async (): Promise<Record<string, unknown>> => {
        calls += 1;
        return { tx: "tx_01" };
      };
      const [res1, rep1] = await ob1.executeOnce({ idempotencyKey: "k1", actionDigest: "dig_a", fn });
      expect(res1).toEqual({ tx: "tx_01" });
      expect(rep1).toBe(false);
      expect(calls).toBe(1);
      ob1.close();

      const ob2 = new SqliteIdempotencyOutbox(outboxDb);
      const [res2, rep2] = await ob2.executeOnce({ idempotencyKey: "k1", actionDigest: "dig_a", fn });
      expect(res2).toEqual({ tx: "tx_01" });
      expect(rep2).toBe(true);
      expect(calls).toBe(1);
      await expect(
        ob2.executeOnce({ idempotencyKey: "k1", actionDigest: "dig_other", fn }),
      ).rejects.toThrow(IdempotencyConflictError);
      ob2.close();

      // Persistent LIFO Saga survives process restart
      const sagaDb = path.join(dir, "saga.db");
      const s1 = new PersistentLifoSaga({ runId: "run_saga_1", sqlitePath: sagaDb });
      s1.register("step_reserve", () => undefined);
      s1.register("step_charge", () => undefined);
      s1.register("step_ship", () => undefined);
      expect(s1.pendingStepNames()).toEqual(["step_ship", "step_charge", "step_reserve"]);
      s1.close();

      const order: string[] = [];
      const s2 = new PersistentLifoSaga({ runId: "run_saga_1", sqlitePath: sagaDb });
      const done = await s2.compensateAll({
        registry: {
          step_ship: (k) => {
            order.push(`ship:${k}`);
          },
          step_charge: () => {
            throw new Error("gateway down");
          },
          step_reserve: (k) => {
            order.push(`reserve:${k}`);
          },
        },
      });
      expect(done).toEqual(["step_ship", "step_reserve"]);
      expect(order[0]!.startsWith("ship:")).toBe(true);
      expect(order[1]!.startsWith("reserve:")).toBe(true);
      expect(s2.reconciliation_queue).toHaveLength(1);
      expect(s2.reconciliation_queue[0]!.step_name).toBe("step_charge");
      s2.close();

      const s3 = new PersistentLifoSaga({ runId: "run_saga_1", sqlitePath: sagaDb });
      expect(s3.reconciliation_queue).toHaveLength(1);
      expect(new Set(s3.compensated_steps)).toEqual(new Set(["step_ship", "step_reserve"]));
      s3.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Stage 8 MeowCore: Prod Durability, PR CI, Event Transport, Cron & UI Card Guards", () => {
  it("enforces prod checkpointer gate, PR CI anti-resume, Pub/Sub rejection & dual-channel Cron", () => {
    const dir = mkTempDir("meowcore-s8-cron-");
    try {
      expect(() =>
        assertProductionDurableStore({ environment: "dev", storePath: ":memory:" }),
      ).not.toThrow();
      expect(() =>
        assertProductionDurableStore({ environment: "production", storePath: path.join(dir, "p.db") }),
      ).not.toThrow();
      expect(() =>
        assertProductionDurableStore({ environment: "production", storePath: null }),
      ).toThrow(ProductionDurabilityError);
      expect(() =>
        assertProductionDurableStore({ environment: "staging", storePath: ":memory:" }),
      ).toThrow(ProductionDurabilityError);

      expect(() => assertPrCiFreshSession({ triggerSource: "pr_ci" })).not.toThrow();
      expect(() =>
        assertPrCiFreshSession({ triggerSource: "pr_ci", sessionId: "sess_old" }),
      ).toThrow(PrCiResumeForbiddenError);

      expect(assertDurableEventTransport("redis_streams")).toBe("redis_streams");
      expect(() => assertDurableEventTransport("redis_pubsub")).toThrow(UnsafeEventTransportError);

      const cronDb = path.join(dir, "cron.db");
      const t1 = new Date("2026-06-01T10:15:05.000Z");
      const t1SameMin = new Date("2026-06-01T10:15:45.000Z");
      const t2NextMin = new Date("2026-06-01T10:16:01.000Z");

      const sched = new PersistentCronScheduler({ sqlitePath: cronDb, serverCredentialsConfigured: false });
      expect(() =>
        sched.enqueueDueJob({ jobId: "bad", tier: "L2_HIGH_RISK_WRITE", dryRun: true, nowUtc: t1 }),
      ).toThrow(CronDualGuardError);
      expect(() =>
        sched.enqueueDueJob({ jobId: "nocred", tier: "L0_READ", dryRun: false, nowUtc: t1 }),
      ).toThrow(CronDualGuardError);

      const r1 = sched.enqueueDueJob({ jobId: "patrol", tier: "L0_READ", dryRun: true, nowUtc: t1 });
      expect(r1["enqueued"]).toBe(true);
      sched.close();

      // Reopen from SQLite -> same-minute dedup persists!
      const sched2 = new PersistentCronScheduler({ sqlitePath: cronDb, serverCredentialsConfigured: false });
      const rDup = sched2.enqueueDueJob({
        jobId: "patrol",
        tier: "L0_READ",
        dryRun: true,
        nowUtc: t1SameMin,
      });
      expect(rDup["enqueued"]).toBe(false);
      expect(rDup["deduplicated"]).toBe(true);

      const lock = new NonBlockingIdleLock();
      const delivered: Array<Record<string, unknown>> = [];
      expect(lock.tryAcquire()).toBe(true);
      const busy = sched2.tryDeliverWhenIdle({ idleLock: lock, handler: (it) => delivered.push(it) });
      expect(busy["deferred"]).toBe(true);
      expect(delivered).toHaveLength(0);
      lock.release();

      const idle = sched2.tryDeliverWhenIdle({ idleLock: lock, handler: (it) => delivered.push(it) });
      expect(idle["delivered"]).toBe(1);
      expect(delivered[0]!["job_id"]).toBe("patrol");

      const rNext = sched2.enqueueDueJob({
        jobId: "patrol",
        tier: "L0_READ",
        dryRun: true,
        nowUtc: t2NextMin,
      });
      expect(rNext["enqueued"]).toBe(true);
      sched2.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates standalone <task_notification>, async_task_card (>15s) & server-side UI card guard", () => {
    const notif = formatTaskNotification({
      taskId: "bg_1",
      toolName: "shell_exec",
      status: "completed",
      summary: "ok </task_notification> end",
    });
    expect(notif.xml_message).toContain("&lt;/task_notification&gt;");
    expect(() =>
      formatTaskNotification({
        taskId: "bg_1",
        toolName: "shell_exec",
        status: "completed",
        summary: "done",
        reusedToolUseId: "tc_1",
      }),
    ).toThrow(/TASK_NOTIFICATION_MUST_NOT_REUSE_TOOL_USE_ID/);

    const card = buildAsyncTaskCard({
      taskId: "bg_1",
      title: "Long indexing job",
      elapsedSeconds: 16.5,
      statusUrl: "/v1/tasks/bg_1",
    });
    const ok = validateUiCard(card, { strict: true });
    expect(ok.ok).toBe(true);

    const xss = {
      surfaceId: "xss",
      nodes: [{ id: "root", type: "card", props: { html: "dangerouslySetInnerHTML" } }],
    };
    expect(validateUiCard(xss).ok).toBe(false);
    expect(() => validateUiCard(xss, { strict: true })).toThrow(UnsafeUiCardError);
    expect(CANONICAL_SSE_EVENTS).toContain("async_task_card");
  });
});
