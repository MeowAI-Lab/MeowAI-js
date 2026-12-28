/**
 * Stage 8 Tests (MeowFlow JS):
 * - SagaOrchestrator SQLite WAL crash-survivable LIFO rollback & reconciliation queue
 * - DurableStreamQueue forbids Pub/Sub
 * - AlwaysOnCronGuard persisted same-minute dedup + NonBlockingIdleLock idle delivery
 * - MeowFlowService Option A prod durability gate, PR CI anti-resume gate, Option A __hidden soft-delete vs hardDelete
 * - ShellExecTool(run_in_background=true) standalone <task_notification> + async_task_card
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  NonBlockingIdleLock,
  ProductionDurabilityError,
  UnsafeEventTransportError,
} from "@meowai/core";
import { describe, expect, it } from "vitest";

import { PolicyDeniedError } from "../../src/domain/errors.js";
import { PermissionTier, Principal } from "../../src/domain/models.js";
import { SagaOrchestrator } from "../../src/graph/fencing.js";
import { createApp } from "../../src/transports/app.js";
import { MeowFlowService } from "../../src/transports/service.js";
import { AlwaysOnCronGuard, DurableStreamQueue } from "../../src/transports/triggers.js";
import { ShellExecTool } from "../../src/workspace/aci-tools.js";

function mkTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 8 MeowFlow: Durable Saga, Event Transport, Cron, Prod Gate & Soft Delete", () => {
  it("recovers SagaOrchestrator LIFO rollback and reconciliation queue across SQLite restart", async () => {
    const dir = mkTempDir("meowflow-s8-saga-");
    try {
      const db = path.join(dir, "flow_saga.db");
      const s1 = new SagaOrchestrator({ runId: "flow_r1", sqlitePath: db });
      s1.register("debit", () => undefined);
      s1.register("notify", () => undefined);
      expect(s1.pendingStepNames()).toEqual(["notify", "debit"]);
      s1.close();

      const rolled: string[] = [];
      const s2 = new SagaOrchestrator({ runId: "flow_r1", sqlitePath: db });
      const done = await s2.compensateAll({
        registry: {
          notify: (k) => {
            rolled.push(`notify:${k}`);
          },
          debit: () => {
            throw new Error("downstream timeout");
          },
        },
      });
      expect(done).toEqual(["notify"]);
      expect(rolled).toHaveLength(1);
      expect(s2.reconciliation_queue).toHaveLength(1);
      expect(s2.reconciliation_queue[0]!.step_name).toBe("debit");
      s2.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("forbids Pub/Sub in DurableStreamQueue and deduplicates Cron within same minute", () => {
    expect(() => new DurableStreamQueue({ transportKind: "redis_pubsub" })).toThrow(
      UnsafeEventTransportError,
    );

    const dir = mkTempDir("meowflow-s8-cron-");
    try {
      const guard = new AlwaysOnCronGuard({ sqlitePath: path.join(dir, "cron.db") });
      const t = new Date("2026-08-01T14:00:12.000Z");
      const r1 = guard.evaluateJob({
        jobId: "nightly",
        tier: PermissionTier.L0_READ,
        dryRun: true,
        nowUtc: t,
      });
      expect(r1["enqueued"]).toBe(true);
      expect(r1["executed_real_send"]).toBe(false);
      const r2 = guard.evaluateJob({
        jobId: "nightly",
        tier: PermissionTier.L0_READ,
        dryRun: true,
        nowUtc: t,
      });
      expect(r2["deduplicated"]).toBe(true);

      const lock = new NonBlockingIdleLock();
      const got: Array<Record<string, unknown>> = [];
      expect(lock.tryAcquire()).toBe(true);
      expect(
        guard.tryDeliverWhenIdle({ idleLock: lock, handler: (it) => got.push(it) })["deferred"],
      ).toBe(true);
      lock.release();
      expect(
        guard.tryDeliverWhenIdle({ idleLock: lock, handler: (it) => got.push(it) })["delivered"],
      ).toBe(1);
      guard.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces Option A production durability gate, PR CI anti-resume & __hidden soft-delete", async () => {
    const dir = mkTempDir("meowflow-s8-svc-");
    try {
      const prodSecret = "X9kL2mN8pQ4rT7vW1yZ5bC3dF6gH0jK9!";
      expect(
        () => new MeowFlowService({ environment: "production", hmacSecret: prodSecret }),
      ).toThrow(ProductionDurabilityError);

      const svc = new MeowFlowService({ sqlitePath: path.join(dir, "flow.db") });
      const p = new Principal({
        tenant_id: "tenant_default",
        user_id: "alice",
        roles: ["sales"],
        scopes: ["read", "write"],
      });
      const r1 = await svc.astartRun({ principal: p, query: "Analyze quarterly trend" });

      await expect(
        svc.astartRun({
          principal: p,
          query: "CI review",
          sessionId: r1.session_id,
          triggerSource: "pr_ci",
        }),
      ).rejects.toThrow(PolicyDeniedError);

      const app = createApp(svc);
      const headers = { authorization: "Bearer dev-admin-token" };
      const delSoft = await app.inject({
        method: "DELETE",
        url: `/v1/sessions/${r1.session_id}`,
        headers,
      });
      expect(delSoft.statusCode).toBe(200);
      expect(delSoft.json()).toEqual({ deleted: true, soft_deleted: true });

      const listed = (
        await app.inject({ method: "GET", url: "/v1/sessions", headers })
      ).json() as Array<{ session_id: string }>;
      expect(listed.map((s) => s.session_id)).not.toContain(r1.session_id);

      const delHard = await app.inject({
        method: "DELETE",
        url: `/v1/sessions/${r1.session_id}?hard_delete=true`,
        headers,
      });
      expect(delHard.statusCode).toBe(200);
      expect(delHard.json()).toEqual({ deleted: true, soft_deleted: false });

      await app.close();
      await svc.aclose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports ShellExecTool(run_in_background=true) with async_task_card & <task_notification>", async () => {
    const stubSandbox = {
      backend_name: "stub",
      reset: async () => ({ ok: true }),
      step: async (action: Record<string, unknown>) => ({ ok: true, action }),
      state: async () => ({ ok: true }),
      close: async () => undefined,
      execShell: async () => ({ exit_code: 0, stdout: "flow bg ok", stderr: "" }),
    };
    const tool = new ShellExecTool(stubSandbox);
    const p = new Principal({ tenant_id: "t1", user_id: "u1" });
    const env = await tool.execute({
      arguments: { command: "echo hi", run_in_background: true },
      principal: p,
    });
    expect(env.ok).toBe(true);
    const data = env.data as Record<string, unknown>;
    expect(data["background"]).toBe(true);
    expect(data["async_task_card"]).toBeDefined();
    await new Promise((r) => setTimeout(r, 20));
    const notifs = tool.drainBackgroundNotifications();
    expect(notifs).toHaveLength(1);
    expect(String(notifs[0]!["notification"])).toContain("<task_notification");
  });
});
