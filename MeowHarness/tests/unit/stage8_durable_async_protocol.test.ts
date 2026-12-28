/**
 * Stage 8 Tests (MeowHarness JS):
 * - ShellExecTool(run_in_background=true) + PureHarnessLoop standalone <task_notification> + ui_card
 * - Option A production durability gate, PR CI anti-resume gate
 * - Cross-restart SQLite pending ticket + step checkpoints persistence & resumeRun
 * - Full Session Browser 5 primitives (list, messages, rename, __hidden soft-delete, fork upToMessageId)
 * - Webhook HMAC dedup + malformed timestamp 401 & Persistent AlwaysOnDaemon Cron
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { NonBlockingIdleLock, ProductionDurabilityError } from "@meowai/core";
import { describe, expect, it } from "vitest";

import { HarnessSettings } from "../../src/config.js";
import { AlwaysOnDaemon, AsyncDaemonInbox, ToolOffloadManager } from "../../src/core/daemon.js";
import { PureHarnessLoop } from "../../src/core/loop.js";
import { PolicyDeniedError } from "../../src/domain/errors.js";
import {
  PermissionMode,
  PermissionTier,
  Principal,
  StopReason,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../../src/domain/models.js";
import { createApp } from "../../src/surfaces/app.js";
import { MeowHarnessService } from "../../src/surfaces/service.js";
import { ScriptedLLM } from "../../src/testing/scripted.js";
import { PlanModeController } from "../../src/vehicles/governance/hooks-and-plan.js";
import { ShellExecTool } from "../../src/vehicles/workspace/aci-tools.js";

function mkTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Stage 8 MeowHarness: Background Shell, PR CI, Prod Durability & Session Browser", () => {
  it("runs ShellExecTool(run_in_background=true), emits ui_card & pushes standalone <task_notification>", async () => {
    const inbox = new AsyncDaemonInbox();
    const offload = new ToolOffloadManager({ inbox, offloadThresholdSeconds: 15.0 });
    const stubSandbox = {
      backend_name: "stub",
      reset: async () => ({ ok: true }),
      step: async (action: Record<string, unknown>) => ({ ok: true, action }),
      state: async () => ({ ok: true }),
      close: async () => undefined,
      execShell: async () => ({ exit_code: 0, stdout: "bg build ok", stderr: "" }),
    };
    const shellTool = new ShellExecTool(stubSandbox, { offloadManager: offload });

    const llm = new ScriptedLLM([
      createModelResponse({
        response_id: "r1",
        provider: "scripted",
        model: "test-model",
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          content: "",
          tool_calls: [
            createToolCall({
              call_id: "tc_bg_1",
              name: "shell_exec",
              arguments: { command: "echo building", run_in_background: true },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 40, output_tokens: 15 }),
      }),
      createModelResponse({
        response_id: "r2",
        provider: "scripted",
        model: "test-model",
        message: createMessage({
          message_id: "m2",
          role: "assistant",
          content: "Background task launched.",
        }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 55, output_tokens: 12 }),
      }),
    ]);

    const loop = new PureHarnessLoop({
      llm,
      tools: [shellTool],
      planMode: new PlanModeController({
        mode: PermissionMode.BYPASS_PERMISSIONS,
        inIsolatedSandbox: true,
      }),
      backgroundInbox: inbox,
    });
    const principal = new Principal({
      tenant_id: "t1",
      user_id: "u1",
      roles: ["admin"],
      scopes: ["read", "write", "admin"],
    });
    const res = await loop.arun({ userInput: "Run bg shell", principal });
    expect(res.stop_reason).toBe(StopReason.COMPLETED);
    expect(res.events.some((e) => e.event_type === "ui_card")).toBe(true);

    await new Promise((r) => setTimeout(r, 20));
    const notifMsgs = res.messages.filter((m) => m.content.includes("<task_notification"));
    if (notifMsgs.length > 0) {
      expect(notifMsgs[0]!.role).toBe("user");
      expect(notifMsgs[0]!.tool_result).toBeNull();
    } else {
      const drained = inbox.drainNowait();
      expect(drained).toHaveLength(1);
      expect(String(drained[0]!["notification"])).toContain("<task_notification");
    }
  });

  it("forbids in-memory checkpointer in production (Option A) and forbids PR CI session resume", async () => {
    const dir = mkTempDir("meowharness-s8-prod-");
    try {
      const secret = "X9kP2mQ7vL4nR8wT1yB6cF3jH5dG0sZ!";
      expect(
        () =>
          new MeowHarnessService({
            settings: new HarnessSettings({ environment: "production", hmac_secret: secret }),
          }),
      ).toThrow(ProductionDurabilityError);

      const svc = new MeowHarnessService({ sqlitePath: path.join(dir, "h.db") });
      const p = new Principal({ tenant_id: "tenant_default", user_id: "ci", roles: ["engineer"] });
      const r1 = await svc.astartRun({ principal: p, prompt: "First turn" });
      await expect(
        svc.astartRun({
          principal: p,
          prompt: "PR check",
          sessionId: r1.session_id,
          triggerSource: "pr_ci",
        }),
      ).rejects.toThrow(PolicyDeniedError);
      await svc.aclose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("persists pending tickets across restart, exposes full Session Browser 5 primitives & Webhook", async () => {
    const dir = mkTempDir("meowharness-s8-rest-");
    try {
      const dbPath = path.join(dir, "harness.db");
      const svc1 = new MeowHarnessService({
        sqlitePath: dbPath,
        webhookSecret: "wh_secret_s8_js",
      });
      const eng = new Principal({
        tenant_id: "tenant_default",
        user_id: "eng_alice",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const admin = new Principal({
        tenant_id: "tenant_default",
        user_id: "admin_bob",
        roles: ["admin"],
        scopes: ["read", "write", "admin"],
      });

      const run = await svc1.astartRun({ principal: eng, prompt: "Inspect workspace" });
      expect(svc1.listStepCheckpoints({ runId: run.run_id }).length).toBeGreaterThan(0);
      svc1.registerPendingApproval({
        runId: run.run_id,
        sessionId: run.session_id,
        principal: eng,
        ticketId: "tkt_restart_js_1",
        toolName: "write_file",
        actionDigest: "dig_js_1",
      });
      await svc1.aclose();

      // Reopen from disk -> ticket survives restart!
      const svc2 = new MeowHarnessService({
        sqlitePath: dbPath,
        webhookSecret: "wh_secret_s8_js",
      });
      const resumed = await svc2.resumeRun({
        principal: admin,
        runId: run.run_id,
        ticketId: "tkt_restart_js_1",
        decision: "approve",
        actionDigest: "dig_js_1",
      });
      expect(resumed.status).toBe("completed");

      const app = createApp(svc2);
      const engH = { authorization: "Bearer dev-eng-token" };
      const msgsResp = await app.inject({
        method: "GET",
        url: `/v1/sessions/${run.session_id}/messages`,
        headers: engH,
      });
      expect(msgsResp.statusCode).toBe(200);
      const msgs = msgsResp.json() as Array<{ message_id: string }>;
      expect(msgs.length).toBeGreaterThanOrEqual(2);

      const renResp = await app.inject({
        method: "PATCH",
        url: `/v1/sessions/${run.session_id}`,
        headers: engH,
        payload: { title: "Renamed JS", tags: ["audit"] },
      });
      expect(renResp.statusCode).toBe(200);
      expect((renResp.json() as { title: string }).title).toBe("Renamed JS");

      const forkResp = await app.inject({
        method: "POST",
        url: `/v1/sessions/${run.session_id}/fork`,
        headers: engH,
        payload: { up_to_message_id: msgs[0]!.message_id },
      });
      expect(forkResp.statusCode).toBe(200);
      expect((forkResp.json() as { messages: unknown[] }).messages).toHaveLength(1);

      const delResp = await app.inject({
        method: "DELETE",
        url: `/v1/sessions/${run.session_id}`,
        headers: engH,
      });
      expect(delResp.statusCode).toBe(200);
      expect(delResp.json()).toEqual({ deleted: true, soft_deleted: true });

      const listResp = await app.inject({ method: "GET", url: "/v1/sessions", headers: engH });
      const listedIds = (listResp.json() as Array<{ session_id: string }>).map((s) => s.session_id);
      expect(listedIds).not.toContain(run.session_id);

      // Webhook HMAC + dedup + malformed timestamp 401
      const payload = { event: "done" };
      const raw = JSON.stringify(payload);
      const nowSec = Math.floor(svc2.env.clock.nowUtc().getTime() / 1000);
      const sig = svc2.webhook_verifier.sign(raw, {
        timestamp: nowSec,
        turnId: "t1",
        callId: "c1",
      });
      const badTs = await app.inject({
        method: "POST",
        url: "/v1/triggers/webhook",
        headers: {
          "x-meowharness-signature": sig,
          "x-meowharness-turn-id": "t1",
          "x-meowharness-call-id": "c1",
          "x-meowharness-timestamp": "bad",
        },
        payload,
      });
      expect(badTs.statusCode).toBe(401);

      const wh1 = await app.inject({
        method: "POST",
        url: "/v1/triggers/webhook",
        headers: {
          "x-meowharness-signature": sig,
          "x-meowharness-turn-id": "t1",
          "x-meowharness-call-id": "c1",
          "x-meowharness-timestamp": String(nowSec),
        },
        payload,
      });
      expect(wh1.statusCode).toBe(200);
      expect(wh1.json()).toEqual({ accepted: true, deduplicated: false });

      const wh2 = await app.inject({
        method: "POST",
        url: "/v1/triggers/webhook",
        headers: {
          "x-meowharness-signature": sig,
          "x-meowharness-turn-id": "t1",
          "x-meowharness-call-id": "c1",
          "x-meowharness-timestamp": String(nowSec),
        },
        payload,
      });
      expect(wh2.statusCode).toBe(200);
      expect(wh2.json()).toEqual({ accepted: false, deduplicated: true });

      await app.close();
      await svc2.aclose();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports persisted same-minute Cron dedup and non-blocking idle delivery", () => {
    const dir = mkTempDir("meowharness-s8-cron-");
    try {
      const daemon = new AlwaysOnDaemon({ sqlitePath: path.join(dir, "cron.db") });
      const now = new Date("2026-07-01T09:30:10.000Z");
      const r1 = daemon.triggerCronJob({
        jobId: "patrol_1",
        tier: PermissionTier.L0_READ,
        dryRun: true,
        nowUtc: now,
      });
      expect(r1["enqueued"]).toBe(true);
      const r2 = daemon.triggerCronJob({
        jobId: "patrol_1",
        tier: PermissionTier.L0_READ,
        dryRun: true,
        nowUtc: now,
      });
      expect(r2["deduplicated"]).toBe(true);

      const lock = new NonBlockingIdleLock();
      const got: Array<Record<string, unknown>> = [];
      expect(lock.tryAcquire()).toBe(true);
      expect(
        daemon.tryDeliverPendingWhenIdle({ idleLock: lock, handler: (it) => got.push(it) })["deferred"],
      ).toBe(true);
      lock.release();
      expect(
        daemon.tryDeliverPendingWhenIdle({ idleLock: lock, handler: (it) => got.push(it) })["delivered"],
      ).toBe(1);
      daemon.close();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
