/**
 * Optional Always-On Daemon: Heartbeat, Persistent Dual-Channel Cron (`dryRun=true`),
 * Zero-Polling Inbox & ToolOffload (`run_in_background=true` + `>15s` async task cards).
 */

import {
  ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS,
  CronDualGuardError,
  type NonBlockingIdleLock,
  PersistentCronScheduler,
  buildAsyncTaskCard,
  formatTaskNotification,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import { PermissionTier } from "../domain/models.js";
import { type ClockPort, SystemClock } from "../domain/ports.js";

function safeJsonSerialize(value: unknown): string {
  const seen = new WeakSet<object>();
  try {
    return JSON.stringify(value, (_key, val: unknown) => {
      if (typeof val === "bigint") {
        return val.toString();
      }
      if (val !== null && typeof val === "object") {
        if (seen.has(val)) {
          return "[Circular]";
        }
        seen.add(val);
      }
      return val;
    });
  } catch {
    return JSON.stringify({ unserializable: String(value) });
  }
}

/**
 * Zero-polling event-driven inbox (Promise wakeup + non-blocking drain).
 */
export class AsyncDaemonInbox {
  private readonly items: Array<Record<string, unknown>> = [];
  private waiters: Array<() => void> = [];

  public push(item: Record<string, unknown>): void {
    this.items.push({ ...item });
    const pending = this.waiters;
    this.waiters = [];
    for (const wake of pending) wake();
  }

  public drainNowait(): Array<Record<string, unknown>> {
    if (this.items.length === 0) return [];
    const drained = [...this.items];
    this.items.length = 0;
    return drained;
  }

  public async waitAndDrain(
    options: { timeoutSeconds?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    if (this.items.length === 0) {
      const timeoutMs = Math.max(1, Math.round((options.timeoutSeconds ?? 1.0) * 1000));
      const woke = await new Promise<boolean>((resolve) => {
        let done = false;
        const onWake = (): void => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve(true);
        };
        const timer = setTimeout(() => {
          if (done) return;
          done = true;
          const idx = this.waiters.indexOf(onWake);
          if (idx !== -1) this.waiters.splice(idx, 1);
          resolve(false);
        }, timeoutMs);
        this.waiters.push(onWake);
      });
      if (!woke && this.items.length === 0) {
        return [];
      }
    }
    return this.drainNowait();
  }
}

/**
 * Supports explicit `run_in_background=true` and `>15s` automatic offload with standalone `<task_notification>`.
 */
export class ToolOffloadManager {
  public readonly inbox: AsyncDaemonInbox;
  public readonly offload_threshold_seconds: number;
  private readonly tasks = new Map<string, Promise<unknown>>();

  public constructor(options: {
    inbox: AsyncDaemonInbox;
    offloadThresholdSeconds?: number;
  }) {
    this.inbox = options.inbox;
    this.offload_threshold_seconds =
      options.offloadThresholdSeconds ?? ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS;
  }

  private attachNotifier(taskId: string, toolName: string, taskPromise: Promise<unknown>): void {
    this.tasks.set(taskId, taskPromise);
    taskPromise
      .then(
        (result) => {
          this.tasks.delete(taskId);
          const notif = formatTaskNotification({
            taskId,
            toolName,
            status: "completed",
            summary: safeJsonSerialize({ status: "completed", result }),
          });
          this.inbox.push({
            type: "task_notification",
            task_id: taskId,
            tool_name: toolName,
            status: "completed",
            notification: notif.xml_message,
          });
        },
        (err: unknown) => {
          this.tasks.delete(taskId);
          const notif = formatTaskNotification({
            taskId,
            toolName,
            status: "failed",
            summary: safeJsonSerialize({
              status: "failed",
              error: err instanceof Error ? err.message : String(err),
            }),
          });
          this.inbox.push({
            type: "task_notification",
            task_id: taskId,
            tool_name: toolName,
            status: "failed",
            notification: notif.xml_message,
          });
        },
      )
      .catch(() => undefined);
  }

  public launchBackground<T>(options: {
    taskId: string;
    toolName: string;
    coroFn: () => Promise<T>;
    statusUrl?: string | null;
    streamUrl?: string | null;
  }): Record<string, unknown> {
    const taskPromise = Promise.resolve().then(() => options.coroFn());
    this.attachNotifier(options.taskId, options.toolName, taskPromise);
    const card = buildAsyncTaskCard({
      taskId: options.taskId,
      title: `Background tool: ${options.toolName}`,
      elapsedSeconds: 0.0,
      statusUrl: options.statusUrl ?? `/v1/tasks/${options.taskId}`,
      streamUrl: options.streamUrl ?? null,
      cancellable: true,
    });
    return {
      offloaded: true,
      background: true,
      task_id: options.taskId,
      status: "running_in_background",
      async_task_card: card,
    };
  }

  public async runOrOffload<T>(options: {
    taskId: string;
    toolName: string;
    coroFn: () => Promise<T>;
    statusUrl?: string | null;
    streamUrl?: string | null;
  }): Promise<Record<string, unknown>> {
    const taskPromise = Promise.resolve().then(() => options.coroFn());
    const thresholdMs = Math.max(1, Math.round(this.offload_threshold_seconds * 1000));

    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    let winner: { kind: "done"; val: T } | { kind: "timeout" };
    try {
      winner = await Promise.race([
        taskPromise.then((val) => ({ kind: "done" as const, val })),
        new Promise<{ kind: "timeout" }>((resolve) => {
          timer = setTimeout(() => {
            timedOut = true;
            resolve({ kind: "timeout" });
          }, thresholdMs);
        }),
      ]);
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }

    if (winner.kind === "done" && !timedOut) {
      return { offloaded: false, result: winner.val };
    }
    this.attachNotifier(options.taskId, options.toolName, taskPromise);
    const card = buildAsyncTaskCard({
      taskId: options.taskId,
      title: `Async tool (> ${Math.round(this.offload_threshold_seconds)}s): ${options.toolName}`,
      elapsedSeconds: this.offload_threshold_seconds,
      statusUrl: options.statusUrl ?? `/v1/tasks/${options.taskId}`,
      streamUrl: options.streamUrl ?? null,
      cancellable: true,
    });
    return {
      offloaded: true,
      task_id: options.taskId,
      status: "running_in_background",
      async_task_card: card,
    };
  }
}

/**
 * Proactive always-on harness daemon: Heartbeat + Persistent Dual-Channel Cron + Inbox.
 */
export class AlwaysOnDaemon {
  public readonly clock: ClockPort;
  public server_credentials_configured: boolean;
  public readonly heartbeat_interval_seconds: number;
  public heartbeat_ticks = 0;
  public readonly last_fired: Record<string, number> = {};
  public readonly inbox: AsyncDaemonInbox;
  private readonly scheduler: PersistentCronScheduler;

  public constructor(
    options: {
      clock?: ClockPort | null;
      serverCredentialsConfigured?: boolean;
      heartbeatIntervalSeconds?: number;
      inbox?: AsyncDaemonInbox | null;
      sqlitePath?: string | null;
    } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.server_credentials_configured = options.serverCredentialsConfigured ?? false;
    this.heartbeat_interval_seconds = options.heartbeatIntervalSeconds ?? 30.0;
    this.inbox = options.inbox ?? new AsyncDaemonInbox();
    this.scheduler = new PersistentCronScheduler({
      sqlitePath: options.sqlitePath ?? ":memory:",
      serverCredentialsConfigured: this.server_credentials_configured,
    });
  }

  public close(): void {
    this.scheduler.close();
  }

  public tickHeartbeat(): Record<string, unknown> {
    this.heartbeat_ticks += 1;
    return {
      tick: this.heartbeat_ticks,
      timestamp_utc: this.clock.nowUtc().toISOString(),
    };
  }

  public triggerCronJob(options: {
    jobId: string;
    tier: PermissionTier;
    dryRun?: boolean;
    nowUtc?: Date;
    payload?: Record<string, unknown>;
  }): Record<string, unknown> {
    const dryRun = options.dryRun ?? true;
    if (
      options.tier === PermissionTier.L2_HIGH_RISK_WRITE ||
      options.tier === PermissionTier.L3_FORBIDDEN
    ) {
      throw new PolicyDeniedError(
        `Unattended cron '${options.jobId}' cannot run ${options.tier} mutations.`,
        { ruleId: "CRON_L2_FORBIDDEN" },
      );
    }
    if (!dryRun && !this.server_credentials_configured) {
      throw new PolicyDeniedError(
        `Cron '${options.jobId}' needs server credentials when dry_run=False.`,
        { ruleId: "CRON_MISSING_CREDS" },
      );
    }
    this.scheduler.server_credentials_configured = this.server_credentials_configured;
    let res: Record<string, unknown>;
    try {
      res = this.scheduler.enqueueDueJob({
        jobId: options.jobId,
        tier: options.tier,
        dryRun,
        nowUtc: options.nowUtc ?? this.clock.nowUtc(),
        payload: options.payload,
      });
    } catch (err) {
      if (err instanceof CronDualGuardError) {
        throw new PolicyDeniedError(err.message, { ruleId: "CRON_DUAL_GUARD_DENY" });
      }
      throw err;
    }
    if (res["enqueued"]) {
      this.last_fired[options.jobId] = this.clock.monotonicSeconds();
    }
    return res;
  }

  public tryDeliverPendingWhenIdle(options: {
    idleLock: NonBlockingIdleLock;
    handler: (item: Record<string, unknown>) => void;
    maxItems?: number;
  }): Record<string, unknown> {
    return this.scheduler.tryDeliverWhenIdle(options);
  }
}
