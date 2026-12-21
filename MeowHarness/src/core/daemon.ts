/**
 * Optional Always-On Daemon: Heartbeat, Cron (dryRun=true), Zero-Polling Inbox & ToolOffload.
 */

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
 * Zero-polling event-driven inbox (Promise wakeup + inline drain).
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
    const drained = [...this.items];
    this.items.length = 0;
    return drained;
  }
}

/**
 * Offloads slow tools (>threshold_seconds) to background tasks; notifies via <task_notification>.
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
    this.offload_threshold_seconds = options.offloadThresholdSeconds ?? 10.0;
  }

  public async runOrOffload<T>(options: {
    taskId: string;
    toolName: string;
    coroFn: () => Promise<T>;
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
    this.tasks.set(options.taskId, taskPromise);
    taskPromise
      .then(
        (result) => {
          this.tasks.delete(options.taskId);
          const payload = { status: "completed", result };
          this.inbox.push({
            type: "task_notification",
            task_id: options.taskId,
            tool_name: options.toolName,
            notification: `<task_notification task_id="${options.taskId}" tool="${options.toolName}">${safeJsonSerialize(payload)}</task_notification>`,
          });
        },
        (err: unknown) => {
          this.tasks.delete(options.taskId);
          const payload = {
            status: "failed",
            error: err instanceof Error ? err.message : String(err),
          };
          this.inbox.push({
            type: "task_notification",
            task_id: options.taskId,
            tool_name: options.toolName,
            notification: `<task_notification task_id="${options.taskId}" tool="${options.toolName}">${safeJsonSerialize(payload)}</task_notification>`,
          });
        },
      )
      .catch(() => undefined);

    return {
      offloaded: true,
      task_id: options.taskId,
      status: "running_in_background",
    };
  }
}

/**
 * Optional proactive always-on harness daemon (Heartbeat + Cron dual guard + Inbox).
 */
export class AlwaysOnDaemon {
  public readonly clock: ClockPort;
  public server_credentials_configured: boolean;
  public readonly heartbeat_interval_seconds: number;
  public heartbeat_ticks = 0;
  public readonly last_fired: Record<string, number> = {};
  public readonly inbox: AsyncDaemonInbox;

  public constructor(
    options: {
      clock?: ClockPort | null;
      serverCredentialsConfigured?: boolean;
      heartbeatIntervalSeconds?: number;
      inbox?: AsyncDaemonInbox | null;
    } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.server_credentials_configured = options.serverCredentialsConfigured ?? false;
    this.heartbeat_interval_seconds = options.heartbeatIntervalSeconds ?? 30.0;
    this.inbox = options.inbox ?? new AsyncDaemonInbox();
  }

  public tickHeartbeat(): Record<string, unknown> {
    this.heartbeat_ticks += 1;
    return {
      tick: this.heartbeat_ticks,
      timestamp_utc: this.clock.nowUtc().toISOString(),
    };
  }

  /**
   * Dual guard: L2 forbidden in unattended cron; real send requires dryRun=false AND server creds.
   */
  public triggerCronJob(options: {
    jobId: string;
    tier: PermissionTier;
    dryRun?: boolean;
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
    this.last_fired[options.jobId] = this.clock.monotonicSeconds();
    if (dryRun) {
      return { job_id: options.jobId, dry_run: true, real_send: false };
    }
    if (!this.server_credentials_configured) {
      throw new PolicyDeniedError(
        `Cron '${options.jobId}' needs server credentials when dryRun=false.`,
        { ruleId: "CRON_MISSING_CREDS" },
      );
    }
    return { job_id: options.jobId, dry_run: false, real_send: true };
  }
}
