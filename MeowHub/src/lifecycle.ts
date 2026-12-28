/**
 * Same-Image Host Lifecycle: Graceful SIGTERM Draining, In-Flight SSE/Turn Tracking & Live-API Guard.
 */

export class ServiceDrainingError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ServiceDrainingError";
  }
}

export interface DrainReport {
  readonly draining: boolean;
  readonly reason: string;
  readonly timed_out: boolean;
  readonly remaining_inflight: number;
  readonly flushed: boolean;
}

export function isLiveApiCallsEnabled(explicit?: boolean | null): boolean {
  if (explicit !== undefined && explicit !== null) {
    return Boolean(explicit);
  }
  for (const key of ["MEOWHUB_RUN_LIVE_API_CALLS", "RUN_LIVE_API_CALLS"]) {
    const raw = (process.env[key] ?? "").trim().toLowerCase();
    if (raw) {
      return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
    }
  }
  return false;
}

export function assertLiveApiCallsAllowed(
  options: { explicit?: boolean | null; operation?: string } = {},
): void {
  if (!isLiveApiCallsEnabled(options.explicit)) {
    throw new Error(
      `LIVE_API_CALLS_DISABLED_BY_DEFAULT:${options.operation ?? "live_api_call"} ` +
        "(set RUN_LIVE_API_CALLS=true explicitly to permit live paid API requests)",
    );
  }
}

export class GracefulShutdownCoordinator {
  public readonly defaultTimeoutMs: number;
  private _draining = false;
  private _reason = "running";
  private _activeStreams = 0;
  private _activeTurns = 0;
  private _flushed = false;
  private readonly _flushCallbacks: Array<() => Promise<void> | void> = [];
  private readonly _waiters: Array<() => void> = [];

  public constructor(options: { defaultTimeoutSeconds?: number } = {}) {
    this.defaultTimeoutMs = Math.max(50, Math.round((options.defaultTimeoutSeconds ?? 15.0) * 1000));
  }

  public get isDraining(): boolean {
    return this._draining;
  }

  public get drainReason(): string {
    return this._reason;
  }

  public get activeStreams(): number {
    return this._activeStreams;
  }

  public get activeTurns(): number {
    return this._activeTurns;
  }

  public get totalInflight(): number {
    return this._activeStreams + this._activeTurns;
  }

  public get flushed(): boolean {
    return this._flushed;
  }

  public registerFlushCallback(cb: () => Promise<void> | void): void {
    this._flushCallbacks.push(cb);
  }

  public markDraining(reason = "sigterm_received"): void {
    this._draining = true;
    this._reason = reason;
  }

  private notifyWaitersIfDrained(): void {
    if (this.totalInflight === 0 && this._waiters.length > 0) {
      const pending = this._waiters.splice(0, this._waiters.length);
      for (const resolve of pending) {
        resolve();
      }
    }
  }

  public async trackStream<T>(fn: () => Promise<T>): Promise<T> {
    if (this._draining) {
      throw new ServiceDrainingError(`SERVICE_DRAINING:${this._reason}`);
    }
    this._activeStreams += 1;
    try {
      return await fn();
    } finally {
      this._activeStreams = Math.max(0, this._activeStreams - 1);
      this.notifyWaitersIfDrained();
    }
  }

  public async trackTurn<T>(fn: () => Promise<T>): Promise<T> {
    if (this._draining) {
      throw new ServiceDrainingError(`SERVICE_DRAINING:${this._reason}`);
    }
    this._activeTurns += 1;
    try {
      return await fn();
    } finally {
      this._activeTurns = Math.max(0, this._activeTurns - 1);
      this.notifyWaitersIfDrained();
    }
  }

  public async drainAndFlush(
    options: { reason?: string; timeoutSeconds?: number } = {},
  ): Promise<DrainReport> {
    this.markDraining(options.reason ?? "sigterm_graceful_shutdown");
    const budgetMs =
      options.timeoutSeconds !== undefined
        ? Math.max(50, Math.round(options.timeoutSeconds * 1000))
        : this.defaultTimeoutMs;
    let timedOut = false;

    if (this.totalInflight > 0) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          timedOut = true;
          const idx = this._waiters.indexOf(onDrained);
          if (idx >= 0) this._waiters.splice(idx, 1);
          resolve();
        }, budgetMs);
        const onDrained = () => {
          clearTimeout(timer);
          resolve();
        };
        this._waiters.push(onDrained);
      });
    }

    let flushedOk = true;
    for (const cb of this._flushCallbacks) {
      try {
        await cb();
      } catch {
        flushedOk = false;
      }
    }
    this._flushed = flushedOk;
    return {
      draining: this._draining,
      reason: this._reason,
      timed_out: timedOut,
      remaining_inflight: this.totalInflight,
      flushed: flushedOk,
    };
  }
}
