/**
 * Async Non-Blocking Concurrent Tool Slots & DeliveryFloor Control (Pydantic AI + CrewAI + Ch13).
 *
 * Guarantees:
 * - Background tool calls execute concurrently without freezing the realtime audio loop
 * - Calls exceeding `filler_delay_ms=1200` emit natural spoken filler phrases
 * - Approval suspension calls `giveBackForApproval()` to release `max_concurrency` slot while waiting
 *   for human approval, then calls `takeBackIfApproved()` upon resume (prevents slot deadlock!)
 * - Results respect `DeliveryFloor`: `URGENT` results interrupt/announce immediately; `NORMAL`
 *   results queue safely until foreground user/assistant audio turn is idle!
 */

import { ToolPriority } from "../models.js";

export interface ToolDeliveryItem {
  readonly tool_call_id: string;
  readonly tool_name: string;
  readonly priority: ToolPriority;
  readonly spoken_summary: string;
  readonly raw_result: Record<string, unknown>;
  readonly interrupted_foreground: boolean;
}

/**
 * Turn-floor coordinator preventing non-urgent background results from interrupting active speech.
 */
export class DeliveryFloor {
  private _foreground_busy = false;
  private readonly _pending_normal: ToolDeliveryItem[] = [];
  private readonly _delivered: ToolDeliveryItem[] = [];
  private readonly _max_delivered = 2_000;

  private pushDelivered(item: ToolDeliveryItem): void {
    this._delivered.push(item);
    if (this._delivered.length > this._max_delivered) {
      this._delivered.splice(0, this._delivered.length - this._max_delivered);
    }
  }

  /** Update foreground busy state; when transitioning to idle, flush queued NORMAL items. */
  public setForegroundBusy(busy: boolean): ToolDeliveryItem[] {
    this._foreground_busy = busy;
    if (!busy) {
      const flushed: ToolDeliveryItem[] = [];
      while (this._pending_normal.length > 0) {
        const item = this._pending_normal.shift()!;
        this.pushDelivered(item);
        flushed.push(item);
      }
      return flushed;
    }
    return [];
  }

  /**
   * Submit completed tool output.
   * Returns `[deliverNow, item]`:
   * - `URGENT` delivers immediately even if foreground is busy.
   * - `NORMAL` queues when foreground is busy and flushes cleanly once idle.
   */
  public submitResult(input: {
    tool_call_id: string;
    tool_name: string;
    priority: ToolPriority;
    spoken_summary: string;
    raw_result: Record<string, unknown>;
  }): [boolean, ToolDeliveryItem] {
    if (input.priority === ToolPriority.URGENT || !this._foreground_busy) {
      const item: ToolDeliveryItem = Object.freeze({
        tool_call_id: input.tool_call_id,
        tool_name: input.tool_name,
        priority: input.priority,
        spoken_summary: input.spoken_summary,
        raw_result: { ...input.raw_result },
        interrupted_foreground:
          input.priority === ToolPriority.URGENT && this._foreground_busy,
      });
      this.pushDelivered(item);
      return [true, item];
    }

    const queued: ToolDeliveryItem = Object.freeze({
      tool_call_id: input.tool_call_id,
      tool_name: input.tool_name,
      priority: input.priority,
      spoken_summary: input.spoken_summary,
      raw_result: { ...input.raw_result },
      interrupted_foreground: false,
    });
    this._pending_normal.push(queued);
    return [false, queued];
  }

  public get pending_count(): number {
    return this._pending_normal.length;
  }

  public get delivered_items(): ToolDeliveryItem[] {
    return [...this._delivered];
  }
}

class AsyncSemaphore {
  private _available: number;
  private readonly _waiters: Array<() => void> = [];

  public constructor(permits: number) {
    this._available = Math.max(1, permits);
  }

  public async acquire(): Promise<void> {
    if (this._available > 0) {
      this._available -= 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this._waiters.push(resolve);
    });
  }

  public release(): void {
    const next = this._waiters.shift();
    if (next) {
      next();
    } else {
      this._available += 1;
    }
  }
}

/**
 * Bounded concurrency tool pool with approval slot give-back and 1.2s filler trigger.
 */
export class ConcurrentToolSlotPool {
  public readonly max_concurrency: number;
  public readonly filler_delay_ms: number;
  private readonly _semaphore: AsyncSemaphore;
  private readonly _active_slots = new Set<string>();
  private readonly _suspended_for_approval = new Set<string>();
  public readonly floor = new DeliveryFloor();
  public readonly emitted_fillers: string[] = [];
  private readonly _max_emitted_fillers = 2_000;
  private readonly _max_cache_entries: number;
  private readonly _revision_cache = new Map<string, Record<string, unknown>>();
  private _cache_hits = 0;

  public constructor(
    options: { max_concurrency?: number; filler_delay_ms?: number; max_cache_entries?: number } = {},
  ) {
    this.max_concurrency = Math.max(1, options.max_concurrency ?? 4);
    this.filler_delay_ms = options.filler_delay_ms ?? 1200;
    this._max_cache_entries = Math.max(16, options.max_cache_entries ?? 256);
    this._semaphore = new AsyncSemaphore(this.max_concurrency);
  }

  public async acquire(toolCallId: string): Promise<void> {
    if (this._active_slots.has(toolCallId)) {
      return;
    }
    await this._semaphore.acquire();
    if (this._active_slots.has(toolCallId)) {
      this._semaphore.release();
      return;
    }
    this._active_slots.add(toolCallId);
  }

  public release(toolCallId: string): void {
    if (this._active_slots.delete(toolCallId)) {
      this._semaphore.release();
    }
  }

  /** Release concurrency slot while awaiting human HITL approval (Pydantic AI pattern). */
  public giveBackForApproval(toolCallId: string): boolean {
    if (!this._active_slots.delete(toolCallId)) {
      return false;
    }
    this._suspended_for_approval.add(toolCallId);
    this._semaphore.release();
    return true;
  }

  /** Re-acquire concurrency slot if approved, or clean up if rejected. */
  public async takeBackIfApproved(toolCallId: string, approved: boolean): Promise<boolean> {
    if (!this._suspended_for_approval.delete(toolCallId)) {
      return false;
    }
    if (!approved) {
      return false;
    }
    await this.acquire(toolCallId);
    return true;
  }

  /** Run tool asynchronously with optional per-revision cache & filler trigger. */
  public async runWithFiller(input: {
    tool_call_id: string;
    tool_name: string;
    priority: ToolPriority;
    taskFn: () => Promise<Record<string, unknown>>;
    filler_text?: string;
    on_filler?: ((text: string) => Promise<void>) | null;
    revision?: number | null;
    cache_key?: string | null;
  }): Promise<[boolean, ToolDeliveryItem]> {
    const fullCacheKey =
      input.revision != null && input.cache_key != null
        ? `${input.tool_name}::${input.revision}::${input.cache_key}`
        : null;
    if (fullCacheKey && this._revision_cache.has(fullCacheKey)) {
      this._cache_hits += 1;
      const cached: Record<string, unknown> = {
        ...this._revision_cache.get(fullCacheKey)!,
        _cache_hit: true,
      };
      const summary = String(
        cached["summary"] || cached["answer"] || `工具 ${input.tool_name} 已命中缓存`,
      );
      return this.floor.submitResult({
        tool_call_id: input.tool_call_id,
        tool_name: input.tool_name,
        priority: input.priority,
        spoken_summary: summary,
        raw_result: cached,
      });
    }

    const fillerText = input.filler_text ?? "正在为您后台核对系统数据，请稍候两秒。";
    await this.acquire(input.tool_call_id);

    const taskPromise = Promise.resolve().then(() => input.taskFn());
    // Attach no-op catch handler so a rejection while `on_filler` awaits never triggers UnhandledPromiseRejection
    void taskPromise.catch(() => undefined);
    let timer: NodeJS.Timeout | undefined;
    let timedOut = false;

    try {
      const timeoutPromise = new Promise<"__TIMEOUT__">((resolve) => {
        timer = setTimeout(() => {
          timedOut = true;
          resolve("__TIMEOUT__");
        }, this.filler_delay_ms);
      });

      const first = await Promise.race([
        taskPromise.then((res) => ({ kind: "done" as const, res })),
        timeoutPromise.then(() => ({ kind: "timeout" as const })),
      ]);

      let result: Record<string, unknown>;
      if (first.kind === "timeout") {
        this.emitted_fillers.push(fillerText);
        if (this.emitted_fillers.length > this._max_emitted_fillers) {
          this.emitted_fillers.splice(0, this.emitted_fillers.length - this._max_emitted_fillers);
        }
        if (input.on_filler) {
          await input.on_filler(fillerText);
        }
        result = await taskPromise;
      } else {
        if (!timedOut && timer !== undefined) {
          clearTimeout(timer);
        }
        result = first.res;
      }

      if (fullCacheKey && !result["stale_discarded"]) {
        if (this._revision_cache.size >= this._max_cache_entries) {
          const oldest = this._revision_cache.keys().next().value;
          if (oldest !== undefined) this._revision_cache.delete(oldest);
        }
        this._revision_cache.set(fullCacheKey, { ...result });
      }

      const summary = String(
        result["summary"] || result["answer"] || `工具 ${input.tool_name} 已完成`,
      );
      return this.floor.submitResult({
        tool_call_id: input.tool_call_id,
        tool_name: input.tool_name,
        priority: input.priority,
        spoken_summary: summary,
        raw_result: result,
      });
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      this.release(input.tool_call_id);
    }
  }

  public get cache_hits(): number {
    return this._cache_hits;
  }

  public get active_count(): number {
    return this._active_slots.size;
  }

  public get suspended_approval_count(): number {
    return this._suspended_for_approval.size;
  }
}
