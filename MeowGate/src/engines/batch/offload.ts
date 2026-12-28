/**
 * Stage-5 Sync/Async Split Router: keeps online hot-path low-latency while durably spooling side tasks.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { resolveContainedPath } from "@meowai/core";

import { PolicyDeniedError, TerminalBusinessError } from "../../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchJobRecord,
  type ProviderName,
  createBatchItemRequest,
} from "../../domain/models.js";
import type { DualTrackBatchEngine, OnlineBatchReport } from "./batch-engine.js";

const SAFE_LANE_RE = /^[A-Za-z0-9._-]{1,64}$/;

function validateLane(lane: string): string {
  if (!SAFE_LANE_RE.test(lane) || lane.includes("..")) {
    throw new TerminalBusinessError(
      `Invalid offload lane '${lane}': must match ^[A-Za-z0-9._-]{1,64}$ without '..'.`,
      { errorCode: "INVALID_OFFLOAD_LANE" },
    );
  }
  return lane;
}

export interface OffloadTaskSpec {
  readonly lane: string;
  readonly item_id: string;
  readonly payload: Record<string, unknown>;
  readonly priority?: number;
  readonly metadata?: Record<string, unknown>;
}

export interface OffloadEnqueueReceipt {
  readonly lane: string;
  readonly item_id: string;
  readonly spool_path: string;
  readonly queued: boolean;
  readonly error: string | null;
}

export interface SyncAsyncOffloadResult<TPrimary = unknown> {
  readonly primary_result: TPrimary;
  readonly offloaded: readonly OffloadEnqueueReceipt[];
}

export class SyncAsyncOffloadRouter {
  public readonly spool_root: string;
  private readonly laneLocks = new Map<string, Promise<void>>();

  public constructor(spoolRoot: string) {
    this.spool_root = path.resolve(spoolRoot);
    fs.mkdirSync(this.spool_root, { recursive: true });
  }

  public [Symbol.dispose](): void {
    this.laneLocks.clear();
  }

  private async withLaneLock<T>(lane: string, fn: () => Promise<T>): Promise<T> {
    const safeLane = validateLane(lane);
    const prev = this.laneLocks.get(safeLane) ?? Promise.resolve();
    let release!: () => void;
    const current = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => current);
    this.laneLocks.set(safeLane, tail);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.laneLocks.get(safeLane) === tail) {
        this.laneLocks.delete(safeLane);
      }
    }
  }

  private lanePaths(lane: string): readonly [string, string] {
    const safeLane = validateLane(lane);
    try {
      const spool = resolveContainedPath(this.spool_root, `${safeLane}.spool.jsonl`);
      const cursor = resolveContainedPath(this.spool_root, `${safeLane}.cursor.json`);
      return [spool, cursor] as const;
    } catch {
      throw new PolicyDeniedError(`Offload lane path escapes spool_root: '${lane}'.`, {
        ruleId: "OFFLOAD_PATH_TRAVERSAL",
      });
    }
  }

  private readCursor(cursorPath: string): number {
    if (!fs.existsSync(cursorPath)) return 0;
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(fs.readFileSync(cursorPath, "utf8")) as Record<string, unknown>;
    } catch (err) {
      throw new TerminalBusinessError(
        `Corrupted offload cursor JSON at '${cursorPath}': ${err instanceof Error ? err.message : String(err)}`,
        { errorCode: "INVALID_OFFLOAD_CURSOR" },
      );
    }
    const rawVal = obj["committed_lines"] ?? 0;
    const numVal = typeof rawVal === "number" ? rawVal : Number(rawVal);
    if (!Number.isFinite(numVal) || numVal < 0 || !Number.isSafeInteger(numVal)) {
      throw new TerminalBusinessError(
        `Invalid offload cursor committed_lines='${String(rawVal)}' at '${cursorPath}'.`,
        { errorCode: "INVALID_OFFLOAD_CURSOR" },
      );
    }
    return numVal;
  }

  private writeCursorAtomic(cursorPath: string, committedLines: number): void {
    if (!Number.isFinite(committedLines) || committedLines < 0 || !Number.isSafeInteger(committedLines)) {
      throw new TerminalBusinessError(
        `Refusing to write non-finite offload cursor '${String(committedLines)}'.`,
        { errorCode: "INVALID_OFFLOAD_CURSOR" },
      );
    }
    const tmp = `${cursorPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const payload = JSON.stringify({
      committed_lines: committedLines,
      updated_at_utc: new Date().toISOString(),
    });
    const flags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(tmp, flags, 0o600);
    try {
      fs.writeFileSync(fd, payload, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, cursorPath);
  }

  public enqueueSync(task: OffloadTaskSpec): OffloadEnqueueReceipt {
    const [spoolPath] = this.lanePaths(task.lane);
    const row = {
      lane: task.lane,
      item_id: task.item_id,
      priority: task.priority ?? 1,
      payload: task.payload,
      metadata: task.metadata ?? {},
      enqueued_at_utc: new Date().toISOString(),
    };
    const fd = fs.openSync(spoolPath, "a", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(row)}\n`, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return Object.freeze({
      lane: task.lane,
      item_id: task.item_id,
      spool_path: spoolPath,
      queued: true,
      error: null,
    });
  }

  public async executeWithOffload<TPrimary>(options: {
    primaryFn: () => Promise<TPrimary>;
    sideTasks?: readonly OffloadTaskSpec[];
    sideTasksFromResult?: ((result: TPrimary) => readonly OffloadTaskSpec[]) | null;
  }): Promise<SyncAsyncOffloadResult<TPrimary>> {
    const primaryResult = await options.primaryFn();
    const allTasks: OffloadTaskSpec[] = [...(options.sideTasks ?? [])];
    if (options.sideTasksFromResult) {
      allTasks.push(...options.sideTasksFromResult(primaryResult));
    }
    const receipts: OffloadEnqueueReceipt[] = [];
    for (const task of allTasks) {
      try {
        receipts.push(this.enqueueSync(task));
      } catch (err) {
        receipts.push(
          Object.freeze({
            lane: task.lane,
            item_id: task.item_id,
            spool_path: "",
            queued: false,
            error: err instanceof Error ? err.message : String(err),
          }),
        );
      }
    }
    return Object.freeze({
      primary_result: primaryResult,
      offloaded: Object.freeze(receipts),
    });
  }

  private readPendingRows(lane: string): readonly [BatchItemRequest[], number] {
    const [spoolPath, cursorPath] = this.lanePaths(lane);
    const committed = this.readCursor(cursorPath);
    if (!fs.existsSync(spoolPath)) {
      return [[], committed] as const;
    }
    const lines = fs.readFileSync(spoolPath, "utf8").split(/\r?\n/);
    // Remove trailing empty element produced by final newline
    if (lines.length > 0 && lines[lines.length - 1] === "") {
      lines.pop();
    }
    const pending: BatchItemRequest[] = [];
    let validEnd = committed;
    for (let idx = committed; idx < lines.length; idx += 1) {
      const raw = lines[idx]!.trim();
      if (!raw) {
        validEnd = idx + 1;
        continue;
      }
      try {
        const obj = JSON.parse(raw) as Record<string, unknown>;
        pending.push(
          createBatchItemRequest({
            item_id: String(obj["item_id"]),
            payload: (obj["payload"] as Record<string, unknown> | undefined) ?? {},
            priority: Number(obj["priority"] ?? 1),
          }),
        );
        validEnd = idx + 1;
      } catch {
        if (idx === lines.length - 1) {
          break; // tolerate torn trailing line
        }
        validEnd = idx + 1;
      }
    }
    return [pending, validEnd] as const;
  }

  public pendingItems(lane: string): BatchItemRequest[] {
    const [items] = this.readPendingRows(lane);
    return items;
  }

  public async flushLaneToOfflineBatch(options: {
    lane: string;
    batchEngine: DualTrackBatchEngine;
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    batchId?: string | null;
    jsonSchema?: Record<string, unknown> | null;
    tenantId?: string;
    minItems?: number;
  }): Promise<BatchJobRecord | null> {
    return this.withLaneLock(options.lane, async () => {
      const [items, newCursor] = this.readPendingRows(options.lane);
      if (items.length < Math.max(1, options.minItems ?? 1)) {
        return null;
      }
      const effBatchId = options.batchId ?? `offload_${options.lane}_${newCursor}`;
      const rec = await options.batchEngine.submitOfflineBatch({
        provider: options.provider,
        batchId: effBatchId,
        model: options.model,
        items,
        systemPrompt: options.systemPrompt,
        jsonSchema: options.jsonSchema ?? null,
        tenantId: options.tenantId ?? "tenant_default",
      });
      const [, cursorPath] = this.lanePaths(options.lane);
      this.writeCursorAtomic(cursorPath, newCursor);
      return rec;
    });
  }

  public async flushLaneOnline(options: {
    lane: string;
    batchEngine: DualTrackBatchEngine;
    workerFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
    runId?: string | null;
    minItems?: number;
  }): Promise<OnlineBatchReport | null> {
    return this.withLaneLock(options.lane, async () => {
      const [items, newCursor] = this.readPendingRows(options.lane);
      if (items.length < Math.max(1, options.minItems ?? 1)) {
        return null;
      }
      const safeRunLane = options.lane.replace(/[^A-Za-z0-9_-]/g, "_");
      const effRunId = options.runId ?? `offload_${safeRunLane}_${newCursor}`;
      const report = await options.batchEngine.runOnlineBatch({
        runId: effRunId,
        items,
        workerFn: options.workerFn,
      });
      if (!report.paused_budget_exhausted && (report.remaining_unprocessed ?? 0) === 0) {
        const [, cursorPath] = this.lanePaths(options.lane);
        this.writeCursorAtomic(cursorPath, newCursor);
      }
      return report;
    });
  }
}
