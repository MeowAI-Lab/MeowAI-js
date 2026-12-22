/**
 * Temporal Durable Execution Adapter (Activity heartbeats, 3-level timeouts, Signals & patched()).
 */

import { WorkflowBlockedError } from "../../domain/errors.js";
import { type ClockPort, SystemClock } from "../../domain/ports.js";
import {
  type CheckpointRecord,
  type DurableExecutionBackend,
  type PendingWriteRecord,
  createCheckpointRecord,
  createPendingWriteRecord,
} from "./base.js";

export interface TemporalActivityPolicy {
  readonly start_to_close_seconds: number;
  readonly schedule_to_close_seconds: number;
  readonly heartbeat_timeout_seconds: number;
  readonly max_attempts: number;
}

export function createTemporalActivityPolicy(
  input: {
    start_to_close_seconds?: number;
    schedule_to_close_seconds?: number;
    heartbeat_timeout_seconds?: number;
    max_attempts?: number;
  } = {},
): TemporalActivityPolicy {
  const s2c = input.start_to_close_seconds ?? 60.0;
  const sch2c = input.schedule_to_close_seconds ?? 300.0;
  const hb = input.heartbeat_timeout_seconds ?? 15.0;
  const maxAtt = input.max_attempts ?? 3;
  if (s2c <= 0 || sch2c <= 0 || hb <= 0 || maxAtt < 1) {
    throw new Error("Invalid TemporalActivityPolicy thresholds");
  }
  return Object.freeze({
    start_to_close_seconds: s2c,
    schedule_to_close_seconds: sch2c,
    heartbeat_timeout_seconds: hb,
    max_attempts: maxAtt,
  });
}

export interface HeartbeatEntry {
  readonly activity_id: string;
  readonly cursor: string;
  readonly recorded_at_utc: Date;
}

export class ActivityHeartbeatTracker {
  private readonly clock: ClockPort;
  public readonly heartbeats: HeartbeatEntry[] = [];

  public constructor(options: { clock?: ClockPort | null } = {}) {
    this.clock = options.clock ?? new SystemClock();
  }

  public heartbeat(activityId: string, cursor: string): HeartbeatEntry {
    const entry: HeartbeatEntry = Object.freeze({
      activity_id: activityId,
      cursor,
      recorded_at_utc: this.clock.nowUtc(),
    });
    if (this.heartbeats.length >= 10_000) {
      this.heartbeats.shift();
    }
    this.heartbeats.push(entry);
    return entry;
  }

  public latestCursor(activityId: string): string | null {
    for (let i = this.heartbeats.length - 1; i >= 0; i -= 1) {
      if (this.heartbeats[i]!.activity_id === activityId) {
        return this.heartbeats[i]!.cursor;
      }
    }
    return null;
  }
}

export class TemporalDurableRuntime implements DurableExecutionBackend {
  public readonly backend_name = "temporal";
  public readonly namespace: string;
  public readonly task_queue: string;
  public readonly activity_policy: TemporalActivityPolicy;
  private readonly clock: ClockPort;
  public readonly heartbeat_tracker: ActivityHeartbeatTracker;
  private readonly checkpoints = new Map<string, CheckpointRecord[]>();
  private readonly writes = new Map<string, Map<string, PendingWriteRecord>>();
  private readonly deltas = new Map<string, Array<[number, unknown[]]>>();
  private readonly blocked = new Map<string, string>();
  private readonly patches = new Map<string, Set<string>>();
  private readonly signals = new Map<string, Array<Record<string, unknown>>>();

  public constructor(
    options: {
      namespace?: string;
      taskQueue?: string;
      activityPolicy?: TemporalActivityPolicy | null;
      clock?: ClockPort | null;
    } = {},
  ) {
    this.namespace = options.namespace ?? "meowflow";
    this.task_queue = options.taskQueue ?? "meowflow-workflows";
    this.activity_policy = options.activityPolicy ?? createTemporalActivityPolicy();
    this.clock = options.clock ?? new SystemClock();
    this.heartbeat_tracker = new ActivityHeartbeatTracker({ clock: this.clock });
  }

  public async deliverSignal(options: {
    threadId: string;
    signalName: string;
    payload: Record<string, unknown>;
  }): Promise<void> {
    const list = this.signals.get(options.threadId) ?? [];
    list.push({
      signal_name: options.signalName,
      payload: structuredClone(options.payload),
      delivered_at_utc: this.clock.nowUtc().toISOString(),
    });
    this.signals.set(options.threadId, list);
  }

  public async drainSignals(options: { threadId: string }): Promise<Array<Record<string, unknown>>> {
    const list = this.signals.get(options.threadId) ?? [];
    this.signals.delete(options.threadId);
    return structuredClone(list);
  }

  public async saveCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    step: number;
    state: Record<string, unknown>;
    parentCheckpointId?: string | null;
  }): Promise<void> {
    await this.saveCheckpointRecord(
      createCheckpointRecord({
        thread_id: options.threadId,
        checkpoint_id: options.checkpointId,
        parent_checkpoint_id: options.parentCheckpointId ?? null,
        step: options.step,
        state: options.state,
        created_at_utc: this.clock.nowUtc(),
      }),
    );
  }

  public async loadLatestCheckpoint(options: {
    threadId: string;
  }): Promise<Record<string, unknown> | null> {
    const rec = await this.loadLatestRecord(options);
    return rec ? structuredClone(rec.state) : null;
  }

  public async saveCheckpointRecord(record: CheckpointRecord): Promise<void> {
    const existing = this.checkpoints.get(record.thread_id) ?? [];
    const filtered = existing.filter((c) => c.checkpoint_id !== record.checkpoint_id);
    filtered.push(createCheckpointRecord(record));
    this.checkpoints.set(record.thread_id, filtered);
  }

  public async loadLatestRecord(options: { threadId: string }): Promise<CheckpointRecord | null> {
    const bucket = this.checkpoints.get(options.threadId);
    if (!bucket || bucket.length === 0) return null;
    return createCheckpointRecord(bucket[bucket.length - 1]!);
  }

  public async loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<CheckpointRecord | null> {
    for (const rec of this.checkpoints.get(options.threadId) ?? []) {
      if (rec.checkpoint_id === options.checkpointId) {
        return createCheckpointRecord(rec);
      }
    }
    return null;
  }

  public async listHistory(options: { threadId: string }): Promise<CheckpointRecord[]> {
    return (this.checkpoints.get(options.threadId) ?? []).map((r) => createCheckpointRecord(r));
  }

  public async putWrites(record: PendingWriteRecord): Promise<void> {
    const k = `${record.thread_id}\0${record.checkpoint_id}`;
    let bucket = this.writes.get(k);
    if (!bucket) {
      bucket = new Map();
      this.writes.set(k, bucket);
    }
    bucket.set(record.task_id, createPendingWriteRecord(record));
  }

  public async loadWrites(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<PendingWriteRecord[]> {
    const bucket = this.writes.get(`${options.threadId}\0${options.checkpointId}`);
    if (!bucket) return [];
    return [...bucket.keys()]
      .sort()
      .map((k) => createPendingWriteRecord(bucket.get(k)!));
  }

  public async appendDelta(options: {
    threadId: string;
    channelName: string;
    step: number;
    deltaItems: readonly unknown[];
  }): Promise<void> {
    const k = `${options.threadId}\0${options.channelName}`;
    const list = this.deltas.get(k) ?? [];
    list.push([options.step, structuredClone([...options.deltaItems])]);
    this.deltas.set(k, list);
  }

  public async loadDeltas(options: {
    threadId: string;
    channelName: string;
    afterStep?: number;
  }): Promise<Array<[number, unknown[]]>> {
    const after = options.afterStep ?? -1;
    const rows = this.deltas.get(`${options.threadId}\0${options.channelName}`) ?? [];
    return rows
      .filter(([step]) => step > after)
      .map(([step, items]) => [step, structuredClone(items)]);
  }

  public async copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string> {
    const blockedReason = this.blocked.get(options.sourceThreadId);
    if (blockedReason !== undefined) {
      throw new WorkflowBlockedError(
        `Cannot fork blocked thread '${options.sourceThreadId}': ${blockedReason}`,
      );
    }
    const source = this.checkpoints.get(options.sourceThreadId);
    if (!source || source.length === 0) {
      throw new Error(`Source thread '${options.sourceThreadId}' has no checkpoints`);
    }

    const selected: CheckpointRecord[] = [];
    let found = options.upToCheckpointId == null;
    for (const rec of source) {
      selected.push(rec);
      if (options.upToCheckpointId != null && rec.checkpoint_id === options.upToCheckpointId) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw new Error(
        `Checkpoint '${options.upToCheckpointId}' not found in thread '${options.sourceThreadId}'`,
      );
    }

    const idMap = new Map<string, string>();
    const copied: CheckpointRecord[] = [];
    for (let idx = 0; idx < selected.length; idx += 1) {
      const rec = selected[idx]!;
      const newCp = `${options.targetThreadId}_cp_${String(idx + 1).padStart(4, "0")}`;
      idMap.set(rec.checkpoint_id, newCp);
      const newParent =
        rec.parent_checkpoint_id !== null ? (idMap.get(rec.parent_checkpoint_id) ?? null) : null;
      copied.push(
        createCheckpointRecord({
          ...rec,
          thread_id: options.targetThreadId,
          checkpoint_id: newCp,
          parent_checkpoint_id: newParent,
          generation: 1,
        }),
      );
    }
    this.checkpoints.set(options.targetThreadId, copied);

    const maxStep = selected[selected.length - 1]!.step;
    for (const [key, items] of [...this.deltas.entries()]) {
      const sep = key.indexOf("\0");
      const tid = key.slice(0, sep);
      const chName = key.slice(sep + 1);
      if (tid === options.sourceThreadId) {
        this.deltas.set(
          `${options.targetThreadId}\0${chName}`,
          items
            .filter(([step]) => step <= maxStep)
            .map(([step, delta]) => [step, structuredClone(delta)]),
        );
      }
    }
    const srcMarkers = this.patches.get(options.sourceThreadId);
    if (srcMarkers && srcMarkers.size > 0) {
      this.patches.set(options.targetThreadId, new Set(srcMarkers));
    }
    return copied[copied.length - 1]!.checkpoint_id;
  }

  public async markLineageBlocked(options: { threadId: string; reason: string }): Promise<void> {
    this.blocked.set(options.threadId, options.reason);
  }

  public async isLineageBlocked(options: { threadId: string }): Promise<[boolean, string]> {
    const reason = this.blocked.get(options.threadId);
    return reason !== undefined ? [true, reason] : [false, ""];
  }

  public async recordPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    let bucket = this.patches.get(options.threadId);
    if (!bucket) {
      bucket = new Set();
      this.patches.set(options.threadId, bucket);
    }
    if (bucket.has(options.changeId)) return false;
    bucket.add(options.changeId);
    return true;
  }

  public async hasPatch(options: { threadId: string; changeId: string }): Promise<boolean> {
    return this.patches.get(options.threadId)?.has(options.changeId) ?? false;
  }
}

export interface TemporalWorkerConfig {
  readonly target_host: string;
  readonly namespace: string;
  readonly task_queue: string;
  readonly activity_policy: TemporalActivityPolicy;
}

export function createTemporalWorkerConfig(
  input: {
    target_host?: string;
    namespace?: string;
    task_queue?: string;
    activity_policy?: TemporalActivityPolicy;
  } = {},
): TemporalWorkerConfig {
  return Object.freeze({
    target_host: input.target_host ?? "127.0.0.1:7233",
    namespace: input.namespace ?? "meowflow",
    task_queue: input.task_queue ?? "meowflow-workflows",
    activity_policy: input.activity_policy ?? createTemporalActivityPolicy(),
  });
}

export interface TemporalConnectionLike {
  close(): Promise<void>;
}

export interface TemporalClientLike {
  workflow: {
    start(workflowType: unknown, options: Record<string, unknown>): Promise<unknown>;
    getHandle(workflowId: string): { signal(signalName: string, payload: unknown): Promise<void> };
  };
}

export interface TemporalActivityOptions {
  readonly startToCloseTimeout: number;
  readonly scheduleToCloseTimeout: number;
  readonly heartbeatTimeout: number;
  readonly retry: {
    readonly maximumAttempts: number;
  };
}

export class TemporalLiveRuntimeBridge {
  /**
   * Lazy-imported `@temporalio/client` & `@temporalio/worker` TypeScript SDK bridge.
   */
  public readonly config: TemporalWorkerConfig;
  private client: TemporalClientLike | null = null;
  private clientConnection: TemporalConnectionLike | null = null;
  private nativeConnection: TemporalConnectionLike | null = null;
  private readonly loadClientMod: () => Promise<Record<string, unknown>>;
  private readonly loadWorkerMod: () => Promise<Record<string, unknown>>;

  public constructor(
    config?: TemporalWorkerConfig | null,
    options: {
      clientLoader?: () => Promise<Record<string, unknown>>;
      workerLoader?: () => Promise<Record<string, unknown>>;
    } = {},
  ) {
    this.config = config ?? createTemporalWorkerConfig();
    this.loadClientMod = options.clientLoader ?? TemporalLiveRuntimeBridge.importTemporalClient;
    this.loadWorkerMod = options.workerLoader ?? TemporalLiveRuntimeBridge.importTemporalWorker;
  }

  public static async importTemporalClient(): Promise<Record<string, unknown>> {
    try {
      const clientPkg = "@temporalio/client";
      return (await import(clientPkg)) as Record<string, unknown>;
    } catch {
      throw new Error(
        "@temporalio/client is required for TemporalLiveRuntimeBridge client operations. Install `@temporalio/client` in MeowFlow.",
      );
    }
  }

  public static async importTemporalWorker(): Promise<Record<string, unknown>> {
    try {
      const workerPkg = "@temporalio/worker";
      return (await import(workerPkg)) as Record<string, unknown>;
    } catch {
      throw new Error(
        "@temporalio/worker is required for TemporalLiveRuntimeBridge worker operations. Install `@temporalio/worker` in MeowFlow.",
      );
    }
  }

  public buildActivityOptions(): TemporalActivityOptions {
    const p = this.config.activity_policy;
    return Object.freeze({
      startToCloseTimeout: Math.round(p.start_to_close_seconds * 1000),
      scheduleToCloseTimeout: Math.round(p.schedule_to_close_seconds * 1000),
      heartbeatTimeout: Math.round(p.heartbeat_timeout_seconds * 1000),
      retry: Object.freeze({
        maximumAttempts: p.max_attempts,
      }),
    });
  }

  public async connect(): Promise<TemporalClientLike> {
    if (this.client !== null) {
      return this.client;
    }
    const clientMod = await this.loadClientMod();
    const Connection = clientMod["Connection"] as {
      connect(opts: Record<string, unknown>): Promise<TemporalConnectionLike>;
    };
    const Client = clientMod["Client"] as new (opts: Record<string, unknown>) => TemporalClientLike;
    const connection = await Connection.connect({ address: this.config.target_host });
    try {
      const client = new Client({ connection, namespace: this.config.namespace });
      this.clientConnection = connection;
      this.client = client;
      return client;
    } catch (err) {
      await connection.close().catch(() => {});
      throw err;
    }
  }

  public async buildWorker(options: {
    workflowsPath: string;
    activities?: Record<string, unknown>;
    nativeConnection?: TemporalConnectionLike | null;
  }): Promise<unknown> {
    if (!options.workflowsPath || !options.workflowsPath.trim()) {
      throw new Error("Temporal worker requires a non-empty workflowsPath string.");
    }
    const workerMod = await this.loadWorkerMod();
    const NativeConnection = workerMod["NativeConnection"] as {
      connect(opts: Record<string, unknown>): Promise<TemporalConnectionLike>;
    };
    const Worker = workerMod["Worker"] as {
      create(opts: Record<string, unknown>): Promise<unknown>;
    };
    let conn = options.nativeConnection ?? this.nativeConnection;
    let openedFreshConnection = false;
    if (conn === null) {
      conn = await NativeConnection.connect({ address: this.config.target_host });
      openedFreshConnection = true;
    }
    try {
      const worker = await Worker.create({
        connection: conn,
        namespace: this.config.namespace,
        taskQueue: this.config.task_queue,
        workflowsPath: options.workflowsPath,
        activities: options.activities ?? {},
      });
      if (openedFreshConnection) {
        this.nativeConnection = conn;
      }
      return worker;
    } catch (err) {
      if (openedFreshConnection) {
        await conn.close().catch(() => {});
      }
      throw err;
    }
  }

  public async startWorkflow(
    workflow: unknown,
    arg: unknown,
    options: { workflowId: string; client?: TemporalClientLike | null },
  ): Promise<unknown> {
    const active = options.client ?? this.client ?? (await this.connect());
    return active.workflow.start(workflow, {
      args: [arg],
      workflowId: options.workflowId,
      taskQueue: this.config.task_queue,
    });
  }

  public async signalWorkflow(options: {
    workflowId: string;
    signalName: string;
    payload: Record<string, unknown>;
    client?: TemporalClientLike | null;
  }): Promise<void> {
    const active = options.client ?? this.client ?? (await this.connect());
    const handle = active.workflow.getHandle(options.workflowId);
    await handle.signal(options.signalName, options.payload);
  }

  public async close(): Promise<void> {
    const nativeConn = this.nativeConnection;
    const clientConn = this.clientConnection;
    this.nativeConnection = null;
    this.clientConnection = null;
    this.client = null;
    if (nativeConn !== null) {
      await nativeConn.close();
    }
    if (clientConn !== null) {
      await clientConn.close();
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
