/**
 * Unified DurableExecutionBackend protocol shared across SQLite, DBOS-PG, and Temporal.
 */

export enum DurabilityMode {
  SYNC = "sync",
  ASYNC = "async",
  EXIT = "exit",
}

export interface CheckpointRecord {
  readonly thread_id: string;
  readonly checkpoint_id: string;
  readonly parent_checkpoint_id: string | null;
  readonly step: number;
  readonly state: Record<string, unknown>;
  readonly next_nodes: readonly string[];
  readonly topology_hash: string;
  readonly pending_interrupt: Record<string, unknown> | null;
  readonly generation: number;
  readonly created_at_utc: Date;
}

export function createCheckpointRecord(input: {
  thread_id: string;
  checkpoint_id: string;
  parent_checkpoint_id?: string | null;
  step: number;
  state: Record<string, unknown>;
  next_nodes?: readonly string[];
  topology_hash?: string;
  pending_interrupt?: Record<string, unknown> | null;
  generation?: number;
  created_at_utc: Date;
}): CheckpointRecord {
  return Object.freeze({
    thread_id: input.thread_id,
    checkpoint_id: input.checkpoint_id,
    parent_checkpoint_id: input.parent_checkpoint_id ?? null,
    step: input.step,
    state: structuredClone(input.state),
    next_nodes: Object.freeze([...(input.next_nodes ?? [])]),
    topology_hash: input.topology_hash ?? "",
    pending_interrupt: input.pending_interrupt ? structuredClone(input.pending_interrupt) : null,
    generation: input.generation ?? 1,
    created_at_utc: new Date(input.created_at_utc.getTime()),
  });
}

export interface PendingWriteRecord {
  readonly thread_id: string;
  readonly checkpoint_id: string;
  readonly task_id: string;
  readonly node_name: string;
  readonly writes: Record<string, unknown>;
  readonly created_at_utc: Date;
}

export function createPendingWriteRecord(input: {
  thread_id: string;
  checkpoint_id: string;
  task_id: string;
  node_name: string;
  writes: Record<string, unknown>;
  created_at_utc: Date;
}): PendingWriteRecord {
  return Object.freeze({
    thread_id: input.thread_id,
    checkpoint_id: input.checkpoint_id,
    task_id: input.task_id,
    node_name: input.node_name,
    writes: structuredClone(input.writes),
    created_at_utc: new Date(input.created_at_utc.getTime()),
  });
}

export interface DurableExecutionBackend {
  readonly backend_name: string;
  saveCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    step: number;
    state: Record<string, unknown>;
    parentCheckpointId?: string | null;
  }): Promise<void>;
  loadLatestCheckpoint(options: { threadId: string }): Promise<Record<string, unknown> | null>;
  saveCheckpointRecord(record: CheckpointRecord): Promise<void>;
  loadLatestRecord(options: { threadId: string }): Promise<CheckpointRecord | null>;
  loadCheckpointRecord(options: {
    threadId: string;
    checkpointId: string;
  }): Promise<CheckpointRecord | null>;
  listHistory(options: { threadId: string }): Promise<CheckpointRecord[]>;
  putWrites(record: PendingWriteRecord): Promise<void>;
  loadWrites(options: { threadId: string; checkpointId: string }): Promise<PendingWriteRecord[]>;
  appendDelta(options: {
    threadId: string;
    channelName: string;
    step: number;
    deltaItems: readonly unknown[];
  }): Promise<void>;
  loadDeltas(options: {
    threadId: string;
    channelName: string;
    afterStep?: number;
  }): Promise<Array<[number, unknown[]]>>;
  copyThread(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string>;
  markLineageBlocked(options: { threadId: string; reason: string }): Promise<void>;
  isLineageBlocked(options: { threadId: string }): Promise<[boolean, string]>;
  recordPatch(options: { threadId: string; changeId: string }): Promise<boolean>;
  hasPatch(options: { threadId: string; changeId: string }): Promise<boolean>;
}
