/**
 * Unified DurableExecutionBackend protocol shared across SQLite, DBOS-PG, and Temporal,
 * plus field-level AEAD AES-256-GCM CheckpointFieldCipher.
 */

import { Aes256GcmVaultCipher } from "@meowai/core";

import { canonicalJsonBytes } from "../../domain/ports.js";

const ENC_MARKER_KEY = "__meow_enc__";
const ENC_MARKER_VER = "aes256gcm_v1";

export class CheckpointFieldCipher {
  private readonly cipher: Aes256GcmVaultCipher;
  public readonly encrypted_fields: ReadonlySet<string>;

  public constructor(options: {
    key32Bytes: Buffer | Uint8Array;
    encryptedFields: Iterable<string>;
  }) {
    this.cipher = new Aes256GcmVaultCipher(options.key32Bytes);
    const cleaned: string[] = [];
    for (const f of options.encryptedFields) {
      const trimmed = f.trim();
      if (trimmed) cleaned.push(trimmed);
    }
    this.encrypted_fields = new Set(cleaned);
  }

  private isStrictEncryptedEnvelope(val: unknown): val is { [ENC_MARKER_KEY]: string; ct: string } {
    if (val === null || typeof val !== "object" || Array.isArray(val)) return false;
    const keys = Object.keys(val);
    if (keys.length !== 2) return false;
    const rec = val as Record<string, unknown>;
    return (
      Object.hasOwn(rec, ENC_MARKER_KEY) &&
      Object.hasOwn(rec, "ct") &&
      rec[ENC_MARKER_KEY] === ENC_MARKER_VER &&
      typeof rec["ct"] === "string" &&
      rec["ct"].startsWith("v1.")
    );
  }

  private encryptMapping(
    data: Record<string, unknown>,
    aadPrefix: string,
  ): Record<string, unknown> {
    if (this.encrypted_fields.size === 0) return { ...data };
    const out: Record<string, unknown> = { ...data };
    for (const fieldName of this.encrypted_fields) {
      if (!Object.hasOwn(out, fieldName)) continue;
      const val = out[fieldName];
      const aad = `${aadPrefix}:${fieldName}`;
      if (this.isStrictEncryptedEnvelope(val)) {
        // Verify authenticity before skipping so untrusted payloads cannot forge the marker.
        try {
          this.cipher.decrypt(val.ct, { aad });
          continue;
        } catch {
          // Forged or foreign envelope: encrypt it as ordinary plaintext data.
        }
      }
      const plaintext = canonicalJsonBytes(val).toString("utf8");
      const ct = this.cipher.encrypt(plaintext, { aad });
      out[fieldName] = { [ENC_MARKER_KEY]: ENC_MARKER_VER, ct };
    }
    return out;
  }

  private decryptMapping(
    data: Record<string, unknown>,
    aadPrefix: string,
  ): Record<string, unknown> {
    if (this.encrypted_fields.size === 0) return { ...data };
    const out: Record<string, unknown> = { ...data };
    for (const fieldName of this.encrypted_fields) {
      if (!Object.hasOwn(out, fieldName)) continue;
      const val = out[fieldName];
      if (!this.isStrictEncryptedEnvelope(val)) {
        throw new Error(
          `CheckpointFieldCipher plaintext downgrade detected for encrypted field '${fieldName}'`,
        );
      }
      const pt = this.cipher.decrypt(val.ct, {
        aad: `${aadPrefix}:${fieldName}`,
      });
      out[fieldName] = JSON.parse(pt) as unknown;
    }
    return out;
  }

  private aadRoot(threadId: string, tenantId?: string | null): string {
    return tenantId && tenantId.trim().length > 0 ? `${tenantId.trim()}:${threadId}` : threadId;
  }

  public encryptRecord(record: CheckpointRecord, tenantId?: string | null): CheckpointRecord {
    const root = this.aadRoot(record.thread_id, tenantId);
    const encState = this.encryptMapping(record.state, root);
    let encInt = record.pending_interrupt;
    if (
      encInt !== null &&
      encInt["payload"] !== null &&
      typeof encInt["payload"] === "object" &&
      !Array.isArray(encInt["payload"])
    ) {
      encInt = {
        ...encInt,
        payload: this.encryptMapping(
          encInt["payload"] as Record<string, unknown>,
          `${root}:interrupt`,
        ),
      };
    }
    return createCheckpointRecord({
      ...record,
      state: encState,
      pending_interrupt: encInt,
    });
  }

  public decryptRecord(record: CheckpointRecord, tenantId?: string | null): CheckpointRecord {
    const root = this.aadRoot(record.thread_id, tenantId);
    const decState = this.decryptMapping(record.state, root);
    let decInt = record.pending_interrupt;
    if (
      decInt !== null &&
      decInt["payload"] !== null &&
      typeof decInt["payload"] === "object" &&
      !Array.isArray(decInt["payload"])
    ) {
      decInt = {
        ...decInt,
        payload: this.decryptMapping(
          decInt["payload"] as Record<string, unknown>,
          `${root}:interrupt`,
        ),
      };
    }
    return createCheckpointRecord({
      ...record,
      state: decState,
      pending_interrupt: decInt,
    });
  }

  public encryptWrites(record: PendingWriteRecord, tenantId?: string | null): PendingWriteRecord {
    const root = `${this.aadRoot(record.thread_id, tenantId)}:writes`;
    return createPendingWriteRecord({
      ...record,
      writes: this.encryptMapping(record.writes, root),
    });
  }

  public decryptWrites(record: PendingWriteRecord, tenantId?: string | null): PendingWriteRecord {
    const root = `${this.aadRoot(record.thread_id, tenantId)}:writes`;
    return createPendingWriteRecord({
      ...record,
      writes: this.decryptMapping(record.writes, root),
    });
  }

  public encryptDeltaItems(options: {
    threadId: string;
    channelName: string;
    items: readonly unknown[];
    tenantId?: string | null;
  }): unknown[] {
    if (!this.encrypted_fields.has(options.channelName)) {
      return [...options.items];
    }
    const aad = `${this.aadRoot(options.threadId, options.tenantId)}:delta:${options.channelName}`;
    return options.items.map((item) => {
      if (this.isStrictEncryptedEnvelope(item)) {
        try {
          this.cipher.decrypt(item.ct, { aad });
          return item;
        } catch {
          // Forged envelope; encrypt as plaintext
        }
      }
      const pt = canonicalJsonBytes(item).toString("utf8");
      return { [ENC_MARKER_KEY]: ENC_MARKER_VER, ct: this.cipher.encrypt(pt, { aad }) };
    });
  }

  public decryptDeltaItems(options: {
    threadId: string;
    channelName: string;
    items: readonly unknown[];
    tenantId?: string | null;
  }): unknown[] {
    if (!this.encrypted_fields.has(options.channelName)) {
      return [...options.items];
    }
    const aad = `${this.aadRoot(options.threadId, options.tenantId)}:delta:${options.channelName}`;
    return options.items.map((item) => {
      if (!this.isStrictEncryptedEnvelope(item)) {
        throw new Error(
          `CheckpointFieldCipher plaintext downgrade detected in delta channel '${options.channelName}'`,
        );
      }
      const pt = this.cipher.decrypt(item.ct, { aad });
      return JSON.parse(pt) as unknown;
    });
  }
}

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
