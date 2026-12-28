/**
 * Extension Slot 2: Dual-Timeline Cognitive Memory, Anti-Resurrection Tombstones & Dreaming.
 */

import {
  SqliteTombstoneRecordStore,
  type StoredRecordRow,
  containsPlaintextCredential,
  isEphemeralCompactionOrSpill,
} from "@meowai/core";

import { TerminalBusinessError } from "../../domain/errors.js";
import type { Principal } from "../../domain/models.js";
import { type ClockPort, SystemClock, sha256Hex } from "../../domain/ports.js";

const EPHEMERAL_PHRASES = [
  "本次会话",
  "这一次",
  "临时",
  "this session",
  "just for now",
  "temporarily",
] as const;

export class ErrPreviouslyForgotten extends TerminalBusinessError {
  public constructor(contentHash: string) {
    super(
      `Memory hash '${contentHash.slice(0, 12)}' was previously forgotten by user; resurrection blocked.`,
      {
        errorCode: "ERR_PREVIOUSLY_FORGOTTEN",
        hint: "Respect the user's deletion tombstone and skip re-storing this fact.",
      },
    );
  }
}

export type MemoryKind = "semantic" | "episodic" | "procedural";

export interface MemoryRecord {
  memory_id: string;
  tenant_id: string;
  user_id: string;
  kind: MemoryKind;
  content: string;
  content_hash: string;
  valid_at_utc: Date;
  invalid_at_utc: Date | null;
  observed_at_utc: Date;
  human_locked: boolean;
  confidence: number;
  epoch_id: number;
}

export interface ConsolidationConflict {
  readonly memory_id: string;
  readonly reason: string;
  readonly proposed_content: string;
}

export class DualTimelineMemoryStore {
  private readonly clock: ClockPort;
  private readonly ownsStore: boolean;
  private readonly store: SqliteTombstoneRecordStore;
  public readonly conflicts: ConsolidationConflict[] = [];
  public active_epoch = 1;

  public constructor(
    options: {
      clock?: ClockPort | null;
      sqlitePath?: string;
      backingStore?: SqliteTombstoneRecordStore | null;
    } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.ownsStore = options.backingStore == null;
    this.store =
      options.backingStore ?? new SqliteTombstoneRecordStore(options.sqlitePath ?? ":memory:");
  }

  public close(): void {
    if (this.ownsStore) {
      this.store.close();
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private static fromRow(row: StoredRecordRow): MemoryRecord {
    const kind: MemoryKind =
      row.kind === "semantic" || row.kind === "episodic" || row.kind === "procedural"
        ? row.kind
        : "semantic";
    return {
      memory_id: row.record_id,
      tenant_id: row.tenant_id,
      user_id: row.owner_id,
      kind,
      content: row.content,
      content_hash: row.content_hash,
      valid_at_utc: new Date(row.valid_at_iso),
      invalid_at_utc: row.invalid_at_iso ? new Date(row.invalid_at_iso) : null,
      observed_at_utc: new Date(row.observed_at_iso),
      human_locked: row.human_locked,
      confidence: row.confidence,
      epoch_id: row.epoch_id,
    };
  }

  public upsert(options: {
    principal: Principal;
    memoryId: string;
    content: string;
    kind?: MemoryKind;
    validAtUtc?: Date | null;
    humanLocked?: boolean;
    byHuman?: boolean;
    epochId?: number;
  }): MemoryRecord | null {
    const byHuman = options.byHuman ?? false;
    if (containsPlaintextCredential(options.content)) {
      throw new TerminalBusinessError(
        "Plaintext credentials/secrets are forbidden in persistent memory.",
        { errorCode: "MEMORY_SECRET_FORBIDDEN" },
      );
    }
    if (isEphemeralCompactionOrSpill(options.content)) {
      throw new TerminalBusinessError(
        "Single-session compaction summaries or spilled output pointers must not be stored in cross-session Memory.",
        { errorCode: "MEMORY_EPHEMERAL_ARTIFACT_FORBIDDEN" },
      );
    }
    const lowered = options.content.toLowerCase();
    if (!byHuman && EPHEMERAL_PHRASES.some((phrase) => lowered.includes(phrase))) {
      return null;
    }

    const cHash = sha256Hex(options.content.trim().toLowerCase());
    if (
      this.store.isTombstoned({
        tenantId: options.principal.tenant_id,
        ownerId: options.principal.user_id,
        contentHash: cHash,
      })
    ) {
      throw new ErrPreviouslyForgotten(cHash);
    }

    const existingRow = this.store.getRecord(options.memoryId);
    const existing = existingRow ? DualTimelineMemoryStore.fromRow(existingRow) : null;
    if (existing !== null) {
      if (
        existing.tenant_id !== options.principal.tenant_id ||
        existing.user_id !== options.principal.user_id
      ) {
        throw new TerminalBusinessError(
          "Cross-tenant/cross-user memory modification denied.",
          { errorCode: "MEMORY_IDOR_DENY" },
        );
      }
      if (existing.human_locked && !byHuman) {
        this.conflicts.push(
          Object.freeze({
            memory_id: options.memoryId,
            reason: "HUMAN_LOCKED_PROTECTED",
            proposed_content: options.content,
          }),
        );
        return existing;
      }
      if (
        !byHuman &&
        existing.content.length > 20 &&
        options.content.length < Math.trunc(existing.content.length * 0.7)
      ) {
        this.conflicts.push(
          Object.freeze({
            memory_id: options.memoryId,
            reason: "ANTI_SHRINKAGE_70PCT_GUARD",
            proposed_content: options.content,
          }),
        );
        return existing;
      }
    }

    const now = this.clock.nowUtc();
    const rec: MemoryRecord = {
      memory_id: options.memoryId,
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      kind: options.kind ?? "semantic",
      content: options.content,
      content_hash: cHash,
      valid_at_utc: options.validAtUtc ?? now,
      invalid_at_utc: null,
      observed_at_utc: now,
      human_locked: (options.humanLocked ?? false) || (existing ? existing.human_locked : false),
      confidence: 0.9,
      epoch_id: options.epochId ?? this.active_epoch,
    };
    this.store.putRecord({
      record_id: rec.memory_id,
      tenant_id: rec.tenant_id,
      owner_id: rec.user_id,
      kind: rec.kind,
      content: rec.content,
      content_hash: rec.content_hash,
      valid_at_iso: rec.valid_at_utc.toISOString(),
      invalid_at_iso: rec.invalid_at_utc ? rec.invalid_at_utc.toISOString() : null,
      observed_at_iso: rec.observed_at_utc.toISOString(),
      human_locked: rec.human_locked,
      confidence: rec.confidence,
      epoch_id: rec.epoch_id,
      metadata: {},
    });
    return rec;
  }

  public forget(options: { principal: Principal; memoryId: string }): boolean {
    return this.store.deleteAndTombstone({
      tenantId: options.principal.tenant_id,
      ownerId: options.principal.user_id,
      recordId: options.memoryId,
    });
  }

  public recall(options: { principal: Principal; asOfUtc?: Date | null }): MemoryRecord[] {
    const now = options.asOfUtc ?? this.clock.nowUtc();
    const rows = this.store.listRecords({
      tenantId: options.principal.tenant_id,
      ownerId: options.principal.user_id,
    });
    return rows
      .map((r) => DualTimelineMemoryStore.fromRow(r))
      .filter(
        (rec) =>
          rec.valid_at_utc.getTime() <= now.getTime() &&
          (rec.invalid_at_utc === null || rec.invalid_at_utc.getTime() > now.getTime()),
      );
  }

  public runGatedDreamingEpoch(options: {
    principal: Principal;
    candidates: readonly (readonly [string, string])[];
    dryRun?: boolean;
  }): Record<string, number | boolean> {
    const dryRun = options.dryRun ?? true;
    if (options.candidates.length === 0) {
      return { skipped_by_gate: true, committed: 0, epoch: this.active_epoch };
    }
    if (dryRun) {
      return {
        skipped_by_gate: false,
        dry_run: true,
        would_process: options.candidates.length,
        epoch: this.active_epoch,
      };
    }

    const nextEpoch = this.active_epoch + 1;
    let committed = 0;
    for (const [memId, text] of options.candidates) {
      try {
        const saved = this.upsert({
          principal: options.principal,
          memoryId: memId,
          content: text,
          epochId: nextEpoch,
        });
        if (saved !== null) {
          committed += 1;
        }
      } catch (err) {
        if (err instanceof ErrPreviouslyForgotten) {
          continue;
        }
        throw err;
      }
    }
    this.active_epoch = nextEpoch;
    return {
      skipped_by_gate: false,
      dry_run: false,
      committed,
      epoch: this.active_epoch,
    };
  }
}
