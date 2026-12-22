/**
 * Side-effect fencing: ToolEffectRecord, Outbox Effectively-Once, LIFO Saga, Generation Fence & SLA timers.
 */

import { ApprovalIndeterminateError, WorkflowBlockedError } from "../domain/errors.js";
import { type ClockPort, SystemClock, sha256Hex } from "../domain/ports.js";

export enum ToolEffectStatus {
  PENDING_UNCERTAIN = "pending_uncertain",
  COMMITTED = "committed",
  FAILED_CLEAN = "failed_clean",
  COMPENSATED = "compensated",
}

export interface ToolEffectRecord {
  readonly effect_id: string;
  readonly run_id: string;
  readonly thread_id: string;
  readonly step: number;
  readonly tool_name: string;
  readonly idempotency_key: string;
  readonly action_digest: string;
  status: ToolEffectStatus;
  result_summary: Record<string, unknown> | null;
  readonly recorded_at_utc: Date;
}

export interface RecoveryInspection {
  readonly thread_id: string;
  readonly safe_to_auto_replay: boolean;
  readonly uncertain_effect_ids: readonly string[];
  readonly committed_effect_ids: readonly string[];
  readonly reason: string;
}

export class EffectLedger {
  private readonly clock: ClockPort;
  private readonly records = new Map<string, ToolEffectRecord>();

  public constructor(options: { clock?: ClockPort | null } = {}) {
    this.clock = options.clock ?? new SystemClock();
  }

  public beginEffect(options: {
    effectId: string;
    runId: string;
    threadId: string;
    step: number;
    toolName: string;
    idempotencyKey: string;
    arguments: Record<string, unknown>;
  }): ToolEffectRecord {
    const record: ToolEffectRecord = {
      effect_id: options.effectId,
      run_id: options.runId,
      thread_id: options.threadId,
      step: options.step,
      tool_name: options.toolName,
      idempotency_key: options.idempotencyKey,
      action_digest: sha256Hex({ tool_name: options.toolName, arguments: options.arguments }),
      status: ToolEffectStatus.PENDING_UNCERTAIN,
      result_summary: null,
      recorded_at_utc: this.clock.nowUtc(),
    };
    this.records.set(options.effectId, record);
    return record;
  }

  public markCommitted(
    effectId: string,
    options: { resultSummary?: Record<string, unknown> | null } = {},
  ): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.COMMITTED;
    rec.result_summary = { ...(options.resultSummary ?? {}) };
    return rec;
  }

  public markFailedClean(effectId: string): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.FAILED_CLEAN;
    return rec;
  }

  public markCompensated(effectId: string): ToolEffectRecord {
    const rec = this.records.get(effectId);
    if (!rec) throw new Error(`Unknown effect_id '${effectId}'`);
    rec.status = ToolEffectStatus.COMPENSATED;
    return rec;
  }

  public inspectRecovery(threadId: string): RecoveryInspection {
    const threadRecords = [...this.records.values()].filter((r) => r.thread_id === threadId);
    const uncertain = threadRecords
      .filter((r) => r.status === ToolEffectStatus.PENDING_UNCERTAIN)
      .map((r) => r.effect_id);
    const committed = threadRecords
      .filter((r) => r.status === ToolEffectStatus.COMMITTED)
      .map((r) => r.effect_id);
    if (uncertain.length > 0) {
      return Object.freeze({
        thread_id: threadId,
        safe_to_auto_replay: false,
        uncertain_effect_ids: Object.freeze(uncertain),
        committed_effect_ids: Object.freeze(committed),
        reason:
          `Thread '${threadId}' has ${uncertain.length} uncertain side effect(s); ` +
          "automatic replay forbidden to prevent duplicate external mutations.",
      });
    }
    return Object.freeze({
      thread_id: threadId,
      safe_to_auto_replay: true,
      uncertain_effect_ids: Object.freeze([]),
      committed_effect_ids: Object.freeze(committed),
      reason: "All recorded side effects are resolved; safe to resume.",
    });
  }

  public assertSafeToAdvance(threadId: string): void {
    const inspection = this.inspectRecovery(threadId);
    if (!inspection.safe_to_auto_replay) {
      throw new ApprovalIndeterminateError(inspection.reason);
    }
  }
}

class AsyncMutex {
  private chain: Promise<void> = Promise.resolve();

  public async runExclusive<T>(fn: () => Promise<T>): Promise<T> {
    let release!: () => void;
    const prev = this.chain;
    this.chain = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

const MAX_OUTBOX_ENTRIES = 50_000;
const MAX_GENERATION_HISTORY = 50_000;

export class IdempotencyOutbox {
  private readonly clock: ClockPort;
  private readonly maxEntries: number;
  private readonly committed = new Map<
    string,
    { action_digest: string; result: Record<string, unknown>; committed_at_utc: string }
  >();
  private readonly keyLocks = new Map<string, AsyncMutex>();

  public constructor(options: { clock?: ClockPort | null; maxEntries?: number } = {}) {
    this.clock = options.clock ?? new SystemClock();
    this.maxEntries = Math.max(64, options.maxEntries ?? MAX_OUTBOX_ENTRIES);
  }

  public hasKey(idempotencyKey: string): boolean {
    return this.committed.has(idempotencyKey);
  }

  public getResult(idempotencyKey: string): Record<string, unknown> | null {
    const entry = this.committed.get(idempotencyKey);
    return entry ? { ...entry.result } : null;
  }

  public async executeOnce(options: {
    idempotencyKey: string;
    actionDigest: string;
    fn: () => Promise<Record<string, unknown>> | Record<string, unknown>;
  }): Promise<[Record<string, unknown>, boolean]> {
    let lock = this.keyLocks.get(options.idempotencyKey);
    if (!lock) {
      if (this.keyLocks.size >= this.maxEntries) {
        const oldest = this.keyLocks.keys().next().value;
        if (oldest !== undefined) this.keyLocks.delete(oldest);
      }
      lock = new AsyncMutex();
      this.keyLocks.set(options.idempotencyKey, lock);
    }
    return lock.runExclusive(async () => {
      const existing = this.committed.get(options.idempotencyKey);
      if (existing !== undefined) {
        if (existing.action_digest !== options.actionDigest) {
          throw new WorkflowBlockedError(
            `Idempotency key '${options.idempotencyKey}' reused with conflicting payload digest`,
          );
        }
        return [{ ...existing.result }, true];
      }

      const result = await options.fn();
      if (this.committed.size >= this.maxEntries) {
        const oldest = this.committed.keys().next().value;
        if (oldest !== undefined) this.committed.delete(oldest);
      }
      this.committed.set(options.idempotencyKey, {
        action_digest: options.actionDigest,
        result: { ...result },
        committed_at_utc: this.clock.nowUtc().toISOString(),
      });
      return [{ ...result }, false];
    });
  }
}

export interface SagaStep {
  readonly step_name: string;
  readonly compensate: (compKey: string) => Promise<void> | void;
}

export interface ReconciliationItem {
  readonly run_id: string;
  readonly step_name: string;
  readonly compensation_key: string;
  readonly error: string;
  readonly recorded_at_utc: Date;
}

export class SagaOrchestrator {
  private readonly runId: string;
  private readonly clock: ClockPort;
  private readonly stack: SagaStep[] = [];
  private readonly executedKeys = new Set<string>();
  public readonly compensated_steps: string[] = [];
  public readonly reconciliation_queue: ReconciliationItem[] = [];

  public constructor(options: { runId: string; clock?: ClockPort | null }) {
    this.runId = options.runId;
    this.clock = options.clock ?? new SystemClock();
  }

  public register(
    stepName: string,
    compensate: (compKey: string) => Promise<void> | void,
  ): void {
    this.stack.push({ step_name: stepName, compensate });
  }

  public async compensateAll(): Promise<string[]> {
    const executedNow: string[] = [];
    while (this.stack.length > 0) {
      const step = this.stack.pop()!;
      const compKey = `${this.runId}:comp_${step.step_name}`;
      if (this.executedKeys.has(compKey)) {
        continue;
      }
      try {
        await step.compensate(compKey);
        this.executedKeys.add(compKey);
        this.compensated_steps.push(step.step_name);
        executedNow.push(step.step_name);
      } catch (err) {
        this.reconciliation_queue.push(
          Object.freeze({
            run_id: this.runId,
            step_name: step.step_name,
            compensation_key: compKey,
            error: err instanceof Error ? err.message : String(err),
            recorded_at_utc: this.clock.nowUtc(),
          }),
        );
      }
    }
    return executedNow;
  }
}

interface LeaseRecord {
  thread_id: string;
  owner_id: string;
  generation: number;
  expires_at_ms: number;
}

export class GenerationFence {
  private readonly clock: ClockPort;
  private readonly leaseTtlSeconds: number;
  private readonly leases = new Map<string, LeaseRecord>();
  private readonly lastGeneration = new Map<string, number>();

  public constructor(options: { clock?: ClockPort | null; leaseTtlSeconds?: number } = {}) {
    this.clock = options.clock ?? new SystemClock();
    this.leaseTtlSeconds = options.leaseTtlSeconds ?? 30.0;
  }

  public acquire(options: { threadId: string; ownerId: string }): number {
    const nowMs = this.clock.nowUtc().getTime();
    const existing = this.leases.get(options.threadId);
    if (existing !== undefined && existing.owner_id !== options.ownerId && existing.expires_at_ms > nowMs) {
      throw new WorkflowBlockedError(
        `Thread '${options.threadId}' is actively owned by '${existing.owner_id}' ` +
          `(generation=${existing.generation}) until ${new Date(existing.expires_at_ms).toISOString()}`,
      );
    }
    const prevGen = Math.max(
      existing !== undefined ? existing.generation : 0,
      this.lastGeneration.get(options.threadId) ?? 0,
    );
    const nextGen = prevGen + 1;
    if (!this.lastGeneration.has(options.threadId) && this.lastGeneration.size >= MAX_GENERATION_HISTORY) {
      const oldest = this.lastGeneration.keys().next().value;
      if (oldest !== undefined) this.lastGeneration.delete(oldest);
    }
    this.lastGeneration.set(options.threadId, nextGen);
    this.leases.set(options.threadId, {
      thread_id: options.threadId,
      owner_id: options.ownerId,
      generation: nextGen,
      expires_at_ms: nowMs + this.leaseTtlSeconds * 1000,
    });
    return nextGen;
  }

  public renew(options: { threadId: string; ownerId: string; generation: number }): void {
    this.assertValid(options);
    const lease = this.leases.get(options.threadId)!;
    lease.expires_at_ms = this.clock.nowUtc().getTime() + this.leaseTtlSeconds * 1000;
  }

  public assertValid(options: { threadId: string; ownerId: string; generation: number }): void {
    const current = this.leases.get(options.threadId);
    if (!current) {
      throw new WorkflowBlockedError(`No active generation lease for thread '${options.threadId}'`);
    }
    if (current.owner_id !== options.ownerId || current.generation !== options.generation) {
      throw new WorkflowBlockedError(
        `Stale generation fence for thread '${options.threadId}': ` +
          `got (${options.ownerId}, gen=${options.generation}), active is (${current.owner_id}, gen=${current.generation})`,
      );
    }
    const nowMs = this.clock.nowUtc().getTime();
    if (current.expires_at_ms <= nowMs) {
      throw new WorkflowBlockedError(
        `Expired generation lease for thread '${options.threadId}': ` +
          `expired at ${new Date(current.expires_at_ms).toISOString()} <= ${new Date(nowMs).toISOString()}`,
      );
    }
  }

  public release(options: { threadId: string; ownerId: string; generation: number }): void {
    const current = this.leases.get(options.threadId);
    if (
      current !== undefined &&
      current.owner_id === options.ownerId &&
      current.generation === options.generation
    ) {
      this.leases.delete(options.threadId);
    }
  }
}

export enum SlaAction {
  NONE = "none",
  REMIND = "remind",
  ESCALATE = "escalate",
  FAIL_CLOSED_CANCEL = "fail_closed_cancel",
}

export interface SlaTimerPolicy {
  readonly remind_after_hours: number;
  readonly escalate_after_hours: number;
  readonly cancel_after_hours: number;
}

export function createSlaTimerPolicy(
  input: {
    remind_after_hours?: number;
    escalate_after_hours?: number;
    cancel_after_hours?: number;
  } = {},
): SlaTimerPolicy {
  const remind = input.remind_after_hours ?? 4.0;
  const escalate = input.escalate_after_hours ?? 12.0;
  const cancel = input.cancel_after_hours ?? 24.0;
  if (remind <= 0 || escalate <= 0 || cancel <= 0) {
    throw new Error("SLA hours must be > 0");
  }
  return Object.freeze({
    remind_after_hours: remind,
    escalate_after_hours: escalate,
    cancel_after_hours: cancel,
  });
}

export interface SlaTicketState {
  readonly ticket_id: string;
  readonly created_at_utc: Date;
  reminded: boolean;
  escalated: boolean;
  cancelled: boolean;
}

export class SlaTimerEvaluator {
  private readonly policy: SlaTimerPolicy;
  private readonly clock: ClockPort;
  private readonly tickets = new Map<string, SlaTicketState>();

  public constructor(options: { policy?: SlaTimerPolicy | null; clock?: ClockPort | null } = {}) {
    this.policy = options.policy ?? createSlaTimerPolicy();
    this.clock = options.clock ?? new SystemClock();
  }

  public registerTicket(ticketId: string): SlaTicketState {
    const state: SlaTicketState = {
      ticket_id: ticketId,
      created_at_utc: this.clock.nowUtc(),
      reminded: false,
      escalated: false,
      cancelled: false,
    };
    this.tickets.set(ticketId, state);
    return state;
  }

  public evaluate(ticketId: string): SlaAction {
    const state = this.tickets.get(ticketId);
    if (!state) throw new Error(`Unknown SLA ticket '${ticketId}'`);
    if (state.cancelled) {
      return SlaAction.NONE;
    }
    const elapsedHours =
      (this.clock.nowUtc().getTime() - state.created_at_utc.getTime()) / 3_600_000.0;
    if (elapsedHours >= this.policy.cancel_after_hours) {
      state.cancelled = true;
      return SlaAction.FAIL_CLOSED_CANCEL;
    }
    if (elapsedHours >= this.policy.escalate_after_hours && !state.escalated) {
      state.escalated = true;
      return SlaAction.ESCALATE;
    }
    if (elapsedHours >= this.policy.remind_after_hours && !state.reminded) {
      state.reminded = true;
      return SlaAction.REMIND;
    }
    return SlaAction.NONE;
  }
}
