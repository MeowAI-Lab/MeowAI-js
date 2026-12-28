/**
 * Functional durable orchestration API (entrypoint / task via AsyncLocalStorage) alongside step / workflow.
 */

import { AsyncLocalStorage } from "node:async_hooks";

import { WorkflowBlockedError } from "../domain/errors.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import {
  type CheckpointRecord,
  DurabilityMode,
  type DurableExecutionBackend,
  createCheckpointRecord,
  createPendingWriteRecord,
} from "./durable/base.js";
import { SQLiteCheckpointer } from "./durable/sqlite-journal.js";
import { step, workflow } from "./engine.js";
import { GenerationFence } from "./fencing.js";
import { InterruptSignal, type ResumeCommand } from "./hitl.js";
import type { RuntimeContext } from "./runtime.js";

export { step, workflow };

class FunctionalAsyncMutex {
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

export interface FunctionalRunResult<R = unknown> {
  readonly thread_id: string;
  readonly run_id: string;
  readonly status: "completed" | "interrupted";
  readonly checkpoint_id: string;
  readonly value: R | null;
  readonly pending_interrupt: Record<string, unknown> | null;
  readonly executed_tasks: string[];
}

export class FunctionalContext {
  public readonly thread_id: string;
  public readonly run_id: string;
  public readonly checkpoint_id: string;
  public readonly runtime: DurableExecutionBackend;
  public readonly env: DeterministicEnv;
  public readonly runtime_context: RuntimeContext<unknown> | null;
  public readonly is_replaying: boolean;
  public resume_command: ResumeCommand | null;
  public readonly cached_writes: Map<string, unknown>;
  public call_counter = 0;
  public interrupt_counter = 0;
  public readonly executed_tasks: string[] = [];
  public readonly pending_interrupt_writes: Array<{ key: string; command: ResumeCommand }> = [];

  public constructor(options: {
    threadId: string;
    runId: string;
    checkpointId: string;
    runtime: DurableExecutionBackend;
    env: DeterministicEnv;
    runtimeContext?: RuntimeContext<unknown> | null;
    resumeCommand?: ResumeCommand | null;
    isReplaying?: boolean;
    cachedWrites?: Map<string, unknown>;
  }) {
    this.thread_id = options.threadId;
    this.run_id = options.runId;
    this.checkpoint_id = options.checkpointId;
    this.runtime = options.runtime;
    this.env = options.env;
    this.runtime_context = options.runtimeContext ?? null;
    this.resume_command = options.resumeCommand ?? null;
    this.is_replaying = options.isReplaying ?? false;
    this.cached_writes = options.cachedWrites ?? new Map<string, unknown>();
  }

  public interrupt(
    payload: Record<string, unknown>,
    options: { actionDigest?: string | null; assignmentVersion?: number; planHash?: string | null } = {},
  ): ResumeCommand {
    this.interrupt_counter += 1;
    const intKey = `interrupt:${String(this.interrupt_counter).padStart(4, "0")}`;
    if (this.cached_writes.has(intKey)) {
      return structuredClone(this.cached_writes.get(intKey)) as ResumeCommand;
    }
    if (this.resume_command !== null) {
      const cmd = this.resume_command;
      this.resume_command = null;
      this.cached_writes.set(intKey, structuredClone(cmd));
      this.pending_interrupt_writes.push({ key: intKey, command: structuredClone(cmd) });
      return cmd;
    }
    const digest = options.actionDigest ?? sha256Hex(payload);
    const ticketId = this.env.id_gen.nextId("fint");
    throw new InterruptSignal({
      payload: { ...payload },
      ticketId,
      actionDigest: digest,
      assignmentVersion: options.assignmentVersion,
      planHash: options.planHash,
    });
  }

  public async patched(changeId: string): Promise<boolean> {
    if (await this.runtime.hasPatch({ threadId: this.thread_id, changeId })) {
      return true;
    }
    if (this.is_replaying) {
      return false;
    }
    await this.runtime.recordPatch({ threadId: this.thread_id, changeId });
    return true;
  }
}

const ACTIVE_FUNC_CTX = new AsyncLocalStorage<FunctionalContext>();

export function task<Args extends unknown[], R>(
  name: string,
  fn: (...args: Args) => Promise<R> | R,
): (...args: Args) => Promise<R> {
  return async (...args: Args): Promise<R> => {
    const ctx = ACTIVE_FUNC_CTX.getStore();
    if (!ctx) {
      return await fn(...args);
    }
    ctx.call_counter += 1;
    const callIdx = String(ctx.call_counter).padStart(4, "0");
    const argDigest = sha256Hex({ args }).slice(0, 12);
    const taskId = `task:${callIdx}:${name}:${argDigest}`;
    if (ctx.cached_writes.has(taskId)) {
      return structuredClone(ctx.cached_writes.get(taskId)) as R;
    }
    const res = await fn(...args);
    ctx.executed_tasks.push(taskId);
    ctx.cached_writes.set(taskId, structuredClone(res));
    await ctx.runtime.putWrites(
      createPendingWriteRecord({
        thread_id: ctx.thread_id,
        checkpoint_id: ctx.checkpoint_id,
        task_id: taskId,
        node_name: name,
        writes: { __task_result__: structuredClone(res) },
        created_at_utc: ctx.env.clock.nowUtc(),
      }),
    );
    return res;
  };
}

export class FunctionalWorkflow<InputT = unknown, OutputT = unknown> {
  private readonly fn: (input: InputT, ctx: FunctionalContext) => Promise<OutputT> | OutputT;
  private readonly name: string;
  private readonly env: DeterministicEnv;
  public readonly runtime: DurableExecutionBackend;
  public readonly durability: DurabilityMode;
  private readonly generationFence: GenerationFence;
  private readonly threadLocks = new Map<string, { lock: FunctionalAsyncMutex; refs: number }>();

  public constructor(
    fn: (input: InputT, ctx: FunctionalContext) => Promise<OutputT> | OutputT,
    options: {
      name: string;
      runtime?: DurableExecutionBackend | null;
      env?: DeterministicEnv | null;
      durability?: DurabilityMode;
      generationFence?: GenerationFence | null;
    },
  ) {
    this.fn = fn;
    this.name = options.name;
    this.env = options.env ?? new DeterministicEnv();
    this.runtime = options.runtime ?? new SQLiteCheckpointer(":memory:", { clock: this.env.clock });
    this.durability = options.durability ?? DurabilityMode.SYNC;
    this.generationFence = options.generationFence ?? new GenerationFence({ clock: this.env.clock });
  }

  private async withThreadLock<T>(threadId: string, fn: () => Promise<T>): Promise<T> {
    let entry = this.threadLocks.get(threadId);
    if (!entry) {
      entry = { lock: new FunctionalAsyncMutex(), refs: 0 };
      this.threadLocks.set(threadId, entry);
    }
    entry.refs += 1;
    try {
      return await entry.lock.runExclusive(fn);
    } finally {
      entry.refs -= 1;
      if (entry.refs <= 0 && this.threadLocks.get(threadId) === entry) {
        this.threadLocks.delete(threadId);
      }
    }
  }

  public async ainvoke(
    payload: InputT,
    options: {
      threadId: string;
      runtimeContext?: RuntimeContext<unknown> | null;
      ownerId?: string;
    },
  ): Promise<FunctionalRunResult<OutputT>> {
    return this.withThreadLock(options.threadId, async () => {
      const latest = await this.runtime.loadLatestRecord({ threadId: options.threadId });
      if (latest !== null && latest.pending_interrupt !== null) {
        throw new WorkflowBlockedError(
          `Thread '${options.threadId}' has a pending approval interrupt ` +
            `(${String(latest.pending_interrupt["ticket_id"])}); call aresume() instead of ainvoke().`,
        );
      }
      return this.runLocked({
        payload,
        threadId: options.threadId,
        ownerId: options.ownerId ?? "functional_worker",
        resumeCommand: null,
        runtimeContext: options.runtimeContext ?? null,
        recoverRecord: latest,
      });
    });
  }

  public async aresume(
    resumeCommand: ResumeCommand,
    options: {
      threadId: string;
      runtimeContext?: RuntimeContext<unknown> | null;
      ownerId?: string;
    },
  ): Promise<FunctionalRunResult<OutputT>> {
    return this.withThreadLock(options.threadId, async () => {
      const latest = await this.runtime.loadLatestRecord({ threadId: options.threadId });
      if (latest === null || latest.pending_interrupt === null) {
        throw new WorkflowBlockedError(
          `Thread '${options.threadId}' has no pending functional interrupt`,
        );
      }
      if (latest.pending_interrupt["ticket_id"] !== resumeCommand.ticket_id) {
        throw new WorkflowBlockedError(
          `Resume ticket mismatch: expected ${String(latest.pending_interrupt["ticket_id"])}, ` +
            `got ${resumeCommand.ticket_id}`,
        );
      }
      const rawExpectedVer = latest.pending_interrupt["assignment_version"];
      if (typeof rawExpectedVer === "number" && resumeCommand.assignment_version !== rawExpectedVer) {
        throw new WorkflowBlockedError(
          `STALE_APPROVAL_ASSIGNMENT_VERSION: ticket '${resumeCommand.ticket_id}' expects ` +
            `assignment_version=${rawExpectedVer}, got ${resumeCommand.assignment_version}.`,
        );
      }
      const savedInput = structuredClone(latest.state["__entrypoint_input__"]) as InputT;
      return this.runLocked({
        payload: savedInput,
        threadId: options.threadId,
        ownerId: options.ownerId ?? "functional_worker",
        resumeCommand,
        runtimeContext: options.runtimeContext ?? null,
        recoverRecord: latest,
      });
    });
  }

  private async persistConsumedInterruptWrites(ctx: FunctionalContext): Promise<void> {
    while (ctx.pending_interrupt_writes.length > 0) {
      const item = ctx.pending_interrupt_writes.shift()!;
      await this.runtime.putWrites(
        createPendingWriteRecord({
          thread_id: ctx.thread_id,
          checkpoint_id: ctx.checkpoint_id,
          task_id: item.key,
          node_name: this.name,
          writes: { __task_result__: structuredClone(item.command) },
          created_at_utc: this.env.clock.nowUtc(),
        }),
      );
    }
  }

  private async runLocked(options: {
    payload: InputT;
    threadId: string;
    ownerId: string;
    resumeCommand: ResumeCommand | null;
    runtimeContext: RuntimeContext<unknown> | null;
    recoverRecord: CheckpointRecord | null;
  }): Promise<FunctionalRunResult<OutputT>> {
    const generation = this.generationFence.acquire({
      threadId: options.threadId,
      ownerId: options.ownerId,
    });
    try {
      const [blocked, reason] = await this.runtime.isLineageBlocked({ threadId: options.threadId });
      if (blocked) {
        throw new WorkflowBlockedError(`Thread '${options.threadId}' lineage blocked: ${reason}`);
      }

      const latest =
        options.recoverRecord ?? (await this.runtime.loadLatestRecord({ threadId: options.threadId }));
      let anchorCp: string;
      let parentCp: string | null;
      let stepNum: number;
      let isReplaying = false;
      let savedPayload: InputT;
      const cached = new Map<string, unknown>();

      if (
        latest !== null &&
        (latest.pending_interrupt !== null || latest.state["__entrypoint_status__"] === "running")
      ) {
        anchorCp = latest.checkpoint_id;
        parentCp = latest.parent_checkpoint_id;
        stepNum = latest.step;
        isReplaying = true;
        savedPayload =
          options.payload === undefined || options.payload === null
            ? (structuredClone(latest.state["__entrypoint_input__"]) as InputT)
            : structuredClone(options.payload);
        const priorWrites = await this.runtime.loadWrites({
          threadId: options.threadId,
          checkpointId: anchorCp,
        });
        for (const w of priorWrites) {
          cached.set(w.task_id, structuredClone(w.writes["__task_result__"]));
        }
      } else {
        anchorCp = this.env.id_gen.nextId("fcp");
        parentCp = latest ? latest.checkpoint_id : null;
        stepNum = latest !== null ? latest.step + 1 : 0;
        savedPayload = structuredClone(options.payload);
        await this.runtime.saveCheckpointRecord(
          createCheckpointRecord({
            thread_id: options.threadId,
            checkpoint_id: anchorCp,
            parent_checkpoint_id: parentCp,
            step: stepNum,
            state: {
              __entrypoint_name__: this.name,
              __entrypoint_status__: "running",
              __entrypoint_input__: savedPayload,
            },
            next_nodes: [this.name],
            topology_hash: sha256Hex({ entrypoint: this.name }),
            pending_interrupt: null,
            generation,
            created_at_utc: this.env.clock.nowUtc(),
          }),
        );
      }

      const runId = this.env.id_gen.nextId("frun");
      const ctx = new FunctionalContext({
        threadId: options.threadId,
        runId,
        checkpointId: anchorCp,
        runtime: this.runtime,
        env: this.env,
        runtimeContext: options.runtimeContext,
        resumeCommand: options.resumeCommand,
        isReplaying,
        cachedWrites: cached,
      });

      let value: OutputT;
      try {
        value = await ACTIVE_FUNC_CTX.run(ctx, async () =>
          this.fn(structuredClone(savedPayload), ctx),
        );
      } catch (err) {
        if (err instanceof InterruptSignal) {
          await this.persistConsumedInterruptWrites(ctx);
          const pending: Record<string, unknown> = {
            ticket_id: err.ticket_id,
            action_digest: err.action_digest,
            assignment_version: err.assignment_version,
            plan_hash: err.plan_hash ?? err.action_digest,
            node_name: this.name,
            payload: err.payload,
          };
          await this.runtime.saveCheckpointRecord(
            createCheckpointRecord({
              thread_id: options.threadId,
              checkpoint_id: anchorCp,
              parent_checkpoint_id: parentCp,
              step: stepNum,
              state: {
                __entrypoint_name__: this.name,
                __entrypoint_status__: "interrupted",
                __entrypoint_input__: savedPayload,
              },
              next_nodes: [this.name],
              topology_hash: sha256Hex({ entrypoint: this.name }),
              pending_interrupt: pending,
              generation,
              created_at_utc: this.env.clock.nowUtc(),
            }),
          );
          return {
            thread_id: options.threadId,
            run_id: runId,
            status: "interrupted",
            checkpoint_id: anchorCp,
            value: null,
            pending_interrupt: pending,
            executed_tasks: [...ctx.executed_tasks],
          };
        }
        throw err;
      }

      await this.persistConsumedInterruptWrites(ctx);
      const finalCp = this.env.id_gen.nextId("fcp");
      await this.runtime.saveCheckpointRecord(
        createCheckpointRecord({
          thread_id: options.threadId,
          checkpoint_id: finalCp,
          parent_checkpoint_id: anchorCp,
          step: stepNum + 1,
          state: {
            __entrypoint_name__: this.name,
            __entrypoint_status__: "completed",
            __entrypoint_output__: structuredClone(value),
          },
          next_nodes: [],
          topology_hash: sha256Hex({ entrypoint: this.name }),
          pending_interrupt: null,
          generation,
          created_at_utc: this.env.clock.nowUtc(),
        }),
      );
      return {
        thread_id: options.threadId,
        run_id: runId,
        status: "completed",
        checkpoint_id: finalCp,
        value,
        pending_interrupt: null,
        executed_tasks: [...ctx.executed_tasks],
      };
    } finally {
      this.generationFence.release({
        threadId: options.threadId,
        ownerId: options.ownerId,
        generation,
      });
    }
  }
}

export function entrypoint<InputT = unknown, OutputT = unknown>(
  options: {
    name?: string;
    runtime?: DurableExecutionBackend | null;
    env?: DeterministicEnv | null;
    durability?: DurabilityMode;
  },
  fn: (input: InputT, ctx: FunctionalContext) => Promise<OutputT> | OutputT,
): FunctionalWorkflow<InputT, OutputT> {
  return new FunctionalWorkflow(fn, {
    name: options.name ?? (fn.name || "entrypoint"),
    runtime: options.runtime,
    env: options.env,
    durability: options.durability,
  });
}
