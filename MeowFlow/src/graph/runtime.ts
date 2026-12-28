/**
 * Outer RuntimeContext<ContextT> and per-node deterministic execution NodeContext.
 */

import { type RunEvent, createRunEvent } from "../domain/models.js";
import { type DeterministicEnv, sha256Hex } from "../domain/ports.js";
import type { DurableExecutionBackend } from "./durable/base.js";
import { TemporalDurableRuntime } from "./durable/temporal-adapter.js";
import type { EffectLedger, ToolEffectRecord } from "./fencing.js";
import {
  InterruptSignal,
  type ResumeCommand,
  ZeroSideEffectGateViolationError,
} from "./hitl.js";
import type { Command } from "./primitives.js";

export type StreamWriterFn = (eventType: string, payload: Record<string, unknown>) => unknown;

export class RuntimeContext<ContextT = Record<string, unknown>> {
  public readonly deps: ContextT;
  public readonly tenant_id: string;
  public readonly principal: unknown;
  public readonly store: unknown;
  public readonly stream_writer: StreamWriterFn | null;
  public readonly metadata: Readonly<Record<string, unknown>>;

  public constructor(
    deps: ContextT,
    options: {
      tenantId?: string;
      principal?: unknown;
      store?: unknown;
      streamWriter?: StreamWriterFn | null;
      metadata?: Record<string, unknown>;
    } = {},
  ) {
    this.deps = deps;
    this.tenant_id = options.tenantId ?? "tenant_default";
    this.principal = options.principal ?? null;
    this.store = options.store ?? null;
    this.stream_writer = options.streamWriter ?? null;
    this.metadata = Object.freeze({ ...(options.metadata ?? {}) });
    Object.freeze(this);
  }
}

export class NodeContext {
  public readonly thread_id: string;
  public readonly run_id: string;
  public readonly step: number;
  public readonly generation: number;
  public readonly node_name: string;
  public readonly task_id: string;
  public readonly env: DeterministicEnv;
  public readonly runtime: DurableExecutionBackend;
  public readonly effect_ledger: EffectLedger;
  public readonly runtime_context: RuntimeContext<unknown> | null;
  public resume_command: ResumeCommand | null;
  public readonly send_payload: Record<string, unknown> | null;
  public readonly signal: AbortSignal | null;
  public readonly is_replaying: boolean;
  private readonly steerQueue: string[];
  private readonly events: RunEvent[];
  private readonly leaseRenewer: (() => void) | null;
  private sideEffectsInNode = 0;

  public get steer_queue(): string[] {
    return this.steerQueue;
  }

  public constructor(options: {
    threadId: string;
    runId: string;
    step: number;
    generation: number;
    nodeName: string;
    taskId: string;
    env: DeterministicEnv;
    runtime: DurableExecutionBackend;
    effectLedger: EffectLedger;
    runtimeContext?: RuntimeContext<unknown> | null;
    resumeCommand?: ResumeCommand | null;
    sendPayload?: Record<string, unknown> | null;
    signal?: AbortSignal | null;
    steerQueue?: string[];
    isReplaying?: boolean;
    leaseRenewer?: (() => void) | null;
    events: RunEvent[];
  }) {
    this.thread_id = options.threadId;
    this.run_id = options.runId;
    this.step = options.step;
    this.generation = options.generation;
    this.node_name = options.nodeName;
    this.task_id = options.taskId;
    this.env = options.env;
    this.runtime = options.runtime;
    this.effect_ledger = options.effectLedger;
    this.runtime_context = options.runtimeContext ?? null;
    this.resume_command = options.resumeCommand ?? null;
    this.send_payload = options.sendPayload ?? null;
    this.signal = options.signal ?? null;
    this.is_replaying = options.isReplaying ?? false;
    this.steerQueue = options.steerQueue ?? [];
    this.leaseRenewer = options.leaseRenewer ?? null;
    this.events = options.events;
  }

  public heartbeat(cursor: string): void {
    if (this.leaseRenewer !== null) {
      this.leaseRenewer();
    }
    if (this.runtime instanceof TemporalDurableRuntime) {
      this.runtime.heartbeat_tracker.heartbeat(`${this.thread_id}:${this.task_id}`, cursor);
    }
    this.emitEvent("node_heartbeat", { cursor });
  }

  public drainSteers(): string[] {
    return this.steerQueue.splice(0, this.steerQueue.length);
  }

  public emitEvent(eventType: string, payload?: Record<string, unknown> | null): RunEvent {
    const evt = createRunEvent({
      seq: this.events.length + 1,
      run_id: this.run_id,
      event_type: eventType,
      timestamp_utc: this.env.clock.nowUtc(),
      payload: {
        executor_id: this.task_id,
        node_name: this.node_name,
        ...(payload ?? {}),
      },
    });
    this.events.push(evt);
    if (this.runtime_context !== null && this.runtime_context.stream_writer !== null) {
      this.runtime_context.stream_writer(eventType, { ...evt.payload });
    }
    return evt;
  }

  public recordSideEffect(options: {
    toolName: string;
    idempotencyKey: string;
    arguments: Record<string, unknown>;
  }): ToolEffectRecord {
    this.sideEffectsInNode += 1;
    const effectId = this.env.id_gen.nextId("eff");
    return this.effect_ledger.beginEffect({
      effectId,
      runId: this.run_id,
      threadId: this.thread_id,
      step: this.step,
      toolName: options.toolName,
      idempotencyKey: options.idempotencyKey,
      arguments: options.arguments,
    });
  }

  public interrupt(
    payload: Record<string, unknown>,
    options: {
      actionDigest?: string | null;
      assignmentVersion?: number;
      planHash?: string | null;
    } = {},
  ): ResumeCommand {
    if (this.sideEffectsInNode > 0) {
      throw new ZeroSideEffectGateViolationError(this.node_name, this.sideEffectsInNode);
    }
    if (this.resume_command !== null) {
      const cmd = this.resume_command;
      this.resume_command = null;
      return cmd;
    }
    const digest = options.actionDigest ?? sha256Hex(payload);
    const ticketId = this.env.id_gen.nextId("int");
    throw new InterruptSignal({
      payload: { ...payload },
      ticketId,
      actionDigest: digest,
      assignmentVersion: options.assignmentVersion ?? 1,
      planHash: options.planHash ?? digest,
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

export type NodeOutput = Record<string, unknown> | Command | null | undefined | void;
export type NodeFn = (
  state: Record<string, unknown>,
  ctx: NodeContext,
) => Promise<NodeOutput> | NodeOutput;
