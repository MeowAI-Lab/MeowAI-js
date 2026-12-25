/**
 * Pregel Superstep StateGraph, workflow/step facade, Send fan-out, Subgraph & Double Texting.
 */

import { MeowFlowError, WorkflowBlockedError } from "../domain/errors.js";
import { type RunEvent, createRunEvent } from "../domain/models.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import {
  type CheckpointRecord,
  DurabilityMode,
  type DurableExecutionBackend,
  type PendingWriteRecord,
  createCheckpointRecord,
  createPendingWriteRecord,
} from "./durable/base.js";
import { SQLiteCheckpointer } from "./durable/sqlite-journal.js";
import {
  TemporalDurableRuntime,
  type TemporalLiveRuntimeBridge,
} from "./durable/temporal-adapter.js";
import { EffectLedger, GenerationFence, type ToolEffectRecord } from "./fencing.js";
import {
  InterruptSignal,
  type ResumeCommand,
  TimeTravelGuard,
  ZeroSideEffectGateViolationError,
} from "./hitl.js";
import { DeltaChannel, type DeltaSnapshot, Overwrite, type StateSchema } from "./state.js";

class SubgraphAbortedSignal extends Error {
  public constructor() {
    super("Subgraph execution aborted");
    this.name = "SubgraphAbortedSignal";
  }
}

const MAX_GRAPH_THREAD_LOCKS = 10_000;

export const START = "__start__";
export const END = "__end__";

export enum DoubleTextingStrategy {
  REJECT = "reject",
  INTERRUPT = "interrupt",
  ROLLBACK = "rollback",
  ENQUEUE = "enqueue",
}

export class Send {
  public readonly node: string;
  public readonly payload: Record<string, unknown>;
  public readonly task_id: string | null;

  public constructor(node: string, payload: Record<string, unknown>, taskId?: string | null) {
    this.node = node;
    this.payload = { ...payload };
    this.task_id = taskId ?? null;
    Object.freeze(this);
  }
}

export class Command {
  public readonly update: Record<string, unknown>;
  public readonly goto: string | readonly (string | Send)[] | null;

  public constructor(
    options: {
      update?: Record<string, unknown>;
      goto?: string | Send | readonly (string | Send)[] | null;
    } = {},
  ) {
    this.update = { ...(options.update ?? {}) };
    if (options.goto instanceof Send) {
      this.goto = Object.freeze([options.goto]);
    } else if (Array.isArray(options.goto)) {
      this.goto = Object.freeze([...options.goto]);
    } else if (typeof options.goto === "string") {
      this.goto = options.goto;
    } else {
      this.goto = null;
    }
    Object.freeze(this);
  }
}

export interface GraphRunResult {
  readonly thread_id: string;
  readonly run_id: string;
  readonly status: "completed" | "interrupted" | "aborted";
  readonly step: number;
  readonly checkpoint_id: string;
  readonly state: Record<string, unknown>;
  readonly pending_interrupt: Record<string, unknown> | null;
  readonly events: RunEvent[];
}

export type NodeOutput = Record<string, unknown> | Command | null | undefined | void;
export type NodeFn = (
  state: Record<string, unknown>,
  ctx: NodeContext,
) => Promise<NodeOutput> | NodeOutput;
export type RouterFn = (state: Record<string, unknown>) => string | Send | readonly (string | Send)[];

export class RuntimeContext<ContextT = Record<string, unknown>> {
  public readonly deps: ContextT;
  public readonly metadata: Readonly<Record<string, unknown>>;

  public constructor(
    deps: ContextT,
    options: { metadata?: Record<string, unknown> } = {},
  ) {
    this.deps = deps;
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
  private readonly steerQueue: string[];
  private readonly events: RunEvent[];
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
    this.steerQueue = options.steerQueue ?? [];
    this.events = options.events;
  }

  public heartbeat(cursor: string): void {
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
    options: { actionDigest?: string | null } = {},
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
    throw new InterruptSignal({ payload: { ...payload }, ticketId, actionDigest: digest });
  }

  public async patched(changeId: string): Promise<boolean> {
    if (await this.runtime.hasPatch({ threadId: this.thread_id, changeId })) {
      return true;
    }
    await this.runtime.recordPatch({ threadId: this.thread_id, changeId });
    return true;
  }
}

class AsyncEvent {
  private setFlag = false;
  private readonly waiters: Array<() => void> = [];

  public isSet(): boolean {
    return this.setFlag;
  }

  public set(): void {
    if (!this.setFlag) {
      this.setFlag = true;
      while (this.waiters.length > 0) {
        this.waiters.shift()!();
      }
    }
  }

  public async wait(): Promise<void> {
    if (this.setFlag) return;
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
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

interface ActiveThreadRun {
  readonly run_id: string;
  readonly cancel_event: AsyncEvent;
  readonly done_event: AsyncEvent;
  rollback_checkpoint_id: string | null;
}

interface ScheduledTask {
  readonly task_id: string;
  readonly node_name: string;
  readonly send_payload: Record<string, unknown> | null;
}

function extractInterruptToolMeta(
  nodeName: string,
  payload: Record<string, unknown>,
): { tool_name: string; args: Record<string, unknown> } {
  const rawTool = payload["tool_name"] ?? payload["action"] ?? nodeName;
  const toolName =
    typeof rawTool === "string" && rawTool.trim().length > 0 ? rawTool.trim() : nodeName;
  const rawArgs = payload["args"];
  if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return {
      tool_name: toolName,
      args: structuredClone(rawArgs as Record<string, unknown>),
    };
  }
  const fallbackArgs: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (k !== "tool_name" && k !== "action") {
      fallbackArgs[k] = structuredClone(v);
    }
  }
  return { tool_name: toolName, args: fallbackArgs };
}

export class StateGraph {
  private readonly schema: StateSchema;
  private readonly nodes = new Map<string, NodeFn>();
  private readonly deferredNodes = new Set<string>();
  private readonly edges = new Map<string, string[]>();
  private readonly conditionalEdges = new Map<string, RouterFn>();

  public constructor(schema: StateSchema) {
    this.schema = schema;
  }

  public addNode(name: string, fn: NodeFn, options: { defer?: boolean } = {}): this {
    if (name === START || name === END) {
      throw new Error(`Reserved node name '${name}'`);
    }
    if (this.nodes.has(name)) {
      throw new Error(`Node '${name}' already registered`);
    }
    this.nodes.set(name, fn);
    if (options.defer) {
      this.deferredNodes.add(name);
    }
    return this;
  }

  public addEdge(source: string, target: string): this {
    if (source !== START && !this.nodes.has(source)) {
      throw new Error(`Unknown source node '${source}'`);
    }
    if (target !== END && !this.nodes.has(target)) {
      throw new Error(`Unknown target node '${target}'`);
    }
    const list = this.edges.get(source) ?? [];
    list.push(target);
    this.edges.set(source, list);
    return this;
  }

  public addConditionalEdges(source: string, router: RouterFn): this {
    if (source !== START && !this.nodes.has(source)) {
      throw new Error(`Unknown source node '${source}'`);
    }
    this.conditionalEdges.set(source, router);
    return this;
  }

  public addSubgraph(
    name: string,
    subgraph: CompiledGraph,
    options: {
      inputMapper: (parentState: Record<string, unknown>) => Record<string, unknown>;
      outputMapper: (
        parentState: Record<string, unknown>,
        childState: Record<string, unknown>,
      ) => Record<string, unknown>;
    },
  ): this {
    const runSubgraph: NodeFn = async (state, ctx) => {
      const subThread = `${ctx.thread_id}::sub::${name}::${ctx.task_id}`;
      let subResult: GraphRunResult;
      if (ctx.resume_command !== null) {
        subResult = await subgraph.aresume(ctx.resume_command, {
          threadId: subThread,
          signal: ctx.signal,
          steerQueue: ctx.steer_queue,
        });
      } else {
        const childInput = options.inputMapper(structuredClone(state));
        subResult = await subgraph.ainvoke(childInput, {
          threadId: subThread,
          signal: ctx.signal,
          steerQueue: ctx.steer_queue,
        });
      }
      if (subResult.status === "aborted") {
        throw new SubgraphAbortedSignal();
      }
      // FLOW-03: Never swallow child HITL interrupt; propagate InterruptSignal to parent graph!
      if (subResult.status === "interrupted" && subResult.pending_interrupt !== null) {
        throw new InterruptSignal({
          ticketId: String(subResult.pending_interrupt["ticket_id"]),
          actionDigest: String(subResult.pending_interrupt["action_digest"]),
          payload: {
            ...((subResult.pending_interrupt["payload"] as Record<string, unknown> | undefined) ??
              {}),
          },
        });
      }
      return options.outputMapper(structuredClone(state), subResult.state);
    };
    return this.addNode(name, runSubgraph);
  }

  public compile(
    options: {
      runtime?: DurableExecutionBackend | null;
      env?: DeterministicEnv | null;
      durability?: DurabilityMode;
      effectLedger?: EffectLedger | null;
      generationFence?: GenerationFence | null;
    } = {},
  ): CompiledGraph {
    if (!this.edges.has(START) && !this.conditionalEdges.has(START)) {
      throw new Error("StateGraph must define at least one edge from START");
    }
    const resolvedEnv = options.env ?? new DeterministicEnv();
    const resolvedRuntime =
      options.runtime ?? new SQLiteCheckpointer(":memory:", { clock: resolvedEnv.clock });
    const edgeCopy = new Map<string, string[]>();
    for (const [k, v] of this.edges.entries()) {
      edgeCopy.set(k, [...v]);
    }
    return new CompiledGraph({
      schema: this.schema,
      nodes: new Map(this.nodes),
      deferredNodes: new Set(this.deferredNodes),
      edges: edgeCopy,
      conditionalEdges: new Map(this.conditionalEdges),
      runtime: resolvedRuntime,
      env: resolvedEnv,
      durability: options.durability ?? DurabilityMode.SYNC,
      effectLedger: options.effectLedger ?? new EffectLedger({ clock: resolvedEnv.clock }),
      generationFence:
        options.generationFence ?? new GenerationFence({ clock: resolvedEnv.clock }),
    });
  }
}

export class CompiledGraph {
  private readonly schema: StateSchema;
  private readonly nodes: Map<string, NodeFn>;
  private readonly deferredNodes: ReadonlySet<string>;
  private readonly edges: Map<string, string[]>;
  private readonly conditionalEdges: Map<string, RouterFn>;
  public readonly runtime: DurableExecutionBackend;
  private readonly env: DeterministicEnv;
  private readonly durability: DurabilityMode;
  public readonly effect_ledger: EffectLedger;
  private readonly generationFence: GenerationFence;
  private readonly activeRuns = new Map<string, ActiveThreadRun>();
  private readonly threadLocks = new Map<string, AsyncMutex>();
  private readonly admissionLocks = new Map<string, AsyncMutex>();
  public readonly topology_hash: string;

  public constructor(options: {
    schema: StateSchema;
    nodes: Map<string, NodeFn>;
    deferredNodes?: ReadonlySet<string>;
    edges: Map<string, string[]>;
    conditionalEdges: Map<string, RouterFn>;
    runtime: DurableExecutionBackend;
    env: DeterministicEnv;
    durability: DurabilityMode;
    effectLedger: EffectLedger;
    generationFence: GenerationFence;
  }) {
    this.schema = options.schema;
    this.nodes = options.nodes;
    this.deferredNodes = new Set(options.deferredNodes ?? []);
    this.edges = options.edges;
    this.conditionalEdges = options.conditionalEdges;
    this.runtime = options.runtime;
    this.env = options.env;
    this.durability = options.durability;
    this.effect_ledger = options.effectLedger;
    this.generationFence = options.generationFence;

    const flatEdges: Array<[string, string]> = [];
    for (const [src, dsts] of this.edges.entries()) {
      for (const dst of dsts) {
        flatEdges.push([src, dst]);
      }
    }
    this.topology_hash = TimeTravelGuard.computeTopologyHash({
      nodes: [...this.nodes.keys()],
      edges: flatEdges,
      conditionalSources: [...this.conditionalEdges.keys()],
    });
  }

  private getLock(threadId: string): AsyncMutex {
    let lock = this.threadLocks.get(threadId);
    if (!lock) {
      if (this.threadLocks.size >= MAX_GRAPH_THREAD_LOCKS) {
        const oldest = this.threadLocks.keys().next().value;
        if (oldest !== undefined && !this.activeRuns.has(oldest)) {
          this.threadLocks.delete(oldest);
        }
      }
      lock = new AsyncMutex();
      this.threadLocks.set(threadId, lock);
    }
    return lock;
  }

  private getAdmissionLock(threadId: string): AsyncMutex {
    let lock = this.admissionLocks.get(threadId);
    if (!lock) {
      if (this.admissionLocks.size >= MAX_GRAPH_THREAD_LOCKS) {
        const oldest = this.admissionLocks.keys().next().value;
        if (oldest !== undefined && !this.activeRuns.has(oldest)) {
          this.admissionLocks.delete(oldest);
        }
      }
      lock = new AsyncMutex();
      this.admissionLocks.set(threadId, lock);
    }
    return lock;
  }

  private static serializeTasks(tasks: readonly ScheduledTask[]): Array<Record<string, unknown>> {
    return tasks.map((t) => ({
      task_id: t.task_id,
      node_name: t.node_name,
      send_payload: t.send_payload ? structuredClone(t.send_payload) : null,
    }));
  }

  private static deserializeTasks(
    checkpoint: CheckpointRecord,
    stepOverride?: number | null,
  ): ScheduledTask[] {
    const rawMeta = checkpoint.state["__meowflow_scheduled_tasks__"];
    if (Array.isArray(rawMeta) && rawMeta.length > 0) {
      const out: ScheduledTask[] = [];
      for (const item of rawMeta) {
        if (item && typeof item === "object" && "node_name" in item) {
          const rec = item as Record<string, unknown>;
          const sp = rec["send_payload"];
          out.push({
            task_id: String(rec["task_id"]),
            node_name: String(rec["node_name"]),
            send_payload:
              sp && typeof sp === "object" && !Array.isArray(sp)
                ? structuredClone(sp as Record<string, unknown>)
                : null,
          });
        }
      }
      if (out.length > 0) return out;
    }
    const stepNum = stepOverride ?? checkpoint.step;
    return checkpoint.next_nodes.map((n) => ({
      task_id: `step${stepNum}:${n}`,
      node_name: n,
      send_payload: null,
    }));
  }

  private static serializeGotos(gotos: readonly (string | Send)[]): Array<Record<string, unknown>> {
    return gotos.map((g) =>
      g instanceof Send
        ? {
            kind: "send",
            node: g.node,
            payload: structuredClone(g.payload),
            task_id: g.task_id,
          }
        : { kind: "node", node: String(g) },
    );
  }

  private static deserializeGotos(raw: unknown): Array<string | Send> {
    if (!Array.isArray(raw)) return [];
    const out: Array<string | Send> = [];
    for (const item of raw) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      if (rec["kind"] === "send") {
        out.push(
          new Send(
            String(rec["node"]),
            { ...((rec["payload"] as Record<string, unknown> | undefined) ?? {}) },
            rec["task_id"] ? String(rec["task_id"]) : null,
          ),
        );
      } else if ("node" in rec) {
        out.push(String(rec["node"]));
      }
    }
    return out;
  }

  private extractBaseSnapshots(checkpoint: CheckpointRecord): Map<string, [number, unknown[]]> {
    const snapshots = new Map<string, [number, unknown[]]>();
    for (const [chName, ch] of Object.entries(this.schema.channels)) {
      if (!(ch instanceof DeltaChannel)) continue;
      const rawVal = checkpoint.state[chName];
      if (
        rawVal &&
        typeof rawVal === "object" &&
        !Array.isArray(rawVal) &&
        (rawVal as Record<string, unknown>)["__delta_ref__"] === true
      ) {
        const refObj = rawVal as Record<string, unknown>;
        const baseStep = Number(refObj["base_step"]);
        const baseItems = Array.isArray(refObj["base_snapshot"])
          ? structuredClone(refObj["base_snapshot"] as unknown[])
          : [];
        snapshots.set(chName, [baseStep, baseItems]);
      } else if (Array.isArray(rawVal)) {
        snapshots.set(chName, [checkpoint.step, structuredClone(rawVal)]);
      }
    }
    return snapshots;
  }

  private async reconstructState(options: {
    threadId: string;
    checkpoint: CheckpointRecord;
  }): Promise<Record<string, unknown>> {
    const cleanState: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(options.checkpoint.state)) {
      if (k !== "__meowflow_scheduled_tasks__") {
        cleanState[k] = v;
      }
    }
    const restored = this.schema.restoreFromCheckpoint(cleanState);
    for (const [chName, ch] of Object.entries(this.schema.channels)) {
      if (!(ch instanceof DeltaChannel)) continue;
      const rawVal = restored[chName];
      if (
        rawVal &&
        typeof rawVal === "object" &&
        !Array.isArray(rawVal) &&
        (rawVal as Record<string, unknown>)["__delta_ref__"] === true
      ) {
        const refObj = rawVal as Record<string, unknown>;
        const baseStep = Number(refObj["base_step"]);
        const baseItems = Array.isArray(refObj["base_snapshot"])
          ? (refObj["base_snapshot"] as unknown[])
          : [];
        const deltasWithSteps = await this.runtime.loadDeltas({
          threadId: options.threadId,
          channelName: chName,
          afterStep: baseStep,
        });
        const deltaBatches = deltasWithSteps
          .filter(([stepNum]) => stepNum <= options.checkpoint.step)
          .map(([, items]) => items);
        const snap: DeltaSnapshot = { step: baseStep, items: baseItems };
        restored[chName] = DeltaChannel.reconstructFromDeltas(snap, deltaBatches);
      }
    }
    return restored;
  }

  private async persistCheckpoint(options: {
    threadId: string;
    checkpointId: string;
    parentCheckpointId: string | null;
    step: number;
    state: Record<string, unknown>;
    nextNodes: readonly string[];
    pendingInterrupt: Record<string, unknown> | null;
    generation: number;
    deltaWrites: Record<string, unknown[]>;
    baseSnapshots: Map<string, [number, unknown[]]>;
    scheduledTasks?: readonly ScheduledTask[] | null;
  }): Promise<CheckpointRecord> {
    const serialized = this.schema.serializeForCheckpoint(options.state);
    if (options.scheduledTasks && options.scheduledTasks.length > 0) {
      serialized["__meowflow_scheduled_tasks__"] = CompiledGraph.serializeTasks(
        options.scheduledTasks,
      );
    }
    for (const [chName, ch] of Object.entries(this.schema.channels)) {
      if (!(ch instanceof DeltaChannel)) continue;
      const stepDelta = options.deltaWrites[chName];
      if (stepDelta && stepDelta.length > 0) {
        await this.runtime.appendDelta({
          threadId: options.threadId,
          channelName: chName,
          step: options.step,
          deltaItems: stepDelta,
        });
      }
      if (options.step === 0 || options.step % ch.snapshot_frequency === 0) {
        const rawList = options.state[chName];
        const fullList = Array.isArray(rawList) ? [...rawList] : [];
        options.baseSnapshots.set(chName, [options.step, structuredClone(fullList)]);
        serialized[chName] = fullList;
      } else {
        const [baseStep, baseItems] = options.baseSnapshots.get(chName) ?? [0, []];
        serialized[chName] = {
          __delta_ref__: true,
          base_step: baseStep,
          base_snapshot: structuredClone(baseItems),
        };
      }
    }

    const record = createCheckpointRecord({
      thread_id: options.threadId,
      checkpoint_id: options.checkpointId,
      parent_checkpoint_id: options.parentCheckpointId,
      step: options.step,
      state: serialized,
      next_nodes: options.nextNodes,
      topology_hash: this.topology_hash,
      pending_interrupt: options.pendingInterrupt,
      generation: options.generation,
      created_at_utc: this.env.clock.nowUtc(),
    });
    await this.runtime.saveCheckpointRecord(record);
    return record;
  }

  private resolveNextTasks(options: {
    completedNodes: readonly string[];
    explicitGotos: readonly (string | Send)[];
    state: Record<string, unknown>;
    step: number;
  }): ScheduledTask[] {
    const targets: Array<string | Send> = [...options.explicitGotos];
    if (targets.length === 0) {
      for (const nodeName of options.completedNodes) {
        const condRouter = this.conditionalEdges.get(nodeName);
        if (condRouter) {
          const routed = condRouter(structuredClone(options.state));
          if (typeof routed === "string" || routed instanceof Send) {
            targets.push(routed);
          } else {
            targets.push(...routed);
          }
        } else {
          const staticTargets = this.edges.get(nodeName);
          if (staticTargets) {
            targets.push(...staticTargets);
          }
        }
      }
    }

    const scheduled: ScheduledTask[] = [];
    const seenStatic = new Set<string>();
    for (let idx = 0; idx < targets.length; idx += 1) {
      const target = targets[idx]!;
      if (target instanceof Send) {
        if (target.node === END) continue;
        if (!this.nodes.has(target.node)) {
          throw new Error(`Send targeted unknown node '${target.node}'`);
        }
        const tid =
          target.task_id ??
          `step${options.step}:${target.node}:send_${idx}:${sha256Hex(target.payload).slice(0, 8)}`;
        scheduled.push({
          task_id: tid,
          node_name: target.node,
          send_payload: { ...target.payload },
        });
      } else {
        if (target === END || seenStatic.has(target)) continue;
        if (!this.nodes.has(target)) {
          throw new Error(`Edge targeted unknown node '${target}'`);
        }
        seenStatic.add(target);
        scheduled.push({
          task_id: `step${options.step}:${target}`,
          node_name: target,
          send_payload: null,
        });
      }
    }
    return scheduled;
  }

  public bindTemporalBridge(bridge: TemporalLiveRuntimeBridge): {
    startWorkflow: (options: {
      workflowType: unknown;
      threadId: string;
      inputState?: Record<string, unknown> | null;
    }) => Promise<unknown>;
    signalResume: (options: { threadId: string; resumeCommand: ResumeCommand }) => Promise<void>;
    activityOptions: () => ReturnType<TemporalLiveRuntimeBridge["buildActivityOptions"]>;
    topologyHash: string;
  } {
    return {
      startWorkflow: (opts) =>
        bridge.startWorkflow(
          opts.workflowType,
          {
            thread_id: opts.threadId,
            input_state: opts.inputState ?? {},
            topology_hash: this.topology_hash,
          },
          { workflowId: opts.threadId },
        ),
      signalResume: (opts) =>
        bridge.signalWorkflow({
          workflowId: opts.threadId,
          signalName: "meowflow_hitl_resume",
          payload: { ...opts.resumeCommand },
        }),
      activityOptions: () => bridge.buildActivityOptions(),
      topologyHash: this.topology_hash,
    };
  }

  public async ainvoke(
    inputState: Record<string, unknown> | null = null,
    options: {
      threadId: string;
      ownerId?: string;
      recursionLimit?: number;
      doubleTexting?: DoubleTextingStrategy;
      signal?: AbortSignal | null;
      steerQueue?: string[];
      runtimeContext?: RuntimeContext<unknown> | null;
    },
  ): Promise<GraphRunResult> {
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    const doubleTexting = options.doubleTexting ?? DoubleTextingStrategy.REJECT;

    // FLOW-05: Atomic Double-Texting admission check + reservation under per-thread admission lock!
    let rollbackTarget: string | null = null;
    let rollbackToFresh = false;
    let activeRef: ActiveThreadRun | null = null;

    for (;;) {
      const outcome = await this.getAdmissionLock(options.threadId).runExclusive(
        async (): Promise<{
          reserved: ActiveThreadRun | null;
          waitTarget: ActiveThreadRun | null;
          nextRollback: string | null;
          nextRollbackFresh: boolean;
        }> => {
          const existing = this.activeRuns.get(options.threadId);
          if (existing !== undefined && !existing.done_event.isSet()) {
            if (doubleTexting === DoubleTextingStrategy.REJECT) {
              throw new WorkflowBlockedError(
                `Double texting rejected: thread '${options.threadId}' already running (${existing.run_id})`,
              );
            }
            if (doubleTexting === DoubleTextingStrategy.INTERRUPT) {
              existing.cancel_event.set();
              return {
                reserved: null,
                waitTarget: existing,
                nextRollback: rollbackTarget,
                nextRollbackFresh: rollbackToFresh,
              };
            }
            if (doubleTexting === DoubleTextingStrategy.ROLLBACK) {
              existing.cancel_event.set();
              return {
                reserved: null,
                waitTarget: existing,
                nextRollback: existing.rollback_checkpoint_id,
                nextRollbackFresh: existing.rollback_checkpoint_id === null,
              };
            }
            return {
              reserved: null,
              waitTarget: existing,
              nextRollback: rollbackTarget,
              nextRollbackFresh: rollbackToFresh,
            };
          }
          const created: ActiveThreadRun = {
            run_id: this.env.id_gen.nextId("run"),
            cancel_event: new AsyncEvent(),
            done_event: new AsyncEvent(),
            rollback_checkpoint_id: rollbackTarget,
          };
          this.activeRuns.set(options.threadId, created);
          return {
            reserved: created,
            waitTarget: null,
            nextRollback: rollbackTarget,
            nextRollbackFresh: rollbackToFresh,
          };
        },
      );
      rollbackTarget = outcome.nextRollback;
      rollbackToFresh = outcome.nextRollbackFresh;
      if (outcome.reserved !== null) {
        activeRef = outcome.reserved;
        break;
      }
      if (outcome.waitTarget !== null) {
        await outcome.waitTarget.done_event.wait();
      }
    }

    if (activeRef === null) {
      throw new WorkflowBlockedError(`Failed to acquire run slot for thread '${options.threadId}'`);
    }
    try {
      return await this.getLock(options.threadId).runExclusive(async () => {
        const [blocked, reason] = await this.runtime.isLineageBlocked({
          threadId: options.threadId,
        });
        if (blocked) {
          throw new WorkflowBlockedError(`Thread '${options.threadId}' lineage blocked: ${reason}`);
        }
        this.effect_ledger.assertSafeToAdvance(options.threadId);

        const latest = rollbackToFresh
          ? null
          : rollbackTarget
            ? await this.runtime.loadCheckpointRecord({
                threadId: options.threadId,
                checkpointId: rollbackTarget,
              })
            : await this.runtime.loadLatestRecord({ threadId: options.threadId });

        if (
          !rollbackToFresh &&
          rollbackTarget === null &&
          latest !== null &&
          latest.next_nodes.length > 0 &&
          latest.pending_interrupt === null
        ) {
          let state = await this.reconstructState({
            threadId: options.threadId,
            checkpoint: latest,
          });
          if (inputState) {
            const writes: Record<string, unknown[]> = {};
            for (const [k, v] of Object.entries(inputState)) writes[k] = [v];
            state = this.schema.applyWrites(state, writes);
          }
          const startTasks = CompiledGraph.deserializeTasks(latest);
          return this.executeLoop({
            threadId: options.threadId,
            ownerId,
            state,
            tasks: startTasks,
            startStep: latest.step,
            parentCheckpointId: latest.checkpoint_id,
            recursionLimit,
            resumeCommand: null,
            recoverCheckpointId: latest.checkpoint_id,
            preReservedActive: activeRef,
            initialBaseSnapshots: this.extractBaseSnapshots(latest),
            signal: options.signal ?? null,
            steerQueue: options.steerQueue,
            runtimeContext: options.runtimeContext ?? null,
          });
        }

        const baseState =
          latest !== null
            ? await this.reconstructState({ threadId: options.threadId, checkpoint: latest })
            : this.schema.initialState();
        let state = baseState;
        if (inputState) {
          const writes: Record<string, unknown[]> = {};
          for (const [k, v] of Object.entries(inputState)) writes[k] = [v];
          state = this.schema.applyWrites(baseState, writes);
        }
        const initialStep = latest !== null ? latest.step + 1 : 0;
        const startTasks = this.resolveNextTasks({
          completedNodes: [START],
          explicitGotos: [],
          state,
          step: initialStep,
        });
        return this.executeLoop({
          threadId: options.threadId,
          ownerId,
          state,
          tasks: startTasks,
          startStep: initialStep,
          parentCheckpointId: latest ? latest.checkpoint_id : null,
          recursionLimit,
          resumeCommand: null,
          recoverCheckpointId: null,
          preReservedActive: activeRef,
          initialBaseSnapshots: latest ? this.extractBaseSnapshots(latest) : undefined,
          signal: options.signal ?? null,
          steerQueue: options.steerQueue,
          runtimeContext: options.runtimeContext ?? null,
        });
      });
    } catch (err) {
      activeRef.done_event.set();
      if (this.activeRuns.get(options.threadId) === activeRef) {
        this.activeRuns.delete(options.threadId);
      }
      throw err;
    }
  }

  public async aresume(
    resumeCommand: ResumeCommand,
    options: {
      threadId: string;
      ownerId?: string;
      recursionLimit?: number;
      signal?: AbortSignal | null;
      steerQueue?: string[];
    },
  ): Promise<GraphRunResult> {
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    return this.getLock(options.threadId).runExclusive(async () => {
      const [blocked, reason] = await this.runtime.isLineageBlocked({
        threadId: options.threadId,
      });
      if (blocked) {
        throw new WorkflowBlockedError(`Thread '${options.threadId}' lineage blocked: ${reason}`);
      }
      this.effect_ledger.assertSafeToAdvance(options.threadId);

      const latest = await this.runtime.loadLatestRecord({ threadId: options.threadId });
      if (latest === null || latest.pending_interrupt === null) {
        throw new WorkflowBlockedError(
          `Thread '${options.threadId}' has no pending interrupt to resume`,
        );
      }

      const rawParallel = latest.pending_interrupt["parallel_interrupts"];
      const parallelList = Array.isArray(rawParallel)
        ? (rawParallel as Array<Record<string, unknown>>)
        : [];
      const matchedEntry =
        parallelList.find((item) => item["ticket_id"] === resumeCommand.ticket_id) ??
        (latest.pending_interrupt["ticket_id"] === resumeCommand.ticket_id
          ? latest.pending_interrupt
          : null);
      if (matchedEntry === null) {
        throw new WorkflowBlockedError(
          `Resume ticket mismatch: expected ${String(latest.pending_interrupt["ticket_id"])}, ` +
            `got ${resumeCommand.ticket_id}`,
        );
      }

      const state = await this.reconstructState({
        threadId: options.threadId,
        checkpoint: latest,
      });
      const gateNode = String(matchedEntry["node_name"]);
      const matchedTaskId =
        typeof matchedEntry["task_id"] === "string"
          ? matchedEntry["task_id"]
          : `step${latest.step}:${gateNode}`;

      const scheduledFromCp = CompiledGraph.deserializeTasks(latest);
      const matchedTask: ScheduledTask =
        scheduledFromCp.find((t) => t.task_id === matchedTaskId) ?? {
          task_id: matchedTaskId,
          node_name: gateNode,
          send_payload: null,
        };
      const otherPendingInterrupts = parallelList
        .filter((item) => item["ticket_id"] !== resumeCommand.ticket_id)
        .map((item) => structuredClone(item));
      const deferredTasks: ScheduledTask[] = otherPendingInterrupts.map((item) => {
        const entryNode = String(item["node_name"]);
        const entryTaskId =
          typeof item["task_id"] === "string" ? item["task_id"] : `step${latest.step}:${entryNode}`;
        return (
          scheduledFromCp.find((t) => t.task_id === entryTaskId) ?? {
            task_id: entryTaskId,
            node_name: entryNode,
            send_payload: null,
          }
        );
      });

      const rawSiblings = latest.pending_interrupt["sibling_completed_nodes"];
      const siblingCompleted = Array.isArray(rawSiblings) ? rawSiblings.map(String) : [];
      const siblingGotos = CompiledGraph.deserializeGotos(
        latest.pending_interrupt["sibling_gotos"],
      );

      const preReservedActive = await this.getAdmissionLock(options.threadId).runExclusive(
        async () => {
          const running = this.activeRuns.get(options.threadId);
          if (running !== undefined) {
            throw new WorkflowBlockedError(
              `Double texting rejected: thread '${options.threadId}' is actively running.`,
            );
          }
          const reserved: ActiveThreadRun = {
            run_id: this.env.id_gen.nextId("run"),
            cancel_event: new AsyncEvent(),
            done_event: new AsyncEvent(),
            rollback_checkpoint_id: latest.checkpoint_id,
          };
          this.activeRuns.set(options.threadId, reserved);
          return reserved;
        },
      );

      return this.executeLoop({
        threadId: options.threadId,
        ownerId,
        state,
        tasks: [matchedTask],
        startStep: latest.step,
        parentCheckpointId: latest.checkpoint_id,
        recursionLimit,
        resumeCommand,
        resumeTargetTaskId: matchedTaskId,
        recoverCheckpointId: null,
        preReservedActive,
        carriedCompletedNodes: siblingCompleted,
        carriedGotos: siblingGotos,
        carriedPendingInterrupts: otherPendingInterrupts,
        carriedDeferredTasks: deferredTasks,
        initialBaseSnapshots: this.extractBaseSnapshots(latest),
        signal: options.signal ?? null,
        steerQueue: options.steerQueue,
      });
    });
  }

  public async atimeTravel(options: {
    threadId: string;
    checkpointId: string;
    statePatch?: Record<string, unknown> | null;
    ownerId?: string;
    recursionLimit?: number;
  }): Promise<GraphRunResult> {
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    return this.getLock(options.threadId).runExclusive(async () => {
      const [blocked] = await this.runtime.isLineageBlocked({ threadId: options.threadId });
      this.effect_ledger.assertSafeToAdvance(options.threadId);
      const record = await this.runtime.loadCheckpointRecord({
        threadId: options.threadId,
        checkpointId: options.checkpointId,
      });
      if (record === null) {
        throw new Error(
          `Checkpoint '${options.checkpointId}' not found in thread '${options.threadId}'`,
        );
      }
      TimeTravelGuard.assertTimeTravelMatchesSnapshot({
        currentTopologyHash: this.topology_hash,
        snapshotTopologyHash: record.topology_hash,
        lineageBlocked: blocked,
        threadId: options.threadId,
      });

      let state = await this.reconstructState({ threadId: options.threadId, checkpoint: record });
      if (options.statePatch) {
        const writes: Record<string, unknown[]> = {};
        for (const [k, v] of Object.entries(options.statePatch)) writes[k] = [v];
        state = this.schema.applyWrites(state, writes);
      }
      const deserializedTasks = CompiledGraph.deserializeTasks(record);
      const startTasks: ScheduledTask[] =
        deserializedTasks.length > 0
          ? deserializedTasks
          : record.next_nodes.length > 0
            ? record.next_nodes.map((n) => ({
                task_id: `step${record.step + 1}:${n}`,
                node_name: n,
                send_payload: null,
              }))
            : this.resolveNextTasks({
                completedNodes: [START],
                explicitGotos: [],
                state,
                step: record.step + 1,
              });
      const preReservedActive = await this.getAdmissionLock(options.threadId).runExclusive(
        async () => {
          const running = this.activeRuns.get(options.threadId);
          if (running !== undefined) {
            throw new WorkflowBlockedError(
              `Double texting rejected: thread '${options.threadId}' is actively running.`,
            );
          }
          const reserved: ActiveThreadRun = {
            run_id: this.env.id_gen.nextId("run"),
            cancel_event: new AsyncEvent(),
            done_event: new AsyncEvent(),
            rollback_checkpoint_id: record.checkpoint_id,
          };
          this.activeRuns.set(options.threadId, reserved);
          return reserved;
        },
      );
      return this.executeLoop({
        threadId: options.threadId,
        ownerId,
        state,
        tasks: startTasks,
        startStep: record.step + 1,
        parentCheckpointId: record.checkpoint_id,
        recursionLimit,
        resumeCommand: null,
        recoverCheckpointId: null,
        preReservedActive,
        initialBaseSnapshots: this.extractBaseSnapshots(record),
      });
    });
  }

  public async afork(options: {
    sourceThreadId: string;
    targetThreadId: string;
    upToCheckpointId?: string | null;
  }): Promise<string> {
    this.effect_ledger.assertSafeToAdvance(options.sourceThreadId);
    return this.runtime.copyThread({
      sourceThreadId: options.sourceThreadId,
      targetThreadId: options.targetThreadId,
      upToCheckpointId: options.upToCheckpointId ?? null,
    });
  }

  private async executeLoop(options: {
    threadId: string;
    ownerId: string;
    state: Record<string, unknown>;
    tasks: ScheduledTask[];
    startStep: number;
    parentCheckpointId: string | null;
    recursionLimit: number;
    resumeCommand: ResumeCommand | null;
    resumeTargetTaskId?: string | null;
    recoverCheckpointId: string | null;
    preReservedActive?: ActiveThreadRun | null;
    carriedCompletedNodes?: readonly string[] | null;
    carriedGotos?: readonly (string | Send)[] | null;
    carriedPendingInterrupts?: readonly Record<string, unknown>[] | null;
    carriedDeferredTasks?: readonly ScheduledTask[] | null;
    initialBaseSnapshots?: Map<string, [number, unknown[]]>;
    signal?: AbortSignal | null;
    steerQueue?: string[];
    runtimeContext?: RuntimeContext<unknown> | null;
  }): Promise<GraphRunResult> {
    let active: ActiveThreadRun;
    if (options.preReservedActive) {
      active = options.preReservedActive;
      active.rollback_checkpoint_id = options.parentCheckpointId;
    } else {
      active = {
        run_id: this.env.id_gen.nextId("run"),
        cancel_event: new AsyncEvent(),
        done_event: new AsyncEvent(),
        rollback_checkpoint_id: options.parentCheckpointId,
      };
      this.activeRuns.set(options.threadId, active);
    }
    const runId = active.run_id;
    const generation = this.generationFence.acquire({
      threadId: options.threadId,
      ownerId: options.ownerId,
    });

    const events: RunEvent[] = [];
    const baseSnapshots = new Map<string, [number, unknown[]]>(
      options.initialBaseSnapshots ?? [],
    );
    let currentCpId = options.parentCheckpointId ?? this.env.id_gen.nextId("cp");
    let state = options.state;
    let tasks = options.tasks;
    let step = options.startStep;
    let pendingResume = options.resumeCommand;
    let pendingResumeTaskId = options.resumeTargetTaskId ?? null;
    let recoverCpId = options.recoverCheckpointId;
    let pendingCarriedNodes = [...(options.carriedCompletedNodes ?? [])];
    let pendingCarriedGotos = [...(options.carriedGotos ?? [])];
    let pendingCarriedInterrupts = (options.carriedPendingInterrupts ?? []).map((item) =>
      structuredClone(item),
    );
    let pendingCarriedDeferredTasks = [...(options.carriedDeferredTasks ?? [])];
    const deferredFanInQueue = new Map<string, ScheduledTask>();
    let stepsExecuted = 0;

    try {
      if (options.parentCheckpointId === null) {
        if (active.cancel_event.isSet() || options.signal?.aborted) {
          return {
            thread_id: options.threadId,
            run_id: runId,
            status: "aborted",
            step,
            checkpoint_id: currentCpId,
            state: structuredClone(state),
            pending_interrupt: null,
            events,
          };
        }
        await this.persistCheckpoint({
          threadId: options.threadId,
          checkpointId: currentCpId,
          parentCheckpointId: null,
          step,
          state,
          nextNodes: tasks.map((t) => t.node_name),
          pendingInterrupt: null,
          generation,
          deltaWrites: {},
          baseSnapshots,
          scheduledTasks: tasks,
        });
      }

      const pendingDeltaWrites: Record<string, unknown[]> = {};
      const mergeIntoPendingDeltas = (stepDeltas: Record<string, unknown[]>): void => {
        for (const [chName, items] of Object.entries(stepDeltas)) {
          if (items.length === 0) continue;
          const bucket = pendingDeltaWrites[chName] ?? [];
          bucket.push(...items);
          pendingDeltaWrites[chName] = bucket;
        }
      };
      const drainPendingDeltas = (): Record<string, unknown[]> => {
        const snapshot: Record<string, unknown[]> = {};
        for (const [chName, items] of Object.entries(pendingDeltaWrites)) {
          snapshot[chName] = items;
          delete pendingDeltaWrites[chName];
        }
        return snapshot;
      };

      while (tasks.length > 0) {
        if (active.cancel_event.isSet() || options.signal?.aborted) {
          return {
            thread_id: options.threadId,
            run_id: runId,
            status: "aborted",
            step,
            checkpoint_id: currentCpId,
            state: structuredClone(state),
            pending_interrupt: null,
            events,
          };
        }
        if (stepsExecuted >= options.recursionLimit) {
          throw new MeowFlowError(
            `Graph exceeded recursion_limit=${options.recursionLimit} on thread '${options.threadId}'`,
            {
              errorCode: "RECURSION_LIMIT_EXCEEDED",
              hint: "Inspect cyclic edges or increase recursion_limit intentionally.",
            },
          );
        }

        // Renew generation lease across long-running supersteps (also asserts lease validity)
        this.generationFence.renew({
          threadId: options.threadId,
          ownerId: options.ownerId,
          generation,
        });

        const stepAnchorCp = recoverCpId ?? currentCpId;
        const priorByTask = new Map<string, PendingWriteRecord>();
        if (recoverCpId !== null) {
          const priorWrites = await this.runtime.loadWrites({
            threadId: options.threadId,
            checkpointId: recoverCpId,
          });
          for (const w of priorWrites) {
            priorByTask.set(w.task_id, w);
          }
          recoverCpId = null;
        }

        const stepNum = step;
        const resCmd = pendingResume;
        const resTargetTask = pendingResumeTaskId;
        const stepState = state;
        pendingResume = null;
        pendingResumeTaskId = null;

        const runSingle = async (
          task: ScheduledTask,
        ): Promise<[ScheduledTask, Record<string, unknown>, Array<string | Send>]> => {
          const cached = priorByTask.get(task.task_id);
          if (cached !== undefined) {
            const cachedPayload = structuredClone(cached.writes);
            const rawGotos = cachedPayload["__meowflow_gotos__"];
            delete cachedPayload["__meowflow_gotos__"];
            return [task, cachedPayload, CompiledGraph.deserializeGotos(rawGotos)];
          }

          const nodeFn = this.nodes.get(task.node_name)!;
          const taskResumeCmd =
            resCmd !== null && (resTargetTask === null || resTargetTask === task.task_id)
              ? resCmd
              : null;
          const ctx = new NodeContext({
            threadId: options.threadId,
            runId,
            step: stepNum,
            generation,
            nodeName: task.node_name,
            taskId: task.task_id,
            env: this.env,
            runtime: this.runtime,
            effectLedger: this.effect_ledger,
            runtimeContext: options.runtimeContext ?? null,
            resumeCommand: taskResumeCmd,
            sendPayload: task.send_payload,
            signal: options.signal ?? null,
            steerQueue: options.steerQueue,
            events,
          });
          ctx.emitEvent("node_started", { step: stepNum });
          const out = await nodeFn(structuredClone(stepState), ctx);

          let writes: Record<string, unknown> = {};
          let gotos: Array<string | Send> = [];
          if (out instanceof Command) {
            writes = { ...out.update };
            if (typeof out.goto === "string") {
              gotos = [out.goto];
            } else if (Array.isArray(out.goto)) {
              gotos = [...out.goto];
            }
          } else if (out && typeof out === "object") {
            writes = { ...out };
          }

          const persistedWrites = structuredClone(writes);
          if (gotos.length > 0) {
            persistedWrites["__meowflow_gotos__"] = CompiledGraph.serializeGotos(gotos);
          }
          if (active.cancel_event.isSet() || options.signal?.aborted) {
            return [task, writes, gotos];
          }
          this.generationFence.renew({
            threadId: options.threadId,
            ownerId: options.ownerId,
            generation,
          });
          await this.runtime.putWrites(
            createPendingWriteRecord({
              thread_id: options.threadId,
              checkpoint_id: stepAnchorCp,
              task_id: task.task_id,
              node_name: task.node_name,
              writes: persistedWrites,
              created_at_utc: this.env.clock.nowUtc(),
            }),
          );
          ctx.emitEvent("node_completed", { step: stepNum });
          return [task, writes, gotos];
        };

        const settled = await Promise.allSettled(tasks.map((t) => runSingle(t)));

        const interruptHits: Array<[ScheduledTask, InterruptSignal]> = [];
        let subgraphAborted = false;
        let firstError: unknown = null;
        const writesByChannel: Record<string, unknown[]> = {};
        const deltaWrites: Record<string, unknown[]> = {};
        const explicitGotos: Array<string | Send> = [];
        const completedNodes: string[] = [];

        for (let i = 0; i < tasks.length; i += 1) {
          const taskObj = tasks[i]!;
          const outcome = settled[i]!;
          if (outcome.status === "rejected") {
            if (outcome.reason instanceof InterruptSignal) {
              interruptHits.push([taskObj, outcome.reason]);
            } else if (outcome.reason instanceof SubgraphAbortedSignal) {
              subgraphAborted = true;
            } else if (firstError === null) {
              firstError = outcome.reason;
            }
          } else {
            const [doneTask, nodeWrites, nodeGotos] = outcome.value;
            completedNodes.push(doneTask.node_name);
            explicitGotos.push(...nodeGotos);
            for (const [chName, val] of Object.entries(nodeWrites)) {
              const bucket = writesByChannel[chName] ?? [];
              bucket.push(val);
              writesByChannel[chName] = bucket;
              if (this.schema.channels[chName] instanceof DeltaChannel) {
                const dBucket = deltaWrites[chName] ?? [];
                if (val instanceof Overwrite) {
                  dBucket.push({ __overwrite__: true, value: structuredClone(val.value) });
                } else {
                  const batch = Array.isArray(val) ? val : [val];
                  dBucket.push(...batch);
                }
                deltaWrites[chName] = dBucket;
              }
            }
          }
        }

        if (firstError !== null) {
          throw firstError;
        }

        if (subgraphAborted || active.cancel_event.isSet() || options.signal?.aborted) {
          const abortedState =
            Object.keys(writesByChannel).length > 0
              ? this.schema.applyWrites(state, writesByChannel)
              : state;
          return {
            thread_id: options.threadId,
            run_id: runId,
            status: "aborted",
            step,
            checkpoint_id: currentCpId,
            state: structuredClone(abortedState),
            pending_interrupt: null,
            events,
          };
        }

        const newParallelEntries = interruptHits.map(([task, sig]) => {
          const meta = extractInterruptToolMeta(task.node_name, sig.payload);
          return {
            ticket_id: sig.ticket_id,
            action_digest: sig.action_digest,
            node_name: task.node_name,
            task_id: task.task_id,
            tool_name: meta.tool_name,
            args: meta.args,
            payload: sig.payload,
          };
        });
        const allParallelEntries: Array<Record<string, unknown>> = [
          ...newParallelEntries,
          ...pendingCarriedInterrupts,
        ];
        const allRemainingTasks: ScheduledTask[] = [
          ...interruptHits.map(([task]) => task),
          ...pendingCarriedDeferredTasks,
        ];

        if (allParallelEntries.length > 0) {
          // FLOW-01 + P1: Preserve completed sibling writes AND unrelated parallel interrupts
          // without re-executing unrelated interrupted nodes or overwriting peer tickets!
          this.generationFence.renew({
            threadId: options.threadId,
            ownerId: options.ownerId,
            generation,
          });
          const primaryEntry = allParallelEntries[0]!;
          const primaryPayload =
            primaryEntry["payload"] &&
            typeof primaryEntry["payload"] === "object" &&
            !Array.isArray(primaryEntry["payload"])
              ? (primaryEntry["payload"] as Record<string, unknown>)
              : {};
          const primaryMeta = extractInterruptToolMeta(
            String(primaryEntry["node_name"] ?? ""),
            primaryPayload,
          );
          const interruptedState =
            Object.keys(writesByChannel).length > 0
              ? this.schema.applyWrites(state, writesByChannel)
              : state;
          const interruptCp = this.env.id_gen.nextId("cp");
          const mergedSiblings = [...pendingCarriedNodes, ...completedNodes];
          const mergedSiblingGotos = [...pendingCarriedGotos, ...explicitGotos];
          const pendingInt: Record<string, unknown> = {
            ticket_id: primaryEntry["ticket_id"],
            action_digest: primaryEntry["action_digest"],
            node_name: primaryEntry["node_name"],
            task_id: primaryEntry["task_id"],
            tool_name: primaryEntry["tool_name"] ?? primaryMeta.tool_name,
            args: primaryEntry["args"] ?? primaryMeta.args,
            payload: primaryPayload,
            parallel_interrupts: allParallelEntries,
            sibling_completed_nodes: mergedSiblings,
            sibling_gotos: CompiledGraph.serializeGotos(mergedSiblingGotos),
          };
          pendingCarriedInterrupts = [];
          pendingCarriedDeferredTasks = [];
          mergeIntoPendingDeltas(deltaWrites);
          await this.persistCheckpoint({
            threadId: options.threadId,
            checkpointId: interruptCp,
            parentCheckpointId: currentCpId,
            step,
            state: interruptedState,
            nextNodes: allRemainingTasks.map((t) => t.node_name),
            pendingInterrupt: pendingInt,
            generation,
            deltaWrites: drainPendingDeltas(),
            baseSnapshots,
            scheduledTasks: allRemainingTasks,
          });
          return {
            thread_id: options.threadId,
            run_id: runId,
            status: "interrupted",
            step,
            checkpoint_id: interruptCp,
            state: structuredClone(interruptedState),
            pending_interrupt: pendingInt,
            events,
          };
        }

        this.generationFence.renew({
          threadId: options.threadId,
          ownerId: options.ownerId,
          generation,
        });

        state = this.schema.applyWrites(state, writesByChannel);
        let mergedCompleted = completedNodes;
        if (pendingCarriedNodes.length > 0) {
          mergedCompleted = [...pendingCarriedNodes, ...completedNodes];
          pendingCarriedNodes = [];
        }
        let mergedGotos = explicitGotos;
        if (pendingCarriedGotos.length > 0) {
          mergedGotos = [...pendingCarriedGotos, ...explicitGotos];
          pendingCarriedGotos = [];
        }
        step += 1;
        stepsExecuted += 1;
        const resolvedNext = this.resolveNextTasks({
          completedNodes: mergedCompleted,
          explicitGotos: mergedGotos,
          state,
          step,
        });
        const immediateTasks: ScheduledTask[] = [];
        for (const t of resolvedNext) {
          if (this.deferredNodes.has(t.node_name)) {
            if (!deferredFanInQueue.has(t.node_name)) {
              deferredFanInQueue.set(t.node_name, t);
            }
          } else {
            immediateTasks.push(t);
          }
        }
        let nextTasks: ScheduledTask[];
        if (immediateTasks.length > 0) {
          nextTasks = immediateTasks;
        } else if (deferredFanInQueue.size > 0) {
          nextTasks = [...deferredFanInQueue.values()];
          deferredFanInQueue.clear();
        } else {
          nextTasks = [];
        }
        state = this.schema.finalizeSuperstep(state);

        mergeIntoPendingDeltas(deltaWrites);
        const nextCpId = this.env.id_gen.nextId("cp");
        if (this.durability !== DurabilityMode.EXIT || nextTasks.length === 0) {
          await this.persistCheckpoint({
            threadId: options.threadId,
            checkpointId: nextCpId,
            parentCheckpointId: currentCpId,
            step,
            state,
            nextNodes: nextTasks.map((t) => t.node_name),
            pendingInterrupt: null,
            generation,
            deltaWrites: drainPendingDeltas(),
            baseSnapshots,
            scheduledTasks: nextTasks,
          });
          currentCpId = nextCpId;
        }
        tasks = nextTasks;
      }

      return {
        thread_id: options.threadId,
        run_id: runId,
        status: "completed",
        step,
        checkpoint_id: currentCpId,
        state: structuredClone(state),
        pending_interrupt: null,
        events,
      };
    } finally {
      this.generationFence.release({
        threadId: options.threadId,
        ownerId: options.ownerId,
        generation,
      });
      active.done_event.set();
      if (this.activeRuns.get(options.threadId) === active) {
        this.activeRuns.delete(options.threadId);
      }
    }
  }
}

const STEP_REGISTRY = new WeakMap<NodeFn, string>();

export function step(name: string, fn: NodeFn): NodeFn {
  STEP_REGISTRY.set(fn, name);
  return fn;
}

export function workflow(
  steps: readonly NodeFn[],
  options: {
    schema: StateSchema;
    runtime?: DurableExecutionBackend | null;
    env?: DeterministicEnv | null;
    durability?: DurabilityMode;
  },
): CompiledGraph {
  if (steps.length === 0) {
    throw new Error("workflow() requires at least one step function");
  }
  const graph = new StateGraph(options.schema);
  let prev = START;
  for (let idx = 0; idx < steps.length; idx += 1) {
    const fn = steps[idx]!;
    const stepName = STEP_REGISTRY.get(fn) ?? (fn.name || `step_${idx}`);
    graph.addNode(stepName, fn);
    graph.addEdge(prev, stepName);
    prev = stepName;
  }
  graph.addEdge(prev, END);
  return graph.compile({
    runtime: options.runtime,
    env: options.env,
    durability: options.durability,
  });
}
