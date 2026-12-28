/**
 * Pregel Superstep StateGraph & CompiledGraph core engine (delegating primitives, policies & runtime).
 */

import { assertProductionDurableStore } from "@meowai/core";

import { MeowFlowError, TransientInfraError, WorkflowBlockedError } from "../domain/errors.js";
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
import type { TemporalLiveRuntimeBridge } from "./durable/temporal-adapter.js";
import { EffectLedger, GenerationFence } from "./fencing.js";
import { InterruptSignal, type ResumeCommand, TimeTravelGuard } from "./hitl.js";
import { type GraphNodeMiddleware, runNodeWithMiddlewares } from "./middleware.js";
import {
  InMemoryNodeCache,
  type NodeCacheBackend,
  type NodeCachePolicy,
  type NodeRetryPolicy,
  type NodeTimeoutPolicy,
} from "./policies.js";
import {
  Command,
  DoubleTextingStrategy,
  END,
  type GraphLintIssue,
  type GraphRunResult,
  ParentCommandSignal,
  type RouterFn,
  START,
  Send,
} from "./primitives.js";
import { NodeContext, type NodeFn, type NodeOutput, RuntimeContext } from "./runtime.js";
import { DeltaChannel, type DeltaSnapshot, Overwrite, RemoveItem, type StateSchema } from "./state.js";

export {
  Command,
  DoubleTextingStrategy,
  END,
  InMemoryNodeCache,
  NodeContext,
  ParentCommandSignal,
  RuntimeContext,
  START,
  Send,
};
export { NodeCachePolicy, NodeRetryPolicy, NodeTimeoutPolicy } from "./policies.js";
export type {
  GraphLintIssue,
  GraphRunResult,
  NodeCacheBackend,
  NodeFn,
  NodeOutput,
  RouterFn,
};

class SubgraphAbortedSignal extends Error {
  public constructor() {
    super("Subgraph execution aborted");
    this.name = "SubgraphAbortedSignal";
  }
}

const MAX_GRAPH_THREAD_LOCKS = 10_000;
const INTERNAL_STATE_KEYS = new Set<string>([
  "__meowflow_scheduled_tasks__",
  "__meowflow_deferred_tasks__",
  "__meowflow_join_barriers__",
]);

function encodeWriteVal(v: unknown): unknown {
  if (v instanceof Overwrite) {
    return { __overwrite__: true, value: structuredClone(v.value) };
  }
  if (v instanceof RemoveItem) {
    return { __remove__: true, item_id: v.item_id };
  }
  if (Array.isArray(v)) {
    return v.map((item) => encodeWriteVal(item));
  }
  return structuredClone(v);
}

function decodeWriteVal(v: unknown): unknown {
  if (v && typeof v === "object" && !Array.isArray(v)) {
    const rec = v as Record<string, unknown>;
    if (rec["__overwrite__"] === true && "value" in rec) {
      return new Overwrite(structuredClone(rec["value"]));
    }
    if (rec["__remove__"] === true && "item_id" in rec) {
      return new RemoveItem(String(rec["item_id"]));
    }
    return structuredClone(rec);
  }
  if (Array.isArray(v)) {
    return v.map((item) => decodeWriteVal(item));
  }
  return structuredClone(v);
}

function joinKey(sources: ReadonlySet<string>, target: string): string {
  return `${[...sources].sort().join(",")}->${target}`;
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

class AsyncSemaphore {
  private available: number;
  private readonly waiters: Array<() => void> = [];

  public constructor(limit: number) {
    if (!Number.isFinite(limit) || !Number.isSafeInteger(limit) || limit < 1) {
      throw new RangeError(`AsyncSemaphore limit must be a safe integer >= 1, got ${String(limit)}`);
    }
    this.available = limit;
  }

  public async run<T>(fn: () => Promise<T>): Promise<T> {
    if (this.available > 0) {
      this.available -= 1;
    } else {
      await new Promise<void>((resolve) => {
        this.waiters.push(resolve);
      });
    }
    try {
      return await fn();
    } finally {
      const next = this.waiters.shift();
      if (next) {
        next();
      } else {
        this.available += 1;
      }
    }
  }
}

async function runWithTimeout<T>(promise: Promise<T>, timeoutSeconds: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutMs = Math.max(1, Math.floor(timeoutSeconds * 1000));
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`Node timed out after ${timeoutSeconds}s`);
      err.name = "TimeoutError";
      reject(err);
    }, timeoutMs);
  });
  try {
    return await Promise.race([promise, timeoutPromise]);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

interface ActiveThreadRun {
  readonly run_id: string;
  readonly cancel_event: AsyncEvent;
  readonly done_event: AsyncEvent;
  rollback_checkpoint_id: string | null;
  initial_input_state: Record<string, unknown> | null;
}

interface ScheduledTask {
  readonly task_id: string;
  readonly node_name: string;
  readonly send_payload: Record<string, unknown> | null;
}

function mergeRollbackInputs(
  priorInputs: readonly Record<string, unknown>[],
  incoming: Record<string, unknown> | null,
): Record<string, unknown> | null {
  if (priorInputs.length === 0) {
    return incoming ? structuredClone(incoming) : null;
  }
  const combined: Record<string, unknown> = {};
  const applyRecord = (rec: Record<string, unknown>): void => {
    for (const [k, v] of Object.entries(rec)) {
      const existing = combined[k];
      if (typeof existing === "string" && typeof v === "string") {
        combined[k] = `${existing}\n${v}`;
      } else if (Array.isArray(existing) && Array.isArray(v)) {
        combined[k] = [...existing, ...structuredClone(v)];
      } else {
        combined[k] = structuredClone(v);
      }
    }
  };
  for (const prior of priorInputs) {
    applyRecord(prior);
  }
  if (incoming !== null) {
    applyRecord(incoming);
  }
  return combined;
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
  private readonly _schema: StateSchema;
  private readonly _nodes = new Map<string, NodeFn>();
  private readonly deferredNodes = new Set<string>();
  private readonly edges = new Map<string, string[]>();
  private readonly joinEdges: Array<[ReadonlySet<string>, string]> = [];
  private readonly conditionalEdges = new Map<string, RouterFn>();
  private readonly nodeCaches = new Map<string, NodeCacheBackend>();
  private readonly nodeMiddlewares: GraphNodeMiddleware[] = [];

  public constructor(schema: StateSchema) {
    this._schema = schema;
  }

  public useMiddleware(middleware: GraphNodeMiddleware): this {
    this.nodeMiddlewares.push(middleware);
    return this;
  }

  public get schema(): StateSchema {
    return this._schema;
  }

  public get nodes(): ReadonlyMap<string, NodeFn> {
    return new Map(this._nodes);
  }

  public addNode(
    name: string,
    fn: NodeFn,
    options: {
      defer?: boolean;
      retryPolicy?: NodeRetryPolicy | null;
      timeoutPolicy?: NodeTimeoutPolicy | null;
      cachePolicy?: NodeCachePolicy | null;
    } = {},
  ): this {
    if (name === START || name === END) {
      throw new Error(`Reserved node name '${name}'`);
    }
    if (this._nodes.has(name)) {
      throw new Error(`Node '${name}' already registered`);
    }
    if (options.defer) {
      this.deferredNodes.add(name);
    }
    const retryPolicy = options.retryPolicy ?? null;
    const timeoutPolicy = options.timeoutPolicy ?? null;
    const cachePolicy = options.cachePolicy ?? null;
    if (retryPolicy === null && timeoutPolicy === null && cachePolicy === null) {
      this._nodes.set(name, fn);
      return this;
    }

    let cacheBackend = cachePolicy?.backend ?? this.nodeCaches.get(name);
    if (!cacheBackend) {
      cacheBackend = new InMemoryNodeCache();
      this.nodeCaches.set(name, cacheBackend);
    }

    const governedNode: NodeFn = async (state, ctx) => {
      let cacheKey: string | null = null;
      if (cachePolicy !== null && cachePolicy.enabled) {
        const keySource = cachePolicy.key_fn ? cachePolicy.key_fn(state) : state;
        cacheKey = sha256Hex(keySource);
        const [hit, cachedVal] = cacheBackend.get(cacheKey, {
          nowMonotonic: ctx.env.clock.monotonicSeconds(),
        });
        if (hit) {
          return cachedVal as NodeOutput;
        }
      }

      const attempts = retryPolicy !== null ? Math.max(1, retryPolicy.max_attempts) : 1;
      for (let attempt = 1; attempt <= attempts; attempt += 1) {
        try {
          const invokePromise = Promise.resolve().then(() => fn(state, ctx));
          const out =
            timeoutPolicy !== null
              ? await runWithTimeout(invokePromise, timeoutPolicy.timeout_seconds)
              : await invokePromise;
          if (cacheKey !== null && cachePolicy !== null) {
            cacheBackend.set(cacheKey, out, {
              nowMonotonic: ctx.env.clock.monotonicSeconds(),
              ttlSeconds: cachePolicy.ttl_seconds,
            });
          }
          return out;
        } catch (err) {
          if (!(err instanceof TransientInfraError) || attempt >= attempts) {
            throw err;
          }
          if (retryPolicy !== null) {
            const delay = retryPolicy.computeDelay(attempt, ctx.env.rng);
            if (delay > 0) {
              await new Promise<void>((resolve) => setTimeout(resolve, Math.ceil(delay * 1000)));
            }
          }
        }
      }
      return {};
    };

    this._nodes.set(name, governedNode);
    return this;
  }

  public addEdge(source: string | readonly string[], target: string): this {
    if (target !== END && !this._nodes.has(target)) {
      throw new Error(`Unknown target node '${target}'`);
    }
    if (typeof source === "string") {
      if (source !== START && !this._nodes.has(source)) {
        throw new Error(`Unknown source node '${source}'`);
      }
      const list = this.edges.get(source) ?? [];
      list.push(target);
      this.edges.set(source, list);
      return this;
    }

    const uniqueSources = [...new Set(source.map(String))];
    if (uniqueSources.length === 0) {
      throw new Error("Multi-source addEdge() requires at least one source node");
    }
    for (const s of uniqueSources) {
      if (s === START || s === END || !this._nodes.has(s)) {
        throw new Error(`Unknown join source node '${s}'`);
      }
    }
    if (uniqueSources.length === 1) {
      const list = this.edges.get(uniqueSources[0]!) ?? [];
      list.push(target);
      this.edges.set(uniqueSources[0]!, list);
      return this;
    }
    this.joinEdges.push([new Set(uniqueSources), target]);
    return this;
  }

  public addConditionalEdges(source: string, router: RouterFn): this {
    if (source !== START && !this._nodes.has(source)) {
      throw new Error(`Unknown source node '${source}'`);
    }
    this.conditionalEdges.set(source, router);
    return this;
  }

  public addSubgraph(
    name: string,
    subgraph: CompiledGraph,
    options: {
      inputMapper?: ((parentState: Record<string, unknown>) => Record<string, unknown>) | null;
      outputMapper?:
        | ((
            parentState: Record<string, unknown>,
            childState: Record<string, unknown>,
          ) => Record<string, unknown>)
        | null;
      checkpointer?: "inherit" | "isolated" | "disabled" | boolean | null;
    } = {},
  ): this {
    const parentChannels = new Set(Object.keys(this._schema.channels));
    const childChannels = new Set(Object.keys(subgraph.schema.channels));

    const effIn =
      options.inputMapper ??
      ((parentState: Record<string, unknown>): Record<string, unknown> => {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(parentState)) {
          if (childChannels.has(k)) out[k] = structuredClone(v);
        }
        return out;
      });
    const effOut =
      options.outputMapper ??
      ((
        _parentState: Record<string, unknown>,
        childState: Record<string, unknown>,
      ): Record<string, unknown> => {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(childState)) {
          if (parentChannels.has(k)) out[k] = structuredClone(v);
        }
        return out;
      });

    let cpMode: "inherit" | "isolated" | "disabled";
    if (options.checkpointer === undefined || options.checkpointer === null || options.checkpointer === "inherit") {
      cpMode = "inherit";
    } else if (options.checkpointer === true || options.checkpointer === "isolated") {
      cpMode = "isolated";
    } else if (options.checkpointer === false || options.checkpointer === "disabled") {
      cpMode = "disabled";
    } else {
      throw new Error(`Unsupported subgraph checkpointer mode: ${String(options.checkpointer)}`);
    }

    const runSubgraph: NodeFn = async (state, ctx) => {
      const subThread = `${ctx.thread_id}::sub::${name}::${ctx.task_id}`;
      let ephemeralRt: SQLiteCheckpointer | null = null;
      let runtimeOverride: DurableExecutionBackend | null = null;
      if (cpMode === "inherit") {
        runtimeOverride = ctx.runtime;
      } else if (cpMode === "disabled") {
        ephemeralRt = new SQLiteCheckpointer(":memory:", { clock: ctx.env.clock });
        runtimeOverride = ephemeralRt;
      }

      let subResult: GraphRunResult;
      try {
        if (ctx.resume_command !== null) {
          if (cpMode === "disabled") {
            throw new WorkflowBlockedError(
              `Cannot resume subgraph '${name}' compiled with checkpointer=false.`,
            );
          }
          subResult = await subgraph.aresume(ctx.resume_command, {
            threadId: subThread,
            signal: ctx.signal,
            steerQueue: ctx.steer_queue,
            runtimeContext: ctx.runtime_context,
            _runtimeOverride: runtimeOverride,
            _allowParentCommand: true,
          });
        } else {
          const childInput = effIn(structuredClone(state));
          subResult = await subgraph.ainvoke(childInput, {
            threadId: subThread,
            signal: ctx.signal,
            steerQueue: ctx.steer_queue,
            runtimeContext: ctx.runtime_context,
            _runtimeOverride: runtimeOverride,
            _allowParentCommand: true,
          });
        }
      } catch (err) {
        if (err instanceof ParentCommandSignal) {
          const mapped = effOut(structuredClone(state), err.child_state);
          return new Command({
            update: { ...mapped, ...structuredClone(err.update) },
            goto: err.goto,
          });
        }
        throw err;
      } finally {
        if (ephemeralRt !== null) {
          ephemeralRt.close();
        }
      }

      if (subResult.status === "aborted") {
        throw new SubgraphAbortedSignal();
      }
      if (subResult.status === "interrupted" && subResult.pending_interrupt !== null) {
        if (cpMode === "disabled") {
          throw new WorkflowBlockedError(
            `Subgraph '${name}' with checkpointer=false cannot pause on interrupt().`,
          );
        }
        const rawVer = subResult.pending_interrupt["assignment_version"];
        const assignmentVersion =
          typeof rawVer === "number" && Number.isFinite(rawVer) ? Math.max(1, Math.trunc(rawVer)) : 1;
        const rawPlanHash = subResult.pending_interrupt["plan_hash"];
        const planHash =
          typeof rawPlanHash === "string" && rawPlanHash.length > 0
            ? rawPlanHash
            : String(subResult.pending_interrupt["action_digest"]);
        const rawParallel =
          subResult.pending_interrupt["parallel_interrupts"] ??
          subResult.pending_interrupt["all_interrupts"];
        const parallelInterrupts = Array.isArray(rawParallel)
          ? (rawParallel as Record<string, unknown>[])
          : null;
        throw new InterruptSignal({
          ticketId: String(subResult.pending_interrupt["ticket_id"]),
          actionDigest: String(subResult.pending_interrupt["action_digest"]),
          assignmentVersion,
          planHash,
          parallelInterrupts,
          payload: {
            ...((subResult.pending_interrupt["payload"] as Record<string, unknown> | undefined) ??
              {}),
          },
        });
      }
      return effOut(structuredClone(state), subResult.state);
    };
    return this.addNode(name, runSubgraph);
  }

  public validate(): GraphLintIssue[] {
    const issues: GraphLintIssue[] = [];
    if (!this.edges.has(START) && !this.conditionalEdges.has(START)) {
      issues.push({
        code: "NO_START_EDGE",
        severity: "error",
        node: START,
        message: "StateGraph must define at least one edge or conditional edge from START.",
      });
      return issues;
    }

    const incomingStatic = new Map<string, Set<string>>();
    for (const n of this._nodes.keys()) incomingStatic.set(n, new Set());
    const incomingJoin = new Set<string>();
    const outgoingAny = new Set<string>(this.conditionalEdges.keys());

    for (const [src, dsts] of this.edges.entries()) {
      outgoingAny.add(src);
      for (const dst of dsts) {
        incomingStatic.get(dst)?.add(src);
      }
    }
    for (const [reqSources, dst] of this.joinEdges) {
      for (const src of reqSources) outgoingAny.add(src);
      if (dst !== END) incomingJoin.add(dst);
    }

    const hasDynamicRouters = this.conditionalEdges.size > 0;
    const reachable = new Set<string>();
    const queue = [...(this.edges.get(START) ?? [])];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur === END || reachable.has(cur)) continue;
      reachable.add(cur);
      for (const nxt of this.edges.get(cur) ?? []) {
        if (nxt !== END && !reachable.has(nxt)) queue.push(nxt);
      }
      for (const [reqSources, dst] of this.joinEdges) {
        if (reqSources.has(cur) && dst !== END && !reachable.has(dst)) {
          queue.push(dst);
        }
      }
    }

    for (const nodeName of [...this._nodes.keys()].sort()) {
      if (!hasDynamicRouters && !reachable.has(nodeName)) {
        issues.push({
          code: "UNREACHABLE_NODE",
          severity: "warning",
          node: nodeName,
          message: `Node '${nodeName}' is not reachable via static edges from START.`,
        });
      }
      if (!outgoingAny.has(nodeName)) {
        issues.push({
          code: "DEAD_END_NODE",
          severity: "warning",
          node: nodeName,
          message:
            `Node '${nodeName}' has no outgoing static, join, or conditional edge ` +
            "(valid only if it emits Command({ goto: ... })).",
        });
      }
      const inCount = incomingStatic.get(nodeName)?.size ?? 0;
      if (inCount >= 2 && !this.deferredNodes.has(nodeName) && !incomingJoin.has(nodeName)) {
        issues.push({
          code: "MULTI_IN_WITHOUT_JOIN_OR_DEFER",
          severity: "warning",
          node: nodeName,
          message:
            `Node '${nodeName}' has ${inCount} incoming static edges without defer: true or addEdge([...], target); ` +
            "asymmetric branches may invoke it multiple times.",
        });
      }
    }
    return issues;
  }

  public compile(
    options: {
      runtime?: DurableExecutionBackend | null;
      env?: DeterministicEnv | null;
      durability?: DurabilityMode;
      effectLedger?: EffectLedger | null;
      generationFence?: GenerationFence | null;
      strictValidation?: boolean;
      maxConcurrency?: number | null;
      nodeMiddlewares?: readonly GraphNodeMiddleware[];
      environment?: string | null;
      allowInMemoryInProd?: boolean;
    } = {},
  ): CompiledGraph {
    const issues = this.validate();
    const errors = issues.filter((i) => i.severity === "error");
    if (errors.length > 0) {
      throw new Error(errors.map((e) => e.message).join("; "));
    }
    if (options.strictValidation && issues.length > 0) {
      throw new Error(issues.map((i) => `[${i.code}] ${i.message}`).join("; "));
    }
    if (
      options.maxConcurrency !== undefined &&
      options.maxConcurrency !== null &&
      (!Number.isFinite(options.maxConcurrency) ||
        !Number.isSafeInteger(options.maxConcurrency) ||
        options.maxConcurrency < 1)
    ) {
      throw new Error("maxConcurrency must be a finite safe integer >= 1 when specified");
    }

    if (options.environment !== undefined && options.environment !== null) {
      const isMem =
        options.runtime === undefined ||
        options.runtime === null ||
        Boolean((options.runtime as { is_in_memory?: boolean }).is_in_memory);
      assertProductionDurableStore({
        environment: options.environment,
        storePath: isMem ? ":memory:" : "persistent_backend",
        allowInMemoryInProd: options.allowInMemoryInProd ?? false,
      });
    }

    const resolvedEnv = options.env ?? new DeterministicEnv();
    const resolvedRuntime =
      options.runtime ?? new SQLiteCheckpointer(":memory:", { clock: resolvedEnv.clock });
    const edgeCopy = new Map<string, string[]>();
    for (const [k, v] of this.edges.entries()) {
      edgeCopy.set(k, [...v]);
    }
    const combinedMiddlewares = [
      ...this.nodeMiddlewares,
      ...(options.nodeMiddlewares ?? []),
    ];
    return new CompiledGraph({
      schema: this._schema,
      nodes: new Map(this._nodes),
      deferredNodes: new Set(this.deferredNodes),
      edges: edgeCopy,
      joinEdges: this.joinEdges.map(([srcs, dst]) => [new Set(srcs), dst]),
      conditionalEdges: new Map(this.conditionalEdges),
      runtime: resolvedRuntime,
      env: resolvedEnv,
      durability: options.durability ?? DurabilityMode.SYNC,
      effectLedger: options.effectLedger ?? new EffectLedger({ clock: resolvedEnv.clock }),
      generationFence:
        options.generationFence ?? new GenerationFence({ clock: resolvedEnv.clock }),
      maxConcurrency: options.maxConcurrency ?? null,
      nodeMiddlewares: combinedMiddlewares,
    });
  }
}

export class CompiledGraph {
  public readonly schema: StateSchema;
  private readonly nodes: Map<string, NodeFn>;
  private readonly deferredNodes: ReadonlySet<string>;
  private readonly edges: Map<string, string[]>;
  private readonly joinEdges: Array<[ReadonlySet<string>, string]>;
  private readonly conditionalEdges: Map<string, RouterFn>;
  public readonly runtime: DurableExecutionBackend;
  private readonly env: DeterministicEnv;
  private readonly durability: DurabilityMode;
  public readonly effect_ledger: EffectLedger;
  private readonly generationFence: GenerationFence;
  private readonly maxConcurrency: number | null;
  private readonly nodeMiddlewares: readonly GraphNodeMiddleware[];
  private readonly activeRuns = new Map<string, ActiveThreadRun>();
  private readonly threadLocks = new Map<string, AsyncMutex>();
  private readonly admissionLocks = new Map<string, AsyncMutex>();
  public readonly topology_hash: string;

  public constructor(options: {
    schema: StateSchema;
    nodes: Map<string, NodeFn>;
    deferredNodes?: ReadonlySet<string>;
    edges: Map<string, string[]>;
    joinEdges?: ReadonlyArray<[ReadonlySet<string>, string]>;
    conditionalEdges: Map<string, RouterFn>;
    runtime: DurableExecutionBackend;
    env: DeterministicEnv;
    durability: DurabilityMode;
    effectLedger: EffectLedger;
    generationFence: GenerationFence;
    maxConcurrency?: number | null;
    nodeMiddlewares?: readonly GraphNodeMiddleware[];
  }) {
    this.schema = options.schema;
    this.nodes = options.nodes;
    this.deferredNodes = new Set(options.deferredNodes ?? []);
    this.edges = options.edges;
    this.joinEdges = [...(options.joinEdges ?? [])];
    this.conditionalEdges = options.conditionalEdges;
    this.runtime = options.runtime;
    this.env = options.env;
    this.durability = options.durability;
    this.effect_ledger = options.effectLedger;
    this.generationFence = options.generationFence;
    this.maxConcurrency = options.maxConcurrency ?? null;
    this.nodeMiddlewares = Object.freeze([...(options.nodeMiddlewares ?? [])]);

    const flatEdges: Array<[string, string]> = [];
    for (const [src, dsts] of this.edges.entries()) {
      for (const dst of dsts) {
        flatEdges.push([src, dst]);
      }
    }
    const joinSpec = this.joinEdges.map(([srcs, dst]) => [[...srcs].sort(), dst] as const);
    this.topology_hash = TimeTravelGuard.computeTopologyHash({
      nodes: [...this.nodes.keys()],
      edges: flatEdges,
      conditionalSources: [...this.conditionalEdges.keys()],
      joinEdges: joinSpec.length > 0 ? joinSpec : null,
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

  private static deserializeTaskList(rawMeta: unknown): ScheduledTask[] {
    if (!Array.isArray(rawMeta) || rawMeta.length === 0) return [];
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
    return out;
  }

  private static deserializeTasks(
    checkpoint: CheckpointRecord,
    stepOverride?: number | null,
  ): ScheduledTask[] {
    const parsed = CompiledGraph.deserializeTaskList(
      checkpoint.state["__meowflow_scheduled_tasks__"],
    );
    if (parsed.length > 0) return parsed;
    const stepNum = stepOverride ?? checkpoint.step;
    return checkpoint.next_nodes.map((n) => ({
      task_id: `step${stepNum}:${n}`,
      node_name: n,
      send_payload: null,
    }));
  }

  private static deserializeDeferredTasks(checkpoint: CheckpointRecord): ScheduledTask[] {
    return CompiledGraph.deserializeTaskList(checkpoint.state["__meowflow_deferred_tasks__"]);
  }

  private static deserializeJoinBarriers(checkpoint: CheckpointRecord): Map<string, Set<string>> {
    const out = new Map<string, Set<string>>();
    const raw = checkpoint.state["__meowflow_join_barriers__"];
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (Array.isArray(v)) {
        out.set(k, new Set(v.map(String)));
      }
    }
    return out;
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

  private extractDeltaWritesFromInput(
    input: Record<string, unknown> | null | undefined,
  ): Record<string, unknown[]> {
    const out: Record<string, unknown[]> = {};
    if (!input) return out;
    for (const [chName, val] of Object.entries(input)) {
      if (!(this.schema.channels[chName] instanceof DeltaChannel)) continue;
      const dBucket = out[chName] ?? [];
      if (val instanceof Overwrite || val instanceof RemoveItem) {
        dBucket.push(DeltaChannel.encodeDeltaEntry(val));
      } else if (Array.isArray(val)) {
        dBucket.push(...val.map((x) => DeltaChannel.encodeDeltaEntry(x)));
      } else {
        dBucket.push(DeltaChannel.encodeDeltaEntry(val));
      }
      out[chName] = dBucket;
    }
    return out;
  }

  private async reconstructState(options: {
    threadId: string;
    checkpoint: CheckpointRecord;
    runtime: DurableExecutionBackend;
  }): Promise<Record<string, unknown>> {
    const cleanState: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(options.checkpoint.state)) {
      if (!INTERNAL_STATE_KEYS.has(k)) {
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
        const deltasWithSteps = await options.runtime.loadDeltas({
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
    runtime: DurableExecutionBackend;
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
    deferredTasks?: readonly ScheduledTask[] | null;
    joinBarriers?: ReadonlyMap<string, ReadonlySet<string>> | null;
  }): Promise<CheckpointRecord> {
    const serialized = this.schema.serializeForCheckpoint(options.state);
    if (options.scheduledTasks && options.scheduledTasks.length > 0) {
      serialized["__meowflow_scheduled_tasks__"] = CompiledGraph.serializeTasks(
        options.scheduledTasks,
      );
    }
    if (options.deferredTasks && options.deferredTasks.length > 0) {
      serialized["__meowflow_deferred_tasks__"] = CompiledGraph.serializeTasks(
        options.deferredTasks,
      );
    }
    if (options.joinBarriers && options.joinBarriers.size > 0) {
      const nonEmpty: Record<string, string[]> = {};
      for (const [k, v] of options.joinBarriers.entries()) {
        if (v.size > 0) nonEmpty[k] = [...v].sort();
      }
      if (Object.keys(nonEmpty).length > 0) {
        serialized["__meowflow_join_barriers__"] = nonEmpty;
      }
    }

    for (const [chName, ch] of Object.entries(this.schema.channels)) {
      if (!(ch instanceof DeltaChannel)) continue;
      const stepDelta = options.deltaWrites[chName];
      if (stepDelta && stepDelta.length > 0) {
        await options.runtime.appendDelta({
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
    await options.runtime.saveCheckpointRecord(record);
    return record;
  }

  private resolveNextTasks(options: {
    completedNodes: readonly string[];
    explicitGotos: readonly (string | Send)[];
    state: Record<string, unknown>;
    step: number;
    joinBarriers?: Map<string, Set<string>>;
    nodesWithExplicitGotos?: ReadonlySet<string>;
  }): ScheduledTask[] {
    const targets: Array<string | Send> = [...options.explicitGotos];
    const barriers = options.joinBarriers ?? new Map<string, Set<string>>();
    const skipNodes = options.nodesWithExplicitGotos ?? new Set<string>();

    for (const nodeName of options.completedNodes) {
      if (skipNodes.has(nodeName)) continue;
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

      for (const [reqSources, joinTarget] of this.joinEdges) {
        if (reqSources.has(nodeName)) {
          const jk = joinKey(reqSources, joinTarget);
          let seen = barriers.get(jk);
          if (!seen) {
            seen = new Set<string>();
            barriers.set(jk, seen);
          }
          seen.add(nodeName);
          if ([...reqSources].every((s) => seen!.has(s))) {
            targets.push(joinTarget);
            barriers.delete(jk);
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

  public cancelThread(threadId: string): boolean {
    const active = this.activeRuns.get(threadId);
    if (!active || active.done_event.isSet()) return false;
    active.cancel_event.set();
    return true;
  }

  public async *astream(
    inputState: Record<string, unknown> | null,
    options: {
      threadId: string;
      ownerId?: string;
      recursionLimit?: number;
      doubleTexting?: DoubleTextingStrategy;
      runtimeContext?: RuntimeContext<unknown> | null;
      maxConcurrency?: number | null;
      signal?: AbortSignal | null;
      steerQueue?: string[];
      streamMode?: string | readonly string[];
    },
  ): AsyncGenerator<RunEvent, void, void> {
    const { eventMatchesStreamModes, parseStreamModes } = await import(
      "../transports/event-store.js"
    );
    const modes = parseStreamModes(options.streamMode ?? ["updates", "messages", "custom"]);
    const buffer: Array<RunEvent | null> = [];
    let notify: (() => void) | null = null;
    let seq = 0;
    const upstreamWriter = options.runtimeContext?.stream_writer ?? null;

    const push = (item: RunEvent | null): void => {
      if (buffer.length >= 1024 && item !== null) return;
      buffer.push(item);
      if (notify) {
        const fn = notify;
        notify = null;
        fn();
      }
    };

    const emit = (eventType: string, payload: Record<string, unknown>): void => {
      seq += 1;
      if (upstreamWriter) upstreamWriter(eventType, payload);
      const evt = createRunEvent({
        seq,
        run_id: options.threadId,
        event_type: eventType,
        timestamp_utc: this.env.clock.nowUtc(),
        payload: { ...payload },
      });
      if (eventMatchesStreamModes(eventType, modes)) {
        push(evt);
      }
    };

    const wrappedCtx = new RuntimeContext(options.runtimeContext?.deps ?? {}, {
      tenantId: options.runtimeContext?.tenant_id ?? "tenant_default",
      principal: options.runtimeContext?.principal ?? null,
      store: options.runtimeContext?.store ?? null,
      streamWriter: emit,
    });

    let taskErr: unknown = null;
    const driver = this.ainvoke(inputState, {
      threadId: options.threadId,
      ownerId: options.ownerId,
      recursionLimit: options.recursionLimit,
      doubleTexting: options.doubleTexting,
      runtimeContext: wrappedCtx,
      maxConcurrency: options.maxConcurrency,
      signal: options.signal,
      steerQueue: options.steerQueue,
    })
      .then((res) => {
        if (res.status === "interrupted" && res.pending_interrupt !== null) {
          emit("approval_required", { ...res.pending_interrupt });
        } else if (res.status === "aborted") {
          emit("aborted", { checkpoint_id: res.checkpoint_id });
        } else {
          emit("completed", { checkpoint_id: res.checkpoint_id, state: res.state });
        }
      })
      .catch((err: unknown) => {
        taskErr = err;
        emit("failed", { error: err instanceof Error ? err.message : String(err) });
      })
      .finally(() => {
        push(null);
      });

    while (true) {
      if (buffer.length === 0) {
        await new Promise<void>((resolve) => {
          notify = resolve;
        });
      }
      const next = buffer.shift();
      if (next === null || next === undefined) break;
      yield next;
    }
    await driver;
    if (taskErr !== null) {
      throw taskErr;
    }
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
      maxConcurrency?: number | null;
      _runtimeOverride?: DurableExecutionBackend | null;
      _allowParentCommand?: boolean;
    },
  ): Promise<GraphRunResult> {
    const activeRuntime = options._runtimeOverride ?? this.runtime;
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    const doubleTexting = options.doubleTexting ?? DoubleTextingStrategy.REJECT;

    let rollbackTarget: string | null = null;
    let rollbackToFresh = false;
    const mergedCancelledInputs: Record<string, unknown>[] = [];
    let activeRef: ActiveThreadRun | null = null;
    let effectiveInputState: Record<string, unknown> | null = inputState
      ? structuredClone(inputState)
      : null;

    for (;;) {
      const outcome = await this.getAdmissionLock(options.threadId).runExclusive(
        async (): Promise<{
          reserved: ActiveThreadRun | null;
          waitTarget: ActiveThreadRun | null;
          nextRollback: string | null;
          nextRollbackFresh: boolean;
          nextEffectiveInput: Record<string, unknown> | null;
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
                nextEffectiveInput: effectiveInputState,
              };
            }
            if (
              doubleTexting === DoubleTextingStrategy.ROLLBACK ||
              doubleTexting === DoubleTextingStrategy.ROLLBACK_MERGE
            ) {
              existing.cancel_event.set();
              if (
                doubleTexting === DoubleTextingStrategy.ROLLBACK_MERGE &&
                existing.initial_input_state !== null
              ) {
                mergedCancelledInputs.push(structuredClone(existing.initial_input_state));
              }
              return {
                reserved: null,
                waitTarget: existing,
                nextRollback: existing.rollback_checkpoint_id,
                nextRollbackFresh: existing.rollback_checkpoint_id === null,
                nextEffectiveInput: effectiveInputState,
              };
            }
            return {
              reserved: null,
              waitTarget: existing,
              nextRollback: rollbackTarget,
              nextRollbackFresh: rollbackToFresh,
              nextEffectiveInput: effectiveInputState,
            };
          }
          const combinedInitial = mergeRollbackInputs(mergedCancelledInputs, inputState);
          const created: ActiveThreadRun = {
            run_id: this.env.id_gen.nextId("run"),
            cancel_event: new AsyncEvent(),
            done_event: new AsyncEvent(),
            rollback_checkpoint_id: rollbackTarget,
            initial_input_state: combinedInitial ? structuredClone(combinedInitial) : null,
          };
          this.activeRuns.set(options.threadId, created);
          return {
            reserved: created,
            waitTarget: null,
            nextRollback: rollbackTarget,
            nextRollbackFresh: rollbackToFresh,
            nextEffectiveInput: combinedInitial,
          };
        },
      );
      rollbackTarget = outcome.nextRollback;
      rollbackToFresh = outcome.nextRollbackFresh;
      effectiveInputState = outcome.nextEffectiveInput;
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
        const [blocked, reason] = await activeRuntime.isLineageBlocked({
          threadId: options.threadId,
        });
        if (blocked) {
          throw new WorkflowBlockedError(`Thread '${options.threadId}' lineage blocked: ${reason}`);
        }
        this.effect_ledger.assertSafeToAdvance(options.threadId);

        const latest = rollbackToFresh
          ? null
          : rollbackTarget
            ? await activeRuntime.loadCheckpointRecord({
                threadId: options.threadId,
                checkpointId: rollbackTarget,
              })
            : await activeRuntime.loadLatestRecord({ threadId: options.threadId });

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
            runtime: activeRuntime,
          });
          const inputDeltaWrites = this.extractDeltaWritesFromInput(effectiveInputState);
          if (effectiveInputState) {
            const writes: Record<string, unknown[]> = {};
            for (const [k, v] of Object.entries(effectiveInputState)) writes[k] = [v];
            state = this.schema.applyWrites(state, writes);
          }
          const startTasks = CompiledGraph.deserializeTasks(latest);
          const deferredTasks = CompiledGraph.deserializeDeferredTasks(latest);
          const joinBarriers = CompiledGraph.deserializeJoinBarriers(latest);
          return this.executeLoop({
            runtime: activeRuntime,
            threadId: options.threadId,
            ownerId,
            state,
            tasks: startTasks,
            startStep: latest.step,
            parentCheckpointId: latest.checkpoint_id,
            recursionLimit,
            resumeByTaskId: null,
            recoverCheckpointId: latest.checkpoint_id,
            preReservedActive: activeRef,
            initialBaseSnapshots: this.extractBaseSnapshots(latest),
            initialDeferredTasks: deferredTasks,
            initialJoinBarriers: joinBarriers,
            initialDeltaWrites: inputDeltaWrites,
            signal: options.signal ?? null,
            steerQueue: options.steerQueue,
            runtimeContext: options.runtimeContext ?? null,
            maxConcurrency: options.maxConcurrency ?? null,
            allowParentCommand: options._allowParentCommand ?? false,
          });
        }

        const baseState =
          latest !== null
            ? await this.reconstructState({
                threadId: options.threadId,
                checkpoint: latest,
                runtime: activeRuntime,
              })
            : this.schema.initialState();
        let state = baseState;
        const inputDeltaWrites = this.extractDeltaWritesFromInput(effectiveInputState);
        if (effectiveInputState) {
          const writes: Record<string, unknown[]> = {};
          for (const [k, v] of Object.entries(effectiveInputState)) writes[k] = [v];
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
          runtime: activeRuntime,
          threadId: options.threadId,
          ownerId,
          state,
          tasks: startTasks,
          startStep: initialStep,
          parentCheckpointId: latest ? latest.checkpoint_id : null,
          recursionLimit,
          resumeByTaskId: null,
          recoverCheckpointId: null,
          preReservedActive: activeRef,
          initialBaseSnapshots: latest ? this.extractBaseSnapshots(latest) : undefined,
          initialDeltaWrites: inputDeltaWrites,
          signal: options.signal ?? null,
          steerQueue: options.steerQueue,
          runtimeContext: options.runtimeContext ?? null,
          maxConcurrency: options.maxConcurrency ?? null,
          allowParentCommand: options._allowParentCommand ?? false,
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
    resumeCommand: ResumeCommand | readonly ResumeCommand[],
    options: {
      threadId: string;
      ownerId?: string;
      recursionLimit?: number;
      signal?: AbortSignal | null;
      steerQueue?: string[];
      runtimeContext?: RuntimeContext<unknown> | null;
      maxConcurrency?: number | null;
      _runtimeOverride?: DurableExecutionBackend | null;
      _allowParentCommand?: boolean;
    },
  ): Promise<GraphRunResult> {
    const activeRuntime = options._runtimeOverride ?? this.runtime;
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    const commands: ResumeCommand[] = Array.isArray(resumeCommand)
      ? [...resumeCommand]
      : [resumeCommand as ResumeCommand];
    if (commands.length === 0) {
      throw new WorkflowBlockedError("aresume() requires at least one ResumeCommand.");
    }

    return this.getLock(options.threadId).runExclusive(async () => {
      const [blocked, reason] = await activeRuntime.isLineageBlocked({
        threadId: options.threadId,
      });
      if (blocked) {
        throw new WorkflowBlockedError(`Thread '${options.threadId}' lineage blocked: ${reason}`);
      }
      this.effect_ledger.assertSafeToAdvance(options.threadId);

      const latest = await activeRuntime.loadLatestRecord({ threadId: options.threadId });
      if (latest === null || latest.pending_interrupt === null) {
        throw new WorkflowBlockedError(
          `Thread '${options.threadId}' has no pending interrupt to resume`,
        );
      }

      const scheduledFromCp = CompiledGraph.deserializeTasks(latest);
      const rawParallel =
        latest.pending_interrupt["parallel_interrupts"] ??
        latest.pending_interrupt["all_interrupts"];
      const parallelList: Array<Record<string, unknown>> =
        Array.isArray(rawParallel) && rawParallel.length > 0
          ? (rawParallel as Array<Record<string, unknown>>).map((x) => structuredClone(x))
          : [structuredClone(latest.pending_interrupt)];

      const byTicket = new Map<string, Record<string, unknown>>();
      for (const entry of parallelList) {
        const entryNode = String(entry["node_name"] ?? "");
        if (typeof entry["task_id"] !== "string" || entry["task_id"].length === 0) {
          const fallbackTask = scheduledFromCp.find((t) => t.node_name === entryNode);
          entry["task_id"] = fallbackTask ? fallbackTask.task_id : `step${latest.step}:${entryNode}`;
        }
        byTicket.set(String(entry["ticket_id"]), entry);
      }

      const resumeByTaskId = new Map<string, ResumeCommand>();
      const matchedTickets = new Set<string>();
      const matchedTasks: ScheduledTask[] = [];
      for (const cmd of commands) {
        const matchedEntry = byTicket.get(cmd.ticket_id);
        if (!matchedEntry) {
          throw new WorkflowBlockedError(
            `Resume ticket mismatch: expected ${String(latest.pending_interrupt["ticket_id"])}, ` +
              `got ${cmd.ticket_id}`,
          );
        }
        const rawExpectedVer = matchedEntry["assignment_version"];
        if (typeof rawExpectedVer === "number" && cmd.assignment_version !== rawExpectedVer) {
          throw new WorkflowBlockedError(
            `STALE_APPROVAL_ASSIGNMENT_VERSION: ticket '${cmd.ticket_id}' expects ` +
              `assignment_version=${rawExpectedVer}, got ${cmd.assignment_version}.`,
          );
        }
        const gateNode = String(matchedEntry["node_name"]);
        const matchedTaskId = String(matchedEntry["task_id"]);
        resumeByTaskId.set(matchedTaskId, cmd);
        matchedTickets.add(cmd.ticket_id);
        const taskObj: ScheduledTask =
          scheduledFromCp.find((t) => t.task_id === matchedTaskId) ?? {
            task_id: matchedTaskId,
            node_name: gateNode,
            send_payload: null,
          };
        matchedTasks.push(taskObj);
      }

      const matchedTaskIds = new Set(matchedTasks.map((t) => t.task_id));
      const otherPendingInterrupts = parallelList
        .filter(
          (item) =>
            !matchedTickets.has(String(item["ticket_id"])) &&
            !matchedTaskIds.has(String(item["task_id"])),
        )
        .map((item) => structuredClone(item));
      const unmatchedTasks: ScheduledTask[] = otherPendingInterrupts.map((item) => {
        const entryNode = String(item["node_name"]);
        const entryTaskId = String(item["task_id"]);
        return (
          scheduledFromCp.find((t) => t.task_id === entryTaskId) ?? {
            task_id: entryTaskId,
            node_name: entryNode,
            send_payload: null,
          }
        );
      });

      const state = await this.reconstructState({
        threadId: options.threadId,
        checkpoint: latest,
        runtime: activeRuntime,
      });
      const rawSiblings = latest.pending_interrupt["sibling_completed_nodes"];
      const siblingCompleted = Array.isArray(rawSiblings) ? rawSiblings.map(String) : [];
      const siblingGotos = CompiledGraph.deserializeGotos(
        latest.pending_interrupt["sibling_gotos"],
      );
      const rawExplicit = latest.pending_interrupt["sibling_explicit_nodes"];
      const siblingExplicit = new Set<string>(
        Array.isArray(rawExplicit) ? rawExplicit.map(String) : [],
      );
      const deferredTasks = CompiledGraph.deserializeDeferredTasks(latest);
      const joinBarriers = CompiledGraph.deserializeJoinBarriers(latest);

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
            initial_input_state: null,
          };
          this.activeRuns.set(options.threadId, reserved);
          return reserved;
        },
      );

      return this.executeLoop({
        runtime: activeRuntime,
        threadId: options.threadId,
        ownerId,
        state,
        tasks: matchedTasks,
        startStep: latest.step,
        parentCheckpointId: latest.checkpoint_id,
        recursionLimit,
        resumeByTaskId,
        recoverCheckpointId: null,
        preReservedActive,
        carriedCompletedNodes: siblingCompleted,
        carriedGotos: siblingGotos,
        carriedExplicitNodes: siblingExplicit,
        carriedPendingInterrupts: otherPendingInterrupts,
        carriedDeferredTasks: unmatchedTasks,
        initialBaseSnapshots: this.extractBaseSnapshots(latest),
        initialDeferredTasks: deferredTasks,
        initialJoinBarriers: joinBarriers,
        signal: options.signal ?? null,
        steerQueue: options.steerQueue,
        runtimeContext: options.runtimeContext ?? null,
        maxConcurrency: options.maxConcurrency ?? null,
        allowParentCommand: options._allowParentCommand ?? false,
      });
    });
  }

  public async atimeTravel(options: {
    threadId: string;
    checkpointId: string;
    statePatch?: Record<string, unknown> | null;
    ownerId?: string;
    recursionLimit?: number;
    runtimeContext?: RuntimeContext<unknown> | null;
    maxConcurrency?: number | null;
    _runtimeOverride?: DurableExecutionBackend | null;
  }): Promise<GraphRunResult> {
    const activeRuntime = options._runtimeOverride ?? this.runtime;
    const ownerId = options.ownerId ?? "worker_1";
    const recursionLimit = options.recursionLimit ?? 25;
    return this.getLock(options.threadId).runExclusive(async () => {
      const [blocked] = await activeRuntime.isLineageBlocked({ threadId: options.threadId });
      this.effect_ledger.assertSafeToAdvance(options.threadId);
      const record = await activeRuntime.loadCheckpointRecord({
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

      let state = await this.reconstructState({
        threadId: options.threadId,
        checkpoint: record,
        runtime: activeRuntime,
      });
      const patchDeltaWrites = this.extractDeltaWritesFromInput(options.statePatch);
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
      const deferredTasks = CompiledGraph.deserializeDeferredTasks(record);
      const joinBarriers = CompiledGraph.deserializeJoinBarriers(record);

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
            initial_input_state: null,
          };
          this.activeRuns.set(options.threadId, reserved);
          return reserved;
        },
      );
      return this.executeLoop({
        runtime: activeRuntime,
        threadId: options.threadId,
        ownerId,
        state,
        tasks: startTasks,
        startStep: record.step + 1,
        parentCheckpointId: record.checkpoint_id,
        recursionLimit,
        resumeByTaskId: null,
        recoverCheckpointId: null,
        preReservedActive,
        initialBaseSnapshots: this.extractBaseSnapshots(record),
        initialDeferredTasks: deferredTasks,
        initialJoinBarriers: joinBarriers,
        initialDeltaWrites: patchDeltaWrites,
        runtimeContext: options.runtimeContext ?? null,
        maxConcurrency: options.maxConcurrency ?? null,
      });
    });
  }

  public async agetStateHistory(options: { threadId: string }): Promise<CheckpointRecord[]> {
    return this.runtime.listHistory({ threadId: options.threadId });
  }

  public async agetState(options: { threadId: string }): Promise<CheckpointRecord | null> {
    return this.runtime.loadLatestRecord({ threadId: options.threadId });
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
    runtime: DurableExecutionBackend;
    threadId: string;
    ownerId: string;
    state: Record<string, unknown>;
    tasks: ScheduledTask[];
    startStep: number;
    parentCheckpointId: string | null;
    recursionLimit: number;
    resumeByTaskId: ReadonlyMap<string, ResumeCommand> | null;
    recoverCheckpointId: string | null;
    preReservedActive?: ActiveThreadRun | null;
    carriedCompletedNodes?: readonly string[] | null;
    carriedGotos?: readonly (string | Send)[] | null;
    carriedExplicitNodes?: ReadonlySet<string> | null;
    carriedPendingInterrupts?: readonly Record<string, unknown>[] | null;
    carriedDeferredTasks?: readonly ScheduledTask[] | null;
    initialBaseSnapshots?: Map<string, [number, unknown[]]>;
    initialDeferredTasks?: readonly ScheduledTask[] | null;
    initialJoinBarriers?: ReadonlyMap<string, ReadonlySet<string>> | null;
    initialDeltaWrites?: Record<string, unknown[]> | null;
    signal?: AbortSignal | null;
    steerQueue?: string[];
    runtimeContext?: RuntimeContext<unknown> | null;
    maxConcurrency?: number | null;
    allowParentCommand?: boolean;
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
        initial_input_state: null,
      };
      this.activeRuns.set(options.threadId, active);
    }

    const runId = active.run_id;
    let acquiredGeneration: number | null = null;

    try {
      // Compute replay watermark BEFORE writing any new pre-superstep checkpoint!
      const existingHistory = await options.runtime.listHistory({ threadId: options.threadId });
      const replayWatermarkStep = existingHistory.reduce((acc, cp) => Math.max(acc, cp.step), -1);

      const effConc = options.maxConcurrency ?? this.maxConcurrency;
      const semaphore = effConc !== null ? new AsyncSemaphore(effConc) : null;

      const generation = this.generationFence.acquire({
        threadId: options.threadId,
        ownerId: options.ownerId,
      });
      acquiredGeneration = generation;
      const renewLease = (): void => {
        this.generationFence.renew({
          threadId: options.threadId,
          ownerId: options.ownerId,
          generation,
        });
      };

      const events: RunEvent[] = [];
      const baseSnapshots = new Map<string, [number, unknown[]]>(
        options.initialBaseSnapshots ?? [],
      );
      let currentCpId = options.parentCheckpointId ?? this.env.id_gen.nextId("cp");
      let state = options.state;
      let tasks = options.tasks;
      let step = options.startStep;
      let pendingResumeMap: ReadonlyMap<string, ResumeCommand> | null = options.resumeByTaskId;
      let recoverCpId = options.recoverCheckpointId;
      let pendingCarriedNodes = [...(options.carriedCompletedNodes ?? [])];
      let pendingCarriedGotos = [...(options.carriedGotos ?? [])];
      const pendingCarriedExplicit = new Set<string>(options.carriedExplicitNodes ?? []);
      let pendingCarriedInterrupts = (options.carriedPendingInterrupts ?? []).map((item) =>
        structuredClone(item),
      );
      let pendingCarriedDeferredTasks = [...(options.carriedDeferredTasks ?? [])];
      const deferredFanInQueue = new Map<string, ScheduledTask>();
      for (const dt of options.initialDeferredTasks ?? []) {
        deferredFanInQueue.set(dt.node_name, dt);
      }
      const joinBarriers = new Map<string, Set<string>>();
      for (const [k, v] of options.initialJoinBarriers ?? []) {
        joinBarriers.set(k, new Set(v));
      }
      let stepsExecuted = 0;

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
      if (options.initialDeltaWrites) {
        mergeIntoPendingDeltas(options.initialDeltaWrites);
      }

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
          runtime: options.runtime,
          threadId: options.threadId,
          checkpointId: currentCpId,
          parentCheckpointId: null,
          step,
          state,
          nextNodes: tasks.map((t) => t.node_name),
          pendingInterrupt: null,
          generation,
          deltaWrites: drainPendingDeltas(),
          baseSnapshots,
          scheduledTasks: tasks,
          deferredTasks: [...deferredFanInQueue.values()],
          joinBarriers,
        });
      }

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

        renewLease();

        const stepAnchorCp = recoverCpId ?? currentCpId;
        const priorByTask = new Map<string, PendingWriteRecord>();
        if (recoverCpId !== null) {
          const priorWrites = await options.runtime.loadWrites({
            threadId: options.threadId,
            checkpointId: recoverCpId,
          });
          for (const w of priorWrites) {
            priorByTask.set(w.task_id, w);
          }
          recoverCpId = null;
        }

        const stepNum = step;
        const stepIsReplaying = stepNum <= replayWatermarkStep;
        const resMap = pendingResumeMap;
        const stepState = state;
        pendingResumeMap = null;

        const runSingle = async (
          task: ScheduledTask,
        ): Promise<[ScheduledTask, Record<string, unknown>, Array<string | Send>, boolean]> => {
          const cached = priorByTask.get(task.task_id);
          if (cached !== undefined) {
            const rawCached = structuredClone(cached.writes);
            const rawGotos = rawCached["__meowflow_gotos__"];
            delete rawCached["__meowflow_gotos__"];
            const decoded: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(rawCached)) {
              decoded[k] = decodeWriteVal(v);
            }
            const gotosCached = CompiledGraph.deserializeGotos(rawGotos);
            return [task, decoded, gotosCached, gotosCached.length > 0];
          }

          const invokeNode = async (): Promise<
            [ScheduledTask, Record<string, unknown>, Array<string | Send>, boolean]
          > => {
            const nodeFn = this.nodes.get(task.node_name)!;
            const taskResumeCmd = resMap ? (resMap.get(task.task_id) ?? null) : null;
            const ctx = new NodeContext({
              threadId: options.threadId,
              runId,
              step: stepNum,
              generation,
              nodeName: task.node_name,
              taskId: task.task_id,
              env: this.env,
              runtime: options.runtime,
              effectLedger: this.effect_ledger,
              runtimeContext: options.runtimeContext ?? null,
              resumeCommand: taskResumeCmd,
              sendPayload: task.send_payload,
              signal: options.signal ?? null,
              steerQueue: options.steerQueue,
              isReplaying: stepIsReplaying,
              leaseRenewer: renewLease,
              events,
            });
            ctx.emitEvent("node_started", { step: stepNum });
            const out =
              this.nodeMiddlewares.length > 0
                ? await runNodeWithMiddlewares(
                    this.nodeMiddlewares,
                    structuredClone(stepState),
                    ctx,
                    async (st, c) => nodeFn(st, c),
                  )
                : await nodeFn(structuredClone(stepState), ctx);

            let writes: Record<string, unknown> = {};
            let gotos: Array<string | Send> = [];
            let hasExplicitGoto = false;
            if (out instanceof Command) {
              writes = { ...out.update };
              if (typeof out.goto === "string") {
                gotos = [out.goto];
                hasExplicitGoto = true;
              } else if (Array.isArray(out.goto)) {
                gotos = [...out.goto];
                hasExplicitGoto = true;
              }
              if (out.graph === Command.PARENT) {
                if (!options.allowParentCommand) {
                  throw new MeowFlowError(
                    "Command({ graph: Command.PARENT }) can only be returned inside a subgraph.",
                    { errorCode: "INVALID_PARENT_COMMAND" },
                  );
                }
                throw new ParentCommandSignal({
                  update: writes,
                  goto: gotos,
                  childState: structuredClone(stepState),
                });
              }
            } else if (out && typeof out === "object") {
              writes = { ...out };
            }

            const persistedWrites: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(writes)) {
              persistedWrites[k] = encodeWriteVal(v);
            }
            if (gotos.length > 0) {
              persistedWrites["__meowflow_gotos__"] = CompiledGraph.serializeGotos(gotos);
            }
            if (active.cancel_event.isSet() || options.signal?.aborted) {
              return [task, writes, gotos, hasExplicitGoto];
            }
            renewLease();
            await options.runtime.putWrites(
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
            return [task, writes, gotos, hasExplicitGoto];
          };

          if (semaphore !== null) {
            return semaphore.run(invokeNode);
          }
          return invokeNode();
        };

        const settled = await Promise.allSettled(tasks.map((t) => runSingle(t)));

        const interruptHits: Array<[ScheduledTask, InterruptSignal]> = [];
        let parentCmdSignal: ParentCommandSignal | null = null;
        let subgraphAborted = false;
        let firstError: unknown = null;
        const writesByChannel: Record<string, unknown[]> = {};
        const deltaWrites: Record<string, unknown[]> = {};
        const explicitGotos: Array<string | Send> = [];
        const explicitNodes = new Set<string>();
        const completedNodes: string[] = [];

        for (let i = 0; i < tasks.length; i += 1) {
          const taskObj = tasks[i]!;
          const outcome = settled[i]!;
          if (outcome.status === "rejected") {
            if (outcome.reason instanceof InterruptSignal) {
              interruptHits.push([taskObj, outcome.reason]);
            } else if (outcome.reason instanceof ParentCommandSignal) {
              if (parentCmdSignal === null) parentCmdSignal = outcome.reason;
            } else if (outcome.reason instanceof SubgraphAbortedSignal) {
              subgraphAborted = true;
            } else if (firstError === null) {
              firstError = outcome.reason;
            }
          } else {
            const [doneTask, nodeWrites, nodeGotos, hadGoto] = outcome.value;
            completedNodes.push(doneTask.node_name);
            explicitGotos.push(...nodeGotos);
            if (hadGoto) explicitNodes.add(doneTask.node_name);
            for (const [chName, val] of Object.entries(nodeWrites)) {
              const bucket = writesByChannel[chName] ?? [];
              bucket.push(val);
              writesByChannel[chName] = bucket;
              if (this.schema.channels[chName] instanceof DeltaChannel) {
                const dBucket = deltaWrites[chName] ?? [];
                if (val instanceof Overwrite || val instanceof RemoveItem) {
                  dBucket.push(DeltaChannel.encodeDeltaEntry(val));
                } else if (Array.isArray(val)) {
                  dBucket.push(...val.map((x) => DeltaChannel.encodeDeltaEntry(x)));
                } else {
                  dBucket.push(DeltaChannel.encodeDeltaEntry(val));
                }
                deltaWrites[chName] = dBucket;
              }
            }
          }
        }

        if (firstError !== null) {
          throw firstError;
        }

        if (parentCmdSignal !== null) {
          const mergedChildState =
            Object.keys(writesByChannel).length > 0
              ? this.schema.applyWrites(state, writesByChannel)
              : state;
          throw new ParentCommandSignal({
            update: parentCmdSignal.update,
            goto: parentCmdSignal.goto,
            childState: mergedChildState,
          });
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

        const newParallelEntries: Array<Record<string, unknown>> = [];
        for (const [task, sig] of interruptHits) {
          if (sig.parallel_interrupts && sig.parallel_interrupts.length > 0) {
            for (const subEntry of sig.parallel_interrupts) {
              const subPayload =
                subEntry["payload"] &&
                typeof subEntry["payload"] === "object" &&
                !Array.isArray(subEntry["payload"])
                  ? (subEntry["payload"] as Record<string, unknown>)
                  : {};
              const meta = extractInterruptToolMeta(task.node_name, subPayload);
              newParallelEntries.push({
                ...structuredClone(subEntry),
                node_name: task.node_name,
                task_id: task.task_id,
                tool_name: subEntry["tool_name"] ?? meta.tool_name,
                args: subEntry["args"] ?? meta.args,
                assignment_version: subEntry["assignment_version"] ?? sig.assignment_version,
                plan_hash: subEntry["plan_hash"] ?? sig.plan_hash ?? sig.action_digest,
              });
            }
          } else {
            const meta = extractInterruptToolMeta(task.node_name, sig.payload);
            newParallelEntries.push({
              ticket_id: sig.ticket_id,
              action_digest: sig.action_digest,
              assignment_version: sig.assignment_version,
              plan_hash: sig.plan_hash ?? sig.action_digest,
              node_name: task.node_name,
              task_id: task.task_id,
              tool_name: meta.tool_name,
              args: meta.args,
              payload: sig.payload,
            });
          }
        }
        const allParallelEntries: Array<Record<string, unknown>> = [
          ...newParallelEntries,
          ...pendingCarriedInterrupts,
        ];
        const allRemainingTasks: ScheduledTask[] = [
          ...interruptHits.map(([task]) => task),
          ...pendingCarriedDeferredTasks,
        ];

        if (allParallelEntries.length > 0) {
          renewLease();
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
          const mergedExplicitNodes = [...new Set([...pendingCarriedExplicit, ...explicitNodes])].sort();
          const pendingInt: Record<string, unknown> = {
            ticket_id: primaryEntry["ticket_id"],
            action_digest: primaryEntry["action_digest"],
            assignment_version: primaryEntry["assignment_version"] ?? 1,
            plan_hash: primaryEntry["plan_hash"] ?? primaryEntry["action_digest"],
            node_name: primaryEntry["node_name"],
            task_id: primaryEntry["task_id"],
            tool_name: primaryEntry["tool_name"] ?? primaryMeta.tool_name,
            args: primaryEntry["args"] ?? primaryMeta.args,
            payload: primaryPayload,
            parallel_interrupts: allParallelEntries,
            all_interrupts: allParallelEntries,
            sibling_completed_nodes: mergedSiblings,
            sibling_gotos: CompiledGraph.serializeGotos(mergedSiblingGotos),
            sibling_explicit_nodes: mergedExplicitNodes,
          };
          pendingCarriedInterrupts = [];
          pendingCarriedDeferredTasks = [];
          mergeIntoPendingDeltas(deltaWrites);
          await this.persistCheckpoint({
            runtime: options.runtime,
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
            deferredTasks: [...deferredFanInQueue.values()],
            joinBarriers,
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

        renewLease();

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
        if (pendingCarriedExplicit.size > 0) {
          for (const n of pendingCarriedExplicit) explicitNodes.add(n);
          pendingCarriedExplicit.clear();
        }
        step += 1;
        stepsExecuted += 1;
        const resolvedNext = this.resolveNextTasks({
          completedNodes: mergedCompleted,
          explicitGotos: mergedGotos,
          state,
          step,
          joinBarriers,
          nodesWithExplicitGotos: explicitNodes,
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
            runtime: options.runtime,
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
            deferredTasks: [...deferredFanInQueue.values()],
            joinBarriers,
          });
          currentCpId = nextCpId;
        }
        tasks = nextTasks;
      }

      if (Object.keys(pendingDeltaWrites).length > 0) {
        const flushCpId = this.env.id_gen.nextId("cp");
        await this.persistCheckpoint({
          runtime: options.runtime,
          threadId: options.threadId,
          checkpointId: flushCpId,
          parentCheckpointId: currentCpId,
          step,
          state,
          nextNodes: [],
          pendingInterrupt: null,
          generation,
          deltaWrites: drainPendingDeltas(),
          baseSnapshots,
          scheduledTasks: [],
          deferredTasks: [...deferredFanInQueue.values()],
          joinBarriers,
        });
        currentCpId = flushCpId;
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
      if (acquiredGeneration !== null) {
        this.generationFence.release({
          threadId: options.threadId,
          ownerId: options.ownerId,
          generation: acquiredGeneration,
        });
      }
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
