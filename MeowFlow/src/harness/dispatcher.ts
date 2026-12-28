/**
 * Unified 4-Tier Workflow Dispatcher (`L0 Direct -> L1 Chain -> L2 AgentLoop -> L3 StateGraph`).
 *
 * 1:1 mirror of `MeowAI-python/MeowFlow/src/meowflow/harness/dispatcher.py`.
 */

import { ApprovalRequiredError, PolicyDeniedError } from "../domain/errors.js";
import {
  type ModelResponse,
  type Principal,
  StopReason,
  createMessage,
} from "../domain/models.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import type { LLMProviderProtocol } from "../domain/protocols.js";
import {
  type CompiledGraph,
  DoubleTextingStrategy,
  type RuntimeContext,
} from "../graph/engine.js";
import type { FunctionalWorkflow } from "../graph/functional.js";
import { CapabilityBus } from "./bus.js";
import type { ObservabilityCapability } from "./capabilities/observability.js";
import {
  type ModelRequest,
  type ResolvedRunOptions,
  RunContext,
  RunScope,
  createModelRequest,
  createResolvedRunOptions,
} from "./context.js";
import type { BoundedAgentLoop } from "./loop.js";
import { FourTierPreRouter, PreRouteAction, type PreRouteDecision } from "./pre-router.js";

export enum WorkflowTier {
  L0_DIRECT_MODEL = "l0_direct_model",
  L1_DETERMINISTIC_CHAIN = "l1_deterministic_chain",
  L2_AGENT_LOOP = "l2_agent_loop",
  L3_STATE_GRAPH = "l3_state_graph",
}

export class EscalateWorkflowError extends Error {
  public readonly reason: string;
  public readonly target_route: string | null;
  public readonly partial_output: unknown;

  public constructor(
    reason: string,
    options: { targetRoute?: string | null; partialOutput?: unknown } = {},
  ) {
    super(reason);
    this.name = "EscalateWorkflowError";
    this.reason = reason;
    this.target_route = options.targetRoute ?? null;
    this.partial_output = options.partialOutput ?? null;
  }
}

export type DirectModelFn = (
  query: string,
  ctx: RunContext<unknown>,
) => Promise<string | ModelResponse> | string | ModelResponse;

export type ChainFn = (
  query: string,
  context: Record<string, unknown>,
) => Promise<unknown> | unknown;

export interface TieredDispatchResult {
  readonly run_id: string;
  readonly thread_id: string;
  readonly status: "completed" | "interrupted" | "aborted" | "failed";
  readonly answer: string;
  readonly route_id: string;
  readonly tier: WorkflowTier;
  readonly router_tier: string;
  readonly checkpoint_id: string | null;
  readonly pending_interrupt: Record<string, unknown> | null;
  readonly executed_nodes: readonly string[];
  readonly escalated: boolean;
  readonly escalation_history: ReadonlyArray<Record<string, unknown>>;
  readonly pre_route_decision: PreRouteDecision | null;
  readonly metadata: Readonly<Record<string, unknown>>;
}

export type ResultValidatorFn = (result: TieredDispatchResult) => readonly [boolean, string];

export interface WorkflowTarget {
  readonly route_id: string;
  readonly tier: WorkflowTier;
  readonly direct_llm?: LLMProviderProtocol | null;
  readonly direct_fn?: DirectModelFn | null;
  readonly direct_system_prompt?: string;
  readonly chain_fn?: ChainFn | null;
  readonly functional_workflow?: FunctionalWorkflow<Record<string, unknown>, unknown> | null;
  readonly agent_loop?: BoundedAgentLoop | null;
  readonly graph?: CompiledGraph | null;
  readonly escalate_to?: string | null;
  readonly result_validator?: ResultValidatorFn | null;
  readonly run_options?: ResolvedRunOptions | null;
  readonly description?: string;
}

export function createWorkflowTarget(input: WorkflowTarget): WorkflowTarget {
  if (input.tier === WorkflowTier.L0_DIRECT_MODEL && !input.direct_llm && !input.direct_fn) {
    throw new Error(`L0 target '${input.route_id}' requires direct_llm or direct_fn`);
  }
  if (
    input.tier === WorkflowTier.L1_DETERMINISTIC_CHAIN &&
    !input.chain_fn &&
    !input.functional_workflow &&
    !input.graph
  ) {
    throw new Error(
      `L1 target '${input.route_id}' requires chain_fn, functional_workflow, or linear graph`,
    );
  }
  if (input.tier === WorkflowTier.L2_AGENT_LOOP && !input.agent_loop) {
    throw new Error(`L2 target '${input.route_id}' requires agent_loop`);
  }
  if (input.tier === WorkflowTier.L3_STATE_GRAPH && !input.graph) {
    throw new Error(`L3 target '${input.route_id}' requires graph`);
  }
  return Object.freeze({ ...input });
}

export interface RoutingRoiSnapshot {
  readonly total_dispatches: number;
  readonly tier_counts: Readonly<Record<string, number>>;
  readonly router_tier_counts: Readonly<Record<string, number>>;
  readonly zero_llm_route_count: number;
  readonly zero_llm_route_ratio: number;
  readonly escalation_count: number;
  readonly escalation_rate: number;
  readonly clarify_count: number;
  readonly handoff_count: number;
}

const ZERO_LLM_ROUTER_TIERS = new Set([
  "tier1_rule",
  "tier2_embedding",
  "tier3_ml_classifier",
]);

function isModelResponse(val: unknown): val is ModelResponse {
  return (
    val !== null &&
    typeof val === "object" &&
    "message" in val &&
    "stop_reason" in val &&
    "response_id" in val
  );
}

export class TieredWorkflowDispatcher {
  public readonly pre_router: FourTierPreRouter;
  public readonly capability_bus: CapabilityBus;
  public readonly observability: ObservabilityCapability | null;
  public readonly default_route: string;
  public readonly default_escalation_route: string;
  public readonly env: DeterministicEnv;
  private readonly targets = new Map<string, WorkflowTarget>();
  private totalDispatches = 0;
  private readonly tierCounts: Record<string, number> = {};
  private readonly routerTierCounts: Record<string, number> = {};
  private zeroLlmRouteCount = 0;
  private escalationCount = 0;
  private clarifyCount = 0;
  private handoffCount = 0;

  public constructor(
    options: {
      preRouter?: FourTierPreRouter | null;
      capabilityBus?: CapabilityBus | null;
      observability?: ObservabilityCapability | null;
      defaultRoute?: string;
      defaultEscalationRoute?: string;
      env?: DeterministicEnv | null;
    } = {},
  ) {
    this.default_route = options.defaultRoute ?? "default";
    this.default_escalation_route = options.defaultEscalationRoute ?? "default";
    this.pre_router =
      options.preRouter ??
      new FourTierPreRouter({
        fallbackRoute: this.default_route,
        escalationRoute: this.default_escalation_route,
      });
    this.capability_bus = options.capabilityBus ?? new CapabilityBus();
    this.observability = options.observability ?? null;
    this.env = options.env ?? new DeterministicEnv();
  }

  public register(target: WorkflowTarget): void {
    const validated = createWorkflowTarget(target);
    this.targets.set(validated.route_id.trim(), validated);
  }

  public getTarget(routeId: string): WorkflowTarget | null {
    return this.targets.get(routeId.trim()) ?? null;
  }

  public listTargets(): Array<{ route_id: string; tier: string; description: string }> {
    return [...this.targets.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => ({
        route_id: k,
        tier: v.tier,
        description: v.description ?? "",
      }));
  }

  public roiSnapshot(): RoutingRoiSnapshot {
    const total = this.totalDispatches;
    return Object.freeze({
      total_dispatches: total,
      tier_counts: { ...this.tierCounts },
      router_tier_counts: { ...this.routerTierCounts },
      zero_llm_route_count: this.zeroLlmRouteCount,
      zero_llm_route_ratio: total > 0 ? Number((this.zeroLlmRouteCount / total).toFixed(4)) : 0.0,
      escalation_count: this.escalationCount,
      escalation_rate: total > 0 ? Number((this.escalationCount / total).toFixed(4)) : 0.0,
      clarify_count: this.clarifyCount,
      handoff_count: this.handoffCount,
    });
  }

  private recordMetrics(input: {
    routerTier: string;
    executedTier: WorkflowTier | null;
    escalated: boolean;
    action: PreRouteAction;
  }): void {
    this.totalDispatches += 1;
    this.routerTierCounts[input.routerTier] = (this.routerTierCounts[input.routerTier] ?? 0) + 1;
    if (ZERO_LLM_ROUTER_TIERS.has(input.routerTier)) {
      this.zeroLlmRouteCount += 1;
    }
    if (input.executedTier !== null) {
      this.tierCounts[input.executedTier] = (this.tierCounts[input.executedTier] ?? 0) + 1;
    }
    if (input.escalated) this.escalationCount += 1;
    if (input.action === PreRouteAction.CLARIFY) this.clarifyCount += 1;
    else if (input.action === PreRouteAction.HANDOFF_HUMAN) this.handoffCount += 1;

    if (this.observability !== null) {
      const m = this.observability.metric_counters;
      const rk = `routing.router_tier.${input.routerTier}`;
      m[rk] = (m[rk] ?? 0) + 1;
      if (input.executedTier !== null) {
        const wk = `routing.workflow_tier.${input.executedTier}`;
        m[wk] = (m[wk] ?? 0) + 1;
      }
      if (input.escalated) {
        m["routing.escalations"] = (m["routing.escalations"] ?? 0) + 1;
      }
    }
  }

  private async runTarget(options: {
    target: WorkflowTarget;
    decision: PreRouteDecision;
    query: string;
    principal: Principal;
    threadId: string;
    runId: string;
    runtimeContext: RuntimeContext<unknown> | null;
    signal: AbortSignal | null;
    steerQueue: string[] | null;
    doubleTexting: DoubleTextingStrategy;
    traceparent: string | null;
    priorContext: Record<string, unknown>;
  }): Promise<TieredDispatchResult> {
    const { target, decision, query, principal, threadId, runId, runtimeContext, priorContext } =
      options;

    if (target.tier === WorkflowTier.L0_DIRECT_MODEL) {
      const scope = new RunScope({
        eventListener: runtimeContext?.stream_writer ?? null,
      });
      if (options.signal?.aborted) scope.requestAbort();
      const runMeta: Record<string, unknown> = {
        workflow_tier: WorkflowTier.L0_DIRECT_MODEL,
        pre_route_decision: decision,
        ...priorContext,
      };
      if (options.traceparent) runMeta["traceparent"] = options.traceparent;
      const runCtx = new RunContext({
        runId,
        threadId,
        principal,
        deps: runtimeContext ? runtimeContext.deps : null,
        options:
          target.run_options ?? createResolvedRunOptions({ model: decision.target_model }),
        env: this.env,
        scope,
        metadata: runMeta,
      });
      let msgs = [
        createMessage({
          message_id: this.env.id_gen.nextId("sys"),
          role: "system",
          content:
            target.direct_system_prompt ?? "You are a concise, accurate enterprise assistant.",
        }),
        createMessage({
          message_id: this.env.id_gen.nextId("usr"),
          role: "user",
          content: query,
        }),
      ];
      msgs = await this.capability_bus.runStart(runCtx, msgs);
      msgs = await this.capability_bus.runInput(runCtx, msgs);
      let answer = "";
      if (target.direct_fn) {
        const out = await target.direct_fn(query, runCtx);
        answer = isModelResponse(out) ? out.message.content : String(out ?? "");
      } else {
        const llm = target.direct_llm!;
        const req = createModelRequest({
          model: decision.target_model || runCtx.options.model,
          provider: decision.target_provider || llm.provider_name,
          messages: msgs,
          max_tokens: runCtx.options.max_tokens,
          temperature: runCtx.options.temperature,
        });
        const resp = await this.capability_bus.executeModelCall(
          runCtx,
          req,
          async (_c: RunContext<unknown>, r: ModelRequest) =>
            llm.generate({
              model: r.model,
              messages: r.messages,
              tools: r.tools,
              allowedTools: r.allowed_tools,
              toolChoice: r.tool_choice,
              maxTokens: r.max_tokens,
              temperature: r.temperature,
              responseFormat: r.response_format,
              metadata: r.metadata,
            }),
        );
        answer = resp.message.content;
      }
      await this.capability_bus.runEnd(runCtx, null);
      return Object.freeze({
        run_id: runId,
        thread_id: threadId,
        status: "completed",
        answer,
        route_id: target.route_id,
        tier: WorkflowTier.L0_DIRECT_MODEL,
        router_tier: decision.tier,
        checkpoint_id: null,
        pending_interrupt: null,
        executed_nodes: [`l0:${target.route_id}`],
        escalated: false,
        escalation_history: [],
        pre_route_decision: decision,
        metadata: {},
      });
    }

    if (target.tier === WorkflowTier.L1_DETERMINISTIC_CHAIN) {
      if (target.functional_workflow) {
        const fres = await target.functional_workflow.ainvoke(
          { query, tenant_id: principal.tenant_id, ...priorContext },
          { threadId, runtimeContext },
        );
        return Object.freeze({
          run_id: runId,
          thread_id: threadId,
          status: fres.status === "interrupted" ? "interrupted" : "completed",
          answer: fres.value == null ? "" : String(fres.value),
          route_id: target.route_id,
          tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
          router_tier: decision.tier,
          checkpoint_id: fres.checkpoint_id,
          pending_interrupt: fres.pending_interrupt,
          executed_nodes:
            fres.executed_tasks.length > 0 ? [...fres.executed_tasks] : [`l1:${target.route_id}`],
          escalated: false,
          escalation_history: [],
          pre_route_decision: decision,
          metadata: {},
        });
      }
      if (target.graph) {
        const gres = await target.graph.ainvoke(
          { query, tenant_id: principal.tenant_id, ...priorContext },
          {
            threadId,
            ownerId: principal.user_id,
            doubleTexting: options.doubleTexting,
            runtimeContext,
            signal: options.signal,
            steerQueue: options.steerQueue ?? undefined,
          },
        );
        const rawTrace = gres.state["trace"];
        return Object.freeze({
          run_id: runId,
          thread_id: threadId,
          status: gres.status as "completed" | "interrupted" | "aborted" | "failed",
          answer: String(gres.state["answer"] ?? ""),
          route_id: target.route_id,
          tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
          router_tier: decision.tier,
          checkpoint_id: gres.checkpoint_id,
          pending_interrupt: gres.pending_interrupt,
          executed_nodes: Array.isArray(rawTrace)
            ? rawTrace.map(String)
            : [`l1:${target.route_id}`],
          escalated: false,
          escalation_history: [],
          pre_route_decision: decision,
          metadata: {},
        });
      }
      const chainCtx: Record<string, unknown> = {
        run_id: runId,
        thread_id: threadId,
        principal,
        tenant_id: principal.tenant_id,
        runtime_context: runtimeContext,
        decision,
        ...priorContext,
      };
      const val = await target.chain_fn!(query, chainCtx);
      return Object.freeze({
        run_id: runId,
        thread_id: threadId,
        status: "completed",
        answer: val == null ? "" : String(val),
        route_id: target.route_id,
        tier: WorkflowTier.L1_DETERMINISTIC_CHAIN,
        router_tier: decision.tier,
        checkpoint_id: null,
        pending_interrupt: null,
        executed_nodes: [`l1:${target.route_id}`],
        escalated: false,
        escalation_history: [],
        pre_route_decision: decision,
        metadata: {},
      });
    }

    if (target.tier === WorkflowTier.L2_AGENT_LOOP) {
      const loop = target.agent_loop!;
      const baseOpts =
        target.run_options ?? createResolvedRunOptions({ model: decision.target_model });
      const effAllowed =
        decision.allowed_tools !== null ? decision.allowed_tools : baseOpts.allowed_tools;
      const effOpts =
        effAllowed !== baseOpts.allowed_tools
          ? createResolvedRunOptions({ ...baseOpts, allowed_tools: effAllowed })
          : baseOpts;
      const scope = new RunScope({
        eventListener: runtimeContext?.stream_writer ?? null,
      });
      if (options.signal?.aborted) scope.requestAbort();
      if (options.steerQueue && options.steerQueue.length > 0) {
        for (const st of options.steerQueue.splice(0, options.steerQueue.length)) {
          scope.enqueueSteer(st);
        }
      }
      const loopMeta: Record<string, unknown> = {
        workflow_tier: WorkflowTier.L2_AGENT_LOOP,
        pre_route_decision: decision,
        ...priorContext,
      };
      if (options.traceparent) loopMeta["traceparent"] = options.traceparent;
      const loopCtx = new RunContext({
        runId,
        threadId,
        principal,
        deps: runtimeContext ? runtimeContext.deps : null,
        options: effOpts,
        env: this.env,
        scope,
        metadata: loopMeta,
      });
      const outcome = await loop.arun({ userInput: query, ctx: loopCtx });
      if (
        outcome.stop_reason === StopReason.BUDGET_EXCEEDED ||
        outcome.stop_reason === StopReason.LOOP_DETECTED
      ) {
        throw new EscalateWorkflowError(
          `L2 AgentLoop did not converge (stop_reason=${outcome.stop_reason})`,
          { partialOutput: outcome.final_message ? outcome.final_message.content : "" },
        );
      }
      return Object.freeze({
        run_id: runId,
        thread_id: threadId,
        status: outcome.stop_reason === StopReason.ABORTED ? "aborted" : "completed",
        answer: outcome.final_message ? outcome.final_message.content : "",
        route_id: target.route_id,
        tier: WorkflowTier.L2_AGENT_LOOP,
        router_tier: decision.tier,
        checkpoint_id: null,
        pending_interrupt: null,
        executed_nodes: [`l2:${target.route_id}:steps=${outcome.steps_used}`],
        escalated: false,
        escalation_history: [],
        pre_route_decision: decision,
        metadata: { steps_used: outcome.steps_used, stop_reason: outcome.stop_reason },
      });
    }

    // WorkflowTier.L3_STATE_GRAPH
    const graph = target.graph!;
    const initState: Record<string, unknown> = {
      query,
      tenant_id: principal.tenant_id,
    };
    const schemaChannels = graph.schema.channels;
    const extras: Record<string, unknown> = {
      pre_route_decision: decision,
      traceparent: options.traceparent,
      ...priorContext,
    };
    for (const [k, v] of Object.entries(extras)) {
      if (k in schemaChannels && v != null) {
        initState[k] = v;
      }
    }
    const gres = await graph.ainvoke(initState, {
      threadId,
      ownerId: principal.user_id,
      doubleTexting: options.doubleTexting,
      runtimeContext,
      signal: options.signal,
      steerQueue: options.steerQueue ?? undefined,
    });
    const rawTrace = gres.state["trace"];
    return Object.freeze({
      run_id: runId,
      thread_id: threadId,
      status: gres.status as "completed" | "interrupted" | "aborted" | "failed",
      answer: String(gres.state["answer"] ?? ""),
      route_id: target.route_id,
      tier: WorkflowTier.L3_STATE_GRAPH,
      router_tier: decision.tier,
      checkpoint_id: gres.checkpoint_id,
      pending_interrupt: gres.pending_interrupt,
      executed_nodes: Array.isArray(rawTrace) ? rawTrace.map(String) : [],
      escalated: false,
      escalation_history: [],
      pre_route_decision: decision,
      metadata: {},
    });
  }

  public async adispatch(options: {
    query: string;
    principal: Principal;
    threadId: string;
    runId: string;
    context?: Record<string, unknown> | null;
    explicitRoute?: string | null;
    classifierScores?: ReadonlyArray<readonly [string, number]> | null;
    runtimeContext?: RuntimeContext<unknown> | null;
    signal?: AbortSignal | null;
    steerQueue?: string[] | null;
    doubleTexting?: DoubleTextingStrategy;
    traceparent?: string | null;
    maxEscalations?: number;
  }): Promise<TieredDispatchResult> {
    const routeCtx: Record<string, unknown> = {
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      roles: [...options.principal.roles],
      scopes: [...options.principal.scopes],
      ...(options.context ?? {}),
    };

    const decision: PreRouteDecision = options.explicitRoute
      ? Object.freeze({
          tier: "tier1_rule",
          action: PreRouteAction.ROUTE,
          target_route: options.explicitRoute,
          target_provider: "scripted",
          target_model: "frontier-default",
          allowed_tools: null,
          confidence: 1.0,
          margin: 1.0,
          requires_human_review: false,
          clarify_prompt: null,
          reason: `Explicit target route '${options.explicitRoute}'`,
        })
      : await this.pre_router.aroute(options.query, {
          classifierScores: options.classifierScores ?? null,
          context: routeCtx,
        });

    if (options.runtimeContext?.stream_writer) {
      options.runtimeContext.stream_writer(
        "pre_routed",
        decision as unknown as Record<string, unknown>,
      );
    }

    if (
      decision.action === PreRouteAction.CLARIFY ||
      decision.action === PreRouteAction.HANDOFF_HUMAN
    ) {
      const ticketId = this.env.id_gen.nextId("rtint");
      const pending: Record<string, unknown> = {
        ticket_id: ticketId,
        kind:
          decision.action === PreRouteAction.CLARIFY
            ? "pre_router_clarify"
            : "pre_router_handoff",
        clarify_prompt: decision.clarify_prompt,
        reason: decision.reason,
        action_digest: sha256Hex({ action: decision.action, query: options.query.slice(0, 200) }),
        decision,
      };
      this.recordMetrics({
        routerTier: decision.tier,
        executedTier: null,
        escalated: false,
        action: decision.action,
      });
      return Object.freeze({
        run_id: options.runId,
        thread_id: options.threadId,
        status: "interrupted",
        answer: "",
        route_id: decision.target_route,
        tier: WorkflowTier.L3_STATE_GRAPH,
        router_tier: decision.tier,
        checkpoint_id: null,
        pending_interrupt: pending,
        executed_nodes: [],
        escalated: false,
        escalation_history: [],
        pre_route_decision: decision,
        metadata: {},
      });
    }

    let currentDecision = decision;
    const initialRouterTier = decision.tier;
    const escalationCap = Math.max(0, Math.trunc(options.maxEscalations ?? 2));
    let escalationsUsed = 0;
    const escalationHistory: Array<Record<string, unknown>> = [];
    let priorContext: Record<string, unknown> = {};

    for (;;) {
      const target =
        this.targets.get(currentDecision.target_route) ?? this.targets.get(this.default_route);
      if (!target) {
        throw new Error(
          `No workflow target registered for route '${currentDecision.target_route}' or default_route '${this.default_route}'`,
        );
      }

      let escReason: string | null = null;
      let escTargetOverride: string | null = null;
      let partialOut: unknown = null;
      let result: TieredDispatchResult | null = null;

      try {
        result = await this.runTarget({
          target,
          decision: currentDecision,
          query: options.query,
          principal: options.principal,
          threadId: options.threadId,
          runId: options.runId,
          runtimeContext: options.runtimeContext ?? null,
          signal: options.signal ?? null,
          steerQueue: options.steerQueue ?? null,
          doubleTexting: options.doubleTexting ?? DoubleTextingStrategy.REJECT,
          traceparent: options.traceparent ?? null,
          priorContext,
        });
        if (target.result_validator && result.status === "completed") {
          const [ok, valReason] = target.result_validator(result);
          if (!ok) {
            escReason = `validator_rejected:${valReason}`;
            partialOut = result.answer;
          }
        }
      } catch (err) {
        if (err instanceof ApprovalRequiredError) {
          if (target.tier === WorkflowTier.L3_STATE_GRAPH) throw err;
          escReason = `approval_required:${err.message}`;
        } else if (err instanceof EscalateWorkflowError) {
          escReason = err.reason;
          escTargetOverride = err.target_route;
          partialOut = err.partial_output;
        } else {
          throw err;
        }
      }

      if (escReason === null && result !== null) {
        this.recordMetrics({
          routerTier: initialRouterTier,
          executedTier: result.tier,
          escalated: escalationsUsed > 0,
          action: escalationsUsed > 0 ? PreRouteAction.ESCALATE : PreRouteAction.ROUTE,
        });
        return Object.freeze({
          ...result,
          router_tier: initialRouterTier,
          escalated: escalationsUsed > 0,
          escalation_history: [...escalationHistory],
        });
      }

      const nextRoute = escTargetOverride ?? target.escalate_to ?? this.default_escalation_route;
      if (
        escalationsUsed >= escalationCap ||
        nextRoute === target.route_id ||
        !this.targets.has(nextRoute)
      ) {
        if (result !== null) {
          this.recordMetrics({
            routerTier: initialRouterTier,
            executedTier: result.tier,
            escalated: escalationsUsed > 0,
            action: PreRouteAction.ROUTE,
          });
          return Object.freeze({
            ...result,
            router_tier: initialRouterTier,
            escalated: escalationsUsed > 0,
            escalation_history: [...escalationHistory],
            metadata: { ...result.metadata, escalation_exhausted_reason: escReason },
          });
        }
        throw new PolicyDeniedError(
          `Workflow escalation exhausted after ${escalationsUsed} attempt(s): ${escReason}`,
          { ruleId: "WORKFLOW_ESCALATION_EXHAUSTED" },
        );
      }

      escalationsUsed += 1;
      const nextDecision = this.pre_router.escalate(currentDecision, {
        reason: escReason ?? "escalated",
        targetRoute: nextRoute,
      });
      const escRecord: Record<string, unknown> = {
        from_route: target.route_id,
        from_tier: target.tier,
        to_route: nextRoute,
        reason: escReason,
        attempt: escalationsUsed,
      };
      escalationHistory.push(escRecord);
      priorContext = {
        escalation_reason: escReason,
        escalation_history: [...escalationHistory],
        prior_output: partialOut,
      };
      if (options.runtimeContext?.stream_writer) {
        options.runtimeContext.stream_writer("workflow_escalated", escRecord);
      }
      currentDecision = nextDecision;
    }
  }
}
