/**
 * Per-run immutable options, RunScope isolation, typed RunContext<DepsT>, and request envelopes.
 */

import {
  type Message,
  type ModelResponse,
  type Principal,
  type RunEvent,
  type StopReason,
  type ToolCall,
  type UsageMetrics,
  createRunEvent,
} from "../domain/models.js";
import { DeterministicEnv } from "../domain/ports.js";
import type { ToolSpec } from "../domain/protocols.js";

export interface ResolvedRunOptions {
  readonly model: string;
  readonly max_steps: number;
  readonly max_tokens: number;
  readonly temperature: number | null;
  readonly allowed_tools: readonly string[] | null;
  readonly parallel_tool_calls: boolean;
  readonly max_parallel_tool_calls: number;
  readonly wrap_up_on_limit: boolean;
  readonly stop_hook_block_cap: number;
  readonly pause_turn_cap: number;
}

export function createResolvedRunOptions(
  input: {
    model?: string;
    max_steps?: number;
    max_tokens?: number;
    temperature?: number | null;
    allowed_tools?: readonly string[] | null;
    parallel_tool_calls?: boolean;
    max_parallel_tool_calls?: number;
    wrap_up_on_limit?: boolean;
    stop_hook_block_cap?: number;
    pause_turn_cap?: number;
  } = {},
): ResolvedRunOptions {
  const maxSteps = input.max_steps ?? 5;
  const maxTokens = input.max_tokens ?? 1024;
  const temperature = input.temperature !== undefined ? input.temperature : null;
  const stopCap = input.stop_hook_block_cap ?? 3;
  const pauseCap = input.pause_turn_cap ?? 5;
  const maxParallelTools = input.max_parallel_tool_calls ?? 8;
  if (maxSteps < 1 || maxSteps > 20) throw new Error("max_steps must be 1..20");
  if (maxTokens < 16) throw new Error("max_tokens must be >= 16");
  if (maxParallelTools < 1 || maxParallelTools > 64) {
    throw new Error("max_parallel_tool_calls must be 1..64");
  }
  if (
    temperature !== null &&
    (!Number.isFinite(temperature) || temperature < 0 || temperature > 2)
  ) {
    throw new Error("temperature must be within [0.0, 2.0]");
  }
  if (stopCap < 1 || stopCap > 10) throw new Error("stop_hook_block_cap must be 1..10");
  if (pauseCap < 1 || pauseCap > 10) throw new Error("pause_turn_cap must be 1..10");
  return Object.freeze({
    model: input.model ?? "frontier-default",
    max_steps: maxSteps,
    max_tokens: maxTokens,
    temperature,
    allowed_tools: input.allowed_tools ? Object.freeze([...input.allowed_tools]) : null,
    parallel_tool_calls: input.parallel_tool_calls ?? false,
    max_parallel_tool_calls: maxParallelTools,
    wrap_up_on_limit: input.wrap_up_on_limit ?? true,
    stop_hook_block_cap: stopCap,
    pause_turn_cap: pauseCap,
  });
}

export class RunScope {
  private aborted = false;
  private readonly steerQueue: string[] = [];
  public readonly events: RunEvent[] = [];
  public readonly aux_usage: UsageMetrics[] = [];
  public event_listener: ((eventType: string, payload: Record<string, unknown>) => unknown) | null;

  public constructor(
    options: {
      eventListener?: ((eventType: string, payload: Record<string, unknown>) => unknown) | null;
    } = {},
  ) {
    this.event_listener = options.eventListener ?? null;
  }

  public requestAbort(): void {
    this.aborted = true;
  }

  public isAborted(): boolean {
    return this.aborted;
  }

  public enqueueSteer(instruction: string): void {
    this.steerQueue.push(instruction);
  }

  public drainSteers(): string[] {
    return this.steerQueue.splice(0, this.steerQueue.length);
  }
}

export class RunContext<DepsT = unknown> {
  public readonly run_id: string;
  public readonly thread_id: string;
  public readonly principal: Principal;
  public readonly deps: DepsT;
  public readonly options: ResolvedRunOptions;
  public readonly env: DeterministicEnv;
  public readonly scope: RunScope;
  public step = 0;
  public readonly metadata: Record<string, unknown>;

  public constructor(options: {
    runId: string;
    threadId: string;
    principal: Principal;
    deps: DepsT;
    options?: ResolvedRunOptions;
    env?: DeterministicEnv;
    scope?: RunScope;
    step?: number;
    metadata?: Record<string, unknown>;
  }) {
    this.run_id = options.runId;
    this.thread_id = options.threadId;
    this.principal = options.principal;
    this.deps = options.deps;
    this.options = options.options ?? createResolvedRunOptions();
    this.env = options.env ?? new DeterministicEnv();
    this.scope = options.scope ?? new RunScope();
    this.step = options.step ?? 0;
    this.metadata = { ...(options.metadata ?? {}) };
  }

  public emitEvent(eventType: string, payload?: Record<string, unknown> | null): RunEvent {
    const evt = createRunEvent({
      seq: this.scope.events.length + 1,
      run_id: this.run_id,
      event_type: eventType,
      timestamp_utc: this.env.clock.nowUtc(),
      payload: payload ?? {},
    });
    this.scope.events.push(evt);
    if (this.scope.event_listener !== null) {
      this.scope.event_listener(eventType, { ...evt.payload });
    }
    return evt;
  }
}

export interface ModelRequest {
  model: string;
  provider: string;
  messages: Message[];
  tools: readonly ToolSpec[];
  allowed_tools: readonly string[] | null;
  tool_choice: string;
  max_tokens: number;
  temperature: number | null;
  response_format?: unknown;
  provider_options: Record<string, unknown>;
  metadata: Record<string, unknown>;
}

export function createModelRequest(input: {
  model: string;
  provider: string;
  messages: Message[];
  tools?: readonly ToolSpec[];
  allowed_tools?: readonly string[] | null;
  tool_choice?: string;
  max_tokens?: number;
  temperature?: number | null;
  response_format?: unknown;
  provider_options?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}): ModelRequest {
  return {
    model: input.model,
    provider: input.provider,
    messages: [...input.messages],
    tools: input.tools ? [...input.tools] : [],
    allowed_tools: input.allowed_tools !== undefined ? input.allowed_tools : null,
    tool_choice: input.tool_choice ?? "auto",
    max_tokens: input.max_tokens ?? 1024,
    temperature: input.temperature !== undefined ? input.temperature : null,
    response_format: input.response_format ?? null,
    provider_options: { ...(input.provider_options ?? {}) },
    metadata: { ...(input.metadata ?? {}) },
  };
}

export type ExecutionSurface = "tool" | "ptc" | "subagent" | "skill" | "browser";

export interface ToolExecutionRequest {
  readonly call: ToolCall;
  readonly spec: ToolSpec;
  readonly idempotency_key: string | null;
  readonly surface: ExecutionSurface;
  readonly metadata: Record<string, unknown>;
}

export function createToolExecutionRequest(input: {
  call: ToolCall;
  spec: ToolSpec;
  idempotency_key?: string | null;
  surface?: ExecutionSurface;
  metadata?: Record<string, unknown>;
}): ToolExecutionRequest {
  return {
    call: input.call,
    spec: input.spec,
    idempotency_key: input.idempotency_key ?? null,
    surface: input.surface ?? "tool",
    metadata: { ...(input.metadata ?? {}) },
  };
}

export type StopGateAction = "allow" | "continue" | "limit" | "defer" | "failed" | "error";

export interface StopGateDecision {
  readonly action: StopGateAction;
  readonly nudge_message: string;
  readonly reason: string;
  readonly goal_status: string | null;
  readonly condensed_lessons: readonly string[];
}

export function createStopGateDecision(
  input: {
    action?: StopGateAction;
    nudge_message?: string;
    reason?: string;
    goal_status?: string | null;
    condensed_lessons?: readonly string[];
  } = {},
): StopGateDecision {
  return Object.freeze({
    action: input.action ?? "allow",
    nudge_message: input.nudge_message ?? "",
    reason: input.reason ?? "",
    goal_status: input.goal_status ?? null,
    condensed_lessons: Object.freeze([...(input.condensed_lessons ?? [])]),
  });
}

export interface AgentRunOutcome {
  readonly run_id: string;
  readonly thread_id: string;
  readonly stop_reason: StopReason;
  readonly steps_used: number;
  readonly final_message: Message | null;
  readonly messages: Message[];
  readonly total_usage: UsageMetrics;
  readonly events: RunEvent[];
  readonly metadata: Record<string, unknown>;
  readonly last_response: ModelResponse | null;
}
