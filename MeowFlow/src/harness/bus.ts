/**
 * Orthogonal CapabilityBus: topological sort, same-ID merge, 10-stage onion spine & timeout isolation.
 */

import { ToolArgumentValidator } from "@meowai/core";

import {
  ErrorClass,
  MeowFlowError,
  TerminalBusinessError,
  ToolResultEnvelope,
} from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  type ToolResult,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { InterruptSignal } from "../graph/hitl.js";
import {
  type AgentRunOutcome,
  type ModelRequest,
  type RunContext,
  type StopGateDecision,
  type ToolExecutionRequest,
  createStopGateDecision,
  createToolExecutionRequest,
} from "./context.js";

export class HookTimeoutError extends MeowFlowError {
  public constructor(capabilityId: string, hookName: string, timeoutSeconds: number) {
    super(
      `Capability '${capabilityId}' hook '${hookName}' timed out after ${timeoutSeconds}s`,
      {
        errorClass: ErrorClass.FATAL_SECURITY,
        errorCode: "HOOK_TIMEOUT",
        hint: "Inspect hung capability hook or increase hook_timeout_seconds intentionally.",
        retryable: false,
      },
    );
  }
}

export type ModelCallNext = (
  ctx: RunContext<unknown>,
  request: ModelRequest,
) => Promise<ModelResponse>;

export type ToolCallNext = (
  ctx: RunContext<unknown>,
  toolReq: ToolExecutionRequest,
) => Promise<ToolResult>;

export class BaseCapability {
  public readonly capability_id: string = "base";
  public readonly capability_role: "middleware" | "observer" | "guardrail" = "middleware";
  public readonly runs_before: readonly string[] = [];
  public readonly runs_after: readonly string[] = [];
  public hook_timeout_seconds = 5.0;
  public on_failure: "block" | "warn" = "block";

  public merge(other: BaseCapability): BaseCapability {
    return other;
  }

  public async onRunStart(_ctx: RunContext<unknown>, messages: Message[]): Promise<Message[]> {
    return messages;
  }

  public async onInput(_ctx: RunContext<unknown>, messages: Message[]): Promise<Message[]> {
    return messages;
  }

  public async onSystemPrompt(_ctx: RunContext<unknown>, systemPrompt: string): Promise<string> {
    return systemPrompt;
  }

  public async onBeforeModelRequest(
    _ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    return request;
  }

  public async wrapModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    callNext: ModelCallNext,
  ): Promise<ModelResponse> {
    return callNext(ctx, request);
  }

  public async onAfterModelResponse(
    _ctx: RunContext<unknown>,
    _request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    return response;
  }

  public async onPermissionAndHitl(
    _ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<ToolExecutionRequest> {
    return toolReq;
  }

  public async wrapToolExecute(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    callNext: ToolCallNext,
  ): Promise<ToolResult> {
    return callNext(ctx, toolReq);
  }

  public async onAfterToolResult(
    _ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    return result;
  }

  public async onStopGate(
    _ctx: RunContext<unknown>,
    _messages: Message[],
    _response: ModelResponse,
  ): Promise<StopGateDecision> {
    return createStopGateDecision({ action: "allow" });
  }

  public async onRunEnd(
    _ctx: RunContext<unknown>,
    _outcome: AgentRunOutcome | null,
  ): Promise<void> {}
}

export const KNOWN_BUILTIN_CAPABILITY_IDS: ReadonlySet<string> = new Set([
  "observability",
  "budget_and_loop",
  "security_guardrails",
  "context_compaction",
  "gateway_resilience",
  "policy_authz",
  "verifier_gate",
  "knowledge_evidence",
  "customization_slot",
  "pre_router_tool_selector",
]);

export interface CapabilityOrderIssue {
  readonly code: "DUPLICATE_CAPABILITY_ID" | "DANGLING_ORDER_DEP";
  readonly capability_id: string;
  readonly target: string;
  readonly message: string;
}

export function validateCapabilityOrder(
  capabilities: readonly BaseCapability[],
  options: { ignoreKnownOptionalSlots?: boolean } = {},
): CapabilityOrderIssue[] {
  const ignoreKnown = options.ignoreKnownOptionalSlots ?? true;
  const issues: CapabilityOrderIssue[] = [];
  const seen = new Map<string, BaseCapability>();
  const allIds = new Set(capabilities.map((c) => c.capability_id));

  for (const cap of capabilities) {
    const cid = cap.capability_id;
    const existing = seen.get(cid);
    if (existing !== undefined && existing.merge === BaseCapability.prototype.merge) {
      issues.push(
        Object.freeze({
          code: "DUPLICATE_CAPABILITY_ID",
          capability_id: cid,
          target: cid,
          message: `Duplicate capability_id '${cid}' uses default BaseCapability.merge() which silently overwrites the previous registration.`,
        }),
      );
    }
    seen.set(cid, cap);
  }

  for (const cap of capabilities) {
    const cid = cap.capability_id;
    for (const target of cap.runs_before) {
      if (target === cid) continue;
      if (!allIds.has(target) && !(ignoreKnown && KNOWN_BUILTIN_CAPABILITY_IDS.has(target))) {
        issues.push(
          Object.freeze({
            code: "DANGLING_ORDER_DEP",
            capability_id: cid,
            target,
            message: `Capability '${cid}' declares runs_before='${target}' which is not registered.`,
          }),
        );
      }
    }
    for (const dep of cap.runs_after) {
      if (dep === cid) continue;
      if (!allIds.has(dep) && !(ignoreKnown && KNOWN_BUILTIN_CAPABILITY_IDS.has(dep))) {
        issues.push(
          Object.freeze({
            code: "DANGLING_ORDER_DEP",
            capability_id: cid,
            target: dep,
            message: `Capability '${cid}' declares runs_after='${dep}' which is not registered.`,
          }),
        );
      }
    }
  }
  return issues;
}

export function resolveCapabilityOrder(
  capabilities: readonly BaseCapability[],
): readonly BaseCapability[] {
  const merged = new Map<string, BaseCapability>();
  const insertionOrder: string[] = [];

  for (const cap of capabilities) {
    const cid = cap.capability_id;
    const existing = merged.get(cid);
    if (existing !== undefined) {
      merged.set(cid, existing.merge(cap));
    } else {
      merged.set(cid, cap);
      insertionOrder.push(cid);
    }
  }

  const indegree = new Map<string, number>();
  const adjacency = new Map<string, Set<string>>();
  for (const cid of insertionOrder) {
    indegree.set(cid, 0);
    adjacency.set(cid, new Set<string>());
  }

  for (const [cid, cap] of merged.entries()) {
    for (const target of cap.runs_before) {
      if (merged.has(target) && target !== cid && !adjacency.get(cid)!.has(target)) {
        adjacency.get(cid)!.add(target);
        indegree.set(target, (indegree.get(target) ?? 0) + 1);
      }
    }
    for (const dep of cap.runs_after) {
      if (merged.has(dep) && dep !== cid && !adjacency.get(dep)!.has(cid)) {
        adjacency.get(dep)!.add(cid);
        indegree.set(cid, (indegree.get(cid) ?? 0) + 1);
      }
    }
  }

  const rank = new Map<string, number>();
  insertionOrder.forEach((cid, idx) => rank.set(cid, idx));
  const compareIds = (a: string, b: string): number => {
    const ra = rank.get(a) ?? 0;
    const rb = rank.get(b) ?? 0;
    if (ra !== rb) return ra - rb;
    return a.localeCompare(b);
  };

  const ready = [...indegree.entries()]
    .filter(([, deg]) => deg === 0)
    .map(([cid]) => cid)
    .sort(compareIds);

  const ordered: BaseCapability[] = [];
  while (ready.length > 0) {
    const current = ready.shift()!;
    ordered.push(merged.get(current)!);
    const nexts = [...(adjacency.get(current) ?? [])].sort(compareIds);
    for (const nxt of nexts) {
      const nextDeg = (indegree.get(nxt) ?? 0) - 1;
      indegree.set(nxt, nextDeg);
      if (nextDeg === 0) {
        ready.push(nxt);
      }
    }
    ready.sort(compareIds);
  }

  if (ordered.length !== merged.size) {
    const unresolved = [...indegree.entries()]
      .filter(([, deg]) => deg > 0)
      .map(([cid]) => cid)
      .sort();
    throw new Error(`Cyclic capability ordering detected among: ${JSON.stringify(unresolved)}`);
  }
  return Object.freeze(ordered);
}

class InternalTimeoutSentinel extends Error {}

export class CapabilityBus {
  private readonly _capabilities: readonly BaseCapability[];
  private readonly _orderIssues: readonly CapabilityOrderIssue[];

  public constructor(
    capabilities: readonly BaseCapability[] = [],
    options: { strict?: boolean } = {},
  ) {
    const issues = validateCapabilityOrder(capabilities);
    this._orderIssues = Object.freeze(issues);
    if (options.strict && issues.length > 0) {
      throw new Error(issues.map((i) => i.message).join("; "));
    }
    this._capabilities = resolveCapabilityOrder(capabilities);
  }

  public get order_issues(): readonly CapabilityOrderIssue[] {
    return this._orderIssues;
  }

  public validateOrder(
    options: { ignoreKnownOptionalSlots?: boolean } = {},
  ): CapabilityOrderIssue[] {
    return validateCapabilityOrder(this._capabilities, options);
  }

  public get capabilities(): readonly BaseCapability[] {
    return this._capabilities;
  }

  public get capability_ids(): readonly string[] {
    return this._capabilities.map((c) => c.capability_id);
  }

  public get(capabilityId: string): BaseCapability | null {
    return this._capabilities.find((c) => c.capability_id === capabilityId) ?? null;
  }

  private async runWithTimeout<T>(options: {
    cap: BaseCapability;
    hookName: string;
    promise: Promise<T>;
    ctx: RunContext<unknown>;
    fallback: T;
  }): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeoutMs = Math.max(1, Math.round(options.cap.hook_timeout_seconds * 1000));
    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new InternalTimeoutSentinel()), timeoutMs);
    });
    try {
      const res = await Promise.race([options.promise, timeoutPromise]);
      // Strict Observer invariant: read-only observers NEVER mutate payloads or block execution!
      if (options.cap.capability_role === "observer") {
        return options.fallback;
      }
      return res;
    } catch (err) {
      if (err instanceof InternalTimeoutSentinel) {
        const timeoutErr = new HookTimeoutError(
          options.cap.capability_id,
          options.hookName,
          options.cap.hook_timeout_seconds,
        );
        options.ctx.emitEvent("hook_timeout", {
          capability_id: options.cap.capability_id,
          hook: options.hookName,
          mode: options.cap.on_failure,
        });
        if (options.cap.capability_role !== "observer" && options.cap.on_failure === "block") {
          throw timeoutErr;
        }
        return options.fallback;
      }
      if (options.cap.capability_role === "observer") {
        options.ctx.emitEvent("observer_hook_error", {
          capability_id: options.cap.capability_id,
          hook: options.hookName,
          error: err instanceof Error ? err.message : String(err),
        });
        return options.fallback;
      }
      throw err;
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }

  public async runEnd(
    ctx: RunContext<unknown>,
    outcome: AgentRunOutcome | null,
  ): Promise<void> {
    for (let i = this._capabilities.length - 1; i >= 0; i -= 1) {
      const cap = this._capabilities[i]!;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutMs = Math.max(1, Math.round(cap.hook_timeout_seconds * 1000));
      const timeoutPromise = new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new InternalTimeoutSentinel()), timeoutMs);
      });
      try {
        await Promise.race([cap.onRunEnd(ctx, outcome), timeoutPromise]);
      } catch (err) {
        ctx.emitEvent("run_end_hook_error", {
          capability_id: cap.capability_id,
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
    }
  }

  public async runStart(ctx: RunContext<unknown>, messages: Message[]): Promise<Message[]> {
    let cur = [...messages];
    for (const cap of this._capabilities) {
      cur = await this.runWithTimeout({
        cap,
        hookName: "on_run_start",
        promise: cap.onRunStart(ctx, cur),
        ctx,
        fallback: cur,
      });
    }
    return cur;
  }

  public async runInput(ctx: RunContext<unknown>, messages: Message[]): Promise<Message[]> {
    let cur = [...messages];
    for (const cap of this._capabilities) {
      cur = await this.runWithTimeout({
        cap,
        hookName: "on_input",
        promise: cap.onInput(ctx, cur),
        ctx,
        fallback: cur,
      });
    }
    return cur;
  }

  public async buildSystemPrompt(ctx: RunContext<unknown>, basePrompt: string): Promise<string> {
    let prompt = basePrompt;
    for (const cap of this._capabilities) {
      prompt = await this.runWithTimeout({
        cap,
        hookName: "on_system_prompt",
        promise: cap.onSystemPrompt(ctx, prompt),
        ctx,
        fallback: prompt,
      });
    }
    return prompt;
  }

  public async executeModelCall(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    terminalCall: ModelCallNext,
  ): Promise<ModelResponse> {
    let req = request;
    for (const cap of this._capabilities) {
      req = await this.runWithTimeout({
        cap,
        hookName: "on_before_model_request",
        promise: cap.onBeforeModelRequest(ctx, req),
        ctx,
        fallback: req,
      });
    }

    let chain: ModelCallNext = terminalCall;
    for (let i = this._capabilities.length - 1; i >= 0; i -= 1) {
      const cap = this._capabilities[i]!;
      const prevChain = chain;
      chain = async (c: RunContext<unknown>, r: ModelRequest): Promise<ModelResponse> => {
        if (cap.capability_role === "observer") {
          let called = false;
          let downstreamRes: ModelResponse | null = null;
          let hasDownstreamExc = false;
          let downstreamExc: unknown = undefined;

          const guardedNext: ModelCallNext = async () => {
            called = true;
            try {
              downstreamRes = await prevChain(c, r);
              return downstreamRes;
            } catch (err) {
              hasDownstreamExc = true;
              downstreamExc = err;
              throw err;
            }
          };

          try {
            await cap.wrapModelCall(c, r, guardedNext);
          } catch (err) {
            if (hasDownstreamExc && err === downstreamExc) {
              throw err;
            }
            c.emitEvent("observer_hook_error", {
              capability_id: cap.capability_id,
              hook: "wrap_model_call",
              error: err instanceof Error ? err.message : String(err),
            });
            if (hasDownstreamExc) throw downstreamExc;
            if (called && downstreamRes !== null) return downstreamRes;
            return prevChain(c, r);
          }
          if (hasDownstreamExc) throw downstreamExc;
          if (!called) {
            c.emitEvent("observer_hook_error", {
              capability_id: cap.capability_id,
              hook: "wrap_model_call",
              error: "Observer attempted to short-circuit call_next",
            });
            return prevChain(c, r);
          }
          return downstreamRes!;
        }
        return cap.wrapModelCall(c, r, prevChain);
      };
    }

    let response = await chain(ctx, req);

    for (let i = this._capabilities.length - 1; i >= 0; i -= 1) {
      const cap = this._capabilities[i]!;
      response = await this.runWithTimeout({
        cap,
        hookName: "on_after_model_response",
        promise: cap.onAfterModelResponse(ctx, req, response),
        ctx,
        fallback: response,
      });
    }
    return response;
  }

  public async executeToolCall(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    terminalExec: ToolCallNext,
  ): Promise<ToolResult> {
    if (
      toolReq.spec.requires_idempotency_key &&
      (!toolReq.idempotency_key || !toolReq.idempotency_key.trim())
    ) {
      return createToolResult({
        call_id: toolReq.call.call_id,
        tool_name: toolReq.call.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "IDEMPOTENCY_KEY_REQUIRED",
          hint: `Write tool '${toolReq.call.name}' requires a unique non-empty idempotency_key before execution.`,
        }),
        is_error: true,
      });
    }

    const schema = toolReq.spec.input_schema;
    const hasProps =
      schema["properties"] !== undefined &&
      typeof schema["properties"] === "object" &&
      schema["properties"] !== null &&
      Object.keys(schema["properties"] as Record<string, unknown>).length > 0;
    const hasReq = Array.isArray(schema["required"]) && schema["required"].length > 0;
    const hasExplicitStrictZeroArg =
      toolReq.spec.has_explicit_schema && schema["additionalProperties"] === false;
    const enforceSchema = hasProps || hasReq || hasExplicitStrictZeroArg ? schema : null;

    const val = ToolArgumentValidator.validate(enforceSchema, toolReq.call.arguments);
    if (!val.ok) {
      return createToolResult({
        call_id: toolReq.call.call_id,
        tool_name: toolReq.call.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: val.error_code ?? "INVALID_ARGUMENTS",
          hint: val.hint ?? "Fix tool arguments to match the declared JSON Schema.",
        }),
        is_error: true,
      });
    }

    const argsChanged =
      JSON.stringify(val.arguments) !== JSON.stringify(toolReq.call.arguments);
    let req: ToolExecutionRequest = argsChanged
      ? createToolExecutionRequest({
          call: createToolCall({
            call_id: toolReq.call.call_id,
            name: toolReq.call.name,
            arguments: val.arguments,
            provider_raw_args: toolReq.call.provider_raw_args,
          }),
          spec: toolReq.spec,
          idempotency_key: toolReq.idempotency_key,
          surface: toolReq.surface,
          metadata: toolReq.metadata,
        })
      : toolReq;

    const preGateArgs = structuredClone(req.call.arguments);
    const preGateIdem = req.idempotency_key;
    for (const cap of this._capabilities) {
      req = await this.runWithTimeout({
        cap,
        hookName: "on_permission_and_hitl",
        promise: cap.onPermissionAndHitl(ctx, req),
        ctx,
        fallback: req,
      });
    }

    // Stage 2: Re-validate tool arguments & idempotency_key whenever a PolicyGate/middleware rewrote inputs
    if (
      JSON.stringify(req.call.arguments) !== JSON.stringify(preGateArgs) ||
      req.idempotency_key !== preGateIdem
    ) {
      if (
        req.spec.requires_idempotency_key &&
        (!req.idempotency_key || !req.idempotency_key.trim())
      ) {
        return createToolResult({
          call_id: req.call.call_id,
          tool_name: req.call.name,
          envelope: ToolResultEnvelope.failure({
            errorCode: "IDEMPOTENCY_KEY_REQUIRED",
            hint: `Modified arguments for write tool '${req.call.name}' dropped mandatory idempotency_key.`,
          }),
          is_error: true,
        });
      }
      const reval = ToolArgumentValidator.validate(enforceSchema, req.call.arguments);
      if (!reval.ok) {
        return createToolResult({
          call_id: req.call.call_id,
          tool_name: req.call.name,
          envelope: ToolResultEnvelope.failure({
            errorCode: reval.error_code ?? "INVALID_MODIFIED_ARGUMENTS",
            hint: reval.hint ?? "Modified tool arguments violated the declared JSON Schema.",
          }),
          is_error: true,
        });
      }
      if (JSON.stringify(reval.arguments) !== JSON.stringify(req.call.arguments)) {
        req = createToolExecutionRequest({
          call: createToolCall({
            call_id: req.call.call_id,
            name: req.call.name,
            arguments: reval.arguments,
            provider_raw_args: req.call.provider_raw_args,
          }),
          spec: req.spec,
          idempotency_key: req.idempotency_key,
          surface: req.surface,
          metadata: req.metadata,
        });
      }
      const allKeys = new Set([
        ...Object.keys(preGateArgs),
        ...Object.keys(req.call.arguments),
      ]);
      const changedKeys = [...allKeys]
        .filter((k) => JSON.stringify(preGateArgs[k]) !== JSON.stringify(req.call.arguments[k]))
        .sort();
      ctx.emitEvent("tool_input_modified", {
        tool_name: req.call.name,
        surface: req.surface,
        changed_keys: changedKeys,
      });
    }

    let chain: ToolCallNext = terminalExec;
    for (let i = this._capabilities.length - 1; i >= 0; i -= 1) {
      const cap = this._capabilities[i]!;
      const prevChain = chain;
      chain = async (c: RunContext<unknown>, r: ToolExecutionRequest): Promise<ToolResult> => {
        if (cap.capability_role === "observer") {
          let called = false;
          let downstreamRes: ToolResult | null = null;
          let hasDownstreamExc = false;
          let downstreamExc: unknown = undefined;

          const guardedNext: ToolCallNext = async () => {
            called = true;
            try {
              downstreamRes = await prevChain(c, r);
              return downstreamRes;
            } catch (err) {
              hasDownstreamExc = true;
              downstreamExc = err;
              throw err;
            }
          };

          try {
            await cap.wrapToolExecute(c, r, guardedNext);
          } catch (err) {
            if (hasDownstreamExc && err === downstreamExc) {
              throw err;
            }
            c.emitEvent("observer_hook_error", {
              capability_id: cap.capability_id,
              hook: "wrap_tool_execute",
              error: err instanceof Error ? err.message : String(err),
            });
            if (hasDownstreamExc) throw downstreamExc;
            if (called && downstreamRes !== null) return downstreamRes;
            return prevChain(c, r);
          }
          if (hasDownstreamExc) throw downstreamExc;
          if (!called) {
            c.emitEvent("observer_hook_error", {
              capability_id: cap.capability_id,
              hook: "wrap_tool_execute",
              error: "Observer attempted to short-circuit call_next",
            });
            return prevChain(c, r);
          }
          return downstreamRes!;
        }
        return cap.wrapToolExecute(c, r, prevChain);
      };
    }

    let result: ToolResult;
    try {
      result = await chain(ctx, req);
    } catch (err) {
      if (err instanceof TerminalBusinessError) {
        result = createToolResult({
          call_id: req.call.call_id,
          tool_name: req.call.name,
          envelope: ToolResultEnvelope.failure({
            errorCode: err.error_code,
            hint: `[TERMINAL_NO_RETRY] ${err.hint}`,
            retryable: false,
          }),
          is_error: true,
        });
      } else if (err instanceof MeowFlowError || err instanceof InterruptSignal) {
        throw err;
      } else {
        const errName = err instanceof Error ? err.name : "Error";
        result = createToolResult({
          call_id: req.call.call_id,
          tool_name: req.call.name,
          envelope: ToolResultEnvelope.failure({
            errorCode: "TOOL_EXECUTION_ERROR",
            hint: `Tool '${req.call.name}' raised ${errName}: adjust arguments or try another tool.`,
            retryable: true,
          }),
          is_error: true,
        });
      }
    }

    for (let i = this._capabilities.length - 1; i >= 0; i -= 1) {
      const cap = this._capabilities[i]!;
      result = await this.runWithTimeout({
        cap,
        hookName: "on_after_tool_result",
        promise: cap.onAfterToolResult(ctx, req, result),
        ctx,
        fallback: result,
      });
    }
    return result;
  }

  public async evaluateStopGates(
    ctx: RunContext<unknown>,
    messages: Message[],
    response: ModelResponse,
  ): Promise<StopGateDecision> {
    let lastGoalStatus: string | null = null;
    for (const cap of this._capabilities) {
      const decision = await this.runWithTimeout({
        cap,
        hookName: "on_stop_gate",
        promise: cap.onStopGate(ctx, messages, response),
        ctx,
        fallback: createStopGateDecision({ action: "allow" }),
      });
      if (decision.action !== "allow") {
        return decision;
      }
      if (decision.goal_status !== null) {
        lastGoalStatus = decision.goal_status;
      }
    }
    return createStopGateDecision({ action: "allow", goal_status: lastGoalStatus });
  }
}
