/**
 * Bounded inner AgentLoop (<=3-5 steps, hasToolUse truth, Steer/Abort, StopGate & Graph adapter).
 */

import { ToolResultEnvelope } from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
  type Principal,
  StopReason,
  type ToolCall,
  type ToolResult,
  UsageMetrics,
  createMessage,
  createToolResult,
  hasToolUse,
} from "../domain/models.js";
import { DeterministicEnv } from "../domain/ports.js";
import type { LLMProviderProtocol, ToolProtocol, ToolSpec } from "../domain/protocols.js";
import type { NodeContext, NodeFn } from "../graph/engine.js";
import { CapabilityBus } from "./bus.js";
import {
  type AgentRunOutcome,
  type ModelRequest,
  type ResolvedRunOptions,
  RunContext,
  RunScope,
  type ToolExecutionRequest,
  createModelRequest,
  createResolvedRunOptions,
  createToolExecutionRequest,
} from "./context.js";

function sumUsage(left: UsageMetrics, right: UsageMetrics): UsageMetrics {
  return new UsageMetrics({
    input_tokens: left.input_tokens + right.input_tokens,
    output_tokens: left.output_tokens + right.output_tokens,
    reasoning_tokens: left.reasoning_tokens + right.reasoning_tokens,
    cache_read_tokens: left.cache_read_tokens + right.cache_read_tokens,
    cache_write_tokens: left.cache_write_tokens + right.cache_write_tokens,
    iterations: left.iterations + right.iterations,
  });
}

export class BoundedAgentLoop {
  private readonly llm: LLMProviderProtocol;
  private readonly toolMap = new Map<string, ToolProtocol>();
  private readonly toolSpecs: readonly ToolSpec[];
  private readonly _bus: CapabilityBus;
  private readonly baseSystemPrompt: string;

  public constructor(options: {
    llm: LLMProviderProtocol;
    tools?: readonly ToolProtocol[];
    bus?: CapabilityBus | null;
    systemPrompt?: string;
  }) {
    this.llm = options.llm;
    for (const tool of options.tools ?? []) {
      if (this.toolMap.has(tool.spec.name)) {
        throw new Error(`Duplicate tool registration '${tool.spec.name}'`);
      }
      this.toolMap.set(tool.spec.name, tool);
    }
    this.toolSpecs = Object.freeze(
      [...this.toolMap.keys()].sort().map((name) => this.toolMap.get(name)!.spec),
    );
    this._bus = options.bus ?? new CapabilityBus();
    this.baseSystemPrompt = options.systemPrompt ?? "You are a disciplined enterprise assistant.";
  }

  public get bus(): CapabilityBus {
    return this._bus;
  }

  private async terminalModelCall(
    _ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelResponse> {
    return this.llm.generate({
      model: request.model,
      messages: request.messages,
      tools: request.tools,
      allowedTools: request.allowed_tools,
      toolChoice: request.tool_choice,
      maxTokens: request.max_tokens,
      temperature: request.temperature,
      metadata: { ...request.metadata, provider_options: request.provider_options },
    });
  }

  private async executeSingleTool(
    ctx: RunContext<unknown>,
    call: ToolCall,
  ): Promise<ToolResult> {
    const tool = this.toolMap.get(call.name);
    if (!tool) {
      const available = [...this.toolMap.keys()].sort().join(", ") || "(none)";
      return createToolResult({
        call_id: call.call_id,
        tool_name: call.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "UNKNOWN_TOOL",
          hint: `Tool '${call.name}' does not exist. Choose from: ${available}.`,
        }),
        is_error: true,
      });
    }

    const rawIdem = call.arguments["idempotency_key"];
    const toolReq = createToolExecutionRequest({
      call,
      spec: tool.spec,
      idempotency_key: rawIdem !== undefined && rawIdem !== null ? String(rawIdem) : null,
      surface: "tool",
    });

    const terminalExec = async (
      runCtx: RunContext<unknown>,
      req: ToolExecutionRequest,
    ): Promise<ToolResult> => {
      const timeoutMs = Math.max(1, Math.round(req.spec.timeout_seconds * 1000));
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutSentinel = Symbol("tool_timeout");
      const timeoutPromise = new Promise<typeof timeoutSentinel>((resolve) => {
        timer = setTimeout(() => resolve(timeoutSentinel), timeoutMs);
      });
      try {
        const execPromise = tool.execute({
          arguments: req.call.arguments,
          principal: runCtx.principal,
          idempotencyKey: req.idempotency_key,
        });
        // Prevent unhandled rejection if tool finishes with error after timeout
        execPromise.catch(() => {});
        const outcome = await Promise.race([execPromise, timeoutPromise]);
        if (outcome === timeoutSentinel) {
          runCtx.emitEvent("tool_timeout", {
            tool_name: req.call.name,
            timeout_seconds: req.spec.timeout_seconds,
          });
          return createToolResult({
            call_id: req.call.call_id,
            tool_name: req.call.name,
            envelope: ToolResultEnvelope.failure({
              errorCode: "TOOL_TIMEOUT",
              hint: `Tool '${req.call.name}' exceeded timeout_seconds=${req.spec.timeout_seconds}; narrow input scope or retry.`,
              idempotencyKey: req.idempotency_key,
            }),
            is_error: true,
          });
        }
        return createToolResult({
          call_id: req.call.call_id,
          tool_name: req.call.name,
          envelope: outcome,
          is_error: !outcome.ok,
        });
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
    };

    return this._bus.executeToolCall(ctx, toolReq, terminalExec);
  }

  private async executeToolBatch(
    ctx: RunContext<unknown>,
    toolCalls: readonly ToolCall[],
  ): Promise<ToolResult[]> {
    if (!ctx.options.parallel_tool_calls || toolCalls.length <= 1) {
      const results: ToolResult[] = [];
      for (const tc of toolCalls) {
        if (ctx.scope.isAborted()) {
          break;
        }
        results.push(await this.executeSingleTool(ctx, tc));
      }
      return results;
    }

    const results: ToolResult[] = [];
    let readBatch: ToolCall[] = [];

    const flushReads = async (): Promise<void> => {
      if (readBatch.length === 0) return;
      const batchRes = await Promise.all(
        readBatch.map((tc) => this.executeSingleTool(ctx, tc)),
      );
      results.push(...batchRes);
      readBatch = [];
    };

    for (const tc of toolCalls) {
      if (ctx.scope.isAborted()) {
        break;
      }
      const tool = this.toolMap.get(tc.name);
      if (tool !== undefined && tool.spec.permission_tier === PermissionTier.L0_READ) {
        readBatch.push(tc);
      } else {
        await flushReads();
        if (ctx.scope.isAborted()) {
          break;
        }
        results.push(await this.executeSingleTool(ctx, tc));
      }
    }
    if (!ctx.scope.isAborted()) {
      await flushReads();
    }
    return results;
  }

  public async arun(options: {
    userInput: string;
    ctx: RunContext<unknown>;
    priorMessages?: readonly Message[];
  }): Promise<AgentRunOutcome> {
    const { ctx } = options;
    let messages: Message[] = [...(options.priorMessages ?? [])];
    if (!messages.some((m) => m.role === "system")) {
      const sysPrompt = await this._bus.buildSystemPrompt(ctx, this.baseSystemPrompt);
      messages.unshift(
        createMessage({
          message_id: ctx.env.id_gen.nextId("sys"),
          role: "system",
          content: sysPrompt,
          pinned: true,
        }),
      );
    }
    messages.push(
      createMessage({
        message_id: ctx.env.id_gen.nextId("usr"),
        role: "user",
        content: options.userInput,
      }),
    );
    messages = await this._bus.runStart(ctx, messages);
    messages = await this._bus.runInput(ctx, messages);

    let totalUsage: UsageMetrics | null = null;
    let lastResponse: ModelResponse | null = null;
    let stepsUsed = 0;
    let pauseTurns = 0;
    let stopGateBlocks = 0;

    while (stepsUsed < ctx.options.max_steps) {
      if (ctx.scope.isAborted()) {
        return {
          run_id: ctx.run_id,
          thread_id: ctx.thread_id,
          stop_reason: StopReason.ABORTED,
          steps_used: stepsUsed,
          final_message: lastResponse ? lastResponse.message : null,
          messages,
          total_usage: totalUsage ?? new UsageMetrics(),
          events: [...ctx.scope.events],
          metadata: { ...ctx.metadata },
          last_response: lastResponse,
        };
      }

      for (const steerText of ctx.scope.drainSteers()) {
        const rawSteerMsg = createMessage({
          message_id: ctx.env.id_gen.nextId("steer"),
          role: "user",
          content: `<steer_instruction>${steerText}</steer_instruction>`,
        });
        const guardedSteers = await this._bus.runInput(ctx, [rawSteerMsg]);
        messages.push(...guardedSteers);
        ctx.emitEvent("steer_injected", { text: steerText });
      }

      ctx.step = stepsUsed;
      const req = createModelRequest({
        model: ctx.options.model,
        provider: this.llm.provider_name,
        messages: [...messages],
        tools: this.toolSpecs,
        allowed_tools: ctx.options.allowed_tools,
        tool_choice: "auto",
        max_tokens: ctx.options.max_tokens,
        temperature: ctx.options.temperature,
      });
      const response = await this._bus.executeModelCall(ctx, req, (c, r) =>
        this.terminalModelCall(c, r),
      );
      stepsUsed += 1;
      lastResponse = response;
      totalUsage = totalUsage === null ? response.usage : sumUsage(totalUsage, response.usage);
      messages.push(response.message);

      if (response.stop_reason === StopReason.REFUSAL) {
        return {
          run_id: ctx.run_id,
          thread_id: ctx.thread_id,
          stop_reason: StopReason.REFUSAL,
          steps_used: stepsUsed,
          final_message: response.message,
          messages,
          total_usage: totalUsage,
          events: [...ctx.scope.events],
          metadata: { ...ctx.metadata },
          last_response: response,
        };
      }

      if (response.stop_reason === StopReason.PAUSE_TURN && !hasToolUse(response)) {
        pauseTurns += 1;
        if (pauseTurns <= ctx.options.pause_turn_cap) {
          continue;
        }
        return {
          run_id: ctx.run_id,
          thread_id: ctx.thread_id,
          stop_reason: StopReason.PAUSE_TURN,
          steps_used: stepsUsed,
          final_message: response.message,
          messages,
          total_usage: totalUsage,
          events: [...ctx.scope.events],
          metadata: { ...ctx.metadata, pause_turn_cap_reached: true },
          last_response: response,
        };
      }

      if (ctx.scope.isAborted()) {
        return {
          run_id: ctx.run_id,
          thread_id: ctx.thread_id,
          stop_reason: StopReason.ABORTED,
          steps_used: stepsUsed,
          final_message: response.message,
          messages,
          total_usage: totalUsage,
          events: [...ctx.scope.events],
          metadata: { ...ctx.metadata },
          last_response: response,
        };
      }

      if (hasToolUse(response)) {
        const toolResults = await this.executeToolBatch(ctx, response.message.tool_calls);
        for (const tr of toolResults) {
          messages.push(
            createMessage({
              message_id: ctx.env.id_gen.nextId("tr"),
              role: "tool",
              content: JSON.stringify(tr.envelope.toJSON()),
              tool_result: tr,
              taint: tr.taint,
            }),
          );
        }
        continue;
      }

      const gateDecision = await this._bus.evaluateStopGates(ctx, messages, response);
      if (gateDecision.action === "limit") {
        return {
          run_id: ctx.run_id,
          thread_id: ctx.thread_id,
          stop_reason: StopReason.LOOP_DETECTED,
          steps_used: stepsUsed,
          final_message: response.message,
          messages,
          total_usage: totalUsage,
          events: [...ctx.scope.events],
          metadata: { ...ctx.metadata, stop_gate_status: "limit" },
          last_response: response,
        };
      }
      if (gateDecision.action === "continue") {
        stopGateBlocks += 1;
        if (stopGateBlocks > ctx.options.stop_hook_block_cap) {
          return {
            run_id: ctx.run_id,
            thread_id: ctx.thread_id,
            stop_reason: StopReason.LOOP_DETECTED,
            steps_used: stepsUsed,
            final_message: response.message,
            messages,
            total_usage: totalUsage,
            events: [...ctx.scope.events],
            metadata: { ...ctx.metadata, stop_gate_status: "limit" },
            last_response: response,
          };
        }
        // Prune superseded unverified draft assistant message on verifier-triggered rework
        if (
          gateDecision.reason.startsWith("verifier_rework") &&
          messages.length > 0 &&
          messages[messages.length - 1]!.role === "assistant"
        ) {
          messages.pop();
        }
        messages.push(
          createMessage({
            message_id: ctx.env.id_gen.nextId("nudge"),
            role: "user",
            content:
              gateDecision.nudge_message || "Please complete the remaining verification steps.",
          }),
        );
        continue;
      }

      return {
        run_id: ctx.run_id,
        thread_id: ctx.thread_id,
        stop_reason: StopReason.COMPLETED,
        steps_used: stepsUsed,
        final_message: response.message,
        messages,
        total_usage: totalUsage,
        events: [...ctx.scope.events],
        metadata: { ...ctx.metadata },
        last_response: response,
      };
    }

    if (ctx.scope.isAborted()) {
      return {
        run_id: ctx.run_id,
        thread_id: ctx.thread_id,
        stop_reason: StopReason.ABORTED,
        steps_used: stepsUsed,
        final_message: lastResponse ? lastResponse.message : null,
        messages,
        total_usage: totalUsage ?? new UsageMetrics(),
        events: [...ctx.scope.events],
        metadata: { ...ctx.metadata },
        last_response: lastResponse,
      };
    }

    if (ctx.options.wrap_up_on_limit) {
      messages.push(
        createMessage({
          message_id: ctx.env.id_gen.nextId("wrap"),
          role: "user",
          content:
            "<system-reminder>Step budget reached. Summarize verified findings without calling tools.</system-reminder>",
        }),
      );
      const wrapReq = createModelRequest({
        model: ctx.options.model,
        provider: this.llm.provider_name,
        messages: [...messages],
        tools: this.toolSpecs,
        allowed_tools: [],
        tool_choice: "none",
        max_tokens: ctx.options.max_tokens,
        temperature: ctx.options.temperature,
      });
      const wrapResp = await this._bus.executeModelCall(ctx, wrapReq, (c, r) =>
        this.terminalModelCall(c, r),
      );
      totalUsage = totalUsage === null ? wrapResp.usage : sumUsage(totalUsage, wrapResp.usage);
      messages.push(wrapResp.message);
      lastResponse = wrapResp;
    }

    return {
      run_id: ctx.run_id,
      thread_id: ctx.thread_id,
      stop_reason: StopReason.BUDGET_EXCEEDED,
      steps_used: stepsUsed,
      final_message: lastResponse ? lastResponse.message : null,
      messages,
      total_usage: totalUsage ?? new UsageMetrics(),
      events: [...ctx.scope.events],
      metadata: { ...ctx.metadata, wrapped_up_at_limit: ctx.options.wrap_up_on_limit },
      last_response: lastResponse,
    };
  }

  public asGraphNode(options: {
    inputKey?: string;
    outputKey?: string;
    principal: Principal;
    deps?: unknown;
    options?: ResolvedRunOptions | null;
  }): NodeFn {
    const inputKey = options.inputKey ?? "query";
    const outputKey = options.outputKey ?? "agent_answer";
    return async (state: Record<string, unknown>, nodeCtx: NodeContext) => {
      const scope = new RunScope();
      if (nodeCtx.signal?.aborted) {
        scope.requestAbort();
      }
      const onAbort = (): void => {
        scope.requestAbort();
      };
      nodeCtx.signal?.addEventListener("abort", onAbort, { once: true });

      const origDrainSteers = scope.drainSteers.bind(scope);
      scope.drainSteers = (): string[] => {
        const fromNode = nodeCtx.drainSteers();
        const fromScope = origDrainSteers();
        return [...fromScope, ...fromNode];
      };

      const runCtx = new RunContext({
        runId: nodeCtx.run_id,
        threadId: nodeCtx.thread_id,
        principal: options.principal,
        deps: options.deps ?? null,
        options: options.options ?? createResolvedRunOptions(),
        env: nodeCtx.env instanceof DeterministicEnv ? nodeCtx.env : new DeterministicEnv(),
        scope,
      });
      try {
        const outcome = await this.arun({
          userInput: String(state[inputKey] ?? ""),
          ctx: runCtx,
        });
        return {
          [outputKey]: outcome.final_message ? outcome.final_message.content : "",
          agent_stop_reason: outcome.stop_reason,
          agent_steps_used: outcome.steps_used,
        };
      } finally {
        nodeCtx.signal?.removeEventListener("abort", onAbort);
        for (const ev of scope.events) {
          nodeCtx.emitEvent(ev.event_type, ev.payload);
        }
      }
    };
  }
}
