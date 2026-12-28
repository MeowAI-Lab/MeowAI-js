/**
 * Bounded inner AgentLoop (<=3-5 steps, hasToolUse truth, Steer/Abort, StopGate & Graph adapter).
 */

import {
  AgentTurnStateMachine,
  LAST_CALL_CONVERGENCE_REMINDER,
  ToolFallbackChain,
  TurnPhase,
  WRAP_UP_FINAL_REMINDER,
  validateToolCallPairing,
} from "@meowai/core";

import { ApprovalRequiredError, PolicyDeniedError, ToolResultEnvelope } from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  PermissionTier,
  Principal,
  StopReason,
  type ToolCall,
  type ToolResult,
  UsageMetrics,
  createMessage,
  createToolCall,
  createToolResult,
  hasToolUse,
} from "../domain/models.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import type { LLMProviderProtocol, ToolProtocol, ToolSpec } from "../domain/protocols.js";
import type { NodeContext, NodeFn } from "../graph/engine.js";
import { InterruptSignal } from "../graph/hitl.js";
import type { WorkspaceCheckpointer } from "../workspace/fs-local.js";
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
  private readonly toolFallbacks: ToolFallbackChain | null;
  private readonly checkpointer: WorkspaceCheckpointer | null;
  private readonly autoCheckpointBeforeWrite: boolean;

  public constructor(options: {
    llm: LLMProviderProtocol;
    tools?: readonly ToolProtocol[];
    bus?: CapabilityBus | null;
    systemPrompt?: string;
    toolFallbacks?: Record<string, readonly string[]> | ToolFallbackChain | null;
    checkpointer?: WorkspaceCheckpointer | null;
    autoCheckpointBeforeWrite?: boolean;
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
    this.toolFallbacks =
      options.toolFallbacks instanceof ToolFallbackChain
        ? options.toolFallbacks
        : options.toolFallbacks
          ? new ToolFallbackChain(options.toolFallbacks)
          : null;
    this.checkpointer = options.checkpointer ?? null;
    this.autoCheckpointBeforeWrite = options.autoCheckpointBeforeWrite ?? false;
  }

  public get bus(): CapabilityBus {
    return this._bus;
  }

  private async terminalModelCall(
    _ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelResponse> {
    const mergedMeta: Record<string, unknown> = {
      ...request.metadata,
      provider_options: request.provider_options,
    };
    if (request.response_format !== undefined && request.response_format !== null) {
      mergedMeta["response_format"] ??= request.response_format;
    }
    return this.llm.generate({
      model: request.model,
      messages: request.messages,
      tools: request.tools,
      allowedTools: request.allowed_tools,
      toolChoice: request.tool_choice,
      maxTokens: request.max_tokens,
      temperature: request.temperature,
      responseFormat: request.response_format,
      metadata: mergedMeta,
    });
  }

  private async executeOneToolCandidate(
    ctx: RunContext<unknown>,
    call: ToolCall,
    allowedTools: ReadonlySet<string> | null = null,
  ): Promise<ToolResult> {
    if (allowedTools !== null && !allowedTools.has(call.name)) {
      ctx.emitEvent("tool_not_allowed", {
        tool_name: call.name,
        call_id: call.call_id,
      });
      return createToolResult({
        call_id: call.call_id,
        tool_name: call.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: "TOOL_NOT_ALLOWED",
          hint: `Tool '${call.name}' is not permitted in the active allowed_tools set for this turn.`,
        }),
        is_error: true,
      });
    }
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

  private async executeSingleTool(
    ctx: RunContext<unknown>,
    call: ToolCall,
    allowedTools: ReadonlySet<string> | null = null,
  ): Promise<ToolResult> {
    if (allowedTools !== null && !allowedTools.has(call.name)) {
      return this.executeOneToolCandidate(ctx, call, allowedTools);
    }
    if (this.toolFallbacks !== null && this.toolFallbacks.hasFallback(call.name)) {
      const fb = await this.toolFallbacks.execute(
        call.name,
        async (candName) => {
          const candCall =
            candName === call.name
              ? call
              : createToolCall({
                  call_id: call.call_id,
                  name: candName,
                  arguments: call.arguments,
                  provider_raw_args: call.provider_raw_args,
                });
          return this.executeOneToolCandidate(ctx, candCall, allowedTools);
        },
        {
          isResultOk: (r) => !r.is_error && r.envelope.ok,
          getErrorCode: (r) => r.envelope.error_code,
          getRetryable: (r) => r.envelope.retryable,
        },
      );
      if (fb.used_fallback) {
        ctx.emitEvent("tool_fallback_used", {
          primary: call.name,
          resolved_tool: fb.tool_name,
        });
      }
      return fb.result;
    }
    return this.executeOneToolCandidate(ctx, call, allowedTools);
  }

  private static appendOrphanResults(
    ctx: RunContext<unknown>,
    messages: Message[],
    toolCalls: readonly ToolCall[],
    doneIds: Set<string>,
    options: { errorCode: string; hint: string },
  ): void {
    for (const tc of toolCalls) {
      if (doneIds.has(tc.call_id)) continue;
      doneIds.add(tc.call_id);
      const tr = createToolResult({
        call_id: tc.call_id,
        tool_name: tc.name,
        envelope: ToolResultEnvelope.failure({
          errorCode: options.errorCode,
          hint: options.hint,
        }),
        is_error: true,
      });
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
  }

  private async executeToolBatch(
    ctx: RunContext<unknown>,
    toolCalls: readonly ToolCall[],
    allowedTools: ReadonlySet<string> | null = null,
  ): Promise<ToolResult[]> {
    if (!ctx.options.parallel_tool_calls || toolCalls.length <= 1) {
      const results: ToolResult[] = [];
      for (const tc of toolCalls) {
        if (ctx.scope.isAborted()) {
          break;
        }
        results.push(await this.executeSingleTool(ctx, tc, allowedTools));
      }
      return results;
    }

    const results: ToolResult[] = [];
    let readBatch: ToolCall[] = [];

    const flushReads = async (): Promise<void> => {
      if (readBatch.length === 0) return;
      const limit = Math.max(1, ctx.options.max_parallel_tool_calls);
      const batch = [...readBatch];
      readBatch = [];
      const batchRes: ToolResult[] = new Array<ToolResult>(batch.length);
      let cursor = 0;
      const worker = async (): Promise<void> => {
        for (;;) {
          const idx = cursor;
          if (idx >= batch.length) return;
          cursor += 1;
          batchRes[idx] = await this.executeSingleTool(ctx, batch[idx]!, allowedTools);
        }
      };
      const workerCount = Math.min(limit, batch.length);
      await Promise.all(Array.from({ length: workerCount }, () => worker()));
      results.push(...batchRes);
    };

    for (const tc of toolCalls) {
      if (ctx.scope.isAborted()) {
        break;
      }
      const tool = this.toolMap.get(tc.name);
      const isParallelRead =
        tool !== undefined &&
        tool.spec.permission_tier === PermissionTier.L0_READ &&
        !tool.spec.mutates_workspace &&
        tool.spec.parallel_safe !== false;
      if (isParallelRead) {
        readBatch.push(tc);
      } else {
        await flushReads();
        if (ctx.scope.isAborted()) {
          break;
        }
        results.push(await this.executeSingleTool(ctx, tc, allowedTools));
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
    responseFormat?: unknown;
  }): Promise<AgentRunOutcome> {
    const { ctx } = options;
    if (options.responseFormat !== undefined && options.responseFormat !== null) {
      ctx.metadata["response_format"] = options.responseFormat;
    }
    const compCap = this._bus.get("context_compaction");
    if (
      compCap !== null &&
      "compactHistoryNonDestructive" in compCap &&
      typeof (compCap as { compactHistoryNonDestructive?: unknown }).compactHistoryNonDestructive ===
        "function"
    ) {
      const compactFn = (
        compCap as {
          compactHistoryNonDestructive: (opts: {
            ctx: RunContext<unknown>;
            messages: readonly Message[];
          }) => Message[];
        }
      ).compactHistoryNonDestructive.bind(compCap);
      ctx.metadata["_reactive_compact_fn"] = (
        c: RunContext<unknown>,
        ms: readonly Message[],
      ): Message[] => compactFn({ ctx: c, messages: ms });
    }

    const fsm = new AgentTurnStateMachine();
    let finalOutcome: AgentRunOutcome | null = null;

    const buildOutcome = (params: {
      stopReason: StopReason;
      finalMessage: Message | null;
      messages: Message[];
      stepsUsed: number;
      totalUsage: UsageMetrics;
      lastResponse: ModelResponse | null;
      extraMeta?: Record<string, unknown>;
    }): AgentRunOutcome => {
      if (!fsm.is_terminal) {
        if (params.stopReason === StopReason.COMPLETED) {
          fsm.transition(TurnPhase.DONE, { reason: params.stopReason });
        } else if (params.stopReason === StopReason.REQUIRES_ACTION) {
          if (fsm.phase !== TurnPhase.WAITING_APPROVAL) {
            fsm.transition(TurnPhase.WAITING_APPROVAL, { reason: params.stopReason });
          }
        } else {
          fsm.transition(TurnPhase.FAILED, { reason: params.stopReason });
        }
      }
      const meta: Record<string, unknown> = {
        ...ctx.metadata,
        ...(params.extraMeta ?? {}),
        final_phase: fsm.phase,
        phase_history: [...fsm.phase_history],
      };
      delete meta["_reactive_compact_fn"];
      delete meta["is_wrap_up_turn"];
      return {
        run_id: ctx.run_id,
        thread_id: ctx.thread_id,
        stop_reason: params.stopReason,
        steps_used: params.stepsUsed,
        final_message: params.finalMessage,
        messages: params.messages,
        total_usage: params.totalUsage,
        events: [...ctx.scope.events],
        metadata: meta,
        last_response: params.lastResponse,
      };
    };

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
    let lastCallInjected = false;
    const expandedAllowedTools = new Set<string>();

    try {
      while (stepsUsed < ctx.options.max_steps) {
        if (ctx.scope.isAborted()) {
          finalOutcome = buildOutcome({
            stopReason: StopReason.ABORTED,
            finalMessage: lastResponse ? lastResponse.message : null,
            messages,
            stepsUsed,
            totalUsage: totalUsage ?? new UsageMetrics(),
            lastResponse,
          });
          return finalOutcome;
        }

        if (fsm.phase !== TurnPhase.PLANNING) {
          fsm.transition(TurnPhase.PLANNING, { reason: "next_step_plan" });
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

        // Defensive 1:1 tool_call <-> tool_result pairing check before model call
        const pairCheck = validateToolCallPairing(messages);
        if (!pairCheck.valid) {
          const seenIds = new Set<string>();
          for (const m of messages) {
            if (m.tool_result !== null) seenIds.add(m.tool_result.call_id);
          }
          for (const m of [...messages]) {
            if (m.role === "assistant" && m.tool_calls.length > 0) {
              BoundedAgentLoop.appendOrphanResults(ctx, messages, m.tool_calls, seenIds, {
                errorCode: "ORPHAN_TOOL_CALL_REPAIRED",
                hint: "Prior turn ended before tool completed; inspect state before retrying.",
              });
            }
          }
        }

        // Penultimate Last-call convergence nudge when max_steps >= 3
        if (
          !lastCallInjected &&
          ctx.options.max_steps >= 3 &&
          stepsUsed === ctx.options.max_steps - 2
        ) {
          lastCallInjected = true;
          messages.push(
            createMessage({
              message_id: ctx.env.id_gen.nextId("lastcall"),
              role: "user",
              content: LAST_CALL_CONVERGENCE_REMINDER,
            }),
          );
          ctx.emitEvent("last_call_convergence_injected", { step: stepsUsed });
        }

        ctx.step = stepsUsed;
        const outboundMessages = [...messages];
        const todoToolForRecap = this.toolMap.get("todo_write") as
          | { renderRecap?: () => string }
          | undefined;
        const recapText =
          todoToolForRecap && typeof todoToolForRecap.renderRecap === "function"
            ? todoToolForRecap.renderRecap()
            : "";
        if (recapText) {
          outboundMessages.push(
            createMessage({
              message_id: ctx.env.id_gen.nextId("recap"),
              role: "user",
              content: recapText,
            }),
          );
        }
        let effectiveAllowedTools: readonly string[] | null = ctx.options.allowed_tools;
        if (effectiveAllowedTools !== null && expandedAllowedTools.size > 0) {
          const allowedSet = new Set<string>([...effectiveAllowedTools, ...expandedAllowedTools]);
          effectiveAllowedTools = this.toolSpecs
            .map((s) => s.name)
            .filter((name) => allowedSet.has(name));
        }
        const req = createModelRequest({
          model: ctx.options.model,
          provider: this.llm.provider_name,
          messages: outboundMessages,
          tools: this.toolSpecs,
          allowed_tools: effectiveAllowedTools,
          tool_choice: "auto",
          max_tokens: ctx.options.max_tokens,
          temperature: ctx.options.temperature,
          response_format: options.responseFormat ?? ctx.metadata["response_format"] ?? null,
        });
        let turnAllowedTools: ReadonlySet<string> | null =
          effectiveAllowedTools !== null ? new Set(effectiveAllowedTools) : null;
        const response = await this._bus.executeModelCall(ctx, req, (c, r) => {
          // Enforce strict intersection of ctx.options.allowed_tools (plus trusted expanded deferred tools)
          // and any capability-narrowed r.allowed_tools.
          if (r.allowed_tools !== null) {
            if (turnAllowedTools === null) {
              turnAllowedTools = new Set(r.allowed_tools);
            } else {
              const reqSet = new Set(r.allowed_tools);
              turnAllowedTools = new Set([...turnAllowedTools].filter((t) => reqSet.has(t)));
            }
          }
          return this.terminalModelCall(c, r);
        });
        stepsUsed += 1;
        lastResponse = response;
        totalUsage = totalUsage === null ? response.usage : sumUsage(totalUsage, response.usage);
        messages.push(response.message);

        if (response.stop_reason === StopReason.REFUSAL) {
          finalOutcome = buildOutcome({
            stopReason: StopReason.REFUSAL,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
          });
          return finalOutcome;
        }

        if (response.stop_reason === StopReason.PAUSE_TURN && !hasToolUse(response)) {
          pauseTurns += 1;
          if (pauseTurns <= ctx.options.pause_turn_cap) {
            continue;
          }
          finalOutcome = buildOutcome({
            stopReason: StopReason.PAUSE_TURN,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
            extraMeta: { pause_turn_cap_reached: true },
          });
          return finalOutcome;
        }

        if (ctx.scope.isAborted()) {
          if (hasToolUse(response)) {
            BoundedAgentLoop.appendOrphanResults(
              ctx,
              messages,
              response.message.tool_calls,
              new Set<string>(),
              {
                errorCode: "TURN_ABORTED",
                hint: "Run aborted before tool execution.",
              },
            );
          }
          finalOutcome = buildOutcome({
            stopReason: StopReason.ABORTED,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
          });
          return finalOutcome;
        }

        if (hasToolUse(response)) {
          fsm.transition(TurnPhase.ACTING, { reason: "execute_tool_batch" });
          if (
            this.checkpointer !== null &&
            this.autoCheckpointBeforeWrite &&
            response.message.tool_calls.some(
              (tc) => this.toolMap.get(tc.name)?.spec.mutates_workspace === true,
            )
          ) {
            const safeRun = ctx.run_id.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 24) || "run";
            const cpId = `prewrite_${safeRun}_s${stepsUsed}`;
            const cpHash = await this.checkpointer.capture(cpId, {
              messageIndex: messages.length - 1,
              messageId: response.message.message_id,
              reason: "pre_write_auto",
            });
            ctx.emitEvent("workspace_checkpoint_captured", {
              checkpoint_id: cpId,
              hash: cpHash,
              message_index: messages.length - 1,
              message_id: response.message.message_id,
            });
          }
          let toolResults: ToolResult[];
          try {
            toolResults = await this.executeToolBatch(
              ctx,
              response.message.tool_calls,
              turnAllowedTools,
            );
          } catch (err) {
            if (err instanceof ApprovalRequiredError) {
              fsm.transition(TurnPhase.WAITING_APPROVAL, { reason: "approval_required" });
              BoundedAgentLoop.appendOrphanResults(
                ctx,
                messages,
                response.message.tool_calls,
                new Set<string>(),
                { errorCode: "APPROVAL_REQUIRED", hint: err.message },
              );
              throw err;
            }
            BoundedAgentLoop.appendOrphanResults(
              ctx,
              messages,
              response.message.tool_calls,
              new Set<string>(),
              {
                errorCode: "TURN_INTERRUPTED",
                hint: `Tool batch interrupted: ${err instanceof Error ? err.message : String(err)}`,
              },
            );
            throw err;
          }
          const doneIds = new Set<string>();
          for (const tr of toolResults) {
            doneIds.add(tr.call_id);
            const newlyExpanded: string[] = [];
            const isTrustedDiscoverer = tr.tool_name === "tool_search";
            if (isTrustedDiscoverer) {
              for (const refName of tr.envelope.tool_references) {
                const targetTool = this.toolMap.get(refName);
                if (
                  targetTool &&
                  targetTool.spec.defer_loading === true &&
                  !expandedAllowedTools.has(refName)
                ) {
                  expandedAllowedTools.add(refName);
                  newlyExpanded.push(refName);
                }
              }
            }
            if (newlyExpanded.length > 0) {
              ctx.emitEvent("deferred_tools_expanded", {
                tool_name: tr.tool_name,
                expanded_tools: newlyExpanded,
                total_expanded: expandedAllowedTools.size,
              });
            }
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
          if (doneIds.size < response.message.tool_calls.length) {
            BoundedAgentLoop.appendOrphanResults(
              ctx,
              messages,
              response.message.tool_calls,
              doneIds,
              { errorCode: "TURN_ABORTED", hint: "Remaining tool calls aborted." },
            );
          }
          const todoTool = this.toolMap.get("todo_write") as
            | {
                recordToolTurn?: (opts: { updatedTodo: boolean }) => number;
                consumeStaleReminder?: () => string | null;
              }
            | undefined;
          if (
            todoTool &&
            typeof todoTool.recordToolTurn === "function" &&
            typeof todoTool.consumeStaleReminder === "function"
          ) {
            const updatedTodo = response.message.tool_calls.some((tc) => tc.name === "todo_write");
            todoTool.recordToolTurn({ updatedTodo });
            const reminder = todoTool.consumeStaleReminder();
            if (reminder) {
              messages.push(
                createMessage({
                  message_id: ctx.env.id_gen.nextId("todorem"),
                  role: "user",
                  content: reminder,
                }),
              );
              ctx.emitEvent("todo_stale_reminder_injected", { step: stepsUsed });
            }
          }
          continue;
        }

        const gateDecision = await this._bus.evaluateStopGates(ctx, messages, response);
        if (gateDecision.action === "defer") {
          finalOutcome = buildOutcome({
            stopReason: StopReason.REQUIRES_ACTION,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
            extraMeta: {
              stop_gate_status: "defer",
              goal_status: gateDecision.goal_status,
              stop_gate_reason: gateDecision.reason,
            },
          });
          return finalOutcome;
        }
        if (gateDecision.action === "failed" || gateDecision.action === "error") {
          finalOutcome = buildOutcome({
            stopReason: StopReason.ABORTED,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
            extraMeta: {
              stop_gate_status: gateDecision.action,
              goal_status: gateDecision.goal_status,
              stop_gate_reason: gateDecision.reason,
            },
          });
          return finalOutcome;
        }
        if (gateDecision.action === "limit") {
          finalOutcome = buildOutcome({
            stopReason: StopReason.LOOP_DETECTED,
            finalMessage: response.message,
            messages,
            stepsUsed,
            totalUsage,
            lastResponse: response,
            extraMeta: {
              stop_gate_status: "limit",
              goal_status: gateDecision.goal_status,
              stop_gate_reason: gateDecision.reason,
              condensed_lessons: [...gateDecision.condensed_lessons],
            },
          });
          return finalOutcome;
        }
        if (gateDecision.action === "continue") {
          if (gateDecision.reason !== "verifier_rework:goal") {
            stopGateBlocks += 1;
            if (stopGateBlocks > ctx.options.stop_hook_block_cap) {
              finalOutcome = buildOutcome({
                stopReason: StopReason.LOOP_DETECTED,
                finalMessage: response.message,
                messages,
                stepsUsed,
                totalUsage,
                lastResponse: response,
                extraMeta: { stop_gate_status: "limit" },
              });
              return finalOutcome;
            }
          }
          // Prune superseded unverified draft assistant message & prior nudge on verifier-triggered rework
          if (gateDecision.reason.startsWith("verifier_rework")) {
            const prunedIds: string[] = [];
            if (messages.length > 0 && messages[messages.length - 1]!.role === "assistant") {
              prunedIds.push(messages.pop()!.message_id);
            }
            if (
              messages.length > 0 &&
              messages[messages.length - 1]!.message_id.startsWith("nudge_")
            ) {
              prunedIds.push(messages.pop()!.message_id);
            }
            if (prunedIds.length > 0) {
              ctx.emitEvent("verifier_draft_pruned", {
                step: stepsUsed,
                pruned_message_ids: prunedIds,
                reason: gateDecision.reason,
              });
            }
          }
          let nudgeText =
            gateDecision.nudge_message || "Please complete the remaining verification steps.";
          if (gateDecision.condensed_lessons.length > 0) {
            const lessonsBlock = `<reflection_lessons>\n${gateDecision.condensed_lessons
              .map((l) => `- ${l}`)
              .join("\n")}\n</reflection_lessons>`;
            nudgeText = `${nudgeText}\n${lessonsBlock}`;
          }
          messages.push(
            createMessage({
              message_id: ctx.env.id_gen.nextId("nudge"),
              role: "user",
              content: nudgeText,
            }),
          );
          continue;
        }

        finalOutcome = buildOutcome({
          stopReason: StopReason.COMPLETED,
          finalMessage: response.message,
          messages,
          stepsUsed,
          totalUsage,
          lastResponse: response,
          extraMeta:
            gateDecision.goal_status !== null ? { goal_status: gateDecision.goal_status } : undefined,
        });
        return finalOutcome;
      }

      if (ctx.scope.isAborted()) {
        finalOutcome = buildOutcome({
          stopReason: StopReason.ABORTED,
          finalMessage: lastResponse ? lastResponse.message : null,
          messages,
          stepsUsed,
          totalUsage: totalUsage ?? new UsageMetrics(),
          lastResponse,
        });
        return finalOutcome;
      }

      if (ctx.options.wrap_up_on_limit) {
        messages.push(
          createMessage({
            message_id: ctx.env.id_gen.nextId("wrap"),
            role: "user",
            content: WRAP_UP_FINAL_REMINDER,
          }),
        );
        ctx.metadata["is_wrap_up_turn"] = true;
        try {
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
          totalUsage =
            totalUsage === null ? wrapResp.usage : sumUsage(totalUsage, wrapResp.usage);
          messages.push(wrapResp.message);
          lastResponse = wrapResp;
        } finally {
          delete ctx.metadata["is_wrap_up_turn"];
        }
      }

      finalOutcome = buildOutcome({
        stopReason: StopReason.BUDGET_EXCEEDED,
        finalMessage: lastResponse ? lastResponse.message : null,
        messages,
        stepsUsed,
        totalUsage: totalUsage ?? new UsageMetrics(),
        lastResponse,
        extraMeta: { wrapped_up_at_limit: ctx.options.wrap_up_on_limit },
      });
      return finalOutcome;
    } finally {
      delete ctx.metadata["_reactive_compact_fn"];
      delete ctx.metadata["is_wrap_up_turn"];
      await this._bus.runEnd(ctx, finalOutcome);
    }
  }

  public asGraphNode(
    options: {
      inputKey?: string;
      outputKey?: string;
      principal?: Principal | null;
      deps?: unknown;
      options?: ResolvedRunOptions | null;
      preRouteDecisionKey?: string;
      convertApprovalToInterrupt?: boolean;
    } = {},
  ): NodeFn {
    const inputKey = options.inputKey ?? "query";
    const outputKey = options.outputKey ?? "agent_answer";
    const preRouteDecisionKey = options.preRouteDecisionKey ?? "pre_route_decision";
    const convertApprovalToInterrupt = options.convertApprovalToInterrupt ?? true;
    return async (state: Record<string, unknown>, nodeCtx: NodeContext) => {
      const rt = nodeCtx.runtime_context;
      let resolvedPrincipal: Principal | null = null;
      if (rt !== null && rt.principal instanceof Principal) {
        resolvedPrincipal = rt.principal;
      } else if (options.principal != null) {
        resolvedPrincipal = options.principal;
      }
      if (resolvedPrincipal === null) {
        throw new PolicyDeniedError(
          "AgentLoop graph node requires a Principal via RuntimeContext or explicit binding.",
          { ruleId: "MISSING_GRAPH_NODE_PRINCIPAL" },
        );
      }

      const baseOpts = options.options ?? createResolvedRunOptions();
      const rawDecision = state[preRouteDecisionKey];
      let routedTools: readonly string[] | null = null;
      if (
        rawDecision !== null &&
        typeof rawDecision === "object" &&
        !Array.isArray(rawDecision)
      ) {
        const rawAt = (rawDecision as Record<string, unknown>)["allowed_tools"];
        if (Array.isArray(rawAt)) {
          routedTools = rawAt.map(String);
        }
      }
      let effAllowed = baseOpts.allowed_tools;
      if (routedTools !== null) {
        if (effAllowed !== null) {
          const allowedSet = new Set(effAllowed);
          effAllowed = routedTools.filter((t) => allowedSet.has(t));
        } else {
          effAllowed = routedTools;
        }
      }
      const effOptions =
        effAllowed !== baseOpts.allowed_tools
          ? createResolvedRunOptions({ ...baseOpts, allowed_tools: effAllowed })
          : baseOpts;

      const scope = new RunScope({
        eventListener: (evType, evPayload) => {
          nodeCtx.emitEvent(evType, {
            agent_loop_node: nodeCtx.node_name,
            ...evPayload,
          });
        },
      });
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

      const resolvedDeps =
        options.deps !== undefined ? options.deps : rt !== null ? rt.deps : null;
      const runMeta: Record<string, unknown> = {};
      if (rt !== null) {
        runMeta["runtime_context"] = rt;
        const rtTp = rt.metadata["traceparent"];
        if (typeof rtTp === "string" && rtTp) {
          runMeta["traceparent"] = rtTp;
        }
      }
      if (!runMeta["traceparent"] && typeof state["traceparent"] === "string" && state["traceparent"]) {
        runMeta["traceparent"] = state["traceparent"];
      }
      if (nodeCtx.resume_command !== null) {
        runMeta["resume_command"] = nodeCtx.resume_command;
      }

      const runCtx = new RunContext({
        runId: nodeCtx.run_id,
        threadId: nodeCtx.thread_id,
        principal: resolvedPrincipal,
        deps: resolvedDeps,
        options: effOptions,
        env: nodeCtx.env instanceof DeterministicEnv ? nodeCtx.env : new DeterministicEnv(),
        scope,
        metadata: runMeta,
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
      } catch (err) {
        if (err instanceof ApprovalRequiredError && convertApprovalToInterrupt) {
          const payload = {
            kind: "agent_loop_approval_required",
            node_name: nodeCtx.node_name,
            reason: err.message,
            ticket_id: err.ticket_id,
            action_digest: err.action_digest,
          };
          throw new InterruptSignal({
            payload,
            ticketId: err.ticket_id || nodeCtx.env.id_gen.nextId("apv"),
            actionDigest: err.action_digest || sha256Hex(payload),
          });
        }
        throw err;
      } finally {
        nodeCtx.signal?.removeEventListener("abort", onAbort);
      }
    };
  }
}
