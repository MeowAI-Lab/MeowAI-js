/**
 * Explicit Stage 2 Mounting Protocols: `ObserverHook` (read-only) vs `PolicyGate` (fail-closed).
 */

import { ApprovalRequiredError, MeowFlowError, PolicyDeniedError } from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  type ToolResult,
  createToolCall,
} from "../domain/models.js";
import { sha256Hex } from "../domain/ports.js";
import {
  GateAction,
  type GateDecision,
  createGateDecision,
  normalizeGateAction,
} from "../domain/protocols.js";
import { BaseCapability } from "./bus.js";
import {
  type AgentRunOutcome,
  type ModelRequest,
  type RunContext,
  type ToolExecutionRequest,
  createModelRequest,
  createToolExecutionRequest,
} from "./context.js";

export { GateAction, type GateDecision, createGateDecision, normalizeGateAction };

export class ObserverHook extends BaseCapability {
  public override readonly capability_id: string = "observer_hook";
  public override readonly capability_role: "middleware" | "observer" | "guardrail" = "observer";
  public override on_failure: "block" | "warn" = "warn";

  public async observeRunStart(
    _ctx: RunContext<unknown>,
    _messages: readonly Message[],
  ): Promise<void> {}

  public async observeInput(
    _ctx: RunContext<unknown>,
    _messages: readonly Message[],
  ): Promise<void> {}

  public async observeBeforeModel(
    _ctx: RunContext<unknown>,
    _request: ModelRequest,
  ): Promise<void> {}

  public async observeAfterModel(
    _ctx: RunContext<unknown>,
    _request: ModelRequest,
    _response: ModelResponse,
  ): Promise<void> {}

  public async observeBeforeTool(
    _ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
  ): Promise<void> {}

  public async observeAfterTool(
    _ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
    _result: ToolResult,
  ): Promise<void> {}

  public async observeRunEnd(
    _ctx: RunContext<unknown>,
    _outcome: AgentRunOutcome | null,
  ): Promise<void> {}

  public override async onRunStart(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    await this.observeRunStart(ctx, messages);
    return messages;
  }

  public override async onInput(
    ctx: RunContext<unknown>,
    messages: Message[],
  ): Promise<Message[]> {
    await this.observeInput(ctx, messages);
    return messages;
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    await this.observeBeforeModel(ctx, request);
    return request;
  }

  public override async onAfterModelResponse(
    ctx: RunContext<unknown>,
    request: ModelRequest,
    response: ModelResponse,
  ): Promise<ModelResponse> {
    await this.observeAfterModel(ctx, request, response);
    return response;
  }

  public override async onPermissionAndHitl(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<ToolExecutionRequest> {
    await this.observeBeforeTool(ctx, toolReq);
    return toolReq;
  }

  public override async onAfterToolResult(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
    result: ToolResult,
  ): Promise<ToolResult> {
    await this.observeAfterTool(ctx, toolReq, result);
    return result;
  }

  public override async onRunEnd(
    ctx: RunContext<unknown>,
    outcome: AgentRunOutcome | null,
  ): Promise<void> {
    await this.observeRunEnd(ctx, outcome);
  }
}

const ALLOWED_MODEL_REWRITE_KEYS = new Set([
  "model",
  "provider",
  "allowed_tools",
  "tool_choice",
  "max_tokens",
  "temperature",
  "response_format",
]);

export class PolicyGate extends BaseCapability {
  public override readonly capability_id: string = "policy_gate";
  public override readonly capability_role: "middleware" | "observer" | "guardrail" = "guardrail";
  public override on_failure: "block" | "warn" = "block";

  public async evaluateModelGate(
    _ctx: RunContext<unknown>,
    _request: ModelRequest,
  ): Promise<GateDecision> {
    return createGateDecision({ action: GateAction.ALLOW });
  }

  public async evaluateToolGate(
    _ctx: RunContext<unknown>,
    _toolReq: ToolExecutionRequest,
  ): Promise<GateDecision> {
    return createGateDecision({ action: GateAction.ALLOW });
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    let decision: GateDecision;
    try {
      decision = await this.evaluateModelGate(ctx, request);
    } catch (err) {
      if (err instanceof MeowFlowError) throw err;
      throw new PolicyDeniedError(
        `PolicyGate '${this.capability_id}' failed closed during model gate evaluation: ${err instanceof Error ? err.message : String(err)}`,
        { ruleId: `GATE_FAIL_CLOSED:${this.capability_id}` },
      );
    }

    if (decision.action === GateAction.DENY) {
      ctx.emitEvent("policy_gate_denied", {
        gate_id: this.capability_id,
        surface: "model",
        rule_id: decision.rule_id,
      });
      throw new PolicyDeniedError(
        decision.reason || `Model request denied by gate '${this.capability_id}'`,
        { ruleId: decision.rule_id },
      );
    }

    if (decision.action === GateAction.REQUIRE_APPROVAL) {
      const digest = sha256Hex({
        model: request.model,
        provider: request.provider,
        step: ctx.step,
      });
      const ticketId = ctx.env.id_gen.nextId("apv");
      ctx.emitEvent("approval_requested", {
        gate_id: this.capability_id,
        surface: "model",
        ticket_id: ticketId,
      });
      throw new ApprovalRequiredError(
        decision.reason || `Model request requires approval by gate '${this.capability_id}'`,
        { ticketId, actionDigest: digest },
      );
    }

    if (decision.action === GateAction.MODIFY_INPUT) {
      const updatedFields: string[] = [];
      const nextReq = createModelRequest({
        ...request,
        metadata: decision.modified_metadata
          ? { ...request.metadata, ...decision.modified_metadata }
          : { ...request.metadata },
      });
      if (decision.modified_metadata) updatedFields.push("metadata");
      if (decision.modified_request_updates) {
        const rec = nextReq as unknown as Record<string, unknown>;
        for (const [k, v] of Object.entries(decision.modified_request_updates)) {
          if (ALLOWED_MODEL_REWRITE_KEYS.has(k)) {
            rec[k] = v;
            updatedFields.push(k);
          }
        }
      }
      if (updatedFields.length > 0) {
        ctx.emitEvent("policy_gate_modified_model_request", {
          gate_id: this.capability_id,
          rule_id: decision.rule_id,
          updated_fields: [...new Set(updatedFields)].sort(),
        });
      }
      return nextReq;
    }

    return request;
  }

  public override async onPermissionAndHitl(
    ctx: RunContext<unknown>,
    toolReq: ToolExecutionRequest,
  ): Promise<ToolExecutionRequest> {
    let decision: GateDecision;
    try {
      decision = await this.evaluateToolGate(ctx, toolReq);
    } catch (err) {
      if (err instanceof MeowFlowError) throw err;
      throw new PolicyDeniedError(
        `PolicyGate '${this.capability_id}' failed closed during tool gate evaluation: ${err instanceof Error ? err.message : String(err)}`,
        { ruleId: `GATE_FAIL_CLOSED:${this.capability_id}` },
      );
    }

    if (decision.action === GateAction.DENY) {
      ctx.emitEvent("policy_gate_denied", {
        gate_id: this.capability_id,
        tool_name: toolReq.call.name,
        surface: toolReq.surface,
        rule_id: decision.rule_id,
      });
      throw new PolicyDeniedError(
        decision.reason || `Tool '${toolReq.call.name}' denied by gate '${this.capability_id}'`,
        { ruleId: decision.rule_id },
      );
    }

    if (decision.action === GateAction.REQUIRE_APPROVAL) {
      const digest = sha256Hex({
        tool_name: toolReq.call.name,
        arguments: toolReq.call.arguments,
      });
      const ticketId = ctx.env.id_gen.nextId("apv");
      ctx.emitEvent("approval_requested", {
        gate_id: this.capability_id,
        tool_name: toolReq.call.name,
        ticket_id: ticketId,
      });
      throw new ApprovalRequiredError(
        decision.reason || `Tool '${toolReq.call.name}' requires approval`,
        { ticketId, actionDigest: digest },
      );
    }

    if (decision.action === GateAction.MODIFY_INPUT) {
      let nextCall = toolReq.call;
      let nextIdem = toolReq.idempotency_key;
      const nextMeta = { ...toolReq.metadata };
      if (decision.modified_arguments !== null) {
        const mergedArgs = { ...decision.modified_arguments };
        nextCall = createToolCall({
          call_id: toolReq.call.call_id,
          name: toolReq.call.name,
          arguments: mergedArgs,
          provider_raw_args: toolReq.call.provider_raw_args,
        });
        if (Object.hasOwn(mergedArgs, "idempotency_key")) {
          const rawIdem = mergedArgs["idempotency_key"];
          nextIdem = rawIdem !== undefined && rawIdem !== null ? String(rawIdem) : null;
        }
      }
      if (decision.modified_metadata !== null) {
        Object.assign(nextMeta, decision.modified_metadata);
      }
      const nextReq = createToolExecutionRequest({
        call: nextCall,
        spec: toolReq.spec,
        idempotency_key: nextIdem,
        surface: toolReq.surface,
        metadata: nextMeta,
      });
      ctx.emitEvent("policy_gate_modified_input", {
        gate_id: this.capability_id,
        tool_name: nextReq.call.name,
        rule_id: decision.rule_id,
      });
      return nextReq;
    }

    return toolReq;
  }
}
