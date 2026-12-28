/**
 * 4 protocol-isomorphic deterministic test doubles: ScriptedLLM/Tool/Sandbox/Approver.
 */

import {
  FaultSpec,
  checkMessagesToolPairing,
  computeStaticPrefixSha256,
} from "@meowai/core";

import {
  ApprovalRequiredError,
  PolicyDeniedError,
  ReceiptVerificationError,
  ToolResultEnvelope,
  TransientInfraError,
} from "../domain/errors.js";
import {
  ApprovalDecisionType,
  type ApprovalResolution,
  type Message,
  type ModelResponse,
  type Principal,
  StopReason,
  UsageMetrics,
  createApprovalResolution,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../domain/models.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import type {
  ApprovalBrokerProtocol,
  LLMProviderProtocol,
  SandboxRuntimeProtocol,
  ToolProtocol,
  ToolSpec,
} from "../domain/protocols.js";

function wireMessagesForCheck(messages: readonly Message[]): Array<Record<string, unknown>> {
  return messages.map((m) => {
    const entry: Record<string, unknown> = { role: m.role, content: m.content };
    if (m.tool_calls.length > 0) {
      entry["tool_calls"] = m.tool_calls.map((tc) => ({ id: tc.call_id, name: tc.name }));
    }
    if (m.role === "tool" && m.tool_result !== null) {
      entry["tool_call_id"] = m.tool_result.call_id;
    }
    return entry;
  });
}

function wireToolsForCheck(tools: readonly ToolSpec[]): Array<Record<string, unknown>> {
  return tools.map((t) => ({
    name: t.name,
    description: t.description,
    input_schema: t.input_schema,
    strict: t.strict,
    defer_loading: t.defer_loading,
  }));
}

export interface RecordedLLMCall {
  readonly model: string;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly allowed_tools: readonly string[] | null;
  readonly tool_choice: string;
  readonly max_tokens: number;
  readonly temperature: number | null;
  readonly response_format: unknown;
  readonly metadata: Record<string, unknown>;
  readonly prefix_sha256: string;
}

export class ScriptedLLM implements LLMProviderProtocol {
  public readonly provider_name: string;
  private readonly charsPerToken: number;
  private readonly queue: Array<ModelResponse | FaultSpec | Error>;
  public readonly recorded_calls: RecordedLLMCall[] = [];

  public constructor(
    responses: ReadonlyArray<ModelResponse | FaultSpec | Error>,
    options: { providerName?: string; charsPerToken?: number } = {},
  ) {
    this.provider_name = options.providerName ?? "scripted";
    this.charsPerToken = Math.max(1, options.charsPerToken ?? 4);
    this.queue = [...responses];
  }

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    const tools = options.tools ?? [];
    const msgChars = options.messages.reduce((acc, m) => acc + m.content.length, 0);
    const toolChars = tools.reduce((acc, t) => acc + t.name.length + t.description.length, 0);
    return Math.max(1, Math.floor((msgChars + toolChars + this.charsPerToken - 1) / this.charsPerToken));
  }

  public async generate(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
    allowedTools?: readonly string[] | null;
    toolChoice?: string;
    maxTokens?: number;
    temperature?: number | null;
    responseFormat?: unknown;
    metadata?: Record<string, unknown> | null;
  }): Promise<ModelResponse> {
    const tools = options.tools ?? [];
    const prefixSha = computeStaticPrefixSha256(
      wireMessagesForCheck(options.messages),
      wireToolsForCheck(tools),
    );
    this.recorded_calls.push(
      Object.freeze({
        model: options.model,
        messages: Object.freeze([...options.messages]),
        tools: Object.freeze([...tools]),
        allowed_tools: options.allowedTools ? Object.freeze([...options.allowedTools]) : null,
        tool_choice: options.toolChoice ?? "auto",
        max_tokens: options.maxTokens ?? 1024,
        temperature: options.temperature !== undefined ? options.temperature : null,
        response_format: options.responseFormat ?? null,
        metadata: { ...(options.metadata ?? {}) },
        prefix_sha256: prefixSha,
      }),
    );
    if (this.queue.length === 0) {
      throw new Error("ScriptedLLM exhausted all scripted responses");
    }
    const outcome = this.queue.shift()!;
    if (outcome instanceof Error) {
      throw outcome;
    }
    if (outcome instanceof FaultSpec) {
      return this.materializeFault(outcome, options.model);
    }
    return outcome;
  }

  private materializeFault(fault: FaultSpec, model: string): ModelResponse {
    if (fault.kind === "timeout") {
      throw new TransientInfraError(fault.message || "Simulated LLM timeout", {
        errorCode: "TIMEOUT",
        statusCode: 408,
      });
    }
    if (fault.kind === "rate_limit_429" || fault.kind === "overloaded_529") {
      throw new TransientInfraError(fault.message || `Injected fault: ${fault.kind}`, {
        errorCode: fault.kind.toUpperCase(),
        statusCode: fault.statusCode,
        retryAfterSeconds: fault.retryAfterSeconds,
      });
    }
    if (fault.kind === "auth_401" || fault.kind === "rbac_403") {
      throw new PolicyDeniedError(fault.message || `Injected fault: ${fault.kind}`, {
        ruleId: fault.kind.toUpperCase(),
      });
    }
    if (fault.kind === "http_200_refusal") {
      return createModelResponse({
        response_id: `resp_fault_${this.recorded_calls.length}`,
        provider: this.provider_name,
        model,
        message: createMessage({
          message_id: `msg_fault_${this.recorded_calls.length}`,
          role: "assistant",
          content: fault.message || "Refused",
        }),
        stop_reason: StopReason.REFUSAL,
        usage: new UsageMetrics({ input_tokens: 32, output_tokens: 8 }),
      });
    }
    return createModelResponse({
      response_id: `resp_trunc_${this.recorded_calls.length}`,
      provider: this.provider_name,
      model,
      message: createMessage({
        message_id: `msg_trunc_${this.recorded_calls.length}`,
        role: "assistant",
        content: fault.partialContent,
        tool_calls: fault.truncatedToolName
          ? [createToolCall({ call_id: "call_trunc_1", name: fault.truncatedToolName, arguments: {} })]
          : [],
      }),
      stop_reason: StopReason.MAX_TOKENS,
      usage: new UsageMetrics({ input_tokens: 64, output_tokens: 64 }),
    });
  }

  public assertStaticPrefixUnchanged(): void {
    if (this.recorded_calls.length < 2) return;
    const baseline = this.recorded_calls[0]!.prefix_sha256;
    for (let i = 1; i < this.recorded_calls.length; i += 1) {
      const rec = this.recorded_calls[i]!;
      if (rec.prefix_sha256 !== baseline) {
        throw new Error(
          `STATIC_PREFIX_DRIFT_DETECTED at call #${i + 1}: ` +
            `expected ${baseline.slice(0, 12)}, got ${rec.prefix_sha256.slice(0, 12)}`,
        );
      }
    }
  }

  public assertToolPairingValid(): void {
    for (let i = 0; i < this.recorded_calls.length; i += 1) {
      const errs = checkMessagesToolPairing(wireMessagesForCheck(this.recorded_calls[i]!.messages));
      if (errs.length > 0) {
        throw new Error(`TOOL_PAIRING_VIOLATION at call #${i + 1}: ${errs.join("; ")}`);
      }
    }
  }

  public assertAllScriptedConsumed(): void {
    if (this.queue.length > 0) {
      throw new Error(
        `UNCONSUMED_SCRIPTED_RESPONSES: ${this.queue.length} item(s) still queued`,
      );
    }
  }
}

export interface RecordedToolCall {
  readonly arguments: Record<string, unknown>;
  readonly principal: Principal;
  readonly idempotency_key: string | null;
}

export class ScriptedTool implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly queue: Array<ToolResultEnvelope | Error>;
  private readonly handler:
    | ((
        args: Record<string, unknown>,
        principal: Principal,
        idempotencyKey: string | null,
      ) => ToolResultEnvelope)
    | null;
  public readonly recorded_calls: RecordedToolCall[] = [];
  private readonly idempotentCache = new Map<string, ToolResultEnvelope>();

  public constructor(
    spec: ToolSpec,
    outcomes: ReadonlyArray<ToolResultEnvelope | Error> = [],
    options: {
      handler?:
        | ((
            args: Record<string, unknown>,
            principal: Principal,
            idempotencyKey: string | null,
          ) => ToolResultEnvelope)
        | null;
    } = {},
  ) {
    this.spec = spec;
    this.queue = [...outcomes];
    this.handler = options.handler ?? null;
  }

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const idempotencyKey = options.idempotencyKey ?? null;
    this.recorded_calls.push(
      Object.freeze({
        arguments: { ...options.arguments },
        principal: options.principal,
        idempotency_key: idempotencyKey,
      }),
    );
    if (idempotencyKey && this.idempotentCache.has(idempotencyKey)) {
      return this.idempotentCache.get(idempotencyKey)!;
    }

    let result: ToolResultEnvelope;
    if (this.queue.length > 0) {
      const outcome = this.queue.shift()!;
      if (outcome instanceof Error) {
        throw outcome;
      }
      result = outcome;
    } else if (this.handler !== null) {
      result = this.handler({ ...options.arguments }, options.principal, idempotencyKey);
    } else {
      result = ToolResultEnvelope.success(
        { tool: this.spec.name, arguments: { ...options.arguments } },
        { idempotencyKey },
      );
    }

    if (idempotencyKey && result.ok) {
      this.idempotentCache.set(idempotencyKey, result);
    }
    return result;
  }
}

export interface RecordedSandboxCommand {
  readonly argv: readonly string[];
  readonly cwd: string;
  readonly timeout_seconds: number;
}

export class ScriptedSandbox implements SandboxRuntimeProtocol {
  public readonly backend_name: string;
  private readonly queue: Array<Record<string, unknown> | Error>;
  public readonly recorded_commands: RecordedSandboxCommand[] = [];
  public reset_count = 0;
  public closed = false;
  private readonly stepHistory: Array<Record<string, unknown>> = [];

  public constructor(
    execOutcomes: ReadonlyArray<Record<string, unknown> | Error> = [],
    options: { backendName?: string } = {},
  ) {
    this.backend_name = options.backendName ?? "scripted_sandbox";
    this.queue = [...execOutcomes];
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.reset_count += 1;
    this.closed = false;
    this.stepHistory.length = 0;
    return { status: "ready", reset_count: this.reset_count };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) {
      throw new Error("ScriptedSandbox already closed");
    }
    this.stepHistory.push({ ...action });
    return { ok: true, step_index: this.stepHistory.length, action: { ...action } };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      closed: this.closed,
      steps: this.stepHistory.length,
      commands: this.recorded_commands.length,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
  }

  public async execShell(
    argv: readonly string[],
    options: { cwd?: string; timeoutSeconds?: number } = {},
  ): Promise<Record<string, unknown>> {
    if (this.closed) {
      throw new Error("ScriptedSandbox already closed");
    }
    this.recorded_commands.push(
      Object.freeze({
        argv: Object.freeze([...argv]),
        cwd: options.cwd ?? ".",
        timeout_seconds: options.timeoutSeconds ?? 30.0,
      }),
    );
    if (this.queue.length === 0) {
      return { exit_code: 0, stdout: "", stderr: "" };
    }
    const outcome = this.queue.shift()!;
    if (outcome instanceof Error) {
      throw outcome;
    }
    return { ...outcome };
  }
}

interface TicketRecord {
  ticket_id: string;
  run_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  action_digest: string;
  principal: Principal;
  resolution: ApprovalResolution | null;
  consumed: boolean;
}

export class ScriptedApprover implements ApprovalBrokerProtocol {
  private readonly env: DeterministicEnv;
  private readonly autoDecisions: Map<string, ApprovalDecisionType>;
  private readonly tickets = new Map<string, TicketRecord>();
  public readonly requested_ticket_ids: string[] = [];

  public constructor(
    options: {
      env?: DeterministicEnv | null;
      autoDecisions?: Record<string, ApprovalDecisionType> | null;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.deterministic({ namespace: "apv" });
    this.autoDecisions = new Map(Object.entries(options.autoDecisions ?? {}));
  }

  public async requestApproval(options: {
    runId: string;
    toolName: string;
    arguments: Record<string, unknown>;
    actionDigest: string;
    principal: Principal;
  }): Promise<string> {
    const expectedDigest = sha256Hex({ tool_name: options.toolName, arguments: options.arguments });
    if (options.actionDigest !== expectedDigest) {
      throw new ReceiptVerificationError(
        "Submitted action_digest does not match canonical tool arguments",
        { errorCode: "DIGEST_MISMATCH" },
      );
    }
    const ticketId = this.env.id_gen.nextId("ticket");
    this.tickets.set(ticketId, {
      ticket_id: ticketId,
      run_id: options.runId,
      tool_name: options.toolName,
      arguments: { ...options.arguments },
      action_digest: options.actionDigest,
      principal: options.principal,
      resolution: null,
      consumed: false,
    });
    this.requested_ticket_ids.push(ticketId);
    const autoDecision = this.autoDecisions.get(options.toolName);
    if (autoDecision !== undefined) {
      await this.resolveApproval({
        ticketId,
        resolution: createApprovalResolution({
          ticket_id: ticketId,
          decision: autoDecision,
          approver_id: "scripted_approver",
          reason: "auto-scripted decision",
        }),
      });
    }
    return ticketId;
  }

  public async resolveApproval(options: {
    ticketId: string;
    resolution: ApprovalResolution;
  }): Promise<ApprovalResolution> {
    const record = this.tickets.get(options.ticketId);
    if (!record) {
      throw new ReceiptVerificationError(`Unknown approval ticket '${options.ticketId}'`, {
        errorCode: "UNKNOWN_TICKET",
      });
    }
    if (options.resolution.decision === ApprovalDecisionType.EDIT) {
      if (options.resolution.edited_arguments === null) {
        throw new ReceiptVerificationError(
          "EDIT approval decision must supply edited_arguments",
          { errorCode: "MISSING_EDITED_ARGS" },
        );
      }
      record.arguments = { ...options.resolution.edited_arguments };
      record.action_digest = sha256Hex({
        tool_name: record.tool_name,
        arguments: record.arguments,
      });
    }
    record.resolution = options.resolution;
    return options.resolution;
  }

  public consumeForExecution(options: {
    ticketId: string;
    toolName: string;
    arguments: Record<string, unknown>;
  }): ApprovalResolution {
    const record = this.tickets.get(options.ticketId);
    if (!record || record.resolution === null) {
      throw new ApprovalRequiredError(`Ticket '${options.ticketId}' has not been approved`, {
        ticketId: options.ticketId,
        actionDigest: sha256Hex({ tool_name: options.toolName, arguments: options.arguments }),
      });
    }
    if (record.consumed) {
      throw new ReceiptVerificationError(
        `Approval ticket '${options.ticketId}' was already consumed (replay blocked)`,
        { errorCode: "RECEIPT_REPLAY" },
      );
    }
    const actualDigest = sha256Hex({ tool_name: options.toolName, arguments: options.arguments });
    if (actualDigest !== record.action_digest) {
      throw new ReceiptVerificationError(
        "Arguments mutated after approval (action_digest mismatch)",
        { errorCode: "ARGS_MUTATED_AFTER_APPROVAL" },
      );
    }
    if (
      record.resolution.decision !== ApprovalDecisionType.APPROVE &&
      record.resolution.decision !== ApprovalDecisionType.EDIT
    ) {
      throw new ReceiptVerificationError(
        `Approval ticket '${options.ticketId}' was not approved (decision=${record.resolution.decision})`,
        { errorCode: "APPROVAL_REJECTED" },
      );
    }
    record.consumed = true;
    return record.resolution;
  }
}
