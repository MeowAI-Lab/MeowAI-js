/**
 * 4 deterministic offline test doubles: ScriptedLLM, ScriptedTool, ScriptedSandbox & ScriptedVerifier.
 */

import {
  FaultSpec,
  checkMessagesToolPairing,
  computeStaticPrefixSha256,
} from "@meowai/core";

import {
  PolicyDeniedError,
  ToolResultEnvelope,
  TransientInfraError,
} from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  type Principal,
  StopReason,
  UsageMetrics,
  VerifierStatus,
  createMessage,
  createModelResponse,
  createToolCall,
} from "../domain/models.js";
import {
  type LLMGenerateOptions,
  type LLMProviderProtocol,
  type SandboxRuntimeProtocol,
  type ToolProtocol,
  type ToolSpec,
  type VerifierProtocol,
  type VerifierResult,
  createVerifierResult,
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
  readonly metadata: Record<string, unknown>;
  readonly prefix_sha256: string;
}

export class ScriptedLLM implements LLMProviderProtocol {
  public readonly provider_name: string;
  private readonly queue: Array<ModelResponse | FaultSpec | Error>;
  public readonly recorded_calls: RecordedLLMCall[] = [];

  public constructor(
    responses: ReadonlyArray<ModelResponse | FaultSpec | Error>,
    options: { providerName?: string } = {},
  ) {
    this.provider_name = options.providerName ?? "scripted";
    this.queue = [...responses];
  }

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    const tools = options.tools ?? [];
    let chars = 0;
    for (const m of options.messages) chars += m.content.length;
    for (const t of tools) chars += t.name.length + t.description.length;
    return Math.max(1, Math.floor((chars + 3) / 4));
  }

  public async generate(options: LLMGenerateOptions): Promise<ModelResponse> {
    const tools = options.tools ?? [];
    const prefixSha = computeStaticPrefixSha256(
      wireMessagesForCheck(options.messages),
      wireToolsForCheck(tools),
    );
    this.recorded_calls.push({
      model: options.model,
      messages: [...options.messages],
      tools: [...tools],
      allowed_tools: options.allowedTools ? [...options.allowedTools] : null,
      tool_choice: options.toolChoice ?? "auto",
      max_tokens: options.maxTokens ?? 1024,
      temperature: options.temperature ?? null,
      metadata: { ...(options.metadata ?? {}) },
      prefix_sha256: prefixSha,
    });
    if (this.queue.length === 0) {
      throw new Error("ScriptedLLM exhausted all queued responses");
    }
    const item = this.queue.shift()!;
    if (item instanceof Error) {
      throw item;
    }
    if (item instanceof FaultSpec) {
      return this.materializeFault(item, options.model);
    }
    return item;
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

export type ScriptedToolHandler = (
  args: Record<string, unknown>,
  principal: Principal,
  idempotencyKey: string | null,
) => ToolResultEnvelope | Promise<ToolResultEnvelope>;

export class ScriptedTool implements ToolProtocol {
  public readonly spec: ToolSpec;
  private readonly queue: Array<ToolResultEnvelope | Error>;
  private readonly handler: ScriptedToolHandler | null;
  public readonly calls: Array<{
    arguments: Record<string, unknown>;
    idempotency_key: string | null;
  }> = [];

  public constructor(
    spec: ToolSpec,
    outcomes: ReadonlyArray<ToolResultEnvelope | Error> = [],
    options: { handler?: ScriptedToolHandler | null } = {},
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
    const idem = options.idempotencyKey ?? null;
    this.calls.push({ arguments: { ...options.arguments }, idempotency_key: idem });
    if (this.queue.length > 0) {
      const item = this.queue.shift()!;
      if (item instanceof Error) {
        throw item;
      }
      return item;
    }
    if (this.handler !== null) {
      return await this.handler({ ...options.arguments }, options.principal, idem);
    }
    return ToolResultEnvelope.success({
      tool: this.spec.name,
      arguments: { ...options.arguments },
    });
  }
}

export class ScriptedSandbox implements SandboxRuntimeProtocol {
  public readonly backend_name = "scripted_sandbox";
  private readonly queue: Array<Record<string, unknown>>;
  public readonly commands: Array<readonly string[]> = [];
  public closed = false;

  public constructor(outputs: ReadonlyArray<Record<string, unknown>> = []) {
    this.queue = outputs.map((o) => ({ ...o }));
  }

  public async reset(): Promise<Record<string, unknown>> {
    this.closed = false;
    return { status: "ready" };
  }

  public async step(action: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (this.closed) {
      throw new Error("ScriptedSandbox closed");
    }
    return { ok: true, action };
  }

  public async state(): Promise<Record<string, unknown>> {
    return {
      backend: this.backend_name,
      closed: this.closed,
      commands: this.commands.length,
    };
  }

  public async close(): Promise<void> {
    this.closed = true;
  }

  public async execShell(
    argv: readonly string[],
    _options?: { cwd?: string; timeoutSeconds?: number },
  ): Promise<Record<string, unknown>> {
    if (this.closed) {
      throw new Error("ScriptedSandbox closed");
    }
    this.commands.push([...argv]);
    if (this.queue.length > 0) {
      return { ...this.queue.shift()! };
    }
    return { exit_code: 0, stdout: "", stderr: "" };
  }
}

export class ScriptedVerifier implements VerifierProtocol {
  private readonly queue: VerifierResult[];
  public invocations = 0;

  public constructor(results: readonly VerifierResult[]) {
    this.queue = [...results];
  }

  public async verify(_options: {
    workspaceMutated: boolean;
    messages: readonly Message[];
    context: Record<string, unknown>;
  }): Promise<VerifierResult> {
    this.invocations += 1;
    if (this.queue.length === 0) {
      return createVerifierResult({
        status: VerifierStatus.ACHIEVED,
        passed: true,
        summary: "All checks passed",
      });
    }
    return this.queue.shift()!;
  }
}
