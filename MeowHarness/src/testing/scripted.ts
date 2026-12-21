/**
 * 4 deterministic offline test doubles: ScriptedLLM, ScriptedTool, ScriptedSandbox & ScriptedVerifier.
 */

import { ToolResultEnvelope } from "../domain/errors.js";
import {
  type Message,
  type ModelResponse,
  type Principal,
  VerifierStatus,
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

export interface RecordedLLMCall {
  readonly model: string;
  readonly messages: readonly Message[];
  readonly tools: readonly ToolSpec[];
  readonly allowed_tools: readonly string[] | null;
  readonly tool_choice: string;
  readonly max_tokens: number;
  readonly temperature: number | null;
  readonly metadata: Record<string, unknown>;
}

export class ScriptedLLM implements LLMProviderProtocol {
  public readonly provider_name: string;
  private readonly queue: Array<ModelResponse | Error>;
  public readonly recorded_calls: RecordedLLMCall[] = [];

  public constructor(
    responses: ReadonlyArray<ModelResponse | Error>,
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
    this.recorded_calls.push({
      model: options.model,
      messages: [...options.messages],
      tools: [...(options.tools ?? [])],
      allowed_tools: options.allowedTools ? [...options.allowedTools] : null,
      tool_choice: options.toolChoice ?? "auto",
      max_tokens: options.maxTokens ?? 1024,
      temperature: options.temperature ?? null,
      metadata: { ...(options.metadata ?? {}) },
    });
    if (this.queue.length === 0) {
      throw new Error("ScriptedLLM exhausted all queued responses");
    }
    const item = this.queue.shift()!;
    if (item instanceof Error) {
      throw item;
    }
    return item;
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
