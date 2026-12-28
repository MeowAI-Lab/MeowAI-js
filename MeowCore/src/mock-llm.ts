/**
 * Layer-0 Deterministic `MockModelAdapter` & Declarative `FaultSpec` Test Double.
 *
 * Satisfies all 4 Day-1 deterministic MockLLM invariants:
 * 1. Protocol isomorphism (`ModelAdapterProtocol` returning genuine `ChatCompletionResult`).
 * 2. Scripted sequence / handler driven execution.
 * 3. Built-in recorded input assertions (`assertStaticPrefixUnchanged`, `assertToolPairingValid`, `assertAllScriptedConsumed`).
 * 4. Declarative fault injection (`429`, `529`, `timeout`, `401`, `403`, `max_tokens`, `http_200_refusal`).
 */

import {
  type ChatCompletionResult,
  type ChatToolCall,
  ModelAdapterError,
} from "./adapters.js";
import { sha256JcsHex } from "./crypto.js";
import { validateToolCallPairing } from "./resilience.js";
import type {
  ModelAdapterProtocol,
  ToolDefinition,
  UnifiedMessage,
  UnifiedModelRequest,
} from "./vendor-adapters.js";

export type FaultKind =
  | "rate_limit_429"
  | "overloaded_529"
  | "timeout"
  | "auth_401"
  | "rbac_403"
  | "max_tokens_truncation"
  | "http_200_refusal";

export class FaultSpec {
  public readonly kind: FaultKind;
  public readonly message: string;
  public readonly statusCode: number | null;
  public readonly retryAfterSeconds: number | null;
  public readonly partialContent: string;
  public readonly truncatedToolName: string | null;
  public readonly truncatedRawArgs: string | null;

  public constructor(input: {
    kind: FaultKind;
    message?: string;
    statusCode?: number | null;
    retryAfterSeconds?: number | null;
    partialContent?: string;
    truncatedToolName?: string | null;
    truncatedRawArgs?: string | null;
  }) {
    this.kind = input.kind;
    this.message = input.message ?? "";
    this.statusCode = input.statusCode ?? null;
    this.retryAfterSeconds = input.retryAfterSeconds ?? null;
    this.partialContent = input.partialContent ?? "";
    this.truncatedToolName = input.truncatedToolName ?? null;
    this.truncatedRawArgs = input.truncatedRawArgs ?? null;
    Object.freeze(this);
  }

  public static rateLimit429(
    options: { retryAfter?: number; message?: string } = {},
  ): FaultSpec {
    return new FaultSpec({
      kind: "rate_limit_429",
      message: options.message ?? "Rate limit exceeded (429)",
      statusCode: 429,
      retryAfterSeconds: options.retryAfter ?? 0.01,
    });
  }

  public static overloaded529(options: { message?: string } = {}): FaultSpec {
    return new FaultSpec({
      kind: "overloaded_529",
      message: options.message ?? "Upstream model overloaded (529)",
      statusCode: 529,
    });
  }

  public static timeout(options: { message?: string } = {}): FaultSpec {
    return new FaultSpec({
      kind: "timeout",
      message: options.message ?? "Simulated LLM request timeout",
      statusCode: 408,
    });
  }

  public static auth401(options: { message?: string } = {}): FaultSpec {
    return new FaultSpec({
      kind: "auth_401",
      message: options.message ?? "Invalid credentials (401)",
      statusCode: 401,
    });
  }

  public static rbac403(options: { message?: string } = {}): FaultSpec {
    return new FaultSpec({
      kind: "rbac_403",
      message: options.message ?? "RBAC permission denied (403)",
      statusCode: 403,
    });
  }

  public static maxTokensTruncation(
    options: {
      partialContent?: string;
      truncatedToolName?: string | null;
      truncatedRawArgs?: string | null;
    } = {},
  ): FaultSpec {
    return new FaultSpec({
      kind: "max_tokens_truncation",
      message: "Simulated max_tokens truncation",
      partialContent: options.partialContent ?? "Partial output truncated before finish...",
      truncatedToolName: options.truncatedToolName ?? null,
      truncatedRawArgs: options.truncatedRawArgs ?? null,
    });
  }

  public static http200Refusal(options: { reason?: string } = {}): FaultSpec {
    return new FaultSpec({
      kind: "http_200_refusal",
      message: options.reason ?? "Safety refusal on HTTP 200",
      statusCode: 200,
    });
  }

  public materializeForUnified(options: { model: string; provider?: string }): ChatCompletionResult {
    const provider = options.provider ?? "mock";
    if (this.kind === "timeout") {
      const err = new Error(this.message || "Simulated LLM timeout");
      err.name = "TimeoutError";
      throw err;
    }
    if (
      this.kind === "rate_limit_429" ||
      this.kind === "overloaded_529" ||
      this.kind === "auth_401" ||
      this.kind === "rbac_403"
    ) {
      throw new ModelAdapterError(this.message || `Injected fault: ${this.kind}`, {
        statusCode: this.statusCode,
        retryAfterSeconds: this.retryAfterSeconds,
      });
    }
    if (this.kind === "http_200_refusal") {
      return {
        content: "",
        tool_calls: [],
        reasoning_blocks: [],
        refusal: this.message || "Model refused request",
        finish_reason: "refusal",
        stop_reason: "refusal",
        model: options.model,
        provider,
        prompt_tokens: 64,
        completion_tokens: 16,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: [],
        raw_response: {},
      };
    }
    const toolCalls: ChatToolCall[] = this.truncatedToolName
      ? [
          {
            call_id: "call_trunc_1",
            name: this.truncatedToolName,
            arguments: {},
            raw_arguments: this.truncatedRawArgs ?? '{"incomplete": "val',
            malformed_json: true,
            repaired_json: false,
            truncated: true,
          },
        ]
      : [];
    return {
      content: this.partialContent,
      tool_calls: toolCalls,
      reasoning_blocks: [],
      refusal: null,
      finish_reason: "length",
      stop_reason: "max_tokens",
      model: options.model,
      provider,
      prompt_tokens: 128,
      completion_tokens: 128,
      cached_tokens: 0,
      reasoning_tokens: 0,
      parameter_warnings: [],
      raw_response: {},
    };
  }
}

export function computeStaticPrefixSha256(
  messages: ReadonlyArray<UnifiedMessage | Record<string, unknown>>,
  tools: ReadonlyArray<ToolDefinition | Record<string, unknown>> = [],
): string {
  const prefixMsgs: Array<{ role: string; content: string }> = [];
  for (const m of messages) {
    const role = String(m["role"] ?? "");
    const content = String(m["content"] ?? "");
    if (role === "system" || role === "developer") {
      prefixMsgs.push({ role, content });
    } else {
      break;
    }
  }
  const normTools = tools.map((t) => ({
    name: String((t as Record<string, unknown>)["name"] ?? ""),
    description: String((t as Record<string, unknown>)["description"] ?? ""),
    input_schema: (t as Record<string, unknown>)["input_schema"] ?? {},
    strict: Boolean((t as Record<string, unknown>)["strict"] ?? true),
    defer_loading: Boolean((t as Record<string, unknown>)["defer_loading"] ?? false),
  }));
  return sha256JcsHex({ prefix_messages: prefixMsgs, tools: normTools });
}

export function checkMessagesToolPairing(
  messages: ReadonlyArray<UnifiedMessage | Record<string, unknown>>,
): string[] {
  const wire = messages.map((m) => {
    const rec = m as Record<string, unknown>;
    const role = String(rec["role"] ?? "");
    const tcs = rec["tool_calls"];
    const toolCalls =
      Array.isArray(tcs) && tcs.length > 0
        ? tcs.map((tc) => {
            const obj = tc as Record<string, unknown>;
            const cid = String(obj["id"] ?? obj["call_id"] ?? "");
            return { id: cid, call_id: cid };
          })
        : undefined;
    const toolCallId =
      role === "tool" ? String(rec["tool_call_id"] ?? rec["call_id"] ?? "") : null;
    return {
      role,
      ...(toolCalls !== undefined ? { tool_calls: toolCalls } : {}),
      ...(toolCallId !== null ? { tool_call_id: toolCallId } : {}),
    };
  });
  const res = validateToolCallPairing(wire);
  const errs: string[] = [];
  if (res.orphan_call_ids.length > 0) {
    errs.push(`unclosed_tool_calls:${res.orphan_call_ids.join(",")}`);
  }
  if (res.orphan_result_ids.length > 0) {
    errs.push(`orphan_tool_results:${res.orphan_result_ids.join(",")}`);
  }
  return errs;
}

export interface RecordedUnifiedCall {
  readonly call_index: number;
  readonly model: string;
  readonly request: UnifiedModelRequest;
  readonly prefix_sha256: string;
  readonly tool_names: readonly string[];
  readonly message_count: number;
}

export type MockScriptItem =
  | ChatCompletionResult
  | FaultSpec
  | Error
  | ((request: UnifiedModelRequest, callIndex: number) => ChatCompletionResult | FaultSpec | Error);

export class MockModelAdapter implements ModelAdapterProtocol {
  public readonly provider_name: string;
  private readonly defaultModel: string;
  private readonly queue: MockScriptItem[];
  public readonly recorded_calls: RecordedUnifiedCall[] = [];

  public constructor(
    script: readonly MockScriptItem[] = [],
    options: { providerName?: string; defaultModel?: string } = {},
  ) {
    this.provider_name = options.providerName ?? "mock";
    this.defaultModel = options.defaultModel ?? "mock-model-v1";
    this.queue = [...script];
  }

  public push(item: MockScriptItem): void {
    this.queue.push(item);
  }

  public async aclose(): Promise<void> {
    return;
  }

  public async completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult> {
    const idx = this.recorded_calls.length + 1;
    const targetModel = request.model ?? this.defaultModel;
    const tools = request.tools ?? [];
    this.recorded_calls.push(
      Object.freeze({
        call_index: idx,
        model: targetModel,
        request,
        prefix_sha256: computeStaticPrefixSha256(request.messages, tools),
        tool_names: Object.freeze(tools.map((t) => t.name)),
        message_count: request.messages.length,
      }),
    );
    if (this.queue.length === 0) {
      throw new Error("MockModelAdapter exhausted all scripted responses");
    }
    const raw = this.queue.shift()!;
    const item = typeof raw === "function" ? raw(request, idx) : raw;
    if (item instanceof Error) {
      throw item;
    }
    if (item instanceof FaultSpec) {
      return item.materializeForUnified({ model: targetModel, provider: this.provider_name });
    }
    return item;
  }

  public assertStaticPrefixUnchanged(): void {
    if (this.recorded_calls.length < 2) return;
    const baseline = this.recorded_calls[0]!.prefix_sha256;
    for (const rec of this.recorded_calls.slice(1)) {
      if (rec.prefix_sha256 !== baseline) {
        throw new Error(
          `STATIC_PREFIX_DRIFT_DETECTED at call #${rec.call_index}: ` +
            `expected prefix sha256 ${baseline.slice(0, 12)}, got ${rec.prefix_sha256.slice(0, 12)}`,
        );
      }
    }
  }

  public assertToolPairingValid(): void {
    for (const rec of this.recorded_calls) {
      const errs = checkMessagesToolPairing(rec.request.messages);
      if (errs.length > 0) {
        throw new Error(`TOOL_PAIRING_VIOLATION at call #${rec.call_index}: ${errs.join("; ")}`);
      }
    }
  }

  public assertAllScriptedConsumed(): void {
    if (this.queue.length > 0) {
      throw new Error(
        `UNCONSUMED_MOCK_SCRIPT_ITEMS: ${this.queue.length} scripted response(s) were never invoked`,
      );
    }
  }
}
