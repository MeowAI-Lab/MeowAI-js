/**
 * Unified Real HTTP Model Adapters, Parameter Guards, Reasoning Passback & Streaming Frame Assembly.
 *
 * Enforces Meow enterprise invariants:
 * - `inner_llm_max_retries === 0`: NO hidden SDK retry loops that multiply bills under outer orchestrators.
 * - Explicit provider switching via `MEOW_LLM_PROVIDER`.
 * - Reasoning model parameter redlines (`sanitizeModelParameters`): GPT-5 / o-series `temperature`,
 *   `seed`, `top_p`, `max_completion_tokens` / `max_output_tokens >= 16`, `text.verbosity`, and
 *   forbidding high `repetition_penalty` under strict JSON/code generation.
 * - Safe truncation defense: when `finish_reason` is `length`/`max_tokens`/`incomplete`, truncated
 *   tool call arguments NEVER auto-close brackets into partial side-effect executions.
 * - Pooled `undici` `Agent` reused lazily across calls with layered timeouts and clean `aclose()`.
 * - Injectable `HttpTransportHandler` for 100% deterministic offline contract tests.
 */

import { Agent, fetch as undiciFetch, type Dispatcher } from "undici";

import { canonicalizeJcs } from "./crypto.js";
import {
  type ModelCapabilities,
  resolveModelCapabilities,
} from "./model-capabilities.js";

import {
  hasUnterminatedJsonString,
  repairToolJsonBounded,
  type ResponseFormatSpec,
  stripThinkAndHarmonyChannels,
} from "./structured-contract.js";

export type NormalizedStopReason =
  | "stop"
  | "max_tokens"
  | "tool_calls"
  | "refusal"
  | "content_filter"
  | "pause_turn"
  | "requires_action"
  | "unknown";

export type ReasoningBlockKind =
  | "reasoning_content"
  | "thinking"
  | "redacted_thinking"
  | "encrypted_content"
  | "thought_signature"
  | "analysis"
  | "summary";

const FLOATING_MODEL_ALIAS_RE = /(?:^|[-:/])latest$/i;

export function validatePinnedModelId(modelId: string, options: { strict?: boolean } = {}): string {
  const cleaned = modelId.trim();
  if (!cleaned) {
    throw new Error("MODEL_ID_EMPTY");
  }
  if ((options.strict ?? true) && FLOATING_MODEL_ALIAS_RE.test(cleaned)) {
    throw new Error(
      `UNPINNED_FLOATING_MODEL_ALIAS:'${cleaned}' (pin an immutable snapshot ID instead of -latest/:latest)`,
    );
  }
  return cleaned;
}

export const MIN_OLLAMA_NUM_CTX = 8192;

export type AuthMode = "keyless_managed_identity" | "static_api_key" | "local_no_auth";

export type HttpErrorCategory =
  | "auth_401"
  | "rbac_403"
  | "rate_limit_429"
  | "overloaded_529"
  | "timeout"
  | "server_5xx"
  | "client_4xx"
  | "network"
  | "unknown";

export interface AuthTokenProvider {
  readonly providerLabel?: string;
  getToken(): Promise<string> | string;
}

export class CallableTokenProvider implements AuthTokenProvider {
  public readonly providerLabel: string;
  private readonly fn: () => Promise<string> | string;

  public constructor(
    fn: () => Promise<string> | string,
    options: { providerLabel?: string } = {},
  ) {
    this.fn = fn;
    this.providerLabel = options.providerLabel ?? "keyless";
  }

  public async getToken(): Promise<string> {
    return await this.fn();
  }
}

export function classifyHttpStatus(statusCode: number | null | undefined): HttpErrorCategory {
  if (statusCode === null || statusCode === undefined) return "unknown";
  if (statusCode === 401) return "auth_401";
  if (statusCode === 403) return "rbac_403";
  if (statusCode === 408 || statusCode === 504) return "timeout";
  if (statusCode === 429) return "rate_limit_429";
  if (statusCode === 529) return "overloaded_529";
  if (statusCode >= 500 && statusCode < 600) return "server_5xx";
  if (statusCode >= 400 && statusCode < 500) return "client_4xx";
  return "unknown";
}

export interface SelfHostedProfile {
  readonly engine?: "vllm" | "sglang" | "llama_cpp" | "ollama" | "generic";
  readonly chat_template_id?: string | null;
  readonly eos_tokens?: readonly string[];
  readonly stop_token_ids?: readonly number[];
  readonly num_ctx?: number | null;
}

export function isOllamaEndpoint(
  baseUrl: string,
  selfHostedProfile?: SelfHostedProfile | null,
): boolean {
  if (selfHostedProfile?.engine === "ollama") return true;
  try {
    const parsed = new URL((baseUrl || "").trim());
    if (parsed.port === "11434") return true;
    return (
      parsed.hostname.toLowerCase().includes("ollama") ||
      parsed.pathname.toLowerCase().includes("/ollama")
    );
  } catch {
    return false;
  }
}

export interface ReasoningBlock {
  readonly provider: string;
  readonly kind: ReasoningBlockKind;
  readonly text: string;
  readonly signature: string | null;
  readonly encrypted_content?: string | null;
  readonly redacted?: boolean;
  readonly raw_block?: Record<string, unknown> | null;
}

export function normalizeFinishReason(
  raw: string | null | undefined,
  options: { hasToolCalls?: boolean; hasRefusal?: boolean } = {},
): NormalizedStopReason {
  if (options.hasRefusal) return "refusal";
  const norm = (raw ?? "").trim().toLowerCase();
  if (norm === "length" || norm === "max_tokens" || norm === "incomplete") return "max_tokens";
  if (norm === "pause_turn" || norm === "paused") return "pause_turn";
  if (norm === "requires_action" || norm === "approval_required") return "requires_action";
  if (
    norm === "content_filter" ||
    norm === "safety" ||
    norm === "recitation" ||
    norm === "blocklist" ||
    norm === "prohibited_content" ||
    norm === "spii"
  ) {
    return "content_filter";
  }
  if (norm === "refusal") return "refusal";
  if (
    options.hasToolCalls ||
    norm === "tool_calls" ||
    norm === "tool_use" ||
    norm === "function_call"
  ) {
    return "tool_calls";
  }
  if (norm === "" || norm === "stop" || norm === "end_turn" || norm === "completed") {
    return "stop";
  }
  return "unknown";
}

export function isOSeriesModel(modelName: string): boolean {
  const norm = modelName.trim().toLowerCase();
  return (
    norm.startsWith("o1") ||
    norm.startsWith("o3") ||
    norm.startsWith("o4") ||
    norm.includes("/o1") ||
    norm.includes("/o3") ||
    norm.includes("/o4")
  );
}

export function isGpt5Model(modelName: string): boolean {
  const norm = modelName.trim().toLowerCase();
  return norm.startsWith("gpt-5") || norm.includes("/gpt-5");
}

export function isOpenaiReasoningSeries(modelName: string): boolean {
  return isOSeriesModel(modelName) || isGpt5Model(modelName);
}

export interface SanitizedModelParams {
  readonly wire_params: Record<string, unknown>;
  readonly stripped_params: readonly string[];
  readonly warnings: readonly string[];
}

export function sanitizeModelParameters(options: {
  provider: string;
  model: string;
  maxTokens?: number | null;
  temperature?: number | null;
  topP?: number | null;
  seed?: number | null;
  repetitionPenalty?: number | null;
  textVerbosity?: "low" | "medium" | "high" | null;
  reasoningEffort?: string | null;
  strictStructuredOrCode?: boolean;
  enforceReasoningMinTokens?: boolean;
  strictReject?: boolean;
  capabilities?: ModelCapabilities | null;
}): SanitizedModelParams {
  const prov = options.provider.trim().toLowerCase();
  const caps = options.capabilities ?? resolveModelCapabilities(options.provider, options.model);
  const isReasoning = caps.is_reasoning_model;
  const minReasoningTokens = caps.min_reasoning_max_tokens || (isReasoning ? 4096 : 0);
  const wire: Record<string, unknown> = {};
  const stripped: string[] = [];
  const warnings: string[] = [];

  if (options.temperature !== undefined && options.temperature !== null) {
    if (!caps.supports_temperature) {
      if (Math.abs(options.temperature - 1.0) > 1e-9) {
        if (options.strictReject) {
          throw new Error(
            `REASONING_MODEL_NON_UNIT_TEMPERATURE_FORBIDDEN:${options.model}:temperature=${options.temperature}`,
          );
        }
        stripped.push("temperature");
        warnings.push(
          `Stripped forbidden non-1 temperature=${options.temperature} for reasoning model '${options.model}'.`,
        );
      } else {
        stripped.push("temperature");
      }
    } else {
      wire["temperature"] = options.temperature;
    }
  }

  if (options.seed !== undefined && options.seed !== null) {
    if (isReasoning && !caps.supports_seed) {
      if (options.strictReject) {
        throw new Error(`REASONING_MODEL_SEED_FORBIDDEN:${options.model}`);
      }
      stripped.push("seed");
      warnings.push(`Stripped forbidden seed for reasoning model '${options.model}'.`);
    } else if (caps.supports_seed) {
      wire["seed"] = options.seed;
    } else {
      stripped.push("seed");
    }
  }

  if (options.topP !== undefined && options.topP !== null) {
    if (!caps.supports_top_p) {
      if (options.strictReject) {
        throw new Error(`O_SERIES_TOP_P_FORBIDDEN:${options.model}`);
      }
      stripped.push("top_p");
      warnings.push(`Stripped forbidden top_p=${options.topP} for o-series model '${options.model}'.`);
    } else {
      wire["top_p"] = options.topP;
    }
  }

  if (options.repetitionPenalty !== undefined && options.repetitionPenalty !== null) {
    if (options.strictStructuredOrCode && options.repetitionPenalty > 1.05) {
      if (options.strictReject) {
        throw new Error(
          `HIGH_REPETITION_PENALTY_FORBIDDEN_FOR_STRUCTURED_OR_CODE:${options.repetitionPenalty}`,
        );
      }
      stripped.push("repetition_penalty");
      warnings.push(
        `Stripped high repetition_penalty=${options.repetitionPenalty} under strict JSON/code generation.`,
      );
    } else if (caps.supports_repetition_penalty || prov === "openai_compat" || prov === "local") {
      wire["repetition_penalty"] = options.repetitionPenalty;
    } else {
      stripped.push("repetition_penalty");
    }
  }

  if (
    (options.maxTokens !== undefined && options.maxTokens !== null) ||
    (isReasoning && options.enforceReasoningMinTokens)
  ) {
    let baseTokens =
      options.maxTokens === undefined || options.maxTokens === null
        ? minReasoningTokens
        : Math.max(16, Math.trunc(options.maxTokens));
    if (options.maxTokens !== undefined && options.maxTokens !== null && options.maxTokens < 16) {
      warnings.push(`Clamped max_tokens from ${options.maxTokens} to minimum 16.`);
    }
    if (isReasoning && minReasoningTokens > 0 && baseTokens < minReasoningTokens) {
      if (options.enforceReasoningMinTokens) {
        warnings.push(
          `Raised reasoning model '${options.model}' token budget from ${baseTokens} to ${minReasoningTokens}.`,
        );
        baseTokens = minReasoningTokens;
      } else {
        warnings.push(
          `REASONING_MAX_TOKENS_BELOW_4096: model '${options.model}' configured with ${baseTokens} (<${minReasoningTokens}).`,
        );
      }
    }
    wire[caps.max_tokens_wire_key] = baseTokens;
  }

  if (options.reasoningEffort && options.reasoningEffort.trim().toLowerCase() !== "none") {
    const eff = options.reasoningEffort.trim().toLowerCase();
    if (prov === "openai_responses") {
      wire["reasoning"] = { effort: eff };
    } else if (caps.supports_reasoning_effort && (prov === "openai" || prov === "openai_compat")) {
      wire["reasoning_effort"] = eff;
    }
  }

  if (options.textVerbosity !== undefined && options.textVerbosity !== null) {
    if (prov === "openai_responses" && caps.supports_text_verbosity) {
      wire["text_verbosity"] = options.textVerbosity;
    } else if ((prov === "openai" || prov === "openai_compat") && caps.supports_text_verbosity) {
      wire["verbosity"] = options.textVerbosity;
    } else {
      stripped.push("text_verbosity");
    }
  }

  return Object.freeze({
    wire_params: wire,
    stripped_params: Object.freeze(stripped),
    warnings: Object.freeze(warnings),
  });
}

export class ModelAdapterError extends Error {
  public readonly statusCode: number | null;
  public readonly errorCategory: HttpErrorCategory;
  public readonly retryAfterSeconds: number | null;

  public constructor(
    message: string,
    options: {
      statusCode?: number | null;
      errorCategory?: HttpErrorCategory | null;
      retryAfterSeconds?: number | null;
    } = {},
  ) {
    super(message);
    this.name = "ModelAdapterError";
    this.statusCode = options.statusCode ?? null;
    this.errorCategory = options.errorCategory ?? classifyHttpStatus(this.statusCode);
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
  }
}

export interface OpenAICompatibleConfigInput {
  baseUrl?: string;
  apiKey?: string;
  model?: string;
  embeddingModel?: string;
  rerankBaseUrl?: string | null;
  rerankModel?: string;
  timeoutSeconds?: number;
  connectTimeoutSeconds?: number;
  writeTimeoutSeconds?: number;
  poolTimeoutSeconds?: number;
  maxConnections?: number;
  maxKeepaliveConnections?: number;
  keepaliveExpirySeconds?: number;
  extraHeaders?: Record<string, string>;
  enforcePinnedModelSnapshot?: boolean;
  stripOpenSourceChannels?: boolean;
  selfHostedProfile?: SelfHostedProfile | null;
}

export class OpenAICompatibleConfig {
  public readonly baseUrl: string;
  public readonly apiKey: string;
  public readonly model: string;
  public readonly embeddingModel: string;
  public readonly rerankBaseUrl: string | null;
  public readonly rerankModel: string;
  public readonly timeoutSeconds: number;
  public readonly connectTimeoutSeconds: number;
  public readonly writeTimeoutSeconds: number;
  public readonly poolTimeoutSeconds: number;
  public readonly maxConnections: number;
  public readonly maxKeepaliveConnections: number;
  public readonly keepaliveExpirySeconds: number;
  public readonly extraHeaders: Record<string, string>;
  public readonly enforcePinnedModelSnapshot: boolean;
  public readonly stripOpenSourceChannels: boolean;
  public readonly selfHostedProfile: SelfHostedProfile | null;

  public constructor(input: OpenAICompatibleConfigInput = {}) {
    this.baseUrl = (input.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, "");
    this.apiKey = input.apiKey ?? "";
    this.model = input.model ?? "gpt-4o-mini";
    this.embeddingModel = input.embeddingModel ?? "text-embedding-3-small";
    this.rerankBaseUrl = input.rerankBaseUrl ? input.rerankBaseUrl.replace(/\/+$/, "") : null;
    this.rerankModel = input.rerankModel ?? "bge-reranker-v2-m3";
    this.timeoutSeconds = input.timeoutSeconds ?? 60.0;
    this.connectTimeoutSeconds = input.connectTimeoutSeconds ?? 10.0;
    this.writeTimeoutSeconds = input.writeTimeoutSeconds ?? 15.0;
    this.poolTimeoutSeconds = input.poolTimeoutSeconds ?? 10.0;
    this.maxConnections = Math.max(1, Math.trunc(input.maxConnections ?? 100));
    this.maxKeepaliveConnections = Math.max(0, Math.trunc(input.maxKeepaliveConnections ?? 20));
    this.keepaliveExpirySeconds = input.keepaliveExpirySeconds ?? 30.0;
    this.extraHeaders = { ...(input.extraHeaders ?? {}) };
    this.enforcePinnedModelSnapshot = input.enforcePinnedModelSnapshot ?? false;
    this.stripOpenSourceChannels = input.stripOpenSourceChannels ?? true;
    this.selfHostedProfile = input.selfHostedProfile ?? null;
  }

  public static fromEnv(options: {
    prefix?: string;
    env?: NodeJS.ProcessEnv;
  } = {}): OpenAICompatibleConfig {
    const env = options.env ?? process.env;
    const prefix = options.prefix ?? "MEOW_LLM_";
    const baseUrl =
      env[`${prefix}BASE_URL`] || env["OPENAI_BASE_URL"] || "https://api.openai.com/v1";
    const apiKey = env[`${prefix}API_KEY`] || env["OPENAI_API_KEY"] || "";
    const model = env[`${prefix}MODEL`] || "gpt-4o-mini";
    const embeddingModel = env[`${prefix}EMBEDDING_MODEL`] || "text-embedding-3-small";
    const rerankBaseUrl = env[`${prefix}RERANK_BASE_URL`] || null;
    const rerankModel = env[`${prefix}RERANK_MODEL`] || "bge-reranker-v2-m3";
    const rawTimeout = env[`${prefix}TIMEOUT_SECONDS`] || "60";
    return new OpenAICompatibleConfig({
      baseUrl,
      apiKey,
      model,
      embeddingModel,
      rerankBaseUrl,
      rerankModel,
      timeoutSeconds: Number.parseFloat(rawTimeout) || 60.0,
    });
  }
}

export function resolveLlmProviderMode(
  envVar = "MEOW_LLM_PROVIDER",
  env: NodeJS.ProcessEnv = process.env,
): "scripted" | "openai_compat" {
  const explicit = (env[envVar] ?? "").trim().toLowerCase();
  if (
    explicit === "openai" ||
    explicit === "openai_compat" ||
    explicit === "openai-compatible" ||
    explicit === "http"
  ) {
    return "openai_compat";
  }
  if (explicit === "scripted" || explicit === "mock" || explicit === "local") {
    return "scripted";
  }
  if (env["MEOW_LLM_API_KEY"] || env["OPENAI_API_KEY"]) {
    return "openai_compat";
  }
  return "scripted";
}

export interface ChatToolCall {
  readonly call_id: string;
  readonly name: string;
  readonly arguments: Record<string, unknown>;
  readonly raw_arguments: string | null;
  readonly malformed_json: boolean;
  readonly repaired_json: boolean;
  readonly truncated?: boolean;
}

export interface ChatCompletionResult {
  readonly content: string;
  readonly candidate_texts?: readonly string[];
  readonly tool_calls: ChatToolCall[];
  readonly reasoning_blocks: ReasoningBlock[];
  readonly refusal: string | null;
  readonly finish_reason: string;
  readonly stop_reason: NormalizedStopReason;
  readonly model: string;
  readonly provider?: string;
  readonly prompt_tokens: number;
  readonly completion_tokens: number;
  readonly cached_tokens: number;
  readonly reasoning_tokens: number;
  readonly iterations?: number;
  readonly raw_assistant_blocks?: Array<Record<string, unknown>>;
  readonly parameter_warnings?: readonly string[];
  readonly raw_response: Record<string, unknown>;
}

export function formatAssistantMessageWithReasoning(
  result: ChatCompletionResult,
  options: { targetProvider?: string } = {},
): Record<string, unknown> {
  const targetProvider = (options.targetProvider ?? "openai_compat").trim().toLowerCase();
  const msg: Record<string, unknown> = { role: "assistant", content: result.content };
  const sameProviderBlocks = result.reasoning_blocks.filter(
    (b) => b.provider.trim().toLowerCase() === targetProvider,
  );
  if (sameProviderBlocks.length > 0) {
    msg["reasoning_blocks"] = sameProviderBlocks.map((b) => ({ ...b }));
  }
  const reasoningTexts = sameProviderBlocks
    .filter((b) => (b.kind === "reasoning_content" || b.kind === "thinking") && b.text && !b.redacted)
    .map((b) => b.text);
  if (reasoningTexts.length > 0) {
    msg["reasoning_content"] = reasoningTexts.join("\n");
  }
  const sig = sameProviderBlocks.find((b) => b.signature)?.signature ?? null;
  if (sig) {
    msg["thought_signature"] = sig;
  }
  const enc = sameProviderBlocks.find((b) => b.encrypted_content)?.encrypted_content ?? null;
  if (enc) {
    msg["encrypted_content"] = enc;
  }
  if (
    result.raw_assistant_blocks &&
    result.raw_assistant_blocks.length > 0 &&
    (result.provider ?? "openai_compat").trim().toLowerCase() === targetProvider
  ) {
    msg["raw_assistant_blocks"] = result.raw_assistant_blocks.map((blk) => ({ ...blk }));
  }
  if (result.stop_reason === "pause_turn") {
    msg["pause_turn_continuation"] = true;
  }
  if (result.tool_calls.length > 0) {
    msg["tool_calls"] = result.tool_calls.map((tc) => ({
      id: tc.call_id,
      type: "function",
      function: {
        name: tc.name,
        arguments: JSON.stringify(tc.arguments),
      },
    }));
  }
  return msg;
}

// ---------------------------------------------------------------------------
// Streaming Safe Frame Assembler (Display Partial vs Execution Complete Frame)
// ---------------------------------------------------------------------------

export interface StreamFrameEvent {
  readonly kind:
    | "text_delta"
    | "reasoning_delta"
    | "tool_calls_ready"
    | "tool_calls_truncated"
    | "refusal"
    | "done";
  readonly text?: string;
  readonly tool_calls?: readonly ChatToolCall[];
  readonly stop_reason?: NormalizedStopReason;
  readonly refusal?: string | null;
  readonly usage?: Record<string, number>;
}

export class StreamingToolCallAssembler {
  private readonly allowLiteral: boolean;
  private readonly textParts: string[] = [];
  private readonly reasoningParts: string[] = [];
  private readonly refusalParts: string[] = [];
  private readonly toolBuffers = new Map<number, { id: string; name: string; arguments: string }>();
  private rawFinish = "";
  private usage: Record<string, number> = {};

  public constructor(options: { allowSingleQuotedLiteralFallback?: boolean } = {}) {
    this.allowLiteral = options.allowSingleQuotedLiteralFallback ?? false;
  }

  public feedChunk(chunk: Record<string, unknown>): StreamFrameEvent[] {
    const events: StreamFrameEvent[] = [];
    const usage = chunk["usage"];
    if (usage && typeof usage === "object" && !Array.isArray(usage)) {
      const u = usage as Record<string, unknown>;
      const pd = (u["prompt_tokens_details"] as Record<string, unknown> | undefined) ?? {};
      const cd = (u["completion_tokens_details"] as Record<string, unknown> | undefined) ?? {};
      this.usage = {
        prompt_tokens: Number(u["prompt_tokens"] ?? u["input_tokens"] ?? 0),
        completion_tokens: Number(u["completion_tokens"] ?? u["output_tokens"] ?? 0),
        cached_tokens: Number(pd["cached_tokens"] ?? u["cache_read_input_tokens"] ?? 0),
        reasoning_tokens: Number(cd["reasoning_tokens"] ?? 0),
      };
    }

    const choices = chunk["choices"];
    if (!Array.isArray(choices) || choices.length === 0) return events;
    const choice0 = choices[0] as Record<string, unknown> | undefined;
    if (!choice0 || typeof choice0 !== "object") return events;
    if (choice0["finish_reason"]) {
      this.rawFinish = String(choice0["finish_reason"]);
    }
    const delta = choice0["delta"] as Record<string, unknown> | undefined;
    if (!delta || typeof delta !== "object") return events;

    const refusalDelta = delta["refusal"];
    if (typeof refusalDelta === "string" && refusalDelta) {
      this.refusalParts.push(refusalDelta);
      events.push({ kind: "refusal", refusal: refusalDelta });
    }

    const rcDelta = delta["reasoning_content"] ?? delta["reasoning"];
    if (typeof rcDelta === "string" && rcDelta) {
      this.reasoningParts.push(rcDelta);
      events.push({ kind: "reasoning_delta", text: rcDelta });
    }

    const contentDelta = delta["content"];
    if (typeof contentDelta === "string" && contentDelta) {
      this.textParts.push(contentDelta);
      events.push({ kind: "text_delta", text: contentDelta });
    }

    const rawTcs = delta["tool_calls"];
    if (Array.isArray(rawTcs)) {
      for (const rawTc of rawTcs) {
        if (!rawTc || typeof rawTc !== "object") continue;
        const rec = rawTc as Record<string, unknown>;
        const idx = typeof rec["index"] === "number" ? rec["index"] : this.toolBuffers.size;
        let buf = this.toolBuffers.get(idx);
        if (!buf) {
          buf = { id: "", name: "", arguments: "" };
          this.toolBuffers.set(idx, buf);
        }
        if (rec["id"]) buf.id = String(rec["id"]);
        const fn = rec["function"] as Record<string, unknown> | undefined;
        if (fn && typeof fn === "object") {
          if (fn["name"]) buf.name += String(fn["name"]);
          if (fn["arguments"]) buf.arguments += String(fn["arguments"]);
        }
      }
    }
    return events;
  }

  public finalize(): StreamFrameEvent[] {
    const events: StreamFrameEvent[] = [];
    const refusal = this.refusalParts.join("").trim() || null;
    const normFinish = this.rawFinish.trim().toLowerCase();
    const isTruncated =
      normFinish === "length" || normFinish === "max_tokens" || normFinish === "incomplete";

    const assembled: ChatToolCall[] = [];
    let anyMalformed = false;
    const sortedIndices = [...this.toolBuffers.keys()].sort((a, b) => a - b);
    for (const idx of sortedIndices) {
      const buf = this.toolBuffers.get(idx)!;
      const callId = buf.id || `call_${idx}`;
      const name = buf.name;
      const rawArgText = buf.arguments;
      if (isTruncated || hasUnterminatedJsonString(rawArgText)) {
        anyMalformed = true;
        assembled.push({
          call_id: callId,
          name,
          arguments: {},
          raw_arguments: rawArgText,
          malformed_json: true,
          repaired_json: false,
          truncated: true,
        });
        continue;
      }
      const [parsed, didRepair] = repairToolJsonBounded(rawArgText, {
        allowBracketClosing: false,
        allowSingleQuotedLiteralFallback: this.allowLiteral,
      });
      if (parsed === null) {
        anyMalformed = true;
        assembled.push({
          call_id: callId,
          name,
          arguments: {},
          raw_arguments: rawArgText,
          malformed_json: true,
          repaired_json: false,
          truncated: false,
        });
      } else {
        assembled.push({
          call_id: callId,
          name,
          arguments: parsed,
          raw_arguments: rawArgText,
          malformed_json: false,
          repaired_json: didRepair,
          truncated: false,
        });
      }
    }

    const normStop = normalizeFinishReason(this.rawFinish, {
      hasToolCalls: assembled.length > 0 && !isTruncated,
      hasRefusal: refusal !== null,
    });
    if (assembled.length > 0) {
      events.push({
        kind: isTruncated || anyMalformed ? "tool_calls_truncated" : "tool_calls_ready",
        tool_calls: Object.freeze(assembled),
        stop_reason: normStop,
      });
    }
    events.push({
      kind: "done",
      text: this.textParts.join(""),
      tool_calls: Object.freeze(assembled),
      stop_reason: normStop,
      refusal,
      usage: { ...this.usage },
    });
    return events;
  }
}

export interface HttpTransportRequest {
  readonly url: string;
  readonly path: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly body: string;
}

export type HttpTransportHandler = (
  req: HttpTransportRequest,
) => Response | Promise<Response>;

export interface PooledHttpClientHandle {
  readonly connectTimeoutSeconds: number;
  readonly readTimeoutSeconds: number;
  readonly maxConnections: number;
  isClosed: boolean;
  readonly dispatcher: Dispatcher | null;
  close(): Promise<void>;
}

export class PooledHttpAdapter {
  public readonly config: OpenAICompatibleConfig;
  private readonly transportHandler: HttpTransportHandler | null;
  protected readonly tokenProvider: AuthTokenProvider | null;
  public _client: PooledHttpClientHandle | null = null;

  public constructor(
    config: OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null; tokenProvider?: AuthTokenProvider | null } = {},
  ) {
    this.config = config;
    this.transportHandler = options.transport ?? null;
    this.tokenProvider = options.tokenProvider ?? null;
  }

  protected baseUrl(): string {
    return this.config.baseUrl.replace(/\/+$/, "");
  }

  protected headers(): Record<string, string> {
    const hdrs: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.config.extraHeaders,
    };
    if (this.tokenProvider === null && this.config.apiKey) {
      hdrs["Authorization"] = `Bearer ${this.config.apiKey}`;
    }
    return hdrs;
  }

  protected async resolveAuthHeaders(): Promise<Record<string, string>> {
    if (this.tokenProvider === null) return {};
    const tok = (await this.tokenProvider.getToken()).trim();
    if (!tok) {
      throw new ModelAdapterError(
        "KEYLESS_TOKEN_EMPTY: AuthTokenProvider returned an empty bearer token",
        { statusCode: 401, errorCategory: "auth_401" },
      );
    }
    return { Authorization: `Bearer ${tok}` };
  }

  protected getClient(): PooledHttpClientHandle {
    if (this._client === null || this._client.isClosed) {
      const dispatcher = this.transportHandler
        ? null
        : new Agent({
            connections: this.config.maxConnections,
            connectTimeout: Math.round(this.config.connectTimeoutSeconds * 1000),
            headersTimeout: Math.round(this.config.timeoutSeconds * 1000),
            bodyTimeout: Math.round(this.config.timeoutSeconds * 1000),
            keepAliveTimeout: Math.round(this.config.keepaliveExpirySeconds * 1000),
          });
      const handle: PooledHttpClientHandle = {
        connectTimeoutSeconds: this.config.connectTimeoutSeconds,
        readTimeoutSeconds: this.config.timeoutSeconds,
        maxConnections: this.config.maxConnections,
        isClosed: false,
        dispatcher,
        async close() {
          if (!handle.isClosed) {
            handle.isClosed = true;
            if (dispatcher) {
              await dispatcher.close();
            }
          }
        },
      };
      this._client = handle;
    }
    return this._client;
  }

  protected async postJson(
    routePath: string,
    payload: Record<string, unknown>,
    options: { applyTotalTimeout?: boolean; signal?: AbortSignal | null } = {},
  ): Promise<Response> {
    const client = this.getClient();
    const url = `${this.baseUrl()}${routePath}`;
    const headers = { ...this.headers(), ...(await this.resolveAuthHeaders()) };
    const normalized = JSON.parse(JSON.stringify(payload)) as unknown;
    const body = canonicalizeJcs(normalized);
    if (this.transportHandler) {
      const parsed = new URL(url);
      return await this.transportHandler({
        url,
        path: parsed.pathname,
        method: "POST",
        headers,
        body,
      });
    }
    const fetchInit: Parameters<typeof undiciFetch>[1] = {
      method: "POST",
      headers,
      body,
      dispatcher: client.dispatcher ?? undefined,
    };
    const timeoutSignal =
      options.applyTotalTimeout ?? true
        ? AbortSignal.timeout(Math.max(100, Math.round(this.config.timeoutSeconds * 1000)))
        : null;
    if (options.signal && timeoutSignal) {
      fetchInit.signal = AbortSignal.any([options.signal, timeoutSignal]);
    } else if (options.signal) {
      fetchInit.signal = options.signal;
    } else if (timeoutSignal) {
      fetchInit.signal = timeoutSignal;
    }
    const resp = await undiciFetch(url, fetchInit);
    return resp as unknown as Response;
  }

  public async close(): Promise<void> {
    if (this._client && !this._client.isClosed) {
      await this._client.close();
    }
    this._client = null;
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function isResponseFormatSpec(val: unknown): val is ResponseFormatSpec {
  return (
    val !== null &&
    typeof val === "object" &&
    !Array.isArray(val) &&
    typeof (val as Record<string, unknown>)["mode"] === "string"
  );
}

function applyResponseFormatToChatPayload(
  payload: Record<string, unknown>,
  responseFormat: Record<string, unknown> | ResponseFormatSpec | null | undefined,
): boolean {
  if (!responseFormat) return false;
  if (isResponseFormatSpec(responseFormat)) {
    if (responseFormat.mode === "json_schema" && responseFormat.json_schema) {
      payload["response_format"] = {
        type: "json_schema",
        json_schema: {
          name: responseFormat.name ?? "structured_output",
          strict: responseFormat.strict ?? true,
          schema: responseFormat.json_schema,
        },
      };
      return true;
    }
    if (responseFormat.mode === "json_object") {
      payload["response_format"] = { type: "json_object" };
      return true;
    }
    if (
      (responseFormat.mode === "lark_cfg" || responseFormat.mode === "guided_grammar") &&
      responseFormat.grammar
    ) {
      payload["guided_grammar"] = responseFormat.grammar;
      return true;
    }
    return false;
  }
  payload["response_format"] = responseFormat;
  const rfType = String(responseFormat["type"] ?? "").toLowerCase();
  return rfType === "json_schema" || rfType === "json_object";
}

function parseChatToolCalls(
  rawToolCalls: ReadonlyArray<Record<string, unknown>>,
  isTruncated: boolean,
): ChatToolCall[] {
  const parsedCalls: ChatToolCall[] = [];
  for (const rawTc of rawToolCalls) {
    const fn = (rawTc["function"] as Record<string, unknown> | undefined) ?? {};
    const rawArgs = Object.hasOwn(fn, "arguments") ? fn["arguments"] : "{}";
    let malformed = false;
    let repaired = false;
    let truncated = false;
    let rawArgText: string | null = null;
    let parsedArgs: Record<string, unknown>;

    if (rawArgs === null || rawArgs === undefined) {
      parsedArgs = {};
      if (isTruncated) {
        malformed = true;
        truncated = true;
      } else {
        repaired = true;
      }
    } else if (typeof rawArgs === "string") {
      rawArgText = rawArgs;
      if (isTruncated) {
        // CRITICAL D1 FIX: NEVER auto-close brackets when finish_reason == length!
        parsedArgs = {};
        malformed = true;
        truncated = true;
      } else {
        const [maybeObj, didRepair] = repairToolJsonBounded(rawArgs);
        if (maybeObj === null) {
          parsedArgs = {};
          malformed = true;
          truncated = hasUnterminatedJsonString(rawArgs);
        } else {
          parsedArgs = maybeObj;
          repaired = didRepair;
        }
      }
    } else if (typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
      parsedArgs = { ...(rawArgs as Record<string, unknown>) };
      if (isTruncated) {
        malformed = true;
        truncated = true;
      }
    } else {
      parsedArgs = {};
      malformed = true;
    }

    parsedCalls.push({
      call_id: String(rawTc["id"] || "call_0"),
      name: String(fn["name"] || ""),
      arguments: parsedArgs,
      raw_arguments: rawArgText,
      malformed_json: malformed,
      repaired_json: repaired,
      truncated,
    });
  }
  return parsedCalls;
}

export class OpenAICompatibleChatAdapter extends PooledHttpAdapter {
  public readonly provider_name = "openai_compat";

  private buildChatPayload(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: {
      model?: string | null;
      stream?: boolean;
      tools?: ReadonlyArray<Record<string, unknown>> | null;
      toolChoice?: string | Record<string, unknown> | null;
      responseFormat?: Record<string, unknown> | ResponseFormatSpec | null;
      temperature?: number | null;
      topP?: number | null;
      seed?: number | null;
      maxTokens?: number | null;
      maxCompletionTokens?: number | null;
      n?: number | null;
      repetitionPenalty?: number | null;
      textVerbosity?: "low" | "medium" | "high" | null;
      reasoningEffort?: string | null;
      extraBody?: Record<string, unknown> | null;
    },
  ): [Record<string, unknown>, readonly string[]] {
    const targetModel = options.model ?? this.config.model;
    if (this.config.enforcePinnedModelSnapshot) {
      validatePinnedModelId(targetModel);
    }
    const payload: Record<string, unknown> = {
      model: targetModel,
      messages: [...messages],
      stream: Boolean(options.stream),
    };
    if (options.stream) {
      payload["stream_options"] = { include_usage: true };
    }

    const isStrictStructured = applyResponseFormatToChatPayload(payload, options.responseFormat);
    const extra: Record<string, unknown> = { ...(options.extraBody ?? {}) };
    const topP =
      options.topP !== undefined
        ? options.topP
        : typeof extra["top_p"] === "number"
          ? (extra["top_p"] as number)
          : null;
    delete extra["top_p"];
    const seed =
      options.seed !== undefined
        ? options.seed
        : typeof extra["seed"] === "number"
          ? (extra["seed"] as number)
          : null;
    delete extra["seed"];
    const rawN =
      options.n !== undefined
        ? options.n
        : typeof extra["n"] === "number" && Number.isInteger(extra["n"])
          ? (extra["n"] as number)
          : null;
    delete extra["n"];
    const repPen =
      options.repetitionPenalty !== undefined
        ? options.repetitionPenalty
        : typeof extra["repetition_penalty"] === "number"
          ? (extra["repetition_penalty"] as number)
          : null;
    delete extra["repetition_penalty"];
    const effort =
      options.reasoningEffort !== undefined
        ? options.reasoningEffort
        : typeof extra["reasoning_effort"] === "string"
          ? String(extra["reasoning_effort"])
          : null;
    delete extra["reasoning_effort"];

    // Preserve legacy default temperature=0.0 ONLY for non-reasoning models when caller omitted temperature
    const effectiveTemp =
      options.temperature === null
        ? null
        : options.temperature !== undefined
          ? options.temperature
          : isOpenaiReasoningSeries(targetModel)
            ? null
            : 0.0;

    const effectiveMaxTokens =
      options.maxCompletionTokens != null ? options.maxCompletionTokens : (options.maxTokens ?? null);

    const sanitized = sanitizeModelParameters({
      provider: "openai_compat",
      model: targetModel,
      maxTokens: effectiveMaxTokens,
      temperature: effectiveTemp,
      topP,
      seed,
      repetitionPenalty: repPen,
      textVerbosity: options.textVerbosity ?? null,
      reasoningEffort: effort,
      strictStructuredOrCode: isStrictStructured || Boolean(options.tools && options.tools.length > 0),
    });

    Object.assign(payload, sanitized.wire_params);
    if (rawN !== null) {
      const nVal = Math.max(1, Math.min(16, Math.trunc(rawN)));
      if (nVal > 1 && effectiveTemp !== null && effectiveTemp <= 0.0) {
        throw new Error(
          "MULTI_SAMPLE_ZERO_TEMPERATURE_FORBIDDEN: n > 1 requires temperature > 0.0.",
        );
      }
      payload["n"] = nVal;
    }
    if (options.maxCompletionTokens != null) {
      delete payload["max_tokens"];
      payload["max_completion_tokens"] = Math.max(16, Math.trunc(options.maxCompletionTokens));
    }
    if (options.tools && options.tools.length > 0) payload["tools"] = [...options.tools];
    if (options.toolChoice != null) payload["tool_choice"] = options.toolChoice;

    if (this.config.selfHostedProfile) {
      const prof = this.config.selfHostedProfile;
      if (prof.eos_tokens && prof.eos_tokens.length > 0 && !Object.hasOwn(extra, "stop")) {
        payload["stop"] = [...prof.eos_tokens];
      }
      if (prof.stop_token_ids && prof.stop_token_ids.length > 0 && !Object.hasOwn(extra, "stop_token_ids")) {
        payload["stop_token_ids"] = [...prof.stop_token_ids];
      }
      if (prof.chat_template_id && !Object.hasOwn(extra, "chat_template")) {
        payload["chat_template"] = prof.chat_template_id;
      }
    }

    if (isOpenaiReasoningSeries(targetModel)) {
      delete extra["temperature"];
      delete extra["seed"];
      if (isOSeriesModel(targetModel)) delete extra["top_p"];
    }
    Object.assign(payload, extra);

    const warningsList = [...sanitized.warnings];
    // Local Ollama guard: explicitly ensure `options.num_ctx >= 8192` so tool schemas are never silently truncated.
    if (isOllamaEndpoint(this.config.baseUrl, this.config.selfHostedProfile)) {
      const existingOpts =
        payload["options"] && typeof payload["options"] === "object" && !Array.isArray(payload["options"])
          ? { ...(payload["options"] as Record<string, unknown>) }
          : {};
      let rawCtx: unknown = existingOpts["num_ctx"];
      if (rawCtx === undefined || rawCtx === null) {
        rawCtx = this.config.selfHostedProfile?.num_ctx ?? null;
      }
      if (rawCtx === undefined || rawCtx === null) {
        const envCtx = (process.env["OLLAMA_CONTEXT_LENGTH"] ?? "").trim();
        if (/^\d+$/.test(envCtx)) {
          rawCtx = Number.parseInt(envCtx, 10);
        }
      }
      let effectiveCtx = MIN_OLLAMA_NUM_CTX;
      if (typeof rawCtx === "number" && Number.isFinite(rawCtx)) {
        const parsedCtx = Math.trunc(rawCtx);
        if (parsedCtx < MIN_OLLAMA_NUM_CTX) {
          warningsList.push(`OLLAMA_NUM_CTX_CLAMPED_TO_${MIN_OLLAMA_NUM_CTX}: requested ${parsedCtx}`);
          effectiveCtx = MIN_OLLAMA_NUM_CTX;
        } else {
          effectiveCtx = parsedCtx;
        }
      }
      existingOpts["num_ctx"] = effectiveCtx;
      payload["options"] = existingOpts;
    }

    return [payload, Object.freeze(warningsList)];
  }

  public async complete(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: {
      model?: string | null;
      tools?: ReadonlyArray<Record<string, unknown>> | null;
      toolChoice?: string | Record<string, unknown> | null;
      responseFormat?: Record<string, unknown> | ResponseFormatSpec | null;
      temperature?: number | null;
      topP?: number | null;
      seed?: number | null;
      maxTokens?: number | null;
      maxCompletionTokens?: number | null;
      n?: number | null;
      repetitionPenalty?: number | null;
      textVerbosity?: "low" | "medium" | "high" | null;
      reasoningEffort?: string | null;
      extraBody?: Record<string, unknown> | null;
      signal?: AbortSignal | null;
    } = {},
  ): Promise<ChatCompletionResult> {
    const [payload, paramWarnings] = this.buildChatPayload(messages, { ...options, stream: false });

    const resp = await this.postJson("/chat/completions", payload, {
      applyTotalTimeout: true,
      signal: options.signal ?? null,
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Chat completion HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const choices = (data["choices"] as Array<Record<string, unknown>> | undefined) ?? [];
    if (choices.length === 0) {
      throw new ModelAdapterError("Chat completion returned empty choices list");
    }
    const choice0 = choices[0]!;
    const msg = (choice0["message"] as Record<string, unknown> | undefined) ?? {};

    // Check finish_reason FIRST so length-truncated tool calls NEVER auto-close brackets!
    const rawFinish = String(choice0["finish_reason"] || "stop");
    const normFin = rawFinish.trim().toLowerCase();
    const isTruncated = normFin === "length" || normFin === "max_tokens" || normFin === "incomplete";
    const rawToolCalls = (msg["tool_calls"] as Array<Record<string, unknown>> | undefined) ?? [];
    const parsedCalls = parseChatToolCalls(rawToolCalls, isTruncated);

    const reasoningBlocks: ReasoningBlock[] = [];
    const rawRc = msg["reasoning_content"] || msg["reasoning"];
    if (typeof rawRc === "string" && rawRc) {
      reasoningBlocks.push({
        provider: "openai_compat",
        kind: "reasoning_content",
        text: rawRc,
        signature: msg["thought_signature"] ? String(msg["thought_signature"]) : null,
        encrypted_content: msg["encrypted_content"] ? String(msg["encrypted_content"]) : null,
      });
    } else if (msg["thought_signature"]) {
      reasoningBlocks.push({
        provider: "openai_compat",
        kind: "thought_signature",
        text: "",
        signature: String(msg["thought_signature"]),
      });
    }

    const rawContent = msg["content"];
    let textContent = "";
    if (Array.isArray(rawContent)) {
      const textParts: string[] = [];
      for (const blk of rawContent) {
        if (!blk || typeof blk !== "object") continue;
        const obj = blk as Record<string, unknown>;
        const btype = String(obj["type"] ?? "").toLowerCase();
        if (btype === "thinking" || btype === "reasoning" || btype === "reasoning_content") {
          reasoningBlocks.push({
            provider: "openai_compat",
            kind: "thinking",
            text: String(obj["thinking"] || obj["text"] || ""),
            signature: obj["signature"] ? String(obj["signature"]) : null,
            raw_block: { ...obj },
          });
        } else if (btype === "redacted_thinking") {
          reasoningBlocks.push({
            provider: "openai_compat",
            kind: "redacted_thinking",
            text: "",
            signature: null,
            encrypted_content: String(obj["data"] ?? ""),
            redacted: true,
            raw_block: { ...obj },
          });
        } else if (btype === "text") {
          textParts.push(String(obj["text"] ?? ""));
        }
      }
      textContent = textParts.filter(Boolean).join("\n");
    } else {
      textContent = String(rawContent ?? "");
    }

    if (this.config.stripOpenSourceChannels && textContent) {
      const split = stripThinkAndHarmonyChannels(textContent);
      for (const tb of split.thinking_blocks) {
        reasoningBlocks.push({ provider: "openai_compat", kind: "thinking", text: tb, signature: null });
      }
      for (const ab of split.analysis_blocks) {
        reasoningBlocks.push({ provider: "openai_compat", kind: "analysis", text: ab, signature: null });
      }
      textContent = split.visible_text;
    }

    const refusalRaw = msg["refusal"];
    const refusal = typeof refusalRaw === "string" && refusalRaw.trim() ? refusalRaw : null;
    const normStop = normalizeFinishReason(rawFinish, {
      hasToolCalls: parsedCalls.length > 0 && !isTruncated,
      hasRefusal: refusal !== null,
    });

    const usage = (data["usage"] as Record<string, unknown> | undefined) ?? {};
    const promptDetails = (usage["prompt_tokens_details"] as Record<string, unknown> | undefined) ?? {};
    const compDetails = (usage["completion_tokens_details"] as Record<string, unknown> | undefined) ?? {};

    let promptTokens = Number(usage["prompt_tokens"] ?? usage["input_tokens"] ?? 0);
    let completionTokens = Number(usage["completion_tokens"] ?? usage["output_tokens"] ?? 0);
    let cachedTokens = Number(promptDetails["cached_tokens"] ?? usage["cache_read_input_tokens"] ?? 0);
    let reasoningTokens = Number(compDetails["reasoning_tokens"] ?? 0);
    let iterationsCount = 1;
    const rawIterations = usage["iterations"];
    if (Array.isArray(rawIterations) && rawIterations.length > 0) {
      iterationsCount = rawIterations.length;
      if (promptTokens === 0 && completionTokens === 0) {
        for (const it of rawIterations) {
          if (it && typeof it === "object") {
            const obj = it as Record<string, unknown>;
            promptTokens += Number(obj["prompt_tokens"] ?? obj["input_tokens"] ?? 0);
            completionTokens += Number(obj["completion_tokens"] ?? obj["output_tokens"] ?? 0);
            cachedTokens += Number(obj["cached_tokens"] ?? obj["cache_read_input_tokens"] ?? 0);
            reasoningTokens += Number(obj["reasoning_tokens"] ?? 0);
          }
        }
      }
    }

    const candidateTexts: string[] = [];
    for (let idx = 0; idx < choices.length; idx += 1) {
      if (idx === 0) {
        candidateTexts.push(textContent);
        continue;
      }
      const chItem = choices[idx];
      if (!chItem || typeof chItem !== "object") continue;
      const cMsg = (chItem["message"] as Record<string, unknown> | undefined) ?? {};
      const cRaw = cMsg["content"];
      let cTxt = "";
      if (Array.isArray(cRaw)) {
        cTxt = cRaw
          .filter((b) => b && typeof b === "object" && String((b as Record<string, unknown>)["type"] ?? "").toLowerCase() === "text")
          .map((b) => String((b as Record<string, unknown>)["text"] ?? ""))
          .filter(Boolean)
          .join("\n");
      } else {
        cTxt = String(cRaw ?? "");
      }
      if (this.config.stripOpenSourceChannels && cTxt) {
        cTxt = stripThinkAndHarmonyChannels(cTxt).visible_text;
      }
      candidateTexts.push(cTxt);
    }

    return {
      content: textContent,
      candidate_texts: Object.freeze(candidateTexts),
      tool_calls: parsedCalls,
      reasoning_blocks: reasoningBlocks,
      refusal,
      finish_reason: rawFinish,
      stop_reason: normStop,
      model: String(data["model"] || payload["model"]),
      provider: "openai_compat",
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      cached_tokens: cachedTokens,
      reasoning_tokens: reasoningTokens,
      iterations: iterationsCount,
      parameter_warnings: paramWarnings,
      raw_response: data,
    };
  }

  public async *stream(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: {
      model?: string | null;
      tools?: ReadonlyArray<Record<string, unknown>> | null;
      toolChoice?: string | Record<string, unknown> | null;
      responseFormat?: Record<string, unknown> | ResponseFormatSpec | null;
      temperature?: number | null;
      topP?: number | null;
      seed?: number | null;
      maxTokens?: number | null;
      repetitionPenalty?: number | null;
      extraBody?: Record<string, unknown> | null;
      signal?: AbortSignal | null;
    } = {},
  ): AsyncGenerator<Record<string, unknown>, void, void> {
    const [payload] = this.buildChatPayload(messages, { ...options, stream: true });

    const resp = await this.postJson("/chat/completions", payload, {
      applyTotalTimeout: false,
      signal: options.signal ?? null,
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Streaming chat HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }

    if (!resp.body) {
      const fullText = await resp.text();
      for (const line of fullText.split(/\r?\n/)) {
        const stripped = line.trim();
        if (!stripped.startsWith("data:")) continue;
        const rawData = stripped.slice(5).trim();
        if (!rawData) continue;
        if (rawData === "[DONE]") return;
        yield JSON.parse(rawData) as Record<string, unknown>;
      }
      return;
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finishedNaturally = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          finishedNaturally = true;
          break;
        }
        buffer += decoder.decode(value, { stream: true });
        let nlIdx = buffer.indexOf("\n");
        while (nlIdx >= 0) {
          const line = buffer.slice(0, nlIdx).trim();
          buffer = buffer.slice(nlIdx + 1);
          nlIdx = buffer.indexOf("\n");
          if (!line.startsWith("data:")) continue;
          const rawData = line.slice(5).trim();
          if (!rawData) continue;
          if (rawData === "[DONE]") return;
          yield JSON.parse(rawData) as Record<string, unknown>;
        }
      }
      buffer += decoder.decode();
      if (buffer.trim().startsWith("data:")) {
        const rawData = buffer.trim().slice(5).trim();
        if (rawData && rawData !== "[DONE]") {
          yield JSON.parse(rawData) as Record<string, unknown>;
        }
      }
    } finally {
      if (!finishedNaturally) {
        await reader.cancel().catch(() => undefined);
      }
      reader.releaseLock();
    }
  }

  public async *streamFrames(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: Parameters<OpenAICompatibleChatAdapter["stream"]>[1] = {},
  ): AsyncGenerator<StreamFrameEvent, void, void> {
    const assembler = new StreamingToolCallAssembler();
    for await (const chunk of this.stream(messages, options)) {
      for (const ev of assembler.feedChunk(chunk)) {
        yield ev;
      }
    }
    for (const ev of assembler.finalize()) {
      yield ev;
    }
  }
}

export class OpenAICompatibleEmbeddingAdapter extends PooledHttpAdapter {
  public async embed(
    texts: readonly string[],
    options: { model?: string | null } = {},
  ): Promise<number[][]> {
    if (texts.length === 0) return [];
    const resp = await this.postJson("/embeddings", {
      model: options.model ?? this.config.embeddingModel,
      input: [...texts],
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Embedding HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const json = (await resp.json()) as {
      data?: Array<{ index?: number; embedding: number[] }>;
    };
    const items = [...(json.data ?? [])].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
    return items.map((item) => item.embedding.map((v) => Number(v)));
  }
}

export class HttpRerankAdapter extends PooledHttpAdapter {
  protected override baseUrl(): string {
    return (this.config.rerankBaseUrl ?? this.config.baseUrl).replace(/\/+$/, "");
  }

  public async rerank(
    query: string,
    documents: readonly string[],
    options: { topN?: number | null; model?: string | null } = {},
  ): Promise<Array<[number, number]>> {
    if (documents.length === 0) return [];
    const payload: Record<string, unknown> = {
      model: options.model ?? this.config.rerankModel,
      query,
      documents: [...documents],
    };
    if (options.topN != null) payload["top_n"] = options.topN;

    const resp = await this.postJson("/rerank", payload);
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Rerank HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const json = (await resp.json()) as {
      results?: Array<{ index: number; relevance_score: number }>;
    };
    const ranked: Array<[number, number]> = (json.results ?? []).map((item) => [
      Number(item.index),
      Number(item.relevance_score),
    ]);
    ranked.sort((a, b) => b[1] - a[1]);
    return ranked;
  }
}
