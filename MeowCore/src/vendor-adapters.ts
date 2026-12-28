/**
 * Stage 1 Native Multi-Vendor Online Model Adapters (OpenAI Chat, OpenAI Responses, Anthropic, Gemini).
 *
 * Unifies cross-vendor protocol dialects behind a zero-retry (`inner_llm_max_retries === 0`)
 * `ModelAdapterProtocol` with injectable `HttpTransportHandler` for offline contract testing.
 */

import {
  type AuthTokenProvider,
  type ChatCompletionResult,
  type ChatToolCall,
  type HttpTransportHandler,
  isOpenaiReasoningSeries,
  ModelAdapterError,
  normalizeFinishReason,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  type OpenAICompatibleConfigInput,
  PooledHttpAdapter,
  type ReasoningBlock,
  sanitizeModelParameters,
  validatePinnedModelId,
} from "./adapters.js";
import {
  type ModelCapabilities,
  resolveModelCapabilities,
} from "./model-capabilities.js";
import {
  hasUnterminatedJsonString,
  JsonSchemaTransformer,
  lintNoAssistantPrefill,
  repairToolJsonBounded,
  type ResponseFormatSpec,
  stripThinkAndHarmonyChannels,
} from "./structured-contract.js";

export type VendorProviderName =
  | "scripted"
  | "openai_compat"
  | "openai_responses"
  | "anthropic"
  | "gemini";

export interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly input_schema: Record<string, unknown>;
  readonly strict?: boolean;
  readonly defer_loading?: boolean;
}

export interface UnifiedMessage {
  readonly role: "system" | "developer" | "user" | "assistant" | "tool";
  readonly content: string;
  readonly tool_calls?: readonly ChatToolCall[];
  readonly tool_call_id?: string | null;
  readonly tool_name?: string | null;
  readonly is_error?: boolean;
  readonly tool_references?: readonly string[];
  readonly reasoning_blocks?: readonly ReasoningBlock[];
  readonly raw_assistant_blocks?: ReadonlyArray<Record<string, unknown>> | null;
  readonly pause_turn_continuation?: boolean;
}

export interface UnifiedModelRequest {
  readonly messages: readonly UnifiedMessage[];
  readonly model?: string | null;
  readonly tools?: readonly ToolDefinition[];
  readonly allowed_tools?: readonly string[] | null;
  readonly preserve_static_tools_prefix?: boolean;
  readonly tool_choice?: string | Record<string, unknown> | null;
  readonly response_format?: ResponseFormatSpec | null;
  readonly temperature?: number | null;
  readonly top_p?: number | null;
  readonly seed?: number | null;
  readonly max_tokens?: number | null;
  readonly n?: number | null;
  readonly repetition_penalty?: number | null;
  readonly text_verbosity?: "low" | "medium" | "high" | null;
  readonly reasoning_effort?: string | null;
  readonly service_tier?: string | null;
  readonly provider_options?: Record<string, unknown>;
  readonly enforce_no_prefill?: boolean;
  readonly enforce_reasoning_min_tokens?: boolean;
  readonly strict_parameter_redlines?: boolean;
  readonly request_logprobs?: boolean;
  readonly top_logprobs?: number | null;
  readonly signal?: AbortSignal | null;
}

export interface VendorAdapterConfigInput extends OpenAICompatibleConfigInput {
  provider?: "openai_compat" | "openai_responses" | "anthropic" | "gemini";
  anthropicVersion?: string;
  storeResponses?: boolean;
}

export class VendorAdapterConfig extends OpenAICompatibleConfig {
  public readonly provider: "openai_compat" | "openai_responses" | "anthropic" | "gemini";
  public readonly anthropicVersion: string;
  public readonly storeResponses: boolean;

  public constructor(input: VendorAdapterConfigInput = {}) {
    super(input);
    this.provider = input.provider ?? "openai_compat";
    this.anthropicVersion = input.anthropicVersion ?? "2023-06-01";
    this.storeResponses = input.storeResponses ?? false;
  }

  public static override fromEnv(options: {
    prefix?: string;
    provider?: string | null;
    env?: NodeJS.ProcessEnv;
  } = {}): VendorAdapterConfig {
    const env = options.env ?? process.env;
    const prefix = options.prefix ?? "MEOW_LLM_";
    let prov = (options.provider ?? resolveVendorAdapterProvider("MEOW_LLM_PROVIDER", env))
      .trim()
      .toLowerCase();
    if (
      prov !== "openai_compat" &&
      prov !== "openai_responses" &&
      prov !== "anthropic" &&
      prov !== "gemini"
    ) {
      prov = "openai_compat";
    }

    let baseUrl: string;
    let apiKey: string;
    let model: string;
    if (prov === "anthropic") {
      baseUrl = env[`${prefix}BASE_URL`] || env["ANTHROPIC_BASE_URL"] || "https://api.anthropic.com/v1";
      apiKey = env[`${prefix}API_KEY`] || env["ANTHROPIC_API_KEY"] || "";
      model = env[`${prefix}MODEL`] || env["ANTHROPIC_MODEL"] || "claude-sonnet-4-20250514";
    } else if (prov === "gemini") {
      baseUrl =
        env[`${prefix}BASE_URL`] ||
        env["GEMINI_BASE_URL"] ||
        "https://generativelanguage.googleapis.com/v1beta";
      apiKey = env[`${prefix}API_KEY`] || env["GEMINI_API_KEY"] || "";
      model = env[`${prefix}MODEL`] || env["GEMINI_MODEL"] || "gemini-2.5-flash";
    } else {
      baseUrl = env[`${prefix}BASE_URL`] || env["OPENAI_BASE_URL"] || "https://api.openai.com/v1";
      apiKey = env[`${prefix}API_KEY`] || env["OPENAI_API_KEY"] || "";
      model = env[`${prefix}MODEL`] || "gpt-4o-mini";
    }
    const rawTimeout = env[`${prefix}TIMEOUT_SECONDS`] || "60";
    return new VendorAdapterConfig({
      provider: prov as "openai_compat" | "openai_responses" | "anthropic" | "gemini",
      baseUrl,
      apiKey,
      model,
      timeoutSeconds: Number.parseFloat(rawTimeout) || 60.0,
    });
  }
}

export function resolveVendorAdapterProvider(
  envVar = "MEOW_LLM_PROVIDER",
  env: NodeJS.ProcessEnv = process.env,
): VendorProviderName {
  const explicit = (env[envVar] ?? "").trim().toLowerCase();
  if (explicit === "scripted" || explicit === "mock" || explicit === "local") return "scripted";
  if (
    explicit === "openai" ||
    explicit === "openai_compat" ||
    explicit === "openai-compatible" ||
    explicit === "openai_chat" ||
    explicit === "http"
  ) {
    return "openai_compat";
  }
  if (explicit === "openai_responses" || explicit === "openai-responses" || explicit === "responses") {
    return "openai_responses";
  }
  if (explicit === "anthropic" || explicit === "claude") return "anthropic";
  if (explicit === "gemini" || explicit === "google") return "gemini";
  if (env["MEOW_LLM_API_KEY"] || env["OPENAI_API_KEY"]) return "openai_compat";
  if (env["ANTHROPIC_API_KEY"]) return "anthropic";
  if (env["GEMINI_API_KEY"]) return "gemini";
  return "scripted";
}

export interface ModelAdapterProtocol {
  readonly provider_name: string;
  completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult>;
  aclose(): Promise<void>;
}

function checkPrefillInvariant(request: UnifiedModelRequest): void {
  if (request.enforce_no_prefill === false) return;
  const rawMsgs = request.messages.map((m) => ({
    role: m.role,
    content: m.content,
    tool_calls: m.tool_calls ? [...m.tool_calls] : [],
    pause_turn_continuation: Boolean(m.pause_turn_continuation),
  }));
  const errs = lintNoAssistantPrefill(rawMsgs);
  if (errs.length > 0) {
    throw new Error(errs.join("; "));
  }
}

function resolveToolsForWire(
  request: UnifiedModelRequest,
): readonly [readonly ToolDefinition[], readonly string[] | null] {
  const tools = request.tools ?? [];
  if (!request.allowed_tools) return [tools, null];
  const allowed = new Set(request.allowed_tools);
  const narrowed = tools.filter((t) => allowed.has(t.name)).map((t) => t.name);
  if (request.preserve_static_tools_prefix !== false) {
    return [tools, narrowed];
  }
  return [tools.filter((t) => allowed.has(t.name)), null];
}

function extractDictToolArgs(
  rawArgs: unknown,
  isTruncated: boolean,
): {
  arguments: Record<string, unknown>;
  raw_arguments: string | null;
  malformed_json: boolean;
  repaired_json: boolean;
  truncated: boolean;
} {
  if (rawArgs !== null && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    if (isTruncated) {
      return {
        arguments: {},
        raw_arguments: JSON.stringify(rawArgs),
        malformed_json: true,
        repaired_json: false,
        truncated: true,
      };
    }
    return {
      arguments: { ...(rawArgs as Record<string, unknown>) },
      raw_arguments: null,
      malformed_json: false,
      repaired_json: false,
      truncated: false,
    };
  }
  if (typeof rawArgs === "string") {
    if (isTruncated) {
      return {
        arguments: {},
        raw_arguments: rawArgs,
        malformed_json: true,
        repaired_json: false,
        truncated: true,
      };
    }
    const [parsed, didRepair] = repairToolJsonBounded(rawArgs);
    if (parsed === null) {
      return {
        arguments: {},
        raw_arguments: rawArgs,
        malformed_json: true,
        repaired_json: false,
        truncated: hasUnterminatedJsonString(rawArgs),
      };
    }
    return {
      arguments: parsed,
      raw_arguments: rawArgs,
      malformed_json: false,
      repaired_json: didRepair,
      truncated: false,
    };
  }
  if (rawArgs === null || rawArgs === undefined) {
    return {
      arguments: {},
      raw_arguments: null,
      malformed_json: isTruncated,
      repaired_json: !isTruncated,
      truncated: isTruncated,
    };
  }
  return {
    arguments: {},
    raw_arguments: String(rawArgs),
    malformed_json: true,
    repaired_json: false,
    truncated: isTruncated,
  };
}

// ---------------------------------------------------------------------------
// 1. OpenAI Chat Completions Adapter (`/chat/completions`)
// ---------------------------------------------------------------------------

export class OpenAIChatAdapter implements ModelAdapterProtocol {
  public readonly provider_name = "openai_compat";
  public readonly config: OpenAICompatibleConfig;
  private readonly inner: OpenAICompatibleChatAdapter;

  public constructor(
    config: OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null; tokenProvider?: AuthTokenProvider | null } = {},
  ) {
    this.config = config;
    this.inner = new OpenAICompatibleChatAdapter(config, options);
  }

  public async aclose(): Promise<void> {
    await this.inner.aclose();
  }

  public capabilitiesFor(model?: string): ModelCapabilities {
    return resolveModelCapabilities(this.provider_name, model ?? this.config.model);
  }

  public async completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult> {
    checkPrefillInvariant(request);
    const targetModel = request.model ?? this.config.model;
    if (this.config.enforcePinnedModelSnapshot) {
      validatePinnedModelId(targetModel);
    }

    const wireMsgs: Array<Record<string, unknown>> = [];
    for (const m of request.messages) {
      const wm: Record<string, unknown> = { role: m.role, content: m.content };
      if (m.role === "assistant") {
        const sameBlocks = (m.reasoning_blocks ?? []).filter((b) => {
          const p = b.provider.toLowerCase();
          return p === "openai" || p === "openai_compat" || p === "generic";
        });
        const texts = sameBlocks
          .filter((b) => (b.kind === "reasoning_content" || b.kind === "thinking") && b.text && !b.redacted)
          .map((b) => b.text);
        if (texts.length > 0) wm["reasoning_content"] = texts.join("\n");
        const sig = sameBlocks.find((b) => b.signature)?.signature;
        if (sig) wm["thought_signature"] = sig;
        if (m.tool_calls && m.tool_calls.length > 0) {
          wm["tool_calls"] = m.tool_calls.map((tc) => ({
            id: tc.call_id,
            type: "function",
            function: {
              name: tc.name,
              arguments: JSON.stringify(tc.arguments),
            },
          }));
        }
      } else if (m.role === "tool") {
        if (m.tool_call_id) wm["tool_call_id"] = m.tool_call_id;
        if (m.tool_name) wm["name"] = m.tool_name;
      }
      wireMsgs.push(wm);
    }

    const [activeTools, narrowedAllowed] = resolveToolsForWire(request);
    const wireTools = activeTools.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters:
          t.strict !== false
            ? JsonSchemaTransformer.transform(t.input_schema, { provider: "openai" })
            : t.input_schema,
        strict: t.strict ?? true,
      },
    }));

    let resolvedToolChoice: string | Record<string, unknown> | null =
      wireTools.length > 0 ? (request.tool_choice ?? "auto") : null;
    if (
      wireTools.length > 0 &&
      narrowedAllowed !== null &&
      (request.tool_choice == null ||
        request.tool_choice === "auto" ||
        request.tool_choice === "required" ||
        request.tool_choice === "any")
    ) {
      if (narrowedAllowed.length === 0) {
        resolvedToolChoice = "none";
      } else {
        const mode = request.tool_choice === "required" || request.tool_choice === "any" ? "required" : "auto";
        resolvedToolChoice = {
          type: "allowed_tools",
          mode,
          tools: narrowedAllowed.map((n) => ({ type: "function", function: { name: n } })),
        };
      }
    }

    const extra: Record<string, unknown> = {};
    const provOpts = request.provider_options ?? {};
    if (provOpts["prompt_cache_key"]) extra["prompt_cache_key"] = provOpts["prompt_cache_key"];
    if (provOpts["prompt_cache_retention"]) {
      extra["prompt_cache_retention"] = provOpts["prompt_cache_retention"];
    }
    const tier = request.service_tier?.toLowerCase();
    if (tier === "flex" || tier === "priority" || tier === "default" || tier === "auto") {
      extra["service_tier"] = tier;
    }
    if (request.request_logprobs) {
      extra["logprobs"] = true;
      const optTop = provOpts["top_logprobs"];
      const rawTop =
        typeof request.top_logprobs === "number" && Number.isInteger(request.top_logprobs)
          ? request.top_logprobs
          : typeof optTop === "number" && Number.isInteger(optTop)
            ? optTop
            : 5;
      extra["top_logprobs"] = Math.max(1, Math.min(20, rawTop));
    }

    let rfSpec: ResponseFormatSpec | null = request.response_format ?? null;
    if (rfSpec && rfSpec.mode === "json_schema" && rfSpec.json_schema) {
      rfSpec = {
        ...rfSpec,
        json_schema: JsonSchemaTransformer.transform(rfSpec.json_schema, { provider: "openai" }),
      };
    }

    const optN = provOpts["n"];
    const resolvedN =
      typeof request.n === "number" && Number.isInteger(request.n)
        ? request.n
        : typeof optN === "number" && Number.isInteger(optN)
          ? optN
          : null;

    return await this.inner.complete(wireMsgs, {
      model: targetModel,
      tools: wireTools.length > 0 ? wireTools : null,
      toolChoice: resolvedToolChoice,
      responseFormat: rfSpec,
      temperature: request.temperature !== undefined ? request.temperature : null,
      topP: request.top_p ?? null,
      seed: request.seed ?? null,
      maxTokens: request.max_tokens ?? null,
      n: resolvedN,
      repetitionPenalty: request.repetition_penalty ?? null,
      textVerbosity: request.text_verbosity ?? null,
      reasoningEffort: request.reasoning_effort ?? null,
      extraBody: Object.keys(extra).length > 0 ? extra : null,
      signal: request.signal ?? null,
    });
  }
}

// ---------------------------------------------------------------------------
// 2. OpenAI Responses API Adapter (`/responses`)
// ---------------------------------------------------------------------------

export class OpenAIResponsesAdapter extends PooledHttpAdapter implements ModelAdapterProtocol {
  public readonly provider_name = "openai_responses";
  private readonly store: boolean;

  public constructor(
    config: VendorAdapterConfig | OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null; tokenProvider?: AuthTokenProvider | null } = {},
  ) {
    super(config, options);
    this.store = config instanceof VendorAdapterConfig ? config.storeResponses : false;
  }

  public capabilitiesFor(model?: string): ModelCapabilities {
    return resolveModelCapabilities(this.provider_name, model ?? this.config.model);
  }

  public async completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult> {
    checkPrefillInvariant(request);
    const targetModel = request.model ?? this.config.model;
    if (this.config.enforcePinnedModelSnapshot) {
      validatePinnedModelId(targetModel);
    }

    const instructionsParts: string[] = [];
    const inputItems: Array<Record<string, unknown>> = [];
    for (const m of request.messages) {
      if (m.role === "system" || m.role === "developer") {
        if (m.content) instructionsParts.push(m.content);
        continue;
      }
      if (m.role === "user") {
        inputItems.push({ role: "user", content: m.content });
        continue;
      }
      if (m.role === "assistant") {
        for (const rb of m.reasoning_blocks ?? []) {
          const p = rb.provider.toLowerCase();
          if (p === "openai" || p === "openai_responses" || p === "openai_compat") {
            if (rb.raw_block) {
              inputItems.push({ ...rb.raw_block });
            } else if (rb.encrypted_content) {
              const item: Record<string, unknown> = {
                type: "reasoning",
                encrypted_content: rb.encrypted_content,
              };
              if (rb.text) item["summary"] = [{ type: "summary_text", text: rb.text }];
              inputItems.push(item);
            }
          }
        }
        if (m.content) {
          inputItems.push({ role: "assistant", content: m.content });
        }
        for (const tc of m.tool_calls ?? []) {
          inputItems.push({
            type: "function_call",
            call_id: tc.call_id,
            name: tc.name,
            arguments: JSON.stringify(tc.arguments),
          });
        }
        continue;
      }
      if (m.role === "tool") {
        inputItems.push({
          type: "function_call_output",
          call_id: m.tool_call_id ?? "call_0",
          output: m.content,
        });
      }
    }

    const caps = resolveModelCapabilities("openai_responses", targetModel);
    const sanitized = sanitizeModelParameters({
      provider: "openai_responses",
      model: targetModel,
      maxTokens: request.max_tokens ?? null,
      temperature: request.temperature ?? null,
      topP: request.top_p ?? null,
      seed: request.seed ?? null,
      repetitionPenalty: request.repetition_penalty ?? null,
      textVerbosity: request.text_verbosity ?? null,
      reasoningEffort: request.reasoning_effort ?? null,
      strictStructuredOrCode: Boolean(request.response_format) || (request.tools?.length ?? 0) > 0,
      enforceReasoningMinTokens: request.enforce_reasoning_min_tokens ?? false,
      strictReject: request.strict_parameter_redlines ?? false,
      capabilities: caps,
    });

    const wireParams = { ...sanitized.wire_params };
    const verbosity = wireParams["text_verbosity"];
    delete wireParams["text_verbosity"];

    const payload: Record<string, unknown> = {
      model: targetModel,
      input: inputItems,
      store: this.store,
      ...wireParams,
    };
    if (instructionsParts.length > 0) {
      payload["instructions"] = instructionsParts.join("\n\n");
    }
    if (
      !this.store &&
      (caps.reasoning_passback_mode === "openai_encrypted_content" ||
        isOpenaiReasoningSeries(targetModel) ||
        request.reasoning_effort)
    ) {
      payload["include"] = ["reasoning.encrypted_content"];
    }

    const textCfg: Record<string, unknown> = {};
    if (verbosity !== undefined) textCfg["verbosity"] = verbosity;
    if (request.response_format) {
      const rf = request.response_format;
      if (rf.mode === "json_schema" && rf.json_schema) {
        textCfg["format"] = {
          type: "json_schema",
          name: rf.name ?? "structured_output",
          strict: rf.strict ?? true,
          schema: JsonSchemaTransformer.transform(rf.json_schema, { provider: "openai_responses" }),
        };
      } else if (rf.mode === "json_object") {
        textCfg["format"] = { type: "json_object" };
      } else if ((rf.mode === "lark_cfg" || rf.mode === "guided_grammar") && rf.grammar) {
        textCfg["format"] = { type: "grammar", syntax: "lark", definition: rf.grammar };
      }
    }
    if (Object.keys(textCfg).length > 0) {
      payload["text"] = textCfg;
    }

    const [activeTools, narrowedAllowed] = resolveToolsForWire(request);
    if (activeTools.length > 0) {
      payload["tools"] = activeTools.map((t) => ({
        type: "function",
        name: t.name,
        description: t.description,
        parameters:
          t.strict !== false
            ? JsonSchemaTransformer.transform(t.input_schema, { provider: "openai_responses" })
            : t.input_schema,
        strict: t.strict ?? true,
      }));
      if (
        narrowedAllowed !== null &&
        (request.tool_choice == null ||
          request.tool_choice === "auto" ||
          request.tool_choice === "required" ||
          request.tool_choice === "any")
      ) {
        if (narrowedAllowed.length === 0) {
          payload["tool_choice"] = "none";
        } else {
          const mode = request.tool_choice === "required" || request.tool_choice === "any" ? "required" : "auto";
          payload["tool_choice"] = {
            type: "allowed_tools",
            mode,
            tools: narrowedAllowed.map((n) => ({ type: "function", name: n })),
          };
        }
      } else if (request.tool_choice != null) {
        payload["tool_choice"] = request.tool_choice;
      }
    }
    if (request.provider_options?.["prompt_cache_key"]) {
      payload["prompt_cache_key"] = request.provider_options["prompt_cache_key"];
    }
    const tier = request.service_tier?.toLowerCase();
    if (tier === "flex" || tier === "priority" || tier === "default" || tier === "auto") {
      payload["service_tier"] = tier;
    }

    const resp = await this.postJson("/responses", payload, {
      applyTotalTimeout: true,
      signal: request.signal ?? null,
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`OpenAI Responses HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const rawStatus = String(data["status"] ?? "completed");
    const incompleteDetails = (data["incomplete_details"] as Record<string, unknown> | undefined) ?? {};
    const incompleteReason = String(incompleteDetails["reason"] ?? "");
    const isTruncated =
      rawStatus === "incomplete" && (incompleteReason === "" || incompleteReason === "max_output_tokens");

    const textParts: string[] = [];
    let refusal: string | null = null;
    const toolCalls: ChatToolCall[] = [];
    const reasoningBlocks: ReasoningBlock[] = [];
    const rawBlocks: Array<Record<string, unknown>> = [];

    for (const rawItem of (data["output"] as Array<Record<string, unknown>> | undefined) ?? []) {
      if (!rawItem || typeof rawItem !== "object") continue;
      rawBlocks.push({ ...rawItem });
      const itype = String(rawItem["type"] ?? "").toLowerCase();
      if (itype === "reasoning") {
        const summaries = ((rawItem["summary"] as Array<Record<string, unknown>> | undefined) ?? [])
          .filter((s) => s && typeof s["text"] === "string")
          .map((s) => String(s["text"]));
        reasoningBlocks.push({
          provider: "openai_responses",
          kind: rawItem["encrypted_content"] ? "encrypted_content" : "summary",
          text: summaries.join("\n"),
          signature: null,
          encrypted_content: rawItem["encrypted_content"] ? String(rawItem["encrypted_content"]) : null,
          raw_block: { ...rawItem },
        });
      } else if (itype === "function_call") {
        const parsed = extractDictToolArgs(rawItem["arguments"] ?? "{}", isTruncated);
        toolCalls.push({
          call_id: String(rawItem["call_id"] ?? rawItem["id"] ?? "call_0"),
          name: String(rawItem["name"] ?? ""),
          ...parsed,
        });
      } else if (itype === "message") {
        for (const part of (rawItem["content"] as Array<Record<string, unknown>> | undefined) ?? []) {
          if (!part || typeof part !== "object") continue;
          const ptype = String(part["type"] ?? "").toLowerCase();
          if (ptype === "output_text" || ptype === "text") {
            textParts.push(String(part["text"] ?? ""));
          } else if (ptype === "refusal") {
            const rv = String(part["refusal"] ?? part["text"] ?? "").trim();
            if (rv) refusal = rv;
          }
        }
      }
    }

    let visibleText = textParts.filter(Boolean).join("\n");
    if (this.config.stripOpenSourceChannels && visibleText) {
      const split = stripThinkAndHarmonyChannels(visibleText);
      for (const tb of split.thinking_blocks) {
        reasoningBlocks.push({ provider: "openai_responses", kind: "thinking", text: tb, signature: null });
      }
      for (const ab of split.analysis_blocks) {
        reasoningBlocks.push({ provider: "openai_responses", kind: "analysis", text: ab, signature: null });
      }
      visibleText = split.visible_text;
    }

    const effectiveFinish =
      rawStatus === "incomplete" && incompleteReason === "content_filter"
        ? "content_filter"
        : isTruncated
          ? "max_tokens"
          : rawStatus;
    const normStop = normalizeFinishReason(effectiveFinish, {
      hasToolCalls: toolCalls.length > 0 && !isTruncated,
      hasRefusal: refusal !== null,
    });

    const usage = (data["usage"] as Record<string, unknown> | undefined) ?? {};
    const inDet = (usage["input_tokens_details"] as Record<string, unknown> | undefined) ?? {};
    const outDet = (usage["output_tokens_details"] as Record<string, unknown> | undefined) ?? {};

    return {
      content: visibleText,
      tool_calls: toolCalls,
      reasoning_blocks: reasoningBlocks,
      refusal,
      finish_reason: effectiveFinish,
      stop_reason: normStop,
      model: String(data["model"] ?? targetModel),
      provider: "openai_responses",
      prompt_tokens: Number(usage["input_tokens"] ?? 0),
      completion_tokens: Number(usage["output_tokens"] ?? 0),
      cached_tokens: Number(inDet["cached_tokens"] ?? 0),
      reasoning_tokens: Number(outDet["reasoning_tokens"] ?? 0),
      raw_assistant_blocks: rawBlocks,
      parameter_warnings: sanitized.warnings,
      raw_response: data,
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Anthropic Messages API Adapter (`/messages`)
// ---------------------------------------------------------------------------

export class AnthropicMessagesAdapter extends PooledHttpAdapter implements ModelAdapterProtocol {
  public readonly provider_name = "anthropic";
  private readonly anthropicVersion: string;

  public constructor(
    config: VendorAdapterConfig | OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null; tokenProvider?: AuthTokenProvider | null } = {},
  ) {
    super(config, options);
    this.anthropicVersion =
      config instanceof VendorAdapterConfig ? config.anthropicVersion : "2023-06-01";
  }

  public capabilitiesFor(model?: string): ModelCapabilities {
    return resolveModelCapabilities(this.provider_name, model ?? this.config.model);
  }

  protected override headers(): Record<string, string> {
    const hdrs: Record<string, string> = {
      "Content-Type": "application/json",
      "anthropic-version": this.anthropicVersion,
      ...this.config.extraHeaders,
    };
    if (this.tokenProvider === null && this.config.apiKey) {
      hdrs["x-api-key"] = this.config.apiKey;
    }
    return hdrs;
  }

  public async completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult> {
    checkPrefillInvariant(request);
    const targetModel = request.model ?? this.config.model;
    if (this.config.enforcePinnedModelSnapshot) {
      validatePinnedModelId(targetModel);
    }

    const systemParts: string[] = [];
    const wireMessages: Array<Record<string, unknown>> = [];
    const pendingToolResults: Array<Record<string, unknown>> = [];

    const flushToolResults = (): void => {
      if (pendingToolResults.length === 0) return;
      wireMessages.push({ role: "user", content: [...pendingToolResults] });
      pendingToolResults.length = 0;
    };

    for (const m of request.messages) {
      if (m.role === "system" || m.role === "developer") {
        if (m.content) systemParts.push(m.content);
        continue;
      }
      if (m.role === "tool") {
        const refs = m.tool_references ?? [];
        const trContent: unknown =
          refs.length > 0
            ? [
                ...(m.content ? [{ type: "text", text: m.content }] : []),
                ...refs.map((refName) => ({ type: "tool_reference", tool_name: refName })),
              ]
            : m.content;
        pendingToolResults.push({
          type: "tool_result",
          tool_use_id: m.tool_call_id ?? "call_0",
          content: trContent,
          is_error: Boolean(m.is_error),
        });
        continue;
      }
      flushToolResults();
      if (m.role === "user") {
        wireMessages.push({ role: "user", content: m.content });
        continue;
      }
      if (m.role === "assistant") {
        if (m.raw_assistant_blocks && m.pause_turn_continuation) {
          wireMessages.push({
            role: "assistant",
            content: m.raw_assistant_blocks.map((b) => ({ ...b })),
          });
          continue;
        }
        const blocks: Array<Record<string, unknown>> = [];
        for (const rb of m.reasoning_blocks ?? []) {
          if (rb.provider.toLowerCase() !== "anthropic") continue;
          if (rb.raw_block) {
            blocks.push({ ...rb.raw_block });
          } else if (rb.redacted || rb.kind === "redacted_thinking") {
            blocks.push({ type: "redacted_thinking", data: rb.encrypted_content ?? "" });
          } else {
            const blk: Record<string, unknown> = { type: "thinking", thinking: rb.text };
            if (rb.signature) blk["signature"] = rb.signature;
            blocks.push(blk);
          }
        }
        if (m.content) blocks.push({ type: "text", text: m.content });
        for (const tc of m.tool_calls ?? []) {
          blocks.push({
            type: "tool_use",
            id: tc.call_id,
            name: tc.name,
            input: { ...tc.arguments },
          });
        }
        wireMessages.push({ role: "assistant", content: blocks.length > 0 ? blocks : m.content });
      }
    }
    flushToolResults();

    const caps = resolveModelCapabilities("anthropic", targetModel);
    const sanitized = sanitizeModelParameters({
      provider: "anthropic",
      model: targetModel,
      maxTokens: request.max_tokens ?? 1024,
      temperature: request.temperature ?? null,
      topP: request.top_p ?? null,
      seed: request.seed ?? null,
      repetitionPenalty: request.repetition_penalty ?? null,
      strictStructuredOrCode: Boolean(request.response_format) || (request.tools?.length ?? 0) > 0,
      strictReject: request.strict_parameter_redlines ?? false,
      capabilities: caps,
    });

    const payload: Record<string, unknown> = {
      model: targetModel,
      messages: wireMessages,
      ...sanitized.wire_params,
    };
    if (systemParts.length > 0) {
      const sysText = systemParts.join("\n\n");
      const cc = request.provider_options?.["cache_control"];
      const breakpointsRaw = request.provider_options?.["cache_breakpoints"];
      const breakpoints = Array.isArray(breakpointsRaw)
        ? breakpointsRaw.map((b) => String(b))
        : [];
      const ttlRaw = request.provider_options?.["ttl_order"];
      const ttlOrder = Array.isArray(ttlRaw) ? ttlRaw.map((t) => String(t).trim()) : [];
      const sharedHandbook = String(request.provider_options?.["shared_handbook"] ?? "").trim();

      const mkCc = (slotIdx: number): Record<string, unknown> => {
        if (cc && typeof cc === "object" && !Array.isArray(cc)) {
          return { ...(cc as Record<string, unknown>) };
        }
        const out: Record<string, unknown> = { type: "ephemeral" };
        if (slotIdx < ttlOrder.length && ttlOrder[slotIdx]) {
          out["ttl"] = ttlOrder[slotIdx];
        }
        return out;
      };

      if ((cc && typeof cc === "object" && !Array.isArray(cc)) || breakpoints.includes("system")) {
        const sysBlocks: Array<Record<string, unknown>> = [
          { type: "text", text: sysText, cache_control: mkCc(0) },
        ];
        if (sharedHandbook) {
          sysBlocks.push({
            type: "text",
            text: sharedHandbook,
            cache_control: mkCc(ttlOrder.length > 1 ? 1 : 0),
          });
        }
        payload["system"] = sysBlocks;
      } else if (sharedHandbook) {
        payload["system"] = `${sysText}\n\n${sharedHandbook}`;
      } else {
        payload["system"] = sysText;
      }
    }

    const [activeTools, narrowedAllowed] = resolveToolsForWire(request);
    if (activeTools.length > 0) {
      const cc = request.provider_options?.["cache_control"];
      const breakpointsRaw = request.provider_options?.["cache_breakpoints"];
      const breakpoints = Array.isArray(breakpointsRaw)
        ? breakpointsRaw.map((b) => String(b))
        : [];
      const ttlRaw = request.provider_options?.["ttl_order"];
      const ttlOrder = Array.isArray(ttlRaw) ? ttlRaw.map((t) => String(t).trim()) : [];
      const antTools = activeTools.map((t) => {
        const entry: Record<string, unknown> = {
          name: t.name,
          description: t.description,
          input_schema:
            t.strict !== false
              ? JsonSchemaTransformer.transform(t.input_schema, { provider: "anthropic" })
              : t.input_schema,
        };
        if (t.defer_loading) entry["defer_loading"] = true;
        return entry;
      });
      if (
        antTools.length > 0 &&
        (breakpoints.includes("tools") || (cc && typeof cc === "object" && !Array.isArray(cc)))
      ) {
        const toolCc: Record<string, unknown> =
          cc && typeof cc === "object" && !Array.isArray(cc)
            ? { ...(cc as Record<string, unknown>) }
            : { type: "ephemeral" };
        if (!("ttl" in toolCc) && ttlOrder.length > 0 && ttlOrder[0]) {
          toolCc["ttl"] = ttlOrder[0];
        }
        antTools[antTools.length - 1]!["cache_control"] = toolCc;
      }
      payload["tools"] = antTools;
      if (request.tool_choice != null) {
        if (typeof request.tool_choice === "string") {
          const tcLow = request.tool_choice.toLowerCase();
          if (tcLow === "auto" || tcLow === "any" || tcLow === "none") {
            payload["tool_choice"] = { type: tcLow };
          }
        } else {
          payload["tool_choice"] = request.tool_choice;
        }
      } else if (narrowedAllowed !== null && narrowedAllowed.length === 0) {
        payload["tool_choice"] = { type: "none" };
      }
    }

    if (request.response_format?.mode === "json_schema" && request.response_format.json_schema) {
      payload["output_config"] = {
        format: {
          type: "json_schema",
          schema: JsonSchemaTransformer.transform(request.response_format.json_schema, {
            provider: "anthropic",
          }),
        },
      };
    }

    const resp = await this.postJson("/messages", payload, {
      applyTotalTimeout: true,
      signal: request.signal ?? null,
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Anthropic Messages HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const rawStop = String(data["stop_reason"] ?? "end_turn");
    const normLow = rawStop.trim().toLowerCase();
    const isTruncated = normLow === "max_tokens";
    const isRefusal = normLow === "refusal";

    const textParts: string[] = [];
    const toolCalls: ChatToolCall[] = [];
    const reasoningBlocks: ReasoningBlock[] = [];
    const rawBlocks: Array<Record<string, unknown>> = [];

    for (const blk of (data["content"] as Array<Record<string, unknown>> | undefined) ?? []) {
      if (!blk || typeof blk !== "object") continue;
      rawBlocks.push({ ...blk });
      const btype = String(blk["type"] ?? "").toLowerCase();
      if (btype === "thinking") {
        reasoningBlocks.push({
          provider: "anthropic",
          kind: "thinking",
          text: String(blk["thinking"] ?? ""),
          signature: blk["signature"] ? String(blk["signature"]) : null,
          raw_block: { ...blk },
        });
      } else if (btype === "redacted_thinking") {
        reasoningBlocks.push({
          provider: "anthropic",
          kind: "redacted_thinking",
          text: "",
          signature: null,
          encrypted_content: String(blk["data"] ?? ""),
          redacted: true,
          raw_block: { ...blk },
        });
      } else if (btype === "text") {
        textParts.push(String(blk["text"] ?? ""));
      } else if (btype === "tool_use" && !isRefusal) {
        const parsed = extractDictToolArgs(blk["input"] ?? {}, isTruncated);
        toolCalls.push({
          call_id: String(blk["id"] ?? "toolu_0"),
          name: String(blk["name"] ?? ""),
          ...parsed,
        });
      }
    }

    const visibleText = textParts.filter(Boolean).join("\n");
    const refusalText = isRefusal
      ? visibleText || "Anthropic refusal (HTTP 200 stop_reason=refusal)"
      : null;
    const normStop = normalizeFinishReason(rawStop, {
      hasToolCalls: toolCalls.length > 0 && !isTruncated && !isRefusal,
      hasRefusal: isRefusal,
    });

    const usage = (data["usage"] as Record<string, unknown> | undefined) ?? {};
    return {
      content: isRefusal ? "" : visibleText,
      tool_calls: isRefusal ? [] : toolCalls,
      reasoning_blocks: reasoningBlocks,
      refusal: refusalText,
      finish_reason: rawStop,
      stop_reason: normStop,
      model: String(data["model"] ?? targetModel),
      provider: "anthropic",
      prompt_tokens: Number(usage["input_tokens"] ?? 0),
      completion_tokens: Number(usage["output_tokens"] ?? 0),
      cached_tokens: Number(usage["cache_read_input_tokens"] ?? 0),
      reasoning_tokens: 0,
      raw_assistant_blocks: rawBlocks,
      parameter_warnings: sanitized.warnings,
      raw_response: data,
    };
  }
}

// ---------------------------------------------------------------------------
// 4. Gemini GenerateContent Adapter (`:generateContent`)
// ---------------------------------------------------------------------------

export class GeminiGenerateContentAdapter extends PooledHttpAdapter implements ModelAdapterProtocol {
  public readonly provider_name = "gemini";

  public capabilitiesFor(model?: string): ModelCapabilities {
    return resolveModelCapabilities(this.provider_name, model ?? this.config.model);
  }

  protected override headers(): Record<string, string> {
    const hdrs: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.config.extraHeaders,
    };
    if (this.tokenProvider === null && this.config.apiKey) {
      hdrs["x-goog-api-key"] = this.config.apiKey;
    }
    return hdrs;
  }

  public async completeUnified(request: UnifiedModelRequest): Promise<ChatCompletionResult> {
    checkPrefillInvariant(request);
    const targetModel = request.model ?? this.config.model;
    if (this.config.enforcePinnedModelSnapshot) {
      validatePinnedModelId(targetModel);
    }

    const sysParts: string[] = [];
    const contents: Array<Record<string, unknown>> = [];

    for (const m of request.messages) {
      if (m.role === "system" || m.role === "developer") {
        if (m.content) sysParts.push(m.content);
        continue;
      }
      if (m.role === "user") {
        contents.push({ role: "user", parts: [{ text: m.content }] });
        continue;
      }
      if (m.role === "assistant") {
        const parts: Array<Record<string, unknown>> = [];
        const gemBlocks = (m.reasoning_blocks ?? []).filter((b) => b.provider.toLowerCase() === "gemini");
        const fcSigs: string[] = [];
        for (const rb of gemBlocks) {
          if (rb.kind === "thought_signature" && rb.signature) {
            fcSigs.push(rb.signature);
            continue;
          }
          if (rb.raw_block && !Object.hasOwn(rb.raw_block, "functionCall")) {
            parts.push({ ...rb.raw_block });
          } else {
            const tp: Record<string, unknown> = { thought: true, text: rb.text };
            if (rb.signature) tp["thoughtSignature"] = rb.signature;
            parts.push(tp);
          }
        }
        if (m.content) parts.push({ text: m.content });
        (m.tool_calls ?? []).forEach((tc, idx) => {
          const fcPart: Record<string, unknown> = {
            functionCall: { name: tc.name, args: { ...tc.arguments } },
          };
          const sig = fcSigs[idx] ?? (idx === 0 ? fcSigs[0] : undefined);
          if (sig) fcPart["thoughtSignature"] = sig;
          parts.push(fcPart);
        });
        contents.push({ role: "model", parts: parts.length > 0 ? parts : [{ text: "" }] });
        continue;
      }
      if (m.role === "tool") {
        let parsedResp: Record<string, unknown>;
        try {
          const loaded = m.content.trim().startsWith("{")
            ? (JSON.parse(m.content) as unknown)
            : { result: m.content };
          parsedResp =
            loaded !== null && typeof loaded === "object" && !Array.isArray(loaded)
              ? { ...(loaded as Record<string, unknown>) }
              : { result: loaded };
        } catch {
          parsedResp = { result: m.content };
        }
        if (m.is_error) parsedResp["is_error"] = true;
        contents.push({
          role: "user",
          parts: [{ functionResponse: { name: m.tool_name ?? "tool", response: parsedResp } }],
        });
      }
    }

    const caps = resolveModelCapabilities("gemini", targetModel);
    const sanitized = sanitizeModelParameters({
      provider: "gemini",
      model: targetModel,
      maxTokens: request.max_tokens ?? null,
      temperature: request.temperature ?? null,
      topP: request.top_p ?? null,
      seed: request.seed ?? null,
      repetitionPenalty: request.repetition_penalty ?? null,
      strictStructuredOrCode: Boolean(request.response_format) || (request.tools?.length ?? 0) > 0,
      strictReject: request.strict_parameter_redlines ?? false,
      capabilities: caps,
    });

    const genCfg: Record<string, unknown> = {};
    if (sanitized.wire_params["temperature"] !== undefined) {
      genCfg["temperature"] = sanitized.wire_params["temperature"];
    }
    if (sanitized.wire_params["top_p"] !== undefined) {
      genCfg["topP"] = sanitized.wire_params["top_p"];
    }
    if (sanitized.wire_params["maxOutputTokens"] !== undefined) {
      genCfg["maxOutputTokens"] = sanitized.wire_params["maxOutputTokens"];
    }
    if (request.response_format) {
      if (request.response_format.mode === "json_schema" && request.response_format.json_schema) {
        genCfg["responseMimeType"] = "application/json";
        genCfg["responseSchema"] = JsonSchemaTransformer.transform(
          request.response_format.json_schema,
          { provider: "gemini" },
        );
      } else if (request.response_format.mode === "json_object") {
        genCfg["responseMimeType"] = "application/json";
      }
    }

    const payload: Record<string, unknown> = { contents };
    if (sysParts.length > 0) {
      payload["systemInstruction"] = { parts: [{ text: sysParts.join("\n\n") }] };
    }
    if (Object.keys(genCfg).length > 0) {
      payload["generationConfig"] = genCfg;
    }
    const [activeTools, narrowedAllowed] = resolveToolsForWire(request);
    if (activeTools.length > 0) {
      payload["tools"] = [
        {
          functionDeclarations: activeTools.map((t) => ({
            name: t.name,
            description: t.description,
            parameters: JsonSchemaTransformer.transform(t.input_schema, { provider: "gemini" }),
          })),
        },
      ];
      if (narrowedAllowed !== null) {
        payload["toolConfig"] =
          narrowedAllowed.length === 0
            ? { functionCallingConfig: { mode: "NONE" } }
            : {
                functionCallingConfig: {
                  mode: "VALIDATED",
                  allowedFunctionNames: [...narrowedAllowed],
                },
              };
      }
    }

    const modelPath = targetModel.startsWith("models/") ? targetModel : `models/${targetModel}`;
    const resp = await this.postJson(`/${modelPath}:generateContent`, payload, {
      applyTotalTimeout: true,
      signal: request.signal ?? null,
    });
    if (resp.status >= 400) {
      const txt = await resp.text();
      throw new ModelAdapterError(`Gemini GenerateContent HTTP ${resp.status}: ${txt.slice(0, 300)}`, {
        statusCode: resp.status,
      });
    }
    const data = (await resp.json()) as Record<string, unknown>;
    const candidates = (data["candidates"] as Array<Record<string, unknown>> | undefined) ?? [];
    if (candidates.length === 0) {
      const fb = (data["promptFeedback"] as Record<string, unknown> | undefined) ?? {};
      const blockReason = String(fb["blockReason"] ?? "SAFETY");
      return {
        content: "",
        tool_calls: [],
        reasoning_blocks: [],
        refusal: `Gemini prompt blocked: ${blockReason}`,
        finish_reason: blockReason,
        stop_reason: "content_filter",
        model: targetModel,
        provider: "gemini",
        prompt_tokens: 0,
        completion_tokens: 0,
        cached_tokens: 0,
        reasoning_tokens: 0,
        parameter_warnings: sanitized.warnings,
        raw_response: data,
      };
    }

    const cand0 = candidates[0]!;
    const rawFinish = String(cand0["finishReason"] ?? "STOP");
    const upFinish = rawFinish.trim().toUpperCase();
    const isTruncated = upFinish === "MAX_TOKENS";
    const isSafety =
      upFinish === "SAFETY" ||
      upFinish === "RECITATION" ||
      upFinish === "PROHIBITED_CONTENT" ||
      upFinish === "BLOCKLIST" ||
      upFinish === "SPII";

    const textParts: string[] = [];
    const toolCalls: ChatToolCall[] = [];
    const reasoningBlocks: ReasoningBlock[] = [];
    const rawParts: Array<Record<string, unknown>> = [];

    const candContent = (cand0["content"] as Record<string, unknown> | undefined) ?? {};
    const parts = (candContent["parts"] as Array<Record<string, unknown>> | undefined) ?? [];
    parts.forEach((part, idx) => {
      if (!part || typeof part !== "object") return;
      rawParts.push({ ...part });
      const sig = part["thoughtSignature"] ? String(part["thoughtSignature"]) : null;
      if (part["thought"] === true) {
        reasoningBlocks.push({
          provider: "gemini",
          kind: "thinking",
          text: String(part["text"] ?? ""),
          signature: sig,
          raw_block: { ...part },
        });
        return;
      }
      if (sig && Object.hasOwn(part, "functionCall")) {
        reasoningBlocks.push({
          provider: "gemini",
          kind: "thought_signature",
          text: "",
          signature: sig,
          raw_block: { ...part },
        });
      }
      if (
        !isSafety &&
        part["functionCall"] &&
        typeof part["functionCall"] === "object" &&
        !Array.isArray(part["functionCall"])
      ) {
        const fc = part["functionCall"] as Record<string, unknown>;
        const parsed = extractDictToolArgs(fc["args"] ?? {}, isTruncated);
        toolCalls.push({
          call_id: String(fc["id"] ?? `gem_call_${idx}`),
          name: String(fc["name"] ?? ""),
          ...parsed,
        });
      } else if (Object.hasOwn(part, "text")) {
        textParts.push(String(part["text"] ?? ""));
        if (sig) {
          reasoningBlocks.push({
            provider: "gemini",
            kind: "thought_signature",
            text: "",
            signature: sig,
            raw_block: { ...part },
          });
        }
      }
    });

    const visibleText = textParts.filter(Boolean).join("\n");
    const normStop = normalizeFinishReason(rawFinish, {
      hasToolCalls: toolCalls.length > 0 && !isTruncated && !isSafety,
      hasRefusal: false,
    });
    const usage = (data["usageMetadata"] as Record<string, unknown> | undefined) ?? {};
    const candToks = Number(usage["candidatesTokenCount"] ?? 0);
    const thoughtToks = Number(usage["thoughtsTokenCount"] ?? 0);

    return {
      content: isSafety ? "" : visibleText,
      tool_calls: isSafety ? [] : toolCalls,
      reasoning_blocks: reasoningBlocks,
      refusal: isSafety ? `Gemini finishReason=${rawFinish}` : null,
      finish_reason: rawFinish,
      stop_reason: normStop,
      model: targetModel,
      provider: "gemini",
      prompt_tokens: Number(usage["promptTokenCount"] ?? 0),
      completion_tokens: candToks + thoughtToks,
      cached_tokens: Number(usage["cachedContentTokenCount"] ?? 0),
      reasoning_tokens: thoughtToks,
      raw_assistant_blocks: rawParts,
      parameter_warnings: sanitized.warnings,
      raw_response: data,
    };
  }
}

export function createModelAdapter(
  provider?: string | null,
  config?: VendorAdapterConfig | OpenAICompatibleConfig | null,
  options: {
    transport?: HttpTransportHandler | null;
    tokenProvider?: AuthTokenProvider | null;
    env?: NodeJS.ProcessEnv;
  } = {},
): ModelAdapterProtocol {
  const resolved = (
    provider ??
    (config instanceof VendorAdapterConfig ? config.provider : null) ??
    resolveVendorAdapterProvider("MEOW_LLM_PROVIDER", options.env ?? process.env)
  )
    .trim()
    .toLowerCase();

  if (
    resolved === "openai" ||
    resolved === "openai_compat" ||
    resolved === "openai-compatible" ||
    resolved === "openai_chat"
  ) {
    const cfg =
      config ?? VendorAdapterConfig.fromEnv({ provider: "openai_compat", env: options.env });
    return new OpenAIChatAdapter(cfg, {
      transport: options.transport,
      tokenProvider: options.tokenProvider,
    });
  }
  if (resolved === "openai_responses" || resolved === "openai-responses" || resolved === "responses") {
    const cfg =
      config ?? VendorAdapterConfig.fromEnv({ provider: "openai_responses", env: options.env });
    return new OpenAIResponsesAdapter(cfg, {
      transport: options.transport,
      tokenProvider: options.tokenProvider,
    });
  }
  if (resolved === "anthropic" || resolved === "claude") {
    const cfg = config ?? VendorAdapterConfig.fromEnv({ provider: "anthropic", env: options.env });
    return new AnthropicMessagesAdapter(cfg, {
      transport: options.transport,
      tokenProvider: options.tokenProvider,
    });
  }
  if (resolved === "gemini" || resolved === "google") {
    const cfg = config ?? VendorAdapterConfig.fromEnv({ provider: "gemini", env: options.env });
    return new GeminiGenerateContentAdapter(cfg, {
      transport: options.transport,
      tokenProvider: options.tokenProvider,
    });
  }
  throw new Error(`UNSUPPORTED_MODEL_ADAPTER_PROVIDER:${resolved}`);
}
