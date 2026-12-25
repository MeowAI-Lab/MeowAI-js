/**
 * Unified Real HTTP OpenAI-Compatible Model Adapters (Chat, Embedding, Rerank).
 *
 * Enforces Meow enterprise invariants:
 * - `inner_llm_max_retries === 0`: NO hidden SDK retry loops that multiply bills under outer orchestrators.
 * - Explicit provider switching via `MEOW_LLM_PROVIDER=scripted|openai_compat`.
 * - Pooled `undici` `Agent` reused lazily across calls with layered timeouts and clean `aclose()`.
 * - Verbatim reasoning/thinking passback & canonical finish_reason normalization.
 * - Injectable `HttpTransport` handler for 100% deterministic offline contract tests.
 */

import { Agent, fetch as undiciFetch, type Dispatcher } from "undici";

import { repairToolJsonBounded } from "./tool-validation.js";

export type NormalizedStopReason =
  | "stop"
  | "max_tokens"
  | "tool_calls"
  | "refusal"
  | "content_filter"
  | "pause_turn"
  | "requires_action"
  | "unknown";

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

export interface ReasoningBlock {
  readonly provider: string;
  readonly kind: "reasoning_content" | "thinking" | "thought_signature" | "summary";
  readonly text: string;
  readonly signature: string | null;
}

export function normalizeFinishReason(
  raw: string | null | undefined,
  options: { hasToolCalls?: boolean; hasRefusal?: boolean } = {},
): NormalizedStopReason {
  if (options.hasRefusal) return "refusal";
  const norm = (raw ?? "").trim().toLowerCase();
  if (norm === "length" || norm === "max_tokens") return "max_tokens";
  if (norm === "content_filter" || norm === "safety" || norm === "recitation") {
    return "content_filter";
  }
  if (norm === "refusal") return "refusal";
  if (norm === "pause_turn") return "pause_turn";
  if (norm === "requires_action") return "requires_action";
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

export class ModelAdapterError extends Error {
  public readonly statusCode: number | null;

  public constructor(message: string, options: { statusCode?: number | null } = {}) {
    super(message);
    this.name = "ModelAdapterError";
    this.statusCode = options.statusCode ?? null;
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
}

export interface ChatCompletionResult {
  readonly content: string;
  readonly tool_calls: ChatToolCall[];
  readonly reasoning_blocks: ReasoningBlock[];
  readonly refusal: string | null;
  readonly finish_reason: string;
  readonly stop_reason: NormalizedStopReason;
  readonly model: string;
  readonly prompt_tokens: number;
  readonly completion_tokens: number;
  readonly cached_tokens: number;
  readonly reasoning_tokens: number;
  readonly iterations?: number;
  readonly raw_response: Record<string, unknown>;
}

export function formatAssistantMessageWithReasoning(
  result: ChatCompletionResult,
  options: { targetProvider?: string } = {},
): Record<string, unknown> {
  const targetProvider = options.targetProvider ?? "openai_compat";
  const msg: Record<string, unknown> = { role: "assistant", content: result.content };
  const sameProviderBlocks = result.reasoning_blocks.filter((b) => b.provider === targetProvider);
  const reasoningTexts = sameProviderBlocks
    .filter((b) => (b.kind === "reasoning_content" || b.kind === "thinking") && b.text)
    .map((b) => b.text);
  if (reasoningTexts.length > 0) {
    msg["reasoning_content"] = reasoningTexts.join("\n");
  }
  const sig = sameProviderBlocks.find((b) => b.signature)?.signature ?? null;
  if (sig) {
    msg["thought_signature"] = sig;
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

class PooledHttpAdapter {
  public readonly config: OpenAICompatibleConfig;
  private readonly transportHandler: HttpTransportHandler | null;
  public _client: PooledHttpClientHandle | null = null;

  public constructor(
    config: OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null } = {},
  ) {
    this.config = config;
    this.transportHandler = options.transport ?? null;
  }

  protected baseUrl(): string {
    return this.config.baseUrl.replace(/\/+$/, "");
  }

  protected headers(): Record<string, string> {
    const hdrs: Record<string, string> = {
      "Content-Type": "application/json",
      ...this.config.extraHeaders,
    };
    if (this.config.apiKey) {
      hdrs["Authorization"] = `Bearer ${this.config.apiKey}`;
    }
    return hdrs;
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
    const headers = this.headers();
    const body = JSON.stringify(payload);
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

export class OpenAICompatibleChatAdapter extends PooledHttpAdapter {
  public async complete(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: {
      model?: string | null;
      tools?: ReadonlyArray<Record<string, unknown>> | null;
      toolChoice?: string | Record<string, unknown> | null;
      responseFormat?: Record<string, unknown> | null;
      temperature?: number | null;
      maxTokens?: number | null;
      maxCompletionTokens?: number | null;
      extraBody?: Record<string, unknown> | null;
      signal?: AbortSignal | null;
    } = {},
  ): Promise<ChatCompletionResult> {
    const payload: Record<string, unknown> = {
      model: options.model ?? this.config.model,
      messages: [...messages],
      stream: false,
    };
    if (options.temperature !== null) {
      payload["temperature"] = options.temperature ?? 0.0;
    }
    if (options.tools && options.tools.length > 0) payload["tools"] = [...options.tools];
    if (options.toolChoice != null) payload["tool_choice"] = options.toolChoice;
    if (options.responseFormat != null) payload["response_format"] = options.responseFormat;
    if (options.maxCompletionTokens != null) {
      payload["max_completion_tokens"] = options.maxCompletionTokens;
    } else if (options.maxTokens != null) {
      payload["max_tokens"] = options.maxTokens;
    }
    if (options.extraBody) Object.assign(payload, options.extraBody);

    // Non-streaming completion enforces wall-clock timeout via AbortSignal.timeout (combined with caller signal)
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

    const parsedCalls: ChatToolCall[] = [];
    const rawToolCalls = (msg["tool_calls"] as Array<Record<string, unknown>> | undefined) ?? [];
    for (const rawTc of rawToolCalls) {
      const fn = (rawTc["function"] as Record<string, unknown> | undefined) ?? {};
      const rawArgs = Object.hasOwn(fn, "arguments") ? fn["arguments"] : "{}";
      let malformed = false;
      let repaired = false;
      let rawArgText: string | null = null;
      let parsedArgs: Record<string, unknown>;

      if (rawArgs === null || rawArgs === undefined) {
        parsedArgs = {};
        repaired = true;
      } else if (typeof rawArgs === "string") {
        rawArgText = rawArgs;
        const [maybeObj, didRepair] = repairToolJsonBounded(rawArgs);
        if (maybeObj === null) {
          parsedArgs = {};
          malformed = true;
        } else {
          parsedArgs = maybeObj;
          repaired = didRepair;
        }
      } else if (typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
        parsedArgs = { ...(rawArgs as Record<string, unknown>) };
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
      });
    }

    const reasoningBlocks: ReasoningBlock[] = [];
    const rawRc = msg["reasoning_content"] || msg["reasoning"];
    if (typeof rawRc === "string" && rawRc) {
      reasoningBlocks.push({
        provider: "openai_compat",
        kind: "reasoning_content",
        text: rawRc,
        signature: msg["thought_signature"] ? String(msg["thought_signature"]) : null,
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
          });
        } else if (btype === "text") {
          textParts.push(String(obj["text"] ?? ""));
        }
      }
      textContent = textParts.filter(Boolean).join("\n");
    } else {
      textContent = String(rawContent ?? "");
    }

    const refusalRaw = msg["refusal"];
    const refusal =
      typeof refusalRaw === "string" && refusalRaw.trim() ? refusalRaw : null;
    const rawFinish = String(choice0["finish_reason"] || "stop");
    const normStop = normalizeFinishReason(rawFinish, {
      hasToolCalls: parsedCalls.length > 0,
      hasRefusal: refusal !== null,
    });

    const usage = (data["usage"] as Record<string, unknown> | undefined) ?? {};
    const promptDetails =
      (usage["prompt_tokens_details"] as Record<string, unknown> | undefined) ?? {};
    const compDetails =
      (usage["completion_tokens_details"] as Record<string, unknown> | undefined) ?? {};

    let promptTokens = Number(usage["prompt_tokens"] ?? 0);
    let completionTokens = Number(usage["completion_tokens"] ?? 0);
    let cachedTokens = Number(promptDetails["cached_tokens"] ?? 0);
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

    return {
      content: textContent,
      tool_calls: parsedCalls,
      reasoning_blocks: reasoningBlocks,
      refusal,
      finish_reason: rawFinish,
      stop_reason: normStop,
      model: String(data["model"] || payload["model"]),
      prompt_tokens: promptTokens,
      completion_tokens: completionTokens,
      cached_tokens: cachedTokens,
      reasoning_tokens: reasoningTokens,
      iterations: iterationsCount,
      raw_response: data,
    };
  }

  public async *stream(
    messages: ReadonlyArray<Record<string, unknown>>,
    options: {
      model?: string | null;
      temperature?: number | null;
      maxTokens?: number | null;
      signal?: AbortSignal | null;
    } = {},
  ): AsyncGenerator<Record<string, unknown>, void, void> {
    const payload: Record<string, unknown> = {
      model: options.model ?? this.config.model,
      messages: [...messages],
      stream: true,
      stream_options: { include_usage: true },
    };
    if (options.temperature !== null) {
      payload["temperature"] = options.temperature ?? 0.0;
    }
    if (options.maxTokens != null) payload["max_tokens"] = options.maxTokens;

    // Streaming relies on undici per-chunk headersTimeout/bodyTimeout instead of a hard wall-clock cutoff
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
