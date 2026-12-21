/**
 * Real OpenAI-Compatible Model, Embedding & Rerank Providers for MeowRAG (backed by `@meowai/core`).
 */

import {
  HttpRerankAdapter,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  OpenAICompatibleEmbeddingAdapter,
  type HttpTransportHandler,
} from "@meowai/core";

import {
  LLMResponse,
  TokenUsage,
  createRetrievedEvidence,
  type LLMRequest,
  type RetrievedEvidence,
  type ToolCall,
} from "../domain/models.js";
import type {
  EmbeddingProvider,
  ModelProvider,
  RerankerProvider,
} from "../domain/protocols.js";

export class OpenAICompatibleRAGModel implements ModelProvider {
  public readonly model_id: string;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleChatAdapter;

  public constructor(
    config?: OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null } = {},
  ) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.model_id = this.cfg.model;
    this.adapter = new OpenAICompatibleChatAdapter(this.cfg, { transport: options.transport });
  }

  public async generate(request: LLMRequest): Promise<LLMResponse> {
    const wireMsgs: Array<Record<string, unknown>> = request.messages.map((msg) => {
      const entry: Record<string, unknown> = { role: msg.role, content: msg.content };
      if (msg.tool_call_id) entry["tool_call_id"] = msg.tool_call_id;
      return entry;
    });

    const allowed = request.allowed_tools ? new Set(request.allowed_tools) : null;
    const wireTools: Array<Record<string, unknown>> = [];
    for (const tool of request.tools) {
      if (allowed !== null && !allowed.has(tool.name)) continue;
      wireTools.push({
        type: "function",
        function: {
          name: tool.name,
          description: tool.description,
          parameters: tool.input_schema,
        },
      });
    }

    const res = await this.adapter.complete(wireMsgs, {
      model: request.model_id || this.model_id,
      tools: wireTools.length > 0 ? wireTools : null,
      toolChoice: wireTools.length > 0 ? request.tool_choice : null,
      temperature: request.temperature,
      maxTokens: request.max_output_tokens,
    });

    const calls: ToolCall[] = res.tool_calls.map((tc) => ({
      call_id: tc.call_id,
      name: tc.name,
      arguments: tc.arguments,
    }));

    return new LLMResponse({
      content: res.content,
      tool_calls: calls,
      stop_reason: calls.length > 0 ? "tool_use" : "end_turn",
      usage: new TokenUsage({
        input_tokens: Math.max(0, res.prompt_tokens - res.cached_tokens),
        cache_read_input_tokens: res.cached_tokens,
        output_tokens: res.completion_tokens,
        reasoning_tokens: res.reasoning_tokens,
      }),
    });
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }
}

export class OpenAICompatibleRAGEmbedding implements EmbeddingProvider {
  public readonly model_id: string;
  public dimension: number;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleEmbeddingAdapter;

  public constructor(
    config?: OpenAICompatibleConfig,
    options: { dimension?: number; transport?: HttpTransportHandler | null } = {},
  ) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.model_id = this.cfg.embeddingModel;
    this.dimension = options.dimension ?? 1536;
    this.adapter = new OpenAICompatibleEmbeddingAdapter(this.cfg, {
      transport: options.transport,
    });
  }

  public async embed(
    texts: readonly string[],
    _options: { role: "document" | "query" },
  ): Promise<number[][]> {
    const vecs = await this.adapter.embed(texts, { model: this.model_id });
    if (vecs.length > 0 && vecs[0]) {
      this.dimension = vecs[0].length;
    }
    return vecs;
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }
}

export class HttpRAGReranker implements RerankerProvider {
  public readonly model_id: string;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: HttpRerankAdapter;

  public constructor(
    config?: OpenAICompatibleConfig,
    options: { transport?: HttpTransportHandler | null } = {},
  ) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.model_id = this.cfg.rerankModel;
    this.adapter = new HttpRerankAdapter(this.cfg, { transport: options.transport });
  }

  public async rerank(
    query: string,
    items: readonly RetrievedEvidence[],
    options: { topK: number },
  ): Promise<RetrievedEvidence[]> {
    if (items.length === 0) return [];
    const docs = items.map((it) => it.chunk.index_text || it.chunk.content);
    const ranked = await this.adapter.rerank(query, docs, {
      topN: options.topK,
      model: this.model_id,
    });
    const out: RetrievedEvidence[] = [];
    for (const [idx, score] of ranked.slice(0, options.topK)) {
      const target = items[idx];
      if (target) {
        out.push(
          createRetrievedEvidence({
            chunk: target.chunk,
            score,
            source_engine: target.source_engine,
            artifact_hash: target.artifact_hash,
          }),
        );
      }
    }
    return out;
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }
}
