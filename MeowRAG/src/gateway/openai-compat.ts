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

import { EmbeddingDimensionMismatchError } from "../domain/errors.js";
import {
  LLMResponse,
  TokenUsage,
  createRetrievedEvidence,
  type Citation,
  type LLMRequest,
  type RetrievedEvidence,
  type ToolCall,
} from "../domain/models.js";
import type {
  EmbeddingProvider,
  ModelProvider,
  RerankerProvider,
} from "../domain/protocols.js";

function normalizeRawCitation(raw: unknown): Citation | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  const docId = typeof obj["doc_id"] === "string" ? obj["doc_id"].trim() : "";
  const chunkId = typeof obj["chunk_id"] === "string" ? obj["chunk_id"].trim() : "";
  const quote =
    typeof obj["verbatim_quote"] === "string"
      ? obj["verbatim_quote"]
      : typeof obj["quote"] === "string"
        ? obj["quote"]
        : "";
  if (!docId || !chunkId || !quote.trim()) {
    return null;
  }
  return {
    doc_id: docId,
    chunk_id: chunkId,
    verbatim_quote: quote,
    page_no: typeof obj["page_no"] === "number" ? obj["page_no"] : null,
    line_range: typeof obj["line_range"] === "string" ? obj["line_range"] : null,
  };
}

function dedupeCitations(items: readonly Citation[]): Citation[] {
  const seen = new Set<string>();
  const out: Citation[] = [];
  for (const c of items) {
    const key = `${c.doc_id}\0${c.chunk_id}\0${c.verbatim_quote}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(c);
    }
  }
  return out;
}

/**
 * Extract structured or inline citations from OpenAI-compatible chat completions:
 * 1. Provider metadata (`choices[0].message.citations` or top-level `citations`)
 * 2. Structured JSON payload (`{"answer": "...", "citations": [...]}` — raw or fenced ```json)
 * 3. Inline bracket citations (`[doc_id#chunk_id: "verbatim quote"]`, `[doc_id#chunk_id "quote"]`, `[[doc_id#chunk_id|quote]]`)
 */
export function extractCitationsFromCompletion(
  rawContent: string,
  rawResponse: Record<string, unknown> = {},
): { answer: string; citations: Citation[] } {
  const found: Citation[] = [];
  let answer = rawContent;

  // 1. Provider-level structured citations metadata
  const choices = Array.isArray(rawResponse["choices"])
    ? (rawResponse["choices"] as Array<Record<string, unknown>>)
    : [];
  const msgMeta =
    choices[0] && typeof choices[0]["message"] === "object" && choices[0]["message"] !== null
      ? (choices[0]["message"] as Record<string, unknown>)
      : {};
  for (const candidateList of [msgMeta["citations"], rawResponse["citations"]]) {
    if (Array.isArray(candidateList)) {
      for (const item of candidateList) {
        const cit = normalizeRawCitation(item);
        if (cit) found.push(cit);
      }
    }
  }

  // 2. Structured JSON answer envelope (raw JSON object or fenced ```json block)
  const trimmed = rawContent.trim();
  const jsonCandidates: string[] = [];
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    jsonCandidates.push(trimmed);
  }
  const fencedMatch = /```(?:json)?\s*\n?(\{[\s\S]*?\})\s*\n?```/i.exec(trimmed);
  if (fencedMatch && fencedMatch[1]) {
    jsonCandidates.push(fencedMatch[1]);
  }
  for (const candidate of jsonCandidates) {
    try {
      const parsed: unknown = JSON.parse(candidate);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (Array.isArray(obj["citations"])) {
          for (const item of obj["citations"]) {
            const cit = normalizeRawCitation(item);
            if (cit) found.push(cit);
          }
          if (typeof obj["answer"] === "string") {
            answer = obj["answer"];
          }
          break;
        }
      }
    } catch {
      // Not valid JSON; fall through to inline parser
    }
  }

  // 3. Inline markers:
  //    a) [[doc_id#chunk_id|verbatim quote]]
  const doubleBracketRe = /\[\[([^#\]]+)#([^|\]]+)\|([^\]]+)\]\]/g;
  for (const m of answer.matchAll(doubleBracketRe)) {
    const docId = (m[1] ?? "").trim();
    const chunkId = (m[2] ?? "").trim();
    const quote = (m[3] ?? "").trim();
    if (docId && chunkId && quote) {
      found.push({ doc_id: docId, chunk_id: chunkId, verbatim_quote: quote });
    }
  }
  //    b) [doc_id#chunk_id: "verbatim quote"] or [doc_id#chunk_id "verbatim quote"]
  const inlineQuotedRe = /\[([^#\s\]]+)#([^:\s\]]+)(?:\s*:\s*|\s+)"([^"]+)"\]/g;
  for (const m of answer.matchAll(inlineQuotedRe)) {
    const docId = (m[1] ?? "").trim();
    const chunkId = (m[2] ?? "").trim();
    const quote = (m[3] ?? "").trim();
    if (docId && chunkId && quote) {
      found.push({ doc_id: docId, chunk_id: chunkId, verbatim_quote: quote });
    }
  }

  return { answer, citations: dedupeCitations(found) };
}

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
      if (msg.role === "assistant") {
        const entry: Record<string, unknown> = {
          role: "assistant",
          content: msg.content || (msg.tool_calls.length > 0 ? null : ""),
        };
        if (msg.tool_calls.length > 0) {
          entry["tool_calls"] = msg.tool_calls.map((tc) => ({
            id: tc.call_id,
            type: "function",
            function: {
              name: tc.name,
              arguments: JSON.stringify(tc.arguments ?? {}),
            },
          }));
        }
        const reasoningTexts = msg.thinking_blocks
          .filter(
            (b) =>
              (b["kind"] === "reasoning_content" || b["kind"] === "thinking") &&
              typeof b["text"] === "string" &&
              b["text"],
          )
          .map((b) => String(b["text"]));
        if (reasoningTexts.length > 0) {
          entry["reasoning_content"] = reasoningTexts.join("\n");
        }
        const sig = msg.thinking_blocks.find((b) => typeof b["signature"] === "string" && b["signature"])?.[
          "signature"
        ];
        if (typeof sig === "string" && sig) {
          entry["thought_signature"] = sig;
        }
        return entry;
      }

      if (msg.role === "tool") {
        const entry: Record<string, unknown> = {
          role: "tool",
          content: msg.content,
        };
        if (msg.tool_call_id) entry["tool_call_id"] = msg.tool_call_id;
        if (msg.tool_name) entry["name"] = msg.tool_name;
        return entry;
      }

      return { role: msg.role, content: msg.content };
    });

    // Prompt Cache / KV-Cache Invariant: keep the wire `tools` array byte-stable across turns!
    // Narrowing to zero allowed tools switches `tool_choice` to "none" without mutating `tools`.
    const wireTools: Array<Record<string, unknown>> = request.tools.map((tool) => ({
      type: "function",
      function: {
        name: tool.name,
        description: tool.description,
        parameters: tool.input_schema,
      },
    }));
    const noAllowedTools =
      request.allowed_tools !== null && request.allowed_tools.length === 0;
    const effectiveToolChoice =
      wireTools.length === 0 ? null : noAllowedTools ? "none" : request.tool_choice;

    const res = await this.adapter.complete(wireMsgs, {
      model: request.model_id || this.model_id,
      tools: wireTools.length > 0 ? wireTools : null,
      toolChoice: effectiveToolChoice,
      temperature: request.temperature,
      maxTokens: request.max_output_tokens,
    });

    const hasMalformedToolCall = res.tool_calls.some((tc) => tc.malformed_json);
    const validCalls: ToolCall[] = res.tool_calls
      .filter((tc) => !tc.malformed_json)
      .map((tc) => ({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.arguments,
      }));

    const rawFinishLower = (res.finish_reason ?? "").trim().toLowerCase();
    const isRefusal = Boolean(res.refusal) || res.stop_reason === "refusal";
    const isIncomplete =
      hasMalformedToolCall ||
      res.stop_reason === "max_tokens" ||
      res.stop_reason === "content_filter" ||
      rawFinishLower === "incomplete" ||
      rawFinishLower === "length" ||
      rawFinishLower === "max_tokens";

    let status: "completed" | "incomplete" | "refusal" | "error" = "completed";
    let stopReason: string;
    if (isRefusal) {
      status = "refusal";
      stopReason = "refusal";
    } else if (isIncomplete) {
      status = "incomplete";
      stopReason = hasMalformedToolCall
        ? "malformed_tool_call"
        : res.stop_reason === "content_filter"
          ? "content_filter"
          : rawFinishLower === "incomplete"
            ? "incomplete"
            : "max_tokens";
    } else if (validCalls.length > 0) {
      status = "completed";
      stopReason = "tool_use";
    } else {
      status = "completed";
      stopReason = res.stop_reason === "stop" ? "end_turn" : res.stop_reason;
    }

    // Never execute partial or malformed tool calls when status is non-completed
    const effectiveCalls = status === "completed" ? validCalls : [];
    const effectiveContent = isRefusal ? (res.refusal ?? res.content) : res.content;

    const parsed =
      effectiveCalls.length > 0 || isRefusal
        ? { answer: effectiveContent, citations: [] }
        : extractCitationsFromCompletion(effectiveContent, res.raw_response);

    return new LLMResponse({
      content: parsed.answer,
      tool_calls: effectiveCalls,
      citations: parsed.citations,
      thinking_blocks: res.reasoning_blocks.map((rb) => ({
        provider: rb.provider,
        kind: rb.kind,
        text: rb.text,
        signature: rb.signature,
      })),
      stop_reason: stopReason,
      status,
      model_id: res.model || request.model_id || this.model_id,
      usage: new TokenUsage({
        input_tokens: Math.max(0, res.prompt_tokens - res.cached_tokens),
        cache_read_input_tokens: res.cached_tokens,
        output_tokens: res.completion_tokens,
        reasoning_tokens: res.reasoning_tokens,
      }),
    });
  }

  public async close(): Promise<void> {
    await this.adapter.close();
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class OpenAICompatibleRAGEmbedding implements EmbeddingProvider {
  public readonly model_id: string;
  public readonly dimension: number;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly queryInstruction: string;
  private readonly documentInstruction: string;
  private readonly taskTypeMode: "prefix" | "gemini_task_type" | "input_type";
  private readonly batchSize: number;
  private readonly maxInputChars: number;
  private readonly transport: HttpTransportHandler | null;
  private readonly adapter: OpenAICompatibleEmbeddingAdapter;

  public constructor(
    config?: OpenAICompatibleConfig,
    options: {
      dimension?: number;
      queryInstruction?: string;
      documentInstruction?: string;
      taskTypeMode?: "prefix" | "gemini_task_type" | "input_type";
      batchSize?: number;
      maxInputChars?: number;
      transport?: HttpTransportHandler | null;
    } = {},
  ) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.model_id = this.cfg.embeddingModel;
    const rawDim =
      options.dimension ??
      Number.parseInt(
        process.env["MEOWRAG_EMBEDDING_DIMENSION"] ??
          process.env["MEOW_LLM_EMBEDDING_DIMENSION"] ??
          "1536",
        10,
      );
    if (!Number.isSafeInteger(rawDim) || rawDim <= 0) {
      throw new EmbeddingDimensionMismatchError(
        `Invalid configured embedding dimension: ${String(rawDim)}`,
      );
    }
    this.dimension = rawDim;
    this.queryInstruction = options.queryInstruction ?? "";
    this.documentInstruction = options.documentInstruction ?? "";
    this.taskTypeMode = options.taskTypeMode ?? "prefix";
    this.batchSize = Math.max(1, Math.trunc(options.batchSize ?? 64));
    this.maxInputChars = Math.max(64, Math.trunc(options.maxInputChars ?? 8192));
    this.transport = options.transport ?? null;
    this.adapter = new OpenAICompatibleEmbeddingAdapter(this.cfg, {
      transport: options.transport,
    });
  }

  private async embedBatchWithExtra(
    batch: readonly string[],
    extraFields: Record<string, unknown>,
  ): Promise<number[][]> {
    if (Object.keys(extraFields).length === 0) {
      return this.adapter.embed(batch, { model: this.model_id });
    }
    const url = `${this.cfg.baseUrl.replace(/\/+$/, "")}/embeddings`;
    const body = JSON.stringify({
      model: this.model_id,
      input: batch,
      ...extraFields,
    });
    const headers: Record<string, string> = {
      ...this.cfg.extraHeaders,
      "content-type": "application/json",
      ...(this.cfg.apiKey ? { authorization: `Bearer ${this.cfg.apiKey}` } : {}),
    };
    const timeoutMs = Math.max(1000, Math.round(this.cfg.timeoutSeconds * 1000));
    const resp = this.transport
      ? await this.transport({ url, path: "/embeddings", method: "POST", headers, body })
      : await fetch(url, {
          method: "POST",
          headers,
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        });
    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`Embedding HTTP redirect blocked (${resp.status})`);
    }
    if (!resp.ok) {
      throw new Error(`Embedding HTTP ${resp.status}`);
    }
    const parsed = (await resp.json()) as {
      data?: Array<{ index?: number; embedding?: number[] }>;
    };
    if (!Array.isArray(parsed.data)) {
      throw new Error("Embedding HTTP response missing 'data' array");
    }
    const sorted = [...parsed.data].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
    return sorted.map((it) => (it.embedding ?? []).map((v) => Number(v)));
  }

  public async embed(
    texts: readonly string[],
    options: { role: "document" | "query" },
  ): Promise<number[][]> {
    if (texts.length === 0) return [];
    const extraFields: Record<string, unknown> = {};
    let prepared: string[];
    if (this.taskTypeMode === "gemini_task_type") {
      extraFields["task_type"] = options.role === "query" ? "RETRIEVAL_QUERY" : "RETRIEVAL_DOCUMENT";
      prepared = texts.map((t) => t.slice(0, this.maxInputChars));
    } else if (this.taskTypeMode === "input_type") {
      extraFields["input_type"] = options.role === "query" ? "search_query" : "search_document";
      prepared = texts.map((t) => t.slice(0, this.maxInputChars));
    } else {
      const prefix = options.role === "query" ? this.queryInstruction : this.documentInstruction;
      prepared = texts.map((t) => (prefix ? `${prefix}${t}` : t).slice(0, this.maxInputChars));
    }
    const allVecs: number[][] = [];
    for (let start = 0; start < prepared.length; start += this.batchSize) {
      const batch = prepared.slice(start, start + this.batchSize);
      const vecs = await this.embedBatchWithExtra(batch, extraFields);
      if (vecs.length !== batch.length) {
        throw new EmbeddingDimensionMismatchError(
          `Embedding provider '${this.model_id}' returned ${vecs.length} vectors for ${batch.length} texts.`,
        );
      }
      for (let i = 0; i < vecs.length; i += 1) {
        const vec = vecs[i];
        if (!vec || vec.length !== this.dimension) {
          throw new EmbeddingDimensionMismatchError(
            `Embedding provider '${this.model_id}' returned dimension ${vec?.length ?? 0} at index ${start + i}, expected immutable dimension ${this.dimension}.`,
          );
        }
        if (!vec.every((v) => Number.isFinite(v))) {
          throw new EmbeddingDimensionMismatchError(
            `Embedding provider '${this.model_id}' returned non-finite vector value at index ${start + i}.`,
          );
        }
      }
      allVecs.push(...vecs);
    }
    return allVecs;
  }

  public async close(): Promise<void> {
    await this.adapter.close();
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export class HttpRAGReranker implements RerankerProvider {
  public readonly model_id: string;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: HttpRerankAdapter;
  private readonly useIndexText: boolean;
  private readonly maxDocChars: number;
  private readonly normalizeLogits: boolean;

  public constructor(
    config?: OpenAICompatibleConfig,
    options: {
      transport?: HttpTransportHandler | null;
      useIndexText?: boolean;
      maxDocChars?: number;
      normalizeLogits?: boolean;
    } = {},
  ) {
    this.cfg = config ?? OpenAICompatibleConfig.fromEnv();
    this.model_id = this.cfg.rerankModel;
    this.adapter = new HttpRerankAdapter(this.cfg, { transport: options.transport });
    this.useIndexText = options.useIndexText ?? false;
    this.maxDocChars = Math.max(128, Math.trunc(options.maxDocChars ?? 2048));
    this.normalizeLogits = options.normalizeLogits ?? true;
  }

  private formatDocForRerank(ev: RetrievedEvidence): string {
    const ch = ev.chunk;
    if (this.useIndexText && ch.index_text) {
      return ch.index_text.slice(0, this.maxDocChars);
    }
    const headerParts = [...new Set([ch.title.trim(), ch.section_path.trim()].filter(Boolean))];
    const header = headerParts.join(" | ");
    const body = header ? `${header}\n${ch.content}` : ch.content;
    return body.slice(0, this.maxDocChars);
  }

  private static sigmoid(x: number): number {
    if (x >= 0) {
      const z = Math.exp(-Math.min(x, 60));
      return 1 / (1 + z);
    }
    const z = Math.exp(Math.max(x, -60));
    return z / (1 + z);
  }

  public async rerank(
    query: string,
    items: readonly RetrievedEvidence[],
    options: { topK: number },
  ): Promise<RetrievedEvidence[]> {
    if (items.length === 0) return [];
    const docs = items.map((it) => this.formatDocForRerank(it));
    const ranked = await this.adapter.rerank(query, docs, {
      topN: options.topK,
      model: this.model_id,
    });
    const finiteScores = ranked.map(([, s]) => Number(s)).filter((s) => Number.isFinite(s));
    const needsSigmoid =
      this.normalizeLogits && finiteScores.some((s) => s < 0.0 || s > 1.0);

    const out: RetrievedEvidence[] = [];
    for (const [idx, rawScore] of ranked.slice(0, options.topK)) {
      const target = items[idx];
      if (target) {
        let val = Number(rawScore);
        if (!Number.isFinite(val)) {
          val = 0.0;
        } else if (needsSigmoid) {
          val = HttpRAGReranker.sigmoid(val);
        }
        val = Number(Math.max(0.0, Math.min(1.0, val)).toFixed(6));
        out.push(
          createRetrievedEvidence({
            chunk: target.chunk,
            score: val,
            source_engine: target.source_engine,
            artifact_hash: target.artifact_hash,
          }),
        );
      }
    }
    return out;
  }

  public async close(): Promise<void> {
    await this.adapter.close();
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
