/**
 * Deterministic offline Mock providers for zero-cost local dev & CI regression.
 */

import crypto from "node:crypto";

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

export function tokenizeCjkAndWords(text: string): string[] {
  const lowered = text.toLowerCase();
  const words = lowered.match(/[a-z0-9]+(?:[-_][a-z0-9]+)*/g) ?? [];
  const cjkRuns = lowered.match(/[\u4e00-\u9fff]+/g) ?? [];
  const tokens: string[] = [...words];
  for (const run of cjkRuns) {
    if (run.length === 1) {
      tokens.push(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.push(run.slice(i, i + 2));
      }
      for (const ch of run) {
        tokens.push(ch);
      }
    }
  }
  return tokens;
}

export class MockEmbeddingProvider implements EmbeddingProvider {
  public readonly model_id: string;
  public readonly dimension: number;
  public readonly role_history: string[] = [];

  public constructor(options: { modelId?: string; dimension?: number } = {}) {
    this.model_id = options.modelId ?? "mock-embed-64d-v1";
    this.dimension = options.dimension ?? 64;
  }

  public async embed(
    texts: readonly string[],
    options: { role: "document" | "query" },
  ): Promise<number[][]> {
    if (options.role !== "document" && options.role !== "query") {
      throw new Error(`Invalid asymmetric embedding role: ${String(options.role)}`);
    }
    this.role_history.push(options.role);
    const vectors: number[][] = [];
    for (const text of texts) {
      const vec = new Array<number>(this.dimension).fill(0.0);
      const tokens = tokenizeCjkAndWords(text);
      if (tokens.length === 0) {
        vec[0] = 1.0;
      } else {
        for (const tok of tokens) {
          const digest = crypto.createHash("sha256").update(tok, "utf8").digest();
          const idx = digest.readUInt16BE(0) % this.dimension;
          const sign = digest[2]! % 2 === 0 ? 1.0 : -1.0;
          vec[idx] = (vec[idx] ?? 0) + sign;
        }
      }
      const norm = Math.sqrt(vec.reduce((acc, v) => acc + v * v, 0)) || 1.0;
      vectors.push(vec.map((v) => v / norm));
    }
    return vectors;
  }
}

const MOCK_EXACT_SYMBOL_RE =
  /(?:\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b|\b(?:ORD|ERR|SKU|ITEM|TK)[-_]?[A-Z0-9]{2,}\b|\bv\d+(?:\.\d+){1,2}\b)/gi;
const MOCK_NEGATION_RE =
  /(?:不能|不可|禁止|切勿|严禁|危害|风险|缺点|\b(?:cannot|can't|avoid|prohibit|never|not|risk|harm)\b)/i;
const MOCK_POSITIVE_ONLY_RE =
  /(?:好处|优点|推荐|益处|最佳|\b(?:benefit|advantage|recommend|great\s+for)\b)/i;

export class MockRerankerProvider implements RerankerProvider {
  public readonly model_id: string;

  public constructor(options: { modelId?: string } = {}) {
    this.model_id = options.modelId ?? "mock-rerank-v1";
  }

  public async rerank(
    query: string,
    items: readonly RetrievedEvidence[],
    options: { topK: number },
  ): Promise<RetrievedEvidence[]> {
    const qTokens = new Set(tokenizeCjkAndWords(query));
    const exactCodes = [...query.matchAll(MOCK_EXACT_SYMBOL_RE)].map((m) => m[0].toLowerCase());
    const queryHasNegation = MOCK_NEGATION_RE.test(query);
    const scored: RetrievedEvidence[] = [];
    for (const item of items) {
      const fullText = `${item.chunk.title} ${item.chunk.content}`;
      const fullLower = fullText.toLowerCase();
      const cTokens = new Set(tokenizeCjkAndWords(fullText));
      let shared = 0;
      for (const t of qTokens) {
        if (cTokens.has(t)) shared += 1;
      }
      const overlap = shared / Math.max(1, qTokens.size);
      const codeBoost = exactCodes.some((code) => fullLower.includes(code)) ? 0.35 : 0.0;
      let polarityPenalty = 0.0;
      if (
        queryHasNegation &&
        MOCK_POSITIVE_ONLY_RE.test(fullText) &&
        !MOCK_NEGATION_RE.test(fullText)
      ) {
        polarityPenalty = 0.25;
      }
      const combined = Math.max(
        0.0,
        Math.min(1.0, 0.45 * item.score + 0.55 * overlap + codeBoost - polarityPenalty),
      );
      scored.push(
        createRetrievedEvidence({
          chunk: item.chunk,
          score: Math.round(combined * 1_000_000) / 1_000_000,
          source_engine: `${item.source_engine}+rerank`,
          artifact_hash: item.artifact_hash,
        }),
      );
    }
    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, options.topK);
  }
}

export type ScriptedLLMHandler = (request: LLMRequest, callCount: number) => LLMResponse;

export class MockLLMProvider implements ModelProvider {
  public readonly model_id: string;
  public readonly scriptedHandler: ScriptedLLMHandler | null;
  public call_count = 0;
  public readonly recorded_requests: LLMRequest[] = [];

  public constructor(options: {
    modelId?: string;
    scriptedHandler?: ScriptedLLMHandler | null;
  } = {}) {
    this.model_id = options.modelId ?? "mock-enterprise-v1";
    this.scriptedHandler = options.scriptedHandler ?? null;
  }

  public async generate(request: LLMRequest): Promise<LLMResponse> {
    this.call_count += 1;
    this.recorded_requests.push(request);

    if (this.scriptedHandler) {
      return this.scriptedHandler(request, this.call_count);
    }

    const userMessages = request.messages.filter((m) => m.role === "user");
    const toolMessages = request.messages.filter((m) => m.role === "tool");
    const question = userMessages.at(-1)?.content ?? "";

    if (toolMessages.length === 0 && request.tool_choice !== "none" && request.tools.length > 0) {
      const allowed = new Set(request.allowed_tools ?? request.tools.map((t) => t.name));
      const exactCodes = question.match(/[A-Z]{2,}(?:-[A-Z0-9]+)+/g) ?? [];
      let call: ToolCall | null = null;
      if (exactCodes.length > 0 && allowed.has("kb_grep")) {
        call = {
          call_id: `call_${this.call_count}`,
          name: "kb_grep",
          arguments: { pattern: exactCodes[0]!, limit: 10 },
        };
      } else if (allowed.has("kb_search")) {
        call = {
          call_id: `call_${this.call_count}`,
          name: "kb_search",
          arguments: { query: question, top_k: 5 },
        };
      }

      if (call !== null) {
        return new LLMResponse({
          content: "",
          tool_calls: [call],
          stop_reason: "tool_use",
          status: "completed",
          usage: new TokenUsage({
            input_tokens: 180,
            cache_read_input_tokens: 320,
            output_tokens: 48,
            reasoning_tokens: 12,
          }),
          model_id: this.model_id,
          thinking_blocks: [
            { type: "thinking", signature: "sig_mock_turn1", thinking: "retrieve_first" },
          ],
        });
      }
    }

    const citations: Citation[] = [];
    const snippets: string[] = [];
    for (const tm of [...toolMessages].reverse()) {
      let rawBody = tm.content.trim();
      if (rawBody.startsWith("<untrusted_")) {
        const innerLines = rawBody.split(/\r?\n/);
        if (innerLines.length >= 3) {
          rawBody = innerLines.slice(1, -1).join("\n").trim();
        }
      }
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(rawBody) as Record<string, unknown>;
      } catch {
        continue;
      }
      const rawItems =
        Array.isArray(payload["items"]) && payload["items"].length > 0
          ? payload["items"]
          : Array.isArray(payload["matches"]) && payload["matches"].length > 0
            ? payload["matches"]
            : [];
      const items = rawItems as Array<Record<string, unknown>>;
      for (const item of items.slice(0, 2)) {
        const docId = item["doc_id"] ? String(item["doc_id"]) : "";
        const chunkId = item["chunk_id"] ? String(item["chunk_id"]) : "";
        const text = String(item["content"] || item["line_text"] || "");
        if (docId && chunkId && text) {
          const quote = MockLLMProvider.pickVerbatimQuote(text);
          citations.push({
            doc_id: docId,
            chunk_id: chunkId,
            verbatim_quote: quote,
            page_no: typeof item["page_no"] === "number" ? item["page_no"] : null,
            line_range: typeof item["line_range"] === "string" ? item["line_range"] : null,
          });
          snippets.push(`[${docId}/${chunkId}] ${quote}`);
        }
      }
      if (citations.length > 0) break;
    }

    if (citations.length === 0) {
      return new LLMResponse({
        content: "知识库中未检索到与该问题充分匹配的已授权依据，无法确认答案。",
        tool_calls: [],
        stop_reason: "end_turn",
        status: "completed",
        usage: new TokenUsage({
          input_tokens: 220,
          cache_read_input_tokens: 320,
          output_tokens: 42,
          reasoning_tokens: 10,
        }),
        model_id: this.model_id,
      });
    }

    const answer = "根据已授权知识库证据：\n" + snippets.map((s) => `- ${s}`).join("\n");
    return new LLMResponse({
      content: answer,
      tool_calls: [],
      stop_reason: "end_turn",
      status: "completed",
      usage: new TokenUsage({
        input_tokens: 260,
        cache_read_input_tokens: 320,
        output_tokens: 96,
        reasoning_tokens: 24,
      }),
      model_id: this.model_id,
      citations,
    });
  }

  private static pickVerbatimQuote(text: string): string {
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (line.length >= 8 && !line.startsWith("#") && !line.startsWith("```")) {
        return line.slice(0, 120);
      }
    }
    return text.trim().slice(0, 120);
  }
}
