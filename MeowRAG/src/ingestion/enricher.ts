/**
 * Stage 2C: Pluggable Ingestion-Time Index Enrichers (Contextual Retrieval, Summary Indexing, Q2P Multi-Vector).
 *
 * Strictly preserves `Chunk.content` verbatim (anti-hallucination citation invariant) and only
 * enriches `Chunk.index_text` or emits linked 1:N Multi-Vector index chunks.
 */

import {
  createChunk,
  createLLMRequest,
  createMessage,
  type Chunk,
  type Document,
} from "../domain/models.js";
import type { ModelProvider } from "../domain/protocols.js";

export type ChunkSummaryFn = (doc: Document, chunk: Chunk) => Promise<string>;
export type ChunkQuestionGenFn = (doc: Document, chunk: Chunk) => Promise<string[]>;

export interface ChunkEnricherProtocol {
  enrich(doc: Document, chunks: readonly Chunk[]): Promise<Chunk[]>;
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array<R>(items.length);
  let cursor = 0;
  const workerCount = Math.min(Math.max(1, limit), Math.max(1, items.length));
  const workers = Array.from({ length: workerCount }, async () => {
    while (cursor < items.length) {
      const idx = cursor;
      cursor += 1;
      results[idx] = await fn(items[idx]!, idx);
    }
  });
  await Promise.all(workers);
  return results;
}

export class CompositeChunkEnricher implements ChunkEnricherProtocol {
  private readonly enrichers: readonly ChunkEnricherProtocol[];

  public constructor(enrichers: readonly ChunkEnricherProtocol[]) {
    this.enrichers = [...enrichers];
  }

  public async enrich(doc: Document, chunks: readonly Chunk[]): Promise<Chunk[]> {
    let current = [...chunks];
    for (const enricher of this.enrichers) {
      current = await enricher.enrich(doc, current);
    }
    return current;
  }
}

export class ContextualRetrievalEnricher implements ChunkEnricherProtocol {
  private readonly model: ModelProvider;
  private readonly maxConcurrency: number;
  private readonly maxDocChars: number;
  private readonly maxContextChars: number;

  public constructor(
    model: ModelProvider,
    options: { maxConcurrency?: number; maxDocChars?: number; maxContextChars?: number } = {},
  ) {
    this.model = model;
    this.maxConcurrency = Math.max(1, Math.trunc(options.maxConcurrency ?? 4));
    this.maxDocChars = Math.max(512, Math.trunc(options.maxDocChars ?? 32_000));
    this.maxContextChars = Math.max(40, Math.trunc(options.maxContextChars ?? 180));
  }

  public async enrich(doc: Document, chunks: readonly Chunk[]): Promise<Chunk[]> {
    if (chunks.length === 0) return [];
    const docPrefix = doc.content.slice(0, this.maxDocChars);
    const cacheKey = `ctx_ret:${doc.doc_id}:${doc.content_hash.slice(0, 16)}`;
    const systemMsg = createMessage({
      role: "system",
      pinned: true,
      content:
        "你是企业知识库索引增强助手。请根据完整文档，用 1-2 句简洁中文（50-100 字）" +
        "说明给定切片所属文档主题、主语对象与业务背景，只输出背景说明本身，不要复述原文。\n\n" +
        `<document title=${JSON.stringify(doc.title)}>\n${docPrefix}\n</document>`,
    });

    return mapWithConcurrency(chunks, this.maxConcurrency, async (ch) => {
      try {
        const req = createLLMRequest({
          model_id: this.model.model_id,
          messages: [
            systemMsg,
            createMessage({
              role: "user",
              content: `<chunk section=${JSON.stringify(ch.section_path)}>\n${ch.content}\n</chunk>`,
            }),
          ],
          tool_choice: "none",
          max_output_tokens: 160,
          temperature: 0.0,
          prompt_cache_key: cacheKey,
        });
        const resp = await this.model.generate(req);
        const ctxNote = resp.content.trim().replace(/\s+/g, " ").slice(0, this.maxContextChars);
        if (!ctxNote) return ch;
        const baseIndex = ch.index_text || `[上下文路径: ${ch.section_path}]\n${ch.content}`;
        return {
          ...ch,
          index_text: `[文档语境: ${ctxNote}]\n${baseIndex}`,
          metadata: { ...ch.metadata, contextual_prefix: ctxNote },
        };
      } catch {
        return ch;
      }
    });
  }
}

export class SummaryIndexingEnricher implements ChunkEnricherProtocol {
  private readonly model: ModelProvider | null;
  private readonly summarizer: ChunkSummaryFn | null;
  private readonly maxConcurrency: number;
  private readonly maxSummaryChars: number;

  public constructor(options: {
    model?: ModelProvider | null;
    summarizer?: ChunkSummaryFn | null;
    maxConcurrency?: number;
    maxSummaryChars?: number;
  }) {
    if (!options.model && !options.summarizer) {
      throw new Error("SummaryIndexingEnricher requires either `model` or `summarizer`.");
    }
    this.model = options.model ?? null;
    this.summarizer = options.summarizer ?? null;
    this.maxConcurrency = Math.max(1, Math.trunc(options.maxConcurrency ?? 4));
    this.maxSummaryChars = Math.max(40, Math.trunc(options.maxSummaryChars ?? 200));
  }

  private async summarize(doc: Document, ch: Chunk): Promise<string> {
    if (this.summarizer) return this.summarizer(doc, ch);
    const req = createLLMRequest({
      model_id: this.model!.model_id,
      messages: [
        createMessage({
          role: "system",
          pinned: true,
          content: "请用 1 句精炼中文总结以下文档切片的核心事实与关键实体（不超过 80 字）。",
        }),
        createMessage({ role: "user", content: `[${ch.section_path}]\n${ch.content}` }),
      ],
      tool_choice: "none",
      max_output_tokens: 140,
      temperature: 0.0,
    });
    const resp = await this.model!.generate(req);
    return resp.content;
  }

  public async enrich(doc: Document, chunks: readonly Chunk[]): Promise<Chunk[]> {
    if (chunks.length === 0) return [];
    return mapWithConcurrency(chunks, this.maxConcurrency, async (ch) => {
      try {
        const raw = await this.summarize(doc, ch);
        const summary = raw.trim().replace(/\s+/g, " ").slice(0, this.maxSummaryChars);
        if (!summary) return ch;
        return {
          ...ch,
          index_text: `[上下文路径: ${ch.section_path}]\n[摘要: ${summary}]\n${ch.content}`,
          metadata: { ...ch.metadata, chunk_summary: summary },
        };
      } catch {
        return ch;
      }
    });
  }
}

function parseQuestionLines(rawText: string, maxQuestions: number): string[] {
  const out: string[] = [];
  for (const line of rawText.split(/\r?\n/)) {
    const cleaned = line.replace(/^\s*(?:[-*•]|\d+[.)、])\s*/, "").trim();
    if (cleaned.length >= 4 && !out.includes(cleaned)) {
      out.push(cleaned);
    }
    if (out.length >= maxQuestions) break;
  }
  return out;
}

export class Q2PMultiVectorEnricher implements ChunkEnricherProtocol {
  private readonly model: ModelProvider | null;
  private readonly questionGenerator: ChunkQuestionGenFn | null;
  private readonly maxQuestions: number;
  private readonly includeParentChunks: boolean;
  private readonly maxConcurrency: number;

  public constructor(options: {
    model?: ModelProvider | null;
    questionGenerator?: ChunkQuestionGenFn | null;
    maxQuestions?: number;
    includeParentChunks?: boolean;
    maxConcurrency?: number;
  }) {
    if (!options.model && !options.questionGenerator) {
      throw new Error("Q2PMultiVectorEnricher requires either `model` or `questionGenerator`.");
    }
    this.model = options.model ?? null;
    this.questionGenerator = options.questionGenerator ?? null;
    this.maxQuestions = Math.max(1, Math.trunc(options.maxQuestions ?? 3));
    this.includeParentChunks = options.includeParentChunks ?? true;
    this.maxConcurrency = Math.max(1, Math.trunc(options.maxConcurrency ?? 4));
  }

  private async generateQuestions(doc: Document, ch: Chunk): Promise<string[]> {
    if (this.questionGenerator) {
      const qs = await this.questionGenerator(doc, ch);
      return qs
        .map((q) => q.trim())
        .filter(Boolean)
        .slice(0, this.maxQuestions);
    }
    const req = createLLMRequest({
      model_id: this.model!.model_id,
      messages: [
        createMessage({
          role: "system",
          pinned: true,
          content:
            `请为以下知识片段生成 ${this.maxQuestions} 个用户最可能提问的短问句，` +
            "每行一个问题，不要输出答案或多余解释。",
        }),
        createMessage({ role: "user", content: `[${ch.section_path}]\n${ch.content}` }),
      ],
      tool_choice: "none",
      max_output_tokens: 200,
      temperature: 0.0,
    });
    const resp = await this.model!.generate(req);
    return parseQuestionLines(resp.content, this.maxQuestions);
  }

  public async enrich(doc: Document, chunks: readonly Chunk[]): Promise<Chunk[]> {
    if (chunks.length === 0) return [];
    const nested = await mapWithConcurrency(chunks, this.maxConcurrency, async (ch) => {
      let questions: string[] = [];
      try {
        questions = await this.generateQuestions(doc, ch);
      } catch {
        questions = [];
      }
      const parentMeta: Record<string, unknown> = { ...ch.metadata };
      if (questions.length > 0) {
        parentMeta["hypothetical_questions"] = questions;
      }
      const updatedParent: Chunk = { ...ch, metadata: parentMeta };
      const emitted: Chunk[] = this.includeParentChunks ? [updatedParent] : [];

      for (let i = 0; i < questions.length; i += 1) {
        const q = questions[i]!;
        emitted.push(
          createChunk({
            chunk_id: `${ch.chunk_id}::q${i + 1}`,
            doc_id: ch.doc_id,
            tenant_id: ch.tenant_id,
            parent_chunk_id: ch.chunk_id,
            title: ch.title,
            section_path: ch.section_path,
            content: ch.content,
            index_text: q,
            start_line: ch.start_line,
            end_line: ch.end_line,
            page_no: ch.page_no,
            acl_roles: ch.acl_roles,
            updated_at: ch.updated_at,
            taint_level: ch.taint_level,
            metadata: {
              ...parentMeta,
              parent_chunk_id: ch.chunk_id,
              parent_content: ch.content,
              parent_start_line: ch.start_line,
              parent_end_line: ch.end_line,
              multi_vector_kind: "q2p",
              hypothetical_question: q,
            },
          }),
        );
      }
      return emitted;
    });
    return nested.flat();
  }
}
