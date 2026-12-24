/**
 * Stage 2D: Semantic Chunker (Adjacent-Sentence Similarity Valley) & Coherence/NSP Segment Merger.
 */

import { estimateCjkAwareTokens } from "@meowai/core";

import { createChunk, type Chunk, type Document } from "../domain/models.js";
import type { EmbeddingProvider } from "../domain/protocols.js";
import { cosineSimilarity } from "../storage/memory-store.js";

const SEMANTIC_SENT_RE = /(?<=[。！？!?；;])|(?<=[.!?])\s+|\r?\n+/;

export interface NextSentenceScorerProtocol {
  scoreCoherence(segA: string, segB: string): Promise<number>;
}

export class EmbeddingCoherenceScorer implements NextSentenceScorerProtocol {
  private readonly embedding: EmbeddingProvider;

  public constructor(embedding: EmbeddingProvider) {
    this.embedding = embedding;
  }

  public async scoreCoherence(segA: string, segB: string): Promise<number> {
    const vecs = await this.embedding.embed([segA, segB], { role: "document" });
    if (vecs.length !== 2 || !vecs[0] || !vecs[1]) return 0.0;
    const sim = cosineSimilarity(vecs[0], vecs[1]);
    return Math.max(0.0, Math.min(1.0, sim < 0 ? (sim + 1.0) / 2.0 : sim));
  }
}

function isProtectedBlock(text: string): boolean {
  const stripped = text.trimStart();
  const lines = stripped.split(/\r?\n/);
  return (
    stripped.startsWith("```") ||
    stripped.startsWith("$$") ||
    stripped.startsWith("\\begin{") ||
    stripped.toLowerCase().includes("<table") ||
    (lines.length >= 2 && lines[0]!.includes("|"))
  );
}

export class CoherenceSegmentMerger {
  private readonly scorer: NextSentenceScorerProtocol;
  private readonly minTokens: number;
  private readonly maxTokens: number;
  private readonly threshold: number;

  public constructor(
    scorer: NextSentenceScorerProtocol,
    options: { minTokens?: number; maxTokens?: number; coherenceThreshold?: number } = {},
  ) {
    this.scorer = scorer;
    this.minTokens = Math.max(16, Math.trunc(options.minTokens ?? 80));
    this.maxTokens = Math.max(this.minTokens * 2, Math.trunc(options.maxTokens ?? 512));
    this.threshold = options.coherenceThreshold ?? 0.65;
  }

  public async mergeChunks(chunks: readonly Chunk[]): Promise<Chunk[]> {
    if (chunks.length <= 1) return [...chunks];
    const merged: Chunk[] = [chunks[0]!];

    for (let i = 1; i < chunks.length; i += 1) {
      const nxt = chunks[i]!;
      const prev = merged[merged.length - 1]!;
      const sameScope =
        prev.doc_id === nxt.doc_id &&
        prev.section_path === nxt.section_path &&
        prev.page_no === nxt.page_no &&
        prev.taint_level === nxt.taint_level;
      if (!sameScope || isProtectedBlock(prev.content) || isProtectedBlock(nxt.content)) {
        merged.push(nxt);
        continue;
      }

      const prevToks = estimateCjkAwareTokens(prev.content);
      const nxtToks = estimateCjkAwareTokens(nxt.content);
      const combined = `${prev.content}\n\n${nxt.content}`;
      const combinedToks = estimateCjkAwareTokens(combined);

      if ((prevToks < this.minTokens || nxtToks < this.minTokens) && combinedToks <= this.maxTokens) {
        const score = await this.scorer.scoreCoherence(prev.content, nxt.content);
        if (score >= this.threshold) {
          merged[merged.length - 1] = {
            ...prev,
            content: combined,
            index_text: `[上下文路径: ${prev.section_path}]\n${combined}`,
            end_line: Math.max(prev.end_line, nxt.end_line),
            metadata: { ...prev.metadata, nsp_merged: true },
          };
          continue;
        }
      }
      merged.push(nxt);
    }
    return merged;
  }
}

export class SemanticChunker {
  private readonly embedding: EmbeddingProvider;
  private readonly minTokens: number;
  private readonly maxTokens: number;
  private readonly percentile: number;
  private readonly minDrop: number;

  public constructor(
    embedding: EmbeddingProvider,
    options: {
      minTokens?: number;
      maxTokens?: number;
      breakpointPercentile?: number;
      minSimilarityDrop?: number;
    } = {},
  ) {
    this.embedding = embedding;
    this.minTokens = Math.max(16, Math.trunc(options.minTokens ?? 64));
    this.maxTokens = Math.max(this.minTokens * 2, Math.trunc(options.maxTokens ?? 512));
    this.percentile = Math.max(1.0, Math.min(90.0, options.breakpointPercentile ?? 20.0));
    this.minDrop = Math.max(0.0, options.minSimilarityDrop ?? 0.08);
  }

  public async chunkDocument(doc: Document): Promise<Chunk[]> {
    const sentences = doc.content
      .split(SEMANTIC_SENT_RE)
      .map((s) => s.trim())
      .filter(Boolean);
    if (sentences.length === 0) return [];
    if (sentences.length === 1) {
      const body = sentences[0]!;
      return [
        createChunk({
          chunk_id: `${doc.doc_id}::sem001`,
          doc_id: doc.doc_id,
          tenant_id: doc.tenant_id,
          title: doc.title,
          section_path: doc.title,
          content: body,
          index_text: `[上下文路径: ${doc.title}]\n${body}`,
          start_line: 1,
          end_line: Math.max(1, doc.content.split(/\r?\n/).length),
          acl_roles: doc.acl_roles,
          updated_at: doc.updated_at,
          taint_level: doc.taint_level,
          metadata: { ...doc.metadata, chunk_strategy: "semantic" },
        }),
      ];
    }

    const vecs = await this.embedding.embed(sentences, { role: "document" });
    const sims: number[] = [];
    for (let i = 0; i < sentences.length - 1; i += 1) {
      sims.push(cosineSimilarity(vecs[i]!, vecs[i + 1]!));
    }

    const sortedSims = [...sims].sort((a, b) => a - b);
    const pIdx = Math.min(
      sortedSims.length - 1,
      Math.max(0, Math.floor(sortedSims.length * (this.percentile / 100.0))),
    );
    const valleyThreshold = sortedSims[pIdx]!;
    const meanSim = sims.reduce((acc, v) => acc + v, 0) / sims.length;

    const groups: string[][] = [[sentences[0]!]];
    for (let i = 0; i < sims.length; i += 1) {
      const sim = sims[i]!;
      const nxtSent = sentences[i + 1]!;
      const curGroup = groups[groups.length - 1]!;
      const curText = curGroup.join(" ");
      const curToks = estimateCjkAwareTokens(curText);
      const candToks = estimateCjkAwareTokens(`${curText} ${nxtSent}`);

      const isValley = sim <= valleyThreshold && meanSim - sim >= this.minDrop;
      const shouldSplit = candToks > this.maxTokens || (isValley && curToks >= this.minTokens);
      if (shouldSplit) {
        groups.push([nxtSent]);
      } else {
        curGroup.push(nxtSent);
      }
    }

    const chunks: Chunk[] = [];
    let searchCursor = 0;
    for (let idx = 0; idx < groups.length; idx += 1) {
      const grp = groups[idx]!;
      const firstPos = doc.content.indexOf(grp[0]!, searchCursor);
      const lastSent = grp[grp.length - 1]!;
      const lastPos = doc.content.indexOf(lastSent, Math.max(searchCursor, firstPos));
      let body: string;
      let startLine: number;
      let endLine: number;
      if (firstPos >= 0 && lastPos >= firstPos) {
        body = doc.content.slice(firstPos, lastPos + lastSent.length);
        startLine = doc.content.slice(0, firstPos).split("\n").length;
        endLine = doc.content.slice(0, lastPos + lastSent.length).split("\n").length;
        searchCursor = lastPos + lastSent.length;
      } else {
        body = grp.join(" ");
        startLine = 1;
        endLine = Math.max(1, doc.content.split(/\r?\n/).length);
      }

      chunks.push(
        createChunk({
          chunk_id: `${doc.doc_id}::sem${String(idx + 1).padStart(3, "0")}`,
          doc_id: doc.doc_id,
          tenant_id: doc.tenant_id,
          title: doc.title,
          section_path: doc.title,
          content: body,
          index_text: `[上下文路径: ${doc.title}]\n${body}`,
          start_line: startLine,
          end_line: endLine,
          acl_roles: doc.acl_roles,
          updated_at: doc.updated_at,
          taint_level: doc.taint_level,
          metadata: { ...doc.metadata, chunk_strategy: "semantic" },
        }),
      );
    }
    return chunks;
  }
}
