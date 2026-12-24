/**
 * Stage 5 (Phase 5B): Post-Retrieval Purification Primitives.
 *
 * 1. `deduplicateCandidates` (Step ① Pre-Rerank Dedup): collapses exact & near-duplicate
 *    chunks before Cross-Encoder while protecting differing numeric facts ("3 年" vs "5 年")
 *    and preferring meaningfully fresher copies (>= 60s newer).
 * 2. `mmrSelectHybrid` (Step ④A): Maximal Marginal Relevance combining embedding cosine
 *    (when available) + lexical Jaccard + optional `maxChunksPerDoc` anti-flooding cap.
 * 3. `extractRelevantSegments` (Step ④B — RSE): dynamically stitches contiguous high-density
 *    chunk clusters from the same document without mutating verbatim source text.
 * 4. `compressEvidenceContext` (Step ⑤ — Citation-Safe Extractive Contextual Compression):
 *    writes selected verbatim sentences to `chunk.metadata["compressed_content"]` while keeping
 *    full `chunk.content` untouched so `VerbatimCitationGate` verifies 100% cleanly.
 */

import crypto from "node:crypto";

import { createRetrievedEvidence, type RetrievedEvidence } from "../domain/models.js";
import { tokenizeCjkAndWords } from "../gateway/mock-provider.js";

export type SentenceScorer = (query: string, sentence: string) => number;

const SENTENCE_SPLIT_RE = /(?<=[。！？!?\n])\s+|(?<=\.)\s+(?=[A-Z0-9\u4e00-\u9fff])/;
const EXACT_SYMBOL_RE =
  /(?:\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b|\b(?:ORD|ERR|SKU|ITEM|TK)[-_]?[A-Z0-9]{2,}\b|\bv\d+(?:\.\d+){1,2}\b)/gi;
const NUMERIC_TOKEN_RE = /\d+(?:\.\d+)?/g;

function cosineSim(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) return 0.0;
  let dot = 0.0;
  let naSq = 0.0;
  let nbSq = 0.0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    naSq += x * x;
    nbSq += y * y;
  }
  const na = Math.sqrt(naSq);
  const nb = Math.sqrt(nbSq);
  if (na === 0.0 || nb === 0.0) return 0.0;
  return Math.max(0.0, Math.min(1.0, dot / (na * nb)));
}

function jaccardSim(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 && b.size === 0) return 0.0;
  let inter = 0;
  for (const t of a) {
    if (b.has(t)) inter += 1;
  }
  const union = a.size + b.size - inter;
  return union > 0 ? inter / union : 0.0;
}

function chunkPairSimilarity(
  evA: RetrievedEvidence,
  tokA: ReadonlySet<string>,
  evB: RetrievedEvidence,
  tokB: ReadonlySet<string>,
): number {
  const lex = jaccardSim(tokA, tokB);
  const embA = evA.chunk.embedding;
  const embB = evB.chunk.embedding;
  if (embA && embB && embA.length === embB.length && embA.length > 0) {
    return 0.7 * cosineSim(embA, embB) + 0.3 * lex;
  }
  return lex;
}

function canonicalContentHash(text: string): string {
  const compact = text.replace(/\s+/g, " ").trim().toLowerCase();
  return crypto.createHash("sha256").update(compact, "utf8").digest("hex");
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function estimateEvidenceTokens(items: readonly RetrievedEvidence[]): number {
  let total = 0;
  for (const ev of items) {
    const text = ev.chunk.content;
    let cjk = 0;
    for (let i = 0; i < text.length; i += 1) {
      const code = text.charCodeAt(i);
      if (code >= 0x4e00 && code <= 0x9fff) cjk += 1;
    }
    const ascii = Math.max(0, text.length - cjk);
    total += Math.max(1, Math.trunc(cjk * 1.3 + ascii / 3.5));
  }
  return total;
}

// ---------------------------------------------------------------------------
// Step ①: Pre-Rerank Content Deduplication / Coarse Pool Compression
// ---------------------------------------------------------------------------

export function deduplicateCandidates(
  items: readonly RetrievedEvidence[],
  options: { similarityThreshold?: number; maxCandidates?: number | null } = {},
): RetrievedEvidence[] {
  if (items.length <= 1) {
    return [...items];
  }
  const safeThreshold = Math.max(0.5, Math.min(1.0, options.similarityThreshold ?? 0.92));
  const maxCandidates =
    options.maxCandidates != null ? Math.max(1, Math.trunc(options.maxCandidates)) : null;

  const kept: RetrievedEvidence[] = [];
  const keptTokens: Array<Set<string>> = [];
  const keptNumbers: string[][] = [];
  const seenHashes = new Map<string, number>();

  for (const ev of items) {
    const h = canonicalContentHash(ev.chunk.content);
    const existingPos = seenHashes.get(h);
    if (existingPos !== undefined) {
      const prev = kept[existingPos]!;
      const mergedEngines = [
        ...new Set([...prev.source_engine.split("+"), ...ev.source_engine.split("+")]),
      ]
        .filter(Boolean)
        .sort()
        .join("+");
      const prevMs = prev.chunk.updated_at.getTime();
      const evMs = ev.chunk.updated_at.getTime();
      const chosenChunk = evMs - prevMs >= 60_000 ? ev.chunk : prev.chunk;
      kept[existingPos] = createRetrievedEvidence({
        chunk: chosenChunk,
        score: Math.max(prev.score, ev.score),
        source_engine: mergedEngines,
      });
      continue;
    }

    const tok = new Set(tokenizeCjkAndWords(ev.chunk.content));
    const nums = ev.chunk.content.match(NUMERIC_TOKEN_RE) ?? [];
    let dupPos = -1;
    for (let idx = 0; idx < kept.length; idx += 1) {
      if (!arraysEqual(nums, keptNumbers[idx]!)) {
        continue;
      }
      if (chunkPairSimilarity(ev, tok, kept[idx]!, keptTokens[idx]!) >= safeThreshold) {
        dupPos = idx;
        break;
      }
    }

    if (dupPos >= 0) {
      const prev = kept[dupPos]!;
      if (!prev.source_engine.includes(ev.source_engine)) {
        const mergedEngines = [
          ...new Set([...prev.source_engine.split("+"), ...ev.source_engine.split("+")]),
        ]
          .filter(Boolean)
          .sort()
          .join("+");
        kept[dupPos] = createRetrievedEvidence({
          chunk: prev.chunk,
          score: prev.score,
          source_engine: mergedEngines,
        });
      }
      continue;
    }

    seenHashes.set(h, kept.length);
    kept.push(ev);
    keptTokens.push(tok);
    keptNumbers.push(nums);
    if (maxCandidates !== null && kept.length >= maxCandidates) {
      break;
    }
  }

  return kept;
}

// ---------------------------------------------------------------------------
// Step ④A: Hybrid Semantic/Lexical MMR with Optional Per-Document Cap
// ---------------------------------------------------------------------------

export function mmrSelectHybrid(
  items: readonly RetrievedEvidence[],
  options: { topK: number; lambdaMult?: number; maxChunksPerDoc?: number | null },
): RetrievedEvidence[] {
  const { topK } = options;
  if (items.length <= 1 || topK <= 0) {
    return items.slice(0, Math.max(0, topK));
  }
  const lambdaMult = options.lambdaMult ?? 0.75;
  const cap =
    options.maxChunksPerDoc != null ? Math.max(1, Math.trunc(options.maxChunksPerDoc)) : null;

  const tokenSets = items.map((e) => new Set(tokenizeCjkAndWords(e.chunk.content)));
  const selectedIndices: number[] = [0];
  const docCounts = new Map<string, number>([[items[0]!.chunk.doc_id, 1]]);
  const remaining: number[] = [];
  for (let i = 1; i < items.length; i += 1) {
    remaining.push(i);
  }

  while (remaining.length > 0 && selectedIndices.length < topK) {
    const eligible =
      cap !== null
        ? remaining.filter((idx) => (docCounts.get(items[idx]!.chunk.doc_id) ?? 0) < cap)
        : remaining;
    if (eligible.length === 0) break;

    let bestIdx = eligible[0]!;
    let bestMmr = -1e9;
    for (const idx of eligible) {
      const rel = items[idx]!.score;
      let maxSim = 0.0;
      for (const sel of selectedIndices) {
        const sim = chunkPairSimilarity(items[idx]!, tokenSets[idx]!, items[sel]!, tokenSets[sel]!);
        if (sim > maxSim) maxSim = sim;
      }
      const mmr = lambdaMult * rel - (1.0 - lambdaMult) * maxSim;
      if (mmr > bestMmr) {
        bestMmr = mmr;
        bestIdx = idx;
      }
    }
    selectedIndices.push(bestIdx);
    const chosenDoc = items[bestIdx]!.chunk.doc_id;
    docCounts.set(chosenDoc, (docCounts.get(chosenDoc) ?? 0) + 1);
    const remPos = remaining.indexOf(bestIdx);
    if (remPos >= 0) remaining.splice(remPos, 1);
  }

  return selectedIndices.map((i) => items[i]!);
}

// ---------------------------------------------------------------------------
// Step ④B: RSE (Relevant Segment Extraction) for Long Contracts / Reports
// ---------------------------------------------------------------------------

function sameRoleSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const r of a) {
    if (!b.has(r)) return false;
  }
  return true;
}

export function extractRelevantSegments(
  items: readonly RetrievedEvidence[],
  options: {
    topK: number;
    irrelevantChunkPenalty?: number;
    maxGapLines?: number;
    maxSegmentChunks?: number;
    maxSegmentChars?: number;
  },
): RetrievedEvidence[] {
  const { topK } = options;
  if (items.length <= 1 || topK <= 0) {
    return items.slice(0, Math.max(0, topK));
  }
  const penalty = Math.max(0.0, options.irrelevantChunkPenalty ?? 0.2);
  const maxGapLines = Math.max(0, Math.trunc(options.maxGapLines ?? 8));
  const maxSegmentChunks = Math.max(1, Math.trunc(options.maxSegmentChunks ?? 4));
  const maxSegmentChars = Math.max(256, Math.trunc(options.maxSegmentChars ?? 3600));

  const byDoc = new Map<string, RetrievedEvidence[]>();
  for (const ev of items) {
    const key = `${ev.chunk.tenant_id}\0${ev.chunk.doc_id}`;
    const list = byDoc.get(key) ?? [];
    list.push(ev);
    byDoc.set(key, list);
  }

  const stitchedCandidates: Array<[number, RetrievedEvidence]> = [];

  for (const docEvs of byDoc.values()) {
    const ordered = [...docEvs].sort(
      (a, b) =>
        a.chunk.start_line - b.chunk.start_line ||
        a.chunk.end_line - b.chunk.end_line ||
        (a.chunk.chunk_id < b.chunk.chunk_id ? -1 : 1),
    );
    const clusters: RetrievedEvidence[][] = [];
    let current: RetrievedEvidence[] = [ordered[0]!];
    for (let i = 1; i < ordered.length; i += 1) {
      const ev = ordered[i]!;
      const prev = current[current.length - 1]!;
      const lineGap = ev.chunk.start_line - prev.chunk.end_line;
      const curChars = current.reduce((acc, x) => acc + x.chunk.content.length, 0);
      const canMerge =
        lineGap <= maxGapLines &&
        current.length < maxSegmentChunks &&
        curChars + ev.chunk.content.length <= maxSegmentChars &&
        sameRoleSet(ev.chunk.acl_roles, prev.chunk.acl_roles);
      if (canMerge) {
        current.push(ev);
      } else {
        clusters.push(current);
        current = [ev];
      }
    }
    clusters.push(current);

    for (const cluster of clusters) {
      if (cluster.length === 1) {
        const ev0 = cluster[0]!;
        stitchedCandidates.push([ev0.score, ev0]);
        continue;
      }

      let bestVal = -1e9;
      let bestSlice = cluster;
      for (let i = 0; i < cluster.length; i += 1) {
        let running = 0.0;
        for (let j = i; j < cluster.length; j += 1) {
          running += cluster[j]!.score - penalty;
          if (running > bestVal) {
            bestVal = running;
            bestSlice = cluster.slice(i, j + 1);
          }
        }
      }

      if (bestSlice.length === 1) {
        stitchedCandidates.push([bestSlice[0]!.score, bestSlice[0]!]);
        continue;
      }

      let anchor = bestSlice[0]!;
      for (const e of bestSlice) {
        if (e.score > anchor.score) anchor = e;
      }
      const mergedContent = bestSlice.map((e) => e.chunk.content).join("\n\n");
      const mergedStart = Math.min(...bestSlice.map((e) => e.chunk.start_line));
      const mergedEnd = Math.max(...bestSlice.map((e) => e.chunk.end_line));
      const peakScore = Math.max(...bestSlice.map((e) => e.score));
      const densityBonus = Math.min(0.08, Math.max(0.0, bestVal - (peakScore - penalty)) * 0.05);
      const finalScore = Number(Math.min(1.0, peakScore + densityBonus).toFixed(6));

      const mergedChunk = {
        ...anchor.chunk,
        content: mergedContent,
        start_line: mergedStart,
        end_line: mergedEnd,
        metadata: {
          ...anchor.chunk.metadata,
          rse_stitched: true,
          rse_segment_count: bestSlice.length,
          rse_constituent_chunk_ids: bestSlice.map((e) => e.chunk.chunk_id),
        },
      };
      stitchedCandidates.push([
        finalScore,
        createRetrievedEvidence({
          chunk: mergedChunk,
          score: finalScore,
          source_engine: `${anchor.source_engine}+rse`,
        }),
      ]);
    }
  }

  stitchedCandidates.sort((a, b) => b[0] - a[0]);
  return stitchedCandidates.slice(0, topK).map(([, ev]) => ev);
}

// ---------------------------------------------------------------------------
// Step ⑤: Citation-Safe Extractive Contextual Compression
// ---------------------------------------------------------------------------

function splitVerbatimSentences(text: string): string[] {
  let parts = text
    .split(SENTENCE_SPLIT_RE)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length <= 1 && text.includes("\n")) {
    parts = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
  }
  return parts.length > 0 ? parts : text.trim() ? [text.trim()] : [];
}

export function compressEvidenceContext(
  query: string,
  items: readonly RetrievedEvidence[],
  options: {
    triggerTokens?: number;
    targetRatio?: number;
    minSentencesPerChunk?: number;
    force?: boolean;
    sentenceScorer?: SentenceScorer | null;
  } = {},
): RetrievedEvidence[] {
  if (items.length === 0) return [];
  const triggerTokens = options.triggerTokens ?? 6000;
  const totalTokens = estimateEvidenceTokens(items);
  if (!options.force && totalTokens <= triggerTokens) {
    return [...items];
  }

  const ratio = Math.max(0.2, Math.min(0.95, options.targetRatio ?? 0.55));
  const minSentences = Math.max(1, Math.trunc(options.minSentencesPerChunk ?? 2));
  const scorer = options.sentenceScorer ?? null;
  const qTokens = new Set(tokenizeCjkAndWords(query));
  const exactSymbols = [...query.matchAll(EXACT_SYMBOL_RE)].map((m) => m[0].toLowerCase());

  const out: RetrievedEvidence[] = [];
  for (const ev of items) {
    const sentences = splitVerbatimSentences(ev.chunk.content);
    if (sentences.length <= minSentences) {
      out.push(ev);
      continue;
    }

    const keepN = Math.max(minSentences, Math.min(sentences.length, Math.ceil(sentences.length * ratio)));
    const scored: Array<[number, number, string]> = sentences.map((sent, idx) => {
      let sScore: number;
      if (scorer) {
        sScore = Number(scorer(query, sent));
      } else {
        const sToks = new Set(tokenizeCjkAndWords(sent));
        let hits = 0;
        for (const t of qTokens) {
          if (sToks.has(t)) hits += 1;
        }
        const overlap = qTokens.size > 0 ? hits / qTokens.size : 0.0;
        const lowered = sent.toLowerCase();
        const symBoost = exactSymbols.some((sym) => lowered.includes(sym)) ? 0.5 : 0.0;
        const leadPrior = idx === 0 ? 0.08 : 0.0;
        sScore = overlap + symBoost + leadPrior;
      }
      return [sScore, idx, sent];
    });

    scored.sort((a, b) => b[0] - a[0] || a[1] - b[1]);
    const chosen = scored.slice(0, keepN).sort((a, b) => a[1] - b[1]);
    const compressedText = chosen.map(([, , s]) => s).join("\n…\n");
    if (compressedText.length >= ev.chunk.content.length) {
      out.push(ev);
      continue;
    }

    out.push(
      createRetrievedEvidence({
        chunk: {
          ...ev.chunk,
          metadata: {
            ...ev.chunk.metadata,
            compressed_content: compressedText,
            context_compressed: true,
            compression_original_chars: ev.chunk.content.length,
            compression_retained_chars: compressedText.length,
          },
        },
        score: ev.score,
        source_engine: ev.source_engine,
      }),
    );
  }
  return out;
}
