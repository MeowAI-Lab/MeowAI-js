/**
 * Phase 8C: Advanced Agentic RAG Paradigms (CRAG / Self-RAG / Dual-Trigger FLARE / TC-RAG).
 *
 * Modular, zero-extra-dependency controllers:
 * 1. `CRAGController`: Grades evidence (`CORRECT` / `AMBIGUOUS` / `INCORRECT`), triggers
 *    query rewrite + fallback search on weak retrieval, and strips noisy sentences.
 * 2. `SelfRAGReflector`: Explicit reflection tokens (`[Retrieve]`, `[ISREL]`, `[ISSUP]`,
 *    `[ISUSE]`) backed by `VerbatimCitationGate` + `HeuristicNLIGate`.
 * 3. `ActiveFLARERetriever`: Forward-Looking Active Retrieval with DUAL triggers:
 *    - Primary: token `logprobs` dipping below `lowProbThreshold`
 *    - Fallback (for closed models without `logprobs`): uncertainty markers or ungrounded
 *      numbers / exact entity codes in draft sentences.
 * 4. `TCRAGExecutionStack`: Turing-Complete stack memory pushing frames before tool turns
 *    and popping dirty all-failed tool frames to prevent context pollution.
 */

import type { RequestContext } from "../domain/context.js";
import type { Citation, Message, RetrievedEvidence } from "../domain/models.js";
import { tokenizeBm25 } from "../retrieval/bm25.js";
import { VerbatimCitationGate } from "../retrieval/citation-gate.js";
import { HeuristicNLIGate } from "../retrieval/nli-gate.js";
import { QueryRewriter } from "../retrieval/query-transform.js";

// ---------------------------------------------------------------------------
// 1. Corrective RAG (CRAG)
// ---------------------------------------------------------------------------

export type CRAGGrade = "CORRECT" | "AMBIGUOUS" | "INCORRECT";

export type FallbackRetrieverFn = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<RetrievedEvidence[]>;

export interface CRAGOutcome {
  readonly grade: CRAGGrade;
  readonly evidence: RetrievedEvidence[];
  readonly refined_strips: string[];
  readonly corrective_query: string | null;
  readonly used_fallback: boolean;
}

export class CRAGController {
  private readonly correctThreshold: number;
  private readonly ambiguousThreshold: number;
  private readonly rewriter: QueryRewriter;
  private readonly fallbackRetriever: FallbackRetrieverFn | null;

  public constructor(
    options: {
      correctThreshold?: number;
      ambiguousThreshold?: number;
      rewriter?: QueryRewriter | null;
      fallbackRetriever?: FallbackRetrieverFn | null;
    } = {},
  ) {
    this.correctThreshold = options.correctThreshold ?? 0.65;
    this.ambiguousThreshold = options.ambiguousThreshold ?? 0.3;
    this.rewriter = options.rewriter ?? new QueryRewriter();
    this.fallbackRetriever = options.fallbackRetriever ?? null;
  }

  public grade(evidence: readonly RetrievedEvidence[]): CRAGGrade {
    if (evidence.length === 0) return "INCORRECT";
    const best = Math.max(
      ...evidence.map((e) => Number(e.chunk.metadata["pre_boost_score"] ?? e.score)),
    );
    if (best >= this.correctThreshold) return "CORRECT";
    if (best >= this.ambiguousThreshold) return "AMBIGUOUS";
    return "INCORRECT";
  }

  public refineKnowledgeStrips(
    query: string,
    evidence: readonly RetrievedEvidence[],
    options: { maxStripsPerChunk?: number } = {},
  ): string[] {
    const maxStripsPerChunk = options.maxStripsPerChunk ?? 3;
    const qToks = new Set(tokenizeBm25(query));
    const strips: string[] = [];
    for (const ev of evidence) {
      const sents = ev.chunk.content
        .split(/(?<=[。！？.!?\n])\s*/)
        .map((s) => s.trim())
        .filter((s) => s.length >= 6);
      if (sents.length === 0) continue;
      const ranked = sents
        .map((s): [number, string] => {
          const sToks = new Set(tokenizeBm25(s));
          let hits = 0;
          for (const t of qToks) {
            if (sToks.has(t)) hits += 1;
          }
          return [qToks.size > 0 ? hits / qToks.size : 0, s];
        })
        .sort((a, b) => b[0] - a[0]);
      const kept = ranked.filter(([sc]) => sc > 0).slice(0, maxStripsPerChunk).map(([, s]) => s);
      strips.push(...(kept.length > 0 ? kept : [sents[0]!]));
    }
    return strips;
  }

  public async evaluateAndCorrect(
    ctx: RequestContext,
    query: string,
    initialEvidence: readonly RetrievedEvidence[],
    options: { topK?: number } = {},
  ): Promise<CRAGOutcome> {
    const topK = options.topK ?? 6;
    const grade = this.grade(initialEvidence);
    if (grade === "CORRECT") {
      const evList = initialEvidence.slice(0, topK);
      return {
        grade: "CORRECT",
        evidence: evList,
        refined_strips: this.refineKnowledgeStrips(query, evList),
        corrective_query: null,
        used_fallback: false,
      };
    }

    const rewritten = await this.rewriter.rewrite(query);
    const correctiveQ = rewritten || query;
    let fallbackItems: RetrievedEvidence[] = [];
    let usedFallback = false;
    if (this.fallbackRetriever) {
      fallbackItems = await this.fallbackRetriever(ctx, correctiveQ, topK);
      usedFallback = true;
    }

    if (grade === "AMBIGUOUS") {
      const merged = new Map<string, RetrievedEvidence>();
      for (const ev of initialEvidence) {
        if (ev.score >= this.ambiguousThreshold) merged.set(ev.chunk.chunk_id, ev);
      }
      for (const ev of fallbackItems) {
        const prev = merged.get(ev.chunk.chunk_id);
        if (!prev || ev.score > prev.score) merged.set(ev.chunk.chunk_id, ev);
      }
      const combined = [...merged.values()].sort((a, b) => b.score - a.score).slice(0, topK);
      return {
        grade: "AMBIGUOUS",
        evidence: combined,
        refined_strips: this.refineKnowledgeStrips(query, combined),
        corrective_query: correctiveQ,
        used_fallback: usedFallback,
      };
    }

    const replaced = [...fallbackItems].sort((a, b) => b.score - a.score).slice(0, topK);
    return {
      grade: "INCORRECT",
      evidence: replaced,
      refined_strips: this.refineKnowledgeStrips(query, replaced),
      corrective_query: correctiveQ,
      used_fallback: usedFallback,
    };
  }
}

// ---------------------------------------------------------------------------
// 2. Self-RAG Explicit Reflection Tokens ([Retrieve]/[ISREL]/[ISSUP]/[ISUSE])
// ---------------------------------------------------------------------------

export interface SelfRAGReflection {
  readonly retrieve_needed: boolean;
  readonly is_relevant: boolean;
  readonly is_supported: "fully_supported" | "partially_supported" | "no_support";
  readonly utility_score: number;
  readonly overall_pass: boolean;
  readonly notes: string[];
}

export class SelfRAGReflector {
  private readonly citationGate: VerbatimCitationGate;
  private readonly nliGate: HeuristicNLIGate;
  private readonly minRelevanceScore: number;

  public constructor(
    options: {
      citationGate?: VerbatimCitationGate | null;
      nliGate?: HeuristicNLIGate | null;
      minRelevanceScore?: number;
    } = {},
  ) {
    this.citationGate = options.citationGate ?? new VerbatimCitationGate();
    this.nliGate = options.nliGate ?? new HeuristicNLIGate();
    this.minRelevanceScore = options.minRelevanceScore ?? 0.25;
  }

  public shouldRetrieve(question: string): boolean {
    const q = question.trim().toLowerCase();
    const greetings = new Set(["hi", "hello", "你好", "您好", "谢谢", "thanks"]);
    return !(q.length <= 4 && greetings.has(q));
  }

  public async reflect(params: {
    question: string;
    answer: string;
    citations: readonly Citation[];
    evidence: readonly RetrievedEvidence[];
  }): Promise<SelfRAGReflection> {
    const notes: string[] = [];
    const retrieveNeeded = this.shouldRetrieve(params.question);
    const pool = new Map<string, RetrievedEvidence>(
      params.evidence.map((e) => [e.chunk.chunk_id, e]),
    );
    const isRel = params.evidence.some(
      (e) => Number(e.chunk.metadata["pre_boost_score"] ?? e.score) >= this.minRelevanceScore,
    );
    if (!isRel) notes.push("ISREL=False: no evidence passed min_relevance_score");

    let isSup: "fully_supported" | "partially_supported" | "no_support" = "no_support";
    let citOk = false;
    try {
      const verified = this.citationGate.verify({
        answer: params.answer,
        citations: [...params.citations],
        evidencePool: pool,
        requireCitations: params.evidence.length > 0,
      });
      citOk = verified.length > 0;
    } catch (err) {
      notes.push(`CitationGate failed: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (citOk) {
      const verdict = await this.nliGate.verify({
        answer: params.answer,
        citations: params.citations,
        evidencePool: pool,
      });
      if (verdict.label === "entailed") {
        isSup = "fully_supported";
      } else if (verdict.label === "neutral") {
        isSup = "partially_supported";
        notes.push(`NLI neutral: ${verdict.reason}`);
      } else {
        isSup = "no_support";
        notes.push(`NLI contradiction: ${verdict.reason}`);
      }
    }

    const qToks = new Set(tokenizeBm25(params.question));
    const aToks = new Set(tokenizeBm25(params.answer));
    let hits = 0;
    for (const t of qToks) {
      if (aToks.has(t)) hits += 1;
    }
    const overlap = qToks.size > 0 ? hits / qToks.size : 0;
    let utility = 1;
    if (params.answer.trim().length >= 8 && overlap >= 0.15) utility = 3;
    if (isSup === "fully_supported" && overlap >= 0.3) utility = 5;
    else if (isSup === "fully_supported") utility = 4;
    else if (isSup === "partially_supported") utility = Math.max(utility, 3);

    const overallPass = isRel && isSup === "fully_supported" && utility >= 4;
    return {
      retrieve_needed: retrieveNeeded,
      is_relevant: isRel,
      is_supported: isSup,
      utility_score: utility,
      overall_pass: overallPass,
      notes,
    };
  }
}

// ---------------------------------------------------------------------------
// 3. Dual-Trigger Active FLARE (Logprobs + Uncertainty/Ungrounded-Entity Fallback)
// ---------------------------------------------------------------------------

const UNCERTAINTY_RE =
  /(?:可能|大概|不确定|待确认|未知|据说|似乎|大约|maybe|probably|uncertain|not sure|approximately|TBD|\[\?\])/i;
const EXACT_CODE_RE = /\b[A-Z]{2,}(?:-[A-Z0-9]+)+\b/g;
const NUM_UNIT_RE = /\b\d+(?:\.\d+)?\s*(?:元|万|亿|%|天|小时|年|个|V|W|ms|GB|MB)\b/gi;

export interface FLARETriggerEvent {
  readonly sentence_index: number;
  readonly trigger_mode: "logprob" | "uncertainty_marker" | "ungrounded_entity";
  readonly sentence: string;
  readonly query: string;
  readonly confidence: number;
  readonly retrieved_chunk_ids: string[];
}

export interface FLARETrace {
  readonly sentences_checked: number;
  readonly triggers: FLARETriggerEvent[];
  readonly supplemental_evidence: RetrievedEvidence[];
}

export type ActiveRetrieveFn = (
  ctx: RequestContext,
  query: string,
  topK: number,
) => Promise<RetrievedEvidence[]>;

export class ActiveFLARERetriever {
  private readonly retrieveFn: ActiveRetrieveFn;
  private readonly lowProbThreshold: number;
  private readonly maxTriggers: number;

  public constructor(
    retrieveFn: ActiveRetrieveFn,
    options: { lowProbThreshold?: number; maxTriggers?: number } = {},
  ) {
    this.retrieveFn = retrieveFn;
    this.lowProbThreshold = options.lowProbThreshold ?? 0.45;
    this.maxTriggers = Math.max(1, Math.trunc(options.maxTriggers ?? 3));
  }

  public detectLowConfidence(params: {
    sentence: string;
    tokenLogprobs?: readonly number[] | null;
    groundedCorpusText?: string;
  }): ["logprob" | "uncertainty_marker" | "ungrounded_entity" | null, number] {
    if (params.tokenLogprobs && params.tokenLogprobs.length > 0) {
      const probs = params.tokenLogprobs.map((lp) => Math.exp(Math.min(0, lp)));
      const minP = Math.min(...probs);
      if (minP < this.lowProbThreshold) {
        return ["logprob", Number(minP.toFixed(4))];
      }
      return [null, Number(minP.toFixed(4))];
    }

    if (UNCERTAINTY_RE.test(params.sentence)) {
      return ["uncertainty_marker", 0.3];
    }

    const corpus = params.groundedCorpusText ?? "";
    if (corpus) {
      for (const m of params.sentence.matchAll(EXACT_CODE_RE)) {
        if (!corpus.includes(m[0])) {
          return ["ungrounded_entity", 0.25];
        }
      }
      for (const m of params.sentence.matchAll(NUM_UNIT_RE)) {
        if (!corpus.includes(m[0].trim())) {
          return ["ungrounded_entity", 0.35];
        }
      }
    }
    return [null, 0.9];
  }

  public async verifyAndRetrieve(
    ctx: RequestContext,
    draftSentences: readonly string[],
    options: {
      sentenceTokenLogprobs?: ReadonlyArray<readonly number[] | null> | null;
      existingEvidence?: readonly RetrievedEvidence[];
      topK?: number;
    } = {},
  ): Promise<FLARETrace> {
    const topK = options.topK ?? 3;
    let groundedText = (options.existingEvidence ?? []).map((e) => e.chunk.content).join("\n");
    const triggers: FLARETriggerEvent[] = [];
    const supplemental: RetrievedEvidence[] = [];
    const seenChunkIds = new Set((options.existingEvidence ?? []).map((e) => e.chunk.chunk_id));

    for (let idx = 0; idx < draftSentences.length; idx += 1) {
      if (triggers.length >= this.maxTriggers) break;
      const sent = draftSentences[idx]!.trim();
      if (!sent) continue;
      const lps =
        options.sentenceTokenLogprobs && idx < options.sentenceTokenLogprobs.length
          ? options.sentenceTokenLogprobs[idx]
          : null;
      const [mode, conf] = this.detectLowConfidence({
        sentence: sent,
        tokenLogprobs: lps ?? null,
        groundedCorpusText: groundedText,
      });
      if (mode === null) continue;

      const query = sent.replace(UNCERTAINTY_RE, "").trim() || sent;
      const hits = await this.retrieveFn(ctx, query, topK);
      const newIds: string[] = [];
      for (const h of hits) {
        if (!seenChunkIds.has(h.chunk.chunk_id)) {
          seenChunkIds.add(h.chunk.chunk_id);
          supplemental.push(h);
          groundedText += `\n${h.chunk.content}`;
        }
        newIds.push(h.chunk.chunk_id);
      }
      triggers.push({
        sentence_index: idx,
        trigger_mode: mode,
        sentence: sent,
        query,
        confidence: conf,
        retrieved_chunk_ids: newIds,
      });
    }

    return {
      sentences_checked: draftSentences.length,
      triggers,
      supplemental_evidence: supplemental,
    };
  }
}

// ---------------------------------------------------------------------------
// 4. TC-RAG Stack Memory (Push / Commit / Pop Dirty Tool Branches)
// ---------------------------------------------------------------------------

export interface StackFrame {
  readonly frame_id: string;
  readonly goal: string;
  readonly start_message_index: number;
  status: "active" | "committed" | "popped";
  pop_reason: string | null;
}

export class TCRAGExecutionStack {
  private readonly frames: StackFrame[] = [];
  private readonly poppedHistory: StackFrame[] = [];

  public pushFrame(messages: readonly Message[], options: { frameId: string; goal: string }): StackFrame {
    const frame: StackFrame = {
      frame_id: options.frameId,
      goal: options.goal,
      start_message_index: messages.length,
      status: "active",
      pop_reason: null,
    };
    this.frames.push(frame);
    return frame;
  }

  public commitFrame(frameId?: string | null): StackFrame | null {
    if (this.frames.length === 0) return null;
    if (frameId != null) {
      for (let idx = this.frames.length - 1; idx >= 0; idx -= 1) {
        if (this.frames[idx]!.frame_id === frameId) {
          const fr = this.frames.splice(idx, 1)[0]!;
          fr.status = "committed";
          return fr;
        }
      }
      return null;
    }
    const fr = this.frames.pop()!;
    fr.status = "committed";
    return fr;
  }

  public popDirtyFrame(
    messages: readonly Message[],
    options: { reason: string; frameId?: string | null },
  ): [Message[], StackFrame | null] {
    if (this.frames.length === 0) return [[...messages], null];
    let targetIdx = this.frames.length - 1;
    if (options.frameId != null) {
      let found = -1;
      for (let idx = this.frames.length - 1; idx >= 0; idx -= 1) {
        if (this.frames[idx]!.frame_id === options.frameId) {
          found = idx;
          break;
        }
      }
      if (found === -1) return [[...messages], null];
      targetIdx = found;
    }
    const popped = this.frames.splice(targetIdx)[0]!;
    popped.status = "popped";
    popped.pop_reason = options.reason;
    this.poppedHistory.push(popped);
    const cleaned = messages.slice(0, popped.start_message_index);
    return [cleaned, popped];
  }

  public get activeFrames(): readonly StackFrame[] {
    return [...this.frames];
  }

  public get poppedFrames(): readonly StackFrame[] {
    return [...this.poppedHistory];
  }
}
