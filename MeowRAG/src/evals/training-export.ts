/**
 * Phase 8E: Offline RAFT & Search-R1 Training Dataset Builders (Zero Training Runtime Dependencies).
 *
 * 1. `buildRaftDataset`: Constructs RAFT (Retrieval-Augmented Fine-Tuning) open-book SFT JSONL
 *    combining oracle passages + hard distractor passages, P% oracle inclusion, and `<quote>...</quote>`
 *    Chain-of-Thought answers.
 * 2. `buildSearchR1Trajectories`: Exports verified `RunTraceRecord` traces into `<think>/<search>/
 *    <information>/<answer>` Search-R1 RL trajectories with deterministic format + grounding rewards.
 */

import type { RunTraceRecord } from "../observability/flywheel.js";

export interface RAFTInputItem {
  readonly sample_id: string;
  readonly question: string;
  readonly oracle_passage: string;
  readonly oracle_doc_id: string;
  readonly distractor_passages: readonly string[];
  readonly gold_answer: string;
  readonly verbatim_quote: string;
}

export interface RAFTSample {
  readonly sample_id: string;
  readonly include_oracle: boolean;
  readonly prompt: string;
  readonly completion: string;
  readonly metadata: Record<string, unknown>;
}

function deterministicRand(seed: number): () => number {
  let state = (seed >>> 0) || 1;
  return () => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return state / 0x100000000;
  };
}

export function buildRaftDataset(
  items: readonly RAFTInputItem[],
  options: { oracleProbability?: number; maxDistractors?: number; seed?: number } = {},
): RAFTSample[] {
  const p = Math.max(0.0, Math.min(1.0, options.oracleProbability ?? 0.8));
  const maxD = Math.max(0, Math.trunc(options.maxDistractors ?? 3));
  const rand = deterministicRand(options.seed ?? 42);
  const samples: RAFTSample[] = [];

  for (const item of items) {
    const includeOracle = rand() < p;
    const distractors = item.distractor_passages.slice(0, maxD);
    const docs: Array<[string, string]> = distractors.map((d, i) => [`distractor_${i + 1}`, d]);
    if (includeOracle) {
      docs.push([item.oracle_doc_id, item.oracle_passage]);
    }
    // Fisher-Yates shuffle with deterministic PRNG
    for (let i = docs.length - 1; i > 0; i -= 1) {
      const j = Math.floor(rand() * (i + 1));
      const tmp = docs[i]!;
      docs[i] = docs[j]!;
      docs[j] = tmp;
    }

    const contextBlock = docs
      .map(([did, txt], i) => `[Doc ${i + 1} | ${did}]\n${txt}`)
      .join("\n\n");
    const prompt =
      "你是严谨的企业知识库问答助手。请仅根据下方检索文档回答问题；" +
      "若文档不足以支持结论，请明确拒答。\n\n" +
      `<context>\n${contextBlock}\n</context>\n\n问题：${item.question}`;

    const completion = includeOracle
      ? `<think>在检索文档中定位到与问题直接相关的权威依据（${item.oracle_doc_id}），` +
        `原文明确记载：<quote>${item.verbatim_quote}</quote>。</think>\n` +
        `${item.gold_answer} [${item.oracle_doc_id}]`
      : "<think>已逐一核查所有检索片段，均未包含回答该问题所需的权威依据。</think>\n" +
        "知识库中未检索到充分的已授权依据，无法回答该问题。";

    samples.push({
      sample_id: item.sample_id,
      include_oracle: includeOracle,
      prompt,
      completion,
      metadata: {
        oracle_doc_id: item.oracle_doc_id,
        distractor_count: distractors.length,
        has_oracle: includeOracle,
      },
    });
  }
  return samples;
}

export interface SearchR1Trajectory {
  readonly run_id: string;
  readonly question: string;
  readonly trajectory_text: string;
  readonly format_reward: number;
  readonly grounding_reward: number;
  readonly total_reward: number;
}

export function buildSearchR1Trajectories(
  traces: readonly RunTraceRecord[],
): SearchR1Trajectory[] {
  const trajectories: SearchR1Trajectory[] = [];
  for (const trace of traces) {
    const ledger = trace.retrieval_ledger ?? {};
    const rawPlan = ledger["plan"];
    const plan: Record<string, unknown> =
      rawPlan && typeof rawPlan === "object" && !Array.isArray(rawPlan)
        ? (rawPlan as Record<string, unknown>)
        : {};
    const rawReranked = ledger["reranked"];
    const reranked: unknown[] = Array.isArray(rawReranked) ? rawReranked : [];
    const rawSubQs = plan["sub_queries"];
    const subQs: unknown[] = Array.isArray(rawSubQs) ? rawSubQs : [];
    const searchQ = subQs.length > 0 ? String(subQs[0]) : trace.question;

    const infoSnippets = reranked
      .slice(0, 4)
      .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === "object"))
      .map((r) => `[${String(r["doc_id"])}/${String(r["chunk_id"])}] score=${String(r["score"])}`);
    const infoBlock = infoSnippets.length > 0 ? infoSnippets.join("; ") : "NO_HITS";

    const ansTag = trace.refused
      ? `REFUSED:${trace.refusal_reason ?? "INSUFFICIENT_EVIDENCE"}`
      : `VERIFIED_ANSWER(citations=${trace.citation_count})`;

    const trajText =
      `<think>需要检索知识库验证问题：${trace.question}</think>\n` +
      `<search>${searchQ}</search>\n` +
      `<information>${infoBlock}</information>\n` +
      `<answer>${ansTag}</answer>`;

    const hasAllTags = ["<think>", "</think>", "<search>", "</search>", "<information>", "<answer>"].every(
      (tag) => trajText.includes(tag),
    );
    const formatReward = hasAllTags ? 1.0 : 0.0;
    const groundingReward = !trace.refused
      ? trace.citation_verified && trace.citation_count > 0
        ? 1.0
        : 0.0
      : infoBlock === "NO_HITS"
        ? 0.8
        : 0.3;
    const total = Number((0.3 * formatReward + 0.7 * groundingReward).toFixed(4));

    trajectories.push({
      run_id: trace.run_id,
      question: trace.question,
      trajectory_text: trajText,
      format_reward: formatReward,
      grounding_reward: groundingReward,
      total_reward: total,
    });
  }
  return trajectories;
}

export function exportJsonlRecords(records: ReadonlyArray<Record<string, unknown>>): string {
  return records.map((r) => JSON.stringify(r)).join("\n");
}
