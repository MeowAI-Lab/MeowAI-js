/**
 * Stage-3 Dynamic Few-Shot RAG Selector (Top-K retrieval + category interleaving + negative boundary mix).
 */

import { type EmbeddingFn, cosineSimilarity } from "../system1/tiers.js";

function tokenizeForSimilarity(text: string): Set<string> {
  const low = text.toLowerCase();
  const words = low.match(/[a-z0-9_]{2,}/g) ?? [];
  const cjk = low.match(/[\u4e00-\u9fff]/g) ?? [];
  const bigrams: string[] = [];
  for (let i = 0; i < cjk.length - 1; i += 1) {
    bigrams.push(`${cjk[i]}${cjk[i + 1]}`);
  }
  return new Set([...words, ...cjk, ...bigrams]);
}

function lexicalJaccard(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 || b.size === 0) return 0.0;
  let inter = 0;
  for (const t of a) {
    if (b.has(t)) inter += 1;
  }
  return inter / (a.size + b.size - inter);
}

function createMulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function shuffleInPlace<T>(arr: T[], rand: () => number): void {
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rand() * (i + 1));
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
}

export interface FewShotExample {
  readonly example_id: string;
  readonly input_text: string;
  readonly expected_output: Record<string, unknown> | string;
  readonly category: string;
  readonly is_negative_boundary?: boolean;
  readonly rationale?: string;
}

function interleaveCategories(examples: readonly FewShotExample[], seed: number): FewShotExample[] {
  if (examples.length <= 2) return [...examples];
  const rand = createMulberry32(seed);
  const byCat = new Map<string, FewShotExample[]>();
  for (const ex of examples) {
    const list = byCat.get(ex.category) ?? [];
    list.push(ex);
    byCat.set(ex.category, list);
  }
  for (const group of byCat.values()) {
    shuffleInPlace(group, rand);
  }
  const catKeys = [...byCat.keys()];
  shuffleInPlace(catKeys, rand);

  const ordered: FewShotExample[] = [];
  let lastCat: string | null = null;
  while (ordered.length < examples.length) {
    const remaining = catKeys.filter((c) => (byCat.get(c)?.length ?? 0) > 0);
    const nonAdj = remaining.filter((c) => c !== lastCat);
    const pool = nonAdj.length > 0 ? nonAdj : remaining;
    pool.sort((a, b) => (byCat.get(b)?.length ?? 0) - (byCat.get(a)?.length ?? 0));
    const chosenCat = pool[0]!;
    ordered.push(byCat.get(chosenCat)!.shift()!);
    lastCat = chosenCat;
  }
  return ordered;
}

export class DynamicFewShotSelector {
  private readonly examples: readonly FewShotExample[];
  private readonly embeddingFn: EmbeddingFn | null;
  private vectors: Array<readonly number[]> | null = null;

  public constructor(
    examples: readonly FewShotExample[],
    options: { embeddingFn?: EmbeddingFn | null } = {},
  ) {
    this.examples = Object.freeze([...examples]);
    this.embeddingFn = options.embeddingFn ?? null;
  }

  private async ensureVectors(): Promise<Array<readonly number[]>> {
    if (this.vectors !== null) return this.vectors;
    if (!this.embeddingFn || this.examples.length === 0) {
      this.vectors = [];
      return this.vectors;
    }
    const raw = await this.embeddingFn(this.examples.map((e) => e.input_text));
    this.vectors = raw.map((v) => [...v]);
    return this.vectors;
  }

  public async select(
    query: string,
    options: { k?: number; minNegativeExamples?: number; seed?: number } = {},
  ): Promise<FewShotExample[]> {
    const k = options.k ?? 5;
    if (this.examples.length === 0 || k <= 0) return [];
    const minNeg = Math.max(0, options.minNegativeExamples ?? 1);
    const seed = options.seed ?? 42;

    const scored: Array<[number, number, FewShotExample]> = [];
    if (this.embeddingFn !== null) {
      const vecs = await this.ensureVectors();
      const qVecs = await this.embeddingFn([query]);
      const qVec = qVecs[0] ?? [];
      this.examples.forEach((ex, idx) => {
        const sim = idx < vecs.length ? cosineSimilarity(qVec, vecs[idx]!) : 0.0;
        scored.push([sim, idx, ex]);
      });
    } else {
      const qToks = tokenizeForSimilarity(query);
      this.examples.forEach((ex, idx) => {
        scored.push([lexicalJaccard(qToks, tokenizeForSimilarity(ex.input_text)), idx, ex]);
      });
    }

    scored.sort((a, b) => (b[0] !== a[0] ? b[0] - a[0] : a[1] - b[1]));
    const negatives = scored.filter(([, , ex]) => Boolean(ex.is_negative_boundary)).map(([, , ex]) => ex);
    const positives = scored.filter(([, , ex]) => !ex.is_negative_boundary).map(([, , ex]) => ex);

    const negQuota = Math.min(minNeg, negatives.length, k);
    const posQuota = Math.max(0, k - negQuota);
    const picked: FewShotExample[] = [
      ...positives.slice(0, posQuota),
      ...negatives.slice(0, negQuota),
    ];
    if (picked.length < k) {
      const used = new Set(picked.map((ex) => ex.example_id));
      for (const [, , ex] of scored) {
        if (!used.has(ex.example_id)) {
          picked.push(ex);
          used.add(ex.example_id);
        }
        if (picked.length >= k) break;
      }
    }
    return interleaveCategories(picked, seed);
  }

  public static formatPromptBlock(examples: readonly FewShotExample[]): string {
    if (examples.length === 0) return "";
    const blocks: string[] = ["### Reference Examples (diverse categories & boundary cases)"];
    examples.forEach((ex, idx) => {
      const outStr =
        typeof ex.expected_output === "string"
          ? ex.expected_output
          : JSON.stringify(ex.expected_output);
      const tag = ex.is_negative_boundary ? "BOUNDARY/ABSTAIN" : ex.category;
      const lines = [
        `[Example ${idx + 1} | ${tag}]`,
        `Input: ${ex.input_text}`,
        `Output: ${outStr}`,
      ];
      if (ex.rationale) lines.push(`Note: ${ex.rationale}`);
      blocks.push(lines.join("\n"));
    });
    return blocks.join("\n\n");
  }
}
