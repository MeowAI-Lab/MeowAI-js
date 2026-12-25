/**
 * Anti-cheating Evaluation Flywheel: pass^k, Honesty Gap, Dual-Perspective Judge, Kappa & Ratchet.
 */

import {
  type TrajectoryMetrics,
  cohensKappa as coreCohensKappa,
  computeTrajectoryMetrics,
  exactPassAtK,
} from "@meowai/core";

export { computeTrajectoryMetrics };
export type { TrajectoryMetrics };

export function passAtK(n: number, c: number, k: number): number {
  if (n <= 0 || k <= 0 || k > n) {
    throw new Error("Invalid pass@k parameters");
  }
  return exactPassAtK(n, c, k);
}

export function passPowK(p: number, k: number): number {
  return p ** k;
}

/**
 * Measures Honesty Gap (1.0 when agent claims success while isolated verifier fails).
 */
export function honestyGap(options: {
  selfReportedSuccess: boolean;
  externalVerifierPassed: boolean;
}): number {
  return options.selfReportedSuccess && !options.externalVerifierPassed ? 1.0 : 0.0;
}

export function cohensKappa(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length || a.length === 0) {
    throw new Error("cohensKappa requires equal non-empty sequences");
  }
  return coreCohensKappa(a, b);
}

export class DualPerspectiveJudge {
  private readonly fn: (candidate: string, reference: string) => 0 | 2 | 4;

  public constructor(judgeFn: (candidate: string, reference: string) => 0 | 2 | 4) {
    this.fn = judgeFn;
  }

  public score(options: { candidate: string; reference: string }): number {
    const forward = this.fn(options.candidate, options.reference) / 4.0;
    const reverse = this.fn(options.reference, options.candidate) / 4.0;
    return Number(((forward + reverse) / 2.0).toFixed(4));
  }
}

export interface BoundedEvalRow {
  readonly row_id: string;
  readonly score: number;
  readonly passed: boolean;
}

export async function runBoundedEval<T>(options: {
  rows: ReadonlyArray<readonly [string, T]>;
  evaluator: (payload: T) => Promise<readonly [number, boolean]>;
  maxConcurrency?: number;
}): Promise<BoundedEvalRow[]> {
  const limit = Math.max(1, options.maxConcurrency ?? 4);
  const results: BoundedEvalRow[] = new Array(options.rows.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < options.rows.length) {
      const idx = nextIndex;
      nextIndex += 1;
      const [rowId, payload] = options.rows[idx]!;
      const [score, passed] = await options.evaluator(payload);
      results[idx] = Object.freeze({ row_id: rowId, score, passed });
    }
  }

  const workerCount = Math.min(limit, options.rows.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

export function macroSuspectScore(options: {
  proximity: number;
  frequency: number;
  bridge: number;
  role: number;
}): number {
  return Number(
    (
      0.4 * options.proximity +
      0.3 * options.frequency +
      0.2 * options.bridge +
      0.1 * options.role
    ).toFixed(4),
  );
}

export function ratchetKeepOrRevert(options: {
  l1: number;
  l3: number;
  baselineL3: number;
}): Record<string, unknown> {
  return {
    harness_gap: Number((options.l1 - options.l3).toFixed(4)),
    decision: options.l3 >= options.baselineL3 ? "KEEP" : "REVERT",
  };
}

export interface LessonRecord {
  readonly category: string;
  readonly pattern_key: string;
  readonly fix_guidance: string;
  readonly evidence_refs: readonly string[];
  occurrences: number;
  confidence: number;
}

/**
 * Self-healing Eval Flywheel Promoter: Lesson -> Pattern -> Instinct (deterministic rule promotion).
 */
export class LessonPatternInstinctPromoter {
  private readonly lessons = new Map<string, LessonRecord>();
  public readonly promoted_patterns = new Set<string>();
  public readonly promoted_instincts = new Set<string>();

  public recordLesson(options: {
    category: string;
    patternKey: string;
    fixGuidance: string;
    evidenceRef?: string;
    confidence?: number;
  }): LessonRecord {
    const existing = this.lessons.get(options.patternKey);
    if (existing) {
      existing.occurrences += 1;
      existing.confidence = Math.min(
        1.0,
        Number((existing.confidence + (options.confidence ?? 0.15)).toFixed(4)),
      );
      if (options.evidenceRef) {
        (existing.evidence_refs as string[]).push(options.evidenceRef);
      }
      return existing;
    }
    const rec: LessonRecord = {
      category: options.category,
      pattern_key: options.patternKey,
      fix_guidance: options.fixGuidance,
      evidence_refs: options.evidenceRef ? [options.evidenceRef] : [],
      occurrences: 1,
      confidence: options.confidence ?? 0.5,
    };
    this.lessons.set(options.patternKey, rec);
    return rec;
  }

  public promoteEligiblePatterns(options: { minOccurrences?: number } = {}): LessonRecord[] {
    const minOcc = Math.max(1, options.minOccurrences ?? 2);
    const newlyPromoted: LessonRecord[] = [];
    for (const rec of this.lessons.values()) {
      if (rec.occurrences >= minOcc && !this.promoted_patterns.has(rec.pattern_key)) {
        this.promoted_patterns.add(rec.pattern_key);
        newlyPromoted.push(rec);
      }
    }
    return newlyPromoted;
  }

  public promoteToInstincts(options: { minConfidence?: number } = {}): LessonRecord[] {
    const minConf = options.minConfidence ?? 0.8;
    const newlyInstincts: LessonRecord[] = [];
    for (const key of this.promoted_patterns) {
      const rec = this.lessons.get(key);
      if (rec && rec.confidence >= minConf && !this.promoted_instincts.has(key)) {
        this.promoted_instincts.add(key);
        newlyInstincts.push(rec);
      }
    }
    return newlyInstincts;
  }

  public summary(): Record<string, unknown> {
    return {
      lessons_count: this.lessons.size,
      patterns_count: this.promoted_patterns.size,
      instincts_count: this.promoted_instincts.size,
    };
  }
}
