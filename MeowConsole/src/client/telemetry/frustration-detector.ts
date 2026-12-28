/**
 * Frontend Implicit Frustration Signal Detector (Stage 6).
 *
 * Automatically detects 3 implicit user frustration patterns without requiring manual thumbs-down:
 * 1. Rapid rewrite / re-ask of a similar topic within 30 seconds
 * 2. >= 2 hard aborts within 60 seconds
 * 3. >= 2 error retries within 60 seconds
 */

export type FrustrationSignalKind =
  | "rapid_rewrite_reask"
  | "repeated_hard_abort"
  | "repeated_retry";

export interface FrustrationDetectionResult {
  readonly triggered: boolean;
  readonly signal?: FrustrationSignalKind;
  readonly traceId?: string;
  readonly reason?: string;
}

function tokenizeNormalized(text: string): Set<string> {
  const cleaned = text.trim().toLowerCase().replace(/\s+/g, " ");
  const out = new Set<string>();
  for (const w of cleaned.split(/[\s,.;:!?，。；：！？/\\()[\]{}]+/)) {
    if (w.length >= 2) out.add(w);
  }
  // Include character bigrams so CJK rewrites match accurately
  const compact = cleaned.replace(/\s+/g, "");
  for (let i = 0; i < compact.length - 1; i += 1) {
    out.add(compact.slice(i, i + 2));
  }
  return out;
}

export function computePromptSimilarity(a: string, b: string): number {
  const setA = tokenizeNormalized(a);
  const setB = tokenizeNormalized(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let intersection = 0;
  for (const tok of setA) {
    if (setB.has(tok)) intersection += 1;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

export interface FrustrationDetector {
  recordPrompt(prompt: string, traceId: string, nowMs?: number): FrustrationDetectionResult;
  recordAbort(traceId: string, nowMs?: number): FrustrationDetectionResult;
  recordRetry(traceId: string, nowMs?: number): FrustrationDetectionResult;
}

export function createFrustrationDetector(options?: {
  readonly rewriteWindowMs?: number;
  readonly burstWindowMs?: number;
  readonly similarityThreshold?: number;
}): FrustrationDetector {
  const rewriteWindowMs = options?.rewriteWindowMs ?? 30_000;
  const burstWindowMs = options?.burstWindowMs ?? 60_000;
  const similarityThreshold = options?.similarityThreshold ?? 0.4;

  let lastPrompt: { readonly text: string; readonly traceId: string; readonly atMs: number } | null = null;
  const abortTimestamps: number[] = [];
  const retryTimestamps: number[] = [];

  return {
    recordPrompt(prompt: string, traceId: string, nowMs = Date.now()): FrustrationDetectionResult {
      const prev = lastPrompt;
      lastPrompt = { text: prompt, traceId, atMs: nowMs };
      if (prev && nowMs - prev.atMs <= rewriteWindowMs) {
        const sim = computePromptSimilarity(prev.text, prompt);
        if (sim >= similarityThreshold) {
          return {
            triggered: true,
            signal: "rapid_rewrite_reask",
            traceId: prev.traceId || traceId,
            reason: `Rapid rewrite/re-ask within ${Math.round((nowMs - prev.atMs) / 1000)}s (similarity=${sim.toFixed(2)})`,
          };
        }
      }
      return { triggered: false };
    },

    recordAbort(traceId: string, nowMs = Date.now()): FrustrationDetectionResult {
      abortTimestamps.push(nowMs);
      while (abortTimestamps.length > 0 && nowMs - abortTimestamps[0]! > burstWindowMs) {
        abortTimestamps.shift();
      }
      if (abortTimestamps.length >= 2) {
        abortTimestamps.length = 0;
        return {
          triggered: true,
          signal: "repeated_hard_abort",
          traceId,
          reason: `User triggered >= 2 hard aborts within ${Math.round(burstWindowMs / 1000)}s`,
        };
      }
      return { triggered: false };
    },

    recordRetry(traceId: string, nowMs = Date.now()): FrustrationDetectionResult {
      retryTimestamps.push(nowMs);
      while (retryTimestamps.length > 0 && nowMs - retryTimestamps[0]! > burstWindowMs) {
        retryTimestamps.shift();
      }
      if (retryTimestamps.length >= 2) {
        retryTimestamps.length = 0;
        return {
          triggered: true,
          signal: "repeated_retry",
          traceId,
          reason: `User triggered >= 2 retries within ${Math.round(burstWindowMs / 1000)}s`,
        };
      }
      return { triggered: false };
    },
  };
}
