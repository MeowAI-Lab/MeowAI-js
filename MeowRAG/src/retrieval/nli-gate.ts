/**
 * Post-Citation Lightweight NLI Faithfulness & Entailment Gate (Stage 6B.2).
 *
 * Complements `VerbatimCitationGate`:
 * - `VerbatimCitationGate` proves that cited quotes exist verbatim in retrieved chunks.
 * - `HeuristicNLIGate` (with optional pluggable `NLIEntailmentProvider` for DeBERTa/BGE-NLI)
 *   verifies that the generated answer does NOT fabricate numbers/codes or flip negation polarity
 *   relative to the cited evidence.
 */

import { CitationVerificationError } from "../domain/errors.js";
import type { Citation, RetrievedEvidence } from "../domain/models.js";

export type NLILabel = "entailed" | "neutral" | "contradiction";

export interface NLIVerdict {
  readonly label: NLILabel;
  readonly confidence: number;
  readonly reason: string;
}

export interface NLIEntailmentProvider {
  verifyEntailment(premise: string, hypothesis: string): Promise<NLIVerdict>;
}

const INLINE_CIT_TAG_RE =
  /\[[A-Za-z0-9_.:/-]+#[A-Za-z0-9_.:/-]+\s*:\s*["“][^"”\n]{2,500}["”]\]|\[[A-Za-z0-9_.:/-]+\/[A-Za-z0-9_.:/-]+\]|\[\d{1,2}\]/g;
const PII_PLACEHOLDER_RE = /<[A-Z_]+_\d+>/g;
const LIST_MARKER_RE = /(?:^|\n)\s*\d+[.)、]\s*/g;
const QUANT_NUM_RE =
  /(?<![A-Za-z0-9_.-])(\d+(?:\.\d+)?)\s*(?:年|个月|月|天|日|小时|分钟|秒|元|万|亿|%|％|倍|次|件|台|套|米|厘米|毫米|kg|g|w|kw|v|a|hz|ms|mb|gb|tb|ops|years?|months?|days?|hours?|usd|cny)?(?![A-Za-z0-9_.-])/gi;
const EXACT_CODE_RE = /\b(?:[A-Z]{2,}(?:-[A-Z0-9]+)+)\b/g;

const NEGATION_RE =
  /(?:不支持|不保修|不允许|不可|不能|禁止|严禁|切勿|免责|不予|不含|不包括|无权|不得|\b(?:cannot|can't|not\s+supported|not\s+covered|prohibited|forbidden|excluded|does\s+not\s+(?:cover|support|allow))\b)/i;
const STRONG_AFFIRM_RE =
  /(?:免费保修|无条件|全额赔付|完全支持|允许|支持|保修|覆盖|包含|\b(?:unconditional|fully\s+covered|supported|allowed|covered|included)\b)/i;

function stripAnswerScaffolding(answer: string): string {
  return answer
    .replace(INLINE_CIT_TAG_RE, " ")
    .replace(PII_PLACEHOLDER_RE, " ")
    .replace(LIST_MARKER_RE, "\n")
    .normalize("NFKC")
    .trim();
}

function extractNumericTokens(text: string): Set<string> {
  const norm = text.normalize("NFKC");
  const out = new Set<string>();
  for (const m of norm.matchAll(QUANT_NUM_RE)) {
    let rawNum = m[1] ?? "";
    if (!rawNum) continue;
    if (rawNum.includes(".")) {
      rawNum = rawNum.replace(/0+$/, "").replace(/\.$/, "") || "0";
    }
    out.add(rawNum);
  }
  return out;
}

export class HeuristicNLIGate {
  private readonly provider: NLIEntailmentProvider | null;
  private readonly strictEntailment: boolean;
  private readonly checkNumericGrounding: boolean;
  private readonly checkPolarityFlip: boolean;

  public constructor(
    options: {
      provider?: NLIEntailmentProvider | null;
      strictEntailment?: boolean;
      checkNumericGrounding?: boolean;
      checkPolarityFlip?: boolean;
    } = {},
  ) {
    this.provider = options.provider ?? null;
    this.strictEntailment = options.strictEntailment ?? false;
    this.checkNumericGrounding = options.checkNumericGrounding ?? true;
    this.checkPolarityFlip = options.checkPolarityFlip ?? true;
  }

  public async verify(options: {
    answer: string;
    citations: readonly Citation[];
    evidencePool: ReadonlyMap<string, RetrievedEvidence> | Record<string, RetrievedEvidence>;
    piiPlaceholderMap?: Record<string, string> | null;
  }): Promise<NLIVerdict> {
    const isMap = options.evidencePool instanceof Map;
    const poolGet = (id: string): RetrievedEvidence | undefined => {
      if (isMap) {
        return (options.evidencePool as ReadonlyMap<string, RetrievedEvidence>).get(id);
      }
      const rec = options.evidencePool as Record<string, RetrievedEvidence>;
      return Object.hasOwn(rec, id) ? rec[id] : undefined;
    };
    const poolSize = isMap
      ? (options.evidencePool as ReadonlyMap<string, RetrievedEvidence>).size
      : Object.keys(options.evidencePool).length;

    if (options.citations.length === 0 || poolSize === 0) {
      return { label: "neutral", confidence: 0.5, reason: "no_citations_to_check" };
    }

    const citedChunks = options.citations
      .map((c) => poolGet(c.chunk_id)?.chunk)
      .filter((ch): ch is NonNullable<typeof ch> => ch !== undefined);

    if (citedChunks.length === 0) {
      return { label: "contradiction", confidence: 0.95, reason: "cited_chunks_missing" };
    }

    const premiseParts = citedChunks.map((ch) => ch.content);
    if (options.piiPlaceholderMap) {
      premiseParts.push(...Object.keys(options.piiPlaceholderMap));
      premiseParts.push(...Object.values(options.piiPlaceholderMap));
    }
    const premise = premiseParts.join("\n").normalize("NFKC");
    const cleanAnswer = stripAnswerScaffolding(options.answer);
    if (!cleanAnswer) {
      return { label: "entailed", confidence: 0.8, reason: "empty_assertion_body" };
    }

    // 1. Exact code & numeric grounding guard
    if (this.checkNumericGrounding) {
      const premiseCodes = new Set(
        Array.from(premise.matchAll(EXACT_CODE_RE), (m) => (m[0] ?? "").toUpperCase()),
      );
      const answerCodes = Array.from(
        cleanAnswer.matchAll(EXACT_CODE_RE),
        (m) => (m[0] ?? "").toUpperCase(),
      );
      for (const code of answerCodes) {
        if (!premiseCodes.has(code)) {
          return {
            label: "contradiction",
            confidence: 0.94,
            reason: `Ungrounded entity/error code '${code}' not present in cited evidence.`,
          };
        }
      }

      const premiseNums = extractNumericTokens(premise);
      const answerNums = extractNumericTokens(cleanAnswer);
      for (const num of answerNums) {
        if (!premiseNums.has(num)) {
          return {
            label: "contradiction",
            confidence: 0.92,
            reason: `Ungrounded numeric value '${num}' not present in cited evidence.`,
          };
        }
      }
    }

    // 2. Negation / polarity flip guard
    if (this.checkPolarityFlip) {
      const premiseHasNeg = NEGATION_RE.test(premise);
      const answerHasNeg = NEGATION_RE.test(cleanAnswer);
      if (premiseHasNeg && !answerHasNeg && STRONG_AFFIRM_RE.test(cleanAnswer)) {
        return {
          label: "contradiction",
          confidence: 0.88,
          reason: "Polarity flip: answer affirms a condition negated/prohibited by cited evidence.",
        };
      }
      if (answerHasNeg && !premiseHasNeg && STRONG_AFFIRM_RE.test(premise)) {
        return {
          label: "contradiction",
          confidence: 0.86,
          reason: "Polarity flip: answer negates a condition affirmed by cited evidence.",
        };
      }
    }

    // 3. Optional external/local async NLI entailment provider
    if (this.provider !== null) {
      return this.provider.verifyEntailment(premise, cleanAnswer);
    }

    return {
      label: "entailed",
      confidence: 0.85,
      reason: "numeric_and_polarity_faithfulness_verified",
    };
  }

  public async assertFaithful(options: {
    answer: string;
    citations: readonly Citation[];
    evidencePool: ReadonlyMap<string, RetrievedEvidence> | Record<string, RetrievedEvidence>;
    piiPlaceholderMap?: Record<string, string> | null;
  }): Promise<NLIVerdict> {
    const verdict = await this.verify(options);
    const failed =
      verdict.label === "contradiction" ||
      (this.strictEntailment && verdict.label !== "entailed");
    if (failed) {
      const err = new CitationVerificationError(
        `NLI faithfulness verification failed (${verdict.label}): ${verdict.reason}`,
        {
          recoverableHint:
            "Your answer contradicts or introduces ungrounded numbers/polarity beyond the cited " +
            "evidence. State only facts strictly entailed by the verbatim source text.",
        },
      );
      (err as { code: string }).code = "NLI_ENTAILMENT_FAILED";
      throw err;
    }
    return verdict;
  }
}
