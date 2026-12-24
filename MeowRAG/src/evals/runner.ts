/**
 * Unified Offline Golden Dataset Evaluation Runner & RAGAS JSONL Exporter (Stage 7D).
 */

import fs from "node:fs";
import path from "node:path";

import { RequestContext } from "../domain/context.js";
import type { ServiceContainer } from "../transports/container.js";
import { classifyFailureP01P12, type FaultCode } from "./diagnostics.js";
import {
  answerRelevanceScore,
  contextPrecisionScore,
  evaluateKeepRevertRatchet,
  evaluateRgbRobustness,
  faithfulnessScore,
  meanConfidenceInterval,
  mrr,
  ndcgAtK,
  precisionAtK,
  recallAtK,
  wilsonConfidenceInterval,
  type RGBCaseResult,
  type RGBCategory,
} from "./metrics.js";

export interface GoldenEvalCase {
  readonly id: string;
  readonly question: string;
  readonly expected_doc_ids?: readonly string[];
  readonly expected_keywords?: readonly string[];
  readonly ground_truths?: readonly string[];
  readonly expected_refusal?: boolean;
  readonly rgb_category?: RGBCategory | null;
  readonly tenant_id?: string;
  readonly acl_roles?: readonly string[];
}

export interface GoldenCaseOutcome {
  readonly case_id: string;
  readonly question: string;
  readonly answer: string;
  readonly refused: boolean;
  readonly passed: boolean;
  readonly recall_at_k: number;
  readonly precision_at_k: number;
  readonly mrr: number;
  readonly ndcg_at_k: number;
  readonly faithfulness: number;
  readonly answer_relevance: number;
  readonly context_precision: number;
  readonly cost_usd: number;
  readonly fault_code: FaultCode | null;
  readonly ragas_record: Record<string, unknown>;
}

export interface GoldenEvalReport {
  readonly total_cases: number;
  readonly passed_cases: number;
  readonly pass_rate: number;
  readonly pass_rate_ci_95: { mean: number; lower: number; upper: number };
  readonly retrieval_metrics: Record<string, number>;
  readonly rag_triad: Record<string, { mean: number; lower: number; upper: number }>;
  readonly rgb_robustness: Record<string, number>;
  readonly fault_distribution_p01_p12: Record<string, number>;
  readonly avg_cost_per_task: number;
  readonly ratchet_decision: "KEEP" | "REVERT" | "NO_BASELINE";
  readonly outcomes: readonly GoldenCaseOutcome[];
}

export function loadGoldenDataset(filePath: string): GoldenEvalCase[] {
  const raw = fs.readFileSync(filePath, "utf8");
  const cases: GoldenEvalCase[] = [];
  const lines = raw.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const stripped = lines[i]!.trim();
    if (!stripped) continue;
    const parsed = JSON.parse(stripped) as Record<string, unknown>;
    cases.push({
      id: typeof parsed["id"] === "string" && parsed["id"].trim() ? parsed["id"] : `case_${String(i + 1).padStart(4, "0")}`,
      question: String(parsed["question"] ?? ""),
      expected_doc_ids: Array.isArray(parsed["expected_doc_ids"])
        ? parsed["expected_doc_ids"].map(String)
        : [],
      expected_keywords: Array.isArray(parsed["expected_keywords"])
        ? parsed["expected_keywords"].map(String)
        : [],
      ground_truths: Array.isArray(parsed["ground_truths"])
        ? parsed["ground_truths"].map(String)
        : [],
      expected_refusal: Boolean(parsed["expected_refusal"]),
      rgb_category: (parsed["rgb_category"] as RGBCategory | null | undefined) ?? null,
      tenant_id: typeof parsed["tenant_id"] === "string" ? parsed["tenant_id"] : "tenant_default",
      acl_roles: Array.isArray(parsed["acl_roles"])
        ? parsed["acl_roles"].map(String)
        : ["public"],
    });
  }
  return cases;
}

export function exportRagasJsonl(report: GoldenEvalReport, outputPath: string): number {
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  const lines = report.outcomes.map((o) => JSON.stringify(o.ragas_record));
  fs.writeFileSync(outputPath, lines.join("\n") + (lines.length > 0 ? "\n" : ""), "utf8");
  return report.outcomes.length;
}

export async function runGoldenEvaluation(
  container: ServiceContainer,
  cases: readonly GoldenEvalCase[],
  options: {
    topK?: number;
    baselinePassRate?: number | null;
    baselineCostPerTask?: number | null;
  } = {},
): Promise<GoldenEvalReport> {
  const topK = Math.max(1, Math.trunc(options.topK ?? 5));
  const outcomes: GoldenCaseOutcome[] = [];
  const rgbResults: RGBCaseResult[] = [];
  const faultCounts: Record<string, number> = {};

  for (const c of cases) {
    const ctx = new RequestContext({
      tenant_id: c.tenant_id ?? "tenant_default",
      user_id: "eval_runner",
      acl_roles: c.acl_roles && c.acl_roles.length > 0 ? [...c.acl_roles] : ["public"],
    });
    const resp = await container.executeQuery(ctx, {
      question: c.question,
      mode: "auto",
      top_k: topK,
      category_filter: null,
      metadata_filter: null,
    });

    const ledger = resp.retrieval_ledger ?? {};
    const reranked = Array.isArray(ledger["reranked"]) ? ledger["reranked"] : [];
    const retrievedDocIds: string[] = [];
    for (const item of reranked) {
      if (item && typeof item === "object" && (item as Record<string, unknown>)["doc_id"]) {
        const dId = String((item as Record<string, unknown>)["doc_id"]);
        if (!retrievedDocIds.includes(dId)) retrievedDocIds.push(dId);
      }
    }
    for (const cit of resp.citations) {
      if (!retrievedDocIds.includes(cit.doc_id)) retrievedDocIds.push(cit.doc_id);
    }

    const contexts = resp.citations.map((cit) => cit.verbatim_quote);
    const expectedDocs = c.expected_doc_ids ?? [];
    const expectedKws = c.expected_keywords ?? [];
    const groundTruths = c.ground_truths ?? [];
    const relevantSet = new Set(expectedDocs);

    const rAtK =
      relevantSet.size > 0
        ? recallAtK(retrievedDocIds, relevantSet, topK)
        : c.expected_refusal
          ? 1.0
          : 0.0;
    const pAtK = relevantSet.size > 0 ? precisionAtK(retrievedDocIds, relevantSet, topK) : 0.0;
    const mrrVal = relevantSet.size > 0 ? mrr(retrievedDocIds, relevantSet) : 0.0;
    const ndcgVal = relevantSet.size > 0 ? ndcgAtK(retrievedDocIds, relevantSet, topK) : 0.0;

    const faith = !resp.refused
      ? faithfulnessScore(resp.answer, contexts).score
      : c.expected_refusal
        ? 1.0
        : 0.0;
    const ansRel = answerRelevanceScore(c.question, resp.answer, { refused: resp.refused }).score;
    const refKws = expectedKws.length > 0 ? expectedKws : groundTruths;
    const ctxPrec =
      contexts.length > 0 && refKws.length > 0
        ? contextPrecisionScore(contexts, { referenceKeywords: refKws }).score
        : contexts.length > 0 && refKws.length === 0
          ? 1.0
          : 0.0;

    let passed: boolean;
    if (c.expected_refusal) {
      passed = resp.refused;
    } else {
      const kwOk =
        expectedKws.length > 0
          ? expectedKws.every((kw) => resp.answer.toLowerCase().includes(kw.toLowerCase()))
          : true;
      const docOk = relevantSet.size > 0 ? rAtK > 0.0 : true;
      passed = !resp.refused && docOk && kwOk && faith >= 0.7;
    }

    if (c.rgb_category) {
      rgbResults.push({ category: c.rgb_category, passed });
    }

    let faultCode: FaultCode | null = null;
    if (!passed) {
      const diag = classifyFailureP01P12({
        question: c.question,
        expected_doc_ids: expectedDocs,
        refused: resp.refused,
        refusal_reason: resp.refusal_reason,
        turns_used: resp.turns_used,
        faithfulness: faith,
        retrieval_ledger: ledger,
      });
      faultCode = diag.code;
      faultCounts[diag.code] = (faultCounts[diag.code] ?? 0) + 1;
    }

    const parsedCost = Number(resp.cost_usd_exact);
    const costVal = Number.isFinite(parsedCost) ? parsedCost : 0.0;

    outcomes.push({
      case_id: c.id,
      question: c.question,
      answer: resp.answer,
      refused: resp.refused,
      passed,
      recall_at_k: Number(rAtK.toFixed(4)),
      precision_at_k: Number(pAtK.toFixed(4)),
      mrr: Number(mrrVal.toFixed(4)),
      ndcg_at_k: Number(ndcgVal.toFixed(4)),
      faithfulness: Number(faith.toFixed(4)),
      answer_relevance: Number(ansRel.toFixed(4)),
      context_precision: Number(ctxPrec.toFixed(4)),
      cost_usd: costVal,
      fault_code: faultCode,
      ragas_record: {
        question: c.question,
        answer: resp.answer,
        contexts,
        ground_truths: groundTruths.length > 0 ? groundTruths : expectedKws,
      },
    });
  }

  const total = outcomes.length;
  const passedCnt = outcomes.filter((o) => o.passed).length;
  const passCi = wilsonConfidenceInterval(passedCnt, total);
  const faithCi = meanConfidenceInterval(outcomes.map((o) => o.faithfulness));
  const relCi = meanConfidenceInterval(outcomes.map((o) => o.answer_relevance));
  const ctxCi = meanConfidenceInterval(outcomes.map((o) => o.context_precision));
  const avg = (vals: number[]): number =>
    vals.length > 0 ? Number((vals.reduce((a, b) => a + b, 0) / vals.length).toFixed(4)) : 0.0;

  const avgCost =
    total > 0 ? Number((outcomes.reduce((a, o) => a + o.cost_usd, 0) / total).toFixed(6)) : 0.0;
  let ratchet: "KEEP" | "REVERT" | "NO_BASELINE" = "NO_BASELINE";
  if (options.baselinePassRate !== undefined && options.baselinePassRate !== null) {
    ratchet = evaluateKeepRevertRatchet({
      baselinePassPowK: options.baselinePassRate,
      candidatePassPowK: passCi.mean,
      baselineCostPerTask: options.baselineCostPerTask ?? 0.0,
      candidateCostPerTask: avgCost,
    });
  }

  return {
    total_cases: total,
    passed_cases: passedCnt,
    pass_rate: passCi.mean,
    pass_rate_ci_95: { mean: passCi.mean, lower: passCi.lower, upper: passCi.upper },
    retrieval_metrics: {
      [`recall_at_${topK}`]: avg(outcomes.map((o) => o.recall_at_k)),
      [`precision_at_${topK}`]: avg(outcomes.map((o) => o.precision_at_k)),
      mrr: avg(outcomes.map((o) => o.mrr)),
      [`ndcg_at_${topK}`]: avg(outcomes.map((o) => o.ndcg_at_k)),
    },
    rag_triad: {
      faithfulness: { mean: faithCi.mean, lower: faithCi.lower, upper: faithCi.upper },
      answer_relevance: { mean: relCi.mean, lower: relCi.lower, upper: relCi.upper },
      context_precision: { mean: ctxCi.mean, lower: ctxCi.lower, upper: ctxCi.upper },
    },
    rgb_robustness: evaluateRgbRobustness(rgbResults),
    fault_distribution_p01_p12: faultCounts,
    avg_cost_per_task: avgCost,
    ratchet_decision: ratchet,
    outcomes,
  };
}
