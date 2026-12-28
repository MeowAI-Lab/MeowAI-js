/**
 * Engine 3: 7-Stage Pre-Router, FTS5 Strong-Signal Short-Circuit, Calibration, Escalation & Loop-Free Micro-Pipelines.
 */

import { DatabaseSync } from "node:sqlite";

import { buildCjkSearchTokens } from "@meowai/core";

import { ModelRefusalError, TerminalBusinessError } from "../../domain/errors.js";
import {
  type Principal,
  type RouteDecision,
  RouteTarget,
} from "../../domain/models.js";
import { sniffMimeType } from "../ingress/document-gate.js";
import { sanitizeIngressText } from "../ingress/sanitizer.js";
import {
  type CalibrationFeedbackStore,
  type ReviewFeedbackItem,
  TemperatureScaler,
} from "../system1/calibration.js";
import type { System1DecisionClient } from "../system1/primitives.js";
import {
  type EmbeddingFn,
  type EncoderClassifierProtocol,
  SemanticPrototypeRouter,
} from "../system1/tiers.js";
import type { RemoteMeowWikiProbeAdapter } from "./wiki-probe-adapter.js";

function ftsTokenize(text: string): string {
  return buildCjkSearchTokens(text, { includeUnigrams: true });
}

export class Fts5StrongSignalIndex {
  private readonly conn: DatabaseSync;
  private closed = false;

  public constructor() {
    this.conn = new DatabaseSync(":memory:");
    this.conn.exec(
      "CREATE VIRTUAL TABLE faq_fts USING fts5(doc_id UNINDEXED, tenant_id UNINDEXED, category UNINDEXED, answer UNINDEXED, tokens)",
    );
  }

  public addFaq(options: {
    docId: string;
    tenantId: string;
    category: string;
    question: string;
    answer: string;
  }): void {
    this.conn
      .prepare(
        "INSERT INTO faq_fts(doc_id, tenant_id, category, answer, tokens) VALUES (?, ?, ?, ?, ?)",
      )
      .run(
        options.docId,
        options.tenantId,
        options.category,
        options.answer,
        ftsTokenize(options.question),
      );
  }

  public searchStrongSignal(options: {
    tenantId: string;
    query: string;
    topThreshold?: number;
    gapThreshold?: number;
  }): Record<string, unknown> | null {
    const topThreshold = options.topThreshold ?? 0.85;
    const gapThreshold = options.gapThreshold ?? 0.15;
    const toks = ftsTokenize(options.query)
      .split(" ")
      .filter((t) => t.length > 0);
    if (toks.length === 0) {
      return null;
    }
    const uniqueToks = [...new Set(toks)];
    const matchExpr = uniqueToks.map((t) => `"${t}"`).join(" OR ");
    const rows = this.conn
      .prepare(
        "SELECT doc_id, category, answer, bm25(faq_fts) AS rank, tokens FROM faq_fts " +
          "WHERE tenant_id = ? AND faq_fts MATCH ? ORDER BY rank LIMIT 5",
      )
      .all(options.tenantId, matchExpr) as Array<Record<string, unknown>>;

    if (rows.length === 0) {
      return null;
    }

    const qSet = new Set(toks);
    const scored: Array<[number, string, string, string]> = [];
    for (const row of rows) {
      const dSet = new Set(
        String(row["tokens"] ?? "")
          .split(" ")
          .filter(Boolean),
      );
      let inter = 0;
      for (const tok of qSet) {
        if (dSet.has(tok)) inter += 1;
      }
      const unionSize = qSet.size + dSet.size - inter;
      const cov = inter / Math.max(1, qSet.size);
      const jac = inter / Math.max(1, unionSize);
      const score = Number((0.65 * cov + 0.35 * jac).toFixed(4));
      scored.push([score, String(row["doc_id"]), String(row["category"]), String(row["answer"])]);
    }
    scored.sort((a, b) => b[0] - a[0]);
    const [topScore, docId, cat, ans] = scored[0]!;
    const secondScore = scored.length > 1 ? scored[1]![0] : 0.0;
    const gap = Number((topScore - secondScore).toFixed(4));
    if (topScore >= topThreshold && gap >= gapThreshold) {
      return { doc_id: docId, category: cat, answer: ans, score: topScore, gap };
    }
    return null;
  }

  public close(): void {
    if (!this.closed) {
      this.closed = true;
      this.conn.close();
    }
  }
}

export interface RuleRouteSpec {
  readonly rule_id: string;
  readonly pattern: RegExp;
  readonly category: string;
  readonly target: RouteTarget;
  readonly direct_payload?: Record<string, unknown> | null;
}

export interface RouterAuditMetrics {
  total_routed: number;
  zero_llm_hits: number;
  false_non_escalations: number;
  false_escalations: number;
}

export class SevenStagePreRouter {
  private readonly rules: readonly RuleRouteSpec[];
  private readonly fts: Fts5StrongSignalIndex | null;
  private readonly wikiProbe: RemoteMeowWikiProbeAdapter | null;
  private readonly prototypes: Record<string, readonly string[]>;
  private readonly semanticRouter: SemanticPrototypeRouter | null;
  private readonly encoderClassifier: EncoderClassifierProtocol | null;
  private readonly encoderScaler: TemperatureScaler;
  private readonly catMap: Record<string, RouteTarget>;
  public readonly decision_client: System1DecisionClient | null;
  public readonly cascade_decision_client: System1DecisionClient | null;
  public readonly feedback_store: CalibrationFeedbackStore | null;
  public readonly high_conf_threshold: number;
  public readonly low_conf_threshold: number;
  public readonly conflict_margin_threshold: number;
  public readonly metrics: RouterAuditMetrics = {
    total_routed: 0,
    zero_llm_hits: 0,
    false_non_escalations: 0,
    false_escalations: 0,
  };

  public constructor(
    options: {
      rules?: readonly RuleRouteSpec[];
      ftsIndex?: Fts5StrongSignalIndex | null;
      wikiProbeAdapter?: RemoteMeowWikiProbeAdapter | null;
      prototypeLexicon?: Record<string, readonly string[]> | null;
      embeddingFn?: EmbeddingFn | null;
      encoderClassifier?: EncoderClassifierProtocol | null;
      encoderScaler?: TemperatureScaler | null;
      categoryToTarget?: Record<string, RouteTarget> | null;
      decisionClient?: System1DecisionClient | null;
      cascadeDecisionClient?: System1DecisionClient | null;
      feedbackStore?: CalibrationFeedbackStore | null;
      highConfThreshold?: number;
      lowConfThreshold?: number;
      conflictMarginThreshold?: number;
    } = {},
  ) {
    this.rules = Object.freeze([...(options.rules ?? [])]);
    this.fts = options.ftsIndex ?? null;
    this.wikiProbe = options.wikiProbeAdapter ?? null;
    this.prototypes = { ...(options.prototypeLexicon ?? {}) };
    this.high_conf_threshold = options.highConfThreshold ?? 0.7;
    this.low_conf_threshold = options.lowConfThreshold ?? 0.4;
    this.conflict_margin_threshold = options.conflictMarginThreshold ?? 0.15;
    this.semanticRouter =
      Object.keys(this.prototypes).length > 0
        ? new SemanticPrototypeRouter(this.prototypes, {
            embeddingFn: options.embeddingFn ?? null,
            hitThreshold: 0.75,
            conflictMargin: this.conflict_margin_threshold,
          })
        : null;
    this.encoderClassifier = options.encoderClassifier ?? null;
    this.encoderScaler = options.encoderScaler ?? new TemperatureScaler(1.0);
    this.catMap = { ...(options.categoryToTarget ?? {}) };
    this.decision_client = options.decisionClient ?? null;
    this.cascade_decision_client = options.cascadeDecisionClient ?? null;
    this.feedback_store = options.feedbackStore ?? null;
  }

  public static strictProductionThresholds(): readonly [number, number, number] {
    return [0.9, 0.4, 0.15] as const;
  }

  public recordHumanOutcome(
    caseId: string,
    options: { goldLabel: string; shouldHaveEscalated?: boolean | null },
  ): ReviewFeedbackItem {
    if (this.feedback_store === null) {
      throw new TerminalBusinessError(
        "No CalibrationFeedbackStore configured on SevenStagePreRouter.",
        { errorCode: "FEEDBACK_STORE_NOT_CONFIGURED" },
      );
    }
    const [item, falseNonEsc, falseEsc] = this.feedback_store.recordHumanVerdict(caseId, options);
    if (falseNonEsc) this.metrics.false_non_escalations += 1;
    if (falseEsc) this.metrics.false_escalations += 1;
    return item;
  }

  private maybeRecordFeedback(params: {
    principal: Principal;
    text: string;
    predictedLabel: string;
    predictedTarget: RouteTarget;
    calibratedProbability: number;
    marginTop2: number;
    probabilities: Readonly<Record<string, number>>;
    stageResolved: string;
    reason: string;
    escalated: boolean;
  }): string | null {
    if (this.feedback_store === null) return null;
    return this.feedback_store.enqueueReview({
      tenantId: params.principal.tenant_id,
      text: params.text,
      predictedLabel: params.predictedLabel,
      predictedTarget: params.predictedTarget,
      calibratedProbability: params.calibratedProbability,
      marginTop2: params.marginTop2,
      probabilities: params.probabilities,
      stageResolved: params.stageResolved,
      reason: params.reason,
      escalated: params.escalated,
    });
  }

  public close(): void {
    this.fts?.close();
  }

  public async route(options: {
    text: string;
    principal: Principal;
    mimeType?: string;
    rawBytes?: Buffer | Uint8Array | null;
    allowedCategories?: readonly string[];
    traceparent?: string | null;
  }): Promise<RouteDecision> {
    this.metrics.total_routed += 1;
    // Stage-1 Hygiene: strip zero-width/BiDi/Tag chars & NFKC normalize so obfuscation cannot bypass L0/L1!
    const stripped = sanitizeIngressText(options.text).trim();
    const mimeType =
      options.rawBytes !== undefined && options.rawBytes !== null
        ? sniffMimeType(options.rawBytes, { declaredMime: options.mimeType ?? "text/plain" })
        : ((options.mimeType ?? "text/plain").split(";")[0] ?? "").trim().toLowerCase();

    // Stage 0: Deterministic MIME & Regex Rule Pre-Router
    if (mimeType.startsWith("image/") || mimeType === "application/pdf") {
      this.metrics.zero_llm_hits += 1;
      return Object.freeze({
        target: RouteTarget.DIRECT_ANSWER,
        stage_resolved: "L0_mime_router",
        category: "document_extraction",
        calibrated_confidence: 1.0,
        margin_top2: 1.0,
        reason: `Routed directly to deterministic-first extraction pipeline for MIME '${mimeType}'.`,
        model_tier: "deterministic",
        effort: "none",
        direct_payload: null,
        requires_clarification: false,
        escalation: null,
      });
    }

    for (const rule of this.rules) {
      if (rule.pattern.test(stripped)) {
        this.metrics.zero_llm_hits += 1;
        return Object.freeze({
          target: rule.target,
          stage_resolved: `L0_rule:${rule.rule_id}`,
          category: rule.category,
          calibrated_confidence: 1.0,
          margin_top2: 1.0,
          reason: `Matched deterministic rule '${rule.rule_id}'.`,
          model_tier: "deterministic",
          effort: "none",
          direct_payload: rule.direct_payload ?? null,
          requires_clarification: false,
          escalation: null,
        });
      }
    }

    // Stage 1: Exact FAQ / FTS5 BM25 Strong-Signal Short-Circuit
    if (this.fts !== null) {
      const hit = this.fts.searchStrongSignal({
        tenantId: options.principal.tenant_id,
        query: stripped,
      });
      if (hit !== null) {
        this.metrics.zero_llm_hits += 1;
        return Object.freeze({
          target: RouteTarget.DIRECT_ANSWER,
          stage_resolved: "L1_fts5_strong_signal",
          category: String(hit["category"]),
          calibrated_confidence: Number(hit["score"]),
          margin_top2: Number(hit["gap"]),
          reason: `QMD-style FTS5 strong-signal short-circuit (score=${String(hit["score"])}, gap=${String(hit["gap"])}).`,
          model_tier: "zero_llm_fts5",
          effort: "none",
          direct_payload: { doc_id: hit["doc_id"], answer: hit["answer"] },
          requires_clarification: false,
          escalation: null,
        });
      }
    }

    // Stage 1b: Optional Standalone MeowWiki 0-LLM `/v1/wiki/probe`
    if (this.wikiProbe !== null) {
      const wikiDecision = await this.wikiProbe.evaluateRoute({
        principal: options.principal,
        query: stripped,
        traceparent: options.traceparent ?? null,
      });
      if (wikiDecision !== null) {
        this.metrics.zero_llm_hits += 1;
        return wikiDecision;
      }
    }

    // Stage 2a: Tier-1 Fast Dense Embedding / Lexical Prototype Router (0 LLM)
    if (this.semanticRouter !== null) {
      const semMatch = await this.semanticRouter.score(stripped);
      if (semMatch !== null && semMatch.passed_gate) {
        this.metrics.zero_llm_hits += 1;
        const tgt = this.catMap[semMatch.category] ?? RouteTarget.MEOWRAG;
        const stageName =
          semMatch.tier_used === "semantic_embedding"
            ? "L2_semantic_embedding_router"
            : "L2_prototype_router";
        return Object.freeze({
          target: tgt,
          stage_resolved: stageName,
          category: semMatch.category,
          calibrated_confidence: semMatch.score,
          margin_top2: semMatch.margin_top2,
          reason: `Semantic router (${semMatch.tier_used}) hit '${semMatch.category}' (score=${semMatch.score}, margin=${semMatch.margin_top2}).`,
          model_tier: semMatch.tier_used,
          effort: "none",
          direct_payload: null,
          requires_clarification: false,
          escalation: null,
          top_candidates: semMatch.top_candidates,
        });
      }
    }

    // Stage 2b: Tier-2 Encoder-Only Small Model (BERT / DeBERTa + ONNX / TensorRT, 0 LLM)
    if (this.encoderClassifier !== null) {
      const catsEnc =
        options.allowedCategories && options.allowedCategories.length > 0
          ? [...options.allowedCategories]
          : Object.keys(this.catMap);
      const pred = await this.encoderClassifier.classify(stripped, { labels: catsEnc });
      if (Object.keys(pred.probabilities).length > 0) {
        const calEnc = this.encoderScaler.calibrateProbs(pred.probabilities);
        const rankedEnc = Object.entries(calEnc).sort((a, b) => b[1] - a[1]);
        const [topC, topP] = rankedEnc[0]!;
        const secP = rankedEnc.length > 1 ? rankedEnc[1]![1] : 0.0;
        const encMargin = Number((topP - secP).toFixed(6));
        const encCands = Object.freeze(
          rankedEnc.slice(0, 3).map(([c, p]) => [c, Number(p.toFixed(6))] as const),
        );
        if (topP >= this.high_conf_threshold && encMargin >= this.conflict_margin_threshold) {
          this.metrics.zero_llm_hits += 1;
          const tgt = this.catMap[topC] ?? RouteTarget.MEOWRAG;
          const effEnc =
            tgt === RouteTarget.MEOWHARNESS
              ? "high"
              : tgt === RouteTarget.MEOWFLOW
                ? "low"
                : "none";
          const fbId = this.maybeRecordFeedback({
            principal: options.principal,
            text: stripped,
            predictedLabel: topC,
            predictedTarget: tgt,
            calibratedProbability: topP,
            marginTop2: encMargin,
            probabilities: calEnc,
            stageResolved: "L2b_encoder_classifier",
            reason: `Encoder classifier '${pred.model_id}' high-confidence hit.`,
            escalated: false,
          });
          return Object.freeze({
            target: tgt,
            stage_resolved: "L2b_encoder_classifier",
            category: topC,
            calibrated_confidence: Number(topP.toFixed(6)),
            margin_top2: encMargin,
            reason: `Tier-2 encoder '${pred.model_id}' hit '${topC}' (cal=${topP.toFixed(3)}, margin=${encMargin.toFixed(3)}, latency_ms=${pred.latency_ms}).`,
            model_tier: pred.model_id,
            effort: effEnc,
            direct_payload: null,
            requires_clarification: false,
            escalation: null,
            top_candidates: encCands,
            feedback_case_id: fbId,
          });
        }
        if (this.decision_client === null) {
          if (topP < this.low_conf_threshold) {
            const fbId = this.maybeRecordFeedback({
              principal: options.principal,
              text: stripped,
              predictedLabel: "insufficient_evidence",
              predictedTarget: RouteTarget.HUMAN_REVIEW,
              calibratedProbability: topP,
              marginTop2: encMargin,
              probabilities: calEnc,
              stageResolved: "L2b_encoder_low_conf_escalate",
              reason: "Encoder calibrated probability below floor.",
              escalated: true,
            });
            return Object.freeze({
              target: RouteTarget.HUMAN_REVIEW,
              stage_resolved: "L2b_encoder_low_conf_escalate",
              category: "insufficient_evidence",
              calibrated_confidence: Number(topP.toFixed(6)),
              margin_top2: encMargin,
              reason: `Encoder confidence ${topP.toFixed(3)} below floor; escalating to human review.`,
              model_tier: pred.model_id,
              effort: "none",
              direct_payload: null,
              requires_clarification: false,
              top_candidates: encCands,
              feedback_case_id: fbId,
              escalation: Object.freeze({
                verified_facts: Object.freeze([
                  `tenant=${options.principal.tenant_id}`,
                  `encoder_prob=${topP.toFixed(3)}`,
                ]),
                blocker: "Tier-2 encoder below safe routing threshold.",
                options: Object.freeze([
                  "Route to MeowFlow workflow",
                  "Assign to human specialist",
                ] as const),
                anonymized: true,
              }),
            });
          }
          const fbId = this.maybeRecordFeedback({
            principal: options.principal,
            text: stripped,
            predictedLabel: topC,
            predictedTarget: RouteTarget.MEOWFLOW,
            calibratedProbability: topP,
            marginTop2: encMargin,
            probabilities: calEnc,
            stageResolved: "L2b_encoder_conflict_or_medium_band",
            reason: "Encoder conflict/medium confidence band.",
            escalated: true,
          });
          return Object.freeze({
            target: RouteTarget.MEOWFLOW,
            stage_resolved: "L2b_encoder_conflict_or_medium_band",
            category: topC,
            calibrated_confidence: Number(topP.toFixed(6)),
            margin_top2: encMargin,
            reason: `Encoder conflict/medium band (cal=${topP.toFixed(3)}, margin=${encMargin.toFixed(3)}).`,
            model_tier: pred.model_id,
            effort: "low",
            direct_payload: null,
            requires_clarification: encMargin < this.conflict_margin_threshold,
            escalation: null,
            top_candidates: encCands,
            feedback_case_id: fbId,
          });
        }
      }
    }

    // Stage 3: System-1 Non-Generative Decision Model + Temperature Scaling + Conflict Gate + Cascade
    if (this.decision_client !== null) {
      const cats =
        options.allowedCategories && options.allowedCategories.length > 0
          ? [...options.allowedCategories]
          : Object.keys(this.catMap).length > 0
            ? Object.keys(this.catMap)
            : ["faq", "workflow", "debug"];
      let verdict;
      try {
        verdict = await this.decision_client.decideChoiceViaLogprobs({
          stateText: stripped,
          options: cats,
          abstainLabel: "insufficient_evidence",
          minConfidence: this.low_conf_threshold,
          minMargin: 0.0,
          tenantId: options.principal.tenant_id,
        });
      } catch (err) {
        if (err instanceof ModelRefusalError) {
          const fbId = this.maybeRecordFeedback({
            principal: options.principal,
            text: stripped,
            predictedLabel: "insufficient_evidence",
            predictedTarget: RouteTarget.HUMAN_REVIEW,
            calibratedProbability: 0.0,
            marginTop2: 0.0,
            probabilities: {},
            stageResolved: "L3_system1_refusal_escalate",
            reason: `Model refusal: ${err.refusal_reason}`,
            escalated: true,
          });
          return Object.freeze({
            target: RouteTarget.HUMAN_REVIEW,
            stage_resolved: "L3_system1_refusal_escalate",
            category: "insufficient_evidence",
            calibrated_confidence: 0.0,
            margin_top2: 0.0,
            reason: `System-1 decision refused (${err.refusal_reason}); safely escalating to human_review.`,
            model_tier: this.decision_client.model,
            effort: "none",
            direct_payload: null,
            requires_clarification: false,
            feedback_case_id: fbId,
            escalation: Object.freeze({
              verified_facts: Object.freeze([
                `tenant=${options.principal.tenant_id}`,
                `refusal_reason=${err.refusal_reason}`,
              ]),
              blocker: "System-1 decision model returned refusal or content filter.",
              options: Object.freeze([
                "Escalate to human specialist",
                "Request user rephrasing",
              ] as const),
              anonymized: true,
            }),
          });
        }
        throw err;
      }

      let calP = verdict.calibrated_probability;
      let margin = verdict.margin_top2;
      let topCands = Object.freeze(
        Object.entries(verdict.probabilities)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 3)
          .map(([c, p]) => [c, p] as const),
      );

      if (verdict.label === "insufficient_evidence" || calP < this.low_conf_threshold) {
        const fbId = this.maybeRecordFeedback({
          principal: options.principal,
          text: stripped,
          predictedLabel: verdict.label,
          predictedTarget: RouteTarget.HUMAN_REVIEW,
          calibratedProbability: calP,
          marginTop2: margin,
          probabilities: verdict.probabilities,
          stageResolved: "L3_system1_low_conf_escalate",
          reason: "Calibrated confidence below floor or abstained.",
          escalated: true,
        });
        return Object.freeze({
          target: RouteTarget.HUMAN_REVIEW,
          stage_resolved: "L3_system1_low_conf_escalate",
          category: "insufficient_evidence",
          calibrated_confidence: calP,
          margin_top2: margin,
          reason: `Calibrated confidence ${calP.toFixed(3)} below floor or abstained; escalating to human.`,
          model_tier: verdict.model_used,
          effort: "none",
          direct_payload: null,
          requires_clarification: false,
          top_candidates: topCands,
          feedback_case_id: fbId,
          escalation: Object.freeze({
            verified_facts: Object.freeze([
              `tenant=${options.principal.tenant_id}`,
              `calibrated_prob=${calP.toFixed(3)}`,
            ]),
            blocker: "Ambiguous or out-of-distribution request below safe auto-routing threshold.",
            options: Object.freeze([
              "Route to MeowFlow support ticket workflow",
              "Assign directly to human specialist",
            ] as const),
            anonymized: true,
          }),
        });
      }

      if (margin < this.conflict_margin_threshold || calP < this.high_conf_threshold) {
        if (this.cascade_decision_client !== null) {
          let strongVerdict;
          try {
            strongVerdict = await this.cascade_decision_client.decideChoiceViaLogprobs({
              stateText: stripped,
              options: cats,
              abstainLabel: "insufficient_evidence",
              minConfidence: this.low_conf_threshold,
              minMargin: 0.0,
              tenantId: options.principal.tenant_id,
            });
          } catch (err) {
            if (err instanceof ModelRefusalError) {
              const fbId = this.maybeRecordFeedback({
                principal: options.principal,
                text: stripped,
                predictedLabel: "insufficient_evidence",
                predictedTarget: RouteTarget.HUMAN_REVIEW,
                calibratedProbability: 0.0,
                marginTop2: 0.0,
                probabilities: {},
                stageResolved: "L3b_cascade_refusal_escalate",
                reason: `Strong cascade refusal: ${err.refusal_reason}`,
                escalated: true,
              });
              return Object.freeze({
                target: RouteTarget.HUMAN_REVIEW,
                stage_resolved: "L3b_cascade_refusal_escalate",
                category: "insufficient_evidence",
                calibrated_confidence: 0.0,
                margin_top2: 0.0,
                reason: `Strong cascade refused (${err.refusal_reason}); escalating to human_review.`,
                model_tier: this.cascade_decision_client.model,
                effort: "none",
                direct_payload: null,
                requires_clarification: false,
                feedback_case_id: fbId,
                cascade_upgraded: true,
                escalation: Object.freeze({
                  verified_facts: Object.freeze([
                    `tenant=${options.principal.tenant_id}`,
                    `refusal_reason=${err.refusal_reason}`,
                  ]),
                  blocker: "Cascade strong classifier returned refusal.",
                  options: Object.freeze([
                    "Assign to human specialist",
                    "Ask user to clarify",
                  ] as const),
                  anonymized: true,
                }),
              });
            }
            throw err;
          }
          const sCal = strongVerdict.calibrated_probability;
          const sMargin = strongVerdict.margin_top2;
          const sCands = Object.freeze(
            Object.entries(strongVerdict.probabilities)
              .sort((a, b) => b[1] - a[1])
              .slice(0, 3)
              .map(([c, p]) => [c, p] as const),
          );
          if (strongVerdict.label === "insufficient_evidence" || sCal < this.low_conf_threshold) {
            const fbId = this.maybeRecordFeedback({
              principal: options.principal,
              text: stripped,
              predictedLabel: strongVerdict.label,
              predictedTarget: RouteTarget.HUMAN_REVIEW,
              calibratedProbability: sCal,
              marginTop2: sMargin,
              probabilities: strongVerdict.probabilities,
              stageResolved: "L3b_cascade_low_conf_escalate",
              reason: "Strong cascade below confidence floor.",
              escalated: true,
            });
            return Object.freeze({
              target: RouteTarget.HUMAN_REVIEW,
              stage_resolved: "L3b_cascade_low_conf_escalate",
              category: "insufficient_evidence",
              calibrated_confidence: sCal,
              margin_top2: sMargin,
              reason: `Cascade confidence ${sCal.toFixed(3)} below floor; escalating to human.`,
              model_tier: strongVerdict.model_used,
              effort: "none",
              direct_payload: null,
              requires_clarification: false,
              top_candidates: sCands,
              feedback_case_id: fbId,
              cascade_upgraded: true,
              escalation: Object.freeze({
                verified_facts: Object.freeze([
                  `tenant=${options.principal.tenant_id}`,
                  `cascade_prob=${sCal.toFixed(3)}`,
                ]),
                blocker: "Strong cascade classifier abstained.",
                options: Object.freeze([
                  "Route to MeowFlow support workflow",
                  "Assign directly to human specialist",
                ] as const),
                anonymized: true,
              }),
            });
          }
          if (sCal >= this.high_conf_threshold && sMargin >= this.conflict_margin_threshold) {
            const sTarget = this.catMap[strongVerdict.label] ?? RouteTarget.MEOWRAG;
            const sEffort =
              sTarget === RouteTarget.MEOWHARNESS
                ? "high"
                : sTarget === RouteTarget.MEOWFLOW
                  ? "low"
                  : "none";
            const fbId = this.maybeRecordFeedback({
              principal: options.principal,
              text: stripped,
              predictedLabel: strongVerdict.label,
              predictedTarget: sTarget,
              calibratedProbability: sCal,
              marginTop2: sMargin,
              probabilities: strongVerdict.probabilities,
              stageResolved: "L3b_system1_cascade_upgraded",
              reason: "Strong cascade resolved medium/conflict band.",
              escalated: false,
            });
            return Object.freeze({
              target: sTarget,
              stage_resolved: "L3b_system1_cascade_upgraded",
              category: strongVerdict.label,
              calibrated_confidence: sCal,
              margin_top2: sMargin,
              reason: `Medium-band cascade resolved '${strongVerdict.label}' (cal=${sCal.toFixed(3)}, margin=${sMargin.toFixed(3)}).`,
              model_tier: strongVerdict.model_used,
              effort: sEffort,
              direct_payload: null,
              requires_clarification: false,
              escalation: null,
              top_candidates: sCands,
              feedback_case_id: fbId,
              cascade_upgraded: true,
            });
          }
          calP = sCal;
          margin = sMargin;
          topCands = sCands;
          verdict = strongVerdict;
        }

        const fbId = this.maybeRecordFeedback({
          principal: options.principal,
          text: stripped,
          predictedLabel: verdict.label,
          predictedTarget: RouteTarget.MEOWFLOW,
          calibratedProbability: calP,
          marginTop2: margin,
          probabilities: verdict.probabilities,
          stageResolved: "L3_system1_conflict_or_medium_band",
          reason: "Conflict/medium band triggered clarification/MeowFlow.",
          escalated: true,
        });
        return Object.freeze({
          target: RouteTarget.MEOWFLOW,
          stage_resolved: "L3_system1_conflict_or_medium_band",
          category: verdict.label,
          calibrated_confidence: calP,
          margin_top2: margin,
          reason: `Conflict/medium band (cal=${calP.toFixed(3)}, margin=${margin.toFixed(3)}); triggering clarification/MeowFlow.`,
          model_tier: verdict.model_used,
          effort: "low",
          direct_payload: null,
          requires_clarification: true,
          escalation: null,
          top_candidates: topCands,
          feedback_case_id: fbId,
          cascade_upgraded: this.cascade_decision_client !== null,
        });
      }

      const target = this.catMap[verdict.label] ?? RouteTarget.MEOWRAG;
      const effort =
        target === RouteTarget.MEOWHARNESS
          ? "high"
          : target === RouteTarget.MEOWFLOW
            ? "low"
            : "none";
      const fbId = this.maybeRecordFeedback({
        principal: options.principal,
        text: stripped,
        predictedLabel: verdict.label,
        predictedTarget: target,
        calibratedProbability: calP,
        marginTop2: margin,
        probabilities: verdict.probabilities,
        stageResolved: "L3_system1_calibrated",
        reason: verdict.reason,
        escalated: false,
      });
      return Object.freeze({
        target,
        stage_resolved: "L3_system1_calibrated",
        category: verdict.label,
        calibrated_confidence: calP,
        margin_top2: margin,
        reason: verdict.reason,
        model_tier: verdict.model_used,
        effort,
        direct_payload: null,
        requires_clarification: false,
        escalation: null,
        top_candidates: topCands,
        feedback_case_id: fbId,
      });
    }

    return Object.freeze({
      target: RouteTarget.HUMAN_REVIEW,
      stage_resolved: "L6_default_safe_fallback",
      category: "unclassified",
      calibrated_confidence: 0.0,
      margin_top2: 0.0,
      reason: "No matching rule or System-1 backend configured; routing safely to human review.",
      model_tier: "none",
      effort: "none",
      direct_payload: null,
      requires_clarification: false,
      escalation: Object.freeze({
        verified_facts: Object.freeze([`tenant=${options.principal.tenant_id}`]),
        blocker: "No router stage resolved request.",
        options: Object.freeze(["Configure System-1 classifier", "Handle manually"] as const),
        anonymized: true,
      }),
    });
  }
}

export async function runVerifierCascade(options: {
  fastFn: () => Promise<Record<string, unknown>>;
  strongFn: () => Promise<Record<string, unknown>>;
  deterministicVerifier: (out: Record<string, unknown>) => [boolean, string];
  abstainOnDoubleFailure?: boolean;
}): Promise<[Record<string, unknown>, string, boolean]> {
  const fastOut = await options.fastFn();
  const [ok] = options.deterministicVerifier(fastOut);
  if (ok) {
    return [fastOut, "fast_tier", false];
  }
  const strongOut = await options.strongFn();
  const [ok2, reason2] = options.deterministicVerifier(strongOut);
  if (!ok2) {
    if (options.abstainOnDoubleFailure) {
      return [{}, "human_review_abstained", true];
    }
    throw new TerminalBusinessError(
      `Both fast and strong cascade tiers failed deterministic verification: ${reason2}`,
      { errorCode: "CASCADE_VERIFIER_FAILED" },
    );
  }
  return [strongOut, "strong_escalated", true];
}

export interface ParallelBranchSpec {
  readonly branch_id: string;
  readonly fn: () => Promise<unknown>;
  readonly required?: boolean;
}

export async function runParallelSectioning(
  branches: readonly ParallelBranchSpec[],
): Promise<Record<string, Record<string, unknown>>> {
  const raw = await Promise.all(
    branches.map(async (b): Promise<[string, unknown, unknown]> => {
      try {
        return [b.branch_id, await b.fn(), null];
      } catch (err) {
        return [b.branch_id, null, err];
      }
    }),
  );
  const specMap = new Map(branches.map((b) => [b.branch_id, b]));
  const results: Record<string, Record<string, unknown>> = {};
  for (const [bid, val, err] of raw) {
    if (err === null) {
      results[bid] = { status: "OK", data: val };
    } else if (specMap.get(bid)?.required ?? true) {
      throw new TerminalBusinessError(
        `Required parallel branch '${bid}' failed: ${String(err)}`,
        { errorCode: "REQUIRED_BRANCH_FAILED" },
      );
    } else {
      results[bid] = { status: "DEGRADED", data: null, error: String(err) };
    }
  }
  return results;
}

export async function runSelfConsistencyVote(options: {
  sampleFn: (idx: number, temperature: number) => Promise<string>;
  n?: number;
  temperature?: number;
}): Promise<Record<string, unknown>> {
  const n = options.n ?? 3;
  const temperature = options.temperature ?? 0.7;
  if (temperature <= 0.0) {
    throw new TerminalBusinessError(
      "Self-Consistency voting with temperature<=0.0 is forbidden (pure waste of N identical calls).",
      { errorCode: "ZERO_TEMP_VOTING_FORBIDDEN" },
    );
  }
  if (n < 2) {
    throw new TerminalBusinessError("Voting requires n >= 2 samples.", {
      errorCode: "INVALID_VOTE_N",
    });
  }
  const votes = await Promise.all(
    Array.from({ length: n }, (_, idx) => options.sampleFn(idx, temperature)),
  );
  const counts = new Map<string, number>();
  for (const v of votes) {
    counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
  const [winner, winCount] = sorted[0]!;
  return {
    winner,
    agreement_ratio: Number((winCount / n).toFixed(4)),
    votes,
    unanimous: winCount === n,
  };
}

export async function runTwoPhaseSkeptic(options: {
  items: readonly Record<string, unknown>[];
  verifyFn: (item: Record<string, unknown>) => Promise<Record<string, unknown>>;
  skepticFn: (item: Record<string, unknown>) => Promise<Record<string, unknown>>;
  suspiciousPredicate: (item: Record<string, unknown>) => boolean;
}): Promise<Array<Record<string, unknown>>> {
  const phase1 = await Promise.all(options.items.map((it) => options.verifyFn(it)));
  const final: Array<Record<string, unknown>> = [];
  for (const res of phase1) {
    if (options.suspiciousPredicate(res)) {
      final.push(await options.skepticFn(res));
    } else {
      final.push(res);
    }
  }
  return final;
}

export async function runSingleShotRagLookup(options: {
  query: string;
  principal: Principal;
  retrieverFn: (
    query: string,
    tenantId: string,
    roles: readonly string[],
  ) => Promise<Array<Record<string, unknown>>>;
  generatorFn: (
    query: string,
    hits: Array<Record<string, unknown>>,
  ) => Promise<Record<string, unknown>>;
  minPreflightScore?: number;
}): Promise<Record<string, unknown>> {
  const minScore = options.minPreflightScore ?? 0.55;
  const hits = await options.retrieverFn(
    options.query,
    options.principal.tenant_id,
    options.principal.roles,
  );
  const maxScore = hits.reduce((acc, h) => Math.max(acc, Number(h["score"] ?? 0.0)), 0.0);
  if (hits.length === 0 || maxScore < minScore) {
    return {
      answered: false,
      refusal_reason: "insufficient_evidence_preflight",
      llm_calls: 0,
      citations: [],
    };
  }
  const ans = await options.generatorFn(options.query, hits);
  const validChunks = new Map(hits.map((h) => [String(h["chunk_id"]), String(h["text"])]));
  const citations = Array.isArray(ans["citations"]) ? (ans["citations"] as unknown[]) : [];
  if (citations.length === 0) {
    return {
      answered: false,
      refusal_reason: "missing_citations",
      llm_calls: 1,
      citations: [],
    };
  }
  for (const rawCite of citations) {
    if (!rawCite || typeof rawCite !== "object" || Array.isArray(rawCite)) {
      return {
        answered: false,
        refusal_reason: "citation_grounding_failed:invalid_citation_element",
        llm_calls: 1,
        citations: [],
      };
    }
    const cite = rawCite as Record<string, unknown>;
    const cid = String(cite["chunk_id"] ?? "");
    const quote = typeof cite["quote"] === "string" ? cite["quote"] : "";
    const chunkText = validChunks.get(cid);
    if (chunkText === undefined || !quote.trim() || !chunkText.includes(quote)) {
      return {
        answered: false,
        refusal_reason: `citation_grounding_failed:${cid}`,
        llm_calls: 1,
        citations: [],
      };
    }
  }
  return {
    answered: true,
    answer: ans["answer"] ?? "",
    llm_calls: 1,
    citations,
  };
}
