/**
 * Engine 3: 7-Stage Pre-Router, FTS5 Strong-Signal Short-Circuit, Calibration, Escalation & Loop-Free Micro-Pipelines.
 */

import { DatabaseSync } from "node:sqlite";

import { TerminalBusinessError } from "../../domain/errors.js";
import {
  type Principal,
  type RouteDecision,
  RouteTarget,
} from "../../domain/models.js";
import type { System1DecisionClient } from "../structured/system1-primitives.js";
import type { RemoteMeowWikiProbeAdapter } from "./wiki-probe-adapter.js";

const WORD_OR_CJK_RE = /[a-z0-9_]+|[\u4e00-\u9fff]/gi;

function ftsTokenize(text: string): string {
  const raw = text.toLowerCase().match(WORD_OR_CJK_RE) ?? [];
  const out = [...raw];
  const cjk = raw.filter((t) => t.length === 1 && t >= "\u4e00" && t <= "\u9fff");
  for (let i = 0; i < cjk.length - 1; i += 1) {
    out.push(cjk[i]! + cjk[i + 1]!);
  }
  return out.join(" ");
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
  private readonly catMap: Record<string, RouteTarget>;
  public readonly decision_client: System1DecisionClient | null;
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
      categoryToTarget?: Record<string, RouteTarget> | null;
      decisionClient?: System1DecisionClient | null;
      highConfThreshold?: number;
      lowConfThreshold?: number;
      conflictMarginThreshold?: number;
    } = {},
  ) {
    this.rules = Object.freeze([...(options.rules ?? [])]);
    this.fts = options.ftsIndex ?? null;
    this.wikiProbe = options.wikiProbeAdapter ?? null;
    this.prototypes = { ...(options.prototypeLexicon ?? {}) };
    this.catMap = { ...(options.categoryToTarget ?? {}) };
    this.decision_client = options.decisionClient ?? null;
    this.high_conf_threshold = options.highConfThreshold ?? 0.7;
    this.low_conf_threshold = options.lowConfThreshold ?? 0.4;
    this.conflict_margin_threshold = options.conflictMarginThreshold ?? 0.15;
  }

  public close(): void {
    this.fts?.close();
  }

  public async route(options: {
    text: string;
    principal: Principal;
    mimeType?: string;
    allowedCategories?: readonly string[];
    traceparent?: string | null;
  }): Promise<RouteDecision> {
    this.metrics.total_routed += 1;
    const stripped = options.text.trim();
    const mimeType = ((options.mimeType ?? "text/plain").split(";")[0] ?? "").trim().toLowerCase();

    // Stage 0: Deterministic MIME & Regex Rule Pre-Router
    if (mimeType.startsWith("image/") || mimeType === "application/pdf") {
      this.metrics.zero_llm_hits += 1;
      return Object.freeze({
        target: RouteTarget.DIRECT_ANSWER,
        stage_resolved: "L0_mime_router",
        category: "document_extraction",
        calibrated_confidence: 1.0,
        margin_top2: 1.0,
        reason: `Routed directly to deterministic-first extraction pipeline for MIME '${options.mimeType ?? mimeType}'.`,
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

    // Stage 2: Fast Lexical Prototype Classifier
    const protoEntries = Object.entries(this.prototypes);
    if (protoEntries.length > 0) {
      const qToks = new Set(ftsTokenize(stripped).split(" ").filter(Boolean));
      const lowerText = stripped.toLowerCase();
      const scores: Array<[number, string]> = [];
      for (const [cat, kws] of protoEntries) {
        const matchedKws = kws.filter((kw) => lowerText.includes(kw.toLowerCase())).length;
        const kwToks = new Set(ftsTokenize(kws.join(" ")).split(" ").filter(Boolean));
        let overlap = 0;
        for (const t of qToks) {
          if (kwToks.has(t)) overlap += 1;
        }
        if (overlap > 0 || matchedKws > 0) {
          const cosSc = overlap / Math.sqrt(Math.max(1, qToks.size) * Math.max(1, kwToks.size));
          const kwSc = matchedKws >= 2 ? Math.min(0.95, 0.55 + 0.15 * matchedKws) : 0.0;
          const sc = Number(Math.min(0.99, Math.max(cosSc * 1.4, kwSc)).toFixed(4));
          scores.push([sc, cat]);
        }
      }
      if (scores.length > 0) {
        scores.sort((a, b) => b[0] - a[0]);
        const [topS, topC] = scores[0]!;
        const secS = scores.length > 1 ? scores[1]![0] : 0.0;
        const margin = Number((topS - secS).toFixed(4));
        if (topS >= 0.75 && margin >= this.conflict_margin_threshold) {
          this.metrics.zero_llm_hits += 1;
          const tgt = this.catMap[topC] ?? RouteTarget.MEOWRAG;
          return Object.freeze({
            target: tgt,
            stage_resolved: "L2_prototype_router",
            category: topC,
            calibrated_confidence: topS,
            margin_top2: margin,
            reason: `Prototype semantic router hit '${topC}' (score=${topS}, margin=${margin}).`,
            model_tier: "encoder_prototype",
            effort: "none",
            direct_payload: null,
            requires_clarification: false,
            escalation: null,
          });
        }
      }
    }

    // Stage 3: System-1 Non-Generative Decision Model + Temperature Scaling + Conflict Gate
    if (this.decision_client !== null) {
      const cats =
        options.allowedCategories && options.allowedCategories.length > 0
          ? [...options.allowedCategories]
          : Object.keys(this.catMap).length > 0
            ? Object.keys(this.catMap)
            : ["faq", "workflow", "debug"];
      const verdict = await this.decision_client.decideChoiceViaLogprobs({
        stateText: stripped,
        options: cats,
        abstainLabel: "insufficient_evidence",
        minConfidence: this.low_conf_threshold,
        minMargin: 0.0,
        tenantId: options.principal.tenant_id,
      });
      const calP = verdict.calibrated_probability;
      const margin = verdict.margin_top2;

      if (verdict.label === "insufficient_evidence" || calP < this.low_conf_threshold) {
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
        });
      }

      const target = this.catMap[verdict.label] ?? RouteTarget.MEOWRAG;
      const effort =
        target === RouteTarget.MEOWHARNESS
          ? "high"
          : target === RouteTarget.MEOWFLOW
            ? "low"
            : "none";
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
}): Promise<[Record<string, unknown>, string, boolean]> {
  const fastOut = await options.fastFn();
  const [ok] = options.deterministicVerifier(fastOut);
  if (ok) {
    return [fastOut, "fast_tier", false];
  }
  const strongOut = await options.strongFn();
  const [ok2, reason2] = options.deterministicVerifier(strongOut);
  if (!ok2) {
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
