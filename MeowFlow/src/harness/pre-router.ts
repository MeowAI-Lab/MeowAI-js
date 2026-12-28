/**
 * Stage 3 Part 1: Standalone 4-Tier PreRouter (`Rule -> Embedding -> ML Classifier -> System-1/LLM`).
 *
 * 1:1 mirror of `MeowAI-python/MeowFlow/src/meowflow/harness/pre_router.py`.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { FailClosedPiiRedactor } from "@meowai/core";

import { sha256Hex } from "../domain/ports.js";
import { InterruptSignal } from "../graph/hitl.js";
import { Command, END, type RouterFn } from "../graph/primitives.js";
import type { NodeContext, NodeFn } from "../graph/runtime.js";
import { BaseCapability } from "./bus.js";
import type { ModelRequest, RunContext } from "./context.js";

export type EmbeddingFn = (query: string) => Promise<readonly number[]> | readonly number[];
export type ClassifierFn = (
  query: string,
) => Promise<ReadonlyArray<readonly [string, number]>> | ReadonlyArray<readonly [string, number]>;
export type RulePredicateFn = (query: string, context: Readonly<Record<string, unknown>>) => boolean;

export interface LlmRouteVerdict {
  readonly target_route: string;
  readonly confidence?: number;
  readonly reason?: string;
  readonly second_route?: string | null;
  readonly second_confidence?: number | null;
}

export type LlmRouterFn = (
  query: string,
  allowedRoutes: readonly string[],
  context: Readonly<Record<string, unknown>>,
) => Promise<LlmRouteVerdict> | LlmRouteVerdict;

export enum PreRouteAction {
  ROUTE = "route",
  CLARIFY = "clarify",
  HANDOFF_HUMAN = "handoff_human",
  ESCALATE = "escalate",
}

export interface PreRouteRule {
  readonly route_id: string;
  readonly pattern?: RegExp | null;
  readonly predicate?: RulePredicateFn | null;
  readonly target_provider?: string;
  readonly target_model?: string;
  readonly allowed_tools?: readonly string[] | null;
  readonly priority?: number;
  readonly reason?: string;
}

function matchesPreRouteRule(
  rule: PreRouteRule,
  query: string,
  context: Readonly<Record<string, unknown>>,
): boolean {
  if (!rule.pattern && !rule.predicate) return false;
  if (rule.pattern && !rule.pattern.test(query)) return false;
  if (rule.predicate && !rule.predicate(query, context)) return false;
  return true;
}

export interface SemanticRoutePrototype {
  readonly route_id: string;
  readonly vector: readonly number[];
  readonly target_provider?: string;
  readonly target_model?: string;
  readonly allowed_tools?: readonly string[] | null;
  readonly description?: string;
}

export interface RouteTargetSpec {
  readonly target_provider?: string;
  readonly target_model?: string;
  readonly allowed_tools?: readonly string[] | null;
}

export type PreRouteTier =
  | "tier1_rule"
  | "tier2_embedding"
  | "tier3_ml_classifier"
  | "tier4_system1_or_llm"
  | "escalation";

export interface PreRouteDecision {
  readonly tier: PreRouteTier;
  readonly action: PreRouteAction;
  readonly target_route: string;
  readonly target_provider: string;
  readonly target_model: string;
  readonly allowed_tools: readonly string[] | null;
  readonly confidence: number;
  readonly margin: number;
  readonly requires_human_review: boolean;
  readonly clarify_prompt: string | null;
  readonly reason: string;
}

export interface ReviewFeedbackSample {
  readonly query: string;
  readonly action: PreRouteAction;
  readonly top_candidates: ReadonlyArray<readonly [string, number]>;
  readonly reason: string;
  readonly metadata: Readonly<Record<string, unknown>>;
}

export class ReviewFeedbackQueue {
  private readonly maxSamples: number;
  private readonly buf: ReviewFeedbackSample[] = [];
  private db: DatabaseSync | null = null;

  public constructor(options: { maxSamples?: number; sqlitePath?: string | null } = {}) {
    this.maxSamples = Math.max(16, Math.trunc(options.maxSamples ?? 5000));
    if (options.sqlitePath) {
      if (options.sqlitePath !== ":memory:") {
        fs.mkdirSync(path.dirname(path.resolve(options.sqlitePath)), { recursive: true });
      }
      const conn = new DatabaseSync(options.sqlitePath);
      conn.exec("PRAGMA busy_timeout = 5000;");
      if (options.sqlitePath !== ":memory:") {
        conn.exec("PRAGMA journal_mode = WAL;");
      }
      conn.exec(`
        CREATE TABLE IF NOT EXISTS pre_router_feedback (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          payload TEXT NOT NULL
        );
      `);
      const rows = conn
        .prepare("SELECT payload FROM pre_router_feedback ORDER BY id DESC LIMIT ?")
        .all(this.maxSamples) as Array<{ payload: string }>;
      for (const row of [...rows].reverse()) {
        try {
          const data = JSON.parse(String(row.payload)) as Record<string, unknown>;
          const rawCands = Array.isArray(data["top_candidates"]) ? data["top_candidates"] : [];
          this.buf.push(
            Object.freeze({
              query: String(data["query"] ?? ""),
              action: String(data["action"] ?? PreRouteAction.HANDOFF_HUMAN) as PreRouteAction,
              top_candidates: rawCands.map((c) => {
                const pair = c as [unknown, unknown];
                return [String(pair[0]), Number(pair[1])] as const;
              }),
              reason: String(data["reason"] ?? ""),
              metadata:
                data["metadata"] && typeof data["metadata"] === "object"
                  ? (data["metadata"] as Record<string, unknown>)
                  : {},
            }),
          );
        } catch {
          // ignore malformed historical row
        }
      }
      this.db = conn;
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public record(sample: ReviewFeedbackSample): void {
    const frozen = Object.freeze(sample);
    this.buf.push(frozen);
    if (this.buf.length > this.maxSamples) {
      this.buf.splice(0, this.buf.length - this.maxSamples);
    }
    if (this.db !== null) {
      const payload = JSON.stringify({
        query: frozen.query,
        action: frozen.action,
        top_candidates: frozen.top_candidates.map(([k, v]) => [k, v]),
        reason: frozen.reason,
        metadata: frozen.metadata,
      });
      this.db.prepare("INSERT INTO pre_router_feedback (payload) VALUES (?)").run(payload);
      this.db
        .prepare(
          "DELETE FROM pre_router_feedback WHERE id NOT IN (" +
            "SELECT id FROM pre_router_feedback ORDER BY id DESC LIMIT ?)",
        )
        .run(this.maxSamples);
    }
  }

  public get records(): readonly ReviewFeedbackSample[] {
    return Object.freeze([...this.buf]);
  }

  public get size(): number {
    return this.buf.length;
  }

  public drain(): ReviewFeedbackSample[] {
    if (this.db !== null) {
      this.db.exec("DELETE FROM pre_router_feedback;");
    }
    return this.buf.splice(0, this.buf.length);
  }

  public exportTrainingJsonl(options: { redactPii?: boolean } = {}): string {
    const redactPii = options.redactPii ?? true;
    const pii = redactPii
      ? new FailClosedPiiRedactor({ failClosedPlaceholder: "[REDACTED]" })
      : null;
    return this.buf
      .map((sample) => {
        const qOut = pii ? pii.redact(sample.query).redacted_text : sample.query;
        const rOut = pii ? pii.redact(sample.reason).redacted_text : sample.reason;
        const suggested = sample.top_candidates.length > 0 ? sample.top_candidates[0]![0] : null;
        return JSON.stringify({
          query: qOut,
          action: sample.action,
          top_candidates: sample.top_candidates.map(([k, v]) => [k, Number(v.toFixed(4))]),
          suggested_label: suggested,
          reason: rOut,
          metadata: sample.metadata,
        });
      })
      .join("\n");
  }
}

function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length === 0 || a.length !== b.length) return 0.0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i]!;
    const y = b[i]!;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom > 0 ? dot / denom : 0.0;
}

export class PreRouterToolSelectorCapability extends BaseCapability {
  public override readonly capability_id: string;
  public override readonly capability_role = "middleware" as const;
  public override readonly runs_after = [
    "observability",
    "budget_and_loop",
    "security_guardrails",
    "context_compaction",
  ] as const;
  public override readonly runs_before = [
    "gateway_resilience",
    "policy_authz",
    "verifier_gate",
  ] as const;

  private readonly router: FourTierPreRouter;
  private readonly applyModel: boolean;

  public constructor(
    router: FourTierPreRouter,
    options: { capabilityId?: string; applyModel?: boolean } = {},
  ) {
    super();
    this.capability_id = options.capabilityId ?? "pre_router_tool_selector";
    this.router = router;
    this.applyModel = options.applyModel ?? false;
  }

  public override async onBeforeModelRequest(
    ctx: RunContext<unknown>,
    request: ModelRequest,
  ): Promise<ModelRequest> {
    const lastUser = [...request.messages].reverse().find((m) => m.role === "user")?.content ?? "";
    const rawScores = ctx.metadata["classifier_scores"];
    const scores = Array.isArray(rawScores)
      ? (rawScores as ReadonlyArray<readonly [string, number]>)
      : null;
    const decision = await this.router.aroute(lastUser, {
      classifierScores: scores,
      context: {
        tenant_id: ctx.principal.tenant_id,
        user_id: ctx.principal.user_id,
        roles: [...ctx.principal.roles],
        scopes: [...ctx.principal.scopes],
        metadata: { ...ctx.metadata },
      },
    });
    ctx.metadata["pre_route_decision"] = decision;

    if (decision.allowed_tools !== null) {
      const avail = new Set(request.tools.map((t) => t.name));
      const routedSubset = decision.allowed_tools.filter((t) => avail.has(t));
      if (request.allowed_tools !== null) {
        const existing = new Set(request.allowed_tools);
        request.allowed_tools = routedSubset.filter((t) => existing.has(t));
      } else {
        request.allowed_tools = routedSubset;
      }
    }

    if (
      this.applyModel &&
      (decision.action === PreRouteAction.ROUTE || decision.action === PreRouteAction.ESCALATE)
    ) {
      request.provider = decision.target_provider;
      request.model = decision.target_model;
    }

    ctx.emitEvent("pre_routed", {
      tier: decision.tier,
      action: decision.action,
      target_route: decision.target_route,
      allowed_tools_count: request.allowed_tools ? request.allowed_tools.length : null,
    });
    return request;
  }
}

export class FourTierPreRouter {
  private readonly rules: readonly PreRouteRule[];
  private readonly embeddingFn: EmbeddingFn | null;
  private readonly prototypes: readonly SemanticRoutePrototype[];
  private readonly embeddingThreshold: number;
  private readonly classifierFn: ClassifierFn | null;
  private readonly llmRouterFn: LlmRouterFn | null;
  private readonly llmAllowedRoutes: readonly string[];
  private readonly routeTargets: ReadonlyMap<string, RouteTargetSpec>;
  private readonly system1Routes: ReadonlySet<string>;
  private readonly system1Model: readonly [string, string];
  private readonly fallbackModel: readonly [string, string];
  private readonly fallbackRoute: string;
  private readonly escalationRoute: string;
  public readonly conflict_margin_threshold: number;
  public readonly min_confidence_threshold: number;
  public readonly feedback_queue: ReviewFeedbackQueue;

  public constructor(
    options: {
      rules?: readonly PreRouteRule[];
      embeddingFn?: EmbeddingFn | null;
      semanticPrototypes?: readonly SemanticRoutePrototype[];
      embeddingThreshold?: number;
      classifierFn?: ClassifierFn | null;
      llmRouterFn?: LlmRouterFn | null;
      llmAllowedRoutes?: readonly string[] | null;
      routeTargets?: Record<string, RouteTargetSpec>;
      system1Routes?: Iterable<string>;
      system1Model?: readonly [string, string];
      fallbackModel?: readonly [string, string];
      fallbackRoute?: string;
      escalationRoute?: string;
      conflictMarginThreshold?: number;
      minConfidenceThreshold?: number;
      feedbackQueue?: ReviewFeedbackQueue | null;
    } = {},
  ) {
    this.rules = [...(options.rules ?? [])].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
    this.embeddingFn = options.embeddingFn ?? null;
    this.prototypes = [...(options.semanticPrototypes ?? [])];
    this.embeddingThreshold = options.embeddingThreshold ?? 0.78;
    this.classifierFn = options.classifierFn ?? null;
    this.llmRouterFn = options.llmRouterFn ?? null;
    this.routeTargets = new Map(Object.entries(options.routeTargets ?? {}));
    this.system1Routes = new Set(options.system1Routes ?? ["faq", "simple_lookup"]);
    this.system1Model = options.system1Model ?? ["scripted", "system1-jev"];
    this.fallbackModel = options.fallbackModel ?? ["scripted", "frontier-default"];
    this.fallbackRoute = options.fallbackRoute ?? "general_agent";
    this.escalationRoute = options.escalationRoute ?? "complex_subgraph";
    if (options.llmAllowedRoutes != null) {
      this.llmAllowedRoutes = [...new Set(options.llmAllowedRoutes)];
    } else {
      this.llmAllowedRoutes = [
        ...new Set([
          ...this.rules.map((r) => r.route_id),
          ...this.prototypes.map((p) => p.route_id),
          ...this.routeTargets.keys(),
          this.fallbackRoute,
          this.escalationRoute,
        ]),
      ];
    }
    const conflictMargin = options.conflictMarginThreshold ?? 0.15;
    const minConf = options.minConfidenceThreshold ?? 0.4;
    if (!Number.isFinite(conflictMargin) || !Number.isFinite(minConf)) {
      throw new Error("PreRouter thresholds must be finite numbers");
    }
    this.conflict_margin_threshold = conflictMargin;
    this.min_confidence_threshold = minConf;
    this.feedback_queue = options.feedbackQueue ?? new ReviewFeedbackQueue();
  }

  private targetFor(routeId: string): Required<RouteTargetSpec> {
    const custom = this.routeTargets.get(routeId);
    if (custom) {
      return {
        target_provider: custom.target_provider ?? this.fallbackModel[0],
        target_model: custom.target_model ?? this.fallbackModel[1],
        allowed_tools: custom.allowed_tools ?? null,
      };
    }
    if (this.system1Routes.has(routeId)) {
      return {
        target_provider: this.system1Model[0],
        target_model: this.system1Model[1],
        allowed_tools: null,
      };
    }
    return {
      target_provider: this.fallbackModel[0],
      target_model: this.fallbackModel[1],
      allowed_tools: null,
    };
  }

  private evaluateScores(options: {
    query: string;
    tier: "tier2_embedding" | "tier3_ml_classifier" | "tier4_system1_or_llm";
    ranked: Array<readonly [string, number]>;
    allowFallbackBelowThreshold?: boolean;
    minThreshold?: number;
  }): PreRouteDecision | null {
    if (options.ranked.length === 0) return null;
    const [top1Route, top1Score] = options.ranked[0]!;
    const [top2Route, top2Score] = options.ranked[1] ?? ["", 0.0];
    const margin = top1Score - top2Score;
    const effMin = options.minThreshold ?? this.min_confidence_threshold;

    if (
      !Number.isFinite(top1Score) ||
      !Number.isFinite(top2Score) ||
      !Number.isFinite(margin) ||
      !Number.isFinite(effMin)
    ) {
      if (options.allowFallbackBelowThreshold) return null;
      const reason = `Non-finite routing score detected (top1=${String(top1Score)}, top2=${String(top2Score)}); handing off to human review (fail-closed).`;
      this.feedback_queue.record({
        query: options.query,
        action: PreRouteAction.HANDOFF_HUMAN,
        top_candidates: options.ranked.slice(0, 3),
        reason,
        metadata: {},
      });
      return Object.freeze({
        tier: options.tier,
        action: PreRouteAction.HANDOFF_HUMAN,
        target_route: "human_handoff",
        target_provider: "human",
        target_model: "human_agent",
        allowed_tools: null,
        confidence: 0.0,
        margin: 0.0,
        requires_human_review: true,
        clarify_prompt: null,
        reason,
      });
    }

    if (top1Score < effMin) {
      if (options.allowFallbackBelowThreshold) return null;
      const reason = `Low confidence (${top1Score.toFixed(2)} < ${effMin.toFixed(2)}); handing off to human review.`;
      this.feedback_queue.record({
        query: options.query,
        action: PreRouteAction.HANDOFF_HUMAN,
        top_candidates: options.ranked.slice(0, 3),
        reason,
        metadata: {},
      });
      return Object.freeze({
        tier: options.tier,
        action: PreRouteAction.HANDOFF_HUMAN,
        target_route: "human_handoff",
        target_provider: "human",
        target_model: "human_agent",
        allowed_tools: null,
        confidence: top1Score,
        margin,
        requires_human_review: true,
        clarify_prompt: null,
        reason,
      });
    }

    if (options.ranked.length > 1 && margin < this.conflict_margin_threshold) {
      const reason = `Ambiguous route candidates '${top1Route}' (${top1Score.toFixed(2)}) vs '${top2Route}' (${top2Score.toFixed(2)}), margin=${margin.toFixed(2)} < ${this.conflict_margin_threshold.toFixed(2)}.`;
      this.feedback_queue.record({
        query: options.query,
        action: PreRouteAction.CLARIFY,
        top_candidates: options.ranked.slice(0, 3),
        reason,
        metadata: {},
      });
      return Object.freeze({
        tier: options.tier,
        action: PreRouteAction.CLARIFY,
        target_route: top1Route,
        target_provider: this.fallbackModel[0],
        target_model: this.fallbackModel[1],
        allowed_tools: null,
        confidence: top1Score,
        margin,
        requires_human_review: false,
        clarify_prompt: `Could you clarify whether your request is about '${top1Route}' or '${top2Route}'?`,
        reason,
      });
    }

    const spec = this.targetFor(top1Route);
    return Object.freeze({
      tier: options.tier,
      action: PreRouteAction.ROUTE,
      target_route: top1Route,
      target_provider: spec.target_provider,
      target_model: spec.target_model,
      allowed_tools: spec.allowed_tools,
      confidence: top1Score,
      margin,
      requires_human_review: false,
      clarify_prompt: null,
      reason: `Matched ${options.tier} route '${top1Route}' (score=${top1Score.toFixed(2)}, margin=${margin.toFixed(2)}).`,
    });
  }

  public async aroute(
    query: string,
    options: {
      classifierScores?: ReadonlyArray<readonly [string, number]> | null;
      context?: Readonly<Record<string, unknown>> | null;
    } = {},
  ): Promise<PreRouteDecision> {
    const cleanQ = query.trim();
    const ctxMap: Readonly<Record<string, unknown>> = options.context ?? {};

    // Tier 1: Deterministic regex + structured metadata predicate router
    for (const rule of this.rules) {
      if (matchesPreRouteRule(rule, cleanQ, ctxMap)) {
        return Object.freeze({
          tier: "tier1_rule",
          action: PreRouteAction.ROUTE,
          target_route: rule.route_id,
          target_provider: rule.target_provider ?? "scripted",
          target_model: rule.target_model ?? "small-default",
          allowed_tools: rule.allowed_tools ?? null,
          confidence: 1.0,
          margin: 1.0,
          requires_human_review: false,
          clarify_prompt: null,
          reason: rule.reason ?? "Matched deterministic Tier-1 rule",
        });
      }
    }

    // Tier 2: Embedding semantic router
    if (this.embeddingFn !== null && this.prototypes.length > 0) {
      const qVec = await this.embeddingFn(cleanQ);
      const bestByRoute = new Map<string, { score: number; proto: SemanticRoutePrototype }>();
      for (const proto of this.prototypes) {
        const sim = cosineSimilarity(qVec, proto.vector);
        const prev = bestByRoute.get(proto.route_id);
        if (!prev || sim > prev.score) {
          bestByRoute.set(proto.route_id, { score: sim, proto });
        }
      }
      const rankedSem = [...bestByRoute.entries()]
        .map(([rid, entry]) => [rid, entry.score] as const)
        .sort((a, b) => b[1] - a[1]);
      const semDec = this.evaluateScores({
        query: cleanQ,
        tier: "tier2_embedding",
        ranked: rankedSem,
        allowFallbackBelowThreshold: true,
        minThreshold: this.embeddingThreshold,
      });
      if (semDec !== null) {
        if (semDec.action === PreRouteAction.ROUTE) {
          const proto = bestByRoute.get(semDec.target_route)!.proto;
          return Object.freeze({
            ...semDec,
            target_provider: proto.target_provider ?? semDec.target_provider,
            target_model: proto.target_model ?? semDec.target_model,
            allowed_tools: proto.allowed_tools ?? semDec.allowed_tools,
          });
        }
        return semDec;
      }
    }

    // Tier 3: Discriminative fine-tuned ML classifier
    let effScores = options.classifierScores ?? null;
    if (effScores === null && this.classifierFn !== null) {
      effScores = await this.classifierFn(cleanQ);
    }
    if (effScores && effScores.length > 0) {
      const rankedCls = effScores
        .map(([lbl, sc]) => [String(lbl), Number(sc)] as const)
        .sort((a, b) => b[1] - a[1]);
      const clsDec = this.evaluateScores({
        query: cleanQ,
        tier: "tier3_ml_classifier",
        ranked: rankedCls,
        allowFallbackBelowThreshold: false,
      });
      if (clsDec !== null) return clsDec;
    }

    // Tier 4: Lightweight System-1 / Generative LLM enum router (allowlist + confidence/margin gates)
    if (this.llmRouterFn !== null) {
      try {
        const verdict = await this.llmRouterFn(cleanQ, this.llmAllowedRoutes, ctxMap);
        const rawConf = Number(verdict.confidence ?? 0.85);
        const conf = Number.isFinite(rawConf) ? Math.max(0.0, Math.min(1.0, rawConf)) : Number.NaN;
        if (!this.llmAllowedRoutes.includes(verdict.target_route)) {
          this.feedback_queue.record({
            query: cleanQ,
            action: PreRouteAction.ROUTE,
            top_candidates: [[verdict.target_route, Number.isFinite(conf) ? conf : 0.0]],
            reason: `Tier-4 LLM emitted unknown route '${verdict.target_route}'; fell back safely.`,
            metadata: {},
          });
          const fb = this.targetFor(this.fallbackRoute);
          return Object.freeze({
            tier: "tier4_system1_or_llm",
            action: PreRouteAction.ROUTE,
            target_route: this.fallbackRoute,
            target_provider: fb.target_provider,
            target_model: fb.target_model,
            allowed_tools: fb.allowed_tools,
            confidence: Number.isFinite(conf) ? conf : 0.0,
            margin: 0.0,
            requires_human_review: false,
            clarify_prompt: null,
            reason: `Unknown Tier-4 route '${verdict.target_route}'; routed to fallback '${this.fallbackRoute}'.`,
          });
        }
        const rankedLlm: Array<readonly [string, number]> = [[verdict.target_route, conf]];
        if (
          verdict.second_route != null &&
          verdict.second_confidence != null &&
          verdict.second_route !== verdict.target_route &&
          this.llmAllowedRoutes.includes(verdict.second_route)
        ) {
          const rawSec = Number(verdict.second_confidence);
          if (Number.isFinite(rawSec)) {
            rankedLlm.push([
              verdict.second_route,
              Math.max(0.0, Math.min(1.0, rawSec)),
            ]);
          }
        }
        rankedLlm.sort((a, b) => b[1] - a[1]);
        const llmDec = this.evaluateScores({
          query: cleanQ,
          tier: "tier4_system1_or_llm",
          ranked: rankedLlm,
          allowFallbackBelowThreshold: false,
        });
        if (llmDec !== null) {
          if (llmDec.action === PreRouteAction.ROUTE && verdict.reason) {
            return Object.freeze({ ...llmDec, reason: verdict.reason });
          }
          return llmDec;
        }
      } catch (err) {
        const fb = this.targetFor(this.fallbackRoute);
        const errName = err instanceof Error ? err.name : "Error";
        return Object.freeze({
          tier: "tier4_system1_or_llm",
          action: PreRouteAction.ROUTE,
          target_route: this.fallbackRoute,
          target_provider: fb.target_provider,
          target_model: fb.target_model,
          allowed_tools: fb.allowed_tools,
          confidence: 0.5,
          margin: 0.0,
          requires_human_review: false,
          clarify_prompt: null,
          reason: `tier4_llm_router_error_fallback:${errName}`,
        });
      }
    }

    const fb = this.targetFor(this.fallbackRoute);
    return Object.freeze({
      tier: "tier4_system1_or_llm",
      action: PreRouteAction.ROUTE,
      target_route: this.fallbackRoute,
      target_provider: fb.target_provider,
      target_model: fb.target_model,
      allowed_tools: fb.allowed_tools,
      confidence: 0.5,
      margin: 0.0,
      requires_human_review: false,
      clarify_prompt: null,
      reason: "No low-tier match; routed to Tier-4 fallback agent.",
    });
  }

  public escalate(
    priorDecision: PreRouteDecision,
    options: {
      reason: string;
      targetRoute?: string;
      targetModel?: string;
      allowedTools?: readonly string[] | null;
    },
  ): PreRouteDecision {
    const escRoute = options.targetRoute ?? this.escalationRoute;
    const spec = this.targetFor(escRoute);
    return Object.freeze({
      tier: "escalation",
      action: PreRouteAction.ESCALATE,
      target_route: escRoute,
      target_provider: spec.target_provider,
      target_model: options.targetModel ?? spec.target_model,
      allowed_tools: options.allowedTools !== undefined ? options.allowedTools : spec.allowed_tools,
      confidence: priorDecision.confidence,
      margin: priorDecision.margin,
      requires_human_review: false,
      clarify_prompt: null,
      reason: `Escalated from '${priorDecision.target_route}': ${options.reason}`,
    });
  }

  public asEntryNode(
    options: {
      inputKey?: string;
      decisionKey?: string;
      routeMap?: Record<string, string> | null;
      interruptOnClarify?: boolean;
      interruptOnHandoff?: boolean;
    } = {},
  ): NodeFn {
    const inputKey = options.inputKey ?? "query";
    const decisionKey = options.decisionKey ?? "pre_route_decision";
    const interruptOnClarify = options.interruptOnClarify ?? true;
    const interruptOnHandoff = options.interruptOnHandoff ?? true;

    return async (state: Record<string, unknown>, ctx: NodeContext) => {
      let query = String(state[inputKey] ?? "");
      if (ctx.resume_command?.response_text) {
        query = `${query}\n${ctx.resume_command.response_text}`.trim();
      }
      const rawScores = state["classifier_scores"];
      const scores = Array.isArray(rawScores)
        ? (rawScores as ReadonlyArray<readonly [string, number]>)
        : null;
      const entryCtx: Record<string, unknown> = { state };
      if (ctx.runtime_context !== null) {
        entryCtx["tenant_id"] = ctx.runtime_context.tenant_id;
        if (ctx.runtime_context.principal) {
          entryCtx["principal"] = ctx.runtime_context.principal;
          const p = ctx.runtime_context.principal as { roles?: readonly string[] };
          if (Array.isArray(p.roles)) entryCtx["roles"] = [...p.roles];
        }
      }
      const decision = await this.aroute(query, { classifierScores: scores, context: entryCtx });

      if (
        decision.action === PreRouteAction.CLARIFY &&
        interruptOnClarify &&
        ctx.resume_command === null
      ) {
        const ticketId = ctx.env.id_gen.nextId("clarify");
        throw new InterruptSignal({
          ticketId,
          actionDigest: sha256Hex({ action: "clarify", query: query.slice(0, 200) }),
          payload: {
            kind: "pre_router_clarify",
            clarify_prompt: decision.clarify_prompt ?? "Please clarify your request.",
            decision,
          },
        });
      }
      if (
        decision.action === PreRouteAction.HANDOFF_HUMAN &&
        interruptOnHandoff &&
        ctx.resume_command === null
      ) {
        const ticketId = ctx.env.id_gen.nextId("handoff");
        throw new InterruptSignal({
          ticketId,
          actionDigest: sha256Hex({ action: "handoff", query: query.slice(0, 200) }),
          payload: {
            kind: "pre_router_handoff",
            reason: decision.reason,
            decision,
          },
        });
      }

      const update: Record<string, unknown> = { [decisionKey]: decision };
      if (options.routeMap && Object.hasOwn(options.routeMap, decision.target_route)) {
        return new Command({ update, goto: options.routeMap[decision.target_route]! });
      }
      return update;
    };
  }

  public asConditionalRouter(
    options: {
      decisionKey?: string;
      routeMap?: Record<string, string> | null;
      fallbackNode?: string;
      clarifyNode?: string | null;
      handoffNode?: string | null;
      escalateNode?: string | null;
    } = {},
  ): RouterFn {
    const decisionKey = options.decisionKey ?? "pre_route_decision";
    const fallbackNode = options.fallbackNode ?? END;
    return (state: Record<string, unknown>): string => {
      const raw = state[decisionKey];
      if (raw === null || typeof raw !== "object") return fallbackNode;
      const rec = raw as Record<string, unknown>;
      const action = String(rec["action"] ?? PreRouteAction.ROUTE);
      const targetRoute = String(rec["target_route"] ?? "");
      if (action === PreRouteAction.CLARIFY && options.clarifyNode) return options.clarifyNode;
      if (action === PreRouteAction.HANDOFF_HUMAN && options.handoffNode) return options.handoffNode;
      if (action === PreRouteAction.ESCALATE && options.escalateNode) return options.escalateNode;
      if (options.routeMap && Object.hasOwn(options.routeMap, targetRoute)) {
        return options.routeMap[targetRoute]!;
      }
      return targetRoute || fallbackNode;
    };
  }

  public asToolSelectorCapability(
    options: { capabilityId?: string; applyModel?: boolean } = {},
  ): PreRouterToolSelectorCapability {
    return new PreRouterToolSelectorCapability(this, options);
  }
}
