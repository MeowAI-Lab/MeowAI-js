/**
 * Stage-4 Loop-Free Thinking Budgets Cascade (`low -> deterministic gates/rules -> high -> human_review`).
 */

import type { TypedSchemaContract } from "@meowai/core";

import {
  LengthTruncatedError,
  ModelRefusalError,
  SchemaValidationError,
} from "../../domain/errors.js";
import {
  type EscalationPayload,
  ProviderName,
  RouteTarget,
  ServiceTier,
} from "../../domain/models.js";
import type { StructuredOutputPipeline } from "../structured/schema-and-repair.js";
import {
  type CompiledPolicyBundle,
  type ComplianceEvaluationResult,
  ZeroLlmComplianceEngine,
} from "./compiler.js";
import type {
  ShapeSanityGroundingGate,
  ThreeStageGateReport,
} from "./gates.js";

export interface CascadeTierSpec {
  readonly provider: ProviderName;
  readonly model: string;
  readonly reasoningEffort?: "none" | "minimal" | "low" | "medium" | "high";
  readonly textVerbosity?: "low" | "medium" | "high" | null;
  readonly maxTokens?: number;
  readonly serviceTier?: ServiceTier;
  readonly estimatedCostUnits?: number;
}

export class CascadeMetrics {
  public total_runs = 0;
  public fast_passes = 0;
  public strong_escalations = 0;
  public strong_passes = 0;
  public human_abstentions = 0;
  public actual_cost_units = 0.0;
  public always_strong_cost_units = 0.0;

  public get fast_pass_rate(): number {
    return this.total_runs > 0 ? Number((this.fast_passes / this.total_runs).toFixed(4)) : 0.0;
  }

  public get escalation_rate(): number {
    return this.total_runs > 0
      ? Number((this.strong_escalations / this.total_runs).toFixed(4))
      : 0.0;
  }

  public get estimated_cost_savings_ratio(): number {
    if (this.always_strong_cost_units <= 0.0) return 0.0;
    return Number((1.0 - this.actual_cost_units / this.always_strong_cost_units).toFixed(4));
  }
}

export interface CascadeOutcome<T extends Record<string, unknown> = Record<string, unknown>> {
  readonly status: "passed_fast" | "passed_strong" | "abstained_human_review";
  readonly tier_used: string;
  readonly parsed: T | null;
  readonly raw_record: Record<string, unknown> | null;
  readonly gate_report: ThreeStageGateReport | null;
  readonly compliance_result: ComplianceEvaluationResult | null;
  readonly route_target: RouteTarget;
  readonly escalation: EscalationPayload | null;
  readonly fast_violations: readonly string[];
  readonly strong_violations: readonly string[];
  readonly llm_calls_used: number;
}

export interface ThinkingBudgetCascadeOptions {
  readonly pipeline: StructuredOutputPipeline;
  readonly fastTier?: CascadeTierSpec;
  readonly strongTier?: CascadeTierSpec;
  readonly strongPipeline?: StructuredOutputPipeline | null;
  readonly defaultGate?: ShapeSanityGroundingGate | null;
  readonly complianceEngine?: ZeroLlmComplianceEngine;
  readonly defaultPolicy?: CompiledPolicyBundle | null;
  readonly escalateOnComplianceVerdicts?: ReadonlySet<string>;
}

export class ThinkingBudgetCascadeEngine {
  private readonly pipeline: StructuredOutputPipeline;
  private readonly strongPipeline: StructuredOutputPipeline | null;
  public readonly fast_tier: Required<CascadeTierSpec>;
  public readonly strong_tier: Required<CascadeTierSpec>;
  public readonly default_gate: ShapeSanityGroundingGate | null;
  public readonly compliance_engine: ZeroLlmComplianceEngine;
  public readonly default_policy: CompiledPolicyBundle | null;
  public readonly escalate_on_compliance_verdicts: ReadonlySet<string>;
  public readonly metrics = new CascadeMetrics();

  public constructor(options: ThinkingBudgetCascadeOptions) {
    this.pipeline = options.pipeline;
    this.strongPipeline = options.strongPipeline ?? null;
    this.fast_tier = Object.freeze({
      provider: options.fastTier?.provider ?? ProviderName.OPENAI,
      model: options.fastTier?.model ?? "fast-mini",
      reasoningEffort: options.fastTier?.reasoningEffort ?? "low",
      textVerbosity:
        options.fastTier?.textVerbosity !== undefined ? options.fastTier.textVerbosity : "low",
      maxTokens: options.fastTier?.maxTokens ?? 512,
      serviceTier: options.fastTier?.serviceTier ?? ServiceTier.STANDARD,
      estimatedCostUnits: options.fastTier?.estimatedCostUnits ?? 1.0,
    });
    this.strong_tier = Object.freeze({
      provider: options.strongTier?.provider ?? ProviderName.ANTHROPIC,
      model: options.strongTier?.model ?? "frontier-strong",
      reasoningEffort: options.strongTier?.reasoningEffort ?? "high",
      textVerbosity:
        options.strongTier?.textVerbosity !== undefined ? options.strongTier.textVerbosity : "low",
      maxTokens: options.strongTier?.maxTokens ?? 1024,
      serviceTier: options.strongTier?.serviceTier ?? ServiceTier.STANDARD,
      estimatedCostUnits: options.strongTier?.estimatedCostUnits ?? 5.0,
    });
    this.default_gate = options.defaultGate ?? null;
    this.compliance_engine = options.complianceEngine ?? new ZeroLlmComplianceEngine();
    this.default_policy = options.defaultPolicy ?? null;
    this.escalate_on_compliance_verdicts =
      options.escalateOnComplianceVerdicts ?? new Set(["needs_review"]);
  }

  private async invokeAndVerify<T extends Record<string, unknown>>(params: {
    pipe: StructuredOutputPipeline;
    tier: Required<CascadeTierSpec>;
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    gate: ShapeSanityGroundingGate | null;
    policy: CompiledPolicyBundle | null;
    pageTexts?: Readonly<Record<number, string>> | null;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
    enforceEvidenceFirst: boolean;
    tenantId: string;
  }): Promise<
    readonly [
      T | null,
      Record<string, unknown> | null,
      ThreeStageGateReport | null,
      ComplianceEvaluationResult | null,
      readonly string[],
    ]
  > {
    let parsed: T;
    try {
      const callRes = await params.pipe.extractTyped({
        provider: params.tier.provider,
        model: params.tier.model,
        systemPrompt: params.systemPrompt,
        userPrompt: params.userPrompt,
        contract: params.contract,
        reasoningEffort: params.tier.reasoningEffort,
        textVerbosity: params.tier.textVerbosity,
        maxTokens: params.tier.maxTokens,
        serviceTier: params.tier.serviceTier,
        enforceEvidenceFirst: params.enforceEvidenceFirst,
        tenantId: params.tenantId,
      });
      parsed = callRes.parsed;
    } catch (err) {
      if (err instanceof ModelRefusalError) {
        return [
          null,
          null,
          null,
          null,
          Object.freeze([`EXTRACTION_ERROR:ModelRefusalError:${err.refusal_reason}`]),
        ] as const;
      }
      if (err instanceof SchemaValidationError || err instanceof LengthTruncatedError) {
        return [
          null,
          null,
          null,
          null,
          Object.freeze([`EXTRACTION_ERROR:${err.name}:${err.message}`]),
        ] as const;
      }
      throw err;
    }

    const record: Record<string, unknown> = { ...parsed };
    const gateRep = params.gate
      ? params.gate.evaluate(record, { pageTexts: params.pageTexts })
      : null;
    const compRes = params.policy
      ? this.compliance_engine.evaluate({
          record,
          bundle: params.policy,
          judgedOverrides: params.judgedOverrides,
        })
      : null;

    const violations: string[] = [];
    if (gateRep && !gateRep.passed) {
      violations.push(...gateRep.all_errors);
    }
    if (compRes && this.escalate_on_compliance_verdicts.has(compRes.verdict)) {
      for (const a of compRes.assertions) {
        if (a.status === "missing_field" || a.status === "fail" || a.status === "needs_human_judgment") {
          violations.push(`COMPLIANCE_${a.status.toUpperCase()}[${a.rule_id}]:${a.detail}`);
        }
      }
    }

    return [parsed, record, gateRep, compRes, Object.freeze(violations)] as const;
  }

  public async run<T extends Record<string, unknown>>(options: {
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    gate?: ShapeSanityGroundingGate | null;
    policyBundle?: CompiledPolicyBundle | null;
    pageTexts?: Readonly<Record<number, string>> | null;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
    enforceEvidenceFirst?: boolean;
    tenantId?: string;
  }): Promise<CascadeOutcome<T>> {
    const effGate = options.gate ?? this.default_gate;
    const effPolicy = options.policyBundle ?? this.default_policy;
    const tenantId = options.tenantId ?? "default";
    const enforceEvidenceFirst = options.enforceEvidenceFirst ?? false;

    this.metrics.total_runs += 1;
    this.metrics.always_strong_cost_units += this.strong_tier.estimatedCostUnits;

    // Tier 1: Fast model / low thinking effort
    this.metrics.actual_cost_units += this.fast_tier.estimatedCostUnits;
    const [p1, rec1, gate1, comp1, v1] = await this.invokeAndVerify({
      pipe: this.pipeline,
      tier: this.fast_tier,
      systemPrompt: options.systemPrompt,
      userPrompt: options.userPrompt,
      contract: options.contract,
      gate: effGate,
      policy: effPolicy,
      pageTexts: options.pageTexts,
      judgedOverrides: options.judgedOverrides,
      enforceEvidenceFirst,
      tenantId,
    });
    if (v1.length === 0 && p1 !== null) {
      this.metrics.fast_passes += 1;
      return Object.freeze({
        status: "passed_fast",
        tier_used: `fast:${this.fast_tier.model}(${this.fast_tier.reasoningEffort})`,
        parsed: p1,
        raw_record: rec1,
        gate_report: gate1,
        compliance_result: comp1,
        route_target: RouteTarget.DIRECT_ANSWER,
        escalation: null,
        fast_violations: Object.freeze([]),
        strong_violations: Object.freeze([]),
        llm_calls_used: 1,
      });
    }

    // Tier 2: Escalate ONLY failed ~10% edge cases to strong model / high thinking effort
    this.metrics.strong_escalations += 1;
    this.metrics.actual_cost_units += this.strong_tier.estimatedCostUnits;
    const diagSummary = v1.slice(0, 6).join("; ");
    const escalatedPrompt =
      `${options.userPrompt}\n\n` +
      `[VERIFICATION_FEEDBACK] Initial low-effort pass failed deterministic checks: ${diagSummary}. ` +
      `Carefully re-inspect the source evidence and fix every discrepancy, or leave unverifiable fields null.`;

    const [p2, rec2, gate2, comp2, v2] = await this.invokeAndVerify({
      pipe: this.strongPipeline ?? this.pipeline,
      tier: this.strong_tier,
      systemPrompt: options.systemPrompt,
      userPrompt: escalatedPrompt,
      contract: options.contract,
      gate: effGate,
      policy: effPolicy,
      pageTexts: options.pageTexts,
      judgedOverrides: options.judgedOverrides,
      enforceEvidenceFirst,
      tenantId,
    });
    if (v2.length === 0 && p2 !== null) {
      this.metrics.strong_passes += 1;
      return Object.freeze({
        status: "passed_strong",
        tier_used: `strong:${this.strong_tier.model}(${this.strong_tier.reasoningEffort})`,
        parsed: p2,
        raw_record: rec2,
        gate_report: gate2,
        compliance_result: comp2,
        route_target: RouteTarget.DIRECT_ANSWER,
        escalation: null,
        fast_violations: v1,
        strong_violations: Object.freeze([]),
        llm_calls_used: 2,
      });
    }

    // Double failure -> 0 wrong answers: abstain cleanly to HUMAN_REVIEW!
    this.metrics.human_abstentions += 1;
    return Object.freeze({
      status: "abstained_human_review",
      tier_used: `abstained:${this.strong_tier.model}`,
      parsed: null,
      raw_record: rec2 ?? rec1,
      gate_report: gate2 ?? gate1,
      compliance_result: comp2 ?? comp1,
      route_target: RouteTarget.HUMAN_REVIEW,
      escalation: Object.freeze({
        verified_facts: Object.freeze([
          `tenant=${tenantId}`,
          `fast_tier=${this.fast_tier.model}(${this.fast_tier.reasoningEffort})`,
          `strong_tier=${this.strong_tier.model}(${this.strong_tier.reasoningEffort})`,
          `remaining_violations=${v2.length}`,
        ]),
        blocker: `Both fast and strong cascade tiers failed deterministic gates: ${v2.slice(0, 3).join("; ")}`,
        options: Object.freeze([
          "Inspect deterministic gate violations & resolve manually",
          "Request clearer source document",
        ] as const),
        anonymized: true,
      }),
      fast_violations: v1,
      strong_violations: v2,
      llm_calls_used: 2,
    });
  }
}
