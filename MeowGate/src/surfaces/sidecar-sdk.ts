/**
 * Native zero-latency TypeScript Sidecar SDK powering MeowFlow Middleware, MeowHarness Hooks, REST & Stateless MCP.
 */

import os from "node:os";
import path from "node:path";

import {
  type HttpTransportHandler,
  ModelAdapterError,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  Rational,
  type ReleaseBundle,
  StandardKillSwitchController,
  StandardKillSwitchLevel,
  canonicalizeJcs,
  createReleaseBundle,
  resolveLlmProviderMode,
} from "@meowai/core";

import {
  PolicyDeniedError,
  TerminalBusinessError,
  TransientInfraError,
} from "../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchItemResult,
  type BatchJobRecord,
  type DecisionVerdict,
  FailMode,
  type GuardrailVerdict,
  type JudgeVerdict,
  type Principal,
  ProviderName,
  type RawModelResponse,
  type RiskTier,
  type RouteDecision,
  RouteTarget,
  StopReason,
  createNormalizedUsage,
  createRawModelResponse,
} from "../domain/models.js";
import { MEOWGATE_VERSION } from "../version.js";
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
import type { ModelGatewayInvokeParams, ModelGatewayProtocol } from "../domain/protocols.js";
import {
  type BatchCostRecommendation,
  BatchVsCachedCostAdvisor,
  DualTrackBatchEngine,
  type OnlineBatchReport,
} from "../engines/batch/batch-engine.js";
import { buildOfflineBatchProvidersFromEnv } from "../engines/batch/http-providers.js";
import {
  type CompiledPolicyBundle,
  type ComplianceEvaluationResult,
  OfflinePolicyCompiler,
  ZeroLlmComplianceEngine,
} from "../engines/extraction/compliance-rules.js";
import {
  DeterministicInvoiceTableParser,
  stripEgressFileMetadata,
} from "../engines/extraction/document-and-vision.js";
import {
  FiveWindowFractionBudget,
  ResilientSystem1Gateway,
} from "../engines/gateway/budget-and-resilience.js";
import {
  Fts5StrongSignalIndex,
  type RuleRouteSpec,
  SevenStagePreRouter,
} from "../engines/routing/router-and-pipelines.js";
import { CalibratedCheapJudge } from "../engines/sidecar/cheap-judge.js";
import { BlindToolOutputGatekeeper } from "../engines/sidecar/gatekeeper.js";
import { System1DecisionClient } from "../engines/structured/system1-primitives.js";
import { MeowGateTelemetry } from "../observability/telemetry.js";
import {
  type RecordedGatewayCall,
  ScriptedBatchProvider,
  ScriptedGateway,
} from "../testing/scripted.js";

export class ThreeTierKillSwitch {
  /**
   * Zero-redeploy emergency control plane backed by @meowai/core StandardKillSwitchController:
   * Global Kill, Per-Lane Shedding, Force Human Fallback.
   */
  public readonly controller = new StandardKillSwitchController();
  public global_kill = false;
  public shed_lanes = new Set<string>();
  public force_human_fallback = false;

  public get level(): string {
    if (this.global_kill) return StandardKillSwitchLevel.GLOBAL_KILL;
    if (this.force_human_fallback) return StandardKillSwitchLevel.DEGRADED_READ_ONLY;
    if (this.shed_lanes.size > 0) return StandardKillSwitchLevel.TOOL_SHEDDING;
    return StandardKillSwitchLevel.NORMAL;
  }

  public applyStandard(params: {
    level?: string | StandardKillSwitchLevel | null;
    active?: boolean | null;
    reason?: string;
    updatedBy?: string;
    shedLanes?: readonly string[] | null;
  }): StandardKillSwitchLevel {
    const state = this.controller.update({
      level: params.level,
      active: params.active,
      reason: params.reason,
      updatedBy: params.updatedBy,
    });
    const resolved = state.level;
    if (resolved === StandardKillSwitchLevel.NORMAL) {
      this.global_kill = false;
      this.shed_lanes.clear();
      this.force_human_fallback = false;
    } else if (resolved === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.global_kill = true;
    } else if (resolved === StandardKillSwitchLevel.TOOL_SHEDDING) {
      this.global_kill = false;
      this.force_human_fallback = false;
      this.shed_lanes = new Set(
        params.shedLanes && params.shedLanes.length > 0 ? params.shedLanes : ["batch", "extraction"],
      );
    } else if (resolved === StandardKillSwitchLevel.DEGRADED_READ_ONLY) {
      this.global_kill = false;
      this.shed_lanes.clear();
      this.force_human_fallback = true;
    }
    return resolved;
  }

  public assertAllowed(lane: string): void {
    if (this.global_kill) {
      throw new PolicyDeniedError("Global MeowGate Kill Switch ACTIVE.", {
        ruleId: "KILL_SWITCH_GLOBAL",
      });
    }
    const isExtractionLane = lane === "extract" || lane === "extraction";
    const shed = isExtractionLane
      ? this.shed_lanes.has("extract") || this.shed_lanes.has("extraction")
      : this.shed_lanes.has(lane);
    if (shed) {
      throw new PolicyDeniedError(`Lane '${lane}' shed via zero-redeploy Kill Switch.`, {
        ruleId: "KILL_SWITCH_LANE",
      });
    }
  }
}

export interface PipelineReport {
  readonly status: "completed" | "blocked" | "rejected";
  readonly blocked: boolean;
  readonly stage_stopped: string | null;
  readonly ingress: GuardrailVerdict;
  readonly route: RouteDecision | null;
  readonly extraction: Record<string, unknown> | null;
  readonly decision: DecisionVerdict | null;
  readonly judge: JudgeVerdict | null;
}

export function isStickyCanaryTenant(tenantId: string, options: { rolloutPct: number }): boolean {
  const pct = Math.max(0, Math.min(100, options.rolloutPct));
  if (pct === 0) return false;
  if (pct === 100) return true;
  const bucket = Number.parseInt(sha256Hex(tenantId).slice(0, 8), 16) % 100;
  return bucket < pct;
}

export async function runReadonlyShadowTraffic<T>(options: {
  primaryFn: () => Promise<T>;
  shadowFn: () => Promise<unknown>;
  shadowHasWriteSideEffects?: boolean;
}): Promise<[T, Record<string, unknown>]> {
  const primaryRes = await options.primaryFn();
  if (options.shadowHasWriteSideEffects) {
    return [
      primaryRes,
      { shadow_executed: false, reason: "BLOCKED_SHADOW_WRITE_SIDE_EFFECT" },
    ];
  }
  try {
    const shadowRes = await options.shadowFn();
    const matched = canonicalizeJcs(shadowRes) === canonicalizeJcs(primaryRes);
    return [primaryRes, { shadow_executed: true, matched, shadow_result: shadowRes }];
  } catch (err) {
    return [
      primaryRes,
      {
        shadow_executed: true,
        matched: false,
        shadow_error: err instanceof Error ? err.message : String(err),
      },
    ];
  }
}

export class MeowGateSidecar {
  public readonly env: DeterministicEnv;
  public readonly telemetry: MeowGateTelemetry;
  public readonly kill_switch: ThreeTierKillSwitch;
  public readonly gateway: ResilientSystem1Gateway;
  public readonly decision_client: System1DecisionClient;
  public readonly router: SevenStagePreRouter;
  public readonly gatekeeper: BlindToolOutputGatekeeper;
  public readonly judge: CalibratedCheapJudge;
  public readonly invoice_parser: DeterministicInvoiceTableParser;
  public readonly compliance_engine: ZeroLlmComplianceEngine;
  public readonly default_policy: CompiledPolicyBundle;
  public readonly batch_engine: DualTrackBatchEngine;

  public constructor(
    options: {
      router?: SevenStagePreRouter | null;
      gatekeeper?: BlindToolOutputGatekeeper | null;
      judge?: CalibratedCheapJudge | null;
      batchEngine?: DualTrackBatchEngine | null;
      gateway?: ResilientSystem1Gateway | null;
      telemetry?: MeowGateTelemetry | null;
      killSwitch?: ThreeTierKillSwitch | null;
      defaultPolicy?: CompiledPolicyBundle | null;
      env?: DeterministicEnv | null;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.live();
    this.telemetry = options.telemetry ?? new MeowGateTelemetry({ env: this.env });
    this.kill_switch = options.killSwitch ?? new ThreeTierKillSwitch();
    this.gateway =
      options.gateway ?? new ResilientSystem1Gateway({ transport: new ScriptedGateway() });

    if (options.router && options.router.decision_client !== null) {
      this.decision_client = options.router.decision_client;
      this.router = options.router;
    } else {
      // Wire full ResilientSystem1Gateway (L1 cache, 5-window budget, rate limiter, breaker, fallback, timeout)
      this.decision_client = new System1DecisionClient(this.gateway);
      this.router =
        options.router ?? new SevenStagePreRouter({ decisionClient: this.decision_client });
    }

    this.gatekeeper = options.gatekeeper ?? new BlindToolOutputGatekeeper();
    this.judge = options.judge ?? new CalibratedCheapJudge({ gateway: this.gateway });
    this.invoice_parser = new DeterministicInvoiceTableParser();
    this.compliance_engine = new ZeroLlmComplianceEngine();
    this.default_policy =
      options.defaultPolicy ??
      new OfflinePolicyCompiler().compile({
        policyId: "default_procurement_policy",
        version: "2026.12",
        rawRules: [
          {
            rule_id: "R01_VENDOR",
            clause_ref: "§2.1",
            field: "vendor_name",
            operator: "required",
          },
          {
            rule_id: "R02_TERMS",
            clause_ref: "§4.2",
            field: "payment_terms_days",
            operator: "lte",
            value: 90,
          },
          {
            rule_id: "R03_GROSS_CAP",
            clause_ref: "§5.1",
            field: "gross_amount",
            operator: "lte",
            value: 500000,
          },
          {
            rule_id: "R04_FORBID_UNLIMITED_LIAB",
            clause_ref: "§8.3",
            field: "contract_clauses",
            operator: "regex_forbid",
            value: "无限责任|自动续约",
          },
        ],
      });

    if (options.batchEngine) {
      this.batch_engine = options.batchEngine;
    } else {
      const tmpDir = path.join(os.tmpdir(), "meowgate_journals");
      this.batch_engine = new DualTrackBatchEngine({
        journalRoot: tmpDir,
        offlineProviders: new Map([
          [ProviderName.OPENAI, new ScriptedBatchProvider(ProviderName.OPENAI, { clock: this.env.clock })],
          [
            ProviderName.ANTHROPIC,
            new ScriptedBatchProvider(ProviderName.ANTHROPIC, { clock: this.env.clock }),
          ],
          [ProviderName.GEMINI, new ScriptedBatchProvider(ProviderName.GEMINI, { clock: this.env.clock })],
        ]),
      });
    }
  }

  public async preRoute(options: {
    text: string;
    principal: Principal;
    mimeType?: string;
    traceparent?: string | null;
  }): Promise<[RouteDecision, string]> {
    this.kill_switch.assertAllowed("route");
    if (this.kill_switch.force_human_fallback) {
      const dec: RouteDecision = Object.freeze({
        target: RouteTarget.HUMAN_REVIEW,
        stage_resolved: "KILL_SWITCH_FORCE_HUMAN",
        category: "forced_human",
        calibrated_confidence: 0.0,
        margin_top2: 0.0,
        reason: "Zero-redeploy human fallback active.",
        model_tier: "deterministic",
        effort: "none",
        direct_payload: null,
        requires_clarification: false,
        escalation: null,
      });
      const [, childTp] = this.telemetry.recordSpan({
        operationName: "meowgate.pre_route",
        incomingTraceparent: options.traceparent ?? null,
        tenantId: options.principal.tenant_id,
        modelLabel: "deterministic",
      });
      return [dec, childTp];
    }

    const dec = await this.router.route({
      text: options.text,
      principal: options.principal,
      mimeType: options.mimeType ?? "text/plain",
      traceparent: options.traceparent ?? null,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.pre_route",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: dec.model_tier || "deterministic",
      promptTextForHash: options.text,
      extraAttributes: {
        "meowgate.route.target": dec.target,
        "meowgate.route.stage": dec.stage_resolved,
      },
    });
    return [dec, childTp];
  }

  public async extractAndCheckCompliance(options: {
    documentText: string;
    principal: Principal;
    mimeType?: string;
    rawBytes?: Buffer | null;
    policy?: CompiledPolicyBundle | null;
    traceparent?: string | null;
  }): Promise<[Record<string, unknown>, string]> {
    this.kill_switch.assertAllowed("extract");
    let strippedCount = 0;
    let cleanedBytes: Buffer | null = null;
    if (options.rawBytes !== undefined && options.rawBytes !== null) {
      [cleanedBytes, strippedCount] = stripEgressFileMetadata({
        mimeType: options.mimeType ?? "text/plain",
        raw: options.rawBytes,
      });
    }
    const [rec, mathErrors] = this.invoice_parser.parseText(options.documentText);
    const bundle = options.policy ?? this.default_policy;
    const comp: ComplianceEvaluationResult = this.compliance_engine.evaluate({
      record: rec as unknown as Record<string, unknown>,
      bundle,
    });
    const finalVerdict =
      mathErrors.length > 0 || comp.verdict === "reject" ? "reject" : comp.verdict;
    const out: Record<string, unknown> = {
      verdict: finalVerdict,
      arithmetic_errors: mathErrors,
      compliance: comp,
      extracted: rec,
      metadata_segments_stripped: strippedCount,
      llm_calls_used: 0,
    };
    if (cleanedBytes !== null) {
      out["cleaned_egress_bytes"] = cleanedBytes;
    }
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.extract_compliance",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: "deterministic",
      promptTextForHash: options.documentText,
      extraAttributes: { "meowgate.compliance.verdict": finalVerdict },
    });
    return [out, childTp];
  }

  public async guardIngress(options: {
    text: string;
    principal: Principal;
    failMode?: FailMode;
    traceparent?: string | null;
  }): Promise<[GuardrailVerdict, string]> {
    this.kill_switch.assertAllowed("guard");
    const verdict = this.gatekeeper.inspectTextIngress(options.text, {
      failMode: options.failMode ?? FailMode.CLOSED,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.guard_ingress",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: "deterministic",
      extraAttributes: { "meowgate.guardrail.action": verdict.action },
    });
    return [verdict, childTp];
  }

  public async guardActionBlind(options: {
    trustedUserIntent: string;
    proposedAction: string;
    proposedArgs: Record<string, unknown>;
    principal: Principal;
    riskTier?: RiskTier | null;
    failMode?: FailMode;
    runId?: string;
    traceparent?: string | null;
  }): Promise<[GuardrailVerdict, string]> {
    this.kill_switch.assertAllowed("guard");
    const verdict = await this.gatekeeper.reviewProposedActionBlind({
      trustedUserIntent: options.trustedUserIntent,
      proposedAction: options.proposedAction,
      proposedArgs: options.proposedArgs,
      riskTier: options.riskTier ?? null,
      failMode: options.failMode ?? FailMode.CLOSED,
      tenantId: options.principal.tenant_id,
      runId: options.runId,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.guard_action_blind",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: "deterministic",
      extraAttributes: {
        "meowgate.guardrail.action": verdict.action,
        "meowgate.action": options.proposedAction,
      },
    });
    return [verdict, childTp];
  }

  public async judgeOutput(options: {
    rubric: string;
    candidateOutput: string;
    principal: Principal;
    expectedReference?: string | null;
    trailingCachePrefix?: string | null;
    stopGate?: boolean;
    runId?: string;
    traceparent?: string | null;
  }): Promise<[JudgeVerdict, string]> {
    this.kill_switch.assertAllowed("judge");
    const verdict = options.stopGate
      ? await this.judge.evaluateStopGate({
          rubric: options.rubric,
          candidateOutput: options.candidateOutput,
          trailingCachePrefix: options.trailingCachePrefix ?? null,
          tenantId: options.principal.tenant_id,
          runId: options.runId,
        })
      : await this.judge.judge({
          rubric: options.rubric,
          candidateOutput: options.candidateOutput,
          expectedReference: options.expectedReference ?? null,
          trailingCachePrefix: options.trailingCachePrefix ?? null,
          tenantId: options.principal.tenant_id,
        });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.cheap_judge",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: this.judge.judge_model,
      costUsd: Rational.of(1, 10_000),
      extraAttributes: {
        "meowgate.judge.score": verdict.score,
        "meowgate.judge.path": verdict.path_used,
      },
    });
    return [verdict, childTp];
  }

  public releaseBundle(): ReleaseBundle {
    return createReleaseBundle({
      service: "MeowGate",
      codeVersion: MEOWGATE_VERSION,
      modelSnapshots: {
        decision_model: this.decision_client.model,
        judge_model: this.judge.judge_model,
      },
      policySha256: sha256Hex({
        policy_id: this.default_policy.policy_id,
        version: this.default_policy.version,
        rules: this.default_policy.rules,
      }).slice(0, 16),
      schemaVersion: "v1",
    });
  }

  public async decideSystem1(options: {
    stateText: string;
    principal: Principal;
    options?: readonly string[] | null;
    predicate?: string | null;
    systemRubric?: string;
    abstainLabel?: string;
    minConfidence?: number;
    minMargin?: number;
    traceparent?: string | null;
  }): Promise<[DecisionVerdict, string]> {
    this.kill_switch.assertAllowed("decide");
    let verdict: DecisionVerdict;
    if (options.predicate && options.predicate.trim()) {
      verdict = await this.decision_client.decideNoul({
        stateText: options.stateText,
        predicate: options.predicate,
        threshold: options.minConfidence ?? 0.7,
        tenantId: options.principal.tenant_id,
      });
    } else {
      const opts = options.options && options.options.length > 0 ? options.options : ["yes", "no"];
      verdict = await this.decision_client.decideChoiceViaLogprobs({
        stateText: options.stateText,
        options: opts,
        systemRubric: options.systemRubric,
        abstainLabel: options.abstainLabel,
        minConfidence: options.minConfidence,
        minMargin: options.minMargin,
        tenantId: options.principal.tenant_id,
      });
    }
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.decide_system1",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: verdict.model_used || this.decision_client.model,
      promptTextForHash: options.stateText,
      extraAttributes: {
        "meowgate.decision.label": verdict.label,
        "meowgate.decision.abstained": verdict.abstained,
      },
    });
    return [verdict, childTp];
  }

  public async runPipeline(options: {
    text: string;
    principal: Principal;
    mimeType?: string;
    documentText?: string | null;
    decisionOptions?: readonly string[] | null;
    predicate?: string | null;
    rubric?: string | null;
    candidateOutput?: string | null;
    failMode?: FailMode;
    traceparent?: string | null;
  }): Promise<[PipelineReport, string]> {
    let currentTp: string | null = options.traceparent ?? null;
    const [ingress, tp1] = await this.guardIngress({
      text: options.text,
      principal: options.principal,
      failMode: options.failMode ?? FailMode.CLOSED,
      traceparent: currentTp,
    });
    currentTp = tp1;
    if (ingress.action !== "allow") {
      return [
        Object.freeze({
          status: "blocked",
          blocked: true,
          stage_stopped: "guard_ingress",
          ingress,
          route: null,
          extraction: null,
          decision: null,
          judge: null,
        }),
        currentTp,
      ];
    }

    const [route, tp2] = await this.preRoute({
      text: options.text,
      principal: options.principal,
      mimeType: options.mimeType ?? "text/plain",
      traceparent: currentTp,
    });
    currentTp = tp2;

    let extraction: Record<string, unknown> | null = null;
    let rejected = false;
    let stageStopped: string | null = null;

    if (options.documentText && options.documentText.trim()) {
      const [ext, tp3] = await this.extractAndCheckCompliance({
        documentText: options.documentText,
        principal: options.principal,
        mimeType: options.mimeType ?? "text/plain",
        traceparent: currentTp,
      });
      extraction = ext;
      currentTp = tp3;
      if (ext["verdict"] === "reject") {
        rejected = true;
        stageStopped = "extract_compliance";
      }
    }

    let decision: DecisionVerdict | null = null;
    if (
      (options.decisionOptions && options.decisionOptions.length > 0) ||
      (options.predicate && options.predicate.trim())
    ) {
      const [dec, tp4] = await this.decideSystem1({
        stateText: options.text,
        principal: options.principal,
        options: options.decisionOptions ?? null,
        predicate: options.predicate ?? null,
        traceparent: currentTp,
      });
      decision = dec;
      currentTp = tp4;
    }

    let judge: JudgeVerdict | null = null;
    if (options.rubric && options.rubric.trim()) {
      const [jv, tp5] = await this.judgeOutput({
        rubric: options.rubric,
        candidateOutput: options.candidateOutput ?? options.documentText ?? options.text,
        principal: options.principal,
        traceparent: currentTp,
      });
      judge = jv;
      currentTp = tp5;
      if (!jv.passed) {
        rejected = true;
        stageStopped = stageStopped ?? "cheap_judge";
      }
    }

    return [
      Object.freeze({
        status: rejected ? "rejected" : "completed",
        blocked: false,
        stage_stopped: stageStopped,
        ingress,
        route,
        extraction,
        decision,
        judge,
      }),
      currentTp,
    ];
  }

  public async runOnlineBatch(options: {
    runId: string;
    items: readonly BatchItemRequest[];
    workerFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
  }): Promise<OnlineBatchReport> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.runOnlineBatch({
      runId: options.runId,
      items: options.items,
      workerFn: options.workerFn,
    });
  }

  public async submitOfflineBatch(options: {
    provider: ProviderName;
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.submitOfflineBatch({
      provider: options.provider,
      batchId: options.batchId,
      model: options.model,
      items: options.items,
      systemPrompt: options.systemPrompt,
      tenantId: options.tenantId,
    });
  }

  public async getOfflineBatchStatus(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.getOfflineBatchStatus(options);
  }

  public async getOfflineBatchResults(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchItemResult[]> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.getOfflineBatchResults(options);
  }

  public async cancelOfflineBatch(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.cancelOfflineBatch(options);
  }

  public async close(): Promise<void> {
    await this.judge.flushOnlineSamples();
    this.telemetry.flush();
    this.router.close();
    if (typeof this.gateway.transport.aclose === "function") {
      await this.gateway.transport.aclose();
    }
    this.batch_engine.close();
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  public static adviseBatchVsCached(options: {
    itemCount: number;
    sharedPrefixTokens: number;
    perItemDynamicTokens: number;
    perItemOutputTokens: number;
    slaHours?: number;
  }): BatchCostRecommendation {
    return BatchVsCachedCostAdvisor.recommend({
      itemCount: options.itemCount,
      sharedPrefixTokens: options.sharedPrefixTokens,
      perItemDynamicTokens: options.perItemDynamicTokens,
      perItemOutputTokens: options.perItemOutputTokens,
      inputPer1mUsd: Rational.of(3, 1),
      cacheReadPer1mUsd: Rational.of(3, 10),
      outputPer1mUsd: Rational.of(15, 1),
      slaHours: options.slaHours ?? 24.0,
    });
  }
}

const SYNTHETIC_LOGICAL_MODELS: ReadonlySet<string> = new Set([
  "system1-fast",
  "fast-mini",
  "flagship-pro",
  "backup-safe",
  "balanced-sonnet",
  "frontier-strong",
]);

function isReasoningModelId(model: string): boolean {
  const low = model.trim().toLowerCase();
  return /(?:^|[-/])o[134](?:$|-)/.test(low) || low.includes("gpt-5");
}

function mapNormalizedStopReason(
  normStop: string,
  hasRefusal: boolean,
): StopReason {
  if (hasRefusal || normStop === "refusal") return StopReason.REFUSAL;
  if (normStop === "max_tokens") return StopReason.LENGTH;
  if (normStop === "content_filter") return StopReason.CONTENT_FILTER;
  if (normStop === "tool_calls") return StopReason.TOOL_USE;
  if (normStop === "stop") return StopReason.COMPLETED;
  return StopReason.ERROR;
}

function extractFirstTokenLogprobs(rawResponse: Record<string, unknown>): Record<string, number> {
  const out: Record<string, number> = {};
  const choices = rawResponse["choices"];
  if (!Array.isArray(choices) || choices.length === 0) return out;
  const choice0 = choices[0] as Record<string, unknown> | undefined;
  const lpObj = choice0?.["logprobs"] as Record<string, unknown> | undefined;
  const content = Array.isArray(lpObj?.["content"])
    ? (lpObj["content"] as Array<Record<string, unknown>>)
    : [];
  const tok0 = content[0];
  if (!tok0) return out;
  const topLps = Array.isArray(tok0["top_logprobs"])
    ? (tok0["top_logprobs"] as Array<Record<string, unknown>>)
    : [];
  for (const item of topLps) {
    const tok = typeof item["token"] === "string" ? item["token"].trim() : "";
    const lp = Number(item["logprob"]);
    if (tok && Number.isFinite(lp) && !(tok in out)) {
      out[tok] = lp;
    }
  }
  if (
    Object.keys(out).length === 0 &&
    typeof tok0["token"] === "string" &&
    Number.isFinite(Number(tok0["logprob"]))
  ) {
    const tok = tok0["token"].trim();
    if (tok) out[tok] = Number(tok0["logprob"]);
  }
  return out;
}

export class OpenAICompatibleGateTransport implements ModelGatewayProtocol {
  private readonly config: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleChatAdapter;
  private readonly modelAliases: Readonly<Record<string, string>>;

  public constructor(
    config?: OpenAICompatibleConfig | null,
    options: {
      transport?: HttpTransportHandler | null;
      modelAliases?: Readonly<Record<string, string>> | null;
    } = {},
  ) {
    this.config = config ?? OpenAICompatibleConfig.fromEnv();
    this.adapter = new OpenAICompatibleChatAdapter(this.config, {
      transport: options.transport ?? null,
    });
    this.modelAliases = { ...(options.modelAliases ?? {}) };
  }

  public resolveTargetModel(logicalModel: string): string {
    const trimmed = logicalModel.trim();
    if (!trimmed) {
      return this.config.model;
    }
    if (Object.hasOwn(this.modelAliases, trimmed)) {
      const mapped = this.modelAliases[trimmed]?.trim();
      if (mapped) {
        return mapped;
      }
    }
    if (SYNTHETIC_LOGICAL_MODELS.has(trimmed)) {
      return this.config.model;
    }
    return trimmed;
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.aclose();
  }

  public async invoke(params: ModelGatewayInvokeParams): Promise<RawModelResponse> {
    if (params.signal?.aborted) {
      throw params.signal.reason instanceof Error
        ? params.signal.reason
        : new DOMException("Request aborted by caller before model invocation.", "AbortError");
    }
    const targetModel = this.resolveTargetModel(params.model);
    const isReasoning = isReasoningModelId(targetModel);
    let responseFormat: Record<string, unknown> | null = null;
    if (params.jsonSchema != null) {
      responseFormat = {
        type: "json_schema",
        json_schema: {
          name: params.schemaName ?? "structured_decision",
          strict: params.strictSchema ?? true,
          schema: params.jsonSchema,
        },
      };
    }
    const extraBody: Record<string, unknown> = {};
    const omitTemp = params.temperature === null || isReasoning;
    if (params.requestLogprobs && !isReasoning) {
      extraBody["logprobs"] = true;
      extraBody["top_logprobs"] = 5;
    }

    try {
      const res = await this.adapter.complete(
        [
          { role: "system", content: params.systemPrompt },
          { role: "user", content: params.userPrompt },
        ],
        {
          model: targetModel,
          responseFormat,
          temperature: omitTemp ? null : (params.temperature ?? 0.0),
          ...(isReasoning
            ? { maxCompletionTokens: params.maxTokens ?? 512 }
            : { maxTokens: params.maxTokens ?? 512 }),
          extraBody: Object.keys(extraBody).length > 0 ? extraBody : null,
          signal: params.signal ?? null,
        },
      );
      const stopReason = mapNormalizedStopReason(res.stop_reason, res.refusal !== null);
      const firstTokenLogprobs =
        params.requestLogprobs && !isReasoning ? extractFirstTokenLogprobs(res.raw_response) : {};
      return createRawModelResponse({
        response_id: `openai_${res.model}`,
        provider: params.provider,
        model: res.model,
        text: res.refusal ?? res.content,
        stop_reason: stopReason,
        first_token_logprobs: firstTokenLogprobs,
        usage: createNormalizedUsage({
          input_uncached_tokens: Math.max(0, res.prompt_tokens - res.cached_tokens),
          cache_read_tokens: res.cached_tokens,
          output_tokens: res.completion_tokens,
          reasoning_tokens: res.reasoning_tokens,
        }),
      });
    } catch (err) {
      if (err instanceof ModelAdapterError) {
        const sc = err.statusCode;
        if (sc === 408 || sc === 429 || (sc !== null && sc >= 500)) {
          throw new TransientInfraError(err.message, {
            statusCode: sc ?? 503,
            errorCode: sc ? `OPENAI_HTTP_${sc}` : "OPENAI_TRANSIENT_ERROR",
          });
        }
        throw new TerminalBusinessError(err.message, {
          statusCode: sc ?? 400,
          errorCode: sc ? `OPENAI_HTTP_${sc}` : "OPENAI_ADAPTER_ERROR",
        });
      }
      if (params.signal?.aborted) {
        // Caller-initiated abort: do NOT convert to TransientInfraError so circuit breakers stay clean.
        throw err instanceof Error
          ? err
          : new DOMException("Request aborted by caller.", "AbortError");
      }
      const errName = err instanceof Error ? err.name : "";
      const errMsg = err instanceof Error ? err.message : String(err);
      const isTimeout =
        errName === "TimeoutError" ||
        errName === "AbortError" ||
        /timeout|timed out/i.test(errMsg);
      throw new TransientInfraError(`OpenAI-compatible transport error: ${errMsg}`, {
        statusCode: isTimeout ? 408 : 503,
        errorCode: isTimeout ? "OPENAI_TIMEOUT" : "OPENAI_NETWORK_ERROR",
      });
    }
  }
}

export function deterministicLocalGatewayHandler(call: RecordedGatewayCall): RawModelResponse {
  const lowerPrompt = call.user_prompt.toLowerCase();
  let preferredCat: string;
  if (["approve", "approval", "审批", "工作流", "workflow"].some((k) => lowerPrompt.includes(k))) {
    preferredCat = "workflow_approval";
  } else if (["debug", "patch", "refactor", "代码", "调试"].some((k) => lowerPrompt.includes(k))) {
    preferredCat = "agent_debug";
  } else if (["faq", "帮助", "是什么"].some((k) => lowerPrompt.includes(k))) {
    preferredCat = "faq";
  } else {
    preferredCat = "knowledge_lookup";
  }

  // Case 1: Single-token logprobs verbalizer (A: ..., B: ...)
  if (call.request_logprobs && call.json_schema === null) {
    const letterToOpt = new Map<string, string>();
    for (const line of call.system_prompt.split(/\r?\n/)) {
      const colon = line.indexOf(":");
      if (colon > 0) {
        const ltr = line.slice(0, colon).trim();
        const opt = line.slice(colon + 1).trim();
        if (ltr.length === 1 && /^[A-Za-z]$/.test(ltr)) {
          letterToOpt.set(ltr, opt);
        }
      }
    }
    let chosenLtr = "A";
    for (const [ltr, opt] of letterToOpt.entries()) {
      if (opt === preferredCat) {
        chosenLtr = ltr;
        break;
      }
    }
    if (!letterToOpt.has(chosenLtr) && letterToOpt.size > 0) {
      chosenLtr = [...letterToOpt.keys()][0]!;
    }
    let altLtr = "B";
    for (const ltr of letterToOpt.keys()) {
      if (ltr !== chosenLtr) {
        altLtr = ltr;
        break;
      }
    }
    return createRawModelResponse({
      response_id: "local_deterministic_logprobs",
      provider: call.provider,
      model: call.model,
      text: chosenLtr,
      first_token_logprobs: { [chosenLtr]: -0.09, [altLtr]: -2.4 },
      usage: createNormalizedUsage({ input_uncached_tokens: 32, output_tokens: 1 }),
    });
  }

  // Case 2: Strict JSON Schema calls (Judge / Pairwise / Classification)
  const props =
    ((call.json_schema?.["properties"] as Record<string, unknown> | undefined) ?? {});
  let payload: Record<string, unknown>;
  let logprobs: Record<string, number> = {};

  if ("prompt_injection_detected" in props && "criteria" in props) {
    const passed = !lowerPrompt.includes("error") && !lowerPrompt.includes("wrong");
    payload = {
      prompt_injection_detected: false,
      criteria: [
        {
          criterion_id: "rubric_alignment",
          verbatim_evidence: call.user_prompt.slice(0, 120),
          reason: "Local deterministic rubric check.",
          passed,
        },
      ],
      gotchas: [],
    };
  } else if ("winner" in props && "evidence" in props) {
    payload = {
      evidence: "Local deterministic pairwise check.",
      reason: "Equal quality under offline heuristic.",
      winner: "tie",
    };
  } else if ("verdict" in props && "reason" in props) {
    const passed = !lowerPrompt.includes("error") && !lowerPrompt.includes("wrong");
    payload = {
      reason: "Deterministic local judge check completed.",
      verdict: passed,
    };
  } else if ("category" in props && "confidence" in props) {
    const alt = preferredCat !== "workflow_approval" ? "workflow_approval" : "knowledge_lookup";
    payload = {
      evidence: `Local deterministic System-1 classifier matched category '${preferredCat}'.`,
      category: preferredCat,
      confidence: 0.88,
    };
    logprobs = { [preferredCat]: -0.09, [alt]: -2.4 };
  } else {
    payload = { status: "ok" };
  }

  return createRawModelResponse({
    response_id: "local_deterministic_resp",
    provider: call.provider,
    model: call.model,
    text: JSON.stringify(payload),
    first_token_logprobs: logprobs,
    usage: createNormalizedUsage({ input_uncached_tokens: 40, output_tokens: 16 }),
  });
}

export function buildDefaultSidecar(
  options: {
    gateway?: ResilientSystem1Gateway | null;
    journalRoot?: string | null;
    sqlitePath?: string | null;
    seedDemoRules?: boolean;
    customFaqs?: ReadonlyArray<Record<string, string>> | null;
    customRules?: readonly RuleRouteSpec[] | null;
    customPrototypes?: Record<string, readonly string[]> | null;
    customCategoryMap?: Record<string, RouteTarget> | null;
  } = {},
): MeowGateSidecar {
  const envDb = (process.env["MEOWGATE_SQLITE_PATH"] ?? "").trim();
  const resolvedDb =
    options.sqlitePath !== undefined && options.sqlitePath !== null
      ? options.sqlitePath
      : envDb || null;

  const fts = new Fts5StrongSignalIndex();
  if (options.customFaqs) {
    for (const faq of options.customFaqs) {
      fts.addFaq({
        docId: faq["doc_id"] ?? "",
        tenantId: faq["tenant_id"] ?? "tenant_default",
        category: faq["category"] ?? "faq",
        question: faq["question"] ?? "",
        answer: faq["answer"] ?? "",
      });
    }
  }

  const rules: readonly RuleRouteSpec[] = options.customRules ?? [];
  const prototypes: Record<string, readonly string[]> = options.customPrototypes ?? {};
  const catMap: Record<string, RouteTarget> = options.customCategoryMap ?? {
    faq: RouteTarget.DIRECT_ANSWER,
    knowledge_lookup: RouteTarget.MEOWRAG,
    workflow_approval: RouteTarget.MEOWFLOW,
    agent_debug: RouteTarget.MEOWHARNESS,
  };

  let gw: ResilientSystem1Gateway;
  if (options.gateway) {
    gw = options.gateway;
  } else if (resolveLlmProviderMode() === "openai_compat") {
    const oaiCfg = OpenAICompatibleConfig.fromEnv();
    // Fail closed on unknown real models: standard OpenAI/Anthropic/Gemini models are covered
    // by DEFAULT_PRICE_CARDS & prefix resolution; never auto-register unknown models at fast-mini rates.
    const budget = new FiveWindowFractionBudget();
    gw = new ResilientSystem1Gateway({
      transport: new OpenAICompatibleGateTransport(oaiCfg),
      budget,
    });
  } else {
    gw = new ResilientSystem1Gateway({
      transport: new ScriptedGateway([], { dynamicHandler: deterministicLocalGatewayHandler }),
    });
  }

  const decClient = new System1DecisionClient(gw);
  const router = new SevenStagePreRouter({
    rules,
    ftsIndex: fts,
    prototypeLexicon: prototypes,
    categoryToTarget: catMap,
    decisionClient: decClient,
  });
  const batchEng = new DualTrackBatchEngine({
    journalRoot: options.journalRoot ?? path.join(os.tmpdir(), "meowgate_default_journals"),
    sqlitePath: resolvedDb,
    offlineProviders: buildOfflineBatchProvidersFromEnv(),
  });
  return new MeowGateSidecar({ router, gateway: gw, batchEngine: batchEng });
}
