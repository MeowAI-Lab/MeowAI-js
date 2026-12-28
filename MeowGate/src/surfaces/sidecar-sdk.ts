/**
 * Native zero-latency TypeScript Sidecar SDK powering MeowFlow Middleware, MeowHarness Hooks, REST & Stateless MCP.
 */

import os from "node:os";
import path from "node:path";

import {
  type AsyncIpResolver,
  type HttpTransportHandler,
  ModelAdapterError,
  type ModelAdapterProtocol,
  type OpenAICompatibleConfig,
  type PinnedFetchImpl,
  type PinnedHttpResponse,
  Rational,
  type ReleaseBundle,
  type ResponseFormatSpec,
  StandardKillSwitchController,
  StandardKillSwitchLevel,
  type TypedSchemaContract,
  VendorAdapterConfig,
  canonicalizeJcs,
  createModelAdapter,
  createReleaseBundle,
  logsumexpPair,
  resolveVendorAdapterProvider,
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
  ServiceTier,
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
  type OffloadTaskSpec,
  type SyncAsyncOffloadResult,
  SyncAsyncOffloadRouter,
} from "../engines/batch/offload.js";
import {
  type CompiledPolicyBundle,
  type ComplianceEvaluationResult,
  OfflinePolicyCompiler,
  ZeroLlmComplianceEngine,
} from "../engines/extraction/compliance-rules.js";
import {
  type CrossVerificationResult,
  type ExtractionModelSpec,
  ZeroToleranceCrossVerifier,
} from "../engines/extraction/cross-verify.js";
import {
  DeterministicInvoiceTableParser,
  type PageProbeTuple,
} from "../engines/extraction/document-and-vision.js";
import {
  type DualTrackReport,
  DualTrackSeriousReportEngine,
  type FormulaAssertion,
  type LockedMetric,
  type NarrativeGeneratorFn,
} from "../engines/extraction/serious-report.js";
import {
  type BatchBudgetPreflight,
  FiveWindowFractionBudget,
  ResilientSystem1Gateway,
} from "../engines/gateway/budget-and-resilience.js";
import {
  type LockedPromptPrefix,
  PromptPrefixAssembler,
} from "../engines/gateway/caching.js";
import {
  type PreparedDocumentIngress,
  SafeIngressGate,
} from "../engines/ingress/document-gate.js";
import { GracefulDegradationController } from "../engines/ops/degradation-and-guard.js";
import {
  type CascadeOutcome,
  type CascadeTierSpec,
  type NaturalLanguageCompilerFn,
  type PolicyCompilationOutcome,
  type ShapeSanityGroundingGate,
  ThinkingBudgetCascadeEngine,
} from "../engines/policy/index.js";
import {
  Fts5StrongSignalIndex,
  type RuleRouteSpec,
  SevenStagePreRouter,
} from "../engines/routing/router-and-pipelines.js";
import {
  CalibratedCheapJudge,
  JudgeCalibrationGate,
  type JudgeCalibrationReport,
} from "../engines/sidecar/cheap-judge.js";
import { BlindToolOutputGatekeeper } from "../engines/sidecar/gatekeeper.js";
import {
  type BinaryEvalSample,
  type BusinessCostMatrix,
  BusinessEconomicsEvaluator,
  type ClassificationEconomicsReport,
  type ThresholdOptimizationResult,
} from "../evals/business-metrics.js";
import {
  type DirtySuiteVerificationReport,
  type HardNegativeEvalReport,
  HardNegativeLibrary,
  verifyDirtySuiteAgainstGate,
} from "../evals/dirty-and-hard-negatives.js";
import {
  type StructuredCallResult,
  StructuredOutputPipeline,
  toolFreeSettings,
} from "../engines/structured/schema-and-repair.js";
import {
  type DistillationPolicyVerdict,
  type DistillationServingSpec,
  SpotCapacityAdvisor,
  type SpotCapacityPlan,
  System1DecisionClient,
  validateDistillationServingSpec,
} from "../engines/system1/index.js";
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
  public shed_tools = new Set<string>();
  public force_human_fallback = false;

  public get level(): string {
    if (this.global_kill) return StandardKillSwitchLevel.GLOBAL_KILL;
    if (this.force_human_fallback) return StandardKillSwitchLevel.DEGRADED_READ_ONLY;
    if (this.shed_lanes.size > 0 || this.shed_tools.size > 0) {
      return StandardKillSwitchLevel.TOOL_SHEDDING;
    }
    return StandardKillSwitchLevel.NORMAL;
  }

  public applyStandard(params: {
    level?: string | StandardKillSwitchLevel | null;
    active?: boolean | null;
    reason?: string;
    updatedBy?: string;
    shedLanes?: readonly string[] | null;
    shedTools?: readonly string[] | null;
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
      this.shed_tools.clear();
      this.force_human_fallback = false;
    } else if (resolved === StandardKillSwitchLevel.GLOBAL_KILL) {
      this.global_kill = true;
    } else if (resolved === StandardKillSwitchLevel.TOOL_SHEDDING) {
      this.global_kill = false;
      this.force_human_fallback = false;
      const incomingTools = params.shedTools?.filter((t) => Boolean(t?.trim())) ?? [];
      this.shed_tools = new Set(incomingTools);
      if (params.shedLanes && params.shedLanes.length > 0) {
        this.shed_lanes = new Set(params.shedLanes);
      } else if (this.shed_tools.size === 0) {
        this.shed_lanes = new Set(["batch", "extraction"]);
      } else {
        this.shed_lanes.clear();
      }
    } else if (resolved === StandardKillSwitchLevel.DEGRADED_READ_ONLY) {
      this.global_kill = false;
      this.shed_lanes.clear();
      this.shed_tools.clear();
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
  public readonly degradation_controller: GracefulDegradationController;
  public readonly ingress: SafeIngressGate;
  public readonly enforce_strict_ingress_guard: boolean;
  public readonly gateway: ResilientSystem1Gateway;
  public readonly decision_client: System1DecisionClient;
  public readonly router: SevenStagePreRouter;
  public readonly gatekeeper: BlindToolOutputGatekeeper;
  public readonly judge: CalibratedCheapJudge;
  public readonly invoice_parser: DeterministicInvoiceTableParser;
  public readonly compliance_engine: ZeroLlmComplianceEngine;
  public readonly default_policy: CompiledPolicyBundle;
  public readonly batch_engine: DualTrackBatchEngine;
  public offload_router: SyncAsyncOffloadRouter;

  public constructor(
    options: {
      router?: SevenStagePreRouter | null;
      gatekeeper?: BlindToolOutputGatekeeper | null;
      judge?: CalibratedCheapJudge | null;
      batchEngine?: DualTrackBatchEngine | null;
      gateway?: ResilientSystem1Gateway | null;
      ingress?: SafeIngressGate | null;
      telemetry?: MeowGateTelemetry | null;
      killSwitch?: ThreeTierKillSwitch | null;
      degradationController?: GracefulDegradationController | null;
      defaultPolicy?: CompiledPolicyBundle | null;
      enforceStrictIngressGuard?: boolean;
      env?: DeterministicEnv | null;
    } = {},
  ) {
    this.env = options.env ?? DeterministicEnv.live();
    this.telemetry = options.telemetry ?? new MeowGateTelemetry({ env: this.env });
    this.kill_switch = options.killSwitch ?? new ThreeTierKillSwitch();
    this.degradation_controller =
      options.degradationController ??
      new GracefulDegradationController({ clock: this.env.clock });
    this.ingress = options.ingress ?? new SafeIngressGate();
    this.enforce_strict_ingress_guard = options.enforceStrictIngressGuard ?? false;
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
    this.offload_router = new SyncAsyncOffloadRouter(
      path.join(os.tmpdir(), "meowgate_offload_spools"),
    );
  }

  public prepareDocumentIngress(options: {
    rawBytes: Buffer | Uint8Array;
    mimeType?: string;
    filename?: string;
    pageProbes?: readonly PageProbeTuple[] | null;
  }): PreparedDocumentIngress {
    this.kill_switch.assertAllowed("extract");
    return this.ingress.prepareDocumentForExtraction(options.rawBytes, {
      mimeType: options.mimeType,
      filename: options.filename,
      pageProbes: options.pageProbes ?? null,
    });
  }

  public async fetchUrlSafely(options: {
    url: string;
    allowedDomains?: Iterable<string> | null;
    resolverOverride?: Record<string, string[]>;
    resolver?: AsyncIpResolver | null;
    allowHttpPlain?: boolean;
    timeoutMs?: number;
    maxResponseBytes?: number;
    headers?: Record<string, string>;
    fetchImpl?: PinnedFetchImpl | null;
  }): Promise<PinnedHttpResponse> {
    this.kill_switch.assertAllowed("extract");
    return this.ingress.fetchUrlSafely(options.url, {
      headers: options.headers,
      allowedDomains: options.allowedDomains ?? null,
      resolverOverride: options.resolverOverride,
      resolver: options.resolver ?? null,
      allowHttpPlain: options.allowHttpPlain,
      timeoutMs: options.timeoutMs,
      maxResponseBytes: options.maxResponseBytes,
      fetchImpl: options.fetchImpl ?? null,
    });
  }

  public unpackBatchZip(options: {
    rawZip: Buffer | Uint8Array;
    maxMembers?: number;
    maxTotalUncompressedBytes?: number;
    maxSingleFileBytes?: number;
    maxCompressionRatio?: number;
    allowNestedZip?: boolean;
  }): Record<string, Buffer> {
    this.kill_switch.assertAllowed("batch");
    return this.ingress.unpackZipSafely(options.rawZip, {
      maxMembers: options.maxMembers,
      maxTotalUncompressedBytes: options.maxTotalUncompressedBytes,
      maxSingleFileBytes: options.maxSingleFileBytes,
      maxCompressionRatio: options.maxCompressionRatio,
      allowNestedZip: options.allowNestedZip,
    });
  }

  public async preRoute(options: {
    text: string;
    principal: Principal;
    mimeType?: string;
    rawBytes?: Buffer | Uint8Array | null;
    traceparent?: string | null;
  }): Promise<[RouteDecision, string]> {
    this.kill_switch.assertAllowed("route");
    let cleanedText = this.ingress.sanitizeText(options.text);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleanedText, { failMode: FailMode.CLOSED });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
      cleanedText = gv.redacted_text ?? cleanedText;
    }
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

    const t0 = performance.now();
    const dec = await this.router.route({
      text: cleanedText,
      principal: options.principal,
      mimeType: options.mimeType ?? "text/plain",
      rawBytes: options.rawBytes ?? null,
      traceparent: options.traceparent ?? null,
    });
    const elapsedMs = Math.max(0.01, performance.now() - t0);
    const [, childTp] = this.telemetry.recordDecisionSpan({
      operationName: "meowgate.pre_route",
      label: dec.category || dec.target,
      confidence: dec.calibrated_confidence,
      abstained: dec.target === RouteTarget.HUMAN_REVIEW,
      escalated:
        dec.escalation !== null ||
        dec.target === RouteTarget.MEOWHARNESS ||
        dec.target === RouteTarget.HUMAN_REVIEW,
      jsonValid: true,
      degradationLevel: this.degradation_controller.effective_level,
      durationMs: elapsedMs,
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: dec.model_tier || "deterministic",
      promptTextForHash: cleanedText,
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
    filename?: string;
    pageProbes?: readonly PageProbeTuple[] | null;
    policy?: CompiledPolicyBundle | null;
    traceparent?: string | null;
  }): Promise<[Record<string, unknown>, string]> {
    this.kill_switch.assertAllowed("extract");
    const cleanedDocText = this.ingress.sanitizeText(options.documentText);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleanedDocText, { failMode: FailMode.CLOSED });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
    }
    let strippedCount = 0;
    let cleanedBytes: Buffer | null = null;
    let prepared: PreparedDocumentIngress | null = null;
    if (options.rawBytes !== undefined && options.rawBytes !== null) {
      prepared = this.ingress.prepareDocumentForExtraction(options.rawBytes, {
        mimeType: options.mimeType ?? "text/plain",
        filename: options.filename,
        pageProbes: options.pageProbes ?? null,
        strictJpeg: false,
      });
      cleanedBytes = prepared.cleaned_bytes;
      strippedCount = prepared.metadata_segments_stripped;
    }
    const [rec, mathErrors] = this.invoice_parser.parseText(cleanedDocText);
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
    if (prepared !== null) {
      out["effective_mime"] = prepared.effective_mime;
      out["page_routes"] = prepared.page_routes.map((pr) => ({
        page_index: pr.page_index,
        tier: pr.tier,
        reason: pr.reason,
      }));
    }
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.extract_compliance",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: "deterministic",
      promptTextForHash: cleanedDocText,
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

  public releaseBundle(
    options: {
      policySha256?: string;
      modelSnapshots?: Record<string, string>;
      promptPrefixSha256?: string;
      calibrationTemperature?: number;
      decisionThresholds?: Record<string, number>;
      evalGateDigest?: string;
    } = {},
  ): ReleaseBundle {
    const effTemp =
      options.calibrationTemperature !== undefined
        ? options.calibrationTemperature
        : this.decision_client.scaler.temperature;
    const effThresholds = options.decisionThresholds ?? {
      high_conf: this.router.high_conf_threshold,
      low_conf: this.router.low_conf_threshold,
      conflict_margin: this.router.conflict_margin_threshold,
    };
    return createReleaseBundle({
      service: "MeowGate",
      codeVersion: MEOWGATE_VERSION,
      modelSnapshots: options.modelSnapshots ?? {
        decision_model: this.decision_client.model,
        judge_model: this.judge.judge_model,
      },
      promptSha256: sha256Hex({
        service: "MeowGate",
        decision_model: this.decision_client.model,
        judge_model: this.judge.judge_model,
        prompt_prefix_sha256: options.promptPrefixSha256 ?? "",
        calibration_temperature: Number(effTemp.toFixed(6)),
        decision_thresholds: effThresholds,
      }),
      skillsSha256: sha256Hex("meowgate-system1-primitives-v1"),
      hooksSha256: sha256Hex("meowgate-blind-gatekeeper-v1"),
      policySha256:
        options.policySha256 ||
        sha256Hex({
          policy_id: this.default_policy.policy_id,
          version: this.default_policy.version,
          rules: this.default_policy.rules,
          degradation: this.degradation_controller.effective_level,
          eval_gate_digest: options.evalGateDigest ?? "",
        }),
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
    let cleanedStateText = this.ingress.sanitizeText(options.stateText);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleanedStateText, {
        failMode: FailMode.CLOSED,
      });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
      cleanedStateText = gv.redacted_text ?? cleanedStateText;
    }
    let verdict: DecisionVerdict;
    if (options.predicate && options.predicate.trim()) {
      verdict = await this.decision_client.decideNoul({
        stateText: cleanedStateText,
        predicate: options.predicate,
        threshold: options.minConfidence ?? 0.7,
        tenantId: options.principal.tenant_id,
      });
    } else {
      const opts = options.options && options.options.length > 0 ? options.options : ["yes", "no"];
      verdict = await this.decision_client.decideChoiceViaLogprobs({
        stateText: cleanedStateText,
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

  public async decideScore(options: {
    stateText: string;
    principal: Principal;
    scale?: readonly number[];
    systemRubric?: string;
    traceparent?: string | null;
  }): Promise<[DecisionVerdict, string]> {
    this.kill_switch.assertAllowed("decide");
    let cleanedStateText = this.ingress.sanitizeText(options.stateText);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleanedStateText, {
        failMode: FailMode.CLOSED,
      });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
      cleanedStateText = gv.redacted_text ?? cleanedStateText;
    }
    const verdict = await this.decision_client.decideScore({
      stateText: cleanedStateText,
      scale: options.scale,
      systemRubric: options.systemRubric,
      tenantId: options.principal.tenant_id,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.decide_score",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: verdict.model_used || this.decision_client.model,
      promptTextForHash: options.stateText,
      extraAttributes: {
        "meowgate.decision.label": verdict.label,
        "meowgate.decision.expected_score": verdict.expected_score ?? null,
      },
    });
    return [verdict, childTp];
  }

  public recordRouteFeedback(
    caseId: string,
    options: { goldLabel: string; shouldHaveEscalated?: boolean | null },
  ): Record<string, unknown> {
    const item = this.router.recordHumanOutcome(caseId, options);
    return {
      case_id: item.case_id,
      gold_label: item.gold_label,
      resolved: item.resolved,
      false_non_escalations: this.router.metrics.false_non_escalations,
      false_escalations: this.router.metrics.false_escalations,
    };
  }

  public async extractStructured<T extends Record<string, unknown>>(options: {
    text: string;
    contract: TypedSchemaContract<T>;
    principal: Principal;
    systemPrompt?: string;
    provider?: ProviderName;
    model?: string;
    textVerbosity?: "low" | "medium" | "high" | null;
    enforceEvidenceFirst?: boolean;
    traceparent?: string | null;
  }): Promise<readonly [StructuredCallResult<T>, string]> {
    this.kill_switch.assertAllowed("extract");
    let cleaned = this.ingress.sanitizeText(options.text);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleaned, { failMode: FailMode.CLOSED });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
      cleaned = gv.redacted_text ?? cleaned;
    }
    const pipe = new StructuredOutputPipeline(this.gateway, { maxRepairRetries: 2 });
    const result = await pipe.extractTyped({
      provider: options.provider ?? ProviderName.OPENAI,
      model: options.model ?? "fast-mini",
      systemPrompt:
        options.systemPrompt ??
        "Extract strictly matching the JSON Schema. Use null when evidence is absent.",
      userPrompt: cleaned,
      contract: options.contract,
      textVerbosity: options.textVerbosity ?? "low",
      enforceEvidenceFirst: options.enforceEvidenceFirst ?? false,
      tenantId: options.principal.tenant_id,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.extract_structured",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: options.model ?? "fast-mini",
      promptTextForHash: cleaned,
      extraAttributes: { "meowgate.extract.repairs": result.repairs_used },
    });
    return [result, childTp] as const;
  }

  public async crossVerifyExtraction<T extends Record<string, unknown>>(options: {
    documentText: string;
    contract: TypedSchemaContract<T>;
    modelA: ExtractionModelSpec;
    modelB: ExtractionModelSpec;
    principal: Principal;
    arithmeticVerifier?: ((rec: Record<string, unknown>) => readonly string[]) | null;
    docType?: string | null;
    traceparent?: string | null;
  }): Promise<readonly [CrossVerificationResult, string]> {
    this.kill_switch.assertAllowed("extract");
    const cleaned = this.ingress.sanitizeText(options.documentText);
    const pipe = new StructuredOutputPipeline(this.gateway, { maxRepairRetries: 2 });
    const verifier = new ZeroToleranceCrossVerifier({
      pipelineA: pipe,
      modelA: options.modelA,
      modelB: options.modelB,
    });
    const outcome = await verifier.verifyAndExtract({
      documentText: cleaned,
      contract: options.contract,
      docType: options.docType ?? null,
      arithmeticVerifier: options.arithmeticVerifier ?? null,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.cross_verify_extraction",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: options.modelA.model,
      promptTextForHash: cleaned,
      extraAttributes: {
        "meowgate.cross_verify.status": outcome.status,
        "meowgate.cross_verify.diffs": outcome.diffs.length,
      },
    });
    return [outcome, childTp] as const;
  }

  public async generateDualTrackReport(options: {
    reportId: string;
    metrics: readonly LockedMetric[];
    sourceChunks: Readonly<Record<string, string>>;
    narrativeGenerator: NarrativeGeneratorFn;
    principal: Principal;
    formulaAssertions?: readonly FormulaAssertion[];
    traceparent?: string | null;
  }): Promise<readonly [DualTrackReport, string]> {
    this.kill_switch.assertAllowed("extract");
    const engine = new DualTrackSeriousReportEngine();
    const report = await engine.generateReport({
      reportId: options.reportId,
      metrics: options.metrics,
      sourceChunks: options.sourceChunks,
      narrativeGenerator: options.narrativeGenerator,
      formulaAssertions: options.formulaAssertions,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.dual_track_report",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: report.llm_calls_used === 0 ? "deterministic" : "fast-mini",
      extraAttributes: { "meowgate.report.status": report.status },
    });
    return [report, childTp] as const;
  }

  public async compilePolicyFromText(options: {
    policyId: string;
    version: string;
    policyText: string;
    nlCompilerFn?: NaturalLanguageCompilerFn | null;
    strictRejectUncompilable?: boolean;
  }): Promise<PolicyCompilationOutcome> {
    const compiler = new OfflinePolicyCompiler();
    return compiler.compileFromNaturalLanguage({
      policyId: options.policyId,
      version: options.version,
      policyText: options.policyText,
      nlCompilerFn: options.nlCompilerFn,
      strictRejectUncompilable: options.strictRejectUncompilable,
    });
  }

  public evaluateComplianceThreeStage(options: {
    record: Record<string, unknown>;
    principal: Principal;
    bundle?: CompiledPolicyBundle | null;
    gate?: ShapeSanityGroundingGate | null;
    pageTexts?: Readonly<Record<number, string>> | null;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
    traceparent?: string | null;
  }): readonly [Record<string, unknown>, string] {
    this.kill_switch.assertAllowed("extract");
    const activeBundle = options.bundle ?? this.default_policy;
    const gateReport = options.gate
      ? options.gate.evaluate(options.record, { pageTexts: options.pageTexts })
      : null;
    const comp = this.compliance_engine.evaluate({
      bundle: activeBundle,
      record: options.record,
      judgedOverrides: options.judgedOverrides,
    });
    const verdict = gateReport && !gateReport.passed ? "needs_review" : comp.verdict;
    const out: Record<string, unknown> = {
      verdict,
      gate_report: gateReport
        ? {
            passed: gateReport.passed,
            failed_stage: gateReport.failed_stage,
            shape_errors: [...gateReport.shape_errors],
            sanity_errors: [...gateReport.sanity_errors],
            grounding_errors: [...gateReport.grounding_errors],
          }
        : null,
      compliance: comp,
      llm_calls_used: 0,
    };
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.compliance_three_stage",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: "deterministic",
      extraAttributes: { "meowgate.compliance.verdict": verdict },
    });
    return [out, childTp] as const;
  }

  public async runThinkingCascade<T extends Record<string, unknown>>(options: {
    systemPrompt: string;
    userPrompt: string;
    contract: TypedSchemaContract<T>;
    principal: Principal;
    fastTier?: CascadeTierSpec;
    strongTier?: CascadeTierSpec;
    gate?: ShapeSanityGroundingGate | null;
    policyBundle?: CompiledPolicyBundle | null;
    pageTexts?: Readonly<Record<number, string>> | null;
    judgedOverrides?: Readonly<Record<string, boolean>> | null;
    traceparent?: string | null;
  }): Promise<readonly [CascadeOutcome<T>, string]> {
    this.kill_switch.assertAllowed("extract");
    let cleaned = this.ingress.sanitizeText(options.userPrompt);
    if (this.enforce_strict_ingress_guard) {
      const gv = this.gatekeeper.inspectTextIngress(cleaned, { failMode: FailMode.CLOSED });
      if (gv.action !== "allow") {
        throw new PolicyDeniedError(gv.reason, { ruleId: gv.rule_id });
      }
      cleaned = gv.redacted_text ?? cleaned;
    }
    const pipe = new StructuredOutputPipeline(this.gateway, { maxRepairRetries: 1 });
    const engine = new ThinkingBudgetCascadeEngine({
      pipeline: pipe,
      fastTier: options.fastTier,
      strongTier: options.strongTier,
      complianceEngine: this.compliance_engine,
    });
    const outcome = await engine.run({
      systemPrompt: options.systemPrompt,
      userPrompt: cleaned,
      contract: options.contract,
      gate: options.gate,
      policyBundle: options.policyBundle,
      pageTexts: options.pageTexts,
      judgedOverrides: options.judgedOverrides,
      tenantId: options.principal.tenant_id,
    });
    const [, childTp] = this.telemetry.recordSpan({
      operationName: "meowgate.thinking_cascade",
      incomingTraceparent: options.traceparent ?? null,
      tenantId: options.principal.tenant_id,
      modelLabel: outcome.tier_used,
      promptTextForHash: cleaned,
      extraAttributes: {
        "meowgate.cascade.status": outcome.status,
        "meowgate.cascade.llm_calls": outcome.llm_calls_used,
      },
    });
    return [outcome, childTp] as const;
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
    tenantId?: string;
    principal?: Principal;
    schemaVersion?: string;
    promptVersion?: string;
    model?: string;
    skipDlqOnResume?: boolean;
  }): Promise<OnlineBatchReport> {
    this.kill_switch.assertAllowed("batch");
    const tenantId = options.principal?.tenant_id ?? options.tenantId ?? "tenant_default";
    return this.batch_engine.runOnlineBatch({
      runId: options.runId,
      tenantId,
      items: options.items,
      workerFn: options.workerFn,
      schemaVersion: options.schemaVersion,
      promptVersion: options.promptVersion,
      model: options.model,
      skipDlqOnResume: options.skipDlqOnResume,
    });
  }

  public async runChunkedMicroBatch(options: {
    runId: string;
    items: readonly BatchItemRequest[];
    fields: readonly string[];
    batchCallFn: (
      toonText: string,
      items: readonly BatchItemRequest[],
    ) => Promise<Array<Record<string, unknown>>>;
    tenantId?: string;
    principal?: Principal;
    chunkSize?: number;
    schemaVersion?: string;
    promptVersion?: string;
    model?: string;
  }): Promise<OnlineBatchReport> {
    this.kill_switch.assertAllowed("batch");
    const tenantId = options.principal?.tenant_id ?? options.tenantId ?? "tenant_default";
    return this.batch_engine.runChunkedMicroBatch({
      ...options,
      tenantId,
    });
  }

  public async replayBatchDlq(options: {
    runId: string;
    workerFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
    tenantId?: string;
    principal?: Principal;
  }): Promise<OnlineBatchReport> {
    this.kill_switch.assertAllowed("batch");
    const tenantId = options.principal?.tenant_id ?? options.tenantId ?? "tenant_default";
    return this.batch_engine.replayDlq({
      runId: options.runId,
      workerFn: options.workerFn,
      tenantId,
    });
  }

  public async executeWithAsyncOffload<TPrimary>(options: {
    primaryFn: () => Promise<TPrimary>;
    sideTasks?: readonly OffloadTaskSpec[];
    sideTasksFromResult?: ((result: TPrimary) => readonly OffloadTaskSpec[]) | null;
  }): Promise<SyncAsyncOffloadResult<TPrimary>> {
    return this.offload_router.executeWithOffload(options);
  }

  public async flushOffloadLane(options: {
    lane: string;
    provider: ProviderName;
    model: string;
    systemPrompt: string;
    principal: Principal;
    batchId?: string | null;
    jsonSchema?: Record<string, unknown> | null;
    minItems?: number;
  }): Promise<BatchJobRecord | null> {
    this.kill_switch.assertAllowed("batch");
    return this.offload_router.flushLaneToOfflineBatch({
      lane: options.lane,
      batchEngine: this.batch_engine,
      provider: options.provider,
      model: options.model,
      systemPrompt: options.systemPrompt,
      batchId: options.batchId,
      jsonSchema: options.jsonSchema,
      tenantId: options.principal.tenant_id,
      minItems: options.minItems,
    });
  }

  public async submitOfflineBatch(options: {
    provider: ProviderName;
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.submitOfflineBatch({
      provider: options.provider,
      batchId: options.batchId,
      model: options.model,
      items: options.items,
      systemPrompt: options.systemPrompt,
      jsonSchema: options.jsonSchema,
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
    modelId?: string | null;
    allowFlex?: boolean;
  }): BatchCostRecommendation {
    if (options.modelId) {
      return BatchVsCachedCostAdvisor.recommendForModel({
        modelId: options.modelId,
        itemCount: options.itemCount,
        sharedPrefixTokens: options.sharedPrefixTokens,
        perItemDynamicTokens: options.perItemDynamicTokens,
        perItemOutputTokens: options.perItemOutputTokens,
        allowFlex: options.allowFlex,
        slaHours: options.slaHours ?? 24.0,
      });
    }
    return BatchVsCachedCostAdvisor.recommend({
      itemCount: options.itemCount,
      sharedPrefixTokens: options.sharedPrefixTokens,
      perItemDynamicTokens: options.perItemDynamicTokens,
      perItemOutputTokens: options.perItemOutputTokens,
      inputPer1mUsd: Rational.of(3, 1),
      cacheReadPer1mUsd: Rational.of(3, 10),
      outputPer1mUsd: Rational.of(15, 1),
      allowFlex: options.allowFlex,
      slaHours: options.slaHours ?? 24.0,
    });
  }

  public static buildLockedPromptPrefix(options: {
    instructions: string;
    schemaDefinitions?: string;
    sharedHandbook?: string;
    fixedFewShot?: string;
    strictRejectDynamic?: boolean;
  }): LockedPromptPrefix {
    return PromptPrefixAssembler.assemble(options);
  }

  public preflightBatchBudget(options: {
    modelId: string;
    itemCount: number;
    principal: Principal;
    batchId?: string;
    estimatedInputTokensPerItem?: number;
    estimatedMaxOutputTokensPerItem?: number;
    tier?: ServiceTier;
    autoApproveThresholdUsd?: Rational | null;
  }): BatchBudgetPreflight {
    return this.gateway.budget.preflightBatch({
      modelId: options.modelId,
      itemCount: options.itemCount,
      estimatedInputTokensPerItem: options.estimatedInputTokensPerItem,
      estimatedMaxOutputTokensPerItem: options.estimatedMaxOutputTokensPerItem,
      tier: options.tier,
      tenantId: options.principal.tenant_id,
      batchId: options.batchId ?? "default",
      autoApproveThresholdUsd: options.autoApproveThresholdUsd ?? null,
    });
  }

  public expandBudgetCap(window: string, newCapUsd: Rational): Rational {
    return this.gateway.budget.expandCap(window, newCapUsd);
  }

  public static evaluateBusinessEconomics(options: {
    samples: readonly BinaryEvalSample[];
    costMatrix: BusinessCostMatrix;
    threshold?: number;
  }): ClassificationEconomicsReport {
    return BusinessEconomicsEvaluator.evaluate(options.samples, options.costMatrix, {
      threshold: options.threshold,
    });
  }

  public static optimizeBusinessThreshold(options: {
    samples: readonly BinaryEvalSample[];
    costMatrix: BusinessCostMatrix;
    minRecall?: number | null;
    maxOverRefusalRate?: number | null;
  }): ThresholdOptimizationResult {
    return BusinessEconomicsEvaluator.optimizeThreshold(options.samples, options.costMatrix, {
      minRecall: options.minRecall ?? null,
      maxOverRefusalRate: options.maxOverRefusalRate ?? null,
    });
  }

  public static verifyJudgeCalibration(options: {
    humanLabels: readonly boolean[];
    judgeLabels: readonly boolean[];
    minSamples?: number;
    minKappa?: number;
  }): JudgeCalibrationReport {
    return JudgeCalibrationGate.evaluate(options);
  }

  public runDirtyAndHardNegativeChecks(
    options: {
      hardNegativeLibrary?: HardNegativeLibrary | null;
      maxHardNegativeFpr?: number;
    } = {},
  ): readonly [DirtySuiteVerificationReport, HardNegativeEvalReport] {
    const dirtyRep = verifyDirtySuiteAgainstGate({
      ingress: this.ingress,
      gatekeeper: this.gatekeeper,
      invoiceParser: this.invoice_parser,
    });
    const lib = options.hardNegativeLibrary ?? HardNegativeLibrary.defaultIngressGuardLibrary();
    const hnRep = lib.evaluateClassifier(
      (c) => this.gatekeeper.inspectTextIngress(c.text, { failMode: FailMode.CLOSED }).action !== "allow",
      { maxFpr: options.maxHardNegativeFpr ?? 0.05 },
    );
    return [dirtyRep, hnRep] as const;
  }

  public static validateDistillationSpec(
    spec: DistillationServingSpec,
    options: { strictSmallDataChatBase?: boolean } = {},
  ): DistillationPolicyVerdict {
    return validateDistillationServingSpec(spec, options);
  }

  public static planSpotCapacity(options: {
    onDemandHourlyUsd: Rational;
    spotDiscountFactor?: Rational;
    preemptionNoticeSeconds?: number;
    perItemCheckpointSeconds?: number;
    onlinePeakUtilization?: number;
  }): SpotCapacityPlan {
    return SpotCapacityAdvisor.plan(options);
  }
}

const SYNTHETIC_LOGICAL_MODELS: ReadonlySet<string> = new Set([
  "system1-fast",
  "system1-jev",
  "decisions-api",
  "encoder-deberta",
  "gpt-oss-safeguard",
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
  if (normStop === "content_filter") return StopReason.CONTENT_FILTER;
  if (hasRefusal || normStop === "refusal") return StopReason.REFUSAL;
  if (normStop === "max_tokens") return StopReason.LENGTH;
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
    const tok = typeof item["token"] === "string" ? item["token"].trim().toUpperCase() : "";
    const lp = Number(item["logprob"]);
    if (tok && Number.isFinite(lp)) {
      out[tok] = tok in out ? logsumexpPair(out[tok]!, lp) : lp;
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
  private readonly defaultProvider: string;
  private readonly config: OpenAICompatibleConfig;
  private readonly transportHandler: HttpTransportHandler | null;
  private readonly adapters = new Map<string, ModelAdapterProtocol>();
  private readonly modelAliases: Readonly<Record<string, string>>;

  public constructor(
    config?: VendorAdapterConfig | OpenAICompatibleConfig | null,
    options: {
      provider?: string | null;
      transport?: HttpTransportHandler | null;
      modelAliases?: Readonly<Record<string, string>> | null;
    } = {},
  ) {
    const rawProv =
      options.provider ??
      (config instanceof VendorAdapterConfig ? config.provider : null) ??
      resolveVendorAdapterProvider();
    this.defaultProvider = rawProv === "scripted" ? "openai_compat" : rawProv;
    this.config = config ?? VendorAdapterConfig.fromEnv({ provider: this.defaultProvider });
    this.transportHandler = options.transport ?? null;
    this.adapters.set(
      this.defaultProvider,
      createModelAdapter(this.defaultProvider, this.config, { transport: this.transportHandler }),
    );
    this.modelAliases = { ...(options.modelAliases ?? {}) };
  }

  private adapterFor(provider: ProviderName): ModelAdapterProtocol {
    let key: string;
    if (provider === ProviderName.ANTHROPIC) {
      key = "anthropic";
    } else if (provider === ProviderName.GEMINI) {
      key = "gemini";
    } else if (provider === ProviderName.OPENAI && this.defaultProvider === "openai_responses") {
      key = "openai_responses";
    } else {
      key = this.defaultProvider;
    }
    let adapter = this.adapters.get(key);
    if (!adapter) {
      const cfg = this.transportHandler
        ? this.config
        : VendorAdapterConfig.fromEnv({ provider: key });
      adapter = createModelAdapter(key, cfg, { transport: this.transportHandler });
      this.adapters.set(key, adapter);
    }
    return adapter;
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
    for (const adapter of this.adapters.values()) {
      await adapter.aclose();
    }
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
    const safeOpts =
      params.toolFree === false
        ? { ...(params.providerOptions ?? {}) }
        : toolFreeSettings(params.providerOptions);
    const rawGrammar = safeOpts["grammar"];
    const rawGrammarMode = safeOpts["grammar_mode"];
    const responseFormat: ResponseFormatSpec | null =
      typeof rawGrammar === "string" && rawGrammar.trim().length > 0
        ? {
            mode: rawGrammarMode === "guided_grammar" ? "guided_grammar" : "lark_cfg",
            grammar: rawGrammar,
          }
        : params.jsonSchema != null
          ? {
              mode: "json_schema",
              name: params.schemaName ?? "structured_decision",
              json_schema: params.jsonSchema,
              strict: params.strictSchema ?? true,
            }
          : null;
    const omitTemp = params.temperature === null || isReasoning;

    try {
      const adapter = this.adapterFor(params.provider);
      const rawTopLp = safeOpts["top_logprobs"];
      const rawN = safeOpts["n"];
      const rawVerb = safeOpts["text_verbosity"];
      const effVerb: "low" | "medium" | "high" | null =
        rawVerb === "low" || rawVerb === "medium" || rawVerb === "high" ? rawVerb : null;
      const rawRep = safeOpts["repetition_penalty"];
      const effRep = typeof rawRep === "number" && Number.isFinite(rawRep) ? rawRep : null;
      const res = await adapter.completeUnified({
        messages: [
          { role: "system", content: params.systemPrompt },
          { role: "user", content: params.userPrompt },
        ],
        model: targetModel,
        response_format: responseFormat,
        temperature: omitTemp ? null : (params.temperature ?? 0.0),
        max_tokens: params.maxTokens ?? 512,
        n: typeof rawN === "number" && Number.isInteger(rawN) ? rawN : null,
        repetition_penalty: effRep,
        text_verbosity: effVerb,
        reasoning_effort: params.reasoningEffort ?? "none",
        service_tier: params.serviceTier ?? ServiceTier.STANDARD,
        provider_options: safeOpts,
        request_logprobs: Boolean(params.requestLogprobs) && !isReasoning,
        top_logprobs:
          typeof rawTopLp === "number" && Number.isInteger(rawTopLp) ? rawTopLp : null,
        signal: params.signal ?? null,
      });
      const stopReason = mapNormalizedStopReason(res.stop_reason, res.refusal !== null);
      const firstTokenLogprobs =
        params.requestLogprobs && !isReasoning ? extractFirstTokenLogprobs(res.raw_response) : {};
      return createRawModelResponse({
        response_id: `${res.provider ?? "openai"}_${res.model}`,
        provider: params.provider,
        model: res.model,
        text: res.refusal ?? res.content,
        candidate_texts: res.candidate_texts ?? [],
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
  const activeVendor = resolveVendorAdapterProvider();
  if (options.gateway) {
    gw = options.gateway;
  } else if (activeVendor !== "scripted") {
    const cfg = VendorAdapterConfig.fromEnv({ provider: activeVendor });
    const budget = new FiveWindowFractionBudget();
    gw = new ResilientSystem1Gateway({
      transport: new OpenAICompatibleGateTransport(cfg, { provider: activeVendor }),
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
