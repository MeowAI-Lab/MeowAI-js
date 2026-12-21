/**
 * Native zero-latency TypeScript Sidecar SDK powering MeowFlow Middleware, MeowHarness Hooks, REST & Stateless MCP.
 */

import os from "node:os";
import path from "node:path";

import {
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  Rational,
  canonicalizeJcs,
  resolveLlmProviderMode,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchJobRecord,
  FailMode,
  type GuardrailVerdict,
  type JudgeVerdict,
  type Principal,
  ProviderName,
  type RawModelResponse,
  type RiskTier,
  type RouteDecision,
  RouteTarget,
  createNormalizedUsage,
  createRawModelResponse,
} from "../domain/models.js";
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
import { ResilientSystem1Gateway } from "../engines/gateway/budget-and-resilience.js";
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
   * Zero-redeploy emergency control plane: Global Kill, Per-Lane Shedding, Force Human Fallback.
   */
  public global_kill = false;
  public shed_lanes = new Set<string>();
  public force_human_fallback = false;

  public assertAllowed(lane: string): void {
    if (this.global_kill) {
      throw new PolicyDeniedError("Global MeowGate Kill Switch ACTIVE.", {
        ruleId: "KILL_SWITCH_GLOBAL",
      });
    }
    if (this.shed_lanes.has(lane)) {
      throw new PolicyDeniedError(`Lane '${lane}' shed via zero-redeploy Kill Switch.`, {
        ruleId: "KILL_SWITCH_LANE",
      });
    }
  }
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
    this.env = options.env ?? DeterministicEnv.deterministic({ namespace: "gate" });
    this.telemetry = options.telemetry ?? new MeowGateTelemetry({ env: this.env });
    this.kill_switch = options.killSwitch ?? new ThreeTierKillSwitch();
    this.gateway =
      options.gateway ?? new ResilientSystem1Gateway({ transport: new ScriptedGateway() });

    if (options.router && options.router.decision_client !== null) {
      this.decision_client = options.router.decision_client;
      this.router = options.router;
    } else {
      this.decision_client = new System1DecisionClient(this.gateway.transport);
      this.router =
        options.router ?? new SevenStagePreRouter({ decisionClient: this.decision_client });
    }

    this.gatekeeper = options.gatekeeper ?? new BlindToolOutputGatekeeper();
    this.judge = options.judge ?? new CalibratedCheapJudge({ gateway: this.gateway.transport });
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
    traceparent?: string | null;
  }): Promise<[GuardrailVerdict, string]> {
    this.kill_switch.assertAllowed("guard");
    const verdict = await this.gatekeeper.reviewProposedActionBlind({
      trustedUserIntent: options.trustedUserIntent,
      proposedAction: options.proposedAction,
      proposedArgs: options.proposedArgs,
      riskTier: options.riskTier ?? null,
      failMode: options.failMode ?? FailMode.CLOSED,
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
    traceparent?: string | null;
  }): Promise<[JudgeVerdict, string]> {
    this.kill_switch.assertAllowed("judge");
    const verdict = options.stopGate
      ? await this.judge.evaluateStopGate({
          rubric: options.rubric,
          candidateOutput: options.candidateOutput,
          trailingCachePrefix: options.trailingCachePrefix ?? null,
        })
      : await this.judge.judge({
          rubric: options.rubric,
          candidateOutput: options.candidateOutput,
          expectedReference: options.expectedReference ?? null,
          trailingCachePrefix: options.trailingCachePrefix ?? null,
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
  }): Promise<BatchJobRecord> {
    this.kill_switch.assertAllowed("batch");
    return this.batch_engine.submitOfflineBatch({
      provider: options.provider,
      batchId: options.batchId,
      model: options.model,
      items: options.items,
      systemPrompt: options.systemPrompt,
    });
  }

  public async aclose(): Promise<void> {
    if (typeof this.gateway.transport.aclose === "function") {
      await this.gateway.transport.aclose();
    }
    this.batch_engine.close();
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

export class OpenAICompatibleGateTransport implements ModelGatewayProtocol {
  private readonly config: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleChatAdapter;

  public constructor(config?: OpenAICompatibleConfig | null) {
    this.config = config ?? OpenAICompatibleConfig.fromEnv();
    this.adapter = new OpenAICompatibleChatAdapter(this.config);
  }

  public async aclose(): Promise<void> {
    await this.adapter.aclose();
  }

  public async invoke(params: ModelGatewayInvokeParams): Promise<RawModelResponse> {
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
    const res = await this.adapter.complete(
      [
        { role: "system", content: params.systemPrompt },
        { role: "user", content: params.userPrompt },
      ],
      {
        model: params.model || this.config.model,
        responseFormat,
        temperature: params.temperature ?? 0.0,
        maxTokens: params.maxTokens ?? 512,
      },
    );
    return createRawModelResponse({
      response_id: `openai_${res.model}`,
      provider: params.provider,
      model: res.model,
      text: res.content,
      usage: createNormalizedUsage({
        input_uncached_tokens: Math.max(0, res.prompt_tokens - res.cached_tokens),
        cache_read_tokens: res.cached_tokens,
        output_tokens: res.completion_tokens,
        reasoning_tokens: res.reasoning_tokens,
      }),
    });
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
    gw = new ResilientSystem1Gateway({ transport: new OpenAICompatibleGateTransport() });
  } else {
    gw = new ResilientSystem1Gateway({
      transport: new ScriptedGateway([], { dynamicHandler: deterministicLocalGatewayHandler }),
    });
  }

  const decClient = new System1DecisionClient(gw.transport);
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
