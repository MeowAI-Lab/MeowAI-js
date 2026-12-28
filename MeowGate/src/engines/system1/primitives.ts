/**
 * Stage-2 Tier-3 Single-Pass Forward Logprobs Primitives (`choice`, `noul`, `score`, `multi`).
 */

import { z } from "zod";

import { ModelRefusalError, TerminalBusinessError } from "../../domain/errors.js";
import {
  DecisionQuestionType,
  type DecisionVerdict,
  ProviderName,
  ServiceTier,
  StopReason,
} from "../../domain/models.js";
import type { ModelGatewayProtocol } from "../../domain/protocols.js";
import {
  StructuredOutputPipeline,
  type TypedSchemaContract,
  toolFreeSettings,
} from "../structured/schema-and-repair.js";
import { TemperatureScaler, logsumexpPair, softmaxLogprobs } from "./calibration.js";

const VERBALIZER_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

export function buildVerbalizerCodes(
  options: readonly string[],
  params: { customCodes?: readonly string[] | null } = {},
): string[] {
  const n = options.length;
  if (n === 0) {
    throw new TerminalBusinessError("Decision options must be non-empty.", {
      errorCode: "EMPTY_DECISION_OPTIONS",
    });
  }
  if (params.customCodes !== undefined && params.customCodes !== null) {
    if (params.customCodes.length !== n) {
      throw new TerminalBusinessError(
        `customCodes length (${params.customCodes.length}) must equal options length (${n}).`,
        { errorCode: "INVALID_VERBALIZER_CODES" },
      );
    }
    const norm: string[] = [];
    const seenFirst = new Set<string>();
    for (const raw of params.customCodes) {
      const code = raw.trim().toUpperCase();
      if (!code) {
        throw new TerminalBusinessError("Empty verbalizer code is forbidden.", {
          errorCode: "INVALID_VERBALIZER_CODES",
        });
      }
      const firstChar = code[0]!;
      if (seenFirst.has(firstChar)) {
        throw new TerminalBusinessError(
          `Verbalizer first token '${firstChar}' collides across options; first tokens must be mutually distinct.`,
          { errorCode: "DUPLICATE_VERBALIZER_FIRST_TOKEN" },
        );
      }
      seenFirst.add(firstChar);
      norm.push(code);
    }
    return norm;
  }
  if (n > VERBALIZER_ALPHABET.length) {
    throw new TerminalBusinessError(
      `Too many options (${n}) for single-token verbalizer (max ${VERBALIZER_ALPHABET.length}).`,
      { errorCode: "TOO_MANY_VERBALIZER_OPTIONS" },
    );
  }
  return [...VERBALIZER_ALPHABET.slice(0, n)];
}

export interface DecisionQuestionSpec {
  readonly question_id: string;
  readonly question_type: DecisionQuestionType;
  readonly options?: readonly string[];
  readonly predicate?: string;
  readonly scale?: readonly number[];
  readonly system_rubric?: string;
  readonly abstain_label?: string;
  readonly min_confidence?: number;
  readonly min_margin?: number;
}

export interface NativeDecisionBatchProtocol {
  decideBatch(options: {
    stateText: string;
    questions: readonly DecisionQuestionSpec[];
    tenantId?: string;
  }): Promise<Record<string, DecisionVerdict>>;
}

const StructuredChoiceZod = z
  .object({
    evidence: z.string(),
    reason: z.string(),
    action_index: z.number().int(),
    confidence: z.number(),
  })
  .strict();

type StructuredChoicePayload = z.infer<typeof StructuredChoiceZod>;

const STRUCTURED_CHOICE_CONTRACT: TypedSchemaContract<StructuredChoicePayload> = {
  name: "_StructuredChoiceSchema",
  zodSchema: StructuredChoiceZod,
  jsonSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      evidence: { type: "string" },
      reason: { type: "string" },
      action_index: { type: "integer" },
      confidence: { type: "number" },
    },
    required: ["evidence", "reason", "action_index", "confidence"],
  },
};

const TerseStructuredChoiceZod = z
  .object({
    action_index: z.number().int(),
    confidence: z.number(),
  })
  .strict();

const TERSE_STRUCTURED_CHOICE_CONTRACT: TypedSchemaContract<
  z.infer<typeof TerseStructuredChoiceZod>
> = {
  name: "_TerseStructuredChoiceSchema",
  zodSchema: TerseStructuredChoiceZod,
  jsonSchema: {
    type: "object",
    additionalProperties: false,
    properties: {
      action_index: { type: "integer" },
      confidence: { type: "number" },
    },
    required: ["action_index", "confidence"],
  },
};

function formatScaleLabel(value: number): string {
  return Number.isInteger(value) ? String(value) : String(value);
}

export class System1DecisionClient {
  private readonly gateway: ModelGatewayProtocol;
  public readonly scaler: TemperatureScaler;
  public readonly provider: ProviderName;
  public readonly model: string;
  public readonly singleTokenMaxTokens: number;
  public readonly suppressExplanation: boolean;
  private readonly nativeBatch: NativeDecisionBatchProtocol | null;
  private readonly structured: StructuredOutputPipeline;

  public constructor(
    gateway: ModelGatewayProtocol,
    options: {
      scaler?: TemperatureScaler | null;
      provider?: ProviderName;
      model?: string;
      singleTokenMaxTokens?: number;
      suppressExplanation?: boolean;
      nativeBatchAdapter?: NativeDecisionBatchProtocol | null;
    } = {},
  ) {
    this.gateway = gateway;
    this.scaler = options.scaler ?? new TemperatureScaler(1.0);
    this.provider = options.provider ?? ProviderName.DECISIONS;
    this.model = options.model ?? "system1-fast";
    this.singleTokenMaxTokens = Math.max(1, Math.floor(options.singleTokenMaxTokens ?? 16));
    this.suppressExplanation = options.suppressExplanation ?? false;
    this.nativeBatch = options.nativeBatchAdapter ?? null;
    this.structured = new StructuredOutputPipeline(gateway, { maxRepairRetries: 1 });
  }

  public async decideChoiceViaLogprobs(options: {
    stateText: string;
    options: readonly string[];
    systemRubric?: string;
    abstainLabel?: string;
    minConfidence?: number;
    minMargin?: number;
    tenantId?: string;
    customCodes?: readonly string[] | null;
    maxTokens?: number;
    suppressExplanation?: boolean;
  }): Promise<DecisionVerdict> {
    const systemRubric = options.systemRubric ?? "Classify strictly into one option code.";
    const abstainLabel = options.abstainLabel !== undefined ? options.abstainLabel : "insufficient_evidence";
    const minConfidence = options.minConfidence ?? 0.7;
    const minMargin = options.minMargin ?? 0.15;
    const effTerse =
      options.suppressExplanation !== undefined
        ? options.suppressExplanation
        : this.suppressExplanation;

    const allOptions = [...options.options];
    if (abstainLabel && !allOptions.includes(abstainLabel)) {
      allOptions.push(abstainLabel);
    }
    const codes = buildVerbalizerCodes(allOptions, { customCodes: options.customCodes });
    const codeToOpt = new Map<string, string>();
    const mappingLines: string[] = [];
    for (let i = 0; i < allOptions.length; i += 1) {
      const code = codes[i]!;
      codeToOpt.set(code, allOptions[i]!);
      mappingLines.push(`${code}: ${allOptions[i]}`);
    }

    const topLogprobs = Math.min(20, Math.max(5, allOptions.length));
    const effMaxTokens =
      options.maxTokens !== undefined
        ? Math.max(1, Math.floor(options.maxTokens))
        : effTerse
          ? 1
          : this.singleTokenMaxTokens;
    const providerOpts = toolFreeSettings({ top_logprobs: topLogprobs });

    const resp = await this.gateway.invoke({
      provider: this.provider,
      model: this.model,
      systemPrompt: `${systemRubric}\nRespond ONLY with one code:\n${mappingLines.join("\n")}`,
      userPrompt: options.stateText,
      maxTokens: effMaxTokens,
      temperature: 0.0,
      reasoningEffort: "none",
      serviceTier: ServiceTier.STANDARD,
      providerOptions: providerOpts,
      requestLogprobs: true,
      toolFree: true,
      tenantId: options.tenantId,
    });

    if (
      resp.stop_reason === StopReason.REFUSAL ||
      resp.stop_reason === StopReason.CONTENT_FILTER
    ) {
      throw new ModelRefusalError("System-1 decision refused", { refusalReason: resp.stop_reason });
    }

    const lpEntries = Object.entries(resp.first_token_logprobs);
    if (lpEntries.length > 0) {
      const filtered: Record<string, number> = {};
      for (const [rawTok, lp] of lpEntries) {
        const tok = rawTok.trim().toUpperCase();
        const mapped = codeToOpt.get(tok);
        if (mapped !== undefined) {
          filtered[mapped] =
            mapped in filtered ? logsumexpPair(filtered[mapped]!, lp) : lp;
        }
      }
      if (Object.keys(filtered).length === 0) {
        return Object.freeze({
          evidence: "first_token_logprobs(0 matching options)",
          reason: "No returned first-token logprob matched valid option codes; abstaining safely.",
          question_type: DecisionQuestionType.CHOICE,
          label: abstainLabel || allOptions[allOptions.length - 1]!,
          raw_probability: 0.0,
          calibrated_probability: 0.0,
          margin_top2: 0.0,
          probabilities: {},
          abstained: true,
          model_used: resp.model,
          tier_used: "tier3_logprobs",
        });
      }
      const rawProbs = softmaxLogprobs(filtered, { temperature: 1.0 });
      const calProbs = softmaxLogprobs(filtered, { temperature: this.scaler.temperature });
      const ranked = Object.entries(calProbs).sort((a, b) => b[1] - a[1]);
      const [topLabel, topCal] = ranked[0]!;
      const secondCal = ranked.length > 1 ? ranked[1]![1] : 0.0;
      const margin = Number((topCal - secondCal).toFixed(6));
      const rawTop = rawProbs[topLabel] ?? topCal;
      const abstained =
        (Boolean(abstainLabel) && topLabel === abstainLabel) ||
        topCal < minConfidence ||
        margin < minMargin;
      return Object.freeze({
        evidence: `first_token_logprobs(${Object.keys(filtered).length} options, top_logprobs=${topLogprobs})`,
        reason: `Top-1=${topLabel} (cal=${topCal.toFixed(3)}, margin=${margin.toFixed(3)}, T=${this.scaler.temperature})`,
        question_type: DecisionQuestionType.CHOICE,
        label: abstained && abstainLabel ? abstainLabel : topLabel,
        raw_probability: Number(rawTop.toFixed(6)),
        calibrated_probability: Number(topCal.toFixed(6)),
        margin_top2: margin,
        probabilities: Object.fromEntries(
          Object.entries(calProbs).map(([k, v]) => [k, Number(v.toFixed(6))]),
        ),
        abstained,
        model_used: resp.model,
        tier_used: "tier3_logprobs",
      });
    }

    // Fallback: integer action_index structured choice with full K-class calibration distribution!
    const indexedPrompt =
      `Options (return integer action_index 0..${allOptions.length - 1}):\n` +
      allOptions.map((opt, idx) => `${idx}: ${opt}`).join("\n") +
      `\n\nInput:\n${options.stateText}`;
    let actionIndex: number;
    let rawConf: number;
    let evText: string;
    let reasonText: string;
    let modelUsed: string;
    if (effTerse) {
      const res = await this.structured.extractTyped({
        provider: this.provider,
        model: this.model,
        systemPrompt: systemRubric,
        userPrompt: indexedPrompt,
        contract: TERSE_STRUCTURED_CHOICE_CONTRACT,
        enforceEvidenceFirst: false,
        textVerbosity: "low",
        maxTokens: 32,
        tenantId: options.tenantId,
      });
      actionIndex = res.parsed.action_index;
      rawConf = res.parsed.confidence;
      evText = "terse_code";
      reasonText = "suppressed_machine_mode";
      modelUsed = res.raw_response.model;
    } else {
      const res = await this.structured.extractTyped({
        provider: this.provider,
        model: this.model,
        systemPrompt: systemRubric,
        userPrompt: indexedPrompt,
        contract: STRUCTURED_CHOICE_CONTRACT,
        enforceEvidenceFirst: true,
        maxTokens: 128,
        tenantId: options.tenantId,
      });
      actionIndex = res.parsed.action_index;
      rawConf = res.parsed.confidence;
      evText = res.parsed.evidence;
      reasonText = res.parsed.reason;
      modelUsed = res.raw_response.model;
    }
    const chosen =
      actionIndex >= 0 && actionIndex < allOptions.length
        ? allOptions[actionIndex]!
        : abstainLabel || allOptions[allOptions.length - 1]!;
    const rawP = Math.max(1e-6, Math.min(1.0 - 1e-6, rawConf));
    const others = allOptions.filter((opt) => opt !== chosen);
    const rawDist: Record<string, number> = { [chosen]: rawP };
    if (others.length > 0) {
      const share = Math.max(1e-6, (1.0 - rawP) / others.length);
      for (const o of others) {
        rawDist[o] = share;
      }
    }
    const calProbs = this.scaler.calibrateProbs(rawDist);
    const calP = calProbs[chosen] ?? rawP;
    // Fail-closed conservative margin bound: unobserved runner-up mass may be up to (1 - calP).
    const marginTop2 = Number(Math.max(0.0, 2.0 * calP - 1.0).toFixed(6));
    const abstained =
      (Boolean(abstainLabel) && chosen === abstainLabel) ||
      calP < minConfidence ||
      marginTop2 < minMargin;

    return Object.freeze({
      evidence: evText,
      reason: reasonText,
      question_type: DecisionQuestionType.CHOICE,
      label: abstained && abstainLabel ? abstainLabel : chosen,
      raw_probability: Number(rawP.toFixed(6)),
      calibrated_probability: Number(calP.toFixed(6)),
      margin_top2: marginTop2,
      probabilities: Object.fromEntries(
        Object.entries(calProbs).map(([k, v]) => [k, Number(v.toFixed(6))]),
      ),
      abstained,
      model_used: modelUsed,
      tier_used: effTerse ? "tier3_terse_fallback" : "tier3_structured_fallback",
    });
  }

  public async decideNoul(options: {
    stateText: string;
    predicate: string;
    threshold?: number;
    tenantId?: string;
  }): Promise<DecisionVerdict> {
    const verdict = await this.decideChoiceViaLogprobs({
      stateText: `Predicate: ${options.predicate}\n\nState:\n${options.stateText}`,
      options: ["yes", "no"],
      systemRubric: "Answer strictly whether the predicate holds.",
      abstainLabel: "uncertain",
      minConfidence: options.threshold ?? 0.7,
      minMargin: 0.1,
      tenantId: options.tenantId,
    });
    return Object.freeze({
      ...verdict,
      question_type: DecisionQuestionType.NOUL,
    });
  }

  public async decideScore(options: {
    stateText: string;
    scale?: readonly number[];
    systemRubric?: string;
    minConfidence?: number;
    minMargin?: number;
    tenantId?: string;
  }): Promise<DecisionVerdict> {
    const scale = options.scale ?? [1, 2, 3, 4, 5];
    if (scale.length < 2) {
      throw new TerminalBusinessError("Score scale requires at least 2 numeric levels.", {
        errorCode: "INVALID_SCORE_SCALE",
      });
    }
    const labels = scale.map((v) => formatScaleLabel(v));
    const uniqueDigits =
      labels.every((l) => l.length === 1 && /^[0-9]$/.test(l)) &&
      new Set(labels).size === labels.length;
    const verdict = await this.decideChoiceViaLogprobs({
      stateText: options.stateText,
      options: labels,
      systemRubric: options.systemRubric ?? "Score strictly on the provided ordinal scale.",
      abstainLabel: "",
      minConfidence: options.minConfidence ?? 0.4,
      minMargin: options.minMargin ?? 0.0,
      tenantId: options.tenantId,
      customCodes: uniqueDigits ? labels : null,
    });
    const labelToVal = new Map<string, number>();
    for (let i = 0; i < labels.length; i += 1) {
      labelToVal.set(labels[i]!, scale[i]!);
    }
    let expected = 0.0;
    const probEntries = Object.entries(verdict.probabilities);
    for (const [lbl, prob] of probEntries) {
      const num = labelToVal.get(lbl);
      if (num !== undefined) {
        expected += num * prob;
      }
    }
    return Object.freeze({
      ...verdict,
      question_type: DecisionQuestionType.SCORE,
      expected_score: probEntries.length > 0 ? Number(expected.toFixed(6)) : null,
    });
  }

  public async decideMulti(options: {
    stateText: string;
    questions: readonly DecisionQuestionSpec[];
    tenantId?: string;
  }): Promise<Record<string, DecisionVerdict>> {
    if (options.questions.length === 0) return {};
    if (this.nativeBatch !== null) {
      return this.nativeBatch.decideBatch({
        stateText: options.stateText,
        questions: options.questions,
        tenantId: options.tenantId,
      });
    }
    const entries = await Promise.all(
      options.questions.map(async (q): Promise<readonly [string, DecisionVerdict]> => {
        if (q.question_type === DecisionQuestionType.NOUL) {
          const v = await this.decideNoul({
            stateText: options.stateText,
            predicate: q.predicate || q.system_rubric || "",
            threshold: q.min_confidence ?? 0.7,
            tenantId: options.tenantId,
          });
          return [q.question_id, v];
        }
        if (q.question_type === DecisionQuestionType.SCORE) {
          const v = await this.decideScore({
            stateText: options.stateText,
            scale: q.scale ?? [1, 2, 3, 4, 5],
            systemRubric: q.system_rubric || "Score strictly on the provided ordinal scale.",
            minConfidence: q.min_confidence ?? 0.4,
            minMargin: q.min_margin ?? 0.0,
            tenantId: options.tenantId,
          });
          return [q.question_id, v];
        }
        const v = await this.decideChoiceViaLogprobs({
          stateText: options.stateText,
          options: q.options ?? ["yes", "no"],
          systemRubric: q.system_rubric || "Classify strictly into one option code.",
          abstainLabel: q.abstain_label ?? "insufficient_evidence",
          minConfidence: q.min_confidence ?? 0.7,
          minMargin: q.min_margin ?? 0.15,
          tenantId: options.tenantId,
        });
        return [q.question_id, v];
      }),
    );
    return Object.fromEntries(entries);
  }
}
