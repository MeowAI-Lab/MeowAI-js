/**
 * Engine 2B: Native System-1 non-generative decision primitives, logprobs Verbalizer & Temperature Scaling.
 */

import { z } from "zod";

import { ModelRefusalError } from "../../domain/errors.js";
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
} from "./schema-and-repair.js";

export function softmaxLogprobs(
  logprobs: Record<string, number>,
  options: { temperature?: number } = {},
): Record<string, number> {
  const entries = Object.entries(logprobs);
  if (entries.length === 0) {
    return {};
  }
  const t = Math.max(1e-4, options.temperature ?? 1.0);
  const scaled = entries.map(([k, v]) => [k, v / t] as [string, number]);
  const maxVal = Math.max(...scaled.map(([, v]) => v));
  const exps = scaled.map(([k, v]) => [k, Math.exp(v - maxVal)] as [string, number]);
  const total = exps.reduce((acc, [, v]) => acc + v, 0);
  if (total <= 0) {
    const n = exps.length;
    return Object.fromEntries(exps.map(([k]) => [k, 1.0 / n]));
  }
  return Object.fromEntries(exps.map(([k, v]) => [k, v / total]));
}

export class TemperatureScaler {
  public temperature: number;

  public constructor(temperature = 1.0) {
    this.temperature = temperature;
  }

  public calibrateProbs(probs: Record<string, number>): Record<string, number> {
    const entries = Object.entries(probs);
    if (entries.length === 0) {
      return {};
    }
    const eps = 1e-12;
    const logprobs = Object.fromEntries(
      entries.map(([k, p]) => [k, Math.log(Math.max(eps, Math.min(1.0, p)))]),
    );
    return softmaxLogprobs(logprobs, { temperature: this.temperature });
  }

  public static computeNll(
    samples: ReadonlyArray<readonly [Record<string, number>, string]>,
    options: { temperature: number },
  ): number {
    if (samples.length === 0) {
      return 0.0;
    }
    const scaler = new TemperatureScaler(options.temperature);
    const eps = 1e-12;
    let total = 0.0;
    for (const [probs, goldLabel] of samples) {
      const cal = scaler.calibrateProbs(probs);
      const pGold = Math.max(eps, cal[goldLabel] ?? eps);
      total += -Math.log(pGold);
    }
    return total / samples.length;
  }

  public static computeEce(
    samples: ReadonlyArray<readonly [Record<string, number>, string]>,
    options: { bins?: number } = {},
  ): number {
    if (samples.length === 0) {
      return 0.0;
    }
    const bins = options.bins ?? 10;
    const n = samples.length;
    let ece = 0.0;
    for (let b = 0; b < bins; b += 1) {
      const lo = b / bins;
      const hi = (b + 1) / bins;
      const bucket: Array<[number, number]> = [];
      for (const [probs, gold] of samples) {
        const entries = Object.entries(probs);
        if (entries.length === 0) continue;
        let predLabel = entries[0]![0];
        let predConf = entries[0]![1];
        for (const [k, v] of entries) {
          if (v > predConf) {
            predLabel = k;
            predConf = v;
          }
        }
        const inBin = b === bins - 1 ? lo <= predConf && predConf <= hi : lo <= predConf && predConf < hi;
        if (inBin) {
          bucket.push([predConf, predLabel === gold ? 1.0 : 0.0]);
        }
      }
      if (bucket.length > 0) {
        const avgConf = bucket.reduce((acc, [c]) => acc + c, 0) / bucket.length;
        const avgAcc = bucket.reduce((acc, [, a]) => acc + a, 0) / bucket.length;
        ece += (bucket.length / n) * Math.abs(avgAcc - avgConf);
      }
    }
    return Number(ece.toFixed(6));
  }

  public fit(
    heldout: ReadonlyArray<readonly [Record<string, number>, string]>,
    options: { tMin?: number; tMax?: number; steps?: number } = {},
  ): [number, number, number] {
    const tMin = options.tMin ?? 0.5;
    const tMax = options.tMax ?? 4.0;
    const steps = options.steps ?? 71;
    const nllBefore = TemperatureScaler.computeNll(heldout, { temperature: 1.0 });
    let bestT = 1.0;
    let bestNll = nllBefore;
    const stepSize = (tMax - tMin) / Math.max(1, steps - 1);
    for (let i = 0; i < steps; i += 1) {
      const candT = Number((tMin + i * stepSize).toFixed(4));
      const candNll = TemperatureScaler.computeNll(heldout, { temperature: candT });
      if (candNll < bestNll) {
        bestNll = candNll;
        bestT = candT;
      }
    }
    this.temperature = bestT;
    return [bestT, Number(nllBefore.toFixed(6)), Number(bestNll.toFixed(6))];
  }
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

export class System1DecisionClient {
  private readonly gateway: ModelGatewayProtocol;
  public readonly scaler: TemperatureScaler;
  public readonly provider: ProviderName;
  public readonly model: string;
  private readonly structured: StructuredOutputPipeline;

  public constructor(
    gateway: ModelGatewayProtocol,
    options: {
      scaler?: TemperatureScaler | null;
      provider?: ProviderName;
      model?: string;
    } = {},
  ) {
    this.gateway = gateway;
    this.scaler = options.scaler ?? new TemperatureScaler(1.0);
    this.provider = options.provider ?? ProviderName.DECISIONS;
    this.model = options.model ?? "system1-fast";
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
  }): Promise<DecisionVerdict> {
    const systemRubric = options.systemRubric ?? "Classify strictly into one option letter.";
    const abstainLabel = options.abstainLabel ?? "insufficient_evidence";
    const minConfidence = options.minConfidence ?? 0.7;
    const minMargin = options.minMargin ?? 0.15;

    const allOptions = [...options.options];
    if (!allOptions.includes(abstainLabel)) {
      allOptions.push(abstainLabel);
    }
    const letterToOpt = new Map<string, string>();
    const mappingLines: string[] = [];
    for (let i = 0; i < allOptions.length; i += 1) {
      const ltr = String.fromCharCode(65 + i);
      letterToOpt.set(ltr, allOptions[i]!);
      mappingLines.push(`${ltr}: ${allOptions[i]}`);
    }

    const resp = await this.gateway.invoke({
      provider: this.provider,
      model: this.model,
      systemPrompt: `${systemRubric}\nRespond ONLY with one letter:\n${mappingLines.join("\n")}`,
      userPrompt: options.stateText,
      maxTokens: 16,
      temperature: 0.0,
      reasoningEffort: "none",
      serviceTier: ServiceTier.STANDARD,
      providerOptions: toolFreeSettings(),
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
      for (const [ltr, lp] of lpEntries) {
        const mapped = letterToOpt.get(ltr);
        if (mapped !== undefined) {
          filtered[mapped] = lp;
        }
      }
      if (Object.keys(filtered).length > 0) {
        const rawProbs = softmaxLogprobs(filtered, { temperature: 1.0 });
        const calProbs = softmaxLogprobs(filtered, { temperature: this.scaler.temperature });
        const ranked = Object.entries(calProbs).sort((a, b) => b[1] - a[1]);
        const [topLabel, topCal] = ranked[0]!;
        const secondCal = ranked.length > 1 ? ranked[1]![1] : 0.0;
        const margin = Number((topCal - secondCal).toFixed(6));
        const rawTop = rawProbs[topLabel] ?? topCal;
        const abstained =
          topLabel === abstainLabel || topCal < minConfidence || margin < minMargin;
        return Object.freeze({
          evidence: `first_token_logprobs(${Object.keys(filtered).length} options)`,
          reason: `Top-1=${topLabel} (cal=${topCal.toFixed(3)}, margin=${margin.toFixed(3)}, T=${this.scaler.temperature})`,
          question_type: DecisionQuestionType.CHOICE,
          label: abstained ? abstainLabel : topLabel,
          raw_probability: Number(rawTop.toFixed(6)),
          calibrated_probability: Number(topCal.toFixed(6)),
          margin_top2: margin,
          probabilities: Object.fromEntries(
            Object.entries(calProbs).map(([k, v]) => [k, Number(v.toFixed(6))]),
          ),
          abstained,
          model_used: resp.model,
        });
      }
    }

    const indexedPrompt =
      `Options (return integer action_index 0..${allOptions.length - 1}):\n` +
      allOptions.map((opt, idx) => `${idx}: ${opt}`).join("\n") +
      `\n\nInput:\n${options.stateText}`;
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
    const parsed = res.parsed;
    const chosen =
      parsed.action_index >= 0 && parsed.action_index < allOptions.length
        ? allOptions[parsed.action_index]!
        : abstainLabel;
    const rawP = Math.max(0.0, Math.min(1.0, parsed.confidence));
    const calProbs = this.scaler.calibrateProbs({
      [chosen]: rawP,
      __other__: Math.max(1e-6, 1.0 - rawP),
    });
    const calP = calProbs[chosen] ?? rawP;
    const marginTop2 = Number(Math.abs(2.0 * calP - 1.0).toFixed(6));
    const abstained = chosen === abstainLabel || calP < minConfidence || marginTop2 < minMargin;

    return Object.freeze({
      evidence: parsed.evidence,
      reason: parsed.reason,
      question_type: DecisionQuestionType.CHOICE,
      label: abstained ? abstainLabel : chosen,
      raw_probability: Number(rawP.toFixed(6)),
      calibrated_probability: Number(calP.toFixed(6)),
      margin_top2: marginTop2,
      probabilities: { [chosen]: Number(calP.toFixed(6)) },
      abstained,
      model_used: res.raw_response.model,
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
    return Object.freeze({ ...verdict, question_type: DecisionQuestionType.NOUL });
  }
}
