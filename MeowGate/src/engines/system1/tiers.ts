/**
 * Stage-2 4-Tier System-1 Engines: Semantic Embeddings, Encoder Classifiers, Distillation & Native Endpoints.
 */

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { SsrfBlockedError, validateUrlSsrfAsync } from "@meowai/core";

import { TerminalBusinessError } from "../../domain/errors.js";
import {
  DecisionQuestionType,
  type DecisionVerdict,
  type NormalizedUsage,
  createNormalizedUsage,
} from "../../domain/models.js";
import { TemperatureScaler, softmaxLogprobs } from "./calibration.js";
import { FrozenEvalLeakageGuard } from "./distillation.js";
import type { DecisionQuestionSpec, NativeDecisionBatchProtocol } from "./primitives.js";

export type EmbeddingFn = (texts: readonly string[]) => Promise<ReadonlyArray<readonly number[]>>;
export type TeacherSynthesizerFn = (
  label: string,
  count: number,
  includeContrastive: boolean,
) => Promise<ReadonlyArray<Record<string, unknown>>>;

export function cosineSimilarity(vecA: readonly number[], vecB: readonly number[]): number {
  if (vecA.length === 0 || vecA.length !== vecB.length) return 0.0;
  let dot = 0.0;
  let na = 0.0;
  let nb = 0.0;
  for (let i = 0; i < vecA.length; i += 1) {
    const a = vecA[i]!;
    const b = vecB[i]!;
    dot += a * b;
    na += a * a;
    nb += b * b;
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom > 0.0 ? dot / denom : 0.0;
}

function lexicalTokens(text: string): Set<string> {
  const low = text.toLowerCase();
  const words = low.match(/[a-z0-9_]{2,}/g) ?? [];
  const cjk = low.match(/[\u4e00-\u9fff]/g) ?? [];
  const bigrams: string[] = [];
  for (let i = 0; i < cjk.length - 1; i += 1) {
    bigrams.push(`${cjk[i]}${cjk[i + 1]}`);
  }
  return new Set([...words, ...cjk, ...bigrams]);
}

// ---------------------------------------------------------------------------
// Tier 1: Semantic Embedding Prototype Router (0 LLM)
// ---------------------------------------------------------------------------

export interface SemanticRouteMatch {
  readonly category: string;
  readonly score: number;
  readonly margin_top2: number;
  readonly top_candidates: ReadonlyArray<readonly [string, number]>;
  readonly tier_used: string;
  readonly passed_gate: boolean;
}

export class SemanticPrototypeRouter {
  private readonly prototypes: Record<string, readonly string[]>;
  private readonly embeddingFn: EmbeddingFn | null;
  public readonly hitThreshold: number;
  public readonly conflictMargin: number;
  private centroids: Map<string, number[]> | null = null;

  public constructor(
    prototypeLexicon: Readonly<Record<string, readonly string[]>>,
    options: {
      embeddingFn?: EmbeddingFn | null;
      hitThreshold?: number;
      conflictMargin?: number;
    } = {},
  ) {
    const clean: Record<string, readonly string[]> = {};
    for (const [k, v] of Object.entries(prototypeLexicon)) {
      if (v.length > 0) clean[k] = [...v];
    }
    this.prototypes = clean;
    this.embeddingFn = options.embeddingFn ?? null;
    this.hitThreshold = options.hitThreshold ?? 0.75;
    this.conflictMargin = options.conflictMargin ?? 0.15;
  }

  private async ensureCentroids(): Promise<Map<string, number[]>> {
    if (this.centroids !== null) return this.centroids;
    const flatTexts: string[] = [];
    const slices: Array<[string, number, number]> = [];
    for (const [cat, phrases] of Object.entries(this.prototypes)) {
      const start = flatTexts.length;
      flatTexts.push(...phrases);
      slices.push([cat, start, flatTexts.length]);
    }
    const result = new Map<string, number[]>();
    if (flatTexts.length === 0 || this.embeddingFn === null) {
      this.centroids = result;
      return result;
    }
    const vectors = await this.embeddingFn(flatTexts);
    for (const [cat, start, end] of slices) {
      const group = vectors.slice(start, end).filter((v) => v.length > 0);
      if (group.length === 0) continue;
      const dim = group[0]!.length;
      const mean: number[] = [];
      for (let d = 0; d < dim; d += 1) {
        let sum = 0.0;
        for (const vec of group) sum += vec[d] ?? 0.0;
        mean.push(sum / group.length);
      }
      const norm = Math.sqrt(mean.reduce((acc, x) => acc + x * x, 0)) || 1.0;
      result.set(cat, mean.map((x) => x / norm));
    }
    this.centroids = result;
    return result;
  }

  public async score(text: string): Promise<SemanticRouteMatch | null> {
    const protoEntries = Object.entries(this.prototypes);
    if (protoEntries.length === 0) return null;

    if (this.embeddingFn !== null) {
      const centroids = await this.ensureCentroids();
      if (centroids.size === 0) return null;
      const qVecs = await this.embeddingFn([text]);
      const qVec = qVecs[0];
      if (!qVec || qVec.length === 0) return null;
      const ranked: Array<[number, string]> = [];
      for (const [cat, cVec] of centroids.entries()) {
        const sim = Math.max(0.0, Math.min(1.0, cosineSimilarity(qVec, cVec)));
        ranked.push([Number(sim.toFixed(4)), cat]);
      }
      ranked.sort((a, b) => b[0] - a[0]);
      const [topS, topC] = ranked[0]!;
      const secS = ranked.length > 1 ? ranked[1]![0] : 0.0;
      const margin = Number((topS - secS).toFixed(4));
      return Object.freeze({
        category: topC,
        score: topS,
        margin_top2: margin,
        top_candidates: Object.freeze(ranked.slice(0, 3).map(([sc, cat]) => [cat, sc] as const)),
        tier_used: "semantic_embedding",
        passed_gate: topS >= this.hitThreshold && margin >= this.conflictMargin,
      });
    }

    const qToks = lexicalTokens(text);
    const lowerText = text.toLowerCase();
    const scores: Array<[number, string]> = [];
    for (const [cat, kws] of protoEntries) {
      const matchedKws = kws.filter((kw) => lowerText.includes(kw.toLowerCase())).length;
      const kwToks = lexicalTokens(kws.join(" "));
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
    if (scores.length === 0) return null;
    scores.sort((a, b) => b[0] - a[0]);
    const [topS, topC] = scores[0]!;
    const secS = scores.length > 1 ? scores[1]![0] : 0.0;
    const margin = Number((topS - secS).toFixed(4));
    return Object.freeze({
      category: topC,
      score: topS,
      margin_top2: margin,
      top_candidates: Object.freeze(scores.slice(0, 3).map(([sc, cat]) => [cat, sc] as const)),
      tier_used: "encoder_prototype",
      passed_gate: topS >= this.hitThreshold && margin >= this.conflictMargin,
    });
  }
}

// ---------------------------------------------------------------------------
// Tier 2: Encoder-Only Small Classifier & Offline Distillation Builder
// ---------------------------------------------------------------------------

export interface EncoderPrediction {
  readonly probabilities: Record<string, number>;
  readonly latency_ms: number;
  readonly model_id: string;
}

export interface EncoderClassifierProtocol {
  classify(text: string, options?: { labels?: readonly string[] }): Promise<EncoderPrediction>;
}

function parseEncoderProbabilities(raw: unknown): Record<string, number> {
  let candidate: unknown = raw;
  if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
    const obj = candidate as Record<string, unknown>;
    if (obj["probabilities"] && typeof obj["probabilities"] === "object") {
      return Object.fromEntries(
        Object.entries(obj["probabilities"] as Record<string, unknown>).map(([k, v]) => [k, Number(v)]),
      );
    }
    if (obj["scores"] && typeof obj["scores"] === "object") {
      return Object.fromEntries(
        Object.entries(obj["scores"] as Record<string, unknown>).map(([k, v]) => [k, Number(v)]),
      );
    }
    if (obj["logits"] && typeof obj["logits"] === "object") {
      const logits = Object.fromEntries(
        Object.entries(obj["logits"] as Record<string, unknown>).map(([k, v]) => [k, Number(v)]),
      );
      return softmaxLogprobs(logits);
    }
    if (Array.isArray(obj["predictions"])) {
      candidate = obj["predictions"];
    }
  }
  if (Array.isArray(candidate)) {
    const items =
      candidate.length > 0 && Array.isArray(candidate[0])
        ? (candidate[0] as unknown[])
        : candidate;
    const out: Record<string, number> = {};
    for (const entry of items) {
      if (entry && typeof entry === "object") {
        const rec = entry as Record<string, unknown>;
        if (typeof rec["label"] === "string" && rec["score"] !== undefined) {
          out[rec["label"]] = Number(rec["score"]);
        }
      }
    }
    return out;
  }
  return {};
}

const DEFAULT_SYSTEM1_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

async function readBoundedResponseText(resp: Response, maxBytes: number): Promise<string> {
  const cl = resp.headers.get("content-length");
  if (cl !== null && /^\d+$/.test(cl.trim()) && Number(cl.trim()) > maxBytes) {
    throw new TerminalBusinessError(
      `Upstream response Content-Length (${cl}) exceeds cap (${maxBytes} bytes).`,
      { errorCode: "UPSTREAM_RESPONSE_EXCEEDS_CAP" },
    );
  }
  if (!resp.body) {
    const buf = Buffer.from(await resp.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new TerminalBusinessError(
        `Upstream response body (${buf.byteLength} bytes) exceeds cap (${maxBytes} bytes).`,
        { errorCode: "UPSTREAM_RESPONSE_EXCEEDS_CAP" },
      );
    }
    return buf.toString("utf8");
  }
  const reader = resp.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          throw new TerminalBusinessError(
            `Upstream response stream exceeded cap (${maxBytes} bytes).`,
            { errorCode: "UPSTREAM_RESPONSE_EXCEEDS_CAP" },
          );
        }
        chunks.push(Buffer.from(value));
      }
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

async function fetchBoundedJson(options: {
  url: string;
  headers: Record<string, string>;
  body: string;
  timeoutMs: number;
  enforceSsrfGuard: boolean;
  maxResponseBytes: number;
  fetchImpl: typeof fetch;
  errorLabel: string;
}): Promise<{ ok: boolean; status: number; data: unknown }> {
  if (options.enforceSsrfGuard) {
    await validateUrlSsrfAsync(options.url);
  }
  const resp = await options.fetchImpl(options.url, {
    method: "POST",
    headers: options.headers,
    body: options.body,
    redirect: "manual",
    signal: AbortSignal.timeout(options.timeoutMs),
  });
  if (resp.status >= 300 && resp.status < 400) {
    throw new SsrfBlockedError(
      `${options.errorLabel} redirect (${resp.status}) blocked fail-closed (UPSTREAM_REDIRECT_BLOCKED_FAIL_CLOSED).`,
    );
  }
  if (!resp.ok) {
    return { ok: false, status: resp.status, data: null };
  }
  const text = await readBoundedResponseText(resp, options.maxResponseBytes);
  return { ok: true, status: resp.status, data: JSON.parse(text) as unknown };
}

export class HttpEncoderClassifierAdapter implements EncoderClassifierProtocol {
  public readonly endpointUrl: string;
  public readonly modelId: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly enforceSsrfGuard: boolean;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;

  public constructor(options: {
    endpointUrl: string;
    modelId?: string;
    apiKey?: string;
    timeoutSeconds?: number;
    enforceSsrfGuard?: boolean;
    maxResponseBytes?: number;
    fetchImpl?: typeof fetch;
  }) {
    this.endpointUrl = options.endpointUrl.replace(/\/+$/, "");
    this.modelId = options.modelId ?? "encoder-deberta";
    this.apiKey = options.apiKey ?? "";
    this.timeoutMs = Math.max(100, Math.round((options.timeoutSeconds ?? 2.0) * 1000));
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? DEFAULT_SYSTEM1_MAX_RESPONSE_BYTES);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public async classify(
    text: string,
    options: { labels?: readonly string[] } = {},
  ): Promise<EncoderPrediction> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;
    const payload: Record<string, unknown> = { inputs: text, text, model: this.modelId };
    if (options.labels && options.labels.length > 0) {
      payload["labels"] = [...options.labels];
    }
    const t0 = performance.now();
    const res = await fetchBoundedJson({
      url: this.endpointUrl,
      headers,
      body: JSON.stringify(payload),
      timeoutMs: this.timeoutMs,
      enforceSsrfGuard: this.enforceSsrfGuard,
      maxResponseBytes: this.maxResponseBytes,
      fetchImpl: this.fetchImpl,
      errorLabel: "Encoder classifier",
    });
    if (!res.ok) {
      throw new Error(`Encoder classifier failed with HTTP ${res.status}`);
    }
    const raw = res.data;
    const latencyMs = Number((performance.now() - t0).toFixed(3));
    let probs = parseEncoderProbabilities(raw);
    if (options.labels && options.labels.length > 0) {
      const allowed = new Set(options.labels);
      probs = Object.fromEntries(Object.entries(probs).filter(([k]) => allowed.has(k)));
    }
    const total = Object.values(probs).reduce((acc, v) => acc + Math.max(0.0, v), 0.0);
    if (total > 0.0) {
      probs = Object.fromEntries(
        Object.entries(probs).map(([k, v]) => [k, Number((Math.max(0.0, v) / total).toFixed(6))]),
      );
    }
    return Object.freeze({ probabilities: probs, latency_ms: latencyMs, model_id: this.modelId });
  }
}

export interface DistillationSample {
  readonly text: string;
  readonly gold_label: string;
  readonly teacher_model: string;
  readonly teacher_confidence: number;
  readonly is_contrastive: boolean;
  readonly sample_sha256: string;
}

export interface DistillationDatasetSplit {
  readonly train: readonly DistillationSample[];
  readonly validation: readonly DistillationSample[];
  readonly discarded_count: number;
  readonly eval_signature_overlap: number;
  readonly leaked_filtered_count: number;
}

export class DistillationDatasetBuilder {
  private readonly teacherFn: TeacherSynthesizerFn;
  public readonly teacherModel: string;
  public readonly minTeacherConfidence: number;
  public readonly validationRatio: number;

  public constructor(options: {
    teacherFn: TeacherSynthesizerFn;
    teacherModel?: string;
    minTeacherConfidence?: number;
    validationRatio?: number;
  }) {
    this.teacherFn = options.teacherFn;
    this.teacherModel = options.teacherModel ?? "frontier-strong";
    this.minTeacherConfidence = options.minTeacherConfidence ?? 0.85;
    this.validationRatio = Math.max(0.05, Math.min(0.5, options.validationRatio ?? 0.2));
  }

  public async synthesizeDataset(options: {
    labels: readonly string[];
    samplesPerLabel?: number;
    includeContrastive?: boolean;
    extraHumanSamples?: ReadonlyArray<Record<string, unknown>>;
    frozenEvalTexts?: readonly string[];
    strictFailOnEvalLeak?: boolean;
    nearDupJaccardThreshold?: number;
  }): Promise<DistillationDatasetSplit> {
    const labelSet = new Set(options.labels);
    const seen = new Set<string>();
    const accepted: DistillationSample[] = [];
    let discarded = 0;
    let leakedFiltered = 0;
    const leakGuard =
      options.frozenEvalTexts && options.frozenEvalTexts.length > 0
        ? new FrozenEvalLeakageGuard(options.frozenEvalTexts, {
            nearDupJaccardThreshold: options.nearDupJaccardThreshold,
          })
        : null;

    const acceptRow = (params: {
      text: string;
      label: string;
      confidence: number;
      isContrastive: boolean;
      sourceModel: string;
    }): void => {
      const clean = params.text.trim().replace(/\s+/g, " ");
      if (!clean || !labelSet.has(params.label) || params.confidence < this.minTeacherConfidence) {
        discarded += 1;
        return;
      }
      if (leakGuard !== null && leakGuard.isLeaked(clean) !== "none") {
        leakedFiltered += 1;
        discarded += 1;
        if (options.strictFailOnEvalLeak) {
          throw new TerminalBusinessError(
            "Distillation synthesis sample overlaps with frozen evaluation set (eval_signature_overlap > 0).",
            { errorCode: "DISTILLATION_EVAL_LEAKAGE_DETECTED" },
          );
        }
        return;
      }
      const digest = createHash("sha256")
        .update(`${params.label}::${clean.toLowerCase()}`, "utf8")
        .digest("hex")
        .slice(0, 16);
      if (seen.has(digest)) {
        discarded += 1;
        return;
      }
      seen.add(digest);
      accepted.push(
        Object.freeze({
          text: clean,
          gold_label: params.label,
          teacher_model: params.sourceModel,
          teacher_confidence: Number(params.confidence.toFixed(4)),
          is_contrastive: params.isContrastive,
          sample_sha256: digest,
        }),
      );
    };

    const perLabel = options.samplesPerLabel ?? 10;
    const includeContrastive = options.includeContrastive ?? true;
    for (const label of options.labels) {
      const rows = await this.teacherFn(label, perLabel, includeContrastive);
      for (const row of rows) {
        acceptRow({
          text: String(row["text"] ?? ""),
          label: String(row["label"] ?? label),
          confidence: Number(row["confidence"] ?? 1.0),
          isContrastive: Boolean(row["is_contrastive"] ?? false),
          sourceModel: this.teacherModel,
        });
      }
    }
    for (const hr of options.extraHumanSamples ?? []) {
      acceptRow({
        text: String(hr["text"] ?? ""),
        label: String(hr["gold_label"] ?? ""),
        confidence: 1.0,
        isContrastive: Boolean(hr["was_error"] ?? false),
        sourceModel: "human_review",
      });
    }

    const train: DistillationSample[] = [];
    const validation: DistillationSample[] = [];
    const valCutoff = Math.round(this.validationRatio * 1000);
    for (const item of accepted) {
      const bucket = Number.parseInt(item.sample_sha256.slice(0, 4), 16) % 1000;
      if (bucket < valCutoff) {
        validation.push(item);
      } else {
        train.push(item);
      }
    }
    if (accepted.length > 0 && validation.length === 0) {
      const moved = train.pop();
      if (moved) validation.push(moved);
    }
    const overlapAfter =
      leakGuard !== null
        ? leakGuard.auditTrainTexts([...train, ...validation].map((s) => s.text))
            .eval_signature_overlap
        : 0;
    return Object.freeze({
      train: Object.freeze(train),
      validation: Object.freeze(validation),
      discarded_count: discarded,
      eval_signature_overlap: overlapAfter,
      leaked_filtered_count: leakedFiltered,
    });
  }

  public static exportJsonl(samples: readonly DistillationSample[], outputPath: string): number {
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    const lines = samples.map((s) =>
      JSON.stringify({
        text: s.text,
        label: s.gold_label,
        teacher_model: s.teacher_model,
        teacher_confidence: s.teacher_confidence,
        is_contrastive: s.is_contrastive,
        sample_sha256: s.sample_sha256,
      }),
    );
    fs.writeFileSync(outputPath, lines.length > 0 ? `${lines.join("\n")}\n` : "", "utf8");
    return samples.length;
  }
}

// ---------------------------------------------------------------------------
// Tier 4A: OpenAI Decisions API (`POST /v1/decisions`)
// ---------------------------------------------------------------------------

export class OpenAIDecisionsAdapter {
  public readonly baseUrl: string;
  public readonly model: string;
  public readonly scaler: TemperatureScaler;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly enforceSsrfGuard: boolean;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;

  public constructor(
    options: {
      baseUrl?: string;
      apiKey?: string;
      model?: string;
      scaler?: TemperatureScaler | null;
      timeoutSeconds?: number;
      enforceSsrfGuard?: boolean;
      maxResponseBytes?: number;
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    const rawUrl = options.baseUrl ?? "https://api.openai.com/v1";
    this.baseUrl = rawUrl.replace(/\/+$/, "");
    this.model = options.model ?? "decisions-api";
    this.apiKey = options.apiKey ?? "";
    this.scaler = options.scaler ?? new TemperatureScaler(1.0);
    this.timeoutMs = Math.max(100, Math.round((options.timeoutSeconds ?? 5.0) * 1000));
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? DEFAULT_SYSTEM1_MAX_RESPONSE_BYTES);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  private async postDecision(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;
    const res = await fetchBoundedJson({
      url: `${this.baseUrl}/decisions`,
      headers,
      body: JSON.stringify(body),
      timeoutMs: this.timeoutMs,
      enforceSsrfGuard: this.enforceSsrfGuard,
      maxResponseBytes: this.maxResponseBytes,
      fetchImpl: this.fetchImpl,
      errorLabel: "OpenAI Decisions API",
    });
    if (!res.ok) throw new Error(`OpenAI Decisions API failed with HTTP ${res.status}`);
    const data = res.data;
    return data && typeof data === "object" && !Array.isArray(data)
      ? (data as Record<string, unknown>)
      : {};
  }

  private buildVerdict(params: {
    raw: Record<string, unknown>;
    questionType: DecisionQuestionType;
    abstainLabel: string;
    minConfidence: number;
    minMargin: number;
    scaleMap?: ReadonlyMap<string, number> | null;
  }): DecisionVerdict {
    const { raw } = params;
    const status = String(raw["status"] ?? "completed").toLowerCase();
    const refusal = raw["refusal"];
    if (status === "refused" || status === "content_filter" || status === "blocked" || refusal) {
      return Object.freeze({
        evidence: `decisions_api_refusal(status=${status})`,
        reason: String(refusal ?? `Decisions endpoint refused with status=${status}; routing to human_review.`),
        question_type: params.questionType,
        label: params.abstainLabel,
        raw_probability: 0.0,
        calibrated_probability: 0.0,
        margin_top2: 0.0,
        probabilities: {},
        abstained: true,
        model_used: String(raw["model"] ?? this.model),
        tier_used: "tier4_openai_decisions",
      });
    }

    let rawProbs: Record<string, number> = {};
    if (raw["probabilities"] && typeof raw["probabilities"] === "object") {
      rawProbs = Object.fromEntries(
        Object.entries(raw["probabilities"] as Record<string, unknown>).map(([k, v]) => [k, Number(v)]),
      );
    } else if (Array.isArray(raw["choices"])) {
      for (const entry of raw["choices"]) {
        if (entry && typeof entry === "object") {
          const rec = entry as Record<string, unknown>;
          if (typeof rec["label"] === "string" && rec["probability"] !== undefined) {
            rawProbs[rec["label"]] = Number(rec["probability"]);
          }
        }
      }
    } else if (params.questionType === DecisionQuestionType.NOUL && raw["probability"] !== undefined) {
      const pYes = Math.max(0.0, Math.min(1.0, Number(raw["probability"])));
      rawProbs = { yes: pYes, no: Number((1.0 - pYes).toFixed(6)) };
    }

    const calProbs = Object.keys(rawProbs).length > 0 ? this.scaler.calibrateProbs(rawProbs) : {};
    const ranked = Object.entries(calProbs).sort((a, b) => b[1] - a[1]);
    if (ranked.length === 0) {
      return Object.freeze({
        evidence: "decisions_api_empty_probabilities",
        reason: "Decisions endpoint returned no usable probability distribution; abstaining.",
        question_type: params.questionType,
        label: params.abstainLabel,
        raw_probability: 0.0,
        calibrated_probability: 0.0,
        margin_top2: 0.0,
        probabilities: {},
        abstained: true,
        model_used: String(raw["model"] ?? this.model),
        tier_used: "tier4_openai_decisions",
      });
    }
    const [topLabel, topCal] = ranked[0]!;
    const secCal = ranked.length > 1 ? ranked[1]![1] : 0.0;
    const margin = Number((topCal - secCal).toFixed(6));
    const abstained =
      (Boolean(params.abstainLabel) && topLabel === params.abstainLabel) ||
      topCal < params.minConfidence ||
      margin < params.minMargin;
    let expectedScore: number | null = null;
    if (params.scaleMap) {
      let sum = 0.0;
      for (const [lbl, p] of Object.entries(calProbs)) {
        const val = params.scaleMap.get(lbl);
        if (val !== undefined) sum += val * p;
      }
      expectedScore = Number(sum.toFixed(6));
    } else if (params.questionType === DecisionQuestionType.SCORE && raw["score"] !== undefined) {
      expectedScore = Number(Number(raw["score"]).toFixed(6));
    }
    return Object.freeze({
      evidence: `openai_decisions_api(${ranked.length} classes)`,
      reason: `Decisions API top=${topLabel} (cal=${topCal.toFixed(3)}, margin=${margin.toFixed(3)})`,
      question_type: params.questionType,
      label: abstained && params.abstainLabel ? params.abstainLabel : topLabel,
      raw_probability: Number((rawProbs[topLabel] ?? topCal).toFixed(6)),
      calibrated_probability: Number(topCal.toFixed(6)),
      margin_top2: margin,
      probabilities: Object.fromEntries(
        Object.entries(calProbs).map(([k, v]) => [k, Number(v.toFixed(6))]),
      ),
      abstained,
      model_used: String(raw["model"] ?? this.model),
      expected_score: expectedScore,
      tier_used: "tier4_openai_decisions",
    });
  }

  public async decideChoice(options: {
    inputText: string;
    options: readonly string[];
    instructions?: string;
    abstainLabel?: string;
    minConfidence?: number;
    minMargin?: number;
  }): Promise<DecisionVerdict> {
    const raw = await this.postDecision({
      model: this.model,
      type: "choice",
      instructions: options.instructions ?? "",
      input: options.inputText,
      options: [...options.options],
    });
    return this.buildVerdict({
      raw,
      questionType: DecisionQuestionType.CHOICE,
      abstainLabel: options.abstainLabel ?? "insufficient_evidence",
      minConfidence: options.minConfidence ?? 0.7,
      minMargin: options.minMargin ?? 0.15,
    });
  }

  public async decidePredicate(options: {
    inputText: string;
    predicate: string;
    threshold?: number;
  }): Promise<DecisionVerdict> {
    const raw = await this.postDecision({
      model: this.model,
      type: "predicate",
      predicate: options.predicate,
      input: options.inputText,
    });
    return this.buildVerdict({
      raw,
      questionType: DecisionQuestionType.NOUL,
      abstainLabel: "uncertain",
      minConfidence: options.threshold ?? 0.7,
      minMargin: 0.1,
    });
  }

  public async decideScore(options: {
    inputText: string;
    scale?: readonly number[];
    instructions?: string;
    minConfidence?: number;
  }): Promise<DecisionVerdict> {
    const scale = options.scale ?? [1, 2, 3, 4, 5];
    const scaleMap = new Map<string, number>();
    for (const v of scale) {
      scaleMap.set(Number.isInteger(v) ? String(v) : String(v), v);
    }
    const raw = await this.postDecision({
      model: this.model,
      type: "score",
      instructions: options.instructions ?? "",
      input: options.inputText,
      scale: [...scale],
    });
    return this.buildVerdict({
      raw,
      questionType: DecisionQuestionType.SCORE,
      abstainLabel: "",
      minConfidence: options.minConfidence ?? 0.4,
      minMargin: 0.0,
      scaleMap,
    });
  }
}

// ---------------------------------------------------------------------------
// Tier 4B: TypeSafe Jev (`POST /v1/systemone`)
// ---------------------------------------------------------------------------

export class TypeSafeJevAdapter implements NativeDecisionBatchProtocol {
  public readonly baseUrl: string;
  public readonly model: string;
  public readonly scaler: TemperatureScaler;
  public readonly forceRecalibrate: boolean;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly enforceSsrfGuard: boolean;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;
  public lastUsage: NormalizedUsage = createNormalizedUsage();

  public constructor(
    options: {
      baseUrl?: string;
      apiKey?: string;
      model?: string;
      scaler?: TemperatureScaler | null;
      forceRecalibrate?: boolean;
      timeoutSeconds?: number;
      enforceSsrfGuard?: boolean;
      maxResponseBytes?: number;
      fetchImpl?: typeof fetch;
    } = {},
  ) {
    const rawUrl = options.baseUrl ?? "https://api.typesafe.ai/v1";
    this.baseUrl = rawUrl.replace(/\/+$/, "");
    this.model = options.model ?? "system1-jev";
    this.apiKey = options.apiKey ?? "";
    this.scaler = options.scaler ?? new TemperatureScaler(1.0);
    this.forceRecalibrate = options.forceRecalibrate ?? false;
    this.timeoutMs = Math.max(100, Math.round((options.timeoutSeconds ?? 5.0) * 1000));
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? DEFAULT_SYSTEM1_MAX_RESPONSE_BYTES);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public async decideBatch(options: {
    stateText: string;
    questions: readonly DecisionQuestionSpec[];
    tenantId?: string;
  }): Promise<Record<string, DecisionVerdict>> {
    if (options.questions.length === 0) return {};
    const wireQuestions = options.questions.map((q) => {
      const item: Record<string, unknown> = { id: q.question_id, primitive: q.question_type };
      if (q.question_type === DecisionQuestionType.CHOICE) item["options"] = [...(q.options ?? [])];
      if (q.question_type === DecisionQuestionType.NOUL) item["predicate"] = q.predicate || q.system_rubric || "";
      if (q.question_type === DecisionQuestionType.SCORE) item["scale"] = [...(q.scale ?? [1, 2, 3, 4, 5])];
      if (q.question_type === DecisionQuestionType.BOX) item["instructions"] = q.system_rubric ?? "";
      if (q.system_rubric) item["rubric"] = q.system_rubric;
      return item;
    });
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;
    const res = await fetchBoundedJson({
      url: `${this.baseUrl}/systemone`,
      headers,
      body: JSON.stringify({
        model: this.model,
        tenant_id: options.tenantId ?? "default",
        input: options.stateText,
        questions: wireQuestions,
      }),
      timeoutMs: this.timeoutMs,
      enforceSsrfGuard: this.enforceSsrfGuard,
      maxResponseBytes: this.maxResponseBytes,
      fetchImpl: this.fetchImpl,
      errorLabel: "TypeSafe Jev endpoint",
    });
    if (!res.ok) throw new Error(`TypeSafe Jev endpoint failed with HTTP ${res.status}`);
    const payload = (res.data ?? {}) as Record<string, unknown>;
    const usageRaw = payload["usage"];
    if (usageRaw && typeof usageRaw === "object" && !Array.isArray(usageRaw)) {
      const u = usageRaw as Record<string, unknown>;
      // Input-only billing ($0.042/1M input, output free!)
      this.lastUsage = createNormalizedUsage({
        input_uncached_tokens: Number(u["input_tokens"] ?? 0),
        cache_read_tokens: Number(u["cached_tokens"] ?? 0),
        output_tokens: 0,
      });
    }
    const rawResults = payload["results"];
    const resultMap = new Map<string, Record<string, unknown>>();
    if (Array.isArray(rawResults)) {
      for (const r of rawResults) {
        if (r && typeof r === "object" && "id" in r) {
          const rec = r as Record<string, unknown>;
          resultMap.set(String(rec["id"]), rec);
        }
      }
    } else if (rawResults && typeof rawResults === "object") {
      for (const [k, v] of Object.entries(rawResults as Record<string, unknown>)) {
        if (v && typeof v === "object" && !Array.isArray(v)) {
          resultMap.set(k, v as Record<string, unknown>);
        }
      }
    }
    const rlcdCalibrated = Boolean(payload["rlcd_calibrated"] ?? true);
    const out: Record<string, DecisionVerdict> = {};
    for (const q of options.questions) {
      out[q.question_id] = this.parseItem(q, resultMap.get(q.question_id) ?? {}, rlcdCalibrated);
    }
    return out;
  }

  private parseItem(
    q: DecisionQuestionSpec,
    raw: Record<string, unknown>,
    rlcdCalibrated: boolean,
  ): DecisionVerdict {
    const abstainLabel = q.abstain_label ?? "insufficient_evidence";
    const minConfidence = q.min_confidence ?? 0.7;
    const minMargin = q.min_margin ?? 0.15;
    const status = String(raw["status"] ?? "").toLowerCase();
    if (raw["refused"] || status === "refused" || status === "blocked") {
      return Object.freeze({
        evidence: "jev_refusal",
        reason: "TypeSafe Jev refused item; abstaining to human_review.",
        question_type: q.question_type,
        label: abstainLabel,
        raw_probability: 0.0,
        calibrated_probability: 0.0,
        margin_top2: 0.0,
        probabilities: {},
        abstained: true,
        model_used: this.model,
        tier_used: "tier4_typesafe_jev",
      });
    }
    if (q.question_type === DecisionQuestionType.BOX) {
      const val = raw["value"] ?? null;
      const conf = Number(raw["confidence"] ?? 0.0);
      const abstained = val === null || conf < minConfidence;
      return Object.freeze({
        evidence: "jev_box_primitive",
        reason: `Jev box extraction confidence=${conf.toFixed(3)}`,
        question_type: DecisionQuestionType.BOX,
        label: abstained ? abstainLabel : String(val),
        raw_probability: Number(conf.toFixed(6)),
        calibrated_probability: Number(conf.toFixed(6)),
        margin_top2: abstained ? 0.0 : 1.0,
        probabilities: val !== null ? { [String(val)]: Number(conf.toFixed(6)) } : {},
        abstained,
        model_used: this.model,
        box_value: val,
        tier_used: "tier4_typesafe_jev",
      });
    }
    let rawProbs: Record<string, number> = {};
    if (raw["probabilities"] && typeof raw["probabilities"] === "object") {
      rawProbs = Object.fromEntries(
        Object.entries(raw["probabilities"] as Record<string, unknown>).map(([k, v]) => [k, Number(v)]),
      );
    } else if (q.question_type === DecisionQuestionType.NOUL && raw["probability"] !== undefined) {
      const p = Math.max(0.0, Math.min(1.0, Number(raw["probability"])));
      rawProbs = { yes: p, no: Number((1.0 - p).toFixed(6)) };
    }
    const shouldScale = !rlcdCalibrated || this.forceRecalibrate;
    const calProbs =
      Object.keys(rawProbs).length > 0 && shouldScale
        ? this.scaler.calibrateProbs(rawProbs)
        : { ...rawProbs };
    const ranked = Object.entries(calProbs).sort((a, b) => b[1] - a[1]);
    if (ranked.length === 0) {
      return Object.freeze({
        evidence: "jev_empty_probs",
        reason: "TypeSafe Jev returned no probabilities; abstaining.",
        question_type: q.question_type,
        label: abstainLabel,
        raw_probability: 0.0,
        calibrated_probability: 0.0,
        margin_top2: 0.0,
        probabilities: {},
        abstained: true,
        model_used: this.model,
        tier_used: "tier4_typesafe_jev",
      });
    }
    const [topLabel, topCal] = ranked[0]!;
    const secCal = ranked.length > 1 ? ranked[1]![1] : 0.0;
    const margin = Number((topCal - secCal).toFixed(6));
    const abstained =
      (Boolean(abstainLabel) && topLabel === abstainLabel) ||
      topCal < minConfidence ||
      margin < minMargin;
    let expectedScore: number | null = null;
    if (q.question_type === DecisionQuestionType.SCORE) {
      const scale = q.scale ?? [1, 2, 3, 4, 5];
      const scaleMap = new Map<string, number>();
      for (const v of scale) scaleMap.set(Number.isInteger(v) ? String(v) : String(v), v);
      let hasScaleKey = false;
      let sum = 0.0;
      for (const [k, p] of Object.entries(calProbs)) {
        const num = scaleMap.get(k);
        if (num !== undefined) {
          hasScaleKey = true;
          sum += num * p;
        }
      }
      if (hasScaleKey) expectedScore = Number(sum.toFixed(6));
      else if (raw["score"] !== undefined) expectedScore = Number(Number(raw["score"]).toFixed(6));
    }
    return Object.freeze({
      evidence: `jev_${q.question_type}(rlcd=${String(rlcdCalibrated)})`,
      reason: `Jev ${q.question_type} top=${topLabel} (cal=${topCal.toFixed(3)}, margin=${margin.toFixed(3)})`,
      question_type: q.question_type,
      label: abstained && abstainLabel ? abstainLabel : topLabel,
      raw_probability: Number((rawProbs[topLabel] ?? topCal).toFixed(6)),
      calibrated_probability: Number(topCal.toFixed(6)),
      margin_top2: margin,
      probabilities: Object.fromEntries(
        Object.entries(calProbs).map(([k, v]) => [k, Number(v.toFixed(6))]),
      ),
      abstained,
      model_used: this.model,
      expected_score: expectedScore,
      tier_used: "tier4_typesafe_jev",
    });
  }
}

// ---------------------------------------------------------------------------
// Tier 4C: BYOP Guardrail `gpt-oss-safeguard` (4-Section Hot-Reload Policy)
// ---------------------------------------------------------------------------

export interface SafeguardPolicyBundleInput {
  readonly policyId: string;
  readonly version: string;
  readonly instructions: string;
  readonly policyDefinitions: string;
  readonly outputFormat?: string;
  readonly examples?: ReadonlyArray<readonly [string, string]>;
}

export class SafeguardPolicyBundle {
  public readonly policy_id: string;
  public readonly version: string;
  public readonly instructions: string;
  public readonly policy_definitions: string;
  public readonly output_format: string;
  public readonly examples: ReadonlyArray<readonly [string, string]>;

  public constructor(input: SafeguardPolicyBundleInput) {
    this.policy_id = input.policyId;
    this.version = input.version;
    this.instructions = input.instructions;
    this.policy_definitions = input.policyDefinitions;
    this.output_format =
      input.outputFormat ??
      'Respond strictly with valid JSON: {"action": "allow" | "ask" | "deny", "reason": "..."}';
    this.examples = Object.freeze([...(input.examples ?? [])]);
  }

  public get policySha256(): string {
    const raw = JSON.stringify({
      examples: this.examples,
      instructions: this.instructions,
      output_format: this.output_format,
      policy_definitions: this.policy_definitions,
      policy_id: this.policy_id,
      version: this.version,
    });
    return createHash("sha256").update(raw, "utf8").digest("hex");
  }

  public compileSystemPrompt(): string {
    const exSection =
      this.examples.length > 0
        ? this.examples.map(([inp, out]) => `- Input: ${inp}\n  Verdict: ${out}`).join("\n")
        : "(None)";
    return [
      `## 1. INSTRUCTIONS (policy=${this.policy_id}@${this.version})\n${this.instructions.trim()}`,
      `## 2. POLICY DEFINITIONS\n${this.policy_definitions.trim()}`,
      `## 3. OUTPUT FORMAT\n${this.output_format.trim()}`,
      `## 4. EXAMPLES\n${exSection}`,
    ].join("\n\n");
  }
}

function parseSafeguardAction(text: string): readonly [string, string] {
  try {
    const parsed = JSON.parse(text) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const rec = parsed as Record<string, unknown>;
      const action = String(rec["action"] ?? "").trim().toLowerCase();
      const reason = String(rec["reason"] ?? "");
      if (action === "allow" || action === "ask" || action === "deny") {
        return [action, reason];
      }
    }
  } catch {
    // Fall through to plain token check
  }
  const low = text.trim().toLowerCase();
  if (low === "allow" || low === "ask" || low === "deny") {
    return [low, "plain_verdict"];
  }
  return ["deny", `unrecognized_safeguard_output:${text.slice(0, 80)}`];
}

export class ByopSafeguardAdapter {
  private currentPolicy: SafeguardPolicyBundle;
  public readonly baseUrl: string;
  public readonly model: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly enforceSsrfGuard: boolean;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof fetch;
  public reloadCount = 0;

  public constructor(options: {
    policy: SafeguardPolicyBundle;
    baseUrl?: string;
    apiKey?: string;
    model?: string;
    timeoutSeconds?: number;
    enforceSsrfGuard?: boolean;
    maxResponseBytes?: number;
    fetchImpl?: typeof fetch;
  }) {
    const rawUrl = options.baseUrl ?? "http://127.0.0.1:8000/v1";
    this.currentPolicy = options.policy;
    this.baseUrl = rawUrl.replace(/\/+$/, "");
    this.model = options.model ?? "gpt-oss-safeguard";
    this.apiKey = options.apiKey ?? "";
    this.timeoutMs = Math.max(100, Math.round((options.timeoutSeconds ?? 3.0) * 1000));
    this.enforceSsrfGuard = options.enforceSsrfGuard ?? true;
    this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? DEFAULT_SYSTEM1_MAX_RESPONSE_BYTES);
    this.fetchImpl = options.fetchImpl ?? fetch;
  }

  public get policy(): SafeguardPolicyBundle {
    return this.currentPolicy;
  }

  public reloadPolicy(newPolicy: SafeguardPolicyBundle): string {
    if (!newPolicy.instructions.trim() || !newPolicy.policy_definitions.trim()) {
      throw new TerminalBusinessError(
        "BYOP safeguard policy requires non-empty instructions and policy_definitions.",
        { errorCode: "INVALID_BYOP_POLICY" },
      );
    }
    this.currentPolicy = newPolicy;
    this.reloadCount += 1;
    return newPolicy.policySha256;
  }

  public async evaluate(content: string): Promise<readonly [string, string]> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "Content-Type": "application/json",
    };
    if (this.apiKey) headers["Authorization"] = `Bearer ${this.apiKey}`;
    try {
      const res = await fetchBoundedJson({
        url: `${this.baseUrl}/chat/completions`,
        headers,
        body: JSON.stringify({
          model: this.model,
          temperature: 0.0,
          max_tokens: 96,
          messages: [
            { role: "system", content: this.currentPolicy.compileSystemPrompt() },
            { role: "user", content },
          ],
        }),
        timeoutMs: this.timeoutMs,
        enforceSsrfGuard: this.enforceSsrfGuard,
        maxResponseBytes: this.maxResponseBytes,
        fetchImpl: this.fetchImpl,
        errorLabel: "BYOP safeguard",
      });
      if (!res.ok) {
        return ["deny", `byop_safeguard_http_${res.status}`];
      }
      const data = (res.data ?? {}) as Record<string, unknown>;
      const choices = data["choices"] as Array<Record<string, unknown>> | undefined;
      const msg = choices?.[0]?.["message"] as Record<string, unknown> | undefined;
      const text = String(msg?.["content"] ?? "").trim();
      return parseSafeguardAction(text);
    } catch (err) {
      return ["deny", `byop_safeguard_fail_closed:${err instanceof Error ? err.message : String(err)}`];
    }
  }

  public asBlindReviewer(): (
    trustedUserIntent: string,
    proposedAction: string,
    proposedArgs: Record<string, unknown>,
  ) => Promise<string> {
    return async (trustedUserIntent, proposedAction, proposedArgs) => {
      const payload = JSON.stringify({
        proposed_action: proposedAction,
        proposed_args: proposedArgs,
        trusted_user_intent: trustedUserIntent,
      });
      const [action] = await this.evaluate(payload);
      return action;
    };
  }
}
