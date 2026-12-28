/**
 * Stage-8 Small-Model Distillation Governance:
 * Eval-Leakage Guard (`eval_signature_overlap == 0`), Output-First Balanced Synthesis,
 * Zero-Egress Local Endpoint Validation, LoRA 4-bit Merge Redlines & Spot Capacity Advisor.
 */

import { createHash } from "node:crypto";
import net from "node:net";

import { Rational } from "@meowai/core";

import { TerminalBusinessError } from "../../domain/errors.js";

const QUANTIZED_MERGE_DTYPES = new Set([
  "4bit",
  "int4",
  "nf4",
  "fp4",
  "8bit",
  "int8",
  "awq",
  "gptq",
  "gguf",
]);
const SAFE_MERGE_DTYPES = new Set(["fp16", "bf16", "fp32"]);

export function normalizeSignatureText(text: string): string {
  const low = text.trim().toLowerCase().replace(/\s+/g, " ");
  return low.replace(/[^\p{L}\p{N}_]+/gu, "");
}

function charNgrams(normText: string, n = 3): Set<string> {
  if (!normText) return new Set();
  if (normText.length <= n) return new Set([normText]);
  const out = new Set<string>();
  for (let i = 0; i <= normText.length - n; i += 1) {
    out.add(normText.slice(i, i + n));
  }
  return out;
}

export interface EvalLeakageAuditReport {
  readonly train_count: number;
  readonly frozen_eval_count: number;
  readonly exact_overlap_count: number;
  readonly near_dup_overlap_count: number;
  readonly eval_signature_overlap: number;
  readonly leaked_train_indices: readonly number[];
  readonly passed: boolean;
}

export class FrozenEvalLeakageGuard {
  public readonly near_dup_jaccard_threshold: number;
  private readonly evalHashes = new Set<string>();
  private readonly evalNgrams: Array<Set<string>> = [];

  public constructor(
    frozenEvalTexts: readonly string[],
    options: { nearDupJaccardThreshold?: number } = {},
  ) {
    this.near_dup_jaccard_threshold = Math.max(
      0.5,
      Math.min(1.0, options.nearDupJaccardThreshold ?? 0.85),
    );
    for (const raw of frozenEvalTexts) {
      const norm = normalizeSignatureText(raw);
      if (!norm) continue;
      this.evalHashes.add(createHash("sha256").update(norm, "utf8").digest("hex"));
      this.evalNgrams.push(charNgrams(norm, 3));
    }
  }

  public get frozen_eval_count(): number {
    return this.evalHashes.size;
  }

  public isLeaked(candidateText: string): "none" | "exact" | "near_dup" {
    const norm = normalizeSignatureText(candidateText);
    if (!norm) return "none";
    const digest = createHash("sha256").update(norm, "utf8").digest("hex");
    if (this.evalHashes.has(digest)) return "exact";
    const candNg = charNgrams(norm, 3);
    if (candNg.size === 0) return "none";
    for (const evNg of this.evalNgrams) {
      let inter = 0;
      for (const g of candNg) {
        if (evNg.has(g)) inter += 1;
      }
      if (inter === 0) continue;
      const union = candNg.size + evNg.size - inter;
      if (union > 0 && inter / union >= this.near_dup_jaccard_threshold) {
        return "near_dup";
      }
    }
    return "none";
  }

  public auditTrainTexts(trainTexts: readonly string[]): EvalLeakageAuditReport {
    let exact = 0;
    let near = 0;
    const leaked: number[] = [];
    for (let i = 0; i < trainTexts.length; i += 1) {
      const kind = this.isLeaked(trainTexts[i]!);
      if (kind === "exact") {
        exact += 1;
        leaked.push(i);
      } else if (kind === "near_dup") {
        near += 1;
        leaked.push(i);
      }
    }
    const overlap = exact + near;
    return Object.freeze({
      train_count: trainTexts.length,
      frozen_eval_count: this.frozen_eval_count,
      exact_overlap_count: exact,
      near_dup_overlap_count: near,
      eval_signature_overlap: overlap,
      leaked_train_indices: Object.freeze(leaked),
      passed: overlap === 0,
    });
  }
}

export interface OutputFirstSynthesisPlan {
  readonly labels: readonly string[];
  readonly total_target_samples: number;
  readonly quotas_per_label: Readonly<Record<string, number>>;
  readonly contrastive_ratio: number;
  readonly synthesis_mode: "output_first" | "instruction_backtranslation" | "easy_dataset_ollama";
}

export function buildOutputFirstSynthesisPlan(options: {
  labels: readonly string[];
  totalTargetSamples: number;
  existingCounts?: Readonly<Record<string, number>> | null;
  contrastiveRatio?: number;
  synthesisMode?: "output_first" | "instruction_backtranslation" | "easy_dataset_ollama";
}): OutputFirstSynthesisPlan {
  const uniq = [...new Set(options.labels.map((s) => s.trim()).filter(Boolean))];
  if (uniq.length === 0) {
    throw new RangeError("labels must be non-empty.");
  }
  const existing = options.existingCounts ?? {};
  const perLabelGoal = Math.max(
    1,
    Math.ceil(Math.max(uniq.length, Math.trunc(options.totalTargetSamples)) / uniq.length),
  );
  const quotas: Record<string, number> = {};
  let total = 0;
  for (const lbl of uniq) {
    const have = Math.max(0, Math.trunc(existing[lbl] ?? 0));
    const q = Math.max(0, perLabelGoal - have);
    quotas[lbl] = q;
    total += q;
  }
  return Object.freeze({
    labels: Object.freeze(uniq),
    total_target_samples: total,
    quotas_per_label: Object.freeze(quotas),
    contrastive_ratio: Number(
      Math.max(0.0, Math.min(0.5, options.contrastiveRatio ?? 0.25)).toFixed(4),
    ),
    synthesis_mode: options.synthesisMode ?? "output_first",
  });
}

function isPrivateOrLoopbackIp(host: string): boolean {
  const cleaned = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const ver = net.isIP(cleaned);
  if (ver === 4) {
    const parts = cleaned.split(".").map((p) => Number.parseInt(p, 10));
    if (parts[0] === 127 || parts[0] === 10) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 172 && parts[1]! >= 16 && parts[1]! <= 31) return true;
    return false;
  }
  if (ver === 6) {
    const low = cleaned.toLowerCase();
    return low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:");
  }
  return false;
}

export function validateLocalZeroEgressEndpoint(endpointUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(endpointUrl.trim());
  } catch {
    throw new TerminalBusinessError(`Invalid local synthesis endpoint '${endpointUrl}'.`, {
      errorCode: "ZERO_EGRESS_VIOLATION",
    });
  }
  const host = parsed.hostname.toLowerCase();
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !host) {
    throw new TerminalBusinessError(`Invalid local synthesis endpoint '${endpointUrl}'.`, {
      errorCode: "ZERO_EGRESS_VIOLATION",
    });
  }
  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "[::1]" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    isPrivateOrLoopbackIp(host)
  ) {
    return endpointUrl.trim().replace(/\/+$/, "");
  }
  throw new TerminalBusinessError(
    `Confidential zero-egress synthesis forbids public endpoint '${endpointUrl}'; use local Ollama/intranet host.`,
    { errorCode: "ZERO_EGRESS_VIOLATION" },
  );
}

export interface DistillationServingSpec {
  readonly target_architecture: "encoder_110m" | "llm_lora";
  readonly base_model_id: string;
  readonly base_variant?: "encoder" | "chat" | "base";
  readonly train_sample_count?: number;
  readonly eval_signature_overlap?: number;
  readonly merge_lora?: boolean;
  readonly merge_on_quantized_base?: boolean;
  readonly merge_base_dtype?: string;
  readonly pre_quantized_base?: boolean;
  readonly ptq_format?: "none" | "awq" | "fp8" | "gptq";
  readonly serving_engine?: "onnx_tensorrt" | "vllm" | "sglang";
}

export interface DistillationPolicyVerdict {
  readonly passed: boolean;
  readonly violations: readonly string[];
  readonly warnings: readonly string[];
  readonly recommended_runtime: string;
  readonly estimated_throughput_note: string;
}

export function validateDistillationServingSpec(
  spec: DistillationServingSpec,
  options: { strictSmallDataChatBase?: boolean } = {},
): DistillationPolicyVerdict {
  const strictChat = options.strictSmallDataChatBase ?? true;
  const baseVariant = spec.base_variant ?? "chat";
  const sampleCount = spec.train_sample_count ?? 5000;
  const evalOverlap = spec.eval_signature_overlap ?? 0;
  const mergeLora = spec.merge_lora ?? true;
  const mergeQuant = spec.merge_on_quantized_base ?? false;
  const mergeDtype = (spec.merge_base_dtype ?? "bf16").trim().toLowerCase();
  const preQuant = spec.pre_quantized_base ?? false;
  const ptq = spec.ptq_format ?? "awq";
  const engine = spec.serving_engine ?? "vllm";

  const violations: string[] = [];
  const warnings: string[] = [];

  if (evalOverlap > 0) {
    violations.push(`EVAL_LEAKAGE_DETECTED:eval_signature_overlap=${evalOverlap}>0`);
  }

  if (spec.target_architecture === "llm_lora" && mergeLora) {
    if (mergeQuant || QUANTIZED_MERGE_DTYPES.has(mergeDtype)) {
      violations.push(
        `LORA_MERGE_ON_4BIT_FORBIDDEN:cannot merge LoRA on quantized/4-bit base (dtype='${spec.merge_base_dtype ?? mergeDtype}'); ` +
          "must merge into fp16/bf16 original base first, then run single-pass PTQ (AWQ/FP8).",
      );
    } else if (!SAFE_MERGE_DTYPES.has(mergeDtype)) {
      violations.push(`INVALID_MERGE_DTYPE:${mergeDtype} (expected fp16/bf16)`);
    }
  }

  if (preQuant && ptq !== "none") {
    violations.push(
      `DOUBLE_QUANTIZATION_FORBIDDEN:base is already quantized and ptq_format='${ptq}' requested.`,
    );
  }

  if (spec.target_architecture === "llm_lora" && sampleCount < 10_000 && baseVariant === "base") {
    const msg =
      `SMALL_DATA_LORA_REQUIRES_CHAT_BASE:train_sample_count=${sampleCount}<10000 ` +
      "should fine-tune a Chat/Instruct base rather than a raw pretrained base.";
    if (strictChat) violations.push(msg);
    else warnings.push(msg);
  }

  let recRuntime: string;
  let tputNote: string;
  if (spec.target_architecture === "encoder_110m") {
    recRuntime = "onnx_tensorrt";
    tputNote =
      "110M BERT/DeBERTa on ONNX/TensorRT: ~60ms p95, >2,000 QPS on single T4 (~1% of LLM cost).";
    if (engine !== "onnx_tensorrt") {
      warnings.push(
        `Encoder-only 110M model performs best on onnx_tensorrt (configured '${engine}').`,
      );
    }
  } else {
    recRuntime = engine === "sglang" ? "sglang" : "vllm";
    tputNote = `7B-32B LoRA merged in ${mergeDtype.toUpperCase()} + single-pass ${ptq.toUpperCase()} PTQ on ${recRuntime}.`;
  }

  return Object.freeze({
    passed: violations.length === 0,
    violations: Object.freeze(violations),
    warnings: Object.freeze(warnings),
    recommended_runtime: recRuntime,
    estimated_throughput_note: tputNote,
  });
}

export interface SpotCapacityPlan {
  readonly on_demand_hourly_usd: Rational;
  readonly spot_hourly_usd: Rational;
  readonly savings_pct: number;
  readonly checkpoint_safe: boolean;
  readonly recommended_checkpoint_interval_seconds: number;
  readonly online_peak_gpu_share: number;
  readonly offline_offpeak_gpu_share: number;
  readonly notes: string;
}

export class SpotCapacityAdvisor {
  public static plan(options: {
    onDemandHourlyUsd: Rational;
    spotDiscountFactor?: Rational;
    preemptionNoticeSeconds?: number;
    perItemCheckpointSeconds?: number;
    onlinePeakUtilization?: number;
  }): SpotCapacityPlan {
    if (options.onDemandHourlyUsd.lt(Rational.ZERO)) {
      throw new RangeError("onDemandHourlyUsd must be non-negative.");
    }
    let disc = options.spotDiscountFactor ?? Rational.of(7, 10);
    if (disc.lt(Rational.of(1, 10))) disc = Rational.of(1, 10);
    if (disc.gt(Rational.of(1, 1))) disc = Rational.of(1, 1);

    const spotHourly = options.onDemandHourlyUsd.mul(disc);
    const savingsPct = Number(
      Rational.of(1, 1).sub(disc).mul(Rational.of(100, 1)).toNumber().toFixed(2),
    );
    const notice = Math.max(1, Math.trunc(options.preemptionNoticeSeconds ?? 120));
    const ckpt = Math.max(1, Math.trunc(options.perItemCheckpointSeconds ?? 5));
    const maxSafeCkpt = Math.max(1, Math.floor(notice / 4));
    const onlineShare = Number(
      Math.max(0.1, Math.min(0.95, options.onlinePeakUtilization ?? 0.7)).toFixed(2),
    );
    const offlineShare = Number((1.0 - onlineShare).toFixed(2));

    return Object.freeze({
      on_demand_hourly_usd: options.onDemandHourlyUsd,
      spot_hourly_usd: spotHourly,
      savings_pct: savingsPct,
      checkpoint_safe: ckpt <= maxSafeCkpt,
      recommended_checkpoint_interval_seconds: Math.min(ckpt, maxSafeCkpt),
      online_peak_gpu_share: onlineShare,
      offline_offpeak_gpu_share: offlineShare,
      notes: `Spot saves ~${savingsPct.toFixed(1)}% vs on-demand; journal checkpoint every <=${maxSafeCkpt}s survives ${notice}s preemption with 0 duplicate billing.`,
    });
  }
}
