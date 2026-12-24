/**
 * Embedding safety guards: startup ping probe & LightRAG 8-probe Vector-Space Provenance Gate.
 */

import {
  EmbeddingDimensionMismatchError,
  VectorSpaceProvenanceError,
} from "../domain/errors.js";
import type { EmbeddingProvider } from "../domain/protocols.js";
import { cosineSimilarity } from "../storage/memory-store.js";

const GENERATIVE_MODEL_RE =
  /(?:^|\/)(?:deepseek-r1|deepseek-chat|deepseek-reasoner|gpt-4|gpt-3\.5|claude-|o1(?:-|$)|o3(?:-|$)|o4(?:-|$)|gemini-[0-9.]+-(?:pro|flash)|qwen[0-9.]*-(?:max|.*instruct)|llama-[0-9.]+-.*instruct)/i;

export function assertNotGenerativeEmbeddingModel(modelId: string): void {
  const cleaned = modelId.trim();
  if (!cleaned) {
    throw new VectorSpaceProvenanceError("Embedding model_id must not be empty.");
  }
  const lowered = cleaned.toLowerCase();
  if (
    lowered.includes("embed") ||
    lowered.includes("bge") ||
    lowered.includes("e5-") ||
    lowered.includes("gte-")
  ) {
    return;
  }
  if (GENERATIVE_MODEL_RE.test(cleaned)) {
    throw new VectorSpaceProvenanceError(
      `Refusing to use generative/reasoning model '${modelId}' as an EmbeddingProvider. ` +
        "Configure a dedicated embedding model (e.g. text-embedding-3-small, bge-m3, gemini-embedding-001).",
    );
  }
}

export async function validateEmbeddingProvider(
  provider: EmbeddingProvider,
  options: { checkModelName?: boolean } = {},
): Promise<void> {
  if (options.checkModelName ?? true) {
    assertNotGenerativeEmbeddingModel(provider.model_id);
  }
  const vecs = await provider.embed(["ping"], { role: "query" });
  if (vecs.length !== 1 || !vecs[0] || vecs[0].length !== provider.dimension) {
    const actual = vecs[0]?.length ?? 0;
    throw new EmbeddingDimensionMismatchError(
      `Embedding provider '${provider.model_id}' returned dimension ${actual}, expected ${provider.dimension}.`,
    );
  }
  if (!vecs[0].every((v) => Number.isFinite(v))) {
    throw new EmbeddingDimensionMismatchError(
      `Embedding provider '${provider.model_id}' produced non-finite values on ping.`,
    );
  }
}

export const DEFAULT_PROVENANCE_PROBES: readonly string[] = [
  "enterprise policy compliance governance checklist",
  "system architecture availability reliability threshold",
  "service level agreement incident response window",
  "role based access control tenant isolation verification",
  "企业知识库多租户权限隔离与合规审计规范",
  "故障码 ERR-SYS-402 总线电压异常与标准排查步骤",
  "产品质保条款、售后退换货政策与服务响应时效",
  "export function calculateBudgetLimit(maxUsd: number): boolean { return maxUsd > 0; }",
];

export interface VectorSpaceFingerprint {
  readonly model_id: string;
  readonly dimension: number;
  readonly probe_vectors: ReadonlyArray<readonly number[]>;
  readonly query_probe_vectors?: ReadonlyArray<readonly number[]>;
}

export function serializeVectorSpaceFingerprint(fp: VectorSpaceFingerprint): string {
  const payload: Record<string, unknown> = {
    model_id: fp.model_id,
    dimension: fp.dimension,
    probe_vectors: fp.probe_vectors.map((v) => [...v]),
  };
  if (fp.query_probe_vectors && fp.query_probe_vectors.length > 0) {
    payload["query_probe_vectors"] = fp.query_probe_vectors.map((v) => [...v]);
  }
  return JSON.stringify(payload);
}

export function deserializeVectorSpaceFingerprint(raw: string): VectorSpaceFingerprint {
  const data = JSON.parse(raw) as {
    model_id: string;
    dimension: number;
    probe_vectors: number[][];
    query_probe_vectors?: number[][];
  };
  const qVecs = (data.query_probe_vectors ?? []).map((vec) => vec.map((x) => Number(x)));
  return {
    model_id: String(data.model_id),
    dimension: Number(data.dimension),
    probe_vectors: (data.probe_vectors ?? []).map((vec) => vec.map((x) => Number(x))),
    ...(qVecs.length > 0 ? { query_probe_vectors: qVecs } : {}),
  };
}

export async function validateFiniteVectors(
  vectors: ReadonlyArray<readonly number[]>,
  options: { expectedDim: number },
): Promise<void> {
  for (let idx = 0; idx < vectors.length; idx += 1) {
    const vec = vectors[idx]!;
    if (vec.length !== options.expectedDim) {
      throw new EmbeddingDimensionMismatchError(
        `Vector at index ${idx} has dimension ${vec.length}, expected ${options.expectedDim}.`,
      );
    }
    if (!vec.every((v) => Number.isFinite(v))) {
      throw new EmbeddingDimensionMismatchError(
        `Non-finite (NaN/Inf) value in embedding vector ${idx}.`,
      );
    }
  }
}

export class VectorSpaceProvenanceGate {
  private readonly probes: readonly string[];
  private readonly minSim: number;
  private readonly checkAnisotropy: boolean;
  private readonly maxOffdiagMeanCosine: number;

  public constructor(options: {
    probes?: readonly string[];
    minAvgCosine?: number;
    checkAnisotropy?: boolean;
    maxOffdiagMeanCosine?: number;
  } = {}) {
    const probes = options.probes ?? DEFAULT_PROVENANCE_PROBES;
    if (probes.length === 0) {
      throw new VectorSpaceProvenanceError(
        "VectorSpaceProvenanceGate requires at least one non-empty probe.",
      );
    }
    this.probes = probes;
    this.minSim = options.minAvgCosine ?? 0.985;
    this.checkAnisotropy = options.checkAnisotropy ?? true;
    this.maxOffdiagMeanCosine = options.maxOffdiagMeanCosine ?? 0.88;
  }

  public static computeOffdiagMeanCosine(vectors: ReadonlyArray<readonly number[]>): number {
    const n = vectors.length;
    if (n < 2) return 0.0;
    let total = 0.0;
    let pairs = 0;
    for (let i = 0; i < n; i += 1) {
      for (let j = i + 1; j < n; j += 1) {
        total += cosineSimilarity(vectors[i]!, vectors[j]!);
        pairs += 1;
      }
    }
    return total / Math.max(1, pairs);
  }

  public async captureFingerprint(
    provider: EmbeddingProvider,
    options: { includeQueryRole?: boolean } = {},
  ): Promise<VectorSpaceFingerprint> {
    if (this.probes.length === 0) {
      throw new VectorSpaceProvenanceError(
        "VectorSpaceProvenanceGate requires at least one non-empty probe.",
      );
    }
    assertNotGenerativeEmbeddingModel(provider.model_id);
    const vecs = await provider.embed([...this.probes], { role: "document" });
    if (vecs.length !== this.probes.length) {
      throw new EmbeddingDimensionMismatchError(
        `Embedding provider '${provider.model_id}' returned ${vecs.length} vectors for ${this.probes.length} probes.`,
      );
    }
    await validateFiniteVectors(vecs, { expectedDim: provider.dimension });
    if (this.checkAnisotropy && vecs.length >= 3) {
      const offdiagMean = VectorSpaceProvenanceGate.computeOffdiagMeanCosine(vecs);
      if (offdiagMean >= this.maxOffdiagMeanCosine) {
        throw new VectorSpaceProvenanceError(
          `Anisotropic embedding collapse detected for model '${provider.model_id}' ` +
            `(off-diagonal mean cosine=${offdiagMean.toFixed(4)} >= ${this.maxOffdiagMeanCosine.toFixed(4)}). ` +
            "Do not use raw BERT pooler_output or collapsed representations.",
        );
      }
    }
    const includeQuery = options.includeQueryRole ?? true;
    let qVecs: number[][] | undefined;
    if (includeQuery) {
      const rawQ = await provider.embed([...this.probes], { role: "query" });
      if (rawQ.length !== this.probes.length) {
        throw new EmbeddingDimensionMismatchError(
          `Embedding provider '${provider.model_id}' returned ${rawQ.length} query vectors for ${this.probes.length} probes.`,
        );
      }
      await validateFiniteVectors(rawQ, { expectedDim: provider.dimension });
      qVecs = rawQ.map((v) => [...v]);
    }
    return {
      model_id: provider.model_id,
      dimension: provider.dimension,
      probe_vectors: vecs.map((v) => [...v]),
      ...(qVecs ? { query_probe_vectors: qVecs } : {}),
    };
  }

  public async verifyCompatible(
    provider: EmbeddingProvider,
    baseline: VectorSpaceFingerprint,
  ): Promise<number> {
    if (baseline.probe_vectors.length === 0) {
      throw new VectorSpaceProvenanceError(
        "Baseline vector-space fingerprint must contain at least one probe vector.",
      );
    }
    if (provider.dimension !== baseline.dimension) {
      throw new EmbeddingDimensionMismatchError(
        `Embedding dimension drift: active=${provider.dimension}, baseline=${baseline.dimension}`,
      );
    }
    const checkQuery = Boolean(baseline.query_probe_vectors && baseline.query_probe_vectors.length > 0);
    const current = await this.captureFingerprint(provider, { includeQueryRole: checkQuery });
    if (current.probe_vectors.length !== baseline.probe_vectors.length) {
      throw new EmbeddingDimensionMismatchError(
        `Probe vector count drift: active=${current.probe_vectors.length}, baseline=${baseline.probe_vectors.length}`,
      );
    }
    const sims = current.probe_vectors.map((a, idx) =>
      cosineSimilarity(a, baseline.probe_vectors[idx]!),
    );
    if (checkQuery && current.query_probe_vectors && baseline.query_probe_vectors) {
      for (let i = 0; i < current.query_probe_vectors.length; i += 1) {
        sims.push(cosineSimilarity(current.query_probe_vectors[i]!, baseline.query_probe_vectors[i]!));
      }
    }
    const minSim = Math.min(...sims);
    if (minSim < this.minSim) {
      throw new VectorSpaceProvenanceError(
        `Vector-Space Provenance Drift detected (min_cosine=${minSim.toFixed(4)} < ${this.minSim.toFixed(4)}) ` +
          `between active='${provider.model_id}' and baseline='${baseline.model_id}'.`,
      );
    }
    return minSim;
  }
}
