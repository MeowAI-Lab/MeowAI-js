/**
 * Embedding safety guards: startup ping probe & LightRAG 8-probe Vector-Space Provenance Gate.
 */

import {
  EmbeddingDimensionMismatchError,
  VectorSpaceProvenanceError,
} from "../domain/errors.js";
import type { EmbeddingProvider } from "../domain/protocols.js";
import { cosineSimilarity } from "../storage/memory-store.js";

export const DEFAULT_PROVENANCE_PROBES: readonly string[] = [
  "enterprise policy compliance governance checklist",
  "system architecture availability reliability threshold",
  "service level agreement incident response window",
  "role based access control tenant isolation verification",
  "root cause diagnostic troubleshooting runbook steps",
  "data retention privacy redaction audit trail",
  "authentication token lifecycle expiration rotation",
  "usage metering quota budget ledger reconciliation",
];

export interface VectorSpaceFingerprint {
  readonly model_id: string;
  readonly dimension: number;
  readonly probe_vectors: ReadonlyArray<readonly number[]>;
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

  public constructor(options: {
    probes?: readonly string[];
    minAvgCosine?: number;
  } = {}) {
    const probes = options.probes ?? DEFAULT_PROVENANCE_PROBES;
    if (probes.length === 0) {
      throw new VectorSpaceProvenanceError(
        "VectorSpaceProvenanceGate requires at least one non-empty probe.",
      );
    }
    this.probes = probes;
    this.minSim = options.minAvgCosine ?? 0.985;
  }

  public async captureFingerprint(provider: EmbeddingProvider): Promise<VectorSpaceFingerprint> {
    if (this.probes.length === 0) {
      throw new VectorSpaceProvenanceError(
        "VectorSpaceProvenanceGate requires at least one non-empty probe.",
      );
    }
    const vecs = await provider.embed([...this.probes], { role: "document" });
    if (vecs.length !== this.probes.length) {
      throw new EmbeddingDimensionMismatchError(
        `Embedding provider '${provider.model_id}' returned ${vecs.length} vectors for ${this.probes.length} probes.`,
      );
    }
    await validateFiniteVectors(vecs, { expectedDim: provider.dimension });
    return {
      model_id: provider.model_id,
      dimension: provider.dimension,
      probe_vectors: vecs.map((v) => [...v]),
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
    const current = await this.captureFingerprint(provider);
    if (current.probe_vectors.length !== baseline.probe_vectors.length) {
      throw new EmbeddingDimensionMismatchError(
        `Probe vector count drift: active=${current.probe_vectors.length}, baseline=${baseline.probe_vectors.length}`,
      );
    }
    const sims = current.probe_vectors.map((a, idx) =>
      cosineSimilarity(a, baseline.probe_vectors[idx]!),
    );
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
