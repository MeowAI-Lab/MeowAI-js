/**
 * Cross-Source Entity Resolution (`EntityResolver`), Medoid Election (`mergeEntitiesMedoid`),
 * and Zero-Heavy-Dependency Hub-Damping Path Pruning (`DefaultOntologyPathPruner`).
 */

import type { ObjectInstance, ObjectLink } from "./domain/models.js";

function normalizeText(value: string): string {
  return value.normalize("NFKC").toLowerCase().trim().replace(/\s+/g, " ");
}

function tokenSet(text: string): Set<string> {
  const norm = normalizeText(text);
  const out = new Set<string>();
  for (const m of norm.matchAll(/[a-z0-9]+/g)) {
    out.add(m[0]);
  }
  for (const m of norm.matchAll(/[\u4e00-\u9fff]+/g)) {
    const run = m[0];
    if (run.length === 1) out.add(run);
    else {
      for (let i = 0; i < run.length - 1; i++) {
        out.add(run.slice(i, i + 2));
      }
    }
  }
  return out;
}

function jaccard(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 && b.size === 0) return 1;
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const item of a) {
    if (b.has(item)) inter++;
  }
  const union = a.size + b.size - inter;
  return union === 0 ? 0 : inter / union;
}

export function computeEntitySimilarity(
  a: ObjectInstance,
  b: ObjectInstance,
  matchKeys: readonly string[] = [],
): number {
  if (a.type_name !== b.type_name) return 0;

  // Exact match on any configured external/blocking key yields high confidence
  for (const key of matchKeys) {
    const va = a.properties[key];
    const vb = b.properties[key];
    if (va !== undefined && va !== null && vb !== undefined && vb !== null) {
      if (normalizeText(String(va)) === normalizeText(String(vb))) {
        return 0.98;
      }
    }
  }

  const nameSim = jaccard(tokenSet(a.display_name), tokenSet(b.display_name));

  const sharedKeys = Object.keys(a.properties).filter(
    (k) => Object.hasOwn(b.properties, k) && a.properties[k] !== null && b.properties[k] !== null,
  );
  let propScore = 0;
  if (sharedKeys.length > 0) {
    let matches = 0;
    for (const k of sharedKeys) {
      if (normalizeText(String(a.properties[k])) === normalizeText(String(b.properties[k]))) {
        matches++;
      }
    }
    propScore = matches / sharedKeys.length;
  }

  return Number((0.6 * nameSim + 0.4 * propScore).toFixed(6));
}

export interface ResolutionCluster {
  cluster_id: string;
  canonical_id: string;
  member_ids: string[];
  average_similarity: number;
  entities: ObjectInstance[];
}

export interface MedoidMergeResult {
  canonical_id: string;
  medoid: ObjectInstance;
  redirected_ids: string[];
  merged_properties: Record<string, unknown>;
  redirected_entities: ObjectInstance[];
}

/**
 * Elects the Medoid entity (highest average pairwise similarity to all cluster members,
 * tie-broken deterministically by `object_id`) and redirects all other members via `canonical_id`.
 */
export function mergeEntitiesMedoid(
  entities: readonly ObjectInstance[],
  opts?: { matchKeys?: readonly string[] },
): MedoidMergeResult {
  if (entities.length === 0) {
    throw new Error("mergeEntitiesMedoid requires at least one entity.");
  }
  const matchKeys = opts?.matchKeys ?? [];
  const sorted = [...entities].sort((a, b) => a.object_id.localeCompare(b.object_id));

  let bestIdx = 0;
  let bestAvgSim = -1;

  for (let i = 0; i < sorted.length; i++) {
    const candidate = sorted[i]!;
    let simSum = 0;
    for (let j = 0; j < sorted.length; j++) {
      if (i === j) continue;
      simSum += computeEntitySimilarity(candidate, sorted[j]!, matchKeys);
    }
    const avgSim = sorted.length > 1 ? simSum / (sorted.length - 1) : 1;
    if (avgSim > bestAvgSim) {
      bestAvgSim = avgSim;
      bestIdx = i;
    }
  }

  const medoidBase = sorted[bestIdx]!;
  const mergedProps: Record<string, unknown> = {};
  // Non-medoid properties first, then medoid properties take precedence
  for (let i = 0; i < sorted.length; i++) {
    if (i === bestIdx) continue;
    for (const [k, v] of Object.entries(sorted[i]!.properties)) {
      if (v !== undefined && v !== null && !Object.hasOwn(mergedProps, k)) {
        mergedProps[k] = v;
      }
    }
  }
  for (const [k, v] of Object.entries(medoidBase.properties)) {
    if (v !== undefined && v !== null) {
      mergedProps[k] = v;
    }
  }

  const canonicalId = medoidBase.object_id;
  const medoid: ObjectInstance = {
    ...medoidBase,
    canonical_id: canonicalId,
    properties: mergedProps,
  };

  const redirectedEntities: ObjectInstance[] = [];
  const redirectedIds: string[] = [];
  for (let i = 0; i < sorted.length; i++) {
    if (i === bestIdx) continue;
    const item = sorted[i]!;
    redirectedIds.push(item.object_id);
    redirectedEntities.push({
      ...item,
      canonical_id: canonicalId,
    });
  }

  return {
    canonical_id: canonicalId,
    medoid,
    redirected_ids: redirectedIds,
    merged_properties: mergedProps,
    redirected_entities: redirectedEntities,
  };
}

export interface EntityResolverOptions {
  threshold?: number;
  matchKeys?: readonly string[];
}

export class EntityResolver {
  private readonly threshold: number;
  private readonly matchKeys: readonly string[];

  public constructor(opts?: EntityResolverOptions) {
    this.threshold = opts?.threshold ?? 0.65;
    this.matchKeys = opts?.matchKeys ?? [];
  }

  public resolve(entities: readonly ObjectInstance[]): ResolutionCluster[] {
    const n = entities.length;
    if (n === 0) return [];

    // Union-Find clustering
    const parent = Array.from({ length: n }, (_, i) => i);
    const find = (x: number): number => {
      let cur = x;
      while (parent[cur] !== cur) {
        parent[cur] = parent[parent[cur]!]!;
        cur = parent[cur]!;
      }
      return cur;
    };
    const union = (a: number, b: number): void => {
      const ra = find(a);
      const rb = find(b);
      if (ra !== rb) parent[rb] = ra;
    };

    const pairSims = new Map<string, number>();
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const sim = computeEntitySimilarity(entities[i]!, entities[j]!, this.matchKeys);
        if (sim >= this.threshold) {
          union(i, j);
          pairSims.set(`${i}:${j}`, sim);
        }
      }
    }

    const groups = new Map<number, number[]>();
    for (let i = 0; i < n; i++) {
      const root = find(i);
      let list = groups.get(root);
      if (!list) {
        list = [];
        groups.set(root, list);
      }
      list.push(i);
    }

    const clusters: ResolutionCluster[] = [];
    let clusterIndex = 1;
    for (const memberIndices of groups.values()) {
      const groupEntities = memberIndices.map((idx) => entities[idx]!);
      const merged = mergeEntitiesMedoid(groupEntities, { matchKeys: this.matchKeys });
      let simSum = 0;
      let pairCount = 0;
      for (let i = 0; i < memberIndices.length; i++) {
        for (let j = i + 1; j < memberIndices.length; j++) {
          const a = Math.min(memberIndices[i]!, memberIndices[j]!);
          const b = Math.max(memberIndices[i]!, memberIndices[j]!);
          const s = pairSims.get(`${a}:${b}`) ?? computeEntitySimilarity(entities[a]!, entities[b]!, this.matchKeys);
          simSum += s;
          pairCount++;
        }
      }
      clusters.push({
        cluster_id: `cluster_${clusterIndex++}`,
        canonical_id: merged.canonical_id,
        member_ids: groupEntities.map((e) => e.object_id).sort(),
        average_similarity: pairCount > 0 ? Number((simSum / pairCount).toFixed(6)) : 1,
        entities: [merged.medoid, ...merged.redirected_entities],
      });
    }

    return clusters.sort((a, b) => a.canonical_id.localeCompare(b.canonical_id));
  }
}

export interface PruneCandidate {
  link: ObjectLink;
  targetId: string;
  targetDegree: number;
  depth: number;
}

export interface OntologyPathPruner {
  rankAndPrune(candidates: readonly PruneCandidate[]): PruneCandidate[];
}

export interface HubDampingPrunerOptions {
  maxFanoutPerNode?: number;
  minScore?: number;
  hopDecay?: number;
}

/**
 * Zero-heavy-dependency Hub-Damping Path Pruner.
 * Penalizes super-node hubs via `weight * (hopDecay ^ depth) / log2(2 + targetDegree)`.
 */
export class DefaultOntologyPathPruner implements OntologyPathPruner {
  private readonly maxFanoutPerNode: number;
  private readonly minScore: number;
  private readonly hopDecay: number;

  public constructor(opts?: HubDampingPrunerOptions) {
    this.maxFanoutPerNode = opts?.maxFanoutPerNode ?? 16;
    this.minScore = opts?.minScore ?? 0.05;
    this.hopDecay = opts?.hopDecay ?? 0.85;
  }

  public scoreCandidate(candidate: PruneCandidate): number {
    const degreePenalty = 1 / Math.log2(2 + Math.max(0, candidate.targetDegree));
    const decay = Math.pow(this.hopDecay, Math.max(0, candidate.depth));
    const weight = Number.isFinite(candidate.link.weight) && candidate.link.weight > 0 ? candidate.link.weight : 1;
    return weight * decay * degreePenalty;
  }

  public rankAndPrune(candidates: readonly PruneCandidate[]): PruneCandidate[] {
    return candidates
      .map((c) => ({ candidate: c, score: this.scoreCandidate(c) }))
      .filter((item) => item.score >= this.minScore)
      .sort((a, b) => b.score - a.score || a.candidate.targetId.localeCompare(b.candidate.targetId))
      .slice(0, this.maxFanoutPerNode)
      .map((item) => item.candidate);
  }
}
