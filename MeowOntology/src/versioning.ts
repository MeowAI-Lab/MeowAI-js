/**
 * Ontology Version Manager (`OntologyVersionManager`):
 * Immutable snapshots, semantic Diff, Canary comparison, and one-click Rollback.
 */

import { sha256JcsHex } from "@meowai/core/crypto";

import type { OntologyPack } from "./domain/specs.js";

export interface OntologySnapshot {
  readonly version: string;
  readonly sha256: string;
  readonly created_at: string;
  readonly note: string;
  readonly pack: OntologyPack;
}

export interface NamedDiff {
  added: string[];
  removed: string[];
  modified: string[];
}

export interface OntologyDiff {
  from_version: string;
  to_version: string;
  object_types: NamedDiff;
  link_types: NamedDiff;
  rules: NamedDiff;
  actions: NamedDiff;
  glossary_terms: NamedDiff;
  taxonomy_nodes: NamedDiff;
  has_breaking_changes: boolean;
}

export interface CanaryComparisonResult {
  baseline_version: string;
  canary_version: string;
  total_cases: number;
  matched_cases: number;
  drift_cases: Array<{
    case_id: string;
    baseline_output: unknown;
    canary_output: unknown;
  }>;
  agreement_rate: number;
  safe_to_promote: boolean;
}

export interface RollbackRecord {
  from_version: string | null;
  to_version: string;
  rolled_back_at: string;
  reason: string;
}

function diffByKey<T>(
  before: readonly T[],
  after: readonly T[],
  keyFn: (item: T) => string,
): NamedDiff {
  const beforeMap = new Map(before.map((item) => [keyFn(item), sha256JcsHex(item)]));
  const afterMap = new Map(after.map((item) => [keyFn(item), sha256JcsHex(item)]));

  const added: string[] = [];
  const removed: string[] = [];
  const modified: string[] = [];

  for (const [k, afterHash] of afterMap.entries()) {
    const prevHash = beforeMap.get(k);
    if (prevHash === undefined) added.push(k);
    else if (prevHash !== afterHash) modified.push(k);
  }
  for (const k of beforeMap.keys()) {
    if (!afterMap.has(k)) removed.push(k);
  }

  added.sort();
  removed.sort();
  modified.sort();
  return { added, removed, modified };
}

function deepCloneFrozen<T>(value: T): T {
  const cloned = structuredClone(value);
  return Object.freeze(cloned);
}

export class OntologyVersionManager {
  private readonly snapshots = new Map<string, OntologySnapshot>();
  private readonly order: string[] = [];
  private activeVersion: string | null = null;
  private readonly rollbackHistory: RollbackRecord[] = [];

  public commitSnapshot(
    pack: OntologyPack,
    opts?: { version?: string; note?: string; activate?: boolean },
  ): OntologySnapshot {
    const version = (opts?.version ?? pack.manifest.ontology_version).trim();
    if (!version) {
      throw new Error("Snapshot version must be non-empty.");
    }
    if (this.snapshots.has(version)) {
      throw new Error(`Immutable snapshot version ${JSON.stringify(version)} already exists.`);
    }
    const computedSha = sha256JcsHex(pack);
    const frozenPack = deepCloneFrozen({
      ...pack,
      manifest: {
        ...pack.manifest,
        ontology_version: version,
        ontology_sha256: computedSha,
      },
    });
    const snapshot: OntologySnapshot = Object.freeze({
      version,
      sha256: computedSha,
      created_at: new Date().toISOString(),
      note: opts?.note ?? "",
      pack: frozenPack,
    });
    this.snapshots.set(version, snapshot);
    this.order.push(version);
    if (opts?.activate !== false) {
      this.activeVersion = version;
    }
    return snapshot;
  }

  public getSnapshot(version: string): OntologySnapshot | null {
    return this.snapshots.get(version) ?? null;
  }

  public getActiveSnapshot(): OntologySnapshot | null {
    return this.activeVersion ? (this.snapshots.get(this.activeVersion) ?? null) : null;
  }

  public listSnapshots(): OntologySnapshot[] {
    return this.order.map((v) => this.snapshots.get(v)!).filter(Boolean);
  }

  public getRollbackHistory(): RollbackRecord[] {
    return [...this.rollbackHistory];
  }

  public diffSnapshots(fromVersion: string, toVersion: string): OntologyDiff {
    const fromSnap = this.snapshots.get(fromVersion);
    const toSnap = this.snapshots.get(toVersion);
    if (!fromSnap || !toSnap) {
      throw new Error(`Cannot diff missing snapshot(s): ${fromVersion} -> ${toVersion}.`);
    }
    const object_types = diffByKey(
      fromSnap.pack.object_types,
      toSnap.pack.object_types,
      (x) => x.type_name,
    );
    const link_types = diffByKey(
      fromSnap.pack.link_types,
      toSnap.pack.link_types,
      (x) => x.link_name,
    );
    const rules = diffByKey(fromSnap.pack.rules, toSnap.pack.rules, (x) => x.rule_id);
    const actions = diffByKey(fromSnap.pack.actions, toSnap.pack.actions, (x) => x.action_name);
    const glossary_terms = diffByKey(
      fromSnap.pack.glossary.terms,
      toSnap.pack.glossary.terms,
      (x) => x.term_id,
    );
    const taxonomy_nodes = diffByKey(
      fromSnap.pack.taxonomy.nodes,
      toSnap.pack.taxonomy.nodes,
      (x) => x.node_id,
    );

    const has_breaking_changes =
      object_types.removed.length > 0 ||
      link_types.removed.length > 0 ||
      actions.removed.length > 0;

    return {
      from_version: fromVersion,
      to_version: toVersion,
      object_types,
      link_types,
      rules,
      actions,
      glossary_terms,
      taxonomy_nodes,
      has_breaking_changes,
    };
  }

  public compareCanary<TCase>(
    baselineVersion: string,
    canaryVersion: string,
    cases: ReadonlyArray<{ id: string; input: TCase }>,
    evaluator: (pack: OntologyPack, input: TCase) => unknown,
    opts?: { minAgreementRate?: number },
  ): CanaryComparisonResult {
    const baseline = this.snapshots.get(baselineVersion);
    const canary = this.snapshots.get(canaryVersion);
    if (!baseline || !canary) {
      throw new Error(`Cannot compare canary: missing snapshot ${baselineVersion} or ${canaryVersion}.`);
    }
    const driftCases: CanaryComparisonResult["drift_cases"] = [];
    let matched = 0;

    for (const c of cases) {
      const bOut = evaluator(baseline.pack, c.input);
      const cOut = evaluator(canary.pack, c.input);
      if (sha256JcsHex(bOut) === sha256JcsHex(cOut)) {
        matched++;
      } else {
        driftCases.push({
          case_id: c.id,
          baseline_output: bOut,
          canary_output: cOut,
        });
      }
    }

    const total = cases.length;
    const agreementRate = total === 0 ? 1 : Number((matched / total).toFixed(6));
    const minRate = opts?.minAgreementRate ?? 0.95;
    return {
      baseline_version: baselineVersion,
      canary_version: canaryVersion,
      total_cases: total,
      matched_cases: matched,
      drift_cases: driftCases,
      agreement_rate: agreementRate,
      safe_to_promote: agreementRate >= minRate,
    };
  }

  public rollback(targetVersion: string, reason = "operator rollback"): OntologySnapshot {
    const target = this.snapshots.get(targetVersion);
    if (!target) {
      throw new Error(`Cannot rollback to unknown version ${JSON.stringify(targetVersion)}.`);
    }
    this.rollbackHistory.push({
      from_version: this.activeVersion,
      to_version: targetVersion,
      rolled_back_at: new Date().toISOString(),
      reason,
    });
    this.activeVersion = targetVersion;
    return target;
  }
}
