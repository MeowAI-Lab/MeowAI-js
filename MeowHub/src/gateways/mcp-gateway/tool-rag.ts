/**
 * Stage 4 Semantic Tool RAG & Capability-Aware Conditional Tool Registration.
 */

const WORD_RE = /[a-z0-9_]+|[\u4e00-\u9fff]/g;

function tokenize(text: string): Map<string, number> {
  const counts = new Map<string, number>();
  for (const tok of text.toLowerCase().match(WORD_RE) ?? []) {
    counts.set(tok, (counts.get(tok) ?? 0) + 1);
  }
  return counts;
}

export interface ToolCatalogEntry {
  readonly namespaced_name: string;
  readonly server_id: string;
  readonly description: string;
  readonly tags?: readonly string[];
  readonly required_capabilities?: readonly string[];
  readonly defer_loading?: boolean;
}

export interface ToolRagResult {
  readonly selected_tools: readonly string[];
  readonly deferred_tool_references: ReadonlyArray<{ type: "tool_reference"; tool_name: string }>;
  readonly total_catalog_size: number;
  readonly rag_pruning_applied: boolean;
  readonly scores: Record<string, number>;
}

export class CapabilityAwareToolRegistrar {
  public readonly available_capabilities: ReadonlySet<string>;
  private readonly _registered = new Map<string, ToolCatalogEntry>();
  private readonly _skipped = new Map<string, readonly string[]>();

  public constructor(availableCapabilities: readonly string[]) {
    this.available_capabilities = new Set(
      availableCapabilities.map((c) => c.trim().toLowerCase()).filter(Boolean),
    );
  }

  public tryRegister(entry: ToolCatalogEntry): boolean {
    const missing = (entry.required_capabilities ?? [])
      .map((c) => c.trim().toLowerCase())
      .filter((c) => c && !this.available_capabilities.has(c))
      .sort();
    if (missing.length > 0) {
      this._skipped.set(entry.namespaced_name, missing);
      return false;
    }
    this._registered.set(entry.namespaced_name, entry);
    return true;
  }

  public listRegistered(): ToolCatalogEntry[] {
    return Array.from(this._registered.keys())
      .sort()
      .map((k) => this._registered.get(k)!);
  }

  public get skipped_tools(): Record<string, readonly string[]> {
    return Object.fromEntries(this._skipped.entries());
  }
}

export class SemanticToolRagRetriever {
  public readonly rag_threshold: number;
  private readonly _entries = new Map<string, ToolCatalogEntry>();
  private readonly _docVecs = new Map<string, Map<string, number>>();
  private readonly _df = new Map<string, number>();

  public constructor(options: { rag_threshold?: number } = {}) {
    this.rag_threshold = Math.max(1, Math.floor(options.rag_threshold ?? 30));
  }

  public indexTools(entries: readonly ToolCatalogEntry[]): void {
    this._entries.clear();
    this._docVecs.clear();
    this._df.clear();
    for (const e of entries) {
      this._entries.set(e.namespaced_name, e);
      const text = `${e.namespaced_name.replaceAll("__", " ")} ${e.description} ${(e.tags ?? []).join(" ")}`;
      const vec = tokenize(text);
      this._docVecs.set(e.namespaced_name, vec);
      for (const tok of vec.keys()) {
        this._df.set(tok, (this._df.get(tok) ?? 0) + 1);
      }
    }
  }

  public retrieve(input: { user_intent: string; top_k?: number | null }): ToolRagResult {
    const total = this._entries.size;
    const allNames = Array.from(this._entries.keys()).sort();
    if (total === 0) {
      return Object.freeze({
        selected_tools: [],
        deferred_tool_references: [],
        total_catalog_size: 0,
        rag_pruning_applied: false,
        scores: {},
      });
    }
    if ((input.top_k === undefined || input.top_k === null) && total <= this.rag_threshold) {
      const scores: Record<string, number> = {};
      for (const n of allNames) scores[n] = 1.0;
      return Object.freeze({
        selected_tools: allNames,
        deferred_tool_references: allNames.map((n) => ({
          type: "tool_reference" as const,
          tool_name: n,
        })),
        total_catalog_size: total,
        rag_pruning_applied: false,
        scores,
      });
    }

    const k = Math.max(1, Math.min(total, Math.floor(input.top_k ?? 12)));
    const qVec = tokenize(input.user_intent);
    const scored: Array<[number, string]> = [];
    for (const name of allNames) {
      const dVec = this._docVecs.get(name)!;
      let dot = 0;
      let qNorm = 0;
      let dNorm = 0;
      for (const [tok, qf] of qVec.entries()) {
        const idf = Math.log(1 + (total + 1) / ((this._df.get(tok) ?? 0) + 1));
        const wq = qf * idf;
        qNorm += wq * wq;
        const dfVal = dVec.get(tok);
        if (dfVal !== undefined) dot += wq * (dfVal * idf);
      }
      for (const [tok, dfVal] of dVec.entries()) {
        const idf = Math.log(1 + (total + 1) / ((this._df.get(tok) ?? 0) + 1));
        const wd = dfVal * idf;
        dNorm += wd * wd;
      }
      const sim = qNorm > 0 && dNorm > 0 ? dot / (Math.sqrt(qNorm) * Math.sqrt(dNorm)) : 0;
      scored.push([Number(sim.toFixed(6)), name]);
    }

    scored.sort((a, b) => (b[0] !== a[0] ? b[0] - a[0] : a[1].localeCompare(b[1])));
    const topItems = scored.slice(0, k);
    const selected = topItems.map((x) => x[1]);
    const scores: Record<string, number> = {};
    for (const [s, n] of topItems) scores[n] = s;
    return Object.freeze({
      selected_tools: selected,
      deferred_tool_references: selected.map((n) => ({
        type: "tool_reference" as const,
        tool_name: n,
      })),
      total_catalog_size: total,
      rag_pruning_applied: true,
      scores,
    });
  }
}
