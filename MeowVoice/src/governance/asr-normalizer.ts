/**
 * ASR Homophone Error Normalization & Business Alias Dictionary Mapping (Stage 5 Ch13).
 *
 * Runs ahead of intent routing, RAG, Wiki, and Dual-Brain delegation so spoken homophone
 * misrecognitions are cleanly mapped to canonical terms while preserving the raw transcript for audit.
 */

export interface AsrNormalizationResult {
  readonly raw_text: string;
  readonly normalized_text: string;
  readonly replacements: ReadonlyArray<readonly [string, string]>;
  readonly modified: boolean;
}

export class AsrHomophoneNormalizer {
  private orderedPairs: Array<readonly [string, string]>;

  public constructor(aliasMap: Readonly<Record<string, string>> = {}) {
    this.orderedPairs = Object.entries(aliasMap)
      .map(([k, v]) => [k.trim(), v.trim()] as const)
      .filter(([k, v]) => k.length > 0 && v.length > 0)
      .sort((a, b) => b[0].length - a[0].length);
  }

  public registerAlias(misheard: string, canonical: string): void {
    const m = misheard.trim();
    const c = canonical.trim();
    if (!m || !c) return;
    this.orderedPairs = this.orderedPairs.filter(([k]) => k !== m);
    this.orderedPairs.push([m, c] as const);
    this.orderedPairs.sort((a, b) => b[0].length - a[0].length);
  }

  public normalize(rawText: string): AsrNormalizationResult {
    let normalized = rawText.normalize("NFKC");
    const applied: Array<readonly [string, string]> = [];
    for (const [misheard, canonical] of this.orderedPairs) {
      if (normalized.includes(misheard)) {
        normalized = normalized.split(misheard).join(canonical);
        applied.push([misheard, canonical] as const);
      }
    }
    return Object.freeze({
      raw_text: rawText,
      normalized_text: normalized,
      replacements: Object.freeze(applied),
      modified: applied.length > 0,
    });
  }
}
