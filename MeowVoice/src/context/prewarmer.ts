/**
 * Speculative Mid-Utterance Async RAG/Wiki Pre-warmer (Stage 3 Ch17 §17.2).
 *
 * Strictly distinguished from Stage 0 forbidden first-turn heavy prompt prefetch:
 * - NEVER injects bulky prefetched text into the first-turn LLM prompt and NEVER blocks TTFT.
 * - Watches streaming interim transcripts (`client.interim_transcript`) for clear entity/code cues
 *   and warms a short-TTL read-only retrieval cache keyed by `(session_id, revision, entity_key)`.
 */

export type PrewarmFetcherFn = (entityKey: string) => Promise<Record<string, unknown>>;

export interface PrewarmCacheEntry {
  readonly entity_key: string;
  readonly revision: number;
  readonly data: Record<string, unknown>;
  readonly cached_at_ms: number;
}

const ENTITY_PATTERNS: readonly RegExp[] = [
  /\b(?:ERR|SKU|ITEM|WO|ORD)-[A-Z0-9-]{2,20}\b/gi,
  /(?:订单|工单|保单)\s*#?\s*([A-Za-z0-9_-]{3,20})/g,
];

export class SpeculativeIntentPrewarmer {
  public readonly ttl_ms: number;
  public readonly max_entries: number;
  private readonly _cache = new Map<string, PrewarmCacheEntry>();
  private _hits = 0;
  private _prewarms = 0;

  public constructor(options: { ttl_seconds?: number; max_entries?: number } = {}) {
    this.ttl_ms = Math.max(1000, (options.ttl_seconds ?? 15.0) * 1000);
    this.max_entries = Math.max(8, options.max_entries ?? 128);
  }

  public static extractEntityKeys(interimTranscript: string): string[] {
    const keys: string[] = [];
    for (const pattern of ENTITY_PATTERNS) {
      pattern.lastIndex = 0;
      let match = pattern.exec(interimTranscript);
      while (match !== null) {
        const raw = match[0].trim().toUpperCase();
        if (raw && !keys.includes(raw)) {
          keys.push(raw);
        }
        match = pattern.exec(interimTranscript);
      }
    }
    return keys;
  }

  public async prewarmFromInterim(input: {
    session_id: string;
    revision: number;
    interim_transcript: string;
    fetcher: PrewarmFetcherFn;
  }): Promise<string[]> {
    const keys = SpeculativeIntentPrewarmer.extractEntityKeys(input.interim_transcript);
    const warmed: string[] = [];
    const nowMs = performance.now();
    for (const key of keys) {
      const compositeKey = `${input.session_id}::${key}`;
      const existing = this._cache.get(compositeKey);
      if (
        existing &&
        nowMs - existing.cached_at_ms < this.ttl_ms &&
        existing.revision >= input.revision
      ) {
        continue;
      }
      const data = await input.fetcher(key);
      if (this._cache.size >= this.max_entries) {
        const oldest = this._cache.keys().next().value;
        if (oldest !== undefined) this._cache.delete(oldest);
      }
      this._cache.set(
        compositeKey,
        Object.freeze({
          entity_key: key,
          revision: input.revision,
          data: { ...data },
          cached_at_ms: performance.now(),
        }),
      );
      this._prewarms += 1;
      warmed.push(key);
    }
    return warmed;
  }

  public lookup(input: {
    session_id: string;
    utterance: string;
    min_revision?: number;
  }): Record<string, unknown> | null {
    const nowMs = performance.now();
    const minRev = input.min_revision ?? 0;
    for (const key of SpeculativeIntentPrewarmer.extractEntityKeys(input.utterance)) {
      const compositeKey = `${input.session_id}::${key}`;
      const entry = this._cache.get(compositeKey);
      if (!entry) continue;
      if (nowMs - entry.cached_at_ms > this.ttl_ms) {
        this._cache.delete(compositeKey);
        continue;
      }
      if (entry.revision < minRev) continue;
      this._hits += 1;
      return { ...entry.data };
    }
    return null;
  }

  public clearSession(sessionId: string): void {
    const prefix = `${sessionId}::`;
    for (const k of Array.from(this._cache.keys())) {
      if (k.startsWith(prefix)) {
        this._cache.delete(k);
      }
    }
  }

  public get stats(): Record<string, number> {
    return {
      cached_entries: this._cache.size,
      prewarms: this._prewarms,
      hits: this._hits,
    };
  }
}
