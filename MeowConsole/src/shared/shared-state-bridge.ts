/**
 * Bidirectional AG-UI Shared State & Default Tool Inline Card Bridge.
 *
 * Solves two production pitfalls:
 * 1. Python `Dict[str, T]` <-> TypeScript `Array<T>` impedance mismatch during state sync.
 * 2. Prototype-pollution-safe shared state patching + `useDefaultTool`-style fallback summary
 *    for arbitrary backend tools without requiring per-tool hardcoded UI components.
 */

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface NormalizedStateItem<T = Record<string, unknown>> {
  readonly _key: string;
  readonly value: T;
}

/**
 * Losslessly normalize either a Python `Dict[str, T]` or a TypeScript `Array<T>` into a stable array.
 * Preserves dictionary keys in `_key` so round-trip updates never lose key identity.
 */
export function normalizeDictOrArray<T = Record<string, unknown>>(
  input: unknown,
  idField = "id",
): Array<NormalizedStateItem<T>> {
  if (Array.isArray(input)) {
    return input.map((item, idx) => {
      let key = String(idx);
      if (item && typeof item === "object" && !Array.isArray(item)) {
        const rec = item as Record<string, unknown>;
        const candidate = rec[idField] ?? rec._key ?? rec.key ?? rec.name;
        if (typeof candidate === "string" && candidate.trim()) {
          key = candidate.trim();
        } else if (typeof candidate === "number" && Number.isFinite(candidate)) {
          key = String(candidate);
        }
      }
      return { _key: key, value: item as T };
    });
  }

  if (input && typeof input === "object") {
    const out: Array<NormalizedStateItem<T>> = [];
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(k)) continue;
      out.push({ _key: k, value: v as T });
    }
    return out;
  }

  return [];
}

/** Convert a normalized array back into a clean Python-compatible dictionary keyed by `_key`. */
export function denormalizeArrayToDict<T>(
  items: readonly NormalizedStateItem<T>[],
): Record<string, T> {
  const out: Record<string, T> = Object.create(null) as Record<string, T>;
  for (const item of items) {
    if (!item._key || FORBIDDEN_KEYS.has(item._key)) continue;
    out[item._key] = item.value;
  }
  return { ...out };
}

/** Merge an incoming AG-UI `state_delta` or MCP App `ui/update-model-context` patch safely. */
export function mergeSharedStatePatch(
  current: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...current };
  for (const [key, val] of Object.entries(patch)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    if (val === undefined) continue;
    next[key] = val;
  }
  return next;
}

export interface DefaultToolCardSummary {
  readonly toolName: string;
  readonly paramCount: number;
  readonly highlights: Array<{ readonly key: string; readonly preview: string }>;
  readonly collectionPreviewCount: number;
}

/**
 * `useDefaultTool`-aligned fallback inspector: extracts compact structured key/value highlights
 * from arbitrary tool arguments (gracefully handling both Python Dicts and TS Arrays).
 */
export function buildDefaultToolCardSummary(
  toolName: string,
  args: Record<string, unknown>,
): DefaultToolCardSummary {
  const entries = Object.entries(args).filter(([k]) => !FORBIDDEN_KEYS.has(k));
  const highlights: Array<{ readonly key: string; readonly preview: string }> = [];
  let collectionPreviewCount = 0;

  for (const [k, v] of entries.slice(0, 6)) {
    if (Array.isArray(v)) {
      collectionPreviewCount += v.length;
      highlights.push({ key: k, preview: `[${v.length} items]` });
    } else if (v && typeof v === "object") {
      const normalized = normalizeDictOrArray(v);
      collectionPreviewCount += normalized.length;
      highlights.push({ key: k, preview: `{${normalized.length} keys}` });
    } else {
      const str = String(v ?? "");
      highlights.push({ key: k, preview: str.length > 60 ? `${str.slice(0, 57)}…` : str });
    }
  }

  return {
    toolName,
    paramCount: entries.length,
    highlights,
    collectionPreviewCount,
  };
}
