/**
 * Wave A-03: Shared Zero-Extension CJK + Exact-Code Search Tokenizer for PG16 & SQLite FTS5.
 *
 * Generates space-separated ASCII words, exact hyphenated codes (normalized `-` -> `_` so FTS5 never
 * treats `-` as boolean NOT), and CJK bigrams/unigrams so vanilla PostgreSQL `to_tsvector('simple', ...)`
 * and SQLite FTS5 achieve high Chinese & bilingual recall with zero custom C extensions.
 */

const HYPHEN_CODE_RE = /[a-z0-9]+(?:-[a-z0-9]+)+/g;
const ALNUM_WORD_RE = /[a-z0-9_]+/g;
const CJK_RUN_RE = /[\u4e00-\u9fff]+/g;

export function buildCjkSearchTokens(
  text: string,
  options: { includeUnigrams?: boolean } = {},
): string {
  const includeUnigrams = options.includeUnigrams ?? true;
  const lowered = text.toLowerCase();
  const tokens: string[] = [];

  for (const match of lowered.matchAll(HYPHEN_CODE_RE)) {
    const code = match[0];
    tokens.push(code.replaceAll("-", "_"));
    tokens.push(...code.split("-"));
  }

  for (const match of lowered.matchAll(ALNUM_WORD_RE)) {
    const word = match[0];
    if (word.length >= 2) {
      tokens.push(word);
    }
  }

  for (const match of lowered.matchAll(CJK_RUN_RE)) {
    const run = match[0];
    if (run.length === 1) {
      tokens.push(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.push(run.slice(i, i + 2));
      }
      if (includeUnigrams) {
        for (const ch of run) {
          tokens.push(ch);
        }
      }
    }
  }

  return tokens.join(" ");
}

export function extractCjkQueryTokens(
  query: string,
  options: { maxTokens?: number } = {},
): string[] {
  const maxTokens = options.maxTokens ?? 48;
  const lowered = query.toLowerCase();
  const seen: string[] = [];
  const seenSet = new Set<string>();

  const add = (tok: string): void => {
    if (tok && !seenSet.has(tok) && seen.length < maxTokens) {
      seenSet.add(tok);
      seen.push(tok);
    }
  };

  for (const match of lowered.matchAll(HYPHEN_CODE_RE)) {
    add(match[0].replaceAll("-", "_"));
  }
  for (const match of lowered.matchAll(ALNUM_WORD_RE)) {
    if (match[0].length >= 2) {
      add(match[0]);
    }
  }
  for (const match of lowered.matchAll(CJK_RUN_RE)) {
    const run = match[0];
    if (run.length >= 2) {
      for (let i = 0; i < run.length - 1; i += 1) {
        add(run.slice(i, i + 2));
      }
    } else {
      add(run);
    }
  }

  return seen;
}

export function buildFts5MatchExpr(
  query: string,
  options: { maxTokens?: number } = {},
): string {
  const tokens = extractCjkQueryTokens(query, options);
  if (tokens.length === 0) {
    return "";
  }
  return tokens.map((t) => `"${t}"`).join(" OR ");
}

const DENSE_CODE_PUNCT = new Set(Array.from("{}[]():;,\"'=<>/\\|"));

function isCjkOrFullwidth(code: number): boolean {
  return (
    (code >= 0x4e00 && code <= 0x9fff) ||
    (code >= 0x3000 && code <= 0x303f) ||
    (code >= 0x3040 && code <= 0x30ff) ||
    (code >= 0xac00 && code <= 0xd7af) ||
    (code >= 0xff00 && code <= 0xffef)
  );
}

export function estimateCjkAwareTokens(text: string): number {
  if (!text) return 0;
  const chars = Array.from(text);
  let cjkChars = 0;
  let codePunct = 0;
  let otherChars = 0;
  for (const ch of chars) {
    const code = ch.codePointAt(0) ?? 0;
    if (isCjkOrFullwidth(code)) {
      cjkChars += 1;
    } else if (DENSE_CODE_PUNCT.has(ch)) {
      codePunct += 1;
    } else {
      otherChars += 1;
    }
  }
  return Math.max(1, cjkChars + Math.floor((codePunct + 1) / 2) + Math.floor((otherChars + 3) / 4));
}
