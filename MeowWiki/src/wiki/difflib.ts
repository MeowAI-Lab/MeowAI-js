/**
 * Deterministic Ratcliff-Obershelp sequence matching (`getCloseMatches`) & unified diff helpers
 * matching Python `difflib` semantics with zero external dependencies.
 */

function countMatchingChars(a: string, aStart: number, aEnd: number, b: string, bStart: number, bEnd: number): number {
  let bestLen = 0;
  let bestA = aStart;
  let bestB = bStart;

  const dp = new Int32Array(bEnd - bStart + 1);
  for (let i = aStart; i < aEnd; i += 1) {
    const chA = a[i];
    for (let j = bEnd - 1; j >= bStart; j -= 1) {
      if (chA === b[j]) {
        const len = (dp[j - bStart] ?? 0) + 1;
        dp[j - bStart + 1] = len;
        if (len > bestLen) {
          bestLen = len;
          bestA = i - len + 1;
          bestB = j - len + 1;
        }
      } else {
        dp[j - bStart + 1] = 0;
      }
    }
  }

  if (bestLen === 0) {
    return 0;
  }

  let total = bestLen;
  if (aStart < bestA && bStart < bestB) {
    total += countMatchingChars(a, aStart, bestA, b, bStart, bestB);
  }
  if (bestA + bestLen < aEnd && bestB + bestLen < bEnd) {
    total += countMatchingChars(a, bestA + bestLen, aEnd, b, bestB + bestLen, bEnd);
  }
  return total;
}

export function sequenceMatcherRatio(a: string, b: string): number {
  const totalLen = a.length + b.length;
  if (totalLen === 0) {
    return 1.0;
  }
  const matches = countMatchingChars(a, 0, a.length, b, 0, b.length);
  return (2.0 * matches) / totalLen;
}

export function getCloseMatches(
  word: string,
  possibilities: readonly string[],
  options: { n?: number; cutoff?: number } = {},
): string[] {
  const n = options.n ?? 3;
  const cutoff = options.cutoff ?? 0.6;
  if (n <= 0) {
    return [];
  }
  const scored: Array<[number, string]> = [];
  for (const candidate of possibilities) {
    const score = sequenceMatcherRatio(word, candidate);
    if (score >= cutoff) {
      scored.push([score, candidate]);
    }
  }
  scored.sort((a, b) => {
    if (b[0] !== a[0]) return b[0] - a[0];
    return b[1].localeCompare(a[1]);
  });
  return scored.slice(0, n).map((item) => item[1]);
}

interface DiffOpcode {
  readonly tag: "equal" | "replace" | "delete" | "insert";
  readonly i1: number;
  readonly i2: number;
  readonly j1: number;
  readonly j2: number;
}

const MAX_LCS_CELLS = 2_000_000;

function buildMatchingBlocks(
  aLines: readonly string[],
  bLines: readonly string[],
): Array<[number, number, number]> {
  const aLen = aLines.length;
  const bLen = bLines.length;

  let prefix = 0;
  while (prefix < aLen && prefix < bLen && aLines[prefix] === bLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < aLen - prefix &&
    suffix < bLen - prefix &&
    aLines[aLen - 1 - suffix] === bLines[bLen - 1 - suffix]
  ) {
    suffix += 1;
  }

  const rawBlocks: Array<[number, number, number]> = [];
  if (prefix > 0) {
    rawBlocks.push([0, 0, prefix]);
  }

  const m = aLen - prefix - suffix;
  const k = bLen - prefix - suffix;

  if (m > 0 && k > 0 && m * k <= MAX_LCS_CELLS) {
    const cols = k + 1;
    const dp = new Int32Array((m + 1) * cols);

    for (let i = m - 1; i >= 0; i -= 1) {
      const aVal = aLines[prefix + i];
      const rowOff = i * cols;
      const nextRowOff = (i + 1) * cols;
      for (let j = k - 1; j >= 0; j -= 1) {
        if (aVal === bLines[prefix + j]) {
          dp[rowOff + j] = (dp[nextRowOff + j + 1] ?? 0) + 1;
        } else {
          const down = dp[nextRowOff + j] ?? 0;
          const right = dp[rowOff + j + 1] ?? 0;
          dp[rowOff + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    let curA = -1;
    let curB = -1;
    let curLen = 0;

    while (i < m && j < k) {
      if (aLines[prefix + i] === bLines[prefix + j]) {
        if (curLen === 0) {
          curA = prefix + i;
          curB = prefix + j;
          curLen = 1;
        } else if (curA + curLen === prefix + i && curB + curLen === prefix + j) {
          curLen += 1;
        } else {
          rawBlocks.push([curA, curB, curLen]);
          curA = prefix + i;
          curB = prefix + j;
          curLen = 1;
        }
        i += 1;
        j += 1;
      } else {
        if (curLen > 0) {
          rawBlocks.push([curA, curB, curLen]);
          curLen = 0;
        }
        const down = dp[(i + 1) * cols + j] ?? 0;
        const right = dp[i * cols + j + 1] ?? 0;
        if (down >= right) {
          i += 1;
        } else {
          j += 1;
        }
      }
    }

    if (curLen > 0) {
      rawBlocks.push([curA, curB, curLen]);
    }
  }

  if (suffix > 0) {
    rawBlocks.push([aLen - suffix, bLen - suffix, suffix]);
  }

  // Merge adjacent touching matching blocks to guarantee alternating equal/change opcodes
  const merged: Array<[number, number, number]> = [];
  for (const [ai, bj, size] of rawBlocks) {
    if (size === 0) continue;
    const prev = merged[merged.length - 1];
    if (prev && prev[0] + prev[2] === ai && prev[1] + prev[2] === bj) {
      prev[2] += size;
    } else {
      merged.push([ai, bj, size]);
    }
  }
  merged.push([aLen, bLen, 0]);
  return merged;
}

function buildOpcodes(aLines: readonly string[], bLines: readonly string[]): DiffOpcode[] {
  const blocks = buildMatchingBlocks(aLines, bLines);
  const opcodes: DiffOpcode[] = [];
  let i = 0;
  let j = 0;

  for (const [ai, bj, size] of blocks) {
    let tag: DiffOpcode["tag"] | null = null;
    if (i < ai && j < bj) {
      tag = "replace";
    } else if (i < ai) {
      tag = "delete";
    } else if (j < bj) {
      tag = "insert";
    }
    if (tag !== null) {
      opcodes.push({ tag, i1: i, i2: ai, j1: j, j2: bj });
    }
    i = ai + size;
    j = bj + size;
    if (size > 0) {
      opcodes.push({ tag: "equal", i1: ai, i2: i, j1: bj, j2: j });
    }
  }
  return opcodes;
}

function groupOpcodes(opcodes: readonly DiffOpcode[], n: number): DiffOpcode[][] {
  if (opcodes.length === 0) {
    return [];
  }

  const codes = opcodes.map((op) => ({ ...op }));
  if (codes[0]!.tag === "equal") {
    const first = codes[0]!;
    codes[0] = {
      tag: "equal",
      i1: Math.max(first.i1, first.i2 - n),
      i2: first.i2,
      j1: Math.max(first.j1, first.j2 - n),
      j2: first.j2,
    };
  }
  if (codes[codes.length - 1]!.tag === "equal") {
    const last = codes[codes.length - 1]!;
    codes[codes.length - 1] = {
      tag: "equal",
      i1: last.i1,
      i2: Math.min(last.i2, last.i1 + n),
      j1: last.j1,
      j2: Math.min(last.j2, last.j1 + n),
    };
  }

  const nn = n + n;
  const groups: DiffOpcode[][] = [];
  let group: DiffOpcode[] = [];

  for (const op of codes) {
    if (op.tag === "equal" && op.i2 - op.i1 > nn) {
      group.push({
        tag: "equal",
        i1: op.i1,
        i2: Math.min(op.i2, op.i1 + n),
        j1: op.j1,
        j2: Math.min(op.j2, op.j1 + n),
      });
      groups.push(group);
      group = [
        {
          tag: "equal",
          i1: Math.max(op.i1, op.i2 - n),
          i2: op.i2,
          j1: Math.max(op.j1, op.j2 - n),
          j2: op.j2,
        },
      ];
    } else {
      group.push(op);
    }
  }

  if (group.length > 0 && !(group.length === 1 && group[0]!.tag === "equal")) {
    groups.push(group);
  }
  return groups;
}

function formatRangeUnified(start: number, stop: number): string {
  let beginning = start + 1;
  const length = stop - start;
  if (length === 1) {
    return `${beginning}`;
  }
  if (length === 0) {
    beginning -= 1;
  }
  return `${beginning},${length}`;
}

export function unifiedDiff(
  aLines: readonly string[],
  bLines: readonly string[],
  options: { fromfile?: string; tofile?: string; n?: number } = {},
): string[] {
  const fromfile = options.fromfile ?? "a";
  const tofile = options.tofile ?? "b";
  const contextLines = Math.max(0, Math.trunc(options.n ?? 3));

  if (aLines.length === bLines.length && aLines.every((ln, idx) => ln === bLines[idx])) {
    return [];
  }

  const opcodes = buildOpcodes(aLines, bLines);
  const groups = groupOpcodes(opcodes, contextLines);
  if (groups.length === 0) {
    return [];
  }

  const out: string[] = [`--- ${fromfile}`, `+++ ${tofile}`];
  for (const group of groups) {
    const first = group[0]!;
    const last = group[group.length - 1]!;
    const file1Range = formatRangeUnified(first.i1, last.i2);
    const file2Range = formatRangeUnified(first.j1, last.j2);
    out.push(`@@ -${file1Range} +${file2Range} @@`);
    for (const op of group) {
      if (op.tag === "equal") {
        for (let i = op.i1; i < op.i2; i += 1) {
          out.push(` ${aLines[i] ?? ""}`);
        }
      } else {
        if (op.tag === "replace" || op.tag === "delete") {
          for (let i = op.i1; i < op.i2; i += 1) {
            out.push(`-${aLines[i] ?? ""}`);
          }
        }
        if (op.tag === "replace" || op.tag === "insert") {
          for (let j = op.j1; j < op.j2; j += 1) {
            out.push(`+${bLines[j] ?? ""}`);
          }
        }
      }
    }
  }
  return out;
}
