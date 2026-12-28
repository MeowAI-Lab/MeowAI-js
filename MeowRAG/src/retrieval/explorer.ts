/**
 * Zero-Shell Bounded Read-Only Document Explorer (Engine 2).
 *
 * Uses strict static ReDoS guard + 1 MiB / 2.0s execution budget so malicious
 * regexes can NEVER freeze the async event loop.
 */

import { performance } from "node:perf_hooks";

import type { RequestContext } from "../domain/context.js";
import { MeowRAGError } from "../domain/errors.js";
import type { Document, GrepMatch, OutlineItem } from "../domain/models.js";
import type { DocumentStore } from "../domain/protocols.js";
import { splitLines } from "../storage/memory-store.js";

export class UnsafeRegexError extends MeowRAGError {
  public override readonly code = "UNSAFE_REGEX_REJECTED";

  public constructor(message: string) {
    super(message, {
      safePublicMessage: "Search regex rejected due to complexity or ReDoS safety policy.",
      recoverableHint:
        "Use a simpler linear regex or literal keyword without nested quantifiers or backreferences.",
    });
  }
}

interface GroupFrame {
  hasQuantifier: boolean;
  hasAlternation: boolean;
  hasNestedGroup: boolean;
}

const BRACE_QUANTIFIER_RE = /^\{(\d+)(?:,(\d*))?\}/;
const MAX_BRACE_QUANTIFIER_BOUND = 64;
const MAX_GREP_LINE_CHARS = 16_384;

function matchRepeatingQuantifier(pattern: string, pos: number): { len: number; nullable: boolean } {
  if (pos >= pattern.length) {
    return { len: 0, nullable: false };
  }
  const ch = pattern[pos];
  let len = 0;
  let nullable = false;
  if (ch === "+") {
    len = 1;
  } else if (ch === "*") {
    len = 1;
    nullable = true;
  } else if (ch === "{") {
    const m = BRACE_QUANTIFIER_RE.exec(pattern.slice(pos));
    if (m) {
      const minVal = Number.parseInt(m[1]!, 10);
      const maxStr = m[2];
      if (!Number.isSafeInteger(minVal) || minVal > MAX_BRACE_QUANTIFIER_BOUND) {
        throw new UnsafeRegexError(
          `Brace quantifier lower bound exceeds maximum (${MAX_BRACE_QUANTIFIER_BOUND}).`,
        );
      }
      if (maxStr !== undefined && maxStr !== "") {
        const maxVal = Number.parseInt(maxStr, 10);
        if (
          !Number.isSafeInteger(maxVal) ||
          maxVal > MAX_BRACE_QUANTIFIER_BOUND ||
          maxVal < minVal
        ) {
          throw new UnsafeRegexError(
            `Brace quantifier upper bound is invalid or exceeds maximum (${MAX_BRACE_QUANTIFIER_BOUND}).`,
          );
        }
      }
      len = m[0].length;
      nullable = minVal === 0;
    }
  }
  if (len > 0 && pattern[pos + len] === "?") {
    len += 1;
  }
  return { len, nullable };
}

function broadWildcardKindsOverlap(a: string, b: string): boolean {
  if (a === "." || b === "." || a === "[^]" || b === "[^]" || a === "[]" || b === "[]") {
    return true;
  }
  if (a === b) return true;
  const pair = a < b ? `${a}|${b}` : `${b}|${a}`;
  // Disjoint built-in character classes cannot cause ambiguous backtracking splits:
  // \s vs \S, \s vs \w, \s vs \d, \w vs \W, \d vs \D, \W vs \d
  const disjoint = new Set([
    "\\S|\\s",
    "\\d|\\s",
    "\\s|\\w",
    "\\W|\\w",
    "\\D|\\d",
    "\\W|\\d",
  ]);
  return !disjoint.has(pair);
}

export function validateSafeRegex(pattern: string, options: { maxLength?: number } = {}): void {
  const maxLength = options.maxLength ?? 256;
  if (!pattern || pattern.length > maxLength) {
    throw new UnsafeRegexError(`Regex length must be between 1 and ${maxLength} characters.`);
  }

  const stack: GroupFrame[] = [];
  let inCharClass = false;
  let charClassStart = -1;
  let totalRepeatingQuantifiers = 0;
  let broadWildcardRepeats = 0;
  let prevAtomStart = -1;
  let prevAtomEnd = -1;
  let prevAtomBroadKind: string | null = null;
  let prevAtomLiteral: string | null = null;
  let lastQuantifiedBroadEnd = -1;
  let lastQuantifiedBroadKind: string | null = null;
  let lastQuantifiedLiteralEnd = -1;
  let lastQuantifiedLiteral: string | null = null;
  // Tracks whether only nullable tokens (e.g. a?, (?:)) appeared since the last quantified broad wildcard
  let nullableBridgeActive = false;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (!inCharClass && next !== undefined) {
        if ((next >= "1" && next <= "9") || (next === "k" && pattern[i + 2] === "<")) {
          throw new UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.");
        }
        prevAtomStart = i;
        prevAtomEnd = i + 1;
        prevAtomBroadKind =
          next === "s" ||
          next === "S" ||
          next === "w" ||
          next === "W" ||
          next === "d" ||
          next === "D"
            ? `\\${next}`
            : null;
        prevAtomLiteral = prevAtomBroadKind === null ? next : null;
        const nextCh = pattern[i + 2];
        if (nextCh !== "?" && nextCh !== "*") {
          // Non-nullable separator breaks bridge unless it itself is quantified next
        }
      }
      i += 1;
      continue;
    }

    if (inCharClass) {
      if (
        ch === "]" &&
        i > charClassStart + 1 &&
        !(pattern[charClassStart + 1] === "^" && i === charClassStart + 2)
      ) {
        inCharClass = false;
        prevAtomStart = charClassStart;
        prevAtomEnd = i;
        // Treat BOTH negated [^...] and positive [...] character classes as broad wildcards
        prevAtomBroadKind = pattern[charClassStart + 1] === "^" ? "[^]" : "[]";
        prevAtomLiteral = null;
      }
      continue;
    }

    if (ch === "[") {
      inCharClass = true;
      charClassStart = i;
      continue;
    }

    if (ch === "(") {
      if (pattern[i + 1] === "?") {
        const flag = pattern[i + 2];
        if (flag === "=" || flag === "!") {
          throw new UnsafeRegexError("Regex lookarounds are forbidden for RE2 compatibility.");
        }
        if (flag === "<" && (pattern[i + 3] === "=" || pattern[i + 3] === "!")) {
          throw new UnsafeRegexError("Regex lookarounds are forbidden for RE2 compatibility.");
        }
      }
      const parent = stack[stack.length - 1];
      if (parent) {
        parent.hasNestedGroup = true;
      }
      stack.push({
        hasQuantifier: false,
        hasAlternation: false,
        hasNestedGroup: false,
      });
      if (pattern[i + 1] === "?") {
        if (pattern[i + 2] === ":") {
          i += 2;
        } else if (pattern[i + 2] === "<") {
          const closeAngle = pattern.indexOf(">", i + 3);
          i = closeAngle > i + 2 ? closeAngle : i + 2;
        } else {
          i += 1;
        }
      }
      continue;
    }

    if (ch === ")") {
      const closed = stack.pop();
      if (!closed) {
        continue;
      }
      const { len: quantLen } = matchRepeatingQuantifier(pattern, i + 1);
      if (quantLen > 0) {
        totalRepeatingQuantifiers += 1;
        if (totalRepeatingQuantifiers > 3) {
          throw new UnsafeRegexError(
            "Too many repeating quantifiers (max 3) in regex; potential ReDoS.",
          );
        }
        if (closed.hasQuantifier || closed.hasAlternation || closed.hasNestedGroup) {
          throw new UnsafeRegexError(
            "Nested quantifiers, quantified alternations, or quantified nested groups (potential ReDoS) are forbidden.",
          );
        }
        for (const frame of stack) {
          frame.hasQuantifier = true;
        }
        i += quantLen;
      } else if (pattern[i + 1] === "?" || (prevAtomEnd === -1 && lastQuantifiedBroadEnd !== -1)) {
        // Nullable group like (?:) or (abc)? preserves adjacency bridge
        nullableBridgeActive = true;
        if (pattern[i + 1] === "?") {
          i += 1;
        }
      }
      const parent = stack[stack.length - 1];
      if (parent) {
        parent.hasQuantifier = parent.hasQuantifier || closed.hasQuantifier;
        parent.hasAlternation = parent.hasAlternation || closed.hasAlternation;
      }
      prevAtomStart = i;
      prevAtomEnd = i;
      prevAtomBroadKind = null;
      prevAtomLiteral = null;
      continue;
    }

    if (ch === "|") {
      const top = stack[stack.length - 1];
      if (top) {
        top.hasAlternation = true;
      }
      prevAtomStart = -1;
      prevAtomEnd = -1;
      prevAtomBroadKind = null;
      prevAtomLiteral = null;
      lastQuantifiedBroadEnd = -1;
      lastQuantifiedBroadKind = null;
      lastQuantifiedLiteralEnd = -1;
      lastQuantifiedLiteral = null;
      nullableBridgeActive = false;
      continue;
    }

    const { len: quantLen, nullable } = matchRepeatingQuantifier(pattern, i);
    if (quantLen > 0) {
      totalRepeatingQuantifiers += 1;
      if (totalRepeatingQuantifiers > 3) {
        throw new UnsafeRegexError(
          "Too many repeating quantifiers (max 3) in regex; potential ReDoS.",
        );
      }
      if (prevAtomBroadKind !== null && prevAtomEnd === i - 1) {
        const isAdjacent =
          lastQuantifiedBroadEnd !== -1 &&
          (lastQuantifiedBroadEnd === prevAtomStart - 1 || nullableBridgeActive);
        if (
          isAdjacent &&
          lastQuantifiedBroadKind !== null &&
          broadWildcardKindsOverlap(lastQuantifiedBroadKind, prevAtomBroadKind)
        ) {
          throw new UnsafeRegexError(
            "Adjacent overlapping repeating wildcard quantifiers are forbidden for linear-time safety.",
          );
        }
        broadWildcardRepeats += 1;
        if (broadWildcardRepeats > 2) {
          throw new UnsafeRegexError(
            "Too many repeating broad wildcards (max 2) in regex; potential ReDoS.",
          );
        }
        lastQuantifiedBroadEnd = i + quantLen - 1;
        lastQuantifiedBroadKind = prevAtomBroadKind;
        nullableBridgeActive = false;
      } else if (prevAtomLiteral !== null && prevAtomEnd === i - 1) {
        const isAdjLit =
          lastQuantifiedLiteralEnd !== -1 &&
          (lastQuantifiedLiteralEnd === prevAtomStart - 1 || nullableBridgeActive);
        if (isAdjLit && lastQuantifiedLiteral === prevAtomLiteral) {
          throw new UnsafeRegexError(
            "Adjacent identical repeating literal quantifiers are forbidden for linear-time safety.",
          );
        }
        lastQuantifiedLiteralEnd = i + quantLen - 1;
        lastQuantifiedLiteral = prevAtomLiteral;
        if (!nullable) {
          nullableBridgeActive = false;
        }
      }
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
      i += quantLen - 1;
      prevAtomBroadKind = null;
      prevAtomLiteral = null;
      continue;
    }

    if (ch === "?") {
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
      if (lastQuantifiedBroadEnd !== -1 || lastQuantifiedLiteralEnd !== -1) {
        nullableBridgeActive = true;
      }
      prevAtomBroadKind = null;
      prevAtomLiteral = null;
      continue;
    }

    // Check if the previous non-quantified atom broke the nullable bridge
    const nextIsNullableQuant =
      pattern[i + 1] === "?" ||
      pattern[i + 1] === "*" ||
      (pattern[i + 1] === "{" && pattern.slice(i + 1).startsWith("{0,"));
    if (!nextIsNullableQuant && lastQuantifiedBroadEnd !== -1 && i > lastQuantifiedBroadEnd + 1) {
      // Only break bridge if this character itself isn't about to be quantified
      const { len: upcomingQuant } = matchRepeatingQuantifier(pattern, i + 1);
      if (upcomingQuant === 0) {
        nullableBridgeActive = false;
      }
    }

    prevAtomStart = i;
    prevAtomEnd = i;
    prevAtomBroadKind = ch === "." ? "." : null;
    prevAtomLiteral = ch === "." ? null : ch;
  }
}

function compileLinearRegex(pattern: string): RegExp {
  validateSafeRegex(pattern);
  try {
    return new RegExp(pattern, "i");
  } catch (err) {
    throw new UnsafeRegexError(`Invalid regex syntax: ${String(err)}`);
  }
}

export class SafeDocumentExplorer {
  private readonly docStore: DocumentStore;
  private readonly maxGrepBytes: number;
  private readonly maxGrepMs: number;
  private readonly defaultMaxSectionBytes: number;

  public constructor(
    docStore: DocumentStore,
    options: {
      maxGrepBytes?: number;
      maxGrepSeconds?: number;
      defaultMaxSectionBytes?: number;
    } = {},
  ) {
    this.docStore = docStore;
    this.maxGrepBytes = options.maxGrepBytes ?? 1_048_576;
    this.maxGrepMs = (options.maxGrepSeconds ?? 2.0) * 1000;
    this.defaultMaxSectionBytes = options.defaultMaxSectionBytes ?? 30720;
  }

  public async listDocs(
    ctx: RequestContext,
    options: { category?: string | null; prefix?: string | null } = {},
  ): Promise<Document[]> {
    return this.docStore.listDocuments(ctx, options);
  }

  public async getOutline(ctx: RequestContext, docId: string): Promise<OutlineItem[]> {
    return this.docStore.getOutline(ctx, docId);
  }

  public async readSection(
    ctx: RequestContext,
    docId: string,
    options: { startLine?: number; endLine?: number | null; maxBytes?: number | null } = {},
  ): Promise<[string, string | null]> {
    return this.docStore.readSection(ctx, docId, {
      startLine: options.startLine ?? 1,
      endLine: options.endLine ?? null,
      maxBytes: options.maxBytes ?? this.defaultMaxSectionBytes,
    });
  }

  public async grepDocs(
    ctx: RequestContext,
    pattern: string,
    options: { docIds?: readonly string[] | null; limit?: number } = {},
  ): Promise<GrepMatch[]> {
    const compiled = compileLinearRegex(pattern);
    const docs = await this.docStore.listDocuments(ctx);
    const docFilter = options.docIds ? new Set(options.docIds) : null;
    const limit = options.limit ?? 20;
    const matches: GrepMatch[] = [];
    let scannedBytes = 0;
    const deadline = performance.now() + this.maxGrepMs;

    for (const doc of docs) {
      if (docFilter && !docFilter.has(doc.doc_id)) {
        continue;
      }
      const lines = splitLines(doc.content);
      for (let i = 0; i < lines.length; i += 1) {
        if (performance.now() > deadline) {
          return matches;
        }
        const line = lines[i]!;
        scannedBytes += Buffer.byteLength(line, "utf8");
        if (scannedBytes > this.maxGrepBytes) {
          return matches;
        }
        const boundedLine =
          line.length > MAX_GREP_LINE_CHARS ? line.slice(0, MAX_GREP_LINE_CHARS) : line;
        if (compiled.test(boundedLine)) {
          matches.push({
            doc_id: doc.doc_id,
            title: doc.title,
            line_no: i + 1,
            line_text: line.trim(),
          });
          if (matches.length >= limit) {
            return matches;
          }
        }
      }
    }
    return matches;
  }
}
