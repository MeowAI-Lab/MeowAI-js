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

const BRACE_QUANTIFIER_RE = /^\{\d+(?:,\d*)?\}/;

function matchRepeatingQuantifier(pattern: string, pos: number): number {
  if (pos >= pattern.length) {
    return 0;
  }
  const ch = pattern[pos];
  let len = 0;
  if (ch === "+" || ch === "*") {
    len = 1;
  } else if (ch === "{") {
    const m = BRACE_QUANTIFIER_RE.exec(pattern.slice(pos));
    if (m) {
      len = m[0].length;
    }
  }
  if (len > 0 && pattern[pos + len] === "?") {
    len += 1;
  }
  return len;
}

function broadWildcardKindsOverlap(a: string, b: string): boolean {
  if (a === "." || b === "." || a === "[^]" || b === "[^]") return true;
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
  let prevAtomEnd = -1;
  let prevAtomBroadKind: string | null = null;
  let lastQuantifiedBroadEnd = -1;
  let lastQuantifiedBroadKind: string | null = null;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (!inCharClass && next !== undefined) {
        if ((next >= "1" && next <= "9") || (next === "k" && pattern[i + 2] === "<")) {
          throw new UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.");
        }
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
        prevAtomEnd = i;
        prevAtomBroadKind = pattern[charClassStart + 1] === "^" ? "[^]" : null;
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
      const quantLen = matchRepeatingQuantifier(pattern, i + 1);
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
      }
      const parent = stack[stack.length - 1];
      if (parent) {
        parent.hasQuantifier = parent.hasQuantifier || closed.hasQuantifier;
        parent.hasAlternation = parent.hasAlternation || closed.hasAlternation;
      }
      prevAtomEnd = i;
      prevAtomBroadKind = null;
      continue;
    }

    if (ch === "|") {
      const top = stack[stack.length - 1];
      if (top) {
        top.hasAlternation = true;
      }
      prevAtomEnd = -1;
      prevAtomBroadKind = null;
      lastQuantifiedBroadEnd = -1;
      lastQuantifiedBroadKind = null;
      continue;
    }

    const quantLen = matchRepeatingQuantifier(pattern, i);
    if (quantLen > 0) {
      totalRepeatingQuantifiers += 1;
      if (totalRepeatingQuantifiers > 3) {
        throw new UnsafeRegexError(
          "Too many repeating quantifiers (max 3) in regex; potential ReDoS.",
        );
      }
      if (prevAtomBroadKind !== null && prevAtomEnd === i - 1) {
        const atomStart =
          pattern[prevAtomEnd - 1] === "\\" && prevAtomEnd >= 1 ? prevAtomEnd - 1 : prevAtomEnd;
        if (
          lastQuantifiedBroadEnd !== -1 &&
          lastQuantifiedBroadEnd === atomStart - 1 &&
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
      }
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
      i += quantLen - 1;
      prevAtomBroadKind = null;
      continue;
    }

    if (ch === "?") {
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
      prevAtomBroadKind = null;
      continue;
    }

    prevAtomEnd = i;
    prevAtomBroadKind = ch === "." ? "." : null;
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
        if (compiled.test(line)) {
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
