/**
 * ReDoS-safe linear regex validator for MeowWiki grep operations.
 */

import { MeowWikiError } from "../domain/errors.js";

export class UnsafeRegexError extends MeowWikiError {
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

export function validateSafeRegex(pattern: string, options: { maxLength?: number } = {}): void {
  const maxLength = options.maxLength ?? 256;
  if (!pattern || pattern.length > maxLength) {
    throw new UnsafeRegexError(`Regex length must be between 1 and ${maxLength} characters.`);
  }

  const stack: GroupFrame[] = [];
  let inCharClass = false;
  let charClassStart = -1;

  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]!;

    if (ch === "\\") {
      const next = pattern[i + 1];
      if (!inCharClass && next !== undefined) {
        if ((next >= "1" && next <= "9") || (next === "k" && pattern[i + 2] === "<")) {
          throw new UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.");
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
      continue;
    }

    if (ch === "|") {
      const top = stack[stack.length - 1];
      if (top) {
        top.hasAlternation = true;
      }
      continue;
    }

    const quantLen = matchRepeatingQuantifier(pattern, i);
    if (quantLen > 0) {
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
      i += quantLen - 1;
      continue;
    }

    if (ch === "?") {
      for (const frame of stack) {
        frame.hasQuantifier = true;
      }
    }
  }
}
