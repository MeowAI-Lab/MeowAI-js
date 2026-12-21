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

const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)\s*[+*{]/;
const BACKREFERENCE_RE = /\\[1-9]/;
const LOOKAROUND_RE = /\(\?[=!<]/;

export function validateSafeRegex(pattern: string, options: { maxLength?: number } = {}): void {
  const maxLength = options.maxLength ?? 256;
  if (!pattern || pattern.length > maxLength) {
    throw new UnsafeRegexError(`Regex length must be between 1 and ${maxLength} characters.`);
  }
  if (NESTED_QUANTIFIER_RE.test(pattern)) {
    throw new UnsafeRegexError("Nested quantifiers (potential ReDoS) are forbidden.");
  }
  if (BACKREFERENCE_RE.test(pattern)) {
    throw new UnsafeRegexError("Regex backreferences are forbidden for linear-time safety.");
  }
  if (LOOKAROUND_RE.test(pattern)) {
    throw new UnsafeRegexError("Regex lookarounds are forbidden for RE2 compatibility.");
  }
}
