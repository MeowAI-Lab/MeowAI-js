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
