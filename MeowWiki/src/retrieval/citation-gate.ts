/**
 * Anti-hallucination Verbatim Citation Gate & Egress Exfiltration Guard.
 */

import { CitationVerificationError, PromptInjectionBlockedError } from "../domain/errors.js";
import type { Citation, RetrievedEvidence } from "../domain/models.js";

const EXTERNAL_MD_IMAGE_RE = /!\[[^\]]*\]\(\s*(https?:|data:|javascript:)[^)]*\)/i;

function normalizeForMatch(text: string): string {
  return text.normalize("NFKC").replace(/\s+/g, "").trim().toLowerCase();
}

export class VerbatimCitationGate {
  private readonly allowExternalMarkdownImages: boolean;

  public constructor(options: { allowExternalMarkdownImages?: boolean } = {}) {
    this.allowExternalMarkdownImages = options.allowExternalMarkdownImages ?? false;
  }

  public verify(options: {
    answer: string;
    citations: readonly Citation[];
    evidencePool: ReadonlyMap<string, RetrievedEvidence> | Record<string, RetrievedEvidence>;
    requireCitations?: boolean;
  }): Citation[] {
    const requireCitations = options.requireCitations ?? true;
    if (!this.allowExternalMarkdownImages && EXTERNAL_MD_IMAGE_RE.test(options.answer)) {
      throw new PromptInjectionBlockedError(
        "Blocked external Markdown image syntax in model output (anti-exfiltration gate).",
      );
    }

    const poolMap: ReadonlyMap<string, RetrievedEvidence> =
      options.evidencePool instanceof Map
        ? options.evidencePool
        : new Map(Object.entries(options.evidencePool));

    if (options.citations.length === 0) {
      if (requireCitations && poolMap.size > 0) {
        throw new CitationVerificationError(
          "Answer provided without citations despite retrieved evidence.",
          {
            recoverableHint:
              "Every factual answer must include at least one Citation(doc_id, chunk_id, " +
              "verbatim_quote) copied verbatim from the retrieved evidence.",
          },
        );
      }
      return [];
    }

    const verified: Citation[] = [];
    for (const cit of options.citations) {
      const evidence = poolMap.get(cit.chunk_id);
      if (!evidence || evidence.chunk.doc_id !== cit.doc_id) {
        throw new CitationVerificationError(
          `Forged or unauthorized citation reference: doc_id=${JSON.stringify(cit.doc_id)}, ` +
            `chunk_id=${JSON.stringify(cit.chunk_id)} not in retrieved evidence pool.`,
          {
            recoverableHint:
              `Chunk '${cit.chunk_id}' was not retrieved in this run. ` +
              "Cite only exact doc_id and chunk_id returned by kb_search/kb_grep/kb_fetch.",
          },
        );
      }

      const normQuote = normalizeForMatch(cit.verbatim_quote);
      const normSource = normalizeForMatch(evidence.chunk.content);
      if (!normQuote || !normSource.includes(normQuote)) {
        throw new CitationVerificationError(
          `Verbatim quote mismatch for chunk '${cit.chunk_id}': ` +
            `quote ${JSON.stringify(cit.verbatim_quote)} not found in source text.`,
          {
            recoverableHint:
              `Your quote for '${cit.chunk_id}' does not match the source verbatim. ` +
              "Copy an exact substring from the retrieved evidence without altering numbers.",
          },
        );
      }
      verified.push(cit);
    }

    return verified;
  }
}
