/**
 * Anti-hallucination Verbatim Citation Gate & Egress Exfiltration Guard.
 */

import { checkEgressMarkdownImages, stripInvisibleUnicode } from "@meowai/core";

import { CitationVerificationError, PromptInjectionBlockedError } from "../domain/errors.js";
import type { Citation, RetrievedEvidence } from "../domain/models.js";

const EXTERNAL_MD_IMAGE_RE =
  /!\[(?:[^[\]]|\[[^\]]*\])*\]\(\s*<?\s*(?:https?:|data:|javascript:|\/\/)[^)]*\)/i;
const REF_MD_EXTERNAL_DEF_RE =
  /^\s*\[[^\]]+\]:\s*<?\s*(?:https?:|data:|javascript:|\/\/)/im;
const HTML_EGRESS_TAG_RE =
  /<\s*(?:img|source|svg|image|iframe|link|audio|video|object|embed)\b[^>]*(?:\b(?:src|srcset|href|xlink:href|poster|data)\s*=)/i;
const HTML_SVG_TAG_RE = /<\s*svg\b[^>]*>/i;
const CSS_EXTERNAL_URL_RE = /url\(\s*['"]?\s*(?:https?:|data:|javascript:|\/\/)/i;

function normalizeForMatch(text: string): string {
  return stripInvisibleUnicode(text).normalize("NFKC").replace(/\s+/g, "").trim().toLowerCase();
}

export class VerbatimCitationGate {
  private readonly allowExternalMarkdownImages: boolean;
  private readonly minQuoteLength: number;

  public constructor(
    options: { allowExternalMarkdownImages?: boolean; minQuoteLength?: number } = {},
  ) {
    this.allowExternalMarkdownImages = options.allowExternalMarkdownImages ?? false;
    const rawMin = options.minQuoteLength ?? 4;
    if (!Number.isFinite(rawMin) || rawMin < 1) {
      throw new RangeError("minQuoteLength must be a finite integer >= 1.");
    }
    this.minQuoteLength = Math.max(1, Math.trunc(rawMin));
  }

  public assertSafeOutput(text: string): void {
    if (this.allowExternalMarkdownImages) {
      return;
    }
    const cleaned = stripInvisibleUnicode(text).normalize("NFKC");
    if (
      checkEgressMarkdownImages(cleaned).length > 0 ||
      EXTERNAL_MD_IMAGE_RE.test(cleaned) ||
      REF_MD_EXTERNAL_DEF_RE.test(cleaned) ||
      HTML_EGRESS_TAG_RE.test(cleaned) ||
      HTML_SVG_TAG_RE.test(cleaned) ||
      CSS_EXTERNAL_URL_RE.test(cleaned)
    ) {
      throw new PromptInjectionBlockedError(
        "Blocked external image/exfiltration markup in model output (anti-exfiltration gate).",
      );
    }
  }

  public verify(options: {
    answer: string;
    citations: readonly Citation[];
    evidencePool: ReadonlyMap<string, RetrievedEvidence> | Record<string, RetrievedEvidence>;
    requireCitations?: boolean;
  }): Citation[] {
    const requireCitations = options.requireCitations ?? true;
    this.assertSafeOutput(options.answer);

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
              "Cite only exact doc_id and chunk_id returned by wiki_search/wiki_read_page/wiki_read_raw.",
          },
        );
      }

      const normQuote = normalizeForMatch(cit.verbatim_quote);
      const normSource = normalizeForMatch(evidence.chunk.content);
      const effectiveMinLen = Math.min(this.minQuoteLength, Math.max(1, normSource.length));
      if (!normQuote || normQuote.length < effectiveMinLen || !normSource.includes(normQuote)) {
        throw new CitationVerificationError(
          `Verbatim quote mismatch for chunk '${cit.chunk_id}': ` +
            `quote ${JSON.stringify(cit.verbatim_quote)} is too short or not found in source text.`,
          {
            recoverableHint:
              `Your quote for '${cit.chunk_id}' does not match the source verbatim (minimum ${effectiveMinLen} characters). ` +
              "Copy an exact substring from the retrieved evidence without altering numbers.",
          },
        );
      }
      verified.push(cit);
    }

    return verified;
  }
}
