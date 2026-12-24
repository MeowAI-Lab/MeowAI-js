/**
 * Anti-hallucination Verbatim Citation Gate & Egress Exfiltration Guard.
 *
 * Verifies that:
 * 1. Final output contains no disallowed external Markdown images, dangerous URIs
 *    (`javascript:`, `data:text/html`), or ungrounded external URLs.
 * 2. Every cited (doc_id, chunk_id) exists in the run's authorized evidence pool.
 * 3. Every cited `verbatim_quote` matches real text inside that exact chunk (with
 *    session PII placeholder equivalence so `FailClosedPIIProcessor` never breaks valid quotes)
 *    and satisfies minimum effective character length.
 * 4. Verified citations automatically backfill `page_no`, `line_range`, and structured `image_assets`.
 */

import { stripInvisibleUnicode } from "@meowai/core";

import {
  CitationVerificationError,
  PromptInjectionBlockedError,
} from "../domain/errors.js";
import type { Citation, ImageAssetRef, RetrievedEvidence } from "../domain/models.js";

const EXTERNAL_MD_IMAGE_RE = /!\[[^\]]*\]\(\s*<?\s*(?:https?:|data:|javascript:|\/\/)[^)]*\)/i;
const ANGLE_BRACKET_MD_IMAGE_RE = /!\[[^\]]*\]\(\s*<[^>]+>\s*\)/i;
const HTML_IMG_SRC_RE = /<\s*(?:img|iframe|svg)\b[^>]*>/i;
const DANGEROUS_URI_RE = /(?:javascript\s*:|vbscript\s*:|data\s*:\s*text\/html)/i;
const EXTERNAL_MD_LINK_RE = /(?<!!)\[[^\]]+\]\(\s*(https?:\/\/[^\s)]+)\s*\)/gi;
const BARE_URL_RE = /https?:\/\/[^\s<>)"']+/gi;
const EFFECTIVE_CHARS_RE = /[^\p{L}\p{N}_]+/gu;
const NUMBERED_REF_RE = /\[(\d{1,2})\]/g;

function normalizeForMatch(text: string): string {
  return stripInvisibleUnicode(text).normalize("NFKC").replace(/\s+/g, "").trim().toLowerCase();
}

function effectiveCharCount(normalized: string): number {
  return normalized.replace(EFFECTIVE_CHARS_RE, "").length;
}

function expandPiiPlaceholders(text: string, piiMap?: Record<string, string> | null): string {
  if (!piiMap) return text;
  let expanded = text;
  for (const [placeholder, rawValue] of Object.entries(piiMap)) {
    if (expanded.includes(placeholder)) {
      expanded = expanded.split(placeholder).join(rawValue);
    }
  }
  return expanded;
}

function extractGroundedUrls(
  poolValues: Iterable<RetrievedEvidence>,
): Set<string> {
  const urls = new Set<string>();
  for (const ev of poolValues) {
    for (const m of ev.chunk.content.matchAll(BARE_URL_RE)) {
      if (m[0]) urls.add(m[0].replace(/[.,;:!?]+$/, ""));
    }
    const srcUrl = ev.chunk.metadata["source_url"];
    if (typeof srcUrl === "string" && srcUrl.trim()) {
      urls.add(srcUrl.trim().replace(/[.,;:!?]+$/, ""));
    }
  }
  return urls;
}

export function resolveNumberedCitations(
  answer: string,
  orderedEvidence: readonly RetrievedEvidence[],
): Citation[] {
  if (!answer || orderedEvidence.length === 0) return [];
  const seen = new Set<number>();
  const resolved: Citation[] = [];
  for (const m of answer.matchAll(NUMBERED_REF_RE)) {
    const idx = Number.parseInt(m[1] ?? "0", 10);
    if (idx < 1 || idx > orderedEvidence.length || seen.has(idx)) continue;
    seen.add(idx);
    const ev = orderedEvidence[idx - 1]!;
    let quote = "";
    for (const rawLine of ev.chunk.content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (line.length >= 4 && !line.startsWith("#") && !line.startsWith("```")) {
        quote = line.slice(0, 120);
        break;
      }
    }
    if (!quote) quote = ev.chunk.content.trim().slice(0, 120);
    if (quote.length >= 2) {
      const chunkImages = ev.chunk.metadata["images"];
      resolved.push({
        doc_id: ev.chunk.doc_id,
        chunk_id: ev.chunk.chunk_id,
        verbatim_quote: quote,
        page_no: ev.chunk.page_no ?? null,
        line_range: `${ev.chunk.start_line}-${ev.chunk.end_line}`,
        image_assets: Array.isArray(chunkImages) ? (chunkImages as ImageAssetRef[]) : undefined,
      });
    }
  }
  return resolved;
}

export class VerbatimCitationGate {
  private readonly allowExternalMarkdownImages: boolean;
  private readonly minQuoteLength: number;
  private readonly allowedEgressDomains: ReadonlySet<string>;
  private readonly blockUngroundedExternalLinks: boolean;

  public constructor(
    options: {
      allowExternalMarkdownImages?: boolean;
      minQuoteLength?: number;
      allowedEgressDomains?: readonly string[];
      blockUngroundedExternalLinks?: boolean;
    } = {},
  ) {
    this.allowExternalMarkdownImages = options.allowExternalMarkdownImages ?? false;
    this.minQuoteLength = Math.max(2, Math.trunc(options.minQuoteLength ?? 4));
    this.allowedEgressDomains = new Set(
      (options.allowedEgressDomains ?? []).map((d) => d.trim().toLowerCase()).filter(Boolean),
    );
    this.blockUngroundedExternalLinks = options.blockUngroundedExternalLinks ?? true;
  }

  public assertSafeOutput(
    answer: string,
    evidenceValues?: Iterable<RetrievedEvidence>,
  ): void {
    const cleaned = stripInvisibleUnicode(answer);
    if (
      !this.allowExternalMarkdownImages &&
      (EXTERNAL_MD_IMAGE_RE.test(cleaned) ||
        ANGLE_BRACKET_MD_IMAGE_RE.test(cleaned) ||
        HTML_IMG_SRC_RE.test(cleaned))
    ) {
      throw new PromptInjectionBlockedError(
        "Blocked external image/HTML exfiltration syntax in model output (anti-exfiltration gate).",
      );
    }
    if (DANGEROUS_URI_RE.test(cleaned)) {
      throw new PromptInjectionBlockedError(
        "Blocked dangerous URI scheme in model output (anti-exfiltration gate).",
      );
    }
    if (!this.blockUngroundedExternalLinks) {
      return;
    }

    const candidateUrls: string[] = [];
    for (const m of cleaned.matchAll(EXTERNAL_MD_LINK_RE)) {
      if (m[1]) candidateUrls.push(m[1].replace(/[.,;:!?]+$/, ""));
    }
    for (const m of cleaned.matchAll(BARE_URL_RE)) {
      const u = (m[0] ?? "").replace(/[.,;:!?]+$/, "");
      if (u && !candidateUrls.includes(u)) candidateUrls.push(u);
    }
    if (candidateUrls.length === 0) return;

    const groundedUrls = evidenceValues ? extractGroundedUrls(evidenceValues) : new Set<string>();
    for (const url of candidateUrls) {
      if (groundedUrls.has(url)) continue;
      let host = "";
      try {
        host = new URL(url).hostname.toLowerCase();
      } catch {
        host = "";
      }
      if (host && this.allowedEgressDomains.has(host)) continue;
      throw new PromptInjectionBlockedError(
        `Blocked ungrounded external URL ${JSON.stringify(url)} in model output (anti-exfiltration gate).`,
      );
    }
  }

  public verify(options: {
    answer: string;
    citations: readonly Citation[];
    evidencePool: ReadonlyMap<string, RetrievedEvidence> | Record<string, RetrievedEvidence>;
    requireCitations?: boolean;
    piiPlaceholderMap?: Record<string, string> | null;
  }): Citation[] {
    const requireCitations = options.requireCitations ?? true;
    const isMap = options.evidencePool instanceof Map;
    const poolGet = (id: string): RetrievedEvidence | undefined => {
      if (isMap) {
        return (options.evidencePool as ReadonlyMap<string, RetrievedEvidence>).get(id);
      }
      const poolRecord = options.evidencePool as Record<string, RetrievedEvidence>;
      return Object.hasOwn(poolRecord, id) ? poolRecord[id] : undefined;
    };
    const poolValues: Iterable<RetrievedEvidence> = isMap
      ? (options.evidencePool as ReadonlyMap<string, RetrievedEvidence>).values()
      : Object.values(options.evidencePool as Record<string, RetrievedEvidence>);
    const poolSize = isMap
      ? (options.evidencePool as ReadonlyMap<string, RetrievedEvidence>).size
      : Object.keys(options.evidencePool).length;

    this.assertSafeOutput(options.answer, poolValues);

    if (options.citations.length === 0) {
      if (requireCitations && poolSize > 0) {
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
      const evidence = poolGet(cit.chunk_id);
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

      const normSource = normalizeForMatch(evidence.chunk.content);
      const normQuote = normalizeForMatch(cit.verbatim_quote);
      const expandedQuote = expandPiiPlaceholders(cit.verbatim_quote, options.piiPlaceholderMap);
      const normExpanded = normalizeForMatch(expandedQuote);

      let matchedNorm = "";
      if (normQuote && normSource.includes(normQuote)) {
        matchedNorm = normQuote;
      } else if (normExpanded && normSource.includes(normExpanded)) {
        matchedNorm = normExpanded;
      }

      if (!matchedNorm) {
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

      const minRequired = Math.min(this.minQuoteLength, effectiveCharCount(normSource));
      if (effectiveCharCount(matchedNorm) < minRequired) {
        throw new CitationVerificationError(
          `Verbatim quote too short (${effectiveCharCount(matchedNorm)} < ${minRequired} effective chars) for chunk '${cit.chunk_id}'.`,
          {
            recoverableHint:
              `Each verbatim_quote must be at least ${minRequired} effective characters copied verbatim from the source.`,
          },
        );
      }

      const chunkImages = evidence.chunk.metadata["images"];
      const updated: Citation = {
        ...cit,
        page_no: cit.page_no ?? evidence.chunk.page_no ?? null,
        line_range: cit.line_range ?? `${evidence.chunk.start_line}-${evidence.chunk.end_line}`,
        image_assets:
          cit.image_assets && cit.image_assets.length > 0
            ? cit.image_assets
            : Array.isArray(chunkImages) && chunkImages.length > 0
              ? (chunkImages as ImageAssetRef[])
              : cit.image_assets,
      };
      verified.push(updated);
    }

    return verified;
  }
}
