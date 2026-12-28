/**
 * 100% Standalone Zero-RAG 3-Tier Progressive Wiki Query Engine & `file-back` Compounding.
 */

import crypto from "node:crypto";

import type { RequestContext } from "../domain/context.js";
import {
  type Citation,
  type RetrievedEvidence,
  createChunk,
  createRetrievedEvidence,
} from "../domain/models.js";
import { VerbatimCitationGate } from "../retrieval/citation-gate.js";
import { assertNoDirectInjection, fenceUntrustedWikiEvidence } from "../security/injection.js";
import { DualEndPIIGateway } from "../security/pii.js";
import { deriveConservativeCallerAcl, intersectAclRoleSets, slugifySegment } from "./ingest.js";
import {
  type WikiPageRecord,
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
  createWikiReviewItem,
} from "./models.js";
import type { WikiSearchEngine } from "./search.js";
import type { SQLiteWikiStore } from "./store.js";

const EXACT_CODE_RE = /\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)\b/g;

function escapeRegexLiteral(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export interface WikiQueryResponse {
  run_id: string;
  question: string;
  answer: string;
  citations: Citation[];
  consulted_slugs: string[];
  raw_sources_checked: string[];
  hop_count: number;
  bm25_short_circuit: boolean;
  refused: boolean;
  refusal_reason: string | null;
  needs_human_verification: boolean;
  verification_warnings: string[];
  evidence_fence_nonce: string;
  fenced_evidence: string[];
}

export class WikiQueryEngine {
  private readonly store: SQLiteWikiStore;
  private readonly search: WikiSearchEngine;
  private readonly citationGate: VerbatimCitationGate;
  private readonly pii: DualEndPIIGateway;
  private readonly staleDays: number;
  private readonly scoreFloor: number;

  public constructor(options: {
    store: SQLiteWikiStore;
    searchEngine: WikiSearchEngine;
    citationGate?: VerbatimCitationGate | null;
    piiGateway?: DualEndPIIGateway | null;
    staleDays?: number;
    scoreFloor?: number;
  }) {
    this.store = options.store;
    this.search = options.searchEngine;
    this.citationGate = options.citationGate ?? new VerbatimCitationGate();
    this.pii = options.piiGateway ?? new DualEndPIIGateway();
    this.staleDays = options.staleDays ?? 90;
    this.scoreFloor = options.scoreFloor ?? 0.15;
  }

  public async query(
    ctx: RequestContext,
    question: string,
    options: { topK?: number; pageType?: string | null; now?: Date | null } = {},
  ): Promise<WikiQueryResponse> {
    const safeQ = assertNoDirectInjection(question);
    const redactedQ = (await this.pii.redactForLlm(safeQ)).redacted_text;

    let hops = 0;
    hops += 1;
    const searchRes = await this.search.search(ctx, redactedQ, {
      topK: options.topK ?? 5,
      pageType: options.pageType ?? null,
    });

    const codes = redactedQ.match(EXACT_CODE_RE) ?? [];
    let grepHits: Array<Record<string, unknown>> = [];
    if (codes.length > 0 && codes[0]) {
      hops += 1;
      grepHits = await this.search.grepPages(ctx, escapeRegexLiteral(codes[0]), { limit: 10 });
    }

    const evidenceNonce = crypto.randomBytes(16).toString("hex");
    const aboveFloor = searchRes.hits.filter((h) => h.score >= this.scoreFloor);
    if (aboveFloor.length === 0 && grepHits.length === 0) {
      return {
        run_id: ctx.run_id,
        question: redactedQ,
        answer: "Wiki 知识库中未检索到与该问题充分匹配的已授权页面，已拒答以避免编造。",
        citations: [],
        consulted_slugs: [],
        raw_sources_checked: [],
        hop_count: hops,
        bm25_short_circuit: searchRes.bm25_short_circuit,
        refused: true,
        refusal_reason: "INSUFFICIENT_WIKI_EVIDENCE",
        needs_human_verification: false,
        verification_warnings: [],
        evidence_fence_nonce: evidenceNonce,
        fenced_evidence: [],
      };
    }

    const consultedPages: WikiPageRecord[] = [];
    const seenSlugs = new Set<string>();
    for (const hit of aboveFloor.slice(0, 3)) {
      if (!seenSlugs.has(hit.page.frontmatter.slug)) {
        seenSlugs.add(hit.page.frontmatter.slug);
        consultedPages.push(hit.page);
        hops += 1;
      }
    }

    for (const gh of grepHits.slice(0, 2)) {
      const gSlug = String(gh["slug"]);
      if (!seenSlugs.has(gSlug)) {
        const p = await this.store.getPage(ctx, gSlug);
        if (p !== null) {
          seenSlugs.add(gSlug);
          consultedPages.push(p);
          hops += 1;
        }
      }
    }

    const refNow = options.now ?? new Date();
    const staleCutoffMs = refNow.getTime() - this.staleDays * 86_400_000;
    const evidencePool = new Map<string, RetrievedEvidence>();
    const citations: Citation[] = [];
    const bulletLines: string[] = [];
    const rawSourcesChecked: string[] = [];
    const warnings: string[] = [];
    const fencedEvidence: string[] = [];

    for (const page of consultedPages) {
      const fm = page.frontmatter;
      if (fm.status === "contested") {
        warnings.push(`页面 [[${fm.slug}]] 当前存在跨源冲突（status=contested），请人工复核。`);
      }
      if (fm.confidence === "low") {
        warnings.push(`页面 [[${fm.slug}]] 置信度较低（confidence=low）。`);
      }
      if (fm.last_verified.getTime() < staleCutoffMs) {
        warnings.push(`页面 [[${fm.slug}]] 超过 ${this.staleDays} 天未复核（stale）。`);
      }

      const contribIds = await this.store.listContributingSourceIds(ctx, fm.slug);
      for (const srcId of contribIds) {
        const rawObj = await this.store.getRawSource(ctx, srcId);
        if (rawObj !== null && !rawSourcesChecked.includes(rawObj.rel_path)) {
          rawSourcesChecked.push(rawObj.rel_path);
        }
      }
      for (const rawRef of fm.sources) {
        const basePath = rawRef.split("#", 1)[0] ?? "";
        const srcId = basePath.replace(/^raw\/sources\//, "").replace(/\.md$/, "");
        const rawObj = await this.store.getRawSource(ctx, srcId);
        if (rawObj !== null && !rawSourcesChecked.includes(rawObj.rel_path)) {
          rawSourcesChecked.push(rawObj.rel_path);
        }
      }

      const { fenced } = fenceUntrustedWikiEvidence(page.body, {
        slug: fm.slug,
        nonce: evidenceNonce,
      });
      fencedEvidence.push(fenced);

      const chunkId = `wiki::${fm.slug}::v${fm.version}`;
      const ch = createChunk({
        chunk_id: chunkId,
        doc_id: fm.slug,
        tenant_id: fm.tenant_id,
        title: fm.title,
        content: page.body,
        acl_roles: fm.acl_roles,
      });
      evidencePool.set(
        chunkId,
        createRetrievedEvidence({
          chunk: ch,
          score: 1.0,
          source_engine: "wiki_zero_rag",
        }),
      );

      const quote = WikiQueryEngine.pickBestQuote(page, redactedQ);
      if (quote) {
        citations.push({ doc_id: fm.slug, chunk_id: chunkId, verbatim_quote: quote });
        bulletLines.push(`- [[${fm.slug}|${fm.title}]]：${quote}`);
      }
    }

    const answer = `根据企业 LLM Wiki（零向量直检）已授权证据：\n${bulletLines.join("\n")}`;
    const verifiedCitations = this.citationGate.verify({
      answer,
      citations,
      evidencePool,
      requireCitations: true,
    });

    const safeAnswer = (await this.pii.redactForHumanUi(answer)).redacted_text;
    const safeCitations: Citation[] = [];
    for (const cit of verifiedCitations) {
      const safeQuote = (await this.pii.redactForHumanUi(cit.verbatim_quote)).redacted_text;
      safeCitations.push({ ...cit, verbatim_quote: safeQuote });
    }

    return {
      run_id: ctx.run_id,
      question: redactedQ,
      answer: safeAnswer,
      citations: safeCitations,
      consulted_slugs: consultedPages.map((p) => p.frontmatter.slug),
      raw_sources_checked: rawSourcesChecked,
      hop_count: hops,
      bm25_short_circuit: searchRes.bm25_short_circuit,
      refused: false,
      refusal_reason: null,
      needs_human_verification: warnings.length > 0,
      verification_warnings: warnings,
      evidence_fence_nonce: evidenceNonce,
      fenced_evidence: fencedEvidence,
    };
  }

  private static pickBestQuote(page: WikiPageRecord, query: string): string {
    const qTerms = (query.match(/[A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}/g) ?? []).map((w) =>
      w.toLowerCase(),
    );
    let bestLine = "";
    let bestHits = -1;
    for (const rawLn of page.body.split(/\r?\n/)) {
      const ln = rawLn.trim();
      if (ln.length < 6 || ln.startsWith("#") || ln.startsWith("<!--")) {
        continue;
      }
      const low = ln.toLowerCase();
      let hits = 0;
      for (const t of qTerms) {
        if (low.includes(t)) hits += 1;
      }
      if (hits > bestHits) {
        bestHits = hits;
        bestLine = ln;
      }
    }
    if (bestLine) {
      return bestLine.slice(0, 140);
    }
    return page.body.trim().slice(0, 140);
  }

  public async fileBack(
    ctx: RequestContext,
    options: {
      title: string;
      question: string;
      answer: string;
      sourceSlugs: readonly string[];
      autoPublish?: boolean;
    },
  ): Promise<Record<string, unknown>> {
    const autoPublish = options.autoPublish ?? false;
    const safeTitle = (await this.pii.redactForLlm(options.title)).redacted_text
      .replace(/[\r\n]+/g, " ")
      .trim() || "Untitled Synthesis";
    const safeQuestion = (await this.pii.redactForLlm(options.question)).redacted_text.trim();
    const safeQuestionSingleLine = safeQuestion.replace(/[\r\n]+/g, " ").trim();
    const safeAnswer = (await this.pii.redactForLlm(options.answer)).redacted_text;
    const slugTail = slugifySegment(safeTitle);
    const slug = `syntheses/${slugTail.slice(0, 80)}`;

    const collectedSources = new Set<string>();
    const validLinks: string[] = [];
    const sourceAclSets: ReadonlySet<string>[] = [];
    for (const s of options.sourceSlugs) {
      const p = await this.store.getPage(ctx, s);
      if (p !== null) {
        validLinks.push(p.frontmatter.slug);
        sourceAclSets.push(new Set(p.frontmatter.acl_roles));
        for (const src of p.frontmatter.sources) {
          collectedSources.add(src);
        }
      }
    }

    const derivedAclRoles =
      sourceAclSets.length > 0
        ? intersectAclRoleSets(sourceAclSets)
        : deriveConservativeCallerAcl(ctx);

    const linksMd = validLinks.length > 0 ? validLinks.map((s) => `[[${s}]]`).join(", ") : "无";
    const body =
      `# ${safeTitle}\n\n` +
      `## 原始问题\n${safeQuestion}\n\n` +
      `## 综合结论 ([inferred])\n${safeAnswer.trim()}\n\n` +
      `## 引用 Wiki 页面\n- [inferred] 参考页面：${linksMd}\n`;

    const fm = createWikiFrontmatter({
      slug,
      title: safeTitle,
      type: "synthesis",
      summary: `问答沉淀：${safeQuestionSingleLine.slice(0, 40)}`,
      tags: ["synthesis", "file-back"],
      status: autoPublish ? "active" : "draft",
      confidence: validLinks.length > 0 ? "high" : "medium",
      sources: [...collectedSources].sort(),
      tenant_id: ctx.tenant_id,
      acl_roles: derivedAclRoles,
    });
    const saved = await this.store.savePage(createWikiPageRecord({ frontmatter: fm, body }), {
      reason: "file_back_synthesis",
      authorId: ctx.user_id,
      callerCtx: ctx,
    });

    let reviewId: string | null = null;
    if (!autoPublish) {
      const rev = await this.store.createReview(
        createWikiReviewItem({
          tenant_id: ctx.tenant_id,
          kind: "edit_proposal",
          slug: saved.frontmatter.slug,
          severity: "LOW",
          summary: `问答沉淀待审发布：${safeTitle}`,
          diff_preview: safeAnswer.slice(0, 300),
          acl_roles: fm.acl_roles,
        }),
      );
      reviewId = rev.review_id;
    }

    await this.store.appendLog(
      createWikiLogEntry({
        tenant_id: ctx.tenant_id,
        operation: "file_back",
        summary: `Filed synthesis '${safeTitle}' (status=${saved.frontmatter.status})`,
        affected_slugs: [saved.frontmatter.slug],
        acl_roles: fm.acl_roles,
      }),
    );

    return {
      slug: saved.frontmatter.slug,
      version: saved.frontmatter.version,
      status: saved.frontmatter.status,
      review_id: reviewId,
    };
  }
}
