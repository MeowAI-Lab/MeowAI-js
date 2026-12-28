/**
 * Zero-Vector Multi-Signal Wiki Search, 4-Signal Wikilink Graph Expansion & Personalized PageRank DocMap.
 */

import type { RequestContext } from "../domain/context.js";
import { validateSafeRegex } from "../retrieval/explorer.js";
import { getCloseMatches } from "./difflib.js";
import { splitLines, type WikiPageRecord } from "./models.js";
import type { SQLiteWikiStore } from "./store.js";

export interface WikiSearchHit {
  readonly page: WikiPageRecord;
  readonly score: number;
  readonly matched_via: string;
  readonly snippet: string;
}

export interface WikiSearchResult {
  readonly query: string;
  readonly hits: WikiSearchHit[];
  readonly bm25_short_circuit: boolean;
  readonly expanded_graph_slugs: string[];
}

function extractSnippet(page: WikiPageRecord, query: string, maxChars = 240): string {
  const qWords = query.match(/[A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}/g) ?? [];
  const lines = page.body.split(/\r?\n/);
  for (const line of lines) {
    const clean = line.trim();
    if (!clean || clean.startsWith("#")) {
      continue;
    }
    const low = clean.toLowerCase();
    if (qWords.some((w) => low.includes(w.toLowerCase()))) {
      return clean.slice(0, maxChars);
    }
  }
  for (const line of lines) {
    const clean = line.trim();
    if (clean && !clean.startsWith("#")) {
      return clean.slice(0, maxChars);
    }
  }
  return page.frontmatter.summary.slice(0, maxChars);
}

export class WikiSearchEngine {
  private readonly store: SQLiteWikiStore;
  private readonly scTop: number;
  private readonly scGap: number;

  public constructor(
    store: SQLiteWikiStore,
    options: { shortCircuitTopScore?: number; shortCircuitGap?: number; rrfK?: number } = {},
  ) {
    this.store = store;
    this.scTop = options.shortCircuitTopScore ?? 0.85;
    this.scGap = options.shortCircuitGap ?? 0.15;
  }

  public async search(
    ctx: RequestContext,
    query: string,
    options: {
      topK?: number;
      pageType?: string | null;
      tag?: string | null;
      enableGraphExpansion?: boolean;
    } = {},
  ): Promise<WikiSearchResult> {
    const topK = options.topK ?? 8;
    const enableGraphExpansion = options.enableGraphExpansion ?? true;
    const ftsHits = await this.store.ftsSearch(ctx, query, {
      topK: Math.max(topK * 2, 12),
      pageType: options.pageType ?? null,
      tag: options.tag ?? null,
    });
    if (ftsHits.length === 0) {
      return {
        query,
        hits: [],
        bm25_short_circuit: false,
        expanded_graph_slugs: [],
      };
    }

    const top1 = ftsHits[0]![1];
    const top2 = ftsHits.length > 1 ? ftsHits[1]![1] : 0.0;
    const shortCircuit = top1 >= this.scTop && top1 - top2 >= this.scGap;

    if (shortCircuit || !enableGraphExpansion) {
      return {
        query,
        hits: ftsHits.slice(0, topK).map(([p, s]) => ({
          page: p,
          score: s,
          matched_via: shortCircuit ? "fts5_bm25_short_circuit" : "fts5_bm25",
          snippet: extractSnippet(p, query),
        })),
        bm25_short_circuit: shortCircuit,
        expanded_graph_slugs: [],
      };
    }

    // 4-Signal 2-Hop Graph Expansion over caller's authorized pages only (strict ACL Pre-Filter)
    const allAuthPages = await this.store.listPages(ctx);
    const bySlug = new Map(allAuthPages.map((p) => [p.frontmatter.slug, p]));
    const adj = new Map<string, Set<string>>();
    const addEdge = (a: string, b: string): void => {
      let setA = adj.get(a);
      if (!setA) {
        setA = new Set<string>();
        adj.set(a, setA);
      }
      setA.add(b);
    };

    for (const p of allAuthPages) {
      const src = p.frontmatter.slug;
      for (const tgt of p.wikilinks) {
        if (bySlug.has(tgt) && tgt !== src) {
          addEdge(src, tgt);
          addEdge(tgt, src);
        }
      }
    }

    const graphScores = new Map<string, number>();
    const seedFloor = Math.max(0.15, top1 * 0.4);
    const seedSlugs = ftsHits
      .slice(0, 4)
      .filter(([, s]) => s >= seedFloor)
      .map(([p]) => p.frontmatter.slug);

    for (const seedSlug of seedSlugs) {
      const seedPage = bySlug.get(seedSlug);
      if (!seedPage) continue;
      const seedSources = new Set(seedPage.frontmatter.sources);
      const seedNeighbors = adj.get(seedSlug) ?? new Set<string>();

      for (const [candSlug, candPage] of bySlug.entries()) {
        if (candSlug === seedSlug) continue;
        if (options.pageType != null && candPage.frontmatter.type !== options.pageType) continue;
        if (options.tag != null && !candPage.frontmatter.tags.includes(options.tag)) continue;

        let sigScore = 0.0;
        // Signal 1: Direct wikilink (3.0)
        if (seedNeighbors.has(candSlug)) {
          sigScore += 3.0;
        }
        // Signal 2: Co-source shared raw document (4.0)
        if (
          seedSources.size > 0 &&
          candPage.frontmatter.sources.some((src) => seedSources.has(src))
        ) {
          sigScore += 4.0;
        }
        // Signal 3: Adamic-Adar 2-hop shared neighbors (1.5)
        const candNeighbors = adj.get(candSlug) ?? new Set<string>();
        let aa = 0.0;
        let hasShared = false;
        for (const nbr of seedNeighbors) {
          if (candNeighbors.has(nbr)) {
            hasShared = true;
            const deg = (adj.get(nbr)?.size ?? 0) + 1;
            aa += 1.0 / Math.log(Math.max(2, deg));
          }
        }
        if (hasShared) {
          sigScore += 1.5 * Math.min(2.0, aa);
        }
        // Signal 4: Same page type affinity (1.0)
        if (sigScore > 0 && candPage.frontmatter.type === seedPage.frontmatter.type) {
          sigScore += 1.0;
        }

        if (sigScore > 0) {
          graphScores.set(candSlug, Math.max(graphScores.get(candSlug) ?? 0, sigScore));
        }
      }
    }

    const ftsScoreMap = new Map(ftsHits.map(([p, s]) => [p.frontmatter.slug, s]));
    const maxFts = ftsScoreMap.size > 0 ? Math.max(...ftsScoreMap.values()) || 1.0 : 1.0;
    const maxGraph = graphScores.size > 0 ? Math.max(...graphScores.values()) || 1.0 : 1.0;

    const allCandidateSlugs = new Set([...ftsScoreMap.keys(), ...graphScores.keys()]);
    const fused: Array<[string, number]> = [];
    for (const slug of allCandidateSlugs) {
      const normFts = (ftsScoreMap.get(slug) ?? 0.0) / maxFts;
      const normGraph = (graphScores.get(slug) ?? 0.0) / maxGraph;
      fused.push([slug, 0.75 * normFts + 0.25 * normGraph]);
    }
    fused.sort((a, b) => b[1] - a[1]);

    const maxF = fused.length > 0 ? fused[0]![1] || 1.0 : 1.0;
    const hits: WikiSearchHit[] = [];
    const expandedSlugs: string[] = [];

    for (const [slug, rawS] of fused.slice(0, topK)) {
      const page = bySlug.get(slug);
      if (!page) continue;
      const inFts = ftsScoreMap.has(slug);
      const inGraph = graphScores.has(slug);
      const via = inFts && inGraph ? "fts5+graph4" : inFts ? "fts5_bm25" : "graph4_2hop";
      if (!inFts) {
        expandedSlugs.push(slug);
      }
      hits.push({
        page,
        score: Number((rawS / maxF).toFixed(6)),
        matched_via: via,
        snippet: extractSnippet(page, query),
      });
    }

    return {
      query,
      hits,
      bm25_short_circuit: false,
      expanded_graph_slugs: expandedSlugs,
    };
  }

  public async grepPages(
    ctx: RequestContext,
    pattern: string,
    options: { limit?: number; maxGrepMs?: number } = {},
  ): Promise<Array<Record<string, unknown>>> {
    const limit = Math.max(1, Math.min(100, options.limit ?? 20));
    const maxGrepMs = Math.max(50, options.maxGrepMs ?? 2000);
    validateSafeRegex(pattern);
    const compiled = new RegExp(pattern, "i");
    const pages = await this.store.listPages(ctx);
    const matches: Array<Record<string, unknown>> = [];
    let scanned = 0;
    const deadline = Date.now() + maxGrepMs;

    for (const p of pages) {
      const lines = splitLines(p.markdown);
      for (let i = 0; i < lines.length; i += 1) {
        if (Date.now() > deadline) {
          return matches;
        }
        const line = lines[i] ?? "";
        scanned += Buffer.byteLength(line, "utf8");
        if (scanned > 1_048_576) {
          return matches;
        }
        if (compiled.test(line)) {
          matches.push({
            slug: p.frontmatter.slug,
            title: p.frontmatter.title,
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

  public async findSimilarSlugs(
    ctx: RequestContext,
    missingSlug: string,
    options: { n?: number } = {},
  ): Promise<string[]> {
    const pages = await this.store.listPages(ctx);
    const candidates = pages.map((p) => p.frontmatter.slug);
    return getCloseMatches(missingSlug, candidates, { n: options.n ?? 3, cutoff: 0.45 });
  }

  public async buildDocmap(
    ctx: RequestContext,
    options: { damping?: number; iterations?: number } = {},
  ): Promise<Record<string, unknown>> {
    const damping = options.damping ?? 0.85;
    const iterations = options.iterations ?? 15;
    const pages = await this.store.listPages(ctx);
    if (pages.length === 0) {
      return { nodes: [], total_pages: 0 };
    }

    const slugs = pages.map((p) => p.frontmatter.slug).sort();
    const bySlug = new Map(pages.map((p) => [p.frontmatter.slug, p]));
    const n = slugs.length;
    let ranks = new Map(slugs.map((s) => [s, 1.0 / n]));
    const outbound = new Map(
      slugs.map((s) => [
        s,
        bySlug.get(s)!.wikilinks.filter((t) => bySlug.has(t) && t !== s),
      ]),
    );

    for (let iter = 0; iter < iterations; iter += 1) {
      const newRanks = new Map(slugs.map((s) => [s, (1.0 - damping) / n]));
      for (const src of slugs) {
        const targets = outbound.get(src) ?? [];
        const srcRank = ranks.get(src) ?? 0;
        if (targets.length === 0) {
          const share = (damping * srcRank) / n;
          for (const dst of slugs) {
            newRanks.set(dst, (newRanks.get(dst) ?? 0) + share);
          }
        } else {
          const share = (damping * srcRank) / targets.length;
          for (const dst of targets) {
            newRanks.set(dst, (newRanks.get(dst) ?? 0) + share);
          }
        }
      }
      ranks = newRanks;
    }

    const nodes = slugs
      .map((s) => {
        const p = bySlug.get(s)!;
        return {
          slug: s,
          title: p.frontmatter.title,
          type: p.frontmatter.type,
          status: p.frontmatter.status,
          summary: p.frontmatter.summary,
          pagerank: Number((ranks.get(s) ?? 0).toFixed(6)),
          out_links: outbound.get(s) ?? [],
          aliases: p.frontmatter.aliases.slice(0, 6),
        };
      })
      .sort((a, b) => b.pagerank - a.pagerank);

    return { nodes, total_pages: n };
  }

  public async absoluteHybridProbe(
    ctx: RequestContext,
    query: string,
    options: {
      topThreshold?: number;
      gapThreshold?: number;
      coverageThreshold?: number;
    } = {},
  ): Promise<Record<string, unknown>> {
    const topThreshold = options.topThreshold ?? 0.85;
    const gapThreshold = options.gapThreshold ?? 0.15;
    const coverageThreshold = options.coverageThreshold ?? 0.8;

    const rawMatches = query.match(/[A-Za-z0-9_.-]{2,}|[\u4e00-\u9fff]{2}|[\u4e00-\u9fff]/g) ?? [];
    const qTerms = [...new Set(rawMatches.map((t) => t.toLowerCase()).filter((t) => t.trim().length > 0))];
    const pages = await this.store.listPages(ctx);

    if (qTerms.length === 0 || pages.length === 0) {
      return {
        shortcut_eligible: false,
        top_score: 0.0,
        score_gap: 0.0,
        lexical_coverage: 0.0,
        hit_slug: null,
        hit_title: null,
        hit_status: null,
        digest_snippet: "",
      };
    }

    const scored: Array<[number, number, WikiPageRecord]> = [];
    for (const p of pages) {
      const haystack =
        `${p.frontmatter.title} ${p.frontmatter.summary} ` +
        `${p.frontmatter.aliases.join(" ")} ${p.frontmatter.tags.join(" ")} ${p.body}`;
      const lowerHaystack = haystack.toLowerCase();
      let matched = 0;
      for (const term of qTerms) {
        if (lowerHaystack.includes(term)) matched += 1;
      }
      const coverage = matched / qTerms.length;
      const lowerTitle = p.frontmatter.title.toLowerCase();
      const titleBonus = qTerms.some((t) => lowerTitle.includes(t)) ? 0.15 : 0.0;
      const absScore = Number(Math.min(1.0, 0.85 * coverage + titleBonus).toFixed(4));
      scored.push([absScore, Number(coverage.toFixed(4)), p]);
    }

    scored.sort((a, b) => (b[0] !== a[0] ? b[0] - a[0] : b[1] - a[1]));
    const [topScore, topCov, topPage] = scored[0]!;
    const secondScore = scored.length > 1 ? scored[1]![0] : 0.0;
    const gap = Number((topScore - secondScore).toFixed(4));
    const eligible =
      topScore >= topThreshold &&
      gap >= gapThreshold &&
      topCov >= coverageThreshold &&
      topPage.frontmatter.status === "active";

    return {
      shortcut_eligible: eligible,
      top_score: topScore,
      score_gap: gap,
      lexical_coverage: topCov,
      hit_slug: topPage.frontmatter.slug,
      hit_title: topPage.frontmatter.title,
      hit_status: topPage.frontmatter.status,
      digest_snippet: extractSnippet(topPage, query),
    };
  }
}
