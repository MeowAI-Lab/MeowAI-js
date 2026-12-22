/**
 * Dual-Layer Wiki Health Linter (3-Part Prompt Formula), AutoFix & `sweepReviews`.
 */

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import { deriveConservativeCallerAcl, intersectAclRoleSets } from "./ingest.js";
import { getCloseMatches } from "./difflib.js";
import {
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
} from "./models.js";
import type { SQLiteWikiStore } from "./store.js";

const WARRANTY_CLAIM_RE = /([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保/g;
const IGNORED_INDEX_SLUGS: ReadonlySet<string> = new Set(["index", "overview", "log"]);
const MANUAL_STALE_REVIEW_RE =
  /\[retract_manual_recompile[^\]]*\]|\[retract_rebuilt\]|retract(?:ed|ion)|manual\s+recompil|human[_-]locked/i;

export interface WikiLintIssue {
  readonly code: string;
  readonly severity: string;
  readonly slug: string;
  readonly affected_slugs: readonly string[];
  readonly violation: string;
  readonly fix: string;
  readonly doc_ref: string;
  readonly target: string | null;
  readonly prompt_message: string;
}

export function createWikiLintIssue(input: {
  code: string;
  severity: string;
  slug: string;
  affected_slugs?: readonly string[];
  violation: string;
  fix: string;
  doc_ref: string;
  target?: string | null;
}): WikiLintIssue {
  const affected =
    input.affected_slugs && input.affected_slugs.length > 0
      ? [...new Set(input.affected_slugs)]
      : [input.slug];
  return Object.freeze({
    code: input.code,
    severity: input.severity,
    slug: input.slug,
    affected_slugs: Object.freeze(affected),
    violation: input.violation,
    fix: input.fix,
    doc_ref: input.doc_ref,
    target: input.target ?? null,
    prompt_message: `[VIOLATION] ${input.violation} | [FIX] ${input.fix} | [DOC] ${input.doc_ref}`,
  });
}

export interface WikiLintReport {
  total_pages: number;
  healthy: boolean;
  issues: WikiLintIssue[];
  wanted_pages: Array<{ target_slug: string; inbound_refs: number }>;
  orphan_slugs: string[];
  broken_link_count: number;
  contradiction_count: number;
  stale_count: number;
  oversized_count: number;
}

export class WikiLinter {
  private readonly store: SQLiteWikiStore;
  private readonly maxLines: number;
  private readonly staleDays: number;

  public constructor(
    store: SQLiteWikiStore,
    options: { maxLinesPerPage?: number; staleDays?: number } = {},
  ) {
    this.store = store;
    this.maxLines = options.maxLinesPerPage ?? 400;
    this.staleDays = options.staleDays ?? 90;
  }

  public async runLint(
    ctx: RequestContext,
    options: { now?: Date | null } = {},
  ): Promise<WikiLintReport> {
    const pages = await this.store.listPages(ctx);
    const rawSources = await this.store.listRawSources(ctx);
    const rawRelPaths = new Set(rawSources.map((s) => s.rel_path));

    const knownSlugs = new Set(pages.map((p) => p.frontmatter.slug));
    const contentPages = pages.filter(
      (p) =>
        !IGNORED_INDEX_SLUGS.has(p.frontmatter.slug) &&
        !p.frontmatter.slug.startsWith("sub-index/"),
    );

    const inboundFromContent = new Map<string, number>();
    const wantedCounter = new Map<string, number>();
    const warrantyClaims = new Map<string, Set<string>>();
    const issues: WikiLintIssue[] = [];

    const refNow = options.now ?? new Date();
    const staleCutoffMs = refNow.getTime() - this.staleDays * 86_400_000;

    let brokenCount = 0;
    let oversizedCount = 0;
    let staleCount = 0;

    for (const page of contentPages) {
      const fm = page.frontmatter;
      const slug = fm.slug;

      // 1. Oversized page check (> 400 lines)
      if (page.line_count > this.maxLines) {
        oversizedCount += 1;
        issues.push(
          createWikiLintIssue({
            code: "OVERSIZED_PAGE",
            severity: "MEDIUM",
            slug,
            violation: `Page '${slug}' has ${page.line_count} lines (exceeds ${this.maxLines} cap).`,
            fix: `Split '${slug}' into a ~150-line hub page plus atomic sub-pages linked via [[wikilinks]].`,
            doc_ref: "SCHEMA.md §5",
          }),
        );
      }

      // 2. Broken [[wikilinks]] & Wanted-Pages ranking
      for (const target of page.wikilinks) {
        if (knownSlugs.has(target)) {
          if (target !== slug) {
            inboundFromContent.set(target, (inboundFromContent.get(target) ?? 0) + 1);
          }
        } else {
          brokenCount += 1;
          wantedCounter.set(target, (wantedCounter.get(target) ?? 0) + 1);
          issues.push(
            createWikiLintIssue({
              code: "BROKEN_WIKILINK",
              severity: "HIGH",
              slug,
              target,
              violation: `Page '${slug}' links to missing target '[[${target}]]'.`,
              fix: `Create stub page '${target}' via auto_fix or rewrite [[${target}]] to an existing slug.`,
              doc_ref: "SCHEMA.md §2",
            }),
          );
        }
      }

      // 3. Raw source anchor existence
      for (const rawRef of fm.sources) {
        const basePath = rawRef.split("#", 1)[0] ?? "";
        if (basePath && !rawRelPaths.has(basePath)) {
          issues.push(
            createWikiLintIssue({
              code: "MISSING_RAW_SOURCE",
              severity: "HIGH",
              slug,
              target: basePath,
              violation: `Frontmatter source '${basePath}' on '${slug}' does not exist in raw/.`,
              fix: `Restore '${basePath}' into raw/sources/ or retract stale claims from '${slug}'.`,
              doc_ref: "SCHEMA.md §1",
            }),
          );
        }
      }

      // 4. Staleness (> 90 days since last_verified)
      if (fm.last_verified.getTime() < staleCutoffMs) {
        staleCount += 1;
        issues.push(
          createWikiLintIssue({
            code: "STALE_PAGE",
            severity: "LOW",
            slug,
            violation: `Page '${slug}' has not been verified for over ${this.staleDays} days.`,
            fix: `Re-verify '${slug}' against primary raw/ sources and refresh \`last_verified\`.`,
            doc_ref: "SCHEMA.md §2",
          }),
        );
      }

      // 5. Collect warranty year claims for cross-page contradiction detection
      for (const match of page.body.matchAll(WARRANTY_CLAIM_RE)) {
        const sku = match[1]!;
        const years = match[2]!;
        const set = warrantyClaims.get(sku) ?? new Set<string>();
        set.add(`${years}\0${slug}`);
        warrantyClaims.set(sku, set);
      }
    }

    // 6. Orphan page check (strictly inbound from OTHER content pages — excludes index.md!)
    const orphanSlugs: string[] = [];
    if (contentPages.length > 1) {
      for (const page of contentPages) {
        const slug = page.frontmatter.slug;
        const hasValidOut = page.wikilinks.some((t) => knownSlugs.has(t));
        if ((inboundFromContent.get(slug) ?? 0) === 0 && !hasValidOut) {
          orphanSlugs.push(slug);
          issues.push(
            createWikiLintIssue({
              code: "ORPHAN_PAGE",
              severity: "LOW",
              slug,
              violation: `Page '${slug}' has 0 inbound content-page links and 0 valid outgoing links.`,
              fix: `Add relevant [[${slug}]] links from parent concept/source pages.`,
              doc_ref: "SCHEMA.md §2",
            }),
          );
        }
      }
    }

    // 7. Cross-page warranty contradictions
    let contradictionCount = 0;
    for (const [sku, claimSet] of warrantyClaims.entries()) {
      const pairs = [...claimSet].map((s) => s.split("\0") as [string, string]);
      const distinctYears = [...new Set(pairs.map(([y]) => y))].sort();
      if (distinctYears.length > 1) {
        contradictionCount += 1;
        const affected = [...new Set(pairs.map(([, sl]) => sl))].sort();
        issues.push(
          createWikiLintIssue({
            code: "CROSS_PAGE_CONTRADICTION",
            severity: "HIGH",
            slug: affected[0]!,
            affected_slugs: affected,
            target: sku,
            violation: `Entity '${sku}' has conflicting warranty years ${JSON.stringify(distinctYears)} across pages ${JSON.stringify(affected)}.`,
            fix:
              "Mark outdated page `status: superseded` or place both claims under " +
              "`## Contested / Disagreements` with `status: contested`.",
            doc_ref: "SCHEMA.md §3",
          }),
        );
      }
    }

    const wantedPages = [...wantedCounter.entries()]
      .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0].localeCompare(b[0])))
      .slice(0, 20)
      .map(([targetSlug, count]) => ({ target_slug: targetSlug, inbound_refs: count }));

    const hasHighOrStructural =
      brokenCount > 0 ||
      oversizedCount > 0 ||
      contradictionCount > 0 ||
      issues.some((iss) => iss.severity === "HIGH");
    return {
      total_pages: contentPages.length,
      healthy: !hasHighOrStructural,
      issues,
      wanted_pages: wantedPages,
      orphan_slugs: orphanSlugs.sort(),
      broken_link_count: brokenCount,
      contradiction_count: contradictionCount,
      stale_count: staleCount,
      oversized_count: oversizedCount,
    };
  }

  public async autoFix(
    ctx: RequestContext,
    options: { createStubsForBrokenLinks?: boolean } = {},
  ): Promise<{ created_stubs: string[]; swept_reviews: number }> {
    const createStubs = options.createStubsForBrokenLinks ?? true;
    const report = await this.runLint(ctx);
    const createdStubs: string[] = [];

    if (createStubs) {
      const visiblePages = await this.store.listPages(ctx);
      const createdStubAclSets: ReadonlySet<string>[] = [];
      for (const item of report.wanted_pages) {
        const targetSlug = item.target_slug.replace(/^\/+|\/+$/g, "");
        if (!targetSlug || (await this.store.getPage(ctx, targetSlug)) !== null) {
          continue;
        }
        const refAclSets: ReadonlySet<string>[] = [];
        for (const p of visiblePages) {
          if (p.wikilinks.includes(targetSlug)) {
            refAclSets.push(new Set(p.frontmatter.acl_roles));
          }
        }
        const stubAclRoles =
          refAclSets.length > 0
            ? intersectAclRoleSets(refAclSets)
            : deriveConservativeCallerAcl(ctx);
        const leaf = targetSlug.split("/").pop() ?? targetSlug;
        const pageType = targetSlug.startsWith("entities/") ? "entity" : "concept";
        const stub = createWikiPageRecord({
          frontmatter: createWikiFrontmatter({
            slug: targetSlug,
            title: `${leaf}（待补充 Stub）`,
            type: pageType,
            summary: `由 WikiLinter AutoFix 自动创建的红链占位页：${leaf}`,
            status: "draft",
            confidence: "low",
            tenant_id: ctx.tenant_id,
            acl_roles: stubAclRoles,
          }),
          body:
            `# ${leaf}（待补充 Stub）\n\n` +
            "## Open Questions\n" +
            "- [open-question] 该页面由红链自动创建，请补充来自 `raw/` 的权威原文资料。\n",
        });
        try {
          await this.store.savePage(stub, {
            reason: "linter_autofix_stub",
            authorId: ctx.user_id,
            callerCtx: ctx,
          });
          createdStubs.push(targetSlug);
          createdStubAclSets.push(new Set(stubAclRoles));
        } catch (err) {
          if (err instanceof TenantAccessDeniedError) {
            continue;
          }
          throw err;
        }
      }

      const swept = await this.sweepReviews(ctx);
      if (createdStubs.length > 0) {
        const logAcl =
          createdStubAclSets.length > 0
            ? intersectAclRoleSets(createdStubAclSets)
            : deriveConservativeCallerAcl(ctx);
        await this.store.appendLog(
          createWikiLogEntry({
            tenant_id: ctx.tenant_id,
            operation: "lint",
            summary: `AutoFix created ${createdStubs.length} stub(s), swept ${swept} resolved review(s)`,
            affected_slugs: createdStubs,
            acl_roles: logAcl,
          }),
        );
      }

      return {
        created_stubs: createdStubs,
        swept_reviews: swept,
      };
    }

    const swept = await this.sweepReviews(ctx);
    return {
      created_stubs: createdStubs,
      swept_reviews: swept,
    };
  }

  public async sweepReviews(ctx: RequestContext): Promise<number> {
    const report = await this.runLint(ctx);
    const activeByKind = new Map<string, Set<string>>();
    const addActive = (kind: string, slug: string): void => {
      let set = activeByKind.get(kind);
      if (!set) {
        set = new Set<string>();
        activeByKind.set(kind, set);
      }
      set.add(slug);
    };

    for (const issue of report.issues) {
      if (issue.code === "BROKEN_WIKILINK") addActive("broken_link", issue.slug);
      else if (issue.code === "ORPHAN_PAGE") addActive("orphan", issue.slug);
      else if (issue.code === "CROSS_PAGE_CONTRADICTION") {
        for (const s of issue.affected_slugs) {
          addActive("contradiction", s);
        }
      } else if (issue.code === "STALE_PAGE") addActive("stale", issue.slug);
    }

    const authorizedPages = await this.store.listPages(ctx);
    const authorizedSlugs = new Set(authorizedPages.map((p) => p.frontmatter.slug));
    const openReviews = await this.store.listReviews(ctx, { status: "open" });
    let resolvedCount = 0;
    for (const item of openReviews) {
      if (!authorizedSlugs.has(item.slug)) {
        continue;
      }
      if (item.kind === "stale" && MANUAL_STALE_REVIEW_RE.test(item.summary)) {
        continue;
      }
      if (
        (item.kind === "broken_link" ||
          item.kind === "orphan" ||
          item.kind === "contradiction" ||
          item.kind === "stale") &&
        !(activeByKind.get(item.kind)?.has(item.slug) ?? false) &&
        (await this.store.resolveReview(ctx, item.review_id, { status: "resolved" }))
      ) {
        resolvedCount += 1;
      }
    }
    return resolvedCount;
  }

  public async runCursorBatchedLint(
    ctx: RequestContext,
    options: { batchSize?: number } = {},
  ): Promise<Record<string, unknown>> {
    const batchSize = Math.max(1, options.batchSize ?? 200);
    const pages = await this.store.listPages(ctx);
    const allSlugs = pages.map((p) => p.frontmatter.slug);
    const slugSet = new Set(allSlugs);
    let batchesProcessed = 0;
    const suggestions: Array<Record<string, unknown>> = [];

    for (let start = 0; start < pages.length; start += batchSize) {
      const batch = pages.slice(start, start + batchSize);
      batchesProcessed += 1;
      for (const page of batch) {
        for (const target of page.wikilinks) {
          if (!slugSet.has(target)) {
            const matches = getCloseMatches(target, allSlugs, { n: 1, cutoff: 0.74 });
            suggestions.push({
              source_slug: page.frontmatter.slug,
              broken_target: target,
              suggested_slug: matches[0] ?? null,
            });
          }
        }
      }
    }

    const fullReport = await this.runLint(ctx);
    const penalty =
      fullReport.broken_link_count * 8 +
      fullReport.contradiction_count * 15 +
      fullReport.orphan_slugs.length * 4 +
      fullReport.oversized_count * 5 +
      fullReport.stale_count * 3;
    const healthScore = Math.max(0, Math.min(100, 100 - penalty));

    return {
      total_pages: fullReport.total_pages,
      batches_processed: batchesProcessed,
      batch_size: batchSize,
      health_score: healthScore,
      healthy: fullReport.healthy,
      broken_link_suggestions: suggestions,
      report: fullReport,
    };
  }
}
