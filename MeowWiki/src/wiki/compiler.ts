/**
 * Runnable Optional Module #1 (Track A): Knowledge-as-Code LLM Wiki Compiler.
 */

import type { RequestContext } from "../domain/context.js";
import { MeowWikiError } from "../domain/errors.js";
import type { Document } from "../domain/models.js";
import { splitLines } from "./models.js";

const WIKILINK_RE = /\[\[([^[\]|]+)(?:\|[^[\]]+)?\]\]/g;
const ENTITY_CODE_RE =
  /\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+|PROTO-[A-Z0-9]+|MQTT|gRPC|REST|OAuth2)\b/g;
const WARRANTY_YEARS_RE = /([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保/g;

export class WikiShrinkViolationError extends MeowWikiError {
  public override readonly code = "WIKI_ANTI_SHRINK_VIOLATION";

  public constructor(slug: string, ratio: number, floor: number) {
    super(
      `Wiki page '${slug}' update shrank to ${(ratio * 100).toFixed(1)}% (< ${(floor * 100).toFixed(0)}% retention floor).`,
      {
        safePublicMessage: "Wiki page update rejected by 70% anti-shrink protection.",
      },
    );
  }
}

export interface WikiPage {
  tenant_id: string;
  slug: string;
  doc_id: string;
  title: string;
  acl_roles: ReadonlySet<string>;
  aliases: string[];
  version: number;
  source_sha256: string;
  markdown: string;
  wikilinks: string[];
  updated_at: Date;
}

function slugify(docId: string): string {
  return docId
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

export function antiShrinkMerge(
  existingMarkdown: string,
  candidateMarkdown: string,
  options: { slug: string; retentionFloor?: number; force?: boolean },
): string {
  const retentionFloor = options.retentionFloor ?? 0.7;
  if (!existingMarkdown.trim() || options.force) {
    return candidateMarkdown;
  }
  const oldLen = existingMarkdown.replace(/\s+/g, "").length;
  const newLen = candidateMarkdown.replace(/\s+/g, "").length;
  if (oldLen === 0) {
    return candidateMarkdown;
  }
  const ratio = newLen / oldLen;
  if (ratio < retentionFloor) {
    throw new WikiShrinkViolationError(options.slug, ratio, retentionFloor);
  }
  return candidateMarkdown;
}

export class KnowledgeWikiCompiler {
  private readonly maxLines: number;
  private readonly retentionFloor: number;
  private readonly pages = new Map<string, WikiPage>();
  private readonly entityToSlug = new Map<string, string>();

  public constructor(options: { maxLinesPerPage?: number; retentionFloor?: number } = {}) {
    this.maxLines = options.maxLinesPerPage ?? 400;
    this.retentionFloor = options.retentionFloor ?? 0.7;
  }

  public getPage(ctx: RequestContext, slug: string): WikiPage | null {
    const page = this.pages.get(`${ctx.tenant_id}\0${slug}`);
    if (!page || !ctx.canAccessRoles(page.acl_roles)) {
      return null;
    }
    return page;
  }

  public async compileDocument(
    ctx: RequestContext,
    doc: Document,
    options: { candidateOverride?: string | null; forceShrink?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    if (doc.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(doc.acl_roles)) {
      throw new Error("Cannot compile document outside caller's tenant/ACL boundary.");
    }

    const slug = slugify(doc.doc_id);
    const entities = [...new Set(doc.content.match(ENTITY_CODE_RE) ?? [])].sort();
    for (const ent of entities) {
      const k = `${ctx.tenant_id}\0${ent}`;
      if (!this.entityToSlug.has(k)) {
        this.entityToSlug.set(k, slug);
      }
    }

    const linkedSlugs: string[] = [];
    for (const ent of entities) {
      const target = this.entityToSlug.get(`${ctx.tenant_id}\0${ent}`);
      if (target && target !== slug && !linkedSlugs.includes(target)) {
        linkedSlugs.push(target);
      }
    }

    let body: string;
    if (options.candidateOverride != null) {
      body = options.candidateOverride;
    } else {
      const factCap = Math.max(10, this.maxLines - 25);
      const srcFacts = doc.content
        .split(/\r?\n/)
        .map((ln) => ln.trim())
        .filter((ln) => ln.length > 0 && !ln.startsWith("#"))
        .map((ln) => `- [src] ${ln.replace(/^-\s*/, "")}`)
        .slice(0, factCap);

      const inferredLines =
        linkedSlugs.length > 0
          ? [`- [inferred] 相关跨文档关联页面：${linkedSlugs.map((s) => `[[${s}]]`).join(", ")}`]
          : ["- [inferred] 当前为独立基础规范页，尚未发现跨页共享型号。"];

      const frontmatter = [
        "---",
        `slug: ${slug}`,
        `doc_id: ${doc.doc_id}`,
        `tenant_id: ${doc.tenant_id}`,
        `version: ${doc.version}`,
        `source_sha256: ${doc.content_hash}`,
        `acl_roles: [${[...doc.acl_roles].sort().join(", ")}]`,
        `aliases: [${entities.slice(0, 8).join(", ")}]`,
        "---",
      ].join("\n");

      body =
        `${frontmatter}\n\n` +
        `# ${doc.title}\n\n` +
        "## 已核验原文事实 ([src])\n" +
        `${srcFacts.join("\n")}\n\n` +
        "## 跨页关联与归纳 ([inferred])\n" +
        `${inferredLines.join("\n")}\n`;
    }

    const existing = this.pages.get(`${ctx.tenant_id}\0${slug}`);
    if (existing) {
      body = antiShrinkMerge(existing.markdown, body, {
        slug,
        retentionFloor: this.retentionFloor,
        force: options.forceShrink ?? false,
      });
    }

    const extractedLinks = [
      ...new Set(Array.from(body.matchAll(WIKILINK_RE), (m) => (m[1] ?? "").trim()).filter(Boolean)),
    ].sort();

    const page: WikiPage = {
      tenant_id: ctx.tenant_id,
      slug,
      doc_id: doc.doc_id,
      title: doc.title,
      acl_roles: doc.acl_roles,
      aliases: entities,
      version: doc.version,
      source_sha256: doc.content_hash,
      markdown: body,
      wikilinks: extractedLinks,
      updated_at: new Date(),
    };
    this.pages.set(`${ctx.tenant_id}\0${slug}`, page);

    return {
      slug,
      doc_id: doc.doc_id,
      version: page.version,
      line_count: splitLines(body).length,
      wikilinks: extractedLinks,
      aliases: entities,
    };
  }

  public async lint(ctx: RequestContext): Promise<Record<string, unknown>> {
    const pages = [...this.pages.values()].filter(
      (p) => p.tenant_id === ctx.tenant_id && ctx.canAccessRoles(p.acl_roles),
    );
    const knownSlugs = new Set(pages.map((p) => p.slug));
    const inboundCounts = new Map<string, number>();
    const brokenLinks: Array<{ source: string; broken_target: string }> = [];
    const oversizedPages: Array<{ slug: string; lines: number; max_lines: number }> = [];
    const warrantyClaims = new Map<string, Set<string>>();

    for (const p of pages) {
      const lineCount = splitLines(p.markdown).length;
      if (lineCount > this.maxLines) {
        oversizedPages.push({ slug: p.slug, lines: lineCount, max_lines: this.maxLines });
      }
      for (const target of p.wikilinks) {
        if (!knownSlugs.has(target)) {
          brokenLinks.push({ source: p.slug, broken_target: target });
        } else {
          inboundCounts.set(target, (inboundCounts.get(target) ?? 0) + 1);
        }
      }
      for (const match of p.markdown.matchAll(WARRANTY_YEARS_RE)) {
        const sku = match[1]!;
        const years = match[2]!;
        const set = warrantyClaims.get(sku) ?? new Set<string>();
        set.add(`${years}\0${p.slug}`);
        warrantyClaims.set(sku, set);
      }
    }

    const orphanPages = pages
      .filter((p) => pages.length > 1 && (inboundCounts.get(p.slug) ?? 0) === 0 && p.wikilinks.length === 0)
      .map((p) => p.slug)
      .sort();

    const contradictions: Array<Record<string, unknown>> = [];
    for (const [sku, claimSet] of warrantyClaims.entries()) {
      const pairs = [...claimSet].map((s) => s.split("\0") as [string, string]);
      const distinctYears = [...new Set(pairs.map(([y]) => y))].sort();
      if (distinctYears.length > 1) {
        contradictions.push({
          entity: sku,
          field: "warranty_years",
          conflicting_values: distinctYears,
          pages: [...new Set(pairs.map(([, sl]) => sl))].sort(),
        });
      }
    }

    return {
      total_pages: pages.length,
      broken_links: brokenLinks,
      orphan_pages: orphanPages,
      oversized_pages: oversizedPages,
      contradictions,
      healthy: brokenLinks.length === 0 && oversizedPages.length === 0 && contradictions.length === 0,
    };
  }

  public async buildDocmap(
    ctx: RequestContext,
    options: { damping?: number; iterations?: number } = {},
  ): Promise<Record<string, unknown>> {
    const damping = options.damping ?? 0.85;
    const iterations = options.iterations ?? 15;
    const pages = [...this.pages.values()].filter(
      (p) => p.tenant_id === ctx.tenant_id && ctx.canAccessRoles(p.acl_roles),
    );
    if (pages.length === 0) {
      return { nodes: [] };
    }

    const slugs = pages.map((p) => p.slug).sort();
    const bySlug = new Map(pages.map((p) => [p.slug, p]));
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
      .map((s) => ({
        slug: s,
        doc_id: bySlug.get(s)!.doc_id,
        title: bySlug.get(s)!.title,
        pagerank: Number((ranks.get(s) ?? 0).toFixed(6)),
        out_links: outbound.get(s) ?? [],
        aliases: bySlug.get(s)!.aliases.slice(0, 6),
      }))
      .sort((a, b) => b.pagerank - a.pagerank);

    return { nodes };
  }
}
