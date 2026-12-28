/**
 * Multi-View Compilation (RAGFlow 5 views), Semantic Dedup Allowlist & Codex Anti-ASI06 Pollution Gate.
 */

import fsp from "node:fs/promises";

import YAML from "yaml";

import { MeowWikiError } from "../domain/errors.js";
import type { WikiPageRecord } from "./models.js";
import { normalizeMermaidSyntax } from "./write-guards.js";

export type WikiViewKind = "mindmap" | "timeline" | "cards" | "claims" | "index_tree";

export const WIKI_VIEW_KINDS: readonly WikiViewKind[] = [
  "mindmap",
  "timeline",
  "cards",
  "claims",
  "index_tree",
];

const CLAIM_BULLET_RE = /^-\s+(.{12,240})$/;

export class PollutedSessionWritebackError extends MeowWikiError {
  public override readonly code = "WIKI_POLLUTED_SESSION_DENY";

  public constructor(reason: string) {
    super(`Wiki write-back denied (ASI06 anti-poisoning gate): ${reason}`, {
      safePublicMessage: "Wiki write-back denied by session hygiene policy.",
    });
  }
}

export function assertCleanWritebackSession(options: {
  threadPolluted: boolean;
  verifierPassed: boolean;
  origin?: string;
}): void {
  const origin = options.origin ?? "external_agent";
  if (options.threadPolluted) {
    throw new PollutedSessionWritebackError(
      `Session from '${origin}' is marked thread_polluted=true (touched untrusted content/injection).`,
    );
  }
  if (!options.verifierPassed) {
    throw new PollutedSessionWritebackError(
      `Session from '${origin}' has verifier_passed=false; only verified learnings may propose Wiki updates.`,
    );
  }
}

export class NotDuplicatesAllowlist {
  private readonly pairs = new Set<string>();

  public constructor(initialPairs: ReadonlyArray<readonly [string, string]> = []) {
    for (const [a, b] of initialPairs) {
      this.markNotDuplicate(a, b);
    }
  }

  private static norm(slugA: string, slugB: string): string {
    const a = slugA.trim().replace(/^\/+|\/+$/g, "");
    const b = slugB.trim().replace(/^\/+|\/+$/g, "");
    return a <= b ? `${a}\0${b}` : `${b}\0${a}`;
  }

  public markNotDuplicate(slugA: string, slugB: string): void {
    const a = slugA.trim();
    const b = slugB.trim();
    if (a && b && a !== b) {
      this.pairs.add(NotDuplicatesAllowlist.norm(a, b));
    }
  }

  public addPair(slugA: string, slugB: string): void {
    this.markNotDuplicate(slugA, slugB);
  }

  public isAllowedDistinct(slugA: string, slugB: string): boolean {
    return this.pairs.has(NotDuplicatesAllowlist.norm(slugA, slugB));
  }

  public isAllowed(slugA: string, slugB: string): boolean {
    return this.isAllowedDistinct(slugA, slugB);
  }

  public get size(): number {
    return this.pairs.size;
  }

  public filterCandidates(pairs: ReadonlyArray<readonly [string, string]>): Array<[string, string]> {
    return pairs
      .filter(([a, b]) => !this.isAllowedDistinct(a, b))
      .map(([a, b]) => [a, b]);
  }

  public static fromYaml(rawYaml: string): NotDuplicatesAllowlist {
    const allowlist = new NotDuplicatesAllowlist();
    if (!rawYaml.trim()) {
      return allowlist;
    }
    const parsed: unknown = YAML.parse(rawYaml, { maxAliasCount: 0 });
    if (!parsed || typeof parsed !== "object") {
      return allowlist;
    }
    const pairsRaw = Array.isArray(parsed)
      ? parsed
      : (parsed as Record<string, unknown>)["pairs"] ??
        (parsed as Record<string, unknown>)["not_duplicates"];
    if (!Array.isArray(pairsRaw)) {
      return allowlist;
    }
    for (const item of pairsRaw) {
      if (Array.isArray(item) && item.length >= 2) {
        const a = String(item[0] ?? "").trim();
        const b = String(item[1] ?? "").trim();
        if (a && b) allowlist.markNotDuplicate(a, b);
      } else if (item && typeof item === "object") {
        const obj = item as Record<string, unknown>;
        const a = String(obj["a"] ?? obj["slug_a"] ?? "").trim();
        const b = String(obj["b"] ?? obj["slug_b"] ?? "").trim();
        if (a && b) allowlist.markNotDuplicate(a, b);
      }
    }
    return allowlist;
  }

  public static async fromFile(filePath: string): Promise<NotDuplicatesAllowlist> {
    try {
      const content = await fsp.readFile(filePath, "utf8");
      return NotDuplicatesAllowlist.fromYaml(content);
    } catch {
      return new NotDuplicatesAllowlist();
    }
  }
}

export class WikiMultiViewCompiler {
  public compileView(options: {
    viewKind: WikiViewKind;
    pages: readonly WikiPageRecord[];
  }): Record<string, unknown> {
    const { viewKind, pages } = options;

    if (viewKind === "mindmap") {
      const lines = ["```mermaid", "flowchart LR", '  ROOT["MeowWiki Knowledge Graph"]'];
      for (let idx = 0; idx < Math.min(pages.length, 30); idx += 1) {
        const p = pages[idx]!;
        const safeTitle = p.frontmatter.title.replaceAll('"', "'");
        lines.push(`  ROOT --> P${idx}["${safeTitle} (${p.frontmatter.type})"]`);
      }
      lines.push("```");
      return {
        view: "mindmap",
        page_count: pages.length,
        markdown: normalizeMermaidSyntax(lines.join("\n")),
      };
    }

    if (viewKind === "timeline") {
      const ordered = [...pages].sort(
        (a, b) => a.frontmatter.updated_at.getTime() - b.frontmatter.updated_at.getTime(),
      );
      const events = ordered.map((p) => ({
        updated_at: p.frontmatter.updated_at.toISOString(),
        slug: p.frontmatter.slug,
        title: p.frontmatter.title,
        version: p.frontmatter.version,
        status: p.frontmatter.status,
      }));
      return { view: "timeline", event_count: events.length, events };
    }

    if (viewKind === "cards") {
      const cards = pages.map((p) => ({
        slug: p.frontmatter.slug,
        question: `核心要点：${p.frontmatter.title}？`,
        answer: p.frontmatter.summary || p.body.slice(0, 200),
        tags: [...p.frontmatter.tags],
      }));
      return { view: "cards", card_count: cards.length, cards };
    }

    if (viewKind === "claims") {
      const claims: Array<Record<string, unknown>> = [];
      for (const p of pages) {
        for (const ln of p.body.split(/\r?\n/)) {
          const match = CLAIM_BULLET_RE.exec(ln.trim());
          if (match) {
            claims.push({
              slug: p.frontmatter.slug,
              claim: (match[1] ?? "").trim(),
              sources: [...p.frontmatter.sources],
              status: p.frontmatter.status,
            });
          }
        }
      }
      return { view: "claims", claim_count: claims.length, claims };
    }

    const byType: Record<string, Array<{ slug: string; title: string; summary: string }>> = {};
    for (const p of pages) {
      const arr = byType[p.frontmatter.type] ?? [];
      arr.push({
        slug: p.frontmatter.slug,
        title: p.frontmatter.title,
        summary: p.frontmatter.summary,
      });
      byType[p.frontmatter.type] = arr;
    }
    return { view: "index_tree", domains: byType, total_pages: pages.length };
  }
}
