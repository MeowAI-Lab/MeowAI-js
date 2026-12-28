/**
 * Dual-Layer Wiki Health Linter (3-Part Prompt Formula), Semantic Linter,
 * Not-Duplicates Allowlist, Vault Disk Integrity Linter, AutoFix & `sweepReviews`.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import { getCloseMatches } from "./difflib.js";
import { deriveConservativeCallerAcl, intersectAclRoleSets } from "./ingest.js";
import {
  type WikiPageRecord,
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
  extractWikilinks,
} from "./models.js";
import { NotDuplicatesAllowlist } from "./multi-view.js";
import { resolveWithinRoot } from "./raw-store.js";
import type { SQLiteWikiStore } from "./store.js";

const WARRANTY_CLAIM_RE = /([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保/g;
const GENERIC_NUMERIC_SPEC_RE =
  /(?:^|[\s\-*•|])([A-Za-z][A-Za-z0-9_-]{1,31}|[\u4e00-\u9fff]{2,12})\s*[:：=]\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|seconds|min|m|h|hours|days|天|年|小时|分钟|秒|kb|mb|gb|tb|%|req\/s|qps|rps|rpm|w|kw|v|mv|a|ma|hz|khz|mhz|ghz)?(?=$|[\s,，。；;|)])/gim;
const IGNORED_INDEX_SLUGS: ReadonlySet<string> = new Set([
  "index",
  "overview",
  "log",
  "_dashboard",
]);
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

export interface SemanticLinterProtocol {
  lintSemantic(
    ctx: RequestContext,
    pages: readonly WikiPageRecord[],
  ): Promise<WikiLintIssue[]> | WikiLintIssue[];
}

function tokenizeForJaccard(text: string): Set<string> {
  const lowered = text.toLowerCase();
  const tokens = new Set<string>();
  for (const m of lowered.matchAll(/[a-z0-9]+/g)) {
    if (m[0].length >= 2) {
      tokens.add(m[0]);
    }
  }
  for (const m of lowered.matchAll(/[\u4e00-\u9fff]+/g)) {
    const run = m[0];
    if (run.length === 1) {
      tokens.add(run);
    } else {
      for (let i = 0; i < run.length - 1; i += 1) {
        tokens.add(run.slice(i, i + 2));
      }
    }
  }
  return tokens;
}

function jaccardSimilarity(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let inter = 0;
  for (const tok of a) {
    if (b.has(tok)) inter += 1;
  }
  const union = a.size + b.size - inter;
  return union === 0 ? 0 : inter / union;
}

function extractGenericNumericSpecs(body: string): Map<string, Set<string>> {
  const specs = new Map<string, Set<string>>();
  for (const line of body.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("```")) {
      continue;
    }
    for (const match of trimmed.matchAll(GENERIC_NUMERIC_SPEC_RE)) {
      const rawKey = (match[1] ?? "").trim().toLowerCase();
      const numVal = (match[2] ?? "").trim();
      const unit = (match[3] ?? "").trim().toLowerCase();
      if (!rawKey || !numVal) continue;
      // Skip common non-spec metadata keys
      if (rawKey === "version" || rawKey === "line" || rawKey === "l" || rawKey === "step") {
        continue;
      }
      const normalizedVal = `${numVal}${unit ? ` ${unit}` : ""}`;
      const set = specs.get(rawKey) ?? new Set<string>();
      set.add(normalizedVal);
      specs.set(rawKey, set);
    }
  }
  return specs;
}

export class DefaultSemanticLinter implements SemanticLinterProtocol {
  private readonly jaccardThreshold: number;
  private readonly allowlist: NotDuplicatesAllowlist;

  public constructor(
    options: {
      jaccardThreshold?: number;
      allowlist?: NotDuplicatesAllowlist | null;
    } = {},
  ) {
    this.jaccardThreshold = options.jaccardThreshold ?? 0.65;
    this.allowlist = options.allowlist ?? new NotDuplicatesAllowlist();
  }

  public lintSemantic(
    _ctx: RequestContext,
    pages: readonly WikiPageRecord[],
  ): WikiLintIssue[] {
    const issues: WikiLintIssue[] = [];
    const activePages = pages.filter((p) => p.frontmatter.status !== "superseded");

    // 1. Same-tag generic numeric/spec conflict detection
    // Exclude raw `source` pages (which summarize multiple entities) and avoid
    // false-positive conflicts between two distinct SKU/error entities.
    const distinctEntityId = (p: WikiPageRecord): string | null => {
      if (p.frontmatter.type !== "entity") return null;
      const m = /\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)\b/.exec(
        `${p.frontmatter.title} ${p.frontmatter.aliases.join(" ")}`,
      );
      return m ? m[0] : p.frontmatter.slug;
    };

    const byTag = new Map<string, WikiPageRecord[]>();
    for (const p of activePages) {
      if (p.frontmatter.type === "source") continue;
      for (const rawTag of p.frontmatter.tags) {
        const tag = rawTag.trim().toLowerCase();
        if (!tag || tag === "general" || tag === "synthesis" || tag === "file-back") {
          continue;
        }
        const arr = byTag.get(tag) ?? [];
        arr.push(p);
        byTag.set(tag, arr);
      }
    }

    const reportedNumericConflicts = new Set<string>();
    for (const [tag, group] of byTag.entries()) {
      if (group.length < 2) continue;
      const specByKey = new Map<string, Array<{ page: WikiPageRecord; value: string }>>();
      for (const p of group) {
        const specs = extractGenericNumericSpecs(p.body);
        for (const [specKey, values] of specs.entries()) {
          const arr = specByKey.get(specKey) ?? [];
          for (const val of values) {
            arr.push({ page: p, value: val });
          }
          specByKey.set(specKey, arr);
        }
      }
      for (const [specKey, entries] of specByKey.entries()) {
        // Filter out pairs where every conflicting entry belongs to a distinct SKU entity
        const nonEntityCount = entries.filter((e) => distinctEntityId(e.page) === null).length;
        const distinctEntityIds = new Set(
          entries.map((e) => distinctEntityId(e.page)).filter((id): id is string => id !== null),
        );
        if (nonEntityCount === 0 && distinctEntityIds.size >= 2) {
          continue;
        }
        const distinctSlugs = [...new Set(entries.map((e) => e.page.frontmatter.slug))].sort();
        const distinctValues = [...new Set(entries.map((e) => e.value))].sort();
        if (distinctSlugs.length >= 2 && distinctValues.length >= 2) {
          const dedupeKey = `${specKey}\0${distinctSlugs.join(",")}`;
          if (reportedNumericConflicts.has(dedupeKey)) continue;
          reportedNumericConflicts.add(dedupeKey);
          issues.push(
            createWikiLintIssue({
              code: "SEMANTIC_NUMERIC_CONFLICT",
              severity: "HIGH",
              slug: distinctSlugs[0]!,
              affected_slugs: distinctSlugs,
              target: `${tag}:${specKey}`,
              violation: `Tag '${tag}' pages ${JSON.stringify(distinctSlugs)} state conflicting values for '${specKey}': ${JSON.stringify(distinctValues)}.`,
              fix: `Verify authoritative raw/ sources for '${specKey}', supersede outdated pages, or mark contested.`,
              doc_ref: "SCHEMA.md §3",
            }),
          );
        }
      }
    }

    // 2. Title / alias Jaccard near-duplicate merge suggestions
    const tokenMaps = activePages.map((p) => ({
      page: p,
      tokens: tokenizeForJaccard(`${p.frontmatter.title} ${p.frontmatter.aliases.join(" ")}`),
    }));

    for (let i = 0; i < tokenMaps.length; i += 1) {
      const left = tokenMaps[i]!;
      for (let j = i + 1; j < tokenMaps.length; j += 1) {
        const right = tokenMaps[j]!;
        const slugA = left.page.frontmatter.slug;
        const slugB = right.page.frontmatter.slug;
        if (this.allowlist.isAllowed(slugA, slugB)) {
          continue;
        }
        // Only compare pages of the same type to avoid noisy source vs entity pairings
        if (left.page.frontmatter.type !== right.page.frontmatter.type) {
          continue;
        }
        const sim = jaccardSimilarity(left.tokens, right.tokens);
        if (sim >= this.jaccardThreshold) {
          const pair = [slugA, slugB].sort();
          issues.push(
            createWikiLintIssue({
              code: "NEAR_DUPLICATE_PAGES",
              severity: "LOW",
              slug: pair[0]!,
              affected_slugs: pair,
              target: pair[1]!,
              violation: `Pages '${pair[0]}' and '${pair[1]}' have high title/alias Jaccard similarity (${sim.toFixed(2)} >= ${this.jaccardThreshold}).`,
              fix: `Merge duplicate content and supersede the redundant page, or add [${JSON.stringify(pair[0])}, ${JSON.stringify(pair[1])}] to wiki/.not-duplicates.yaml.`,
              doc_ref: "SCHEMA.md §2",
            }),
          );
        }
      }
    }

    return issues;
  }
}

export interface VaultDiskLintReport {
  healthy: boolean;
  vault_dir: string;
  disk_slugs: string[];
  indexed_slugs: string[];
  unindexed_disk_slugs: string[];
  missing_disk_slugs: string[];
  manifest_checked: number;
  manifest_tampered: string[];
  issues: WikiLintIssue[];
}

async function walkDiskMarkdown(dir: string): Promise<string[]> {
  const out: string[] = [];
  let entries;
  try {
    entries = await fsp.readdir(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...(await walkDiskMarkdown(full)));
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      out.push(full);
    }
  }
  return out;
}

export async function lintVaultDisk(vaultDir: string): Promise<VaultDiskLintReport> {
  const root = await fsp.realpath(path.resolve(vaultDir));
  const wikiRoot = resolveWithinRoot(root, "wiki");
  const issues: WikiLintIssue[] = [];

  // 1. Collect disk markdown slugs under wiki/
  const diskFiles = await walkDiskMarkdown(wikiRoot);
  const diskSlugSet = new Set<string>();
  for (const filePath of diskFiles) {
    const rel = path.relative(wikiRoot, filePath).split(path.sep).join("/");
    if (
      rel === "index.md" ||
      rel === "overview.md" ||
      rel === "log.md" ||
      rel === "_dashboard.md" ||
      rel.startsWith("sub-index/")
    ) {
      continue;
    }
    diskSlugSet.add(rel.replace(/\.md$/, ""));
  }

  // 2. Parse wiki/index.md (and referenced sub-index/*.md if degraded)
  const indexedSlugSet = new Set<string>();
  const indexPath = resolveWithinRoot(root, "wiki/index.md");
  try {
    const indexMd = await fsp.readFile(indexPath, "utf8");
    const links = extractWikilinks(indexMd);
    for (const link of links) {
      if (link.startsWith("sub-index/")) {
        const subPath = resolveWithinRoot(root, `wiki/${link}.md`);
        try {
          const subMd = await fsp.readFile(subPath, "utf8");
          for (const subLink of extractWikilinks(subMd)) {
            if (!subLink.startsWith("sub-index/")) {
              indexedSlugSet.add(subLink);
            }
          }
        } catch {
          issues.push(
            createWikiLintIssue({
              code: "MISSING_SUB_INDEX_ON_DISK",
              severity: "HIGH",
              slug: link,
              violation: `wiki/index.md references '[[${link}]]' which does not exist on disk.`,
              fix: `Run rebuild-subindex or exportVault to regenerate wiki/${link}.md.`,
              doc_ref: "SCHEMA.md §2",
            }),
          );
        }
      } else {
        indexedSlugSet.add(link);
      }
    }
  } catch {
    issues.push(
      createWikiLintIssue({
        code: "MISSING_INDEX_MD",
        severity: "HIGH",
        slug: "index",
        violation: "wiki/index.md is missing from vault directory.",
        fix: "Run exportVault or rebuild-subindex to regenerate wiki/index.md.",
        doc_ref: "SCHEMA.md §2",
      }),
    );
  }

  const unindexedDiskSlugs = [...diskSlugSet].filter((s) => !indexedSlugSet.has(s)).sort();
  const missingDiskSlugs = [...indexedSlugSet].filter((s) => !diskSlugSet.has(s)).sort();

  for (const slug of unindexedDiskSlugs) {
    issues.push(
      createWikiLintIssue({
        code: "DISK_UNINDEXED_PAGE",
        severity: "MEDIUM",
        slug,
        violation: `Disk page 'wiki/${slug}.md' is not listed in wiki/index.md.`,
        fix: `Re-index '${slug}' into wiki/index.md (or remove stale file).`,
        doc_ref: "SCHEMA.md §2",
      }),
    );
  }
  for (const slug of missingDiskSlugs) {
    issues.push(
      createWikiLintIssue({
        code: "INDEX_MISSING_DISK_PAGE",
        severity: "HIGH",
        slug,
        violation: `wiki/index.md references '[[${slug}]]', but 'wiki/${slug}.md' is missing on disk.`,
        fix: `Restore 'wiki/${slug}.md' or regenerate wiki/index.md.`,
        doc_ref: "SCHEMA.md §2",
      }),
    );
  }

  // 3. Verify raw/manifest.jsonl SHA-256 tamper integrity
  let manifestChecked = 0;
  const manifestTampered: string[] = [];
  const manifestPath = resolveWithinRoot(root, "raw/manifest.jsonl");
  try {
    const manifestRaw = await fsp.readFile(manifestPath, "utf8");
    const lines = manifestRaw.split(/\r?\n/).filter((ln) => ln.trim().length > 0);
    for (let idx = 0; idx < lines.length; idx += 1) {
      let entry: Record<string, unknown>;
      try {
        entry = JSON.parse(lines[idx]!) as Record<string, unknown>;
      } catch {
        manifestTampered.push(`manifest.jsonl#L${idx + 1}`);
        issues.push(
          createWikiLintIssue({
            code: "RAW_MANIFEST_CORRUPT",
            severity: "HIGH",
            slug: "raw/manifest.jsonl",
            violation: `Malformed JSONL entry at raw/manifest.jsonl line ${idx + 1}.`,
            fix: "Restore raw/manifest.jsonl from trusted backup or re-export vault.",
            doc_ref: "SCHEMA.md §1",
          }),
        );
        continue;
      }
      const relPath = String(entry["rel_path"] ?? "").trim();
      const expectedSha = String(entry["sha256"] ?? "").trim().toLowerCase();
      if (!relPath || !expectedSha) {
        continue;
      }
      manifestChecked += 1;
      try {
        const filePath = resolveWithinRoot(root, relPath);
        const buf = await fsp.readFile(filePath);
        const actualSha = crypto.createHash("sha256").update(buf).digest("hex");
        if (actualSha !== expectedSha) {
          manifestTampered.push(relPath);
          issues.push(
            createWikiLintIssue({
              code: "RAW_MANIFEST_SHA256_MISMATCH",
              severity: "HIGH",
              slug: relPath,
              target: expectedSha,
              violation: `Immutable raw file '${relPath}' failed SHA-256 verification (expected ${expectedSha.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`,
              fix: `Restore immutable '${relPath}' from primary source; never mutate raw/ files.`,
              doc_ref: "SCHEMA.md §1",
            }),
          );
        }
      } catch {
        manifestTampered.push(relPath);
        issues.push(
          createWikiLintIssue({
            code: "RAW_MANIFEST_FILE_MISSING",
            severity: "HIGH",
            slug: relPath,
            target: expectedSha,
            violation: `File '${relPath}' listed in raw/manifest.jsonl is missing or unreadable.`,
            fix: `Restore '${relPath}' under raw/ to match manifest integrity ledger.`,
            doc_ref: "SCHEMA.md §1",
          }),
        );
      }
    }
  } catch {
    // raw/manifest.jsonl is optional if vault was not created with manifest
  }

  const healthy =
    issues.every((iss) => iss.severity !== "HIGH") &&
    unindexedDiskSlugs.length === 0 &&
    missingDiskSlugs.length === 0 &&
    manifestTampered.length === 0;

  return {
    healthy,
    vault_dir: root,
    disk_slugs: [...diskSlugSet].sort(),
    indexed_slugs: [...indexedSlugSet].sort(),
    unindexed_disk_slugs: unindexedDiskSlugs,
    missing_disk_slugs: missingDiskSlugs,
    manifest_checked: manifestChecked,
    manifest_tampered: manifestTampered,
    issues,
  };
}

export class WikiLinter {
  private readonly store: SQLiteWikiStore;
  private readonly maxLines: number;
  private readonly staleDays: number;
  private readonly semanticLinter: SemanticLinterProtocol | null;

  public constructor(
    store: SQLiteWikiStore,
    options: {
      maxLinesPerPage?: number;
      staleDays?: number;
      semanticLinter?: SemanticLinterProtocol | null;
      notDuplicatesAllowlist?: NotDuplicatesAllowlist | null;
    } = {},
  ) {
    this.store = store;
    this.maxLines = options.maxLinesPerPage ?? 400;
    this.staleDays = options.staleDays ?? 90;
    this.semanticLinter =
      options.semanticLinter !== undefined
        ? options.semanticLinter
        : new DefaultSemanticLinter({ allowlist: options.notDuplicatesAllowlist ?? null });
  }

  public async lintVaultDisk(vaultDir: string): Promise<VaultDiskLintReport> {
    return lintVaultDisk(vaultDir);
  }

  public async runLint(
    ctx: RequestContext,
    options: { now?: Date | null; includeSemantic?: boolean } = {},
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

    // 6. Orphan page check (strictly inbound from OTHER content pages — excludes index.md & self-loops!)
    const orphanSlugs: string[] = [];
    if (contentPages.length > 1) {
      for (const page of contentPages) {
        const slug = page.frontmatter.slug;
        const hasValidOut = page.wikilinks.some((t) => t !== slug && knownSlugs.has(t));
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

    // 8. Pluggable Semantic Linter (Wave 5)
    if (this.semanticLinter !== null && (options.includeSemantic ?? true)) {
      const semanticIssues = await this.semanticLinter.lintSemantic(ctx, contentPages);
      for (const sIssue of semanticIssues) {
        issues.push(sIssue);
        if (sIssue.code === "SEMANTIC_NUMERIC_CONFLICT") {
          contradictionCount += 1;
        }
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
        try {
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
          // Skip invalid wikilink targets rather than aborting batch autofix
          if (err instanceof Error && err.name === "ZodError") {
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
      else if (
        issue.code === "CROSS_PAGE_CONTRADICTION" ||
        issue.code === "SEMANTIC_NUMERIC_CONFLICT"
      ) {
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
