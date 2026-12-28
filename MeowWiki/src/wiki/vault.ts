/**
 * Bidirectional Obsidian-Compatible Markdown Vault Exporter & Importer.
 */

import crypto from "node:crypto";
import fsp from "node:fs/promises";
import path from "node:path";

import type { RequestContext } from "../domain/context.js";
import { OptimisticLockConflictError, TenantAccessDeniedError } from "../domain/errors.js";
import { requireWikiWriter } from "../transports/auth.js";
import {
  createWikiLogEntry,
  createWikiPageRecord,
  parseWikiMarkdown,
} from "./models.js";
import {
  isSensitiveOrExcludedPath,
  resolveWithinRoot,
  safeUtf8Filename,
} from "./raw-store.js";
import type { SQLiteWikiStore } from "./store.js";

export const DEFAULT_WIKI_SCHEMA_MD = `# MeowWiki Enterprise LLM Wiki Constitution (\`SCHEMA.md\`)

1. \`raw/\` is strictly READ-ONLY immutable primary evidence; automated agents MUST NEVER modify or delete files under \`raw/\`.
2. Every compiled page under \`wiki/\` MUST declare valid YAML Frontmatter (\`id\`, \`slug\`, \`title\`, \`type\`, \`aliases\`, \`tags\`, \`status\`, \`confidence\`, \`sources\`, \`tenant_id\`, \`acl_roles\`, \`version\`).
3. Facts from primary sources MUST carry \`[src: raw/...]\`; cross-document extrapolations MUST carry \`[inferred]\`; unresolved items go to \`## Open Questions\` with \`[open-question]\`.
4. Sections wrapped in \`<!-- human-locked: start --> ... <!-- human-locked: end -->\` are human-owned and CANNOT be altered by automated agents.
5. Keep every compiled Wiki page <= 400 lines; split oversized topics into hub + atomic sub-pages linked via \`[[wikilinks]]\`.
`;

export const _GENERATED_ROOT_FILES: ReadonlySet<string> = new Set([
  "index.md",
  "overview.md",
  "log.md",
  "_dashboard.md",
]);

export function renderObsidianDashboardMd(tenantId: string): string {
  return `# MeowWiki Governance Dashboard (\`${tenantId}\`)

> Auto-generated Obsidian Dataview dashboard. Do not edit manually; excluded from reverse human-edit import.

## Contested / Conflict Pages (\`status = contested\`)
\`\`\`dataview
TABLE title, version, updated_at, sources
FROM "wiki"
WHERE status = "contested"
SORT updated_at DESC
\`\`\`

## Draft / Pending Review Pages (\`status = draft\`)
\`\`\`dataview
TABLE title, confidence, updated_at
FROM "wiki"
WHERE status = "draft"
SORT updated_at DESC
\`\`\`

## Superseded / Archived Pages (\`status = superseded\`)
\`\`\`dataview
TABLE title, valid_to, updated_at
FROM "wiki"
WHERE status = "superseded"
SORT valid_to DESC
\`\`\`

## Stale Pages (> 90 days since \`last_verified\`)
\`\`\`dataview
TABLE title, status, last_verified
FROM "wiki"
WHERE last_verified < date(today) - dur(90 days) AND status != "superseded"
SORT last_verified ASC
\`\`\`
`;
}

async function pathExists(target: string): Promise<boolean> {
  try {
    await fsp.access(target);
    return true;
  } catch {
    return false;
  }
}

async function atomicWriteText(targetPath: string, content: string): Promise<void> {
  const parent = path.dirname(targetPath);
  await fsp.mkdir(parent, { recursive: true });
  const tmpName = path.join(parent, `.tmp_wiki_${crypto.randomBytes(6).toString("hex")}`);
  let fh: fsp.FileHandle | null = null;
  try {
    fh = await fsp.open(tmpName, "w");
    await fh.writeFile(content, "utf8");
    await fh.sync();
    await fh.close();
    fh = null;
    await fsp.rename(tmpName, targetPath);
  } catch (err) {
    if (fh !== null) {
      try {
        await fh.close();
      } catch {
        // ignore close error
      }
    }
    await fsp.unlink(tmpName).catch(() => undefined);
    throw err;
  }
}

async function walkMarkdownFiles(dir: string): Promise<string[]> {
  const results: string[] = [];
  if (!(await pathExists(dir))) {
    return results;
  }
  const entries = await fsp.readdir(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await walkMarkdownFiles(full)));
    } else if (entry.isFile() || entry.isSymbolicLink()) {
      if (entry.name.endsWith(".md")) {
        results.push(full);
      }
    }
  }
  return results;
}

export class ObsidianVaultSync {
  private readonly store: SQLiteWikiStore;

  public constructor(store: SQLiteWikiStore) {
    this.store = store;
  }

  public async exportVault(
    ctx: RequestContext,
    vaultDir: string,
    options: { schemaMd?: string } = {},
  ): Promise<Record<string, unknown>> {
    const schemaMd = options.schemaMd ?? DEFAULT_WIKI_SCHEMA_MD;
    const sources = await this.store.listRawSources(ctx);
    const pages = await this.store.listPages(ctx);
    const indexMd = await this.store.renderIndexMd(ctx);
    const logMd = await this.store.renderLogMd(ctx);

    const domainSet = new Set<string>();
    for (const p of pages) {
      if (p.frontmatter.slug.includes("/")) {
        domainSet.add(p.frontmatter.slug.split("/", 1)[0]!);
      }
    }
    const domains = [...domainSet].sort();
    const subIndexes = new Map<string, string>();
    for (const dom of domains) {
      subIndexes.set(dom, await this.store.renderSubIndexMd(ctx, dom));
    }

    const root = path.resolve(vaultDir);
    await fsp.mkdir(root, { recursive: true });
    const realRoot = await fsp.realpath(root);

    await atomicWriteText(resolveWithinRoot(realRoot, "SCHEMA.md"), schemaMd);
    await atomicWriteText(resolveWithinRoot(realRoot, "wiki/index.md"), indexMd);
    await atomicWriteText(resolveWithinRoot(realRoot, "wiki/log.md"), logMd);
    await atomicWriteText(
      resolveWithinRoot(realRoot, "wiki/_dashboard.md"),
      renderObsidianDashboardMd(ctx.tenant_id),
    );

    for (const [dom, content] of subIndexes.entries()) {
      await atomicWriteText(resolveWithinRoot(realRoot, `wiki/sub-index/${dom}.md`), content);
    }

    let rawWritten = 0;
    const manifestLines: string[] = [];
    const exportedAt = new Date().toISOString();
    for (const src of sources) {
      const fname = safeUtf8Filename(src.source_id, { suffix: ".md" });
      const relRawPath = `raw/sources/${fname}`;
      const target = resolveWithinRoot(realRoot, relRawPath);
      await atomicWriteText(target, src.content);
      const rawBytes = Buffer.from(src.content, "utf8");
      manifestLines.push(
        JSON.stringify({
          rel_path: relRawPath,
          source_id: src.source_id,
          sha256: crypto.createHash("sha256").update(rawBytes).digest("hex"),
          bytes: rawBytes.length,
          kind: "source",
          recorded_at: exportedAt,
        }),
      );
      rawWritten += 1;
    }
    await atomicWriteText(
      resolveWithinRoot(realRoot, "raw/manifest.jsonl"),
      manifestLines.length > 0 ? `${manifestLines.join("\n")}\n` : "",
    );

    let pagesWritten = 0;
    for (const page of pages) {
      const rel = `wiki/${page.frontmatter.slug.replace(/^\/+|\/+$/g, "")}.md`;
      const target = resolveWithinRoot(realRoot, rel);
      await atomicWriteText(target, page.markdown);
      pagesWritten += 1;
    }

    return {
      vault_dir: realRoot,
      raw_sources_exported: rawWritten,
      wiki_pages_exported: pagesWritten,
      sub_indexes_exported: subIndexes.size,
      dashboard_exported: true,
      manifest_entries: manifestLines.length,
    };
  }

  public async importHumanEdits(
    ctx: RequestContext,
    vaultDir: string,
  ): Promise<{ imported_count: number; imported_slugs: string[]; skipped_unchanged: number }> {
    requireWikiWriter(ctx);
    const isAdmin = ctx.acl_roles.has("admin");
    const root = (await pathExists(vaultDir))
      ? await fsp.realpath(vaultDir)
      : path.resolve(vaultDir);
    const wikiRoot = resolveWithinRoot(root, "wiki");
    const scanned: Array<[string, string]> = [];

    if (await pathExists(wikiRoot)) {
      for (const filePath of await walkMarkdownFiles(wikiRoot)) {
        const relFromVault = path.relative(root, filePath).split(path.sep).join("/");
        const relFromWiki = path.relative(wikiRoot, filePath).split(path.sep).join("/");
        if (_GENERATED_ROOT_FILES.has(relFromWiki) || relFromWiki.startsWith("sub-index/")) {
          continue;
        }
        if (isSensitiveOrExcludedPath(relFromVault)) {
          continue;
        }
        resolveWithinRoot(root, relFromVault);
        scanned.push([relFromWiki, await fsp.readFile(filePath, "utf8")]);
      }
    }

    const importedSlugs: string[] = [];
    const importedAclSets: Set<string>[] = [];
    let skippedUnchanged = 0;

    for (const [, rawMd] of scanned) {
      const [fm, body] = parseWikiMarkdown(rawMd);
      if (fm.tenant_id !== ctx.tenant_id) {
        continue;
      }
      if (!ctx.canAccessRoles(new Set(fm.acl_roles))) {
        continue;
      }

      const existing = await this.store.getPage(ctx, fm.slug);
      const sameArr = (a: readonly string[], b: readonly string[]): boolean =>
        a.length === b.length && a.every((v, idx) => v === b[idx]);
      if (
        existing !== null &&
        existing.body.trim() === body.trim() &&
        existing.frontmatter.title === fm.title &&
        existing.frontmatter.type === fm.type &&
        existing.frontmatter.summary === fm.summary &&
        existing.frontmatter.status === fm.status &&
        existing.frontmatter.confidence === fm.confidence &&
        existing.frontmatter.locked_by_human === fm.locked_by_human &&
        sameArr([...existing.frontmatter.tags].sort(), [...fm.tags].sort()) &&
        sameArr([...existing.frontmatter.aliases].sort(), [...fm.aliases].sort()) &&
        sameArr([...existing.frontmatter.sources].sort(), [...fm.sources].sort()) &&
        sameArr([...existing.frontmatter.acl_roles].sort(), [...fm.acl_roles].sort())
      ) {
        skippedUnchanged += 1;
        continue;
      }

      if (existing !== null && !isAdmin) {
        if (existing.frontmatter.locked_by_human && !fm.locked_by_human) {
          throw new OptimisticLockConflictError(
            `Non-admin caller cannot unlock locked_by_human on wiki page '${fm.slug}'.`,
          );
        }
        const existingRoles = new Set(existing.frontmatter.acl_roles);
        const candidateRoles = new Set(fm.acl_roles);
        if (!existingRoles.has("public") && candidateRoles.has("public")) {
          throw new TenantAccessDeniedError(
            `Non-admin caller cannot downgrade restricted wiki page '${fm.slug}' ACL to public.`,
          );
        }
        if (!existingRoles.has("public")) {
          for (const r of candidateRoles) {
            if (!existingRoles.has(r)) {
              throw new TenantAccessDeniedError(
                `Non-admin caller cannot widen wiki page '${fm.slug}' ACL with role '${r}'.`,
              );
            }
          }
        }
      }

      const rec = createWikiPageRecord({ frontmatter: fm, body });
      const saved = await this.store.savePage(rec, {
        reason: "human_obsidian_vault_import",
        authorId: ctx.user_id,
        allowHumanOverride: isAdmin,
        callerCtx: ctx,
      });
      importedSlugs.push(saved.frontmatter.slug);
      importedAclSets.push(new Set(saved.frontmatter.acl_roles));
    }

    if (importedSlugs.length > 0) {
      let restrictedIntersection: Set<string> | null = null;
      for (const s of importedAclSets) {
        if (s.has("public")) continue;
        if (restrictedIntersection === null) {
          restrictedIntersection = new Set<string>(s);
        } else {
          const next = new Set<string>();
          for (const r of restrictedIntersection) {
            if (s.has(r)) next.add(r);
          }
          restrictedIntersection = next;
        }
      }
      const logAcl =
        restrictedIntersection === null
          ? ["public"]
          : restrictedIntersection.size > 0
            ? [...restrictedIntersection].sort()
            : ["admin"];

      await this.store.appendLog(
        createWikiLogEntry({
          tenant_id: ctx.tenant_id,
          operation: "edit",
          summary: `Imported ${importedSlugs.length} human edit(s) from Obsidian vault`,
          affected_slugs: importedSlugs,
          acl_roles: logAcl,
        }),
      );
    }

    return {
      imported_count: importedSlugs.length,
      imported_slugs: importedSlugs,
      skipped_unchanged: skippedUnchanged,
    };
  }
}
