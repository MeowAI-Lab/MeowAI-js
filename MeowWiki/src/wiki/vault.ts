/**
 * Bidirectional Obsidian-Compatible Markdown Vault Exporter & Importer.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import type { RequestContext } from "../domain/context.js";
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

const GENERATED_ROOT_FILES: ReadonlySet<string> = new Set([
  "index.md",
  "overview.md",
  "log.md",
]);

function atomicWriteText(targetPath: string, content: string): void {
  const parent = path.dirname(targetPath);
  fs.mkdirSync(parent, { recursive: true });
  const tmpName = path.join(parent, `.tmp_wiki_${crypto.randomBytes(6).toString("hex")}`);
  let fd: number | null = null;
  try {
    fd = fs.openSync(tmpName, "w");
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmpName, targetPath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    if (fs.existsSync(tmpName)) {
      fs.unlinkSync(tmpName);
    }
    throw err;
  }
}

function walkMarkdownFiles(dir: string): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) {
    return results;
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkMarkdownFiles(full));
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
    fs.mkdirSync(root, { recursive: true });
    const realRoot = fs.realpathSync(root);

    atomicWriteText(resolveWithinRoot(realRoot, "SCHEMA.md"), schemaMd);
    atomicWriteText(resolveWithinRoot(realRoot, "wiki/index.md"), indexMd);
    atomicWriteText(resolveWithinRoot(realRoot, "wiki/log.md"), logMd);

    for (const [dom, content] of subIndexes.entries()) {
      atomicWriteText(resolveWithinRoot(realRoot, `wiki/sub-index/${dom}.md`), content);
    }

    let rawWritten = 0;
    for (const src of sources) {
      const fname = safeUtf8Filename(src.source_id, { suffix: ".md" });
      const target = resolveWithinRoot(realRoot, `raw/sources/${fname}`);
      atomicWriteText(target, src.content);
      rawWritten += 1;
    }

    let pagesWritten = 0;
    for (const page of pages) {
      const rel = `wiki/${page.frontmatter.slug.replace(/^\/+|\/+$/g, "")}.md`;
      const target = resolveWithinRoot(realRoot, rel);
      atomicWriteText(target, page.markdown);
      pagesWritten += 1;
    }

    return {
      vault_dir: realRoot,
      raw_sources_exported: rawWritten,
      wiki_pages_exported: pagesWritten,
      sub_indexes_exported: subIndexes.size,
    };
  }

  public async importHumanEdits(
    ctx: RequestContext,
    vaultDir: string,
  ): Promise<{ imported_count: number; imported_slugs: string[]; skipped_unchanged: number }> {
    const root = fs.existsSync(vaultDir) ? fs.realpathSync(vaultDir) : path.resolve(vaultDir);
    const wikiRoot = resolveWithinRoot(root, "wiki");
    const scanned: Array<[string, string]> = [];

    if (fs.existsSync(wikiRoot)) {
      for (const filePath of walkMarkdownFiles(wikiRoot)) {
        const relFromVault = path.relative(root, filePath).split(path.sep).join("/");
        const relFromWiki = path.relative(wikiRoot, filePath).split(path.sep).join("/");
        if (GENERATED_ROOT_FILES.has(relFromWiki) || relFromWiki.startsWith("sub-index/")) {
          continue;
        }
        if (isSensitiveOrExcludedPath(relFromVault)) {
          continue;
        }
        resolveWithinRoot(root, relFromVault);
        scanned.push([relFromWiki, fs.readFileSync(filePath, "utf8")]);
      }
    }

    const importedSlugs: string[] = [];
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
      if (
        existing !== null &&
        existing.body.trim() === body.trim() &&
        existing.frontmatter.title === fm.title
      ) {
        skippedUnchanged += 1;
        continue;
      }

      const rec = createWikiPageRecord({ frontmatter: fm, body });
      const saved = await this.store.savePage(rec, {
        reason: "human_obsidian_vault_import",
        authorId: ctx.user_id,
        allowHumanOverride: true,
      });
      importedSlugs.push(saved.frontmatter.slug);
    }

    if (importedSlugs.length > 0) {
      await this.store.appendLog(
        createWikiLogEntry({
          tenant_id: ctx.tenant_id,
          operation: "edit",
          summary: `Imported ${importedSlugs.length} human edit(s) from Obsidian vault`,
          affected_slugs: importedSlugs,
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
