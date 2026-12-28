/**
 * Reverse-Export Enterprise Wiki into a Portable `SKILL.md` + `references/` ZIP Pack (OpenDeepWiki pattern).
 *
 * Uses zero external dependencies (Node 24+ native `node:zlib` Deflate + `zlib.crc32()`).
 */

import zlib from "node:zlib";

import type { RequestContext } from "../domain/context.js";
import { WikiSchemaError } from "./models.js";
import { safeUtf8Filename } from "./raw-store.js";
import type { WikiSearchEngine } from "./search.js";
import type { SQLiteWikiStore } from "./store.js";
import { DEFAULT_WIKI_SCHEMA_MD } from "./vault.js";

export const SAFE_SKILL_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;

export interface ZipEntryInput {
  name: string;
  content: Buffer | string;
}

export function buildZipBuffer(entries: readonly ZipEntryInput[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const rawBuf = typeof entry.content === "string" ? Buffer.from(entry.content, "utf8") : entry.content;
    const compressed = zlib.deflateRawSync(rawBuf);
    const checksum = zlib.crc32(rawBuf) >>> 0;

    // Local file header (30 bytes + name)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // signature
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // compression method: deflate
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0, 12); // mod date
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra len

    localChunks.push(localHeader, nameBuf, compressed);

    // Central directory header (46 bytes + name)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // signature
    centralHeader.writeUInt16LE(20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    centralHeader.writeUInt16LE(8, 10); // deflate
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra len
    centralHeader.writeUInt16LE(0, 32); // comment len
    centralHeader.writeUInt16LE(0, 34); // disk number
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE(0, 38); // external attrs
    centralHeader.writeUInt32LE(offset, 42); // local header offset

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, eocd]);
}

export function parseZipEntries(
  zipBuf: Buffer,
  options: { maxEntries?: number; maxEntryBytes?: number; maxTotalBytes?: number } = {},
): Map<string, Buffer> {
  const maxEntries = Math.max(1, options.maxEntries ?? 1024);
  const maxEntryBytes = Math.max(1, options.maxEntryBytes ?? 10 * 1024 * 1024);
  const maxTotalBytes = Math.max(1, options.maxTotalBytes ?? 50 * 1024 * 1024);
  const out = new Map<string, Buffer>();
  let pos = 0;
  let totalBytes = 0;

  while (pos + 30 <= zipBuf.length) {
    const sig = zipBuf.readUInt32LE(pos);
    if (sig !== 0x04034b50) {
      break;
    }
    if (out.size >= maxEntries) {
      throw new Error(`ZIP entry count exceeds limit (${maxEntries}).`);
    }
    const method = zipBuf.readUInt16LE(pos + 8);
    const compSize = zipBuf.readUInt32LE(pos + 18);
    const nameLen = zipBuf.readUInt16LE(pos + 26);
    const extraLen = zipBuf.readUInt16LE(pos + 28);
    const nameStart = pos + 30;
    const dataStart = nameStart + nameLen + extraLen;
    if (dataStart > zipBuf.length || dataStart + compSize > zipBuf.length) {
      throw new Error("Malformed ZIP archive: truncated entry payload.");
    }
    const remainingBudget = maxTotalBytes - totalBytes;
    if (remainingBudget <= 0) {
      throw new Error(`ZIP total decompressed size exceeds limit (${maxTotalBytes} bytes).`);
    }
    const allowedBytes = Math.min(maxEntryBytes, remainingBudget);
    const name = zipBuf.subarray(nameStart, nameStart + nameLen).toString("utf8");
    const compSlice = zipBuf.subarray(dataStart, dataStart + compSize);
    let data: Buffer;
    if (method === 8) {
      data = zlib.inflateRawSync(compSlice, { maxOutputLength: allowedBytes });
    } else if (method === 0) {
      if (compSlice.length > allowedBytes) {
        throw new Error(`ZIP entry '${name}' exceeds size limit (${allowedBytes} bytes).`);
      }
      data = Buffer.from(compSlice);
    } else {
      throw new Error(`Unsupported ZIP compression method: ${method}`);
    }
    totalBytes += data.length;
    out.set(name, data);
    pos = dataStart + compSize;
  }
  return out;
}

export async function exportWikiSkillZip(
  ctx: RequestContext,
  options: {
    store: SQLiteWikiStore;
    searchEngine: WikiSearchEngine;
    skillName?: string;
    descriptionScope?: string;
  },
): Promise<[Buffer, Record<string, unknown>]> {
  const skillName = options.skillName ?? "enterprise-wiki-kb";
  if (!SAFE_SKILL_NAME_RE.test(skillName)) {
    throw new WikiSchemaError(
      `Invalid skill_name ${JSON.stringify(skillName)}; must match /^[a-zA-Z0-9_-]{1,64}$/.`,
    );
  }
  const descriptionScope = (
    options.descriptionScope ??
    "Querying compiled enterprise Wiki pages, product entities, SOPs, and verified raw sources."
  )
    .replace(/[\r\n]+/g, " ")
    .trim();

  const pages = await options.store.listPages(ctx);
  const rawSources = await options.store.listRawSources(ctx);
  const indexMd = await options.store.renderIndexMd(ctx);
  const docmap = await options.searchEngine.buildDocmap(ctx);

  const rawNodes = Array.isArray(docmap["nodes"])
    ? (docmap["nodes"] as Array<Record<string, unknown>>)
    : [];
  const topNodes = rawNodes.slice(0, 15);
  const navRows = topNodes
    .map(
      (n) =>
        `| \`${String(n["slug"] ?? "")}\` | ${String(n["type"] ?? "")} | ${Number(n["pagerank"] ?? 0).toFixed(4)} | ${String(n["summary"] ?? "").slice(0, 48)} |`,
    )
    .join("\n");

  const skillMd = `---
name: ${skillName}
description: >
  USE FOR: ${descriptionScope}
  DO NOT USE FOR: Inventing unverified specs, editing immutable raw/ sources, or bypassing tenant ACL boundaries.
---

# ${skillName} (Exported from MeowWiki Enterprise LLM Wiki)

**CORE RULES (First 512 chars — mandatory):**
1. Start with \`references/wiki/index.md\` to locate 2-4 relevant pages; never scan every file blindly.
2. Follow \`[[wikilinks]]\` 1-2 hops for related entities/concepts; verify exact numbers/clauses in \`references/raw/sources/\`.
3. Preserve \`[src]\` vs \`[inferred]\` distinction; flag any \`status: contested\` or \`confidence: low\` page for human review.
4. Tenant scope of this export: \`${ctx.tenant_id}\` (ACL-filtered at export time).

## High-Importance Pages (Personalized PageRank DocMap)

| Slug | Type | PageRank | Summary |
|---|---|---:|---|
${navRows || "| *(empty)* | - | 0.0 | No pages compiled yet |"}

## Directory Layout

- \`references/SCHEMA.md\` — Wiki constitution & Frontmatter contract
- \`references/wiki/index.md\` — Authorized catalog of ${pages.length} compiled Wiki pages
- \`references/wiki/<slug>.md\` — Individual compiled Wiki pages
- \`references/raw/sources/<source_id>.md\` — Immutable primary truth anchors (${rawSources.length} sources)
`;

  const entries: ZipEntryInput[] = [
    { name: "SKILL.md", content: skillMd },
    { name: "references/SCHEMA.md", content: DEFAULT_WIKI_SCHEMA_MD },
    { name: "references/wiki/index.md", content: indexMd },
  ];

  for (const page of pages) {
    const relSlug = page.frontmatter.slug.replace(/^\/+|\/+$/g, "");
    if (relSlug.includes("..") || relSlug.includes("\\") || relSlug.startsWith("/")) {
      continue;
    }
    entries.push({ name: `references/wiki/${relSlug}.md`, content: page.markdown });
  }

  for (const src of rawSources) {
    const fname = safeUtf8Filename(src.source_id, { suffix: ".md" });
    entries.push({ name: `references/raw/sources/${fname}`, content: src.content });
  }

  const zipBytes = buildZipBuffer(entries);
  const meta: Record<string, unknown> = {
    skill_name: skillName,
    tenant_id: ctx.tenant_id,
    pages_included: pages.length,
    raw_sources_included: rawSources.length,
    zip_bytes: zipBytes.length,
  };
  return [zipBytes, meta];
}

// ---------------------------------------------------------------------------
// Wave 5: Human-Gated Lesson -> Pattern -> Instinct Operational SKILL.md Promoter
// ---------------------------------------------------------------------------

export type PromotionStage = "lesson" | "pattern" | "instinct";

export interface PromotionHistoryEntry {
  readonly from: PromotionStage | null;
  readonly to: PromotionStage;
  readonly approved_by: string;
  readonly rationale: string;
  readonly timestamp: string;
}

export interface PromotableLessonRecord {
  readonly lesson_id: string;
  readonly skill_name: string;
  readonly title: string;
  readonly trigger_condition: string;
  readonly procedure_steps: readonly string[];
  readonly do_not_use_for: string;
  readonly source_slugs: readonly string[];
  stage: PromotionStage;
  readonly history: PromotionHistoryEntry[];
}

export class WikiLessonPromoter {
  private readonly records = new Map<string, PromotableLessonRecord>();

  public registerLesson(input: {
    lessonId: string;
    skillName: string;
    title: string;
    triggerCondition: string;
    procedureSteps: readonly string[];
    doNotUseFor?: string;
    sourceSlugs?: readonly string[];
    authorId?: string;
  }): PromotableLessonRecord {
    if (!SAFE_SKILL_NAME_RE.test(input.skillName)) {
      throw new WikiSchemaError(
        `Invalid skill_name ${JSON.stringify(input.skillName)}; must match /^[a-zA-Z0-9_-]{1,64}$/.`,
      );
    }
    const rec: PromotableLessonRecord = {
      lesson_id: input.lessonId,
      skill_name: input.skillName,
      title: input.title.trim(),
      trigger_condition: input.triggerCondition.trim(),
      procedure_steps: input.procedureSteps.map((s) => s.trim()).filter(Boolean),
      do_not_use_for:
        (input.doNotUseFor ?? "Unverified mutations or actions outside documented scope.").trim(),
      source_slugs: [...new Set(input.sourceSlugs ?? [])].sort(),
      stage: "lesson",
      history: [
        {
          from: null,
          to: "lesson",
          approved_by: input.authorId ?? "system",
          rationale: "Initial lesson registered from Wiki synthesis/postmortem.",
          timestamp: new Date().toISOString(),
        },
      ],
    };
    this.records.set(rec.lesson_id, rec);
    return rec;
  }

  public getLesson(lessonId: string): PromotableLessonRecord | undefined {
    return this.records.get(lessonId);
  }

  public promote(
    lessonId: string,
    options: {
      targetStage: "pattern" | "instinct";
      humanApproved: boolean;
      approvedBy: string;
      rationale?: string;
    },
  ): PromotableLessonRecord {
    if (!options.humanApproved || !options.approvedBy.trim()) {
      throw new WikiSchemaError(
        "Human approval (`humanApproved: true` and non-empty `approvedBy`) is required to promote a lesson.",
      );
    }
    const rec = this.records.get(lessonId);
    if (!rec) {
      throw new WikiSchemaError(`Lesson '${lessonId}' not found.`);
    }
    if (options.targetStage === "pattern" && rec.stage !== "lesson") {
      throw new WikiSchemaError(
        `Cannot promote '${lessonId}' to 'pattern' from stage '${rec.stage}' (must be 'lesson').`,
      );
    }
    if (options.targetStage === "instinct" && rec.stage !== "pattern") {
      throw new WikiSchemaError(
        `Cannot promote '${lessonId}' to 'instinct' from stage '${rec.stage}' (must pass through 'pattern' first).`,
      );
    }
    const prev = rec.stage;
    rec.stage = options.targetStage;
    rec.history.push({
      from: prev,
      to: options.targetStage,
      approved_by: options.approvedBy.trim(),
      rationale: (options.rationale ?? `Promoted ${prev} -> ${options.targetStage}`).trim(),
      timestamp: new Date().toISOString(),
    });
    return rec;
  }

  public exportOperationalSkillMd(lessonId: string): string {
    const rec = this.records.get(lessonId);
    if (!rec) {
      throw new WikiSchemaError(`Lesson '${lessonId}' not found.`);
    }
    if (rec.stage !== "instinct") {
      throw new WikiSchemaError(
        `Lesson '${lessonId}' is at stage '${rec.stage}'; must be human-promoted to 'instinct' before exporting operational SKILL.md.`,
      );
    }
    const stepsMd = rec.procedure_steps.map((s, idx) => `${idx + 1}. ${s}`).join("\n");
    const sourcesMd =
      rec.source_slugs.length > 0
        ? rec.source_slugs.map((s) => `- \`[[${s}]]\``).join("\n")
        : "- *(none)*";
    const auditMd = rec.history
      .map((h) => `- ${h.timestamp}: \`${h.from ?? "init"} -> ${h.to}\` by \`${h.approved_by}\` (${h.rationale})`)
      .join("\n");

    return `---
name: ${rec.skill_name}
description: >
  USE FOR: ${rec.trigger_condition.replace(/[\r\n]+/g, " ")}
  DO NOT USE FOR: ${rec.do_not_use_for.replace(/[\r\n]+/g, " ")}
---

# ${rec.title}

**OPERATIONAL INSTINCT (Human-Gated Promotion from MeowWiki):**
- Trigger: ${rec.trigger_condition}
- Stage: \`${rec.stage}\`

## Procedure

${stepsMd || "1. Follow verified Wiki runbook."}

## Authoritative Wiki Sources

${sourcesMd}

## Human Promotion Audit Trail

${auditMd}
`;
  }
}
