/**
 * 5-Step Fan-Out Wiki Ingest Compiler, Pluggable Entity/Concept/Decision Extractor,
 * Mermaid Normalizer, Conflict Escalation, Explicit Supersession & Source Retraction.
 */

import crypto from "node:crypto";

import type { RequestContext } from "../domain/context.js";
import {
  OptimisticLockConflictError,
  TenantAccessDeniedError,
  WikiPageNotFoundError,
} from "../domain/errors.js";
import { WikiShrinkViolationError, antiShrinkMerge } from "./compiler.js";
import {
  HumanLockedBlockViolationError,
  type RawSource,
  type WikiPageRecord,
  type WikiPageStatus,
  type WikiPageType,
  createWikiContribution,
  createWikiFrontmatter,
  createWikiLogEntry,
  createWikiPageRecord,
  createWikiReviewItem,
} from "./models.js";
import type { SQLiteWikiStore } from "./store.js";

const SKU_OR_ERR_RE = /\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)\b/g;
const PROTOCOL_RE = /\b(?:PROTO-[A-Z0-9]+|HTTP\/2|MQTT|gRPC|REST|GraphQL|OAuth2)\b/gi;
const WARRANTY_CLAIM_RE = /([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保/g;
const CONCEPT_LINE_RE = /^(?:#{1,6}\s+)?(?:Concept|概念)\s*[:：]\s*(.+)$/gim;
const DECISION_LINE_RE = /^(?:#{1,6}\s+)?(?:Decision|决策|ADR-\d+)\s*[:：]?\s*(.+)$/gim;
const KV_PARAM_RE =
  /(?:^|[\s\-*•|])([A-Za-z][A-Za-z0-9_-]{1,31}|[\u4e00-\u9fff]{2,12})\s*[:：=]\s*(\d+(?:\.\d+)?)\s*(ms|s|sec|min|m|h|days|天|年|小时|分钟|秒|kb|mb|gb|tb|%|qps|rps|rpm|w|kw|v|a|hz|khz|mhz|ghz)?(?=$|[\s,，。；;|)])/gim;
const MERMAID_BLOCK_RE = /(```mermaid\s*\n)([\s\S]*?)(\n```)/g;
const UNQUOTED_NODE_RE = /(\b[A-Za-z0-9_]+)\[([^"\]\n()/:]*[()/:][^"\]\n]*)\]/g;

export interface ExtractedWikiTarget {
  readonly kind: "entity" | "concept" | "decision";
  readonly name: string;
  readonly slugSegment?: string;
  readonly summary?: string;
  readonly matchingLines?: readonly string[];
}

export interface WikiEntityExtractorProtocol {
  extract(source: RawSource): Promise<ExtractedWikiTarget[]> | ExtractedWikiTarget[];
}

export class DefaultWikiEntityExtractor implements WikiEntityExtractorProtocol {
  private readonly maxFanout: number;

  public constructor(options: { maxFanoutEntities?: number } = {}) {
    this.maxFanout = options.maxFanoutEntities ?? 12;
  }

  public extract(source: RawSource): ExtractedWikiTarget[] {
    const targets: ExtractedWikiTarget[] = [];
    const seen = new Set<string>();

    const skusAndErrs = [...new Set(source.content.match(SKU_OR_ERR_RE) ?? [])].sort();
    for (const ent of skusAndErrs) {
      if (targets.length >= this.maxFanout) break;
      const key = `entity:${ent}`;
      if (!seen.has(key)) {
        seen.add(key);
        targets.push({ kind: "entity", name: ent });
      }
    }

    for (const match of source.content.matchAll(CONCEPT_LINE_RE)) {
      if (targets.length >= this.maxFanout) break;
      const name = (match[1] ?? "").trim().replace(/\s+/g, " ").slice(0, 80);
      if (!name) continue;
      const key = `concept:${name.toLowerCase()}`;
      if (!seen.has(key)) {
        seen.add(key);
        targets.push({ kind: "concept", name });
      }
    }

    for (const match of source.content.matchAll(DECISION_LINE_RE)) {
      if (targets.length >= this.maxFanout) break;
      const fullHeading = (match[0] ?? "").trim().replace(/^#{1,6}\s+/, "");
      const name = fullHeading.slice(0, 80);
      if (!name) continue;
      const key = `decision:${name.toLowerCase()}`;
      if (!seen.has(key)) {
        seen.add(key);
        targets.push({ kind: "decision", name });
      }
    }

    return targets;
  }
}

function extractKvParameters(text: string): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("```")) continue;
    for (const m of trimmed.matchAll(KV_PARAM_RE)) {
      const k = (m[1] ?? "").trim().toLowerCase();
      const v = (m[2] ?? "").trim();
      const unit = (m[3] ?? "").trim().toLowerCase();
      if (!k || !v || k === "version" || k === "line" || k === "l" || k === "step") continue;
      const normVal = `${v}${unit ? ` ${unit}` : ""}`;
      const set = out.get(k) ?? new Set<string>();
      set.add(normVal);
      out.set(k, set);
    }
  }
  return out;
}

export function normalizeMermaidBlocks(markdown: string): string {
  return markdown.replace(
    MERMAID_BLOCK_RE,
    (_full, prefix: string, rawBody: string, suffix: string) => {
      let body = rawBody.replace(/<br\s*\/?>/gi, " / ");
      body = body.replace(/<\/?[a-zA-Z][^>]*>/g, "");
      body = body.replace(
        UNQUOTED_NODE_RE,
        (_m, nodeId: string, label: string) => `${nodeId}["${label.trim()}"]`,
      );
      return `${prefix}${body}${suffix}`;
    },
  );
}

export function slugifySegment(text: string): string {
  const raw = text.trim();
  const asciiStem = raw
    .toLowerCase()
    .replace(/[^a-zA-Z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const hasNonAscii = [...raw].some((ch) => ch.charCodeAt(0) > 127);
  if (asciiStem && !hasNonAscii) {
    return asciiStem;
  }
  const digest = crypto.createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 8);
  return asciiStem ? `${asciiStem}-${digest}` : `doc-${digest}`;
}

function extractSummary(title: string, content: string): string {
  for (const line of content.split(/\r?\n/)) {
    const clean = line.trim().replace(/^[#*\-\s]+/, "").trim();
    if (clean.length >= 8 && clean !== title) {
      return clean.slice(0, 50);
    }
  }
  return title.slice(0, 50);
}

/**
 * Intersect ACL role sets conservatively:
 * - `"public"` grants universal read access so it imposes no restriction on its own.
 * - Empty role set is Fail-Closed (`["admin"]`).
 * - Any restricted source narrows the allowed roles to the intersection of all restricted sources.
 * - Mutually exclusive restricted sources fail closed to `["admin"]` (never widen to `"public"`).
 */
export function intersectAclRoleSets(aclSets: ReadonlyArray<ReadonlySet<string>>): string[] {
  if (aclSets.length === 0) {
    return ["public"];
  }
  let restrictedIntersection: Set<string> | null = null;
  for (const roleSet of aclSets) {
    if (roleSet.size === 0) {
      return ["admin"];
    }
    if (roleSet.has("public")) {
      continue;
    }
    if (restrictedIntersection === null) {
      restrictedIntersection = new Set(roleSet);
    } else {
      const next = new Set<string>();
      for (const r of restrictedIntersection) {
        if (roleSet.has(r)) {
          next.add(r);
        }
      }
      restrictedIntersection = next;
    }
  }
  if (restrictedIntersection === null) {
    return ["public"];
  }
  if (restrictedIntersection.size === 0) {
    return ["admin"];
  }
  return [...restrictedIntersection].sort();
}

export function deriveConservativeCallerAcl(
  ctx: RequestContext,
  explicitRoles?: readonly string[] | null,
): string[] {
  if (explicitRoles && explicitRoles.length > 0) {
    const cleaned = [...new Set(explicitRoles.map((r) => r.trim()).filter(Boolean))].sort();
    if (cleaned.length > 0) {
      if (!ctx.canAccessRoles(new Set(cleaned))) {
        throw new TenantAccessDeniedError(
          "Caller lacks permission for one or more requested acl_roles.",
        );
      }
      return cleaned;
    }
  }
  const restricted = [...ctx.acl_roles].filter((r) => r !== "public").sort();
  return restricted.length > 0 ? restricted : ["public"];
}

export function buildAclSlugSuffix(aclRoles: ReadonlySet<string>): string {
  if (aclRoles.has("public")) {
    return "";
  }
  const sortedRoles = [...aclRoles].sort();
  if (sortedRoles.length === 0) {
    return "";
  }
  const prefix = sortedRoles
    .slice(0, 2)
    .map((r) => slugifySegment(r))
    .join("_");
  if (sortedRoles.length <= 2) {
    return `--${prefix}`;
  }
  const digest = crypto
    .createHash("sha256")
    .update(JSON.stringify(sortedRoles), "utf8")
    .digest("hex")
    .slice(0, 6);
  return `--${prefix}-${digest}`;
}

function targetDirPrefix(kind: ExtractedWikiTarget["kind"]): string {
  if (kind === "concept") return "concepts";
  if (kind === "decision") return "decisions";
  return "entities";
}

export class WikiIngestEngine {
  private readonly store: SQLiteWikiStore;
  private readonly maxLines: number;
  private readonly retentionFloor: number;
  private readonly maxFanout: number;
  private readonly extractor: WikiEntityExtractorProtocol;

  public constructor(
    store: SQLiteWikiStore,
    options: {
      maxLinesPerPage?: number;
      retentionFloor?: number;
      maxFanoutEntities?: number;
      entityExtractor?: WikiEntityExtractorProtocol | null;
    } = {},
  ) {
    this.store = store;
    this.maxLines = options.maxLinesPerPage ?? 400;
    this.retentionFloor = options.retentionFloor ?? 0.7;
    this.maxFanout = options.maxFanoutEntities ?? 12;
    this.extractor =
      options.entityExtractor ??
      new DefaultWikiEntityExtractor({ maxFanoutEntities: this.maxFanout });
  }

  public async ingestSource(
    ctx: RequestContext,
    source: RawSource,
    options: { forceRecompile?: boolean; forceShrink?: boolean } = {},
  ): Promise<Record<string, unknown>> {
    if (source.tenant_id !== ctx.tenant_id || !ctx.canAccessRoles(source.acl_roles)) {
      throw new TenantAccessDeniedError(
        "Cannot ingest raw source outside caller's tenant/ACL boundary.",
      );
    }

    const [savedRaw, changed] = await this.store.putRawSource(source, { callerCtx: ctx });
    if (!changed && !options.forceRecompile) {
      return {
        source_id: source.source_id,
        action: "skipped_unchanged",
        affected_slugs: [],
        conflicts_detected: 0,
      };
    }

    const extractedTargets = (await this.extractor.extract(savedRaw)).slice(0, this.maxFanout);
    const skusAndErrs = extractedTargets
      .filter((t) => t.kind === "entity")
      .map((t) => t.name);
    const protocols = [
      ...new Set(
        (savedRaw.content.match(PROTOCOL_RE) ?? []).map((p) => p.replace(/\s+/g, " ").trim()),
      ),
    ].sort();

    const affectedSlugs: string[] = [];
    let conflictsDetected = 0;
    const sourceSlug = `sources/${slugifySegment(savedRaw.source_id)}`;

    const sortedRoles = [...savedRaw.acl_roles].sort();
    const aclSuffix = buildAclSlugSuffix(savedRaw.acl_roles);

    // Step 2: Compile 1:1 `sources/<id>` summary page
    const targetLinks = extractedTargets.map((t) => {
      const seg = t.slugSegment ? slugifySegment(t.slugSegment) : slugifySegment(t.name);
      return `${targetDirPrefix(t.kind)}/${seg}${aclSuffix}`;
    });
    const srcFacts: string[] = [];
    const rawLinesList = savedRaw.content.split(/\r?\n/);
    for (let i = 0; i < rawLinesList.length; i += 1) {
      const stripped = (rawLinesList[i] ?? "").trim();
      if (stripped && !stripped.startsWith("#")) {
        srcFacts.push(`- [src: ${savedRaw.rel_path}#L${i + 1}] ${stripped.replace(/^-\s*/, "")}`);
      }
    }
    const cappedFacts = srcFacts.slice(0, Math.max(10, this.maxLines - 30));

    const inferredLinks =
      targetLinks.length > 0
        ? targetLinks.map((slug, idx) => `[[${slug}|${extractedTargets[idx]!.name}]]`).join(", ")
        : "暂无跨页实体关联";

    const sourceBody = normalizeMermaidBlocks(
      `# ${savedRaw.title}\n\n` +
        "## 已核验原文事实 ([src])\n" +
        `${cappedFacts.join("\n")}\n\n` +
        "## 关联实体与概念 ([inferred])\n" +
        `- [inferred] 本文涉及核心实体：${inferredLinks}\n`,
    );

    const existingSrcPage = await this.store.getPage(ctx, sourceSlug);
    const sourcePage = await this.mergeAndSavePage({
      ctx,
      existing: existingSrcPage,
      slug: sourceSlug,
      title: savedRaw.title,
      pageType: "source",
      summary: extractSummary(savedRaw.title, savedRaw.content),
      aliases: [savedRaw.source_id, ...skusAndErrs.slice(0, 4)],
      tags: [savedRaw.category, ...protocols.slice(0, 4).map((p) => slugifySegment(p))],
      newSources: [savedRaw.rel_path],
      aclRoles: sortedRoles,
      candidateBody: sourceBody,
      rawSource: savedRaw,
      forceShrink: options.forceShrink ?? false,
    });
    affectedSlugs.push(sourcePage.frontmatter.slug);

    // Step 3 & 4: Fan-out update linked entity/concept/decision pages + conflict detection
    for (const target of extractedTargets) {
      const ent = target.name;
      const seg = target.slugSegment ? slugifySegment(target.slugSegment) : slugifySegment(ent);
      const entSlug = `${targetDirPrefix(target.kind)}/${seg}${aclSuffix}`;

      let matchingLines: string[];
      if (target.matchingLines && target.matchingLines.length > 0) {
        matchingLines = [...target.matchingLines];
      } else {
        matchingLines = [];
        let inSectionLevel: number | null = null;
        for (let i = 0; i < rawLinesList.length; i += 1) {
          const line = rawLinesList[i] ?? "";
          const hMatch = /^(#{1,6})\s+/.exec(line);
          if (hMatch) {
            const lvl = hMatch[1]!.length;
            if (line.includes(ent)) {
              inSectionLevel = lvl;
              matchingLines.push(
                `- [src: ${savedRaw.rel_path}#L${i + 1}] ${line.trim().replace(/^[#*\-\s]+/, "")}`,
              );
              continue;
            }
            if (inSectionLevel !== null && lvl <= inSectionLevel) {
              inSectionLevel = null;
            }
          }
          if (inSectionLevel !== null || line.includes(ent)) {
            const cleanLn = line.trim();
            if (cleanLn) {
              matchingLines.push(
                `- [src: ${savedRaw.rel_path}#L${i + 1}] ${cleanLn.replace(/^[#*\-\s]+/, "")}`,
              );
            }
          }
        }
      }

      if (matchingLines.length === 0) {
        continue;
      }

      const existingEnt = await this.store.getPage(ctx, entSlug);
      const entAclRoles =
        existingEnt !== null
          ? intersectAclRoleSets([
              new Set(existingEnt.frontmatter.acl_roles),
              savedRaw.acl_roles,
            ])
          : sortedRoles;

      let conflictNote = "";
      let pageStatus: WikiPageStatus | null = null;

      if (existingEnt !== null) {
        // 4a. Warranty year contradiction check
        const oldYears = new Set<string>();
        for (const m of existingEnt.body.matchAll(WARRANTY_CLAIM_RE)) {
          if (m[1] === ent && m[2]) oldYears.add(m[2]);
        }
        const newYears = new Set<string>();
        for (const m of matchingLines.join("\n").matchAll(WARRANTY_CLAIM_RE)) {
          if (m[1] === ent && m[2]) newYears.add(m[2]);
        }
        const oldArr = [...oldYears].sort();
        const newArr = [...newYears].sort();
        const warrantyDiffers =
          oldArr.length > 0 &&
          newArr.length > 0 &&
          (oldArr.length !== newArr.length || oldArr.some((v, idx) => v !== newArr[idx]));

        if (warrantyDiffers) {
          conflictsDetected += 1;
          pageStatus = "contested";
          conflictNote +=
            "\n\n## Contested / Disagreements\n" +
            `- [open-question] 检测到 ${ent} 质保年限跨源冲突：` +
            `既有记录 [${oldArr.join(", ")}] 年 vs 新来源 \`${savedRaw.rel_path}\` 声称 [${newArr.join(", ")}] 年，待人工复核裁决。\n`;
          await this.store.createReview(
            createWikiReviewItem({
              tenant_id: ctx.tenant_id,
              kind: "contradiction",
              slug: entSlug,
              severity: "HIGH",
              summary: `实体 ${ent} 质保年限冲突 (${JSON.stringify(oldArr)} vs ${JSON.stringify(newArr)})`,
              diff_preview: matchingLines.slice(0, 3).join("\n"),
              acl_roles: entAclRoles,
            }),
          );
        }

        // 4b. Generic key-value parameter conflict check
        const oldKv = extractKvParameters(existingEnt.body);
        const newKv = extractKvParameters(matchingLines.join("\n"));
        for (const [paramKey, newVals] of newKv.entries()) {
          const oldVals = oldKv.get(paramKey);
          if (!oldVals || oldVals.size === 0) continue;
          const oldSorted = [...oldVals].sort();
          const newSorted = [...newVals].sort();
          const kvDiffers =
            oldSorted.length !== newSorted.length ||
            oldSorted.some((v, idx) => v !== newSorted[idx]);
          if (kvDiffers) {
            conflictsDetected += 1;
            pageStatus = "contested";
            if (!conflictNote.includes("## Contested / Disagreements")) {
              conflictNote += "\n\n## Contested / Disagreements\n";
            }
            conflictNote +=
              `- [open-question] 检测到 ${ent} 参数 \`${paramKey}\` 跨源冲突：` +
              `既有记录 [${oldSorted.join(", ")}] vs 新来源 \`${savedRaw.rel_path}\` 声称 [${newSorted.join(", ")}]，待人工复核裁决。\n`;
            await this.store.createReview(
              createWikiReviewItem({
                tenant_id: ctx.tenant_id,
                kind: "contradiction",
                slug: entSlug,
                severity: "HIGH",
                summary: `实体 ${ent} 参数 ${paramKey} 冲突 (${JSON.stringify(oldSorted)} vs ${JSON.stringify(newSorted)})`,
                diff_preview: matchingLines.slice(0, 3).join("\n"),
                acl_roles: entAclRoles,
              }),
            );
          }
        }
      }

      let mergedBody: string;
      if (existingEnt !== null) {
        const existingLines = existingEnt.body.trim();
        const newLinesOnly = matchingLines.filter((ln) => !existingLines.includes(ln));
        mergedBody = existingLines;
        if (newLinesOnly.length > 0) {
          mergedBody += `\n\n### 来自 [[${sourceSlug}|${savedRaw.title}]] 的补充事实\n${newLinesOnly.join("\n")}`;
        }
        mergedBody += conflictNote;
      } else {
        mergedBody =
          `# ${ent}\n\n` +
          "## 已核验原文事实 ([src])\n" +
          `${matchingLines.join("\n")}\n\n` +
          `## 来源索引 ([inferred])\n- [inferred] 主来源文档：[[${sourceSlug}|${savedRaw.title}]]\n` +
          conflictNote;
      }

      mergedBody = normalizeMermaidBlocks(mergedBody);
      const maxBodyLines = this.maxLines - 25;
      const bodyLines = mergedBody.split(/\r?\n/);
      if (bodyLines.length > maxBodyLines) {
        if (conflictNote.trim()) {
          const noteLines = conflictNote.trim().split(/\r?\n/);
          const keepHead = Math.max(10, maxBodyLines - noteLines.length - 1);
          mergedBody = `${bodyLines.slice(0, keepHead).join("\n")}\n\n${noteLines.join("\n")}`;
        } else {
          mergedBody = bodyLines.slice(0, maxBodyLines).join("\n");
        }
      }

      const defaultTitleSuffix =
        target.kind === "concept"
          ? " 概念说明"
          : target.kind === "decision"
            ? ""
            : " 技术档案";
      const defaultSummary =
        target.summary ??
        (target.kind === "concept"
          ? `${ent} 概念定义与关联索引`
          : target.kind === "decision"
            ? `${ent} 架构与策略决策记录`
            : `${ent} 规格/排障/质保聚合页`);

      const savedEnt = await this.mergeAndSavePage({
        ctx,
        existing: existingEnt,
        slug: entSlug,
        title: existingEnt ? existingEnt.frontmatter.title : `${ent}${defaultTitleSuffix}`,
        pageType: target.kind,
        summary: existingEnt ? existingEnt.frontmatter.summary : defaultSummary,
        aliases: [ent],
        tags: [savedRaw.category],
        newSources: [savedRaw.rel_path],
        aclRoles: entAclRoles,
        candidateBody: mergedBody,
        rawSource: savedRaw,
        statusOverride: pageStatus,
        forceShrink: options.forceShrink ?? false,
      });
      affectedSlugs.push(savedEnt.frontmatter.slug);
    }

    // Step 5: Append episodic `log.md` entry
    await this.store.appendLog(
      createWikiLogEntry({
        tenant_id: ctx.tenant_id,
        operation: "ingest",
        summary: `Compiled source '${savedRaw.source_id}' (${affectedSlugs.length} page(s), ${conflictsDetected} conflict(s))`,
        affected_slugs: affectedSlugs,
        acl_roles: sortedRoles,
      }),
    );

    return {
      source_id: savedRaw.source_id,
      action: "compiled",
      affected_slugs: affectedSlugs,
      conflicts_detected: conflictsDetected,
    };
  }

  public async supersedePage(
    ctx: RequestContext,
    options: {
      oldSlug: string;
      newSlug: string;
      reason?: string;
      validTo?: Date | null;
    },
  ): Promise<{
    superseded: boolean;
    old_slug: string;
    new_slug: string;
    old_version: number;
    new_version: number;
    valid_to: string;
  }> {
    const oldSlug = options.oldSlug.trim().replace(/^\/+|\/+$/g, "");
    const newSlug = options.newSlug.trim().replace(/^\/+|\/+$/g, "");
    if (!oldSlug || !newSlug || oldSlug === newSlug) {
      throw new OptimisticLockConflictError(
        "oldSlug and newSlug must be distinct non-empty wiki slugs.",
      );
    }
    const oldPage = await this.store.getPage(ctx, oldSlug);
    if (!oldPage) {
      throw new WikiPageNotFoundError(oldSlug);
    }
    const newPage = await this.store.getPage(ctx, newSlug);
    if (!newPage) {
      throw new WikiPageNotFoundError(newSlug);
    }

    const validTo = options.validTo ?? new Date();
    const reason = (options.reason ?? `Superseded by ${newSlug}`).trim();

    const oldLinkLine = `> **Superseded**: Replaced by [[${newSlug}|${newPage.frontmatter.title}]] (${validTo.toISOString()}). Reason: ${reason}`;
    const newLinkLine = `> **Supersedes**: Replaces [[${oldSlug}|${oldPage.frontmatter.title}]] (${validTo.toISOString()}). Reason: ${reason}`;

    const updatedOldBody = oldPage.body.includes(`[[${newSlug}`)
      ? oldPage.body
      : `${oldPage.body.trim()}\n\n${oldLinkLine}\n`;
    const updatedNewBody = newPage.body.includes(`[[${oldSlug}`)
      ? newPage.body
      : `${newPage.body.trim()}\n\n${newLinkLine}\n`;

    const savedOld = await this.store.savePage(
      createWikiPageRecord({
        frontmatter: {
          ...oldPage.frontmatter,
          status: "superseded",
          valid_to: validTo,
          last_verified: new Date(),
        },
        body: updatedOldBody,
      }),
      {
        expectedVersion: oldPage.frontmatter.version,
        reason: `supersede:${newSlug}`,
        authorId: ctx.user_id,
        callerCtx: ctx,
      },
    );

    const savedNew = await this.store.savePage(
      createWikiPageRecord({
        frontmatter: {
          ...newPage.frontmatter,
          last_verified: new Date(),
        },
        body: updatedNewBody,
      }),
      {
        expectedVersion: newPage.frontmatter.version,
        reason: `supersedes:${oldSlug}`,
        authorId: ctx.user_id,
        callerCtx: ctx,
      },
    );

    const logAcl = intersectAclRoleSets([
      new Set(savedOld.frontmatter.acl_roles),
      new Set(savedNew.frontmatter.acl_roles),
    ]);
    await this.store.appendLog(
      createWikiLogEntry({
        tenant_id: ctx.tenant_id,
        operation: "edit",
        summary: `Superseded '${oldSlug}' with '${newSlug}': ${reason}`,
        affected_slugs: [oldSlug, newSlug],
        acl_roles: logAcl,
      }),
    );

    return {
      superseded: true,
      old_slug: oldSlug,
      new_slug: newSlug,
      old_version: savedOld.frontmatter.version,
      new_version: savedNew.frontmatter.version,
      valid_to: validTo.toISOString(),
    };
  }

  private async mergeAndSavePage(params: {
    ctx: RequestContext;
    existing: WikiPageRecord | null;
    slug: string;
    title: string;
    pageType: WikiPageType;
    summary: string;
    aliases: string[];
    tags: string[];
    newSources: string[];
    aclRoles: string[];
    candidateBody: string;
    rawSource: RawSource;
    statusOverride?: WikiPageStatus | null;
    forceShrink?: boolean;
  }): Promise<WikiPageRecord> {
    const { ctx, existing, slug, rawSource } = params;
    const contrib = createWikiContribution({
      tenant_id: ctx.tenant_id,
      source_id: rawSource.source_id,
      page_slug: slug,
      source_sha256: rawSource.content_hash,
    });

    if (existing !== null) {
      let checkedBody: string;
      try {
        checkedBody = antiShrinkMerge(existing.body, params.candidateBody, {
          slug,
          retentionFloor: this.retentionFloor,
          force: params.forceShrink ?? false,
        });
      } catch (err) {
        if (err instanceof WikiShrinkViolationError) {
          await this.store.createReview(
            createWikiReviewItem({
              tenant_id: ctx.tenant_id,
              kind: "shrink_blocked",
              slug,
              severity: "HIGH",
              summary: `Page '${slug}' compile update blocked by 70% anti-shrink guard.`,
              acl_roles: params.aclRoles,
            }),
          );
        }
        throw err;
      }

      const mergedFm = {
        ...existing.frontmatter,
        aliases: [...new Set([...existing.frontmatter.aliases, ...params.aliases])].sort(),
        tags: [...new Set([...existing.frontmatter.tags, ...params.tags])].sort(),
        sources: [...new Set([...existing.frontmatter.sources, ...params.newSources])].sort(),
        acl_roles: [...new Set(params.aclRoles)].sort(),
        status: params.statusOverride ?? existing.frontmatter.status,
        last_verified: new Date(),
      };
      const page = createWikiPageRecord({ frontmatter: mergedFm, body: checkedBody });
      return this.store.savePage(page, {
        expectedVersion: existing.frontmatter.version,
        reason: `ingest:${rawSource.source_id}`,
        authorId: ctx.user_id,
        contributions: [contrib],
        callerCtx: ctx,
      });
    }

    const fm = createWikiFrontmatter({
      slug,
      title: params.title,
      type: params.pageType,
      summary: params.summary.slice(0, 120),
      aliases: [...new Set(params.aliases)].sort(),
      tags: [...new Set(params.tags)].sort(),
      status: params.statusOverride ?? "active",
      sources: [...new Set(params.newSources)].sort(),
      tenant_id: ctx.tenant_id,
      acl_roles: [...new Set(params.aclRoles)].sort(),
    });
    const page = createWikiPageRecord({ frontmatter: fm, body: params.candidateBody });
    return this.store.savePage(page, {
      reason: `ingest:${rawSource.source_id}`,
      authorId: ctx.user_id,
      contributions: [contrib],
      callerCtx: ctx,
    });
  }

  public async retractSource(
    ctx: RequestContext,
    sourceId: string,
  ): Promise<Record<string, unknown>> {
    const existingRaw = await this.store.getRawSource(ctx, sourceId);
    const retractedAcl = existingRaw ? [...existingRaw.acl_roles].sort() : [...ctx.acl_roles].sort();
    const res = await this.store.deleteRawSource(ctx, sourceId);
    if (!res.deleted) {
      return { retracted: false, deleted_pages: [], recompile_pages: [] };
    }

    const deletedPages: string[] = [];
    for (const slug of res.delete_candidates) {
      if (await this.store.deletePage(ctx, slug)) {
        deletedPages.push(slug);
      }
    }

    const recompilePages = [...res.recompile_candidates];
    const rebuiltPages: string[] = [];
    const manualRecompilePages: string[] = [];
    const visibleRecompilePages: string[] = [];

    for (const slug of recompilePages) {
      const existingPage = await this.store.getPage(ctx, slug);
      let reviewAcl = existingPage ? [...existingPage.frontmatter.acl_roles] : ["admin"];
      let manualReason: string | null = null;
      const pageAccessible = existingPage !== null;

      if (existingPage !== null) {
        visibleRecompilePages.push(slug);
        const contribSourceIds = await this.store.listContributingSourceIds(ctx, slug);
        const survivingForSlug: RawSource[] = [];
        let hasUnauthorizedContributor = false;
        for (const sid of contribSourceIds) {
          const src = await this.store.getRawSource(ctx, sid);
          if (src === null) {
            hasUnauthorizedContributor = true;
            break;
          }
          survivingForSlug.push(src);
        }

        if (hasUnauthorizedContributor) {
          manualReason = "surviving_contributor_requires_higher_acl";
        } else if (survivingForSlug.length > 0) {
          const entityTokens = [
            existingPage.frontmatter.title,
            ...existingPage.frontmatter.aliases,
          ];
          const primaryToken =
            existingPage.frontmatter.aliases[0] ?? slug.split("/").pop() ?? slug;
          const rebuiltSections: string[] = [];
          const survivingRels: string[] = [];
          const survivingTags = new Set<string>();
          const survivingAclSets: ReadonlySet<string>[] = [];

          for (const src of survivingForSlug) {
            const matching = src.content
              .split(/\r?\n/)
              .filter(
                (ln) => ln.trim().length > 0 && entityTokens.some((tok) => tok && ln.includes(tok)),
              )
              .map((ln) => `- [src] ${ln.trim()} (来源: \`${src.rel_path}\`)`);
            if (matching.length > 0) {
              const srcSlug = `sources/${slugifySegment(src.source_id)}`;
              rebuiltSections.push(
                `### 来自 [[${srcSlug}|${src.title}]] 的已核验事实\n${matching.join("\n")}`,
              );
              survivingRels.push(src.rel_path);
              survivingTags.add(src.category);
              survivingAclSets.push(src.acl_roles);
            }
          }

          if (rebuiltSections.length > 0) {
            const computedAcl = intersectAclRoleSets(survivingAclSets);
            reviewAcl = computedAcl;
            const rebuiltBody =
              `# ${primaryToken}\n\n` +
              "## 已核验原文事实 ([src])\n\n" +
              rebuiltSections.join("\n\n");
            const rebuiltFm = {
              ...existingPage.frontmatter,
              sources: [...new Set(survivingRels)].sort(),
              tags:
                survivingTags.size > 0
                  ? [...survivingTags].sort()
                  : existingPage.frontmatter.tags,
              acl_roles: computedAcl,
              status: "active" as const,
              last_verified: new Date(),
            };
            try {
              await this.store.savePage(
                createWikiPageRecord({
                  frontmatter: rebuiltFm,
                  body: normalizeMermaidBlocks(rebuiltBody),
                }),
                {
                  expectedVersion: existingPage.frontmatter.version,
                  reason: `retract_rebuild:${sourceId}`,
                  authorId: ctx.user_id,
                  allowHumanOverride: false,
                  callerCtx: ctx,
                },
              );
              rebuiltPages.push(slug);
            } catch (err) {
              if (err instanceof TenantAccessDeniedError) {
                throw err;
              }
              if (err instanceof HumanLockedBlockViolationError) {
                manualReason = "human_locked";
              } else if (err instanceof OptimisticLockConflictError) {
                manualReason = "concurrent_conflict";
              } else {
                throw err;
              }
            }
          } else {
            manualReason = "no_matching_surviving_lines";
          }
        }
      } else {
        manualReason = "page_not_accessible_to_caller";
      }

      const wasRebuilt = rebuiltPages.includes(slug);
      if (!wasRebuilt && pageAccessible) {
        manualRecompilePages.push(slug);
      }

      await this.store.createReview(
        createWikiReviewItem({
          tenant_id: ctx.tenant_id,
          kind: "stale",
          slug,
          severity: wasRebuilt ? "LOW" : "MEDIUM",
          summary: wasRebuilt
            ? `[retract_rebuilt] Source '${sourceId}' was retracted; page '${slug}' was automatically rebuilt from surviving sources.`
            : `[retract_manual_recompile:${manualReason ?? "manual"}] Source '${sourceId}' was retracted; page '${slug}' requires manual recompilation.`,
          acl_roles: reviewAcl,
        }),
      );
    }

    await this.store.appendLog(
      createWikiLogEntry({
        tenant_id: ctx.tenant_id,
        operation: "retract",
        summary: `Retracted source '${sourceId}' (deleted=${deletedPages.length}, recompile=${visibleRecompilePages.length}, rebuilt=${rebuiltPages.length}, manual=${manualRecompilePages.length})`,
        affected_slugs: [...deletedPages, ...visibleRecompilePages],
        acl_roles: retractedAcl,
      }),
    );

    return {
      retracted: true,
      source_id: sourceId,
      deleted_pages: deletedPages,
      recompile_pages: visibleRecompilePages,
      rebuilt_pages: rebuiltPages,
      manual_recompile_pages: manualRecompilePages,
    };
  }
}
