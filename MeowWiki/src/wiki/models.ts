/**
 * Knowledge-as-Code Wiki Data Models, Safe YAML Frontmatter Parser, and Human-Locked Block Guards.
 *
 * Zero dependency on VectorIndex or EmbeddingProvider — runs 100% standalone.
 */

import crypto from "node:crypto";

import { splitLines } from "@meowai/core";
import YAML from "yaml";
import { z } from "zod";

import { MeowWikiError } from "../domain/errors.js";
import { TaintLevel, computeSha256 } from "../domain/models.js";

export type WikiPageType = "source" | "concept" | "entity" | "synthesis" | "decision";
export type WikiPageStatus = "draft" | "active" | "contested" | "superseded";
export type WikiConfidence = "high" | "medium" | "low";
export type WikiReviewStatus = "open" | "resolved" | "dismissed";
export type WikiReviewKind =
  | "contradiction"
  | "broken_link"
  | "orphan"
  | "stale"
  | "edit_proposal"
  | "dream_pr"
  | "shrink_blocked";
export type WikiLogOperation =
  | "ingest"
  | "query"
  | "lint"
  | "dream"
  | "file_back"
  | "edit"
  | "rollback"
  | "retract";

const WIKILINK_RE = /\[\[([^[\]|]+)(?:\|[^[\]]+)?\]\]/g;
const HUMAN_LOCKED_RE =
  /<!--\s*human-locked:\s*start\s*-->([\s\S]*?)<!--\s*human-locked:\s*end\s*-->/gi;
const FORBIDDEN_YAML_KEYS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

export class WikiSchemaError extends MeowWikiError {
  public override readonly code = "WIKI_SCHEMA_VIOLATION";

  public constructor(message: string, options: { recoverableHint?: string | null } = {}) {
    super(message, {
      safePublicMessage: "Wiki page schema or frontmatter validation failed.",
      recoverableHint: options.recoverableHint ?? null,
    });
  }
}

export class HumanLockedBlockViolationError extends MeowWikiError {
  public override readonly code = "WIKI_HUMAN_LOCKED_VIOLATION";

  public constructor(slug: string) {
    super(
      `Attempted unauthorized modification of human-locked block(s) in wiki page '${slug}'.`,
      {
        safePublicMessage: "Human-locked sections cannot be modified by automated agents.",
        recoverableHint:
          "Preserve all <!-- human-locked: start --> ... <!-- human-locked: end --> blocks verbatim.",
      },
    );
  }
}

export { splitLines };

export function extractWikilinks(markdown: string): string[] {
  const lines = markdown.split(/\r?\n/);
  let inFence = false;
  const found = new Set<string>();
  for (const line of lines) {
    if (line.trim().startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) {
      continue;
    }
    for (const match of line.matchAll(WIKILINK_RE)) {
      const target = (match[1] ?? "").trim().replace(/^\/+|\/+$/g, "");
      if (target) {
        found.add(target);
      }
    }
  }
  return [...found].sort();
}

export function extractHumanLockedHashes(markdown: string): string[] {
  const digests: string[] = [];
  for (const match of markdown.matchAll(HUMAN_LOCKED_RE)) {
    const block = (match[1] ?? "").trim();
    digests.push(crypto.createHash("sha256").update(block, "utf8").digest("hex"));
  }
  return digests;
}

export function assertHumanLockedBlocksIntact(options: {
  slug: string;
  existingMarkdown: string;
  candidateMarkdown: string;
  allowHumanOverride?: boolean;
}): void {
  if (options.allowHumanOverride) {
    return;
  }
  const oldHashes = extractHumanLockedHashes(options.existingMarkdown);
  if (oldHashes.length === 0) {
    return;
  }
  const newHashes = extractHumanLockedHashes(options.candidateMarkdown);
  if (
    oldHashes.length !== newHashes.length ||
    oldHashes.some((h, idx) => h !== newHashes[idx])
  ) {
    throw new HumanLockedBlockViolationError(options.slug);
  }
}

export function safeLoadFrontmatterYaml(
  rawYaml: string,
  options: { maxBytes?: number; maxKeys?: number } = {},
): Record<string, unknown> {
  const maxBytes = options.maxBytes ?? 16384;
  const maxKeys = options.maxKeys ?? 64;
  if (Buffer.byteLength(rawYaml, "utf8") > maxBytes) {
    throw new WikiSchemaError(`YAML frontmatter exceeds ${maxBytes} byte limit.`);
  }

  const doc = YAML.parseDocument(rawYaml);
  if (doc.errors.length > 0) {
    const firstMsg = doc.errors[0]?.message ?? "Unknown YAML syntax error";
    if (/alias|anchor/i.test(firstMsg)) {
      throw new WikiSchemaError(
        "YAML anchors/aliases are forbidden in Wiki frontmatter (anti-Alias-Bomb).",
      );
    }
    throw new WikiSchemaError(`Malformed YAML frontmatter: ${firstMsg}`);
  }

  let foundAnchorOrAlias = false;
  let forbiddenKeyFound: string | null = null;

  YAML.visit(doc, {
    Alias() {
      foundAnchorOrAlias = true;
      return YAML.visit.BREAK;
    },
    Pair(_key, pair) {
      const kNode = pair.key;
      if (YAML.isScalar(kNode) && typeof kNode.value === "string" && FORBIDDEN_YAML_KEYS.has(kNode.value)) {
        forbiddenKeyFound = kNode.value;
        return YAML.visit.BREAK;
      }
      return undefined;
    },
    Node(_key, node) {
      if (node && typeof node === "object" && "anchor" in node && node.anchor) {
        foundAnchorOrAlias = true;
        return YAML.visit.BREAK;
      }
      return undefined;
    },
  });

  if (foundAnchorOrAlias) {
    throw new WikiSchemaError(
      "YAML anchors/aliases are forbidden in Wiki frontmatter (anti-Alias-Bomb).",
    );
  }
  if (forbiddenKeyFound !== null) {
    throw new WikiSchemaError(
      `Forbidden prototype-pollution frontmatter key detected: ${JSON.stringify(forbiddenKeyFound)}`,
    );
  }

  let parsed: unknown;
  try {
    parsed = doc.toJS({ maxAliasCount: 0 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/alias|anchor/i.test(msg)) {
      throw new WikiSchemaError(
        "YAML anchors/aliases are forbidden in Wiki frontmatter (anti-Alias-Bomb).",
      );
    }
    throw new WikiSchemaError(`Malformed YAML frontmatter: ${msg}`);
  }

  if (parsed === null || parsed === undefined) {
    return {};
  }
  if (typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WikiSchemaError("YAML frontmatter root must be a mapping.");
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length > maxKeys) {
    throw new WikiSchemaError(`YAML frontmatter exceeds ${maxKeys} keys.`);
  }
  const clean: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const [k, v] of entries) {
    if (typeof k !== "string" || FORBIDDEN_YAML_KEYS.has(k)) {
      throw new WikiSchemaError(`Forbidden or non-string frontmatter key: ${JSON.stringify(k)}`);
    }
    clean[k] = v;
  }
  return { ...clean };
}

const DateFieldSchema = z.preprocess(
  (v) => (v instanceof Date ? v : typeof v === "string" ? new Date(v) : v),
  z.date().refine((d) => !Number.isNaN(d.getTime()), "Invalid datetime"),
);

export const WikiFrontmatterSchema = z
  .object({
    id: z
      .string()
      .default(() => `wiki_${crypto.randomBytes(6).toString("hex")}`),
    slug: z
      .string()
      .min(1)
      .max(200)
      .refine(
        (s) =>
          !s.startsWith("/") &&
          !s.includes("\\") &&
          !s.includes("\0") &&
          !s.split("/").some((seg) => seg === ".."),
        "Wiki slug must not start with '/', contain '\\', null bytes, or '..' traversal segments.",
      ),
    title: z.string().min(1).max(256),
    type: z.enum(["source", "concept", "entity", "synthesis", "decision"]).default("concept"),
    summary: z.string().max(120).default(""),
    aliases: z.array(z.string()).default([]),
    tags: z.array(z.string()).default([]),
    status: z.enum(["draft", "active", "contested", "superseded"]).default("active"),
    confidence: z.enum(["high", "medium", "low"]).default("high"),
    sources: z.array(z.string()).default([]),
    tenant_id: z.string().min(1).max(128),
    acl_roles: z.array(z.string()).default(["public"]),
    locked_by_human: z.boolean().default(false),
    valid_from: DateFieldSchema.default(() => new Date()),
    valid_to: DateFieldSchema.nullable().optional().default(null),
    git_commit_sha: z.string().nullable().optional().default(null),
    version: z.number().int().min(1).default(1),
    created_at: DateFieldSchema.default(() => new Date()),
    updated_at: DateFieldSchema.default(() => new Date()),
    last_verified: DateFieldSchema.default(() => new Date()),
  })
  .strict();

export type WikiFrontmatterInput = z.input<typeof WikiFrontmatterSchema>;
export type WikiFrontmatter = z.output<typeof WikiFrontmatterSchema>;

export function createWikiFrontmatter(input: WikiFrontmatterInput): WikiFrontmatter {
  return WikiFrontmatterSchema.parse(input);
}

export function frontmatterToYamlDict(fm: WikiFrontmatter): Record<string, unknown> {
  return {
    id: fm.id,
    slug: fm.slug,
    title: fm.title,
    type: fm.type,
    summary: fm.summary,
    aliases: [...fm.aliases],
    tags: [...fm.tags],
    status: fm.status,
    confidence: fm.confidence,
    sources: [...fm.sources],
    tenant_id: fm.tenant_id,
    acl_roles: [...new Set(fm.acl_roles)].sort(),
    locked_by_human: fm.locked_by_human,
    valid_from: fm.valid_from.toISOString(),
    valid_to: fm.valid_to ? fm.valid_to.toISOString() : null,
    git_commit_sha: fm.git_commit_sha,
    version: fm.version,
    created_at: fm.created_at.toISOString(),
    updated_at: fm.updated_at.toISOString(),
    last_verified: fm.last_verified.toISOString(),
  };
}

export function renderWikiMarkdown(frontmatter: WikiFrontmatter, body: string): string {
  const yamlText = YAML.stringify(frontmatterToYamlDict(frontmatter), {
    lineWidth: 0,
  }).trim();
  const cleanBody = body.trim();
  return `---\n${yamlText}\n---\n\n${cleanBody}\n`;
}

export function parseWikiMarkdown(markdown: string): [WikiFrontmatter, string] {
  const text = markdown.replace(/^\ufeff/, "");
  if (!text.startsWith("---\n") && !text.startsWith("---\r\n")) {
    throw new WikiSchemaError("Wiki page must start with YAML frontmatter delimited by '---'.");
  }
  const match = /^---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)([\s\S]*)$/.exec(text);
  if (!match) {
    throw new WikiSchemaError("Unterminated YAML frontmatter block.");
  }
  const rawYaml = match[1] ?? "";
  const body = (match[2] ?? "").trim();
  const data = safeLoadFrontmatterYaml(rawYaml);
  try {
    const fm = WikiFrontmatterSchema.parse(data);
    return [fm, body];
  } catch (err) {
    throw new WikiSchemaError(`Frontmatter schema validation failed: ${String(err)}`);
  }
}

export interface RawSourceInput {
  source_id: string;
  tenant_id: string;
  title: string;
  rel_path: string;
  category?: string;
  content: string;
  acl_roles?: Iterable<string>;
  content_hash?: string;
  taint_level?: TaintLevel;
  created_at?: Date;
  metadata?: Record<string, unknown>;
}

export interface RawSource {
  readonly source_id: string;
  readonly tenant_id: string;
  readonly title: string;
  readonly rel_path: string;
  readonly category: string;
  readonly content: string;
  readonly acl_roles: ReadonlySet<string>;
  readonly content_hash: string;
  readonly taint_level: TaintLevel;
  readonly created_at: Date;
  readonly metadata: Record<string, unknown>;
}

export function createRawSource(input: RawSourceInput): RawSource {
  if (!input.source_id || !input.tenant_id || !input.title || !input.rel_path || !input.content) {
    throw new Error("RawSource requires source_id, tenant_id, title, rel_path, content");
  }
  return Object.freeze({
    source_id: input.source_id,
    tenant_id: input.tenant_id,
    title: input.title,
    rel_path: input.rel_path,
    category: input.category ?? "general",
    content: input.content,
    acl_roles: new Set(input.acl_roles ?? ["public"]),
    content_hash: input.content_hash || computeSha256(input.content),
    taint_level: input.taint_level ?? TaintLevel.TRUSTED,
    created_at: input.created_at ?? new Date(),
    metadata: { ...(input.metadata ?? {}) },
  });
}

export interface WikiPageRecord {
  frontmatter: WikiFrontmatter;
  body: string;
  markdown: string;
  wikilinks: string[];
  human_locked_hashes: string[];
  source_sha256: string;
  line_count: number;
}

export function createWikiPageRecord(input: {
  frontmatter: WikiFrontmatter;
  body: string;
  markdown?: string;
  wikilinks?: string[];
  human_locked_hashes?: string[];
  source_sha256?: string;
  line_count?: number;
}): WikiPageRecord {
  const markdown = input.markdown || renderWikiMarkdown(input.frontmatter, input.body);
  const wikilinks =
    input.wikilinks && input.wikilinks.length > 0 ? [...input.wikilinks] : extractWikilinks(input.body);
  const human_locked_hashes = input.human_locked_hashes ?? extractHumanLockedHashes(input.body);
  const source_sha256 = input.source_sha256 || computeSha256(markdown);
  const line_count = input.line_count ?? splitLines(markdown).length;
  return {
    frontmatter: input.frontmatter,
    body: input.body,
    markdown,
    wikilinks,
    human_locked_hashes,
    source_sha256,
    line_count,
  };
}

export interface WikiContribution {
  readonly tenant_id: string;
  readonly source_id: string;
  readonly page_slug: string;
  readonly source_sha256: string;
  readonly updated_at: Date;
}

export function createWikiContribution(input: {
  tenant_id: string;
  source_id: string;
  page_slug: string;
  source_sha256: string;
  updated_at?: Date;
}): WikiContribution {
  return Object.freeze({
    tenant_id: input.tenant_id,
    source_id: input.source_id,
    page_slug: input.page_slug,
    source_sha256: input.source_sha256,
    updated_at: input.updated_at ?? new Date(),
  });
}

export interface WikiPageRevision {
  readonly revision_id: string;
  readonly tenant_id: string;
  readonly slug: string;
  readonly version: number;
  readonly markdown: string;
  readonly reason: string;
  readonly author_id: string;
  readonly created_at: Date;
}

export function createWikiPageRevision(input: {
  revision_id?: string;
  tenant_id: string;
  slug: string;
  version: number;
  markdown: string;
  reason?: string;
  author_id?: string;
  created_at?: Date;
}): WikiPageRevision {
  return Object.freeze({
    revision_id: input.revision_id ?? `rev_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    slug: input.slug,
    version: input.version,
    markdown: input.markdown,
    reason: input.reason ?? "update",
    author_id: input.author_id ?? "system",
    created_at: input.created_at ?? new Date(),
  });
}

export interface WikiReviewItem {
  review_id: string;
  tenant_id: string;
  kind: WikiReviewKind;
  slug: string;
  severity: "HIGH" | "MEDIUM" | "LOW";
  summary: string;
  diff_preview: string;
  status: WikiReviewStatus;
  acl_roles: string[];
  created_at: Date;
  resolved_at: Date | null;
}

export function createWikiReviewItem(input: {
  review_id?: string;
  tenant_id: string;
  kind: WikiReviewKind;
  slug: string;
  severity?: "HIGH" | "MEDIUM" | "LOW";
  summary: string;
  diff_preview?: string;
  status?: WikiReviewStatus;
  acl_roles?: Iterable<string>;
  created_at?: Date;
  resolved_at?: Date | null;
}): WikiReviewItem {
  const roles = [...new Set(input.acl_roles ?? ["public"])].sort();
  return {
    review_id: input.review_id ?? `revq_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    kind: input.kind,
    slug: input.slug,
    severity: input.severity ?? "MEDIUM",
    summary: input.summary,
    diff_preview: input.diff_preview ?? "",
    status: input.status ?? "open",
    acl_roles: roles.length > 0 ? roles : ["public"],
    created_at: input.created_at ?? new Date(),
    resolved_at: input.resolved_at ?? null,
  };
}

export interface WikiLogEntry {
  readonly entry_id: string;
  readonly tenant_id: string;
  readonly operation: WikiLogOperation;
  readonly summary: string;
  readonly affected_slugs: string[];
  readonly acl_roles: string[];
  readonly created_at: Date;
}

export function createWikiLogEntry(input: {
  entry_id?: string;
  tenant_id: string;
  operation: WikiLogOperation;
  summary: string;
  affected_slugs?: string[];
  acl_roles?: Iterable<string>;
  created_at?: Date;
}): WikiLogEntry {
  const roles = [...new Set(input.acl_roles ?? ["public"])].sort();
  return Object.freeze({
    entry_id: input.entry_id ?? `log_${crypto.randomBytes(6).toString("hex")}`,
    tenant_id: input.tenant_id,
    operation: input.operation,
    summary: input.summary,
    affected_slugs: [...(input.affected_slugs ?? [])],
    acl_roles: roles.length > 0 ? roles : ["public"],
    created_at: input.created_at ?? new Date(),
  });
}
