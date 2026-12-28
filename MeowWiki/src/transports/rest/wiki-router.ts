/**
 * Standalone `/v1/wiki/*` Fastify REST Router (100% Zero-RAG, Zero-Vector Dependency).
 */

import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import { SandboxSecurityError, resolveContainedPath } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { RequestContext } from "../../domain/context.js";
import { MeowWikiError } from "../../domain/errors.js";
import { SignedReceiptSchema } from "../../security/approval.js";
import { SAFE_BIZ_DATE_RE } from "../../wiki/dreaming.js";
import { deriveConservativeCallerAcl, intersectAclRoleSets } from "../../wiki/ingest.js";
import {
  createRawSource,
  frontmatterToYamlDict,
  parseWikiMarkdown,
  renderWikiMarkdown,
} from "../../wiki/models.js";
import {
  WIKI_VIEW_KINDS,
  WikiMultiViewCompiler,
  type WikiViewKind,
  assertCleanWritebackSession,
} from "../../wiki/multi-view.js";
import { safeUtf8Filename } from "../../wiki/raw-store.js";
import type { WikiService } from "../../wiki/service.js";
import { SAFE_SKILL_NAME_RE, exportWikiSkillZip } from "../../wiki/skill-exporter.js";
import { type BearerAuthVerifier, requireWikiWriter } from "../auth.js";

const WikiRawSourcePayloadSchema = z
  .object({
    source_id: z.string().min(1).max(128),
    title: z.string().min(1).max(256),
    content: z.string().min(1),
    category: z.string().optional().default("general"),
    acl_roles: z.array(z.string()).optional().default(["public"]),
    auto_compile: z.boolean().optional().default(true),
  })
  .strict();

const WikiSearchPayloadSchema = z
  .object({
    query: z.string().min(1).max(2000),
    top_k: z.number().int().min(1).max(20).optional().default(8),
    page_type: z.string().nullable().optional().default(null),
    tag: z.string().nullable().optional().default(null),
    enable_graph_expansion: z.boolean().optional().default(true),
  })
  .strict();

const WikiQueryPayloadSchema = z
  .object({
    question: z.string().min(1).max(4000),
    top_k: z.number().int().min(1).max(12).optional().default(5),
    page_type: z.string().nullable().optional().default(null),
  })
  .strict();

const WikiFileBackPayloadSchema = z
  .object({
    title: z.string().min(1).max(200),
    question: z.string().min(1).max(2000),
    answer: z.string().min(1).max(16000),
    source_slugs: z.array(z.string()).optional().default([]),
    auto_publish: z.boolean().optional().default(false),
  })
  .strict();

const WikiProposeEditPayloadSchema = z
  .object({
    slug: z.string().min(1).max(200),
    expected_version: z.number().int().min(1),
    patch_body: z.string().min(1),
    reason: z.string().min(1).max(500),
    idempotency_key: z.string().min(1).max(128),
  })
  .strict();

const WikiResumeApprovalPayloadSchema = z
  .object({
    human_receipt: SignedReceiptSchema,
    agent_receipt: SignedReceiptSchema,
  })
  .strict();

const WikiRollbackPayloadSchema = z
  .object({
    target_version: z.number().int().min(1),
    allow_human_override: z.boolean().optional().default(false),
  })
  .strict();

const WikiAutoFixPayloadSchema = z
  .object({
    create_stubs_for_broken_links: z.boolean().optional().default(true),
  })
  .strict();

const WikiDreamPayloadSchema = z
  .object({
    session_notes: z.array(z.string()).optional().default([]),
    biz_date: z.string().regex(SAFE_BIZ_DATE_RE, "biz_date must be YYYY-MM-DD").nullable().optional().default(null),
    dry_run: z.boolean().optional().default(true),
    acl_roles: z.array(z.string().min(1)).nullable().optional().default(null),
  })
  .strict();

const WikiSkillExportPayloadSchema = z
  .object({
    skill_name: z
      .string()
      .regex(SAFE_SKILL_NAME_RE, "skill_name must match /^[a-zA-Z0-9_-]{1,64}$/")
      .optional()
      .default("enterprise-wiki-kb"),
    description_scope: z
      .string()
      .max(512)
      .optional()
      .default(
        "Querying compiled enterprise Wiki pages, product entities, SOPs, and verified raw sources.",
      ),
  })
  .strict();

const WikiVaultExportPayloadSchema = z
  .object({
    vault_dir: z.string().min(1).max(512),
  })
  .strict();

const WikiProbePayloadSchema = z
  .object({
    query: z.string().trim().min(1).max(2000),
  })
  .strict();

const WikiRawSessionPayloadSchema = z
  .object({
    session_id: z.string().min(1).max(128),
    title: z.string().min(1).max(256).optional(),
    content: z.string().min(1),
    thread_polluted: z.boolean().optional().default(false),
    verifier_passed: z.boolean(),
    origin: z.string().min(1).max(128).optional().default("external_agent"),
    acl_roles: z.array(z.string().min(1)).nullable().optional().default(null),
  })
  .strict();

const WikiRevisionRollbackPayloadSchema = z
  .object({
    slug: z.string().trim().min(1).max(200),
  })
  .strict();

const WikiSupersedePayloadSchema = z
  .object({
    new_slug: z.string().trim().min(1).max(200),
    reason: z.string().trim().min(1).max(500).optional(),
    valid_to: z.string().datetime().nullable().optional(),
  })
  .strict();

function safeDecodePathParam(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function queryStr(req: FastifyRequest, key: string): string | null {
  const q = req.query as Record<string, unknown> | undefined;
  const val = q?.[key];
  if (val === undefined || val === null || val === "") {
    return null;
  }
  return String(val);
}

function queryInt(req: FastifyRequest, key: string, fallback: number): number {
  const raw = queryStr(req, key);
  if (raw === null) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isNaN(parsed) ? fallback : parsed;
}

function queryOptInt(req: FastifyRequest, key: string): number | null {
  const raw = queryStr(req, key);
  if (raw === null) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isNaN(parsed) ? null : parsed;
}

function queryBool(req: FastifyRequest, key: string, fallback: boolean): boolean {
  const raw = queryStr(req, key);
  if (raw === null) return fallback;
  const low = raw.toLowerCase();
  if (low === "true" || low === "1") return true;
  if (low === "false" || low === "0") return false;
  return fallback;
}

export function registerWikiRestRoutes(
  app: FastifyInstance,
  options: {
    wikiService: WikiService;
    authVerifier: BearerAuthVerifier;
    vaultExportRoot?: string | null;
  },
): void {
  const { wikiService, authVerifier } = options;
  const exportRoot = path.resolve(
    options.vaultExportRoot ||
      process.env["MEOWWIKI_VAULT_EXPORT_ROOT"] ||
      path.join(os.tmpdir(), "meowwiki_vault_exports"),
  );

  const authCtx = (req: FastifyRequest): RequestContext => {
    const header = typeof req.headers["authorization"] === "string" ? req.headers["authorization"] : null;
    return authVerifier.verifyAuthorizationHeader(header);
  };

  // ------------------------------------------------------------------
  // Immutable `raw/` Sources & Fan-Out Compilation
  // ------------------------------------------------------------------
  app.post("/v1/wiki/sources", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_ingest_source");
    const body = WikiRawSourcePayloadSchema.parse(req.body);
    reply.header("Cache-Control", "private, no-store");

    const fname = safeUtf8Filename(body.source_id, { suffix: ".md" });
    const raw = createRawSource({
      source_id: body.source_id,
      tenant_id: ctx.tenant_id,
      title: body.title,
      rel_path: `raw/sources/${fname}`,
      category: body.category,
      content: body.content,
      acl_roles: body.acl_roles,
    });
    if (body.auto_compile) {
      const compiled = await wikiService.ingest_engine.ingestSource(ctx, raw);
      return reply
        .code(201)
        .send({ source_id: raw.source_id, rel_path: raw.rel_path, compile: compiled });
    }
    const [, changed] = await wikiService.store.putRawSource(raw, { callerCtx: ctx });
    return reply
      .code(201)
      .send({ source_id: raw.source_id, rel_path: raw.rel_path, changed });
  });

  app.get("/v1/wiki/sources", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const category = queryStr(req, "category");
    const sources = await wikiService.store.listRawSources(ctx, { category });
    return {
      sources: sources.map((s) => ({
        source_id: s.source_id,
        title: s.title,
        rel_path: s.rel_path,
        category: s.category,
        content_hash: s.content_hash,
      })),
    };
  });

  app.get("/v1/wiki/sources/:source_id", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    const { source_id } = req.params as { source_id: string };
    const startLine = queryInt(req, "start_line", 1);
    const endLine = queryOptInt(req, "end_line");
    const src = await wikiService.store.getRawSource(ctx, source_id);
    if (!src) {
      return reply.code(404).send({ detail: "Raw source not found or access denied." });
    }
    const [text, nextCursor] = await wikiService.store.readRawLines(ctx, source_id, {
      startLine,
      endLine,
    });
    return {
      source_id: src.source_id,
      title: src.title,
      rel_path: src.rel_path,
      content: text,
      next_cursor: nextCursor,
    };
  });

  app.delete("/v1/wiki/sources/:source_id", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_retract_source");
    const { source_id } = req.params as { source_id: string };
    const res = await wikiService.ingest_engine.retractSource(ctx, source_id);
    if (!res["retracted"]) {
      return reply.code(404).send({ detail: "Raw source not found or access denied." });
    }
    return res;
  });

  app.post("/v1/wiki/compile/:source_id", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_ingest_source");
    const { source_id } = req.params as { source_id: string };
    const force = queryBool(req, "force", true);
    const src = await wikiService.store.getRawSource(ctx, source_id);
    if (!src) {
      return reply.code(404).send({ detail: "Raw source not found or access denied." });
    }
    return wikiService.ingest_engine.ingestSource(ctx, src, { forceRecompile: force });
  });

  // ------------------------------------------------------------------
  // Navigation: Index, Sub-Index, PageRank DocMap, Changelog
  // ------------------------------------------------------------------
  app.get("/v1/wiki/index", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    return { index_markdown: await wikiService.store.renderIndexMd(ctx) };
  });

  app.get("/v1/wiki/sub-index/:domain", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const { domain } = req.params as { domain: string };
    return { domain, markdown: await wikiService.store.renderSubIndexMd(ctx, domain) };
  });

  app.get("/v1/wiki/docmap", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    return wikiService.search_engine.buildDocmap(ctx);
  });

  app.get("/v1/wiki/log", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const limit = Math.max(1, Math.min(500, queryInt(req, "limit", 50)));
    return { log_markdown: await wikiService.store.renderLogMd(ctx, { limit }) };
  });

  // ------------------------------------------------------------------
  // Pages, Backlinks, Revisions & 1-Click Rollback
  // ------------------------------------------------------------------
  app.get("/v1/wiki/pages", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const pageType = queryStr(req, "page_type");
    const tag = queryStr(req, "tag");
    const status = queryStr(req, "status");
    const pages = await wikiService.store.listPages(ctx, { pageType, tag, status });
    return {
      pages: pages.map((p) => ({
        slug: p.frontmatter.slug,
        title: p.frontmatter.title,
        type: p.frontmatter.type,
        status: p.frontmatter.status,
        summary: p.frontmatter.summary,
        version: p.frontmatter.version,
        line_count: p.line_count,
      })),
    };
  });

  app.get("/v1/wiki/revisions/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    const slug = safeDecodePathParam(String((req.params as Record<string, string>)["*"] ?? ""));
    if (slug === null) {
      return reply.code(400).send({ error: "INVALID_URL_ENCODING", detail: "Malformed percent-encoding in slug." });
    }
    const revs = await wikiService.store.listRevisions(ctx, slug);
    if (revs.length === 0) {
      return reply.code(404).send({ detail: "Wiki page not found or access denied." });
    }
    return {
      slug,
      revisions: revs.map((r) => ({
        revision_id: r.revision_id,
        version: r.version,
        reason: r.reason,
        author_id: r.author_id,
        created_at: r.created_at.toISOString(),
      })),
    };
  });

  app.post("/v1/wiki/rollback/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_rollback");
    const slug = safeDecodePathParam(String((req.params as Record<string, string>)["*"] ?? ""));
    if (slug === null) {
      return reply.code(400).send({ error: "INVALID_URL_ENCODING", detail: "Malformed percent-encoding in slug." });
    }
    const body = WikiRollbackPayloadSchema.parse(req.body);
    try {
      const restored = await wikiService.store.rollbackPage(ctx, slug, {
        targetVersion: body.target_version,
        allowHumanOverride: body.allow_human_override,
      });
      return {
        slug: restored.frontmatter.slug,
        new_version: restored.frontmatter.version,
        rolled_back_to: body.target_version,
      };
    } catch (err) {
      if (err instanceof MeowWikiError) {
        throw err;
      }
      if (err instanceof Error && err.message.toLowerCase().includes("not found")) {
        return reply.code(404).send({ detail: "Revision or wiki page not found." });
      }
      throw err;
    }
  });

  app.get("/v1/wiki/pages/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    const slug = safeDecodePathParam(String((req.params as Record<string, string>)["*"] ?? ""));
    if (slug === null) {
      return reply.code(400).send({ error: "INVALID_URL_ENCODING", detail: "Malformed percent-encoding in slug." });
    }
    const startLine = queryInt(req, "start_line", 1);
    const endLine = queryOptInt(req, "end_line");
    const page = await wikiService.store.getPage(ctx, slug);
    if (!page) {
      const suggestions = await wikiService.search_engine.findSimilarSlugs(ctx, slug);
      return reply.code(404).send({
        detail: {
          message: "Wiki page not found or access denied.",
          similar_slugs: suggestions,
        },
      });
    }
    const [numbered, nextCursor] = await wikiService.store.readPageLines(ctx, slug, {
      startLine,
      endLine,
    });
    const backlinks = await wikiService.store.getBacklinks(ctx, slug);
    return {
      frontmatter: frontmatterToYamlDict(page.frontmatter),
      content: numbered,
      next_cursor: nextCursor,
      outlinks: page.wikilinks,
      backlinks,
      line_count: page.line_count,
    };
  });

  app.post("/v1/wiki/pages/:slug/supersede", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_propose_edit");
    const rawSlug = String((req.params as { slug: string }).slug ?? "");
    const oldSlug = safeDecodePathParam(rawSlug);
    if (oldSlug === null) {
      return reply.code(400).send({ error: "INVALID_URL_ENCODING", detail: "Malformed percent-encoding in slug." });
    }
    const body = WikiSupersedePayloadSchema.parse(req.body);
    return wikiService.ingest_engine.supersedePage(ctx, {
      oldSlug,
      newSlug: body.new_slug,
      reason: body.reason,
      validTo: body.valid_to ? new Date(body.valid_to) : null,
    });
  });

  // ------------------------------------------------------------------
  // Standalone Zero-Vector Search, 3-Tier Query & `file-back`
  // ------------------------------------------------------------------
  app.post("/v1/wiki/search", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    wikiService.control_plane.assertToolAvailable("wiki_search");
    const body = WikiSearchPayloadSchema.parse(req.body);
    const res = await wikiService.search_engine.search(ctx, body.query, {
      topK: body.top_k,
      pageType: body.page_type,
      tag: body.tag,
      enableGraphExpansion: body.enable_graph_expansion,
    });
    return {
      query: res.query,
      bm25_short_circuit: res.bm25_short_circuit,
      expanded_graph_slugs: res.expanded_graph_slugs,
      hits: res.hits.map((h) => ({
        slug: h.page.frontmatter.slug,
        title: h.page.frontmatter.title,
        type: h.page.frontmatter.type,
        status: h.page.frontmatter.status,
        tenant_id: h.page.frontmatter.tenant_id,
        acl_roles: [...h.page.frontmatter.acl_roles],
        version: h.page.frontmatter.version,
        line_count: h.page.line_count,
        score: h.score,
        matched_via: h.matched_via,
        snippet: h.snippet,
      })),
    };
  });

  app.post("/v1/wiki/query", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    wikiService.control_plane.assertToolAvailable("wiki_query");
    const body = WikiQueryPayloadSchema.parse(req.body);
    reply.header("Cache-Control", "private, no-store");
    return wikiService.query_engine.query(ctx, body.question, {
      topK: body.top_k,
      pageType: body.page_type,
    });
  });

  app.post("/v1/wiki/file-back", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_file_back");
    const body = WikiFileBackPayloadSchema.parse(req.body);
    return wikiService.query_engine.fileBack(ctx, {
      title: body.title,
      question: body.question,
      answer: body.answer,
      sourceSlugs: body.source_slugs,
      autoPublish: body.auto_publish,
    });
  });

  // ------------------------------------------------------------------
  // L2 Edit Proposals, HITL Reviews, Linter, AutoFix & Dreaming
  // ------------------------------------------------------------------
  app.post("/v1/wiki/propose-edit", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_propose_edit");
    const body = WikiProposeEditPayloadSchema.parse(req.body);
    try {
      return await wikiService.proposeEdit(ctx, {
        slug: body.slug,
        expectedVersion: body.expected_version,
        patchBody: body.patch_body,
        reason: body.reason,
        idempotencyKey: body.idempotency_key,
      });
    } catch (err) {
      if (err instanceof MeowWikiError) {
        throw err;
      }
      if (err instanceof Error && err.message.toLowerCase().includes("not found")) {
        return reply.code(404).send({ detail: "Wiki page not found or access denied." });
      }
      throw err;
    }
  });

  app.post("/v1/wiki/approvals/:ticket_id/resume", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_propose_edit");
    const { ticket_id } = req.params as { ticket_id: string };
    const body = WikiResumeApprovalPayloadSchema.parse(req.body);
    return wikiService.resumeApprovedEdit(ctx, {
      ticketId: ticket_id,
      humanReceipt: body.human_receipt,
      agentReceipt: body.agent_receipt,
    });
  });

  app.get("/v1/wiki/reviews", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const q = req.query as Record<string, unknown> | undefined;
    const hasStatus =
      q !== undefined &&
      Object.prototype.hasOwnProperty.call(q, "status") &&
      q["status"] !== undefined;
    const status: string | null = hasStatus
      ? q["status"] === null
        ? null
        : String(q["status"])
      : "open";
    const items = await wikiService.store.listReviews(ctx, { status });
    return {
      reviews: items.map((i) => ({
        ...i,
        created_at: i.created_at.toISOString(),
        resolved_at: i.resolved_at ? i.resolved_at.toISOString() : null,
      })),
    };
  });

  app.post("/v1/wiki/lint", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const report = await wikiService.linter.runLint(ctx);
    return {
      ...report,
      prompt_messages: report.issues.map((iss) => iss.prompt_message),
    };
  });

  app.post("/v1/wiki/lint/autofix", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_autofix");
    const body = WikiAutoFixPayloadSchema.parse(req.body ?? {});
    return wikiService.linter.autoFix(ctx, {
      createStubsForBrokenLinks: body.create_stubs_for_broken_links,
    });
  });

  app.post("/v1/wiki/dream", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    const body = WikiDreamPayloadSchema.parse(req.body ?? {});
    if (body.dry_run) {
      wikiService.control_plane.assertServiceAvailable();
    } else {
      wikiService.control_plane.assertWriteAllowed("wiki_dream");
    }
    return wikiService.dreamer.runNightlyDream(ctx, {
      sessionNotes: body.session_notes,
      bizDate: body.biz_date,
      dryRun: body.dry_run,
      aclRoles: body.acl_roles,
    });
  });

  // ------------------------------------------------------------------
  // Reverse Exports: Portable `SKILL.md` ZIP & Obsidian Markdown Vault
  // ------------------------------------------------------------------
  app.post("/v1/wiki/export/skill-pack", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    const body = WikiSkillExportPayloadSchema.parse(req.body ?? {});
    const [zipBytes, meta] = await exportWikiSkillZip(ctx, {
      store: wikiService.store,
      searchEngine: wikiService.search_engine,
      skillName: body.skill_name,
      descriptionScope: body.description_scope,
    });
    return reply
      .type("application/zip")
      .header("Content-Disposition", `attachment; filename="${body.skill_name}.zip"`)
      .header("Cache-Control", "private, no-store")
      .header("X-Wiki-Pages-Included", String(meta["pages_included"]))
      .send(zipBytes);
  });

  app.post("/v1/wiki/export/obsidian-vault", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    wikiService.control_plane.assertWriteAllowed("wiki_export_vault");
    const body = WikiVaultExportPayloadSchema.parse(req.body);
    if (!ctx.acl_roles.has("admin")) {
      return reply.code(403).send({ detail: "ADMIN_ROLE_REQUIRED" });
    }
    const rawTarget = body.vault_dir.trim();
    if (
      !rawTarget ||
      rawTarget.startsWith("/") ||
      rawTarget.startsWith("\\") ||
      path.isAbsolute(rawTarget)
    ) {
      return reply.code(400).send({ detail: "VAULT_EXPORT_PATH_MUST_BE_RELATIVE_SUBDIR" });
    }
    await fsp.mkdir(exportRoot, { recursive: true });
    let safeDir: string;
    try {
      const safeTenantSegment = safeUtf8Filename(ctx.tenant_id, { suffix: "" });
      const tenantRoot = resolveContainedPath(exportRoot, safeTenantSegment);
      await fsp.mkdir(tenantRoot, { recursive: true });
      safeDir = resolveContainedPath(tenantRoot, rawTarget);
    } catch (err) {
      if (err instanceof SandboxSecurityError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
    return wikiService.vault_sync.exportVault(ctx, safeDir);
  });

  // ------------------------------------------------------------------
  // Cross-Template Contracts: MeowGate /probe, Multi-View, ASI06 Gate & Saga Rollback
  // ------------------------------------------------------------------
  app.post("/v1/wiki/probe", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    const body = WikiProbePayloadSchema.parse(req.body ?? {});
    return wikiService.search_engine.absoluteHybridProbe(ctx, body.query);
  });

  app.get("/v1/wiki/views/:view_kind", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    const { view_kind } = req.params as { view_kind: string };
    if (!(WIKI_VIEW_KINDS as readonly string[]).includes(view_kind)) {
      return reply.code(422).send({ detail: `Unsupported view_kind: ${view_kind}` });
    }
    const pages = await wikiService.store.listPages(ctx);
    return new WikiMultiViewCompiler().compileView({
      viewKind: view_kind as WikiViewKind,
      pages,
    });
  });

  app.post("/v1/wiki/raw/sessions", async (req: FastifyRequest) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_ingest_source");
    const body = WikiRawSessionPayloadSchema.parse(req.body ?? {});
    assertCleanWritebackSession({
      threadPolluted: body.thread_polluted,
      verifierPassed: body.verifier_passed,
      origin: body.origin,
    });
    const sessionId = body.session_id;
    const title = body.title ?? `Postmortem ${sessionId}`;
    const resolvedAclRoles = deriveConservativeCallerAcl(ctx, body.acl_roles);
    const raw = createRawSource({
      source_id: `session_${sessionId}`,
      tenant_id: ctx.tenant_id,
      title,
      rel_path: `raw/sessions/${safeUtf8Filename(sessionId, { suffix: ".md" })}`,
      category: "postmortem",
      content: body.content,
      acl_roles: resolvedAclRoles,
    });
    const res = await wikiService.ingest_engine.ingestSource(ctx, raw);
    return { accepted: true, session_id: sessionId, ingest: res };
  });

  app.post("/v1/wiki/revisions/:version/rollback", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = authCtx(req);
    requireWikiWriter(ctx);
    wikiService.control_plane.assertWriteAllowed("wiki_rollback");
    const rawVer = (req.params as { version: string }).version;
    if (!/^\d+$/.test(rawVer)) {
      return reply.code(422).send({ detail: `Invalid revision version: ${rawVer}` });
    }
    const version = Number.parseInt(rawVer, 10);
    if (!Number.isSafeInteger(version) || version < 1) {
      return reply.code(422).send({ detail: `Invalid revision version: ${rawVer}` });
    }
    const body = WikiRevisionRollbackPayloadSchema.parse(req.body ?? {});
    const slug = body.slug;
    const current = await wikiService.store.getPage(ctx, slug);
    if (!current || !ctx.canAccessRoles(new Set(current.frontmatter.acl_roles))) {
      return reply.code(404).send({ detail: `Wiki page '${slug}' not found.` });
    }
    const revs = await wikiService.store.listRevisions(ctx, slug);
    const target = revs.find((r) => r.version === version);
    if (!target) {
      return reply.code(404).send({ detail: `Revision v${version} not found for '${slug}'.` });
    }
    const [targetFm, targetBody] = parseWikiMarkdown(target.markdown);
    if (!ctx.canAccessRoles(new Set(targetFm.acl_roles))) {
      return reply.code(403).send({ detail: "Caller lacks ACL permission for target revision." });
    }
    const conservativeAcl = intersectAclRoleSets([
      new Set(targetFm.acl_roles),
      new Set(current.frontmatter.acl_roles),
    ]);
    const restoredFm = {
      ...current.frontmatter,
      title: targetFm.title,
      summary: targetFm.summary,
      tags: [...targetFm.tags],
      aliases: [...targetFm.aliases],
      sources: [...targetFm.sources],
      status: targetFm.status,
      confidence: targetFm.confidence,
      acl_roles: conservativeAcl,
    };
    const candidateMd = renderWikiMarkdown(restoredFm, targetBody);
    const restored = {
      ...current,
      body: targetBody,
      markdown: candidateMd,
      frontmatter: restoredFm,
    };
    const saved = await wikiService.store.savePage(restored, {
      reason: `saga_rollback_to_v${version}`,
      authorId: ctx.user_id,
      expectedVersion: current.frontmatter.version,
      callerCtx: ctx,
    });
    return {
      rolled_back: true,
      slug,
      restored_from_version: version,
      new_version: saved.frontmatter.version,
    };
  });
}
