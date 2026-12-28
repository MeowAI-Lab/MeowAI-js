/**
 * Standard Enterprise LLM Wiki MCP Server (`wiki-only` standalone).
 *
 * Production MCP invariants enforced (Ch 07 / Ch 14 / Ch 22):
 * - Key rules placed in the first 512 chars of `instructions`.
 * - Default read-only surface: 6 high-leverage read-only tools (`readOnlyHint=true`).
 * - 3 controlled write tools (`wiki_ingest_source`, `wiki_propose_edit`, `wiki_file_back`)
 *   are registered ONLY when `allowWikiWrite=true` and route edits through L2 proposals/drafts.
 * - UTF-8 binary-search byte cap (`<=32KB`) + 50s chunked continuation cursor on `wiki_query`.
 * - Exposes `wiki://index`, `wiki://log`, `wiki://sub-index/{domain}`, `wiki://page/{+slug}`,
 *   `wiki://raw/{source_id}` Resources/Templates and 4 reusable Wiki Prompts.
 */

import crypto from "node:crypto";

import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ErrorCode, McpError, type ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

import { getRequestContext, type RequestContext } from "../../domain/context.js";
import { MeowWikiError } from "../../domain/errors.js";
import { fenceUntrustedWikiEvidence } from "../../security/injection.js";
import { MEOWWIKI_VERSION } from "../../version.js";
import { deriveConservativeCallerAcl } from "../../wiki/ingest.js";
import { createRawSource } from "../../wiki/models.js";
import { safeUtf8Filename } from "../../wiki/raw-store.js";
import type { WikiService } from "../../wiki/service.js";
import { requireWikiWriter } from "../auth.js";
import { READONLY_ANNOTATIONS, truncateUtf8Bytes } from "./server.js";

export const WIKI_MCP_CORE_INSTRUCTIONS =
  "MeowWiki Standalone Enterprise LLM Wiki (Zero-Vector Knowledge-as-Code). " +
  "RULES: 1) Call wiki_map first to orient via index/DocMap before reading pages. " +
  "2) Use wiki_search + wiki_read_page and follow [[wikilinks]] 1-2 hops; verify exact specs/clauses " +
  "via wiki_read_raw. 3) Preserve [src] vs [inferred]; flag status=contested or stale pages. " +
  "4) NEVER attempt to edit raw/ or <!-- human-locked --> blocks. 5) Tenant/ACL isolation is server-enforced.";

export const WRITE_PROPOSAL_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

async function raceWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
): Promise<{ timedOut: true } | { timedOut: false; value: T }> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.then((value) => ({ timedOut: false as const, value })),
      new Promise<{ timedOut: true }>((resolve) => {
        timer = setTimeout(() => resolve({ timedOut: true }), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function toolJsonResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

export function registerWikiMcp(
  mcp: McpServer,
  wikiService: WikiService,
  options: { allowWikiWrite?: boolean; maxResponseBytes?: number } = {},
): void {
  const allowWikiWrite = options.allowWikiWrite ?? false;
  const maxResponseBytes = options.maxResponseBytes ?? 32768;

  const activeCtx = (): RequestContext => getRequestContext() ?? wikiService.default_mcp_ctx;

  // ------------------------------------------------------------------
  // 6 Default Read-Only Wiki Tools (Zero Vector / Zero RAG!)
  // ------------------------------------------------------------------
  mcp.registerTool(
    "wiki_map",
    {
      description:
        "Inspect authorized Wiki index, domain sub-index, and Personalized PageRank DocMap.",
      inputSchema: {
        domain: z.string().nullable().optional().default(null),
        include_pagerank: z.boolean().optional().default(true),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ domain, include_pagerank }) => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_map");
        const ctx = activeCtx();
        const indexMd = domain
          ? await wikiService.store.renderSubIndexMd(ctx, domain)
          : await wikiService.store.renderIndexMd(ctx);
        const [safeIndex, truncated] = truncateUtf8Bytes(indexMd, {
          maxBytes: Math.floor(maxResponseBytes / 2),
        });
        const payload: Record<string, unknown> = {
          domain: domain || "root",
          index_markdown: safeIndex,
          truncated,
        };
        if (include_pagerank) {
          const docmap = await wikiService.search_engine.buildDocmap(ctx);
          const rawNodes = Array.isArray(docmap["nodes"])
            ? (docmap["nodes"] as Array<Record<string, unknown>>)
            : [];
          const keptNodes: Array<Record<string, unknown>> = [];
          let mapTruncated = truncated;
          const baseBytes = Buffer.byteLength(
            JSON.stringify({
              ...payload,
              truncated: true,
              docmap: { ...docmap, nodes: [] },
            }),
            "utf8",
          );
          let usedBytes = baseBytes;
          for (const node of rawNodes) {
            const nodeBytes = Buffer.byteLength(JSON.stringify(node), "utf8") + 1;
            if (usedBytes + nodeBytes > maxResponseBytes) {
              mapTruncated = true;
              break;
            }
            keptNodes.push(node);
            usedBytes += nodeBytes;
          }
          payload["truncated"] = mapTruncated;
          payload["docmap"] = { ...docmap, nodes: keptNodes };
        }
        return toolJsonResult(payload);
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "wiki_search",
    {
      description:
        "Zero-vector CJK FTS5 BM25 + 4-signal [[wikilinks]] 2-hop graph search over Wiki pages.",
      inputSchema: {
        query: z.string().min(1),
        page_type: z.string().nullable().optional().default(null),
        tag: z.string().nullable().optional().default(null),
        top_k: z.number().int().min(1).max(20).optional().default(8),
        response_format: z.enum(["concise", "detailed"]).optional().default("concise"),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ query, page_type, tag, top_k, response_format }) => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_search");
        const ctx = activeCtx();
        const safeK = Math.max(1, Math.min(top_k, 15));
        const res = await wikiService.search_engine.search(ctx, query, {
          topK: safeK,
          pageType: page_type,
          tag,
        });
        const items: Array<Record<string, unknown>> = [];
        let truncated = false;
        const baseOut: Record<string, unknown> = {
          query,
          bm25_short_circuit: res.bm25_short_circuit,
          expanded_graph_slugs: res.expanded_graph_slugs,
          count: 0,
          truncated: false,
          items: [],
        };
        let usedBytes = Buffer.byteLength(JSON.stringify(baseOut), "utf8");
        for (const hit of res.hits) {
          const remaining = maxResponseBytes - usedBytes;
          if (remaining <= 160) {
            truncated = true;
            break;
          }
          const text = response_format === "concise" ? hit.snippet : hit.page.body;
          const cap = Math.min(
            response_format === "concise" ? 500 : 3000,
            Math.max(64, remaining - 128),
          );
          const [safeText, itemTrunc] = truncateUtf8Bytes(text, { maxBytes: cap });
          if (itemTrunc) truncated = true;
          const entry: Record<string, unknown> = {
            slug: hit.page.frontmatter.slug,
            title: hit.page.frontmatter.title,
            type: hit.page.frontmatter.type,
            status: hit.page.frontmatter.status,
            score: hit.score,
            matched_via: hit.matched_via,
            sources: hit.page.frontmatter.sources,
            content: safeText,
          };
          const entryBytes = Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
          if (items.length > 0 && usedBytes + entryBytes > maxResponseBytes) {
            truncated = true;
            break;
          }
          items.push(entry);
          usedBytes += entryBytes;
        }
        const out: Record<string, unknown> = {
          query,
          bm25_short_circuit: res.bm25_short_circuit,
          expanded_graph_slugs: res.expanded_graph_slugs,
          count: items.length,
          truncated,
          items,
        };
        if (items.length === 0) {
          out["similar_slugs"] = await wikiService.search_engine.findSimilarSlugs(ctx, query);
        }
        return toolJsonResult(out);
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "wiki_read_page",
    {
      description:
        "Read an authorized Wiki page with 1-based line numbers, outlinks, ACL-safe backlinks & sources.",
      inputSchema: {
        slug: z.string().min(1),
        start_line: z.number().int().min(1).optional().default(1),
        end_line: z.number().int().nullable().optional().default(null),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ slug, start_line, end_line }) => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_read_page");
        const ctx = activeCtx();
        const page = await wikiService.store.getPage(ctx, slug);
        if (!page) {
          const suggestions = await wikiService.search_engine.findSimilarSlugs(ctx, slug);
          return toolJsonResult({
            found: false,
            slug,
            error: "Wiki page not found or access denied.",
            similar_slugs: suggestions,
          });
        }
        const [numbered, nextCursor] = await wikiService.store.readPageLines(ctx, slug, {
          startLine: Math.max(1, start_line),
          endLine: end_line,
          maxBytes: Math.min(30720, maxResponseBytes),
        });
        const [safeText, truncated] = truncateUtf8Bytes(numbered, {
          maxBytes: maxResponseBytes,
        });
        const { fenced: fencedContent, nonce: fenceNonce } = fenceUntrustedWikiEvidence(safeText, {
          slug: page.frontmatter.slug,
        });
        const backlinks = await wikiService.store.getBacklinks(ctx, slug);
        return toolJsonResult({
          found: true,
          slug: page.frontmatter.slug,
          title: page.frontmatter.title,
          type: page.frontmatter.type,
          status: page.frontmatter.status,
          version: page.frontmatter.version,
          sources: page.frontmatter.sources,
          outlinks: page.wikilinks,
          backlinks,
          content: safeText,
          fenced_content: fencedContent,
          fence_nonce: fenceNonce,
          truncated: truncated || nextCursor !== null,
          next_cursor: nextCursor,
        });
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "wiki_read_raw",
    {
      description:
        "L3 primary-source anchoring: read immutable `raw/sources/` lines to verify exact figures/clauses.",
      inputSchema: {
        source_id: z.string().min(1),
        start_line: z.number().int().min(1).optional().default(1),
        end_line: z.number().int().nullable().optional().default(null),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ source_id, start_line, end_line }) => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_read_raw");
        const ctx = activeCtx();
        const src = await wikiService.store.getRawSource(ctx, source_id);
        if (!src) {
          return toolJsonResult({
            found: false,
            source_id,
            error: "Raw source not found or access denied.",
          });
        }
        const [text, nextCursor] = await wikiService.store.readRawLines(ctx, source_id, {
          startLine: Math.max(1, start_line),
          endLine: end_line,
          maxBytes: Math.min(30720, maxResponseBytes),
        });
        const [safeText, truncated] = truncateUtf8Bytes(text, { maxBytes: maxResponseBytes });
        const { fenced: fencedContent, nonce: fenceNonce } = fenceUntrustedWikiEvidence(safeText, {
          sourceId: src.source_id,
        });
        return toolJsonResult({
          found: true,
          source_id: src.source_id,
          title: src.title,
          rel_path: src.rel_path,
          content: safeText,
          fenced_content: fencedContent,
          fence_nonce: fenceNonce,
          truncated: truncated || nextCursor !== null,
          next_cursor: nextCursor,
        });
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "wiki_query",
    {
      description:
        "Run standalone 3-tier zero-vector Wiki Q&A with verbatim citation gate & 50s continuation.",
      inputSchema: {
        question: z.string().min(1),
        continuation_token: z.string().nullable().optional().default(null),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ question, continuation_token }) => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_query");
        const ctx = activeCtx();
        const timeoutMs = Math.max(1, Math.round(wikiService.mcp_chunk_timeout_seconds * 1000));

        let token: string;
        let task: Promise<Awaited<ReturnType<typeof wikiService.query_engine.query>>>;
        if (continuation_token) {
          const existing = wikiService.getQueryTask(continuation_token, ctx);
          if (!existing) {
            throw new McpError(ErrorCode.InvalidParams, "Unknown or expired continuation_token.");
          }
          token = continuation_token;
          task = existing;
        } else {
          token = `wcont_${crypto.randomBytes(16).toString("base64url")}`;
          task = wikiService.query_engine.query(ctx, question);
          wikiService.registerQueryTask(token, task, ctx);
        }

        let raced: Awaited<ReturnType<typeof raceWithTimeout<Awaited<typeof task>>>>;
        try {
          raced = await raceWithTimeout(task, timeoutMs);
        } catch (err) {
          wikiService.popQueryTask(token, ctx);
          throw err;
        }
        if (raced.timedOut) {
          return toolJsonResult({
            status: "in_progress",
            continuation_token: token,
            hint: "Wiki query is still running; call wiki_query again with this continuation_token.",
          });
        }

        wikiService.popQueryTask(token, ctx);
        const res = raced.value;
        const [safeAns, truncated] = truncateUtf8Bytes(res.answer, {
          maxBytes: maxResponseBytes,
        });
        return toolJsonResult({
          status: "completed",
          run_id: res.run_id,
          answer: safeAns,
          truncated,
          refused: res.refused,
          refusal_reason: res.refusal_reason,
          hop_count: res.hop_count,
          bm25_short_circuit: res.bm25_short_circuit,
          consulted_slugs: res.consulted_slugs,
          raw_sources_checked: res.raw_sources_checked,
          needs_human_verification: res.needs_human_verification,
          verification_warnings: res.verification_warnings,
          citations: res.citations,
        });
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "wiki_lint",
    {
      description:
        "Run 0-Token structural & contradiction Wiki lint with 3-part self-healing prompt messages.",
      inputSchema: {},
      annotations: READONLY_ANNOTATIONS,
    },
    async () => {
      try {
        wikiService.control_plane.assertToolAvailable("wiki_lint");
        const ctx = activeCtx();
        const report = await wikiService.linter.runLint(ctx);
        return toolJsonResult({
          ...report,
          prompt_messages: report.issues.map((iss) => iss.prompt_message),
        });
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowWikiError) {
          throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  // ------------------------------------------------------------------
  // 3 Gated Write Tools (ONLY registered when `allowWikiWrite=true`)
  // ------------------------------------------------------------------
  if (allowWikiWrite) {
    mcp.registerTool(
      "wiki_ingest_source",
      {
        description: "Ingest a new immutable `raw/` source and run 5-step fan-out compilation.",
        inputSchema: {
          source_id: z.string().min(1),
          title: z.string().min(1),
          content: z.string().min(1),
          category: z.string().optional().default("general"),
          idempotency_key: z.string().optional().default(""),
          acl_roles: z.array(z.string().min(1)).nullable().optional().default(null),
        },
        annotations: WRITE_PROPOSAL_ANNOTATIONS,
      },
      async ({ source_id, title, content, category, idempotency_key, acl_roles }) => {
        try {
          wikiService.control_plane.assertWriteAllowed("wiki_ingest_source");
          const ctx = activeCtx();
          requireWikiWriter(ctx);
          const resolvedAclRoles = deriveConservativeCallerAcl(ctx, acl_roles);
          const fname = safeUtf8Filename(source_id, { suffix: ".md" });
          const raw = createRawSource({
            source_id,
            tenant_id: ctx.tenant_id,
            title,
            rel_path: `raw/sources/${fname}`,
            category,
            content,
            acl_roles: resolvedAclRoles,
            metadata: { idempotency_key },
          });
          const res = await wikiService.ingest_engine.ingestSource(ctx, raw);
          return toolJsonResult(res);
        } catch (err) {
          if (err instanceof McpError) {
            throw err;
          }
          if (err instanceof MeowWikiError) {
            throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
          }
          throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
        }
      },
    );

    mcp.registerTool(
      "wiki_propose_edit",
      {
        description:
          "Submit an L2 approval edit proposal (with Diff & blast radius; NEVER mutates raw/ or locked blocks).",
        inputSchema: {
          slug: z.string().min(1),
          expected_version: z.number().int().min(1),
          patch_body: z.string().min(1),
          reason: z.string().min(1),
          idempotency_key: z.string().min(1),
        },
        annotations: WRITE_PROPOSAL_ANNOTATIONS,
      },
      async ({ slug, expected_version, patch_body, reason, idempotency_key }) => {
        try {
          wikiService.control_plane.assertWriteAllowed("wiki_propose_edit");
          const ctx = activeCtx();
          requireWikiWriter(ctx);
          const res = await wikiService.proposeEdit(ctx, {
            slug,
            expectedVersion: expected_version,
            patchBody: patch_body,
            reason,
            idempotencyKey: idempotency_key,
          });
          return toolJsonResult(res);
        } catch (err) {
          if (err instanceof McpError) {
            throw err;
          }
          if (err instanceof MeowWikiError) {
            throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
          }
          throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
        }
      },
    );

    mcp.registerTool(
      "wiki_file_back",
      {
        description:
          "File a verified high-value Q&A synthesis into `wiki/syntheses/` as a draft review proposal.",
        inputSchema: {
          title: z.string().min(1),
          question: z.string().min(1),
          answer: z.string().min(1),
          source_slugs: z.array(z.string()),
        },
        annotations: WRITE_PROPOSAL_ANNOTATIONS,
      },
      async ({ title, question, answer, source_slugs }) => {
        try {
          wikiService.control_plane.assertWriteAllowed("wiki_file_back");
          const ctx = activeCtx();
          requireWikiWriter(ctx);
          const res = await wikiService.query_engine.fileBack(ctx, {
            title,
            question,
            answer,
            sourceSlugs: source_slugs,
            autoPublish: false,
          });
          return toolJsonResult(res);
        } catch (err) {
          if (err instanceof McpError) {
            throw err;
          }
          if (err instanceof MeowWikiError) {
            throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
          }
          throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
        }
      },
    );
  }

  // ------------------------------------------------------------------
  // MCP Resources & Resource Templates (`wiki://...`)
  // ------------------------------------------------------------------
  const guardResource = async <T>(fn: () => Promise<T>): Promise<T> => {
    try {
      wikiService.control_plane.assertServiceAvailable();
      return await fn();
    } catch (err) {
      if (err instanceof McpError) {
        throw err;
      }
      if (err instanceof MeowWikiError) {
        throw new McpError(ErrorCode.InternalError, err.safePublicMessage);
      }
      throw new McpError(ErrorCode.InternalError, "Resource read failed.");
    }
  };

  mcp.registerResource(
    "wiki_index",
    "wiki://index",
    {
      description: "ACL-filtered root `index.md` catalog of authorized Wiki pages.",
      mimeType: "text/markdown",
    },
    async (uri) =>
      guardResource(async () => {
        const ctx = activeCtx();
        const [text] = truncateUtf8Bytes(await wikiService.store.renderIndexMd(ctx), {
          maxBytes: maxResponseBytes,
        });
        return { contents: [{ uri: uri.href, mimeType: "text/markdown", text }] };
      }),
  );

  mcp.registerResource(
    "wiki_log",
    "wiki://log",
    {
      description: "Recent episodic `log.md` entries for this tenant.",
      mimeType: "text/markdown",
    },
    async (uri) =>
      guardResource(async () => {
        const ctx = activeCtx();
        const [text] = truncateUtf8Bytes(
          await wikiService.store.renderLogMd(ctx, { limit: 50 }),
          { maxBytes: maxResponseBytes },
        );
        return { contents: [{ uri: uri.href, mimeType: "text/markdown", text }] };
      }),
  );

  mcp.registerResource(
    "wiki_sub_index",
    new ResourceTemplate("wiki://sub-index/{domain}", { list: undefined }),
    {
      description: "Domain-scoped `sub-index/<domain>.md` catalog.",
      mimeType: "text/markdown",
    },
    async (uri, vars) =>
      guardResource(async () => {
        const ctx = activeCtx();
        const domain = String(vars["domain"] ?? "");
        const [text] = truncateUtf8Bytes(await wikiService.store.renderSubIndexMd(ctx, domain), {
          maxBytes: maxResponseBytes,
        });
        return { contents: [{ uri: uri.href, mimeType: "text/markdown", text }] };
      }),
  );

  mcp.registerResource(
    "wiki_page",
    new ResourceTemplate("wiki://page/{+slug}", { list: undefined }),
    {
      description: "Read an authorized compiled Wiki page by slug.",
      mimeType: "text/markdown",
    },
    async (uri, vars) =>
      guardResource(async () => {
        const ctx = activeCtx();
        const slug = String(vars["slug"] ?? "").replace(/^\/+|\/+$/g, "");
        const page = await wikiService.store.getPage(ctx, slug);
        if (!page) {
          return {
            contents: [
              {
                uri: uri.href,
                mimeType: "text/plain",
                text: `Wiki page '${slug}' not found or access denied.`,
              },
            ],
          };
        }
        const [text] = truncateUtf8Bytes(page.markdown, { maxBytes: maxResponseBytes });
        return { contents: [{ uri: uri.href, mimeType: "text/markdown", text }] };
      }),
  );

  mcp.registerResource(
    "wiki_raw",
    new ResourceTemplate("wiki://raw/{source_id}", { list: undefined }),
    {
      description: "Read an authorized immutable `raw/sources/` document.",
      mimeType: "text/markdown",
    },
    async (uri, vars) =>
      guardResource(async () => {
        const ctx = activeCtx();
        const sourceId = String(vars["source_id"] ?? "");
        const src = await wikiService.store.getRawSource(ctx, sourceId);
        if (!src) {
          return {
            contents: [
              {
                uri: uri.href,
                mimeType: "text/plain",
                text: `Raw source '${sourceId}' not found or access denied.`,
              },
            ],
          };
        }
        const [text] = truncateUtf8Bytes(src.content, { maxBytes: maxResponseBytes });
        return { contents: [{ uri: uri.href, mimeType: "text/markdown", text }] };
      }),
  );

  // ------------------------------------------------------------------
  // 4 Reusable Wiki MCP Prompts
  // ------------------------------------------------------------------
  mcp.registerPrompt(
    "wiki_ingest",
    {
      description: "Guided workflow for safely ingesting a new source into Knowledge-as-Code Wiki.",
      argsSchema: {
        source_title: z.string().min(1),
      },
    },
    ({ source_title }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text:
              `请将新资料《${source_title}》规范编入企业 LLM Wiki：\n` +
              "1. 先调用 wiki_map 检查现有实体与概念页避免重复建页；\n" +
              "2. 严格区分 [src: raw/...] 与 [inferred]，若与既有参数冲突必须标 `status: contested` 而非静默覆盖；\n" +
              "3. 编译完成后调用 wiki_lint 确认零断链与零超长页。",
          },
        },
      ],
    }),
  );

  mcp.registerPrompt(
    "wiki_synthesis",
    {
      description: "Guided 3-tier progressive Wiki synthesis workflow without vector RAG.",
      argsSchema: {
        topic: z.string().min(1),
      },
    },
    ({ topic }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text:
              `请围绕主题【${topic}】执行纯 Wiki 三阶渐进综合调研：\n` +
              "1. 调用 wiki_map 与 wiki_search 锁定 3-5 篇核心页面；\n" +
              "2. 调用 wiki_read_page 并沿 [[wikilinks]] 扩展 1-2 跳关联页；\n" +
              "3. 对关键技术参数与质保条款调用 wiki_read_raw 核对原文并附逐字引用。",
          },
        },
      ],
    }),
  );

  mcp.registerPrompt(
    "wiki_audit",
    {
      description: "Run structural & contradiction health audit over the enterprise Wiki.",
    },
    () => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text:
              "请调用 wiki_lint 执行企业 Wiki 健康检查，按严重级别（HIGH -> MEDIUM -> LOW）" +
              "整理断链、跨页冲突、超长页与过期页，并给出基于三段式提示的修复计划。",
          },
        },
      ],
    }),
  );

  mcp.registerPrompt(
    "wiki_gap_research",
    {
      description:
        "Identify Knowledge Gaps (wanted red links & thin stubs) for targeted documentation.",
      argsSchema: {
        domain: z.string().optional().default("entities"),
      },
    },
    ({ domain }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text:
              `请调用 wiki_map(domain='${domain ?? "entities"}') 与 wiki_lint，结合 wanted_pages 排行与孤页列表，` +
              "输出当前知识体系最紧缺的 5 个待补录专题及建议原始资料清单。",
          },
        },
      ],
    }),
  );
}

export function buildStandaloneWikiMcpServer(
  wikiService: WikiService,
  options: { allowWikiWrite?: boolean; maxResponseBytes?: number } = {},
): McpServer {
  const mcp = new McpServer(
    {
      name: "meowwiki-enterprise-wiki",
      version: MEOWWIKI_VERSION,
    },
    {
      instructions: WIKI_MCP_CORE_INSTRUCTIONS,
      capabilities: {
        tools: {},
        resources: {},
        prompts: {},
      },
    },
  );
  registerWikiMcp(mcp, wikiService, options);
  return mcp;
}
