/**
 * Standard MCP Server sharing ServiceContainer (Streamable HTTP `/mcp` & Stdio).
 *
 * Production MCP invariants enforced (Ch 7 / Ch 14 / Ch 22):
 * - Key rules placed in the first 512 characters of `instructions`.
 * - Minimal high-leverage read-only tools with honest `ToolAnnotations`.
 * - UTF-8 binary-search byte cap (`<=32KB`) preventing broken CJK bytes or context overflow.
 * - 50-second chunked continuation cursor (`continuation_token`) on `kb_ask` preventing
 *   60-second MCP client hard timeouts.
 * - Sanitized `McpError` on domain/security failures (never leaks tracebacks or internal causes).
 */

import crypto from "node:crypto";

import { truncateUtf8Safe } from "@meowai/core";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ErrorCode, McpError, type ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

import { getRequestContext, type RequestContext } from "../../domain/context.js";
import { MeowRAGError } from "../../domain/errors.js";
import { QueryRequestSchema, type RetrievedEvidence } from "../../domain/models.js";
import { getAllAuxRetrievers } from "../../plugins.js";
import {
  buildRetrievalQueries,
  evaluateFilterAst,
  parseFilterGroup,
  type FilterGroup,
} from "../../retrieval/query-intelligence.js";
import { mergeFilterGroups } from "../../retrieval/query-transform.js";
import { MEOWRAG_VERSION } from "../../version.js";
import type { ServiceContainer } from "../container.js";

export const MCP_CORE_INSTRUCTIONS =
  "MeowRAG Enterprise Knowledge Base. " +
  "RULES: 1) Always retrieve before answering; never invent specs, SKU prices, or warranties. " +
  "2) Use kb_grep for exact error codes/identifiers (e.g. ERR-SYS-402, ITEM-100), kb_search for policies, " +
  "and kb_outline+kb_fetch for long SOPs. 3) Cite exact doc_id, chunk_id, and verbatim_quote. " +
  "4) Refuse when evidence is insufficient. 5) Tenant/ACL isolation is enforced server-side.";

export const READONLY_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export function truncateUtf8Bytes(
  text: string,
  options: { maxBytes?: number } = {},
): [string, boolean] {
  return truncateUtf8Safe(text, options.maxBytes ?? 32768);
}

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
    if (timer) clearTimeout(timer);
  }
}

function toolJsonResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

export function buildMcpServer(
  container: ServiceContainer,
  options: { maxResponseBytes?: number } = {},
): McpServer {
  const maxResponseBytes = options.maxResponseBytes ?? 32768;

  const mcp = new McpServer(
    {
      name: "meowrag-enterprise-kb",
      version: MEOWRAG_VERSION,
    },
    {
      instructions: MCP_CORE_INSTRUCTIONS,
      capabilities: {
        tools: {},
        resources: {},
        prompts: {},
      },
    },
  );

  const activeCtx = (): RequestContext => getRequestContext() ?? container.default_mcp_ctx;

  mcp.registerTool(
    "kb_search",
    {
      description:
        "Hybrid search (BM25 + Dense + Multi-Query RAG-Fusion + 6-Step Rerank) over authorized enterprise KB.",
      inputSchema: {
        query: z.string().min(1),
        top_k: z.number().int().min(1).max(20).optional().default(6),
        category: z.string().nullable().optional().default(null),
        metadata_filter: z.record(z.string(), z.unknown()).nullable().optional().default(null),
        response_format: z.enum(["concise", "detailed"]).optional().default("concise"),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ query, top_k, category, metadata_filter, response_format }) => {
      try {
        container.control_plane.assertToolAvailable("kb_search");
        const ctx = activeCtx();
        const safeK = Math.max(1, Math.min(top_k, 12));
        let explicitFilter: FilterGroup | null = null;
        if (metadata_filter != null) {
          try {
            explicitFilter = parseFilterGroup(metadata_filter);
          } catch (err) {
            throw new McpError(
              ErrorCode.InvalidParams,
              `Invalid metadata_filter: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }

        const plan = await container.harness.queryPlanner.plan(query);
        const effectiveFilter = mergeFilterGroups(explicitFilter, plan.extracted_filter ?? null);
        const effectiveCategory = category ?? plan.extracted_category ?? null;

        const retrievalQueries = buildRetrievalQueries(plan);
        const qVecs = await container.embedding.embed(retrievalQueries, { role: "query" });
        const perBranchK = Math.max(safeK * 3, 15);
        const branchResults = await Promise.all(
          retrievalQueries.map((sq, idx) =>
            container.vector_index.searchHybrid(ctx, sq, qVecs[idx] ?? null, {
              topK: perBranchK,
              category: effectiveCategory,
              metadataFilter: effectiveFilter,
            }),
          ),
        );
        const channels: Array<[number, RetrievedEvidence[]]> = [];
        for (let idx = 0; idx < branchResults.length; idx += 1) {
          let cands = branchResults[idx] ?? [];
          if (effectiveFilter !== null) {
            cands = cands.filter((e) => evaluateFilterAst(e, effectiveFilter));
          }
          if (cands.length > 0) {
            channels.push([idx === 0 ? 1.0 : 0.8, cands]);
          }
        }

        const auxRetrievers = getAllAuxRetrievers(container.plugins);
        if (auxRetrievers.length > 0) {
          const settled = await Promise.allSettled(
            auxRetrievers.map((r) =>
              r.retrieve(ctx, retrievalQueries[0] ?? query, {
                topK: safeK,
                category: effectiveCategory,
                metadataFilter: effectiveFilter,
              }),
            ),
          );
          for (let i = 0; i < auxRetrievers.length; i += 1) {
            const outcome = settled[i];
            if (!outcome || outcome.status !== "fulfilled") continue;
            const retriever = auxRetrievers[i]!;
            let aux = outcome.value;
            if (effectiveCategory !== null) {
              aux = aux.filter((e) => String(e.chunk.metadata["category"] ?? "") === effectiveCategory);
            }
            if (effectiveFilter !== null) {
              aux = aux.filter((e) => evaluateFilterAst(e, effectiveFilter));
            }
            if (aux.length > 0) {
              const chWeight = Number(
                (retriever as { channel_weight?: unknown }).channel_weight ?? 0.7,
              );
              channels.push([Number.isFinite(chWeight) ? chWeight : 0.7, aux]);
            }
          }
        }

        const rerankRes = await container.rerank_pipeline.executeWithMeta(query, channels, {
          topK: safeK,
        });
        const ranked = rerankRes.items;
        const items: Array<Record<string, unknown>> = [];
        let truncated = false;
        const baseOverhead = Buffer.byteLength(
          JSON.stringify({ query, response_format, count: 0, truncated: false, items: [] }),
          "utf8",
        );
        let usedBytes = baseOverhead;
        for (const ev of ranked) {
          const remaining = maxResponseBytes - usedBytes;
          if (remaining <= 160) {
            truncated = true;
            break;
          }
          const redactedContent = (await container.pii_gateway.redactForHumanUi(ev.chunk.content))
            .redacted_text;
          const redactedTitle = (await container.pii_gateway.redactForHumanUi(ev.chunk.title))
            .redacted_text;
          const perItemCap =
            response_format === "concise"
              ? Math.min(600, Math.max(64, remaining - 128))
              : Math.min(4096, Math.max(64, remaining - 128));
          const [rawText, itemTrunc] = truncateUtf8Bytes(redactedContent, { maxBytes: perItemCap });
          if (itemTrunc) truncated = true;
          const item: Record<string, unknown> = {
            doc_id: ev.chunk.doc_id,
            chunk_id: ev.chunk.chunk_id,
            title: redactedTitle,
            section_path: ev.chunk.section_path,
            score: ev.score,
            artifact_hash: ev.artifact_hash,
            line_range: `${ev.chunk.start_line}-${ev.chunk.end_line}`,
            content: rawText,
          };
          const itemBytes = Buffer.byteLength(JSON.stringify(item), "utf8") + 1;
          if (items.length > 0 && usedBytes + itemBytes > maxResponseBytes) {
            truncated = true;
            break;
          }
          items.push(item);
          usedBytes += itemBytes;
        }
        return toolJsonResult({
          query,
          response_format,
          count: items.length,
          truncated,
          items,
        });
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "kb_outline",
    {
      description: "Get ATX heading outline and 1-based line ranges of an authorized document.",
      inputSchema: {
        doc_id: z.string().min(1),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ doc_id }) => {
      try {
        container.control_plane.assertToolAvailable("kb_outline");
        const ctx = activeCtx();
        const outline = await container.explorer.getOutline(ctx, doc_id);
        return toolJsonResult({ doc_id, headings: outline });
      } catch (err) {
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "kb_fetch",
    {
      description:
        "Read exact 1-based numbered lines from an authorized document (UTF-8 <=32KB cursor).",
      inputSchema: {
        doc_id: z.string().min(1),
        start_line: z.number().int().min(1).optional().default(1),
        end_line: z.number().int().min(1).nullable().optional().default(null),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ doc_id, start_line, end_line }) => {
      try {
        container.control_plane.assertToolAvailable("kb_fetch");
        const ctx = activeCtx();
        const [text, nextCursor] = await container.explorer.readSection(ctx, doc_id, {
          startLine: Math.max(1, start_line),
          endLine: end_line,
          maxBytes: Math.min(30720, maxResponseBytes),
        });
        const redactedText = (await container.pii_gateway.redactForHumanUi(text)).redacted_text;
        const [safeText, truncated] = truncateUtf8Bytes(redactedText, {
          maxBytes: Math.max(256, maxResponseBytes - 256),
        });
        return toolJsonResult({
          doc_id,
          content: safeText,
          truncated: truncated || nextCursor !== null,
          next_cursor: nextCursor,
        });
      } catch (err) {
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "kb_grep",
    {
      description:
        "RE2 / ReDoS-safe regex search across authorized documents for exact error codes or SKUs.",
      inputSchema: {
        pattern: z.string().min(1),
        doc_ids: z.array(z.string()).nullable().optional().default(null),
        limit: z.number().int().min(1).max(30).optional().default(15),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ pattern, doc_ids, limit }) => {
      try {
        container.control_plane.assertToolAvailable("kb_grep");
        const ctx = activeCtx();
        const rawMatches = await container.explorer.grepDocs(ctx, pattern, {
          docIds: doc_ids,
          limit: Math.max(1, Math.min(limit, 30)),
        });
        const matches: Array<Record<string, unknown>> = [];
        let truncated = false;
        let usedBytes = Buffer.byteLength(
          JSON.stringify({ pattern, count: 0, truncated: false, matches: [] }),
          "utf8",
        );
        for (const m of rawMatches) {
          const remaining = maxResponseBytes - usedBytes;
          if (remaining <= 128) {
            truncated = true;
            break;
          }
          const redactedLine = (await container.pii_gateway.redactForHumanUi(m.line_text))
            .redacted_text;
          const redactedTitle = (await container.pii_gateway.redactForHumanUi(m.title))
            .redacted_text;
          const [safeLine, lineTrunc] = truncateUtf8Bytes(redactedLine, {
            maxBytes: Math.min(1024, Math.max(64, remaining - 96)),
          });
          if (lineTrunc) truncated = true;
          const entry: Record<string, unknown> = {
            doc_id: m.doc_id,
            title: redactedTitle,
            line_no: m.line_no,
            line_text: safeLine,
          };
          const entryBytes = Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
          if (matches.length > 0 && usedBytes + entryBytes > maxResponseBytes) {
            truncated = true;
            break;
          }
          matches.push(entry);
          usedBytes += entryBytes;
        }
        return toolJsonResult({
          pattern,
          count: matches.length,
          truncated,
          matches,
        });
      } catch (err) {
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  mcp.registerTool(
    "kb_ask",
    {
      description:
        "Run full Agentic RAG with verbatim citation verification and 50s anti-timeout continuation.",
      inputSchema: {
        question: z.string().min(1),
        mode: z.enum(["auto", "fast", "deep"]).optional().default("auto"),
        category_filter: z.string().nullable().optional().default(null),
        metadata_filter: z.record(z.string(), z.unknown()).nullable().optional().default(null),
        continuation_token: z.string().nullable().optional().default(null),
      },
      annotations: READONLY_ANNOTATIONS,
    },
    async ({ question, mode, category_filter, metadata_filter, continuation_token }) => {
      try {
        container.control_plane.assertToolAvailable("kb_ask");
        const ctx = activeCtx();
        const timeoutMs = Math.max(10, container.mcp_chunk_timeout_seconds * 1000);

        let token: string;
        let task: Promise<import("../../domain/models.js").QueryResponse>;
        if (continuation_token) {
          const existing = container.active_runs.getTask(continuation_token, ctx);
          if (!existing) {
            throw new McpError(
              ErrorCode.InvalidParams,
              "Unknown or expired continuation_token.",
            );
          }
          token = continuation_token;
          task = existing;
        } else {
          token = `cont_${crypto.randomBytes(16).toString("base64url")}`;
          const req = QueryRequestSchema.parse({
            question,
            mode,
            category_filter,
            metadata_filter,
          });
          task = container.executeQuery(ctx, req);
          task.catch(() => undefined);
          container.active_runs.registerTask(token, task, {
            tenantId: ctx.tenant_id,
            userId: ctx.user_id,
          });
        }

        let race:
          | { timedOut: true }
          | { timedOut: false; value: import("../../domain/models.js").QueryResponse };
        try {
          race = await raceWithTimeout(task, timeoutMs);
        } catch (err) {
          container.active_runs.popTask(token, ctx);
          throw err;
        }
        if (race.timedOut) {
          return toolJsonResult({
            status: "in_progress",
            continuation_token: token,
            hint: "Query is still running; call kb_ask again with this continuation_token.",
          });
        }

        container.active_runs.popTask(token, ctx);
        const result = race.value;
        const redactedAnswer = (await container.pii_gateway.redactForHumanUi(result.answer))
          .redacted_text;
        const redactedCitations = await Promise.all(
          result.citations.map(async (c) => ({
            ...c,
            verbatim_quote: (await container.pii_gateway.redactForHumanUi(c.verbatim_quote))
              .redacted_text,
          })),
        );
        const buildPayload = (
          ans: string,
          cits: typeof redactedCitations,
          trunc: boolean,
        ): Record<string, unknown> => ({
          status: "completed",
          run_id: result.run_id,
          answer: ans,
          truncated: trunc,
          refused: result.refused,
          refusal_reason: result.refusal_reason,
          turns_used: result.turns_used,
          cost_usd_exact: result.cost_usd_exact,
          citations: cits,
        });
        let safeCitations = [...redactedCitations];
        let truncated = false;
        const baseWithoutAnswer = Buffer.byteLength(
          JSON.stringify(buildPayload("", safeCitations, true)),
          "utf8",
        );
        if (baseWithoutAnswer > Math.floor(maxResponseBytes / 2)) {
          const maxCitBytes = Math.floor(maxResponseBytes / 2);
          const fitted: typeof redactedCitations = [];
          let used = 0;
          for (const cit of safeCitations) {
            const citBytes = Buffer.byteLength(JSON.stringify(cit), "utf8") + 1;
            if (used + citBytes > maxCitBytes) {
              truncated = true;
              break;
            }
            fitted.push(cit);
            used += citBytes;
          }
          safeCitations = fitted;
        }
        const overhead = Buffer.byteLength(
          JSON.stringify(buildPayload("", safeCitations, true)),
          "utf8",
        );
        const answerBudget = Math.max(256, maxResponseBytes - overhead - 16);
        const [safeAnswer, answerTrunc] = truncateUtf8Bytes(redactedAnswer, {
          maxBytes: answerBudget,
        });
        return toolJsonResult(
          buildPayload(safeAnswer, safeCitations, truncated || answerTrunc),
        );
      } catch (err) {
        if (err instanceof McpError) {
          throw err;
        }
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
      }
    },
  );

  // ------------------------------------------------------------------
  // Conditional Specialized Tools (Phase 9B: SQL Track & GraphRAG Global)
  // ------------------------------------------------------------------
  if (container.plugins.sql_track !== null) {
    mcp.registerTool(
      "kb_sql_query",
      {
        description:
          "Execute a single tenant-isolated read-only SELECT query with explicit columns and LIMIT <= 100.",
        inputSchema: {
          sql: z.string().min(1).max(4000),
          params: z.record(z.string(), z.unknown()).nullable().optional(),
        },
        annotations: READONLY_ANNOTATIONS,
      },
      async ({ sql, params }) => {
        try {
          container.control_plane.assertToolAvailable("kb_sql_query");
          const ctx = activeCtx();
          if (!container.plugins.sql_track) {
            throw new McpError(ErrorCode.InvalidRequest, "Structured SQL track is not enabled.");
          }
          const rows = await container.plugins.sql_track.executeReadonly(ctx, sql, params ?? null);
          const safeRows: Array<Record<string, unknown>> = [];
          for (const row of rows) {
            const clean: Record<string, unknown> = {};
            for (const [k, v] of Object.entries(row)) {
              clean[k] =
                typeof v === "string"
                  ? (await container.pii_gateway.redactForHumanUi(v)).redacted_text
                  : v;
            }
            safeRows.push(clean);
          }
          return toolJsonResult({ row_count: safeRows.length, rows: safeRows });
        } catch (err) {
          if (err instanceof McpError) throw err;
          if (err instanceof MeowRAGError) {
            throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
          }
          throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
        }
      },
    );
  }

  const hasGraphGlobal = getAllAuxRetrievers(container.plugins).some(
    (r) => typeof (r as { globalSearch?: unknown }).globalSearch === "function",
  );
  if (hasGraphGlobal) {
    mcp.registerTool(
      "kb_graph_global",
      {
        description:
          "Query hierarchical GraphRAG community summaries for cross-document global synthesis.",
        inputSchema: {
          query: z.string().min(1).max(4000),
          top_k: z.number().int().min(1).max(10).default(4),
        },
        annotations: READONLY_ANNOTATIONS,
      },
      async ({ query, top_k }) => {
        try {
          container.control_plane.assertToolAvailable("kb_graph_global");
          const ctx = activeCtx();
          const graphRet = getAllAuxRetrievers(container.plugins).find(
            (r) => typeof (r as { globalSearch?: unknown }).globalSearch === "function",
          ) as
            | {
                globalSearch: (
                  c: RequestContext,
                  q: string,
                  opts?: { topK?: number },
                ) => Promise<
                  Array<{
                    community_id: string;
                    doc_ids: readonly string[];
                    entities: readonly string[];
                    summary: string;
                  }>
                >;
              }
            | undefined;
          if (!graphRet) {
            throw new McpError(
              ErrorCode.InvalidRequest,
              "GraphRAG globalSearch retriever is not enabled.",
            );
          }
          const summaries = await graphRet.globalSearch(ctx, query, { topK: top_k });
          const communities = await Promise.all(
            summaries.map(async (c) => ({
              community_id: c.community_id,
              doc_ids: [...c.doc_ids],
              entities: [...c.entities],
              summary: (await container.pii_gateway.redactForHumanUi(c.summary)).redacted_text,
            })),
          );
          return toolJsonResult({ query, count: communities.length, communities });
        } catch (err) {
          if (err instanceof McpError) throw err;
          if (err instanceof MeowRAGError) {
            throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
          }
          throw new McpError(ErrorCode.InternalError, "Tool execution failed.");
        }
      },
    );
  }

  // ------------------------------------------------------------------
  // MCP Resources & Prompts
  // ------------------------------------------------------------------
  mcp.registerResource(
    "kb_doc",
    new ResourceTemplate("kb://docs/{doc_id}", { list: undefined }),
    {
      description: "Read an authorized knowledge base document via MCP Resource URI.",
      mimeType: "text/markdown",
    },
    async (uri, variables) => {
      try {
        container.control_plane.assertServiceAvailable();
        const ctx = activeCtx();
        const docId = String(variables["doc_id"] ?? "");
        const doc = await container.doc_store.getDocument(ctx, docId);
        let text: string;
        if (doc) {
          const redactedDoc = (await container.pii_gateway.redactForHumanUi(doc.content))
            .redacted_text;
          [text] = truncateUtf8Bytes(redactedDoc, { maxBytes: maxResponseBytes });
        } else {
          text = `Document '${docId}' not found or access denied.`;
        }
        return {
          contents: [{ uri: uri.href, mimeType: "text/markdown", text }],
        };
      } catch (err) {
        if (err instanceof MeowRAGError) {
          throw new McpError(ErrorCode.InvalidRequest, err.safePublicMessage);
        }
        throw new McpError(ErrorCode.InternalError, "Resource read failed.");
      }
    },
  );

  mcp.registerPrompt(
    "compliance_audit",
    {
      description:
        "Reusable prompt template for auditing enterprise specification & SLA compliance rules.",
      argsSchema: {
        project_type: z.string().optional(),
      },
    },
    async ({ project_type }) => {
      const target = project_type || "general_policy";
      return {
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text:
                `请针对【${target}】执行合规与规范核查：\n` +
                "1. 先调用 kb_search 查询对应场景的制度规范、技术指标与约束边界；\n" +
                "2. 调用 kb_search 查询服务条款与 SLA 违约条件；\n" +
                "3. 输出每项核查结论并附带原文逐字引用（doc_id、chunk_id、verbatim_quote）。",
            },
          },
        ],
      };
    },
  );

  mcp.registerPrompt(
    "error_code_diagnosis",
    {
      description: "Reusable prompt template for rapid on-site error code troubleshooting.",
      argsSchema: {
        error_code: z.string(),
      },
    },
    async ({ error_code }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text:
              `现场设备系统报故障码 ${error_code}。\n` +
              `请先调用 kb_grep(pattern='${error_code}') 精准定位故障手册条目，` +
              "再使用 kb_fetch 读取完整排查步骤并给出按优先级排列的现场处理清单（附原文引用）。",
          },
        },
      ],
    }),
  );

  return mcp;
}
