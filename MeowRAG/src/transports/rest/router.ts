/**
 * Thin REST API + SSE / AG-UI Router backed by shared ServiceContainer (Fastify v5).
 */

import crypto from "node:crypto";
import path from "node:path";
import { Readable } from "node:stream";

import { StandardKillSwitchLevel } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { RequestContext } from "../../domain/context.js";
import {
  CitationVerificationError,
  MeowRAGError,
  PromptInjectionBlockedError,
  TenantAccessDeniedError,
} from "../../domain/errors.js";
import {
  QueryRequestSchema,
  createChunk,
  createDocument,
  createRetrievedEvidence,
  type Citation,
  type RetrievedEvidence,
} from "../../domain/models.js";
import { classifyFailureP01P12, diagnoseLowRecallFunnel } from "../../evals/diagnostics.js";
import { SelfRAGReflector } from "../../harness/agentic-paradigms.js";
import { chunkMarkdownDocument } from "../../ingestion/chunking.js";
import { chunkParentChild, chunkSentenceWindow } from "../../ingestion/hierarchical-chunker.js";
import { safeExtractZipBytes } from "../../ingestion/security.js";
import { SemanticChunker } from "../../ingestion/semantic-chunker.js";
import {
  ingestCatalogRows,
  ingestFaqRows,
  parseCsvDictRows,
} from "../../ingestion/tabular-ingestor.js";
import { createIngestionJob } from "../../ingestion/worker.js";
import { runTwoStageSecurityAudit } from "../../observability/audit.js";
import {
  clusterKnowledgeBlindSpots,
  createFeedbackSignal,
} from "../../observability/flywheel.js";
import { getAllAuxRetrievers } from "../../plugins.js";
import { VerbatimCitationGate } from "../../retrieval/citation-gate.js";
import { HeuristicNLIGate } from "../../retrieval/nli-gate.js";
import { parseFilterGroup } from "../../retrieval/query-intelligence.js";
import { SixStepRerankPipeline } from "../../retrieval/rerank.js";
import { SQLGuardViolationError } from "../../retrieval/sql-track.js";
import { stripInvisibleControls } from "../../security/injection.js";
import {
  BearerAuthVerifier,
  DOCUMENT_WRITE_ROLES,
  buildProtectedResourceMetadata,
} from "../auth.js";
import { createSessionTurn, type ServiceContainer } from "../container.js";

const RESTQueryPayloadSchema = z
  .object({
    question: z.string().min(1).max(8000),
    mode: z.enum(["auto", "fast", "deep"]).default("auto"),
    top_k: z.number().int().min(1).max(20).default(6),
    category_filter: z.string().nullable().optional().default(null),
    metadata_filter: z.record(z.string(), z.unknown()).nullable().optional().default(null),
    session_id: z.string().nullable().optional().default(null),
  })
  .strict();

const DocumentUploadPayloadSchema = z
  .object({
    doc_id: z.string().min(1).max(128),
    title: z.string().min(1).max(256),
    content: z.string().min(1),
    filename: z.string().min(1).max(256).nullable().optional().default(null),
    category: z.string().default("general"),
    acl_roles: z.array(z.string().min(1)).min(1).default(["public"]),
  })
  .strict();

const MemoryWritePayloadSchema = z
  .object({
    scope: z.enum(["session", "user:", "app:", "temp:"]).default("user:"),
    key: z.string().default("default"),
    content: z.string().min(1).max(2000),
  })
  .strict();

const SteerPayloadSchema = z
  .object({
    instruction: z.string().min(1).max(2000),
  })
  .strict();

const FeedbackPayloadSchema = z
  .object({
    run_id: z.string().min(1).max(128),
    signal_type: z.enum([
      "thumbs_up",
      "thumbs_down",
      "low_confidence_refusal",
      "human_escalation",
    ]),
    comment: z.string().max(2000).default(""),
  })
  .strict();

const RetrievalPayloadSchema = z
  .object({
    query: z.string().min(1).max(8000),
    top_k: z.number().int().min(1).max(50).default(6),
    category: z.string().nullable().optional().default(null),
    metadata_filter: z.record(z.string(), z.unknown()).nullable().optional().default(null),
    use_rerank: z.boolean().default(true),
    score_threshold: z.number().min(0).max(1).nullable().optional().default(null),
    include_ledger: z.boolean().default(false),
  })
  .strict();

const ExternalKnowledgeRetrievalSchema = z.object({
  knowledge_id: z.string().min(1).max(128).default("default"),
  query: z.string().min(1).max(8000),
  retrieval_setting: z
    .object({
      top_k: z.number().int().min(1).max(50).default(6),
      score_threshold: z.number().min(0).max(1).default(0.0),
    })
    .default({ top_k: 6, score_threshold: 0.0 }),
  metadata_condition: z.record(z.string(), z.unknown()).nullable().optional(),
});

const DocumentGrepPayloadSchema = z
  .object({
    pattern: z.string().min(1).max(512),
    doc_ids: z.array(z.string()).nullable().optional().default(null),
    limit: z.number().int().min(1).max(100).default(20),
  })
  .strict();

const TabularIngestPayloadSchema = z
  .object({
    doc_id: z.string().min(1).max(128),
    title: z.string().min(1).max(256),
    mode: z.enum(["faq", "catalog"]).default("faq"),
    csv_text: z.string().nullable().optional().default(null),
    rows: z.array(z.record(z.string(), z.unknown())).nullable().optional().default(null),
    question_col: z.string().default("question"),
    answer_col: z.string().default("answer"),
    index_cols: z.array(z.string()).default([]),
    scalar_cols: z.array(z.string()).default([]),
    category: z.string().nullable().optional().default(null),
    acl_roles: z.array(z.string()).default(["public"]),
    sql_table_name: z.string().max(64).nullable().optional().default(null),
  })
  .strict();

const ChunkAtomicPayloadSchema = z
  .object({
    doc_id: z.string().min(1).max(128).default("atomic_doc"),
    title: z.string().min(1).max(256).default("Untitled"),
    content: z.string().min(1),
    strategy: z.enum(["recursive", "parent_child", "sentence_window", "semantic"]).default("recursive"),
    max_tokens: z.number().int().min(32).max(4096).default(512),
    overlap_tokens: z.number().int().min(0).max(512).default(64),
  })
  .strict();

const RerankAtomicPayloadSchema = z
  .object({
    query: z.string().min(1).max(8000),
    documents: z
      .array(
        z
          .object({
            id: z.string().nullable().optional().default(null),
            doc_id: z.string().default("external_doc"),
            title: z.string().default("Candidate"),
            content: z.string().min(1),
            score: z.number().min(0).max(1).default(0.5),
            metadata: z.record(z.string(), z.unknown()).default({}),
          })
          .strict(),
      )
      .min(1)
      .max(100),
    top_k: z.number().int().min(1).max(50).default(6),
    refinement_mode: z.enum(["mmr", "rse"]).default("mmr"),
    apply_time_decay: z.boolean().default(false),
  })
  .strict();

const VerifyAtomicPayloadSchema = z
  .object({
    question: z.string().max(8000).default(""),
    answer: z.string().min(1).max(32000),
    citations: z
      .array(
        z
          .object({
            doc_id: z.string().min(1),
            chunk_id: z.string().min(1),
            verbatim_quote: z.string().min(1),
          })
          .strict(),
      )
      .default([]),
    evidence: z
      .array(
        z
          .object({
            doc_id: z.string().min(1),
            chunk_id: z.string().min(1),
            content: z.string().min(1),
            score: z.number().min(0).max(1).default(0.9),
            metadata: z.record(z.string(), z.unknown()).default({}),
          })
          .strict(),
      )
      .default([]),
    run_nli: z.boolean().default(true),
    run_self_rag: z.boolean().default(false),
  })
  .strict();

const SQLQueryAtomicPayloadSchema = z
  .object({
    sql: z.string().min(1).max(4000),
    params: z.record(z.string(), z.unknown()).nullable().optional().default(null),
  })
  .strict();

const GraphGlobalAtomicPayloadSchema = z
  .object({
    query: z.string().min(1).max(4000),
    top_k: z.number().int().min(1).max(20).default(4),
  })
  .strict();

const ForkSessionPayloadSchema = z
  .object({
    up_to_turn: z.number().int().min(0).nullable().optional().default(null),
  })
  .strict();

const KillSwitchPayloadSchema = z
  .object({
    active: z.boolean().nullable().optional().default(null),
    level: z.string().nullable().optional().default(null),
    reason: z.string().default(""),
    updated_by: z.string().max(128).nullable().optional().default(null),
    shed_lanes: z.array(z.string().min(1).max(64)).max(64).nullable().optional().default(null),
    shed_tools: z.array(z.string().min(1).max(64)).max(64).nullable().optional().default(null),
  })
  .strict();

const DocumentsQuerySchema = z
  .object({
    category: z.string().min(1).max(128).optional(),
  })
  .strict();

const MemoriesQuerySchema = z
  .object({
    query: z.string().max(500).optional(),
  })
  .strict();

const SheddingPayloadSchema = z.union([
  z
    .object({
      tool_name: z.string().min(1).max(64),
      shed: z.boolean(),
      reason: z.string().max(512).optional().default(""),
    })
    .strict(),
  z
    .object({
      shedded_tools: z.array(z.string().min(1).max(64)).max(64),
      reason: z.string().max(512).optional().default(""),
    })
    .strict(),
]);

const SessionsQuerySchema = z.object({
  limit: z
    .string()
    .optional()
    .transform((val, ctx) => {
      if (val === undefined) return 20;
      const trimmed = val.trim();
      if (!/^\d+$/.test(trimmed)) {
        ctx.addIssue({
          code: "custom",
          message: "limit must be a non-negative integer.",
        });
        return z.NEVER;
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 200) {
        ctx.addIssue({
          code: "custom",
          message: "limit must be between 0 and 200.",
        });
        return z.NEVER;
      }
      return parsed;
    }),
  offset: z
    .string()
    .optional()
    .transform((val, ctx) => {
      if (val === undefined) return 0;
      const trimmed = val.trim();
      if (!/^\d+$/.test(trimmed)) {
        ctx.addIssue({
          code: "custom",
          message: "offset must be a non-negative integer.",
        });
        return z.NEVER;
      }
      const parsed = Number.parseInt(trimmed, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 0) {
        ctx.addIssue({
          code: "custom",
          message: "offset must be a non-negative integer.",
        });
        return z.NEVER;
      }
      return parsed;
    }),
});

function formatSseFrame(
  eventType: string,
  data: Record<string, unknown>,
  eventId?: number | null,
): string {
  const lines: string[] = [];
  if (eventId != null) {
    lines.push(`id: ${eventId}`);
  }
  lines.push(`event: ${eventType}`);
  lines.push(`data: ${JSON.stringify(data)}`);
  return `${lines.join("\n")}\n\n`;
}

function parseFormAclRoles(raw: string): string[] {
  const stripped = raw.trim();
  if (!stripped) return [];
  if (stripped.startsWith("[")) {
    const parsed: unknown = JSON.parse(stripped);
    if (Array.isArray(parsed)) {
      return parsed.map((r) => String(r).trim()).filter(Boolean);
    }
  }
  return stripped
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
}

function safeDocIdFromName(rawName: string, prefix?: string | null): string {
  const base = rawName.replace(/\\/g, "/");
  const combined = prefix ? `${prefix.trim().replace(/\/+$/, "")}__${base}` : (path.posix.parse(base).name || base);
  let slug = combined.replace(/[^A-Za-z0-9_.-]+/g, "_").replace(/^[._-]+|[._-]+$/g, "") || "doc";
  if (slug.length > 120) {
    const digest = crypto.createHash("sha256").update(combined, "utf8").digest("hex").slice(0, 10);
    slug = `${slug.slice(0, 108)}_${digest}`;
  }
  return slug;
}

export function registerRestRoutes(
  app: FastifyInstance,
  options: {
    container: ServiceContainer;
    authVerifier: BearerAuthVerifier;
    resourceUrl?: string;
    maxUploadBytes?: number;
    enableAtomicApis?: boolean;
  },
): void {
  const { container, authVerifier } = options;
  const resourceUrl = options.resourceUrl ?? "https://meowrag.local/api";
  const maxUploadBytes = Math.max(256, Math.trunc(options.maxUploadBytes ?? 20 * 1024 * 1024));
  const enableAtomicApis = options.enableAtomicApis ?? true;

  const getAuthCtx = (request: FastifyRequest): RequestContext => {
    const raw = request.headers["authorization"];
    const header = typeof raw === "string" ? raw : null;
    return authVerifier.verifyAuthorizationHeader(header);
  };

  const requireAdmin = (request: FastifyRequest): RequestContext => {
    const ctx = getAuthCtx(request);
    if (!ctx.acl_roles.has("admin")) {
      throw new TenantAccessDeniedError("Admin role required.");
    }
    return ctx;
  };

  const requireDocumentWriter = (request: FastifyRequest): RequestContext => {
    const ctx = getAuthCtx(request);
    let allowed = false;
    for (const role of ctx.acl_roles) {
      if (DOCUMENT_WRITE_ROLES.has(role)) {
        allowed = true;
        break;
      }
    }
    if (!allowed) {
      throw new TenantAccessDeniedError(
        "Document write requires an authorized writer/editor/admin role.",
      );
    }
    return ctx;
  };

  const redactCitationsForUi = async (citations: readonly Citation[]): Promise<Citation[]> =>
    Promise.all(
      citations.map(async (c) => ({
        ...c,
        verbatim_quote: (await container.pii_gateway.redactForHumanUi(c.verbatim_quote))
          .redacted_text,
      })),
    );

  // ------------------------------------------------------------------
  // Discovery & Health
  // ------------------------------------------------------------------
  app.get("/.well-known/oauth-protected-resource", async () =>
    buildProtectedResourceMetadata({ resourceUrl }),
  );

  app.get("/healthz", async () => ({
    status: "ok",
    service: "MeowRAG",
    kill_switch: container.control_plane.kill_switch_level,
  }));

  app.get("/readyz", async (_req, reply) => {
    const payload = container.buildHealthPayload();
    const isReady =
      Boolean(payload["ready"]) &&
      container.control_plane.kill_switch_level !== StandardKillSwitchLevel.GLOBAL_KILL;
    return reply.code(isReady ? 200 : 503).send(payload);
  });

  // ------------------------------------------------------------------
  // Query (Sync & SSE/AG-UI Streaming with Last-Event-ID)
  // ------------------------------------------------------------------
  app.post("/v1/query", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const body = RESTQueryPayloadSchema.parse(request.body ?? {});
    if (body.metadata_filter != null) {
      parseFilterGroup(body.metadata_filter);
    }
    reply.header("Cache-Control", "private, no-store");
    const req = QueryRequestSchema.parse({
      question: body.question,
      mode: body.mode,
      top_k: body.top_k,
      category_filter: body.category_filter,
      metadata_filter: body.metadata_filter,
    });
    const rawResult = await container.executeQuery(ctx, req, { sessionId: body.session_id });
    const redactedAnswer = (await container.pii_gateway.redactForHumanUi(rawResult.answer))
      .redacted_text;
    const redactedCitations = await redactCitationsForUi(rawResult.citations);
    const result = {
      ...rawResult,
      answer: redactedAnswer,
      citations: redactedCitations,
    };
    if (body.session_id && !container.control_plane.is_read_only) {
      container.sessions.appendTurn(
        ctx,
        body.session_id,
        createSessionTurn({
          question: body.question,
          answer: result.answer,
          citations: result.citations,
          run_id: result.run_id,
        }),
      );
    }
    return result;
  });

  app.post("/v1/query/stream", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const body = RESTQueryPayloadSchema.parse(request.body ?? {});
    if (body.metadata_filter != null) {
      parseFilterGroup(body.metadata_filter);
    }
    const req = QueryRequestSchema.parse({
      question: body.question,
      mode: body.mode,
      top_k: body.top_k,
      category_filter: body.category_filter,
      metadata_filter: body.metadata_filter,
    });

    container.active_runs.registerOwner(ctx.run_id, {
      tenantId: ctx.tenant_id,
      userId: ctx.user_id,
    });

    let clientDisconnected = false;
    const onReplyClose = (): void => {
      if (!reply.raw.writableEnded) {
        clientDisconnected = true;
        container.active_runs.requestAbort(ctx.run_id);
      }
    };
    reply.raw.once("close", onReplyClose);

    async function* eventGenerator(): AsyncGenerator<string> {
      try {
        yield ": ping\n\n";
        const evStarted = await container.event_store.append(ctx.run_id, "run_started", {
          run_id: ctx.run_id,
          tenant_id: ctx.tenant_id,
          mode: body.mode,
        });
        yield formatSseFrame(evStarted.event_type, evStarted.payload, evStarted.seq);

        const evPlan = await container.event_store.append(ctx.run_id, "plan_updated", {
          run_id: ctx.run_id,
          question_len: body.question.length,
          mode: body.mode,
        });
        yield formatSseFrame(evPlan.event_type, evPlan.payload, evPlan.seq);

        if (clientDisconnected || container.active_runs.isAborted(ctx.run_id)) {
          return;
        }

        const result = await container.executeQuery(ctx, req, {
          emitCompleted: false,
          sessionId: body.session_id,
        });
        if (clientDisconnected || container.active_runs.isAborted(ctx.run_id)) {
          return;
        }
        const replayed = await container.event_store.replaySince(ctx.run_id, evPlan.seq);
        for (const ev of replayed) {
          if (ev.event_type === "completed" || ev.event_type === "run_started") continue;
          yield formatSseFrame(ev.event_type, ev.payload, ev.seq);
        }

        const redactedCitations = await redactCitationsForUi(result.citations);
        if (redactedCitations.length > 0) {
          const evCit = await container.event_store.append(ctx.run_id, "citation_ready", {
            citations: redactedCitations,
          });
          yield formatSseFrame(evCit.event_type, evCit.payload, evCit.seq);
        }

        const redactedUi = await container.pii_gateway.redactForHumanUi(result.answer);
        const evDelta = await container.event_store.append(ctx.run_id, "token_delta", {
          delta: redactedUi.redacted_text,
        });
        yield formatSseFrame(evDelta.event_type, evDelta.payload, evDelta.seq);

        // A-07: Persist stream session turn so GET /v1/sessions reflects streamed conversations (guarded in read-only mode)
        if (body.session_id && !container.control_plane.is_read_only) {
          container.sessions.appendTurn(
            ctx,
            body.session_id,
            createSessionTurn({
              question: body.question,
              answer: redactedUi.redacted_text,
              citations: redactedCitations,
              run_id: result.run_id,
            }),
          );
        }

        const evDone = await container.event_store.append(ctx.run_id, "completed", {
          run_id: result.run_id,
          refused: result.refused,
          turns_used: result.turns_used,
          cost_usd_exact: result.cost_usd_exact,
        });
        yield formatSseFrame(evDone.event_type, evDone.payload, evDone.seq);
      } catch (err) {
        if (!clientDisconnected) {
          const code = err instanceof MeowRAGError ? err.code : "INTERNAL_ERROR";
          const safeMsg =
            err instanceof MeowRAGError
              ? err.safePublicMessage
              : "An internal processing error occurred.";
          const evErr = await container.event_store.append(ctx.run_id, "error", {
            run_id: ctx.run_id,
            error: code,
            message: safeMsg,
          });
          yield formatSseFrame("error", evErr.payload, evErr.seq);
        }
      } finally {
        reply.raw.off("close", onReplyClose);
      }
    }

    reply
      .type("text/event-stream; charset=utf-8")
      .header("X-Meow-Run-Id", ctx.run_id)
      .header("Cache-Control", "no-cache, no-transform, private")
      .header("X-Accel-Buffering", "no")
      .header("Connection", "keep-alive");

    return reply.send(Readable.from(eventGenerator()));
  });

  app.get("/v1/runs/:run_id/events", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const { run_id } = request.params as { run_id: string };
    if (!container.active_runs.canAccess(run_id, ctx)) {
      return reply.code(404).send({ detail: "Run not found or access denied." });
    }
    const rawLastId = request.headers["last-event-id"];
    const lastIdStr = typeof rawLastId === "string" ? rawLastId.trim() : "";
    const sinceSeq = /^\d+$/.test(lastIdStr) ? Number.parseInt(lastIdStr, 10) : 0;
    const events = await container.event_store.replaySince(run_id, sinceSeq);

    async function* replayGen(): AsyncGenerator<string> {
      for (const ev of events) {
        yield formatSseFrame(ev.event_type, ev.payload, ev.seq);
      }
    }

    reply
      .type("text/event-stream; charset=utf-8")
      .header("Cache-Control", "no-cache, no-transform, private")
      .header("X-Accel-Buffering", "no");

    return reply.send(Readable.from(replayGen()));
  });

  app.post("/v1/runs/:run_id/cancel", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const { run_id } = request.params as { run_id: string };
    if (!container.active_runs.canAccess(run_id, ctx)) {
      return reply.code(404).send({ detail: "Run not found or access denied." });
    }
    container.active_runs.requestAbort(run_id);
    return { run_id, aborted: true };
  });

  app.post("/v1/runs/:run_id/steer", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const { run_id } = request.params as { run_id: string };
    if (!container.active_runs.canAccess(run_id, ctx)) {
      return reply.code(404).send({ detail: "Run not found or access denied." });
    }
    const body = SteerPayloadSchema.parse(request.body ?? {});
    const queued = container.active_runs.pushSteer(run_id, body.instruction);
    return { run_id, queued_steers: queued };
  });

  // ------------------------------------------------------------------
  // Documents & Incremental Ingestion
  // ------------------------------------------------------------------
  app.get("/v1/documents", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const q = DocumentsQuerySchema.parse(request.query ?? {});
    const docs = await container.doc_store.listDocuments(ctx, {
      category: q.category ?? null,
    });
    return {
      documents: docs.map((d) => ({
        doc_id: d.doc_id,
        title: d.title,
        category: d.category,
        version: d.version,
        status: d.status,
      })),
    };
  });

  const ingestSinglePayload = async (params: {
    ctx: RequestContext;
    docId: string;
    title: string;
    filename: string;
    rawBytes: Buffer;
    category: string;
    aclRoles: string[];
    enforceCallerRoleSubset?: boolean;
    asyncMode?: boolean;
  }): Promise<{ job_id: string; status?: string; result: Record<string, unknown> | null }> => {
    const {
      ctx,
      docId,
      title,
      filename,
      rawBytes,
      category,
      aclRoles,
      enforceCallerRoleSubset = false,
      asyncMode = false,
    } = params;
    if (aclRoles.length === 0) {
      throw new TenantAccessDeniedError("acl_roles must not be empty.");
    }
    if (
      enforceCallerRoleSubset &&
      !ctx.acl_roles.has("admin") &&
      !aclRoles.every((r) => ctx.acl_roles.has(r))
    ) {
      throw new TenantAccessDeniedError("Cannot assign ACL roles not held by caller.");
    }
    const job = createIngestionJob({
      tenant_id: ctx.tenant_id,
      doc_id: docId,
      title,
      filename,
      raw_bytes: rawBytes,
      category,
      acl_roles: aclRoles,
      caller_ctx: ctx,
      max_attempts: 3,
    });
    container.ingestion_queue.enqueue(job);
    if (asyncMode) {
      return { job_id: job.job_id, status: "QUEUED", result: null };
    }
    const result = await container.ingestion_worker.processJob(job.job_id, {
      discardOnFailure: true,
    });
    if (result && result["action"] === "indexed") {
      await container.router.invalidateTenantAsync(ctx.tenant_id);
    }
    return { job_id: job.job_id, result };
  };

  app.post("/v1/documents", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = requireDocumentWriter(request);
    container.control_plane.assertWriteAllowed();
    const body = DocumentUploadPayloadSchema.parse(request.body ?? {});
    const rawAsync = (request.query as Record<string, unknown> | undefined)?.["async_mode"];
    const asyncMode = rawAsync === true || rawAsync === "true" || rawAsync === "1";
    const resolvedFilename = body.filename ?? `${body.doc_id}.md`;
    const out = await ingestSinglePayload({
      ctx,
      docId: body.doc_id,
      title: body.title,
      filename: resolvedFilename,
      rawBytes: Buffer.from(body.content, "utf8"),
      category: body.category,
      aclRoles: body.acl_roles,
      asyncMode,
    });
    return reply.code(202).send(out);
  });

  app.post("/v1/documents/upload", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = requireDocumentWriter(request);
    container.control_plane.assertWriteAllowed();
    const contentType = request.headers["content-type"];
    if (typeof contentType !== "string" || !contentType.toLowerCase().includes("multipart/form-data")) {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Expected multipart/form-data upload." });
    }
    const rawBody = Buffer.isBuffer(request.body)
      ? request.body
      : Buffer.from(typeof request.body === "string" ? request.body : "");
    let formData: FormData;
    try {
      formData = await new Response(new Uint8Array(rawBody), {
        headers: { "content-type": contentType },
      }).formData();
    } catch {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Invalid multipart/form-data payload." });
    }

    const fileEntry = formData.get("file");
    if (!fileEntry || typeof fileEntry === "string") {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Missing file field in multipart upload." });
    }
    const safeName = path.posix.basename((fileEntry.name || "upload.bin").replace(/\\/g, "/"));
    if (!safeName || safeName === "." || safeName === "..") {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Invalid upload filename." });
    }

    const fileBytes = Buffer.from(await fileEntry.arrayBuffer());
    if (fileBytes.length === 0) {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Uploaded file is empty." });
    }
    if (fileBytes.length > maxUploadBytes) {
      return reply.code(413).send({
        error: "PAYLOAD_TOO_LARGE",
        message: `Uploaded file exceeds maximum allowed size (${maxUploadBytes} bytes).`,
      });
    }

    const docIdField = formData.get("doc_id");
    const titleField = formData.get("title");
    const categoryField = formData.get("category");
    const aclField = formData.get("acl_roles");

    const docIdPrefix = typeof docIdField === "string" && docIdField.trim() ? docIdField.trim() : null;
    const explicitTitle = typeof titleField === "string" && titleField.trim() ? titleField.trim() : null;
    const category = typeof categoryField === "string" && categoryField.trim() ? categoryField.trim() : "general";
    let requestedRoles: string[];
    try {
      requestedRoles = parseFormAclRoles(typeof aclField === "string" ? aclField : "public");
    } catch {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "Invalid acl_roles form field." });
    }
    if (requestedRoles.length === 0) {
      return reply.code(400).send({ error: "BAD_REQUEST", message: "acl_roles must not be empty." });
    }
    if (!ctx.acl_roles.has("admin") && !requestedRoles.every((r) => ctx.acl_roles.has(r))) {
      throw new TenantAccessDeniedError("Cannot assign ACL roles not held by caller.");
    }

    if (safeName.toLowerCase().endsWith(".zip")) {
      const extracted = safeExtractZipBytes(fileBytes, {
        maxTotalUncompressedBytes: Math.max(maxUploadBytes, 20 * 1024 * 1024),
      });
      const entries = Object.entries(extracted).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      const results: Array<{ job_id: string; result: Record<string, unknown> | null }> = [];
      for (const [relPath, entryBytes] of entries) {
        const entryName = path.posix.basename(relPath);
        if (!entryName || entryName.startsWith(".") || entryName === "__MACOSX") continue;
        if (`/${relPath}/`.includes("/__MACOSX/")) continue;
        const entryDocId = safeDocIdFromName(relPath, docIdPrefix);
        const entryTitle = path.posix.parse(entryName).name || entryDocId;
        const res = await ingestSinglePayload({
          ctx,
          docId: entryDocId,
          title: entryTitle,
          filename: entryName,
          rawBytes: entryBytes,
          category,
          aclRoles: requestedRoles,
          enforceCallerRoleSubset: true,
        });
        results.push(res);
      }
      if (results.length === 0) {
        return reply.code(400).send({ error: "BAD_REQUEST", message: "ZIP archive contains no ingestible files." });
      }
      return reply.code(202).send({ archive: safeName, count: results.length, results });
    }

    const resolvedDocId = docIdPrefix ?? safeDocIdFromName(safeName);
    const resolvedTitle = explicitTitle ?? (path.posix.parse(safeName).name || resolvedDocId);
    const out = await ingestSinglePayload({
      ctx,
      docId: resolvedDocId,
      title: resolvedTitle,
      filename: safeName,
      rawBytes: fileBytes,
      category,
      aclRoles: requestedRoles,
      enforceCallerRoleSubset: true,
    });
    return reply.code(202).send(out);
  });

  app.delete("/v1/documents/:doc_id", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = requireDocumentWriter(request);
    container.control_plane.assertWriteAllowed();
    const { doc_id } = request.params as { doc_id: string };
    const deleted = await container.doc_store.deleteDocument(ctx, doc_id);
    if (!deleted) {
      return reply.code(404).send({ detail: "Document not found or access denied." });
    }
    if ((container.vector_index as unknown) !== (container.doc_store as unknown)) {
      await container.vector_index.deleteDocumentChunks(ctx, doc_id);
    }
    await container.router.invalidateTenantAsync(ctx.tenant_id);
    for (const aux of getAllAuxRetrievers(container.plugins)) {
      const removable = aux as unknown as {
        removeDocument?: (ctx: RequestContext, docId: string) => Promise<unknown>;
      };
      if (typeof removable.removeDocument === "function") {
        try {
          await removable.removeDocument(ctx, doc_id);
        } catch {
          // Best-effort aux cleanup
        }
      }
    }
    return { doc_id, deleted: true };
  });

  // ------------------------------------------------------------------
  // Session Browser & Lossless `fork_session`
  // ------------------------------------------------------------------
  app.get("/v1/sessions", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const { limit, offset } = SessionsQuerySchema.parse(request.query ?? {});
    const sessions = container.sessions.listSessions(ctx, { limit, offset });
    return { sessions };
  });

  app.post(
    "/v1/sessions/:session_id/fork",
    async (request: FastifyRequest, reply: FastifyReply) => {
      const ctx = getAuthCtx(request);
      container.control_plane.assertWriteAllowed();
      const { session_id } = request.params as { session_id: string };
      const body = ForkSessionPayloadSchema.parse(request.body ?? {});
      const forked = container.sessions.forkSession(ctx, session_id, {
        upToTurn: body.up_to_turn,
      });
      if (!forked) {
        return reply.code(404).send({ detail: "Session not found." });
      }
      return forked;
    },
  );

  // ------------------------------------------------------------------
  // Memory & Physical Right-to-be-Forgotten
  // ------------------------------------------------------------------
  app.get("/v1/memories", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertServiceAvailable();
    const q = MemoriesQuerySchema.parse(request.query ?? {});
    const recs = await container.memory_store.queryMemories(ctx, { query: q.query ?? "" });
    return { memories: recs };
  });

  app.post("/v1/memories", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertWriteAllowed();
    const body = MemoryWritePayloadSchema.parse(request.body ?? {});
    const rec = await container.memory_store.upsertMemory(ctx, {
      scope: body.scope,
      key: body.key,
      content: body.content,
    });
    if (!rec) {
      return { stored: false, reason: "Blocked by temporary-phrase write gate." };
    }
    return { stored: true, memory: rec };
  });

  app.post("/v1/memories/forget", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    container.control_plane.assertWriteAllowed();
    const receipt = await container.memory_store.forgetOwner(ctx);
    return receipt;
  });

  // ------------------------------------------------------------------
  // Admin Runtime Stop-Loss Controls (Kill Switch & Capability Shedding)
  // ------------------------------------------------------------------
  app.post("/v1/admin/kill-switch", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = requireAdmin(request);
    const body = KillSwitchPayloadSchema.parse(request.body ?? {});
    let state;
    try {
      state = container.control_plane.updateKillSwitch({
        level: body.level,
        active: body.active,
        reason: body.reason || undefined,
        updatedBy: body.updated_by ?? ctx.user_id,
        shedLanes: body.shed_lanes,
        shedTools: body.shed_tools,
      });
    } catch (err) {
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
    return {
      ok: true,
      service: "MeowRAG",
      level: state.level,
      active: state.active,
      kill_switch_active: container.control_plane.kill_switch_active,
      reason: container.control_plane.kill_switch_reason,
      updated_by: state.updated_by,
      updated_at: state.updated_at,
      shedded_tools: [...container.control_plane.shedded_tools].sort(),
    };
  });

  app.post("/v1/admin/shedding", async (request: FastifyRequest) => {
    requireAdmin(request);
    const body = SheddingPayloadSchema.parse(request.body ?? {});
    if ("shedded_tools" in body) {
      container.control_plane.setSheddedTools(body.shedded_tools);
    } else if (body.shed) {
      container.control_plane.shedTool(body.tool_name);
    } else {
      container.control_plane.restoreTool(body.tool_name);
    }
    return {
      shedded_tools: [...container.control_plane.shedded_tools].sort(),
      reason: body.reason || undefined,
    };
  });

  app.get("/v1/admin/ingestion/dlq", async (request: FastifyRequest) => {
    const ctx = requireAdmin(request);
    const rawItems = container.ingestion_worker.listDlq(ctx.tenant_id);
    const sanitized = await Promise.all(
      rawItems.map(async (item) => ({
        job_id: item["job_id"],
        tenant_id: item["tenant_id"],
        doc_id: item["doc_id"],
        title: (await container.pii_gateway.redactForHumanUi(String(item["title"] ?? "")))
          .redacted_text,
        filename: item["filename"],
        attempts: item["attempts"],
        max_attempts: item["max_attempts"],
        last_error_code: item["last_error"]
          ? String(item["last_error"]).split(":")[0]?.trim().slice(0, 64) || "INGESTION_FAILED"
          : null,
      })),
    );
    return { dlq: sanitized };
  });

  app.post(
    "/v1/admin/ingestion/dlq/:job_id/replay",
    async (request: FastifyRequest, reply: FastifyReply) => {
      const ctx = requireAdmin(request);
      container.control_plane.assertWriteAllowed();
      const { job_id } = request.params as { job_id: string };
      const res = await container.ingestion_worker.replayDlqJob(ctx, job_id);
      if (res === null) {
        return reply.code(404).send({ detail: "DLQ job not found." });
      }
      if (res["action"] === "indexed") {
        await container.router.invalidateTenantAsync(ctx.tenant_id);
      }
      return {
        job_id: res["job_id"],
        doc_id: res["doc_id"],
        action: res["action"],
        chunks: res["chunks"],
      };
    },
  );

  // ------------------------------------------------------------------
  // Stage 7: Operational Flywheel, Telemetry, Diagnostics & Security Audit
  // ------------------------------------------------------------------
  app.post("/v1/feedback", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const body = FeedbackPayloadSchema.parse(request.body ?? {});
    const trace = container.flywheel.getRunTrace(ctx.tenant_id, body.run_id);
    if (trace === null || (trace.user_id !== ctx.user_id && !ctx.acl_roles.has("admin"))) {
      return reply.code(404).send({ detail: "Run not found or access denied." });
    }
    const safeComment = (await container.pii_gateway.redactForHumanUi(body.comment)).redacted_text;
    const diag =
      body.signal_type !== "thumbs_up"
        ? classifyFailureP01P12(trace as unknown as Record<string, unknown>)
        : null;
    const sig = container.flywheel.recordFeedback(
      createFeedbackSignal({
        tenant_id: ctx.tenant_id,
        user_id: ctx.user_id,
        run_id: body.run_id,
        signal_type: body.signal_type,
        question: trace.question,
        comment: safeComment,
        refusal_reason: trace.refusal_reason,
        fault_code: diag?.code ?? null,
      }),
    );
    return { recorded: true, signal: sig };
  });

  app.get("/v1/admin/telemetry", async (request: FastifyRequest) => {
    const ctx = requireAdmin(request);
    return container.telemetry.summary({ tenantId: ctx.tenant_id });
  });

  app.get(
    "/v1/admin/runs/:run_id/diagnose",
    async (request: FastifyRequest, reply: FastifyReply) => {
      const ctx = requireAdmin(request);
      const { run_id } = request.params as { run_id: string };
      const trace = container.flywheel.getRunTrace(ctx.tenant_id, run_id);
      if (trace === null) {
        return reply.code(404).send({ detail: "Run trace not found for tenant." });
      }
      const dlqDocIds = container.ingestion_worker
        .listDlq()
        .filter((j) => j.tenant_id === ctx.tenant_id)
        .map((j) => j.doc_id);
      const payload: Record<string, unknown> = {
        ...(trace as unknown as Record<string, unknown>),
        dlq_doc_ids: dlqDocIds,
      };
      const funnel = diagnoseLowRecallFunnel(payload);
      const fault = classifyFailureP01P12(payload);
      return {
        run_id,
        tenant_id: ctx.tenant_id,
        funnel,
        fault_matrix: fault,
      };
    },
  );

  app.get("/v1/admin/flywheel/blind-spots", async (request: FastifyRequest) => {
    const ctx = requireAdmin(request);
    const signals = container.flywheel.listFeedback(ctx.tenant_id);
    const clusters = clusterKnowledgeBlindSpots(signals);
    return {
      tenant_id: ctx.tenant_id,
      total_signals: signals.length,
      clusters,
    };
  });

  app.post("/v1/admin/audit", async (request: FastifyRequest) => {
    const ctx = requireAdmin(request);
    const q = (request.query ?? {}) as { limit?: string };
    const limit = Math.max(1, Math.min(2000, Number.parseInt(q.limit ?? "200", 10) || 200));
    const traces = container.flywheel.listRunTraces(ctx.tenant_id, { limit });
    const auditRecords = traces.map((t) => ({
      run_id: t.run_id,
      tenant_id: t.tenant_id,
      user_id: t.user_id,
      exported_attributes: { route: t.route },
      answer_preview: "",
      cited_tenant_ids: t.cited_tenant_ids,
      spent_usd: t.cost_usd_exact,
      budget_limit_usd: "0.25",
      citation_verified: t.citation_verified,
      refused: t.refused,
    }));
    const report = runTwoStageSecurityAudit(auditRecords);
    return {
      tenant_id: ctx.tenant_id,
      total_records_scanned: report.total_records_scanned,
      passed: report.passed,
      high_severity_count: report.highSeverityCount,
      findings: report.findings,
    };
  });

  // ------------------------------------------------------------------
  // Phase 9A: Pure Retrieval, External Knowledge API, Doc Exploration & Tabular Ingest
  // ------------------------------------------------------------------
  const redactStr = async (text: string): Promise<string> =>
    (await container.pii_gateway.redactForHumanUi(text)).redacted_text;

  app.post("/v1/retrieval", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const body = RetrievalPayloadSchema.parse(request.body);
    let ranked: RetrievedEvidence[];
    let ledger: Record<string, unknown>;
    try {
      [ranked, ledger] = await container.retrieveEvidence(ctx, {
        query: body.query,
        topK: body.top_k,
        category: body.category,
        metadataFilter: body.metadata_filter,
        useRerank: body.use_rerank,
        scoreThreshold: body.score_threshold,
      });
    } catch (err) {
      if (err instanceof MeowRAGError) throw err;
      return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
    }
    const items = await Promise.all(
      ranked.map(async (ev) => {
        const ch = ev.chunk;
        const cleanMeta: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(ch.metadata)) {
          if (k !== "images" && k !== "pre_boost_score") cleanMeta[k] = v;
        }
        return {
          doc_id: ch.doc_id,
          chunk_id: ch.chunk_id,
          title: await redactStr(ch.title),
          section_path: await redactStr(ch.section_path),
          content: await redactStr(ch.content),
          score: ev.score,
          pre_boost_score: Number(ch.metadata["pre_boost_score"] ?? ev.score),
          page_no: ch.page_no,
          line_range: `${ch.start_line}-${ch.end_line}`,
          source_engine: ev.source_engine,
          image_assets: Array.isArray(ch.metadata["images"]) ? ch.metadata["images"] : [],
          metadata: cleanMeta,
        };
      }),
    );
    const out: Record<string, unknown> = { query: body.query, count: items.length, items };
    if (body.include_ledger) {
      out["retrieval_ledger"] = ledger;
    }
    return out;
  });

  app.post("/retrieval", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    const body = ExternalKnowledgeRetrievalSchema.parse(request.body);
    const category =
      body.knowledge_id === "default" || body.knowledge_id === "all" || body.knowledge_id === "*"
        ? null
        : body.knowledge_id;
    const [ranked] = await container.retrieveEvidence(ctx, {
      query: body.query,
      topK: body.retrieval_setting.top_k,
      category,
      useRerank: true,
      scoreThreshold: body.retrieval_setting.score_threshold,
    });
    const records = await Promise.all(
      ranked.map(async (ev) => ({
        content: await redactStr(ev.chunk.content),
        score: ev.score,
        title: await redactStr(ev.chunk.title),
        metadata: {
          doc_id: ev.chunk.doc_id,
          chunk_id: ev.chunk.chunk_id,
          section_path: ev.chunk.section_path,
          page_no: ev.chunk.page_no,
          line_range: `${ev.chunk.start_line}-${ev.chunk.end_line}`,
          pre_boost_score: Number(ev.chunk.metadata["pre_boost_score"] ?? ev.score),
          source_engine: ev.source_engine,
        },
      })),
    );
    return { records };
  });

  app.post("/v1/documents/grep", async (request: FastifyRequest) => {
    const ctx = getAuthCtx(request);
    const body = DocumentGrepPayloadSchema.parse(request.body);
    const matches = await container.explorer.grepDocs(ctx, body.pattern, {
      docIds: body.doc_ids,
      limit: body.limit,
    });
    const items = await Promise.all(
      matches.map(async (m) => ({
        doc_id: m.doc_id,
        title: await redactStr(m.title),
        line_no: m.line_no,
        line_text: await redactStr(m.line_text),
      })),
    );
    return { pattern: body.pattern, count: items.length, matches: items };
  });

  app.get("/v1/documents/:doc_id", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const { doc_id } = request.params as { doc_id: string };
    const doc = await container.doc_store.getDocument(ctx, doc_id);
    if (!doc) {
      return reply.code(404).send({ detail: "Document not found or access denied." });
    }
    const safeContent = await redactStr(doc.content);
    return {
      doc_id: doc.doc_id,
      title: await redactStr(doc.title),
      category: doc.category,
      version: doc.version,
      status: doc.status,
      acl_roles: [...doc.acl_roles].sort(),
      line_count: doc.content.split(/\r?\n/).length,
      updated_at: doc.updated_at.toISOString(),
      preview: safeContent.slice(0, 600),
      metadata: doc.metadata,
    };
  });

  app.get("/v1/documents/:doc_id/outline", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const { doc_id } = request.params as { doc_id: string };
    const doc = await container.doc_store.getDocument(ctx, doc_id);
    if (!doc) {
      return reply.code(404).send({ detail: "Document not found or access denied." });
    }
    const outline = await container.explorer.getOutline(ctx, doc_id);
    const headings = await Promise.all(
      outline.map(async (o) => ({
        ...o,
        heading: await redactStr(o.heading),
      })),
    );
    return { doc_id, headings };
  });

  app.get("/v1/documents/:doc_id/content", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = getAuthCtx(request);
    const { doc_id } = request.params as { doc_id: string };
    const q = (request.query ?? {}) as {
      start_line?: string;
      end_line?: string;
      max_bytes?: string;
    };
    const startLine = Math.max(1, Number.parseInt(q.start_line ?? "1", 10) || 1);
    const endLine =
      q.end_line !== undefined && q.end_line !== ""
        ? Math.max(1, Number.parseInt(q.end_line, 10) || startLine)
        : null;
    const maxBytes = Math.max(
      256,
      Math.min(65536, Number.parseInt(q.max_bytes ?? "30720", 10) || 30720),
    );
    const doc = await container.doc_store.getDocument(ctx, doc_id);
    if (!doc) {
      return reply.code(404).send({ detail: "Document not found or access denied." });
    }
    const [text, nextCursor] = await container.explorer.readSection(ctx, doc_id, {
      startLine,
      endLine,
      maxBytes,
    });
    return {
      doc_id,
      start_line: startLine,
      content: await redactStr(text),
      next_cursor: nextCursor,
    };
  });

  app.post("/v1/tabular/ingest", async (request: FastifyRequest, reply: FastifyReply) => {
    const ctx = requireDocumentWriter(request);
    container.control_plane.assertWriteAllowed();
    const body = TabularIngestPayloadSchema.parse(request.body);
    const requestedRoles = body.acl_roles.map((r) => r.trim()).filter(Boolean);
    if (requestedRoles.length === 0) {
      return reply.code(400).send({ detail: "acl_roles must not be empty." });
    }
    if (!ctx.acl_roles.has("admin") && !requestedRoles.every((r) => ctx.acl_roles.has(r))) {
      throw new TenantAccessDeniedError("Cannot assign ACL roles not held by caller.");
    }
    if (body.sql_table_name && !ctx.acl_roles.has("admin")) {
      throw new TenantAccessDeniedError("Admin role required to register SQL catalog tables.");
    }

    let rowsData: Array<Record<string, unknown>>;
    if (body.csv_text) {
      rowsData = parseCsvDictRows(body.csv_text);
    } else if (body.rows) {
      rowsData = body.rows;
    } else {
      return reply.code(400).send({ detail: "Either csv_text or rows must be provided." });
    }

    let res;
    try {
      if (body.mode === "faq") {
        res = await ingestFaqRows({
          ctx,
          docId: body.doc_id,
          title: body.title,
          rows: rowsData,
          docStore: container.doc_store,
          vectorIndex: container.vector_index,
          embedding: container.embedding,
          questionCol: body.question_col,
          answerCol: body.answer_col,
          scalarCols: body.scalar_cols,
          category: body.category ?? "faq",
          aclRoles: requestedRoles,
          router: container.router,
          corpusVersion: container.corpus_version,
        });
      } else {
        res = await ingestCatalogRows({
          ctx,
          docId: body.doc_id,
          title: body.title,
          rows: rowsData,
          docStore: container.doc_store,
          vectorIndex: container.vector_index,
          embedding: container.embedding,
          indexCols: body.index_cols,
          scalarCols: body.scalar_cols,
          category: body.category ?? "catalog",
          aclRoles: requestedRoles,
        });
      }
    } catch (err) {
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }

    let sqlRegistered = false;
    if (body.mode === "catalog" && body.sql_table_name) {
      const colTypes: Record<string, string> = {};
      for (const r of rowsData) {
        for (const [k, v] of Object.entries(r)) {
          const cleanK = k.trim().toLowerCase();
          if (!cleanK || cleanK === "tenant_id" || cleanK in colTypes) continue;
          if (typeof v === "number") {
            colTypes[cleanK] = Number.isInteger(v) ? "INTEGER" : "REAL";
          } else {
            colTypes[cleanK] = "TEXT";
          }
        }
      }
      const scopedRows = rowsData.map((r) => {
        const out: Record<string, unknown> = { tenant_id: ctx.tenant_id };
        for (const [k, v] of Object.entries(r)) {
          const cleanK = k.trim().toLowerCase();
          if (cleanK && cleanK !== "tenant_id") out[cleanK] = v;
        }
        return out;
      });
      container.sql_track.registerReadonlyTable(body.sql_table_name, colTypes, scopedRows, {
        tenantId: ctx.tenant_id,
      });
      sqlRegistered = true;
    }

    await container.router.invalidateTenantAsync(ctx.tenant_id);
    return reply.code(202).send({
      doc_id: res.doc_id,
      mode: res.mode,
      row_count: res.row_count,
      chunk_count: res.chunk_count,
      faq_cached_count: res.faq_cached_count,
      sql_table_registered: sqlRegistered,
    });
  });

  // ------------------------------------------------------------------
  // Phase 9B: Optional Atomic RAG Capability APIs
  // ------------------------------------------------------------------
  if (enableAtomicApis) {
    app.post("/v1/parse", async (request: FastifyRequest, reply: FastifyReply) => {
      getAuthCtx(request);
      const contentType = request.headers["content-type"];
      if (
        typeof contentType !== "string" ||
        !contentType.toLowerCase().includes("multipart/form-data")
      ) {
        return reply.code(400).send({ detail: "Expected multipart/form-data upload." });
      }
      const rawBody = Buffer.isBuffer(request.body)
        ? request.body
        : Buffer.from(typeof request.body === "string" ? request.body : "");
      let formData: FormData;
      try {
        formData = await new Response(new Uint8Array(rawBody), {
          headers: { "content-type": contentType },
        }).formData();
      } catch {
        return reply.code(400).send({ detail: "Invalid multipart/form-data payload." });
      }
      const fileEntry = formData.get("file");
      if (!fileEntry || typeof fileEntry === "string") {
        return reply.code(400).send({ detail: "Missing file field." });
      }
      const safeName = path.posix.basename((fileEntry.name || "upload.bin").replace(/\\/g, "/"));
      if (!safeName || safeName === "." || safeName === "..") {
        return reply.code(400).send({ detail: "Invalid filename." });
      }
      const fileBytes = Buffer.from(await fileEntry.arrayBuffer());
      if (fileBytes.length === 0) {
        return reply.code(400).send({ detail: "Uploaded file is empty." });
      }
      if (fileBytes.length > maxUploadBytes) {
        return reply.code(413).send({
          detail: `File exceeds maximum allowed size (${maxUploadBytes} bytes).`,
        });
      }
      const cleanFlag = String(formData.get("clean") ?? "true").toLowerCase() !== "false";
      const stripMeta = String(formData.get("strip_metadata") ?? "true").toLowerCase() !== "false";

      const parser = container.ingestion_worker.parser;
      const [parsedText, meta] = await parser.parseBytes(fileBytes, {
        filename: safeName,
        stripMetadata: stripMeta,
      });
      const finalText = cleanFlag ? stripInvisibleControls(parsedText) : parsedText;
      return {
        filename: safeName,
        parser: parser.parser_name,
        markdown: finalText,
        char_count: finalText.length,
        metadata: meta,
      };
    });

    app.post("/v1/chunk", async (request: FastifyRequest) => {
      const ctx = getAuthCtx(request);
      const body = ChunkAtomicPayloadSchema.parse(request.body);
      const doc = createDocument({
        doc_id: body.doc_id,
        tenant_id: ctx.tenant_id,
        title: body.title,
        content: body.content,
        acl_roles: ctx.acl_roles,
      });
      let chunks;
      if (body.strategy === "parent_child") {
        chunks = chunkParentChild(doc, {
          parentMaxTokens: Math.max(body.max_tokens, 256),
          childMaxTokens: Math.max(64, Math.floor(body.max_tokens / 4)),
          childOverlapTokens: Math.min(body.overlap_tokens, 64),
        });
      } else if (body.strategy === "sentence_window") {
        chunks = chunkSentenceWindow(doc);
      } else if (body.strategy === "semantic") {
        chunks = await new SemanticChunker(container.embedding, {
          maxTokens: body.max_tokens,
        }).chunkDocument(doc);
      } else {
        chunks = chunkMarkdownDocument(doc, {
          maxTokens: body.max_tokens,
          overlapTokens: body.overlap_tokens,
        });
      }
      return {
        strategy: body.strategy,
        count: chunks.length,
        chunks: chunks.map((c) => ({
          chunk_id: c.chunk_id,
          section_path: c.section_path,
          content: c.content,
          index_text: c.index_text,
          start_line: c.start_line,
          end_line: c.end_line,
          page_no: c.page_no,
          metadata: c.metadata,
        })),
      };
    });

    app.post("/v1/rerank", async (request: FastifyRequest) => {
      const ctx = getAuthCtx(request);
      const body = RerankAtomicPayloadSchema.parse(request.body);
      const candidates: RetrievedEvidence[] = body.documents.map((item, idx) => {
        const cid = item.id ?? `${item.doc_id}::cand_${idx + 1}`;
        return createRetrievedEvidence({
          chunk: createChunk({
            chunk_id: cid,
            doc_id: item.doc_id,
            tenant_id: ctx.tenant_id,
            title: item.title,
            content: item.content,
            start_line: 1,
            end_line: Math.max(1, item.content.split(/\r?\n/).length),
            acl_roles: ctx.acl_roles,
            metadata: { ...item.metadata, pre_boost_score: item.score },
          }),
          score: item.score,
          source_engine: "caller_candidate",
        });
      });

      const pipe = new SixStepRerankPipeline(container.reranker, {
        enableRecencyDecay: body.apply_time_decay,
        refinementMode: body.refinement_mode,
        scoreFloor: 0.0,
      });
      const ranked = await pipe.execute(body.query, [[1.0, candidates]], {
        topK: Math.min(body.top_k, candidates.length),
      });
      return {
        query: body.query,
        count: ranked.length,
        results: ranked.map((ev) => ({
          id: ev.chunk.chunk_id,
          doc_id: ev.chunk.doc_id,
          chunk_id: ev.chunk.chunk_id,
          score: ev.score,
          pre_boost_score: Number(ev.chunk.metadata["pre_boost_score"] ?? ev.score),
          content: ev.chunk.content,
          metadata: ev.chunk.metadata,
        })),
      };
    });

    app.post("/v1/verify", async (request: FastifyRequest) => {
      const ctx = getAuthCtx(request);
      const body = VerifyAtomicPayloadSchema.parse(request.body);
      const evList: RetrievedEvidence[] = [];
      const evPool = new Map<string, RetrievedEvidence>();
      for (const item of body.evidence) {
        const ev = createRetrievedEvidence({
          chunk: createChunk({
            chunk_id: item.chunk_id,
            doc_id: item.doc_id,
            tenant_id: ctx.tenant_id,
            title: item.doc_id,
            content: item.content,
            acl_roles: ctx.acl_roles,
            metadata: item.metadata,
          }),
          score: item.score,
          source_engine: "caller_evidence",
        });
        evList.push(ev);
        evPool.set(item.chunk_id, ev);
      }

      const citGate = new VerbatimCitationGate();
      const nliGate = new HeuristicNLIGate();
      let verified: Citation[];
      try {
        verified = citGate.verify({
          answer: body.answer,
          citations: body.citations,
          evidencePool: evPool,
          requireCitations: evPool.size > 0,
        });
      } catch (err) {
        if (err instanceof CitationVerificationError || err instanceof PromptInjectionBlockedError) {
          return {
            verified: false,
            citation_count: 0,
            error_code: err.code,
            reason: err.safePublicMessage,
          };
        }
        throw err;
      }

      let nliDict: Record<string, unknown> | null = null;
      if (body.run_nli && verified.length > 0) {
        const verdict = await nliGate.verify({
          answer: body.answer,
          citations: verified,
          evidencePool: evPool,
        });
        nliDict = {
          label: verdict.label,
          confidence: verdict.confidence,
          reason: verdict.reason,
        };
        if (verdict.label === "contradiction") {
          return {
            verified: false,
            citation_count: verified.length,
            nli_verdict: nliDict,
            error_code: "NLI_CONTRADICTION",
            reason: verdict.reason,
          };
        }
      }

      let selfRagDict: Record<string, unknown> | null = null;
      if (body.run_self_rag) {
        const refl = await new SelfRAGReflector({ citationGate: citGate, nliGate }).reflect({
          question: body.question || body.answer.slice(0, 120),
          answer: body.answer,
          citations: verified,
          evidence: evList,
        });
        selfRagDict = { ...refl };
      }

      return {
        verified: true,
        citation_count: verified.length,
        citations: verified,
        nli_verdict: nliDict,
        self_rag: selfRagDict,
      };
    });

    app.post("/v1/sql/query", async (request: FastifyRequest, reply: FastifyReply) => {
      const ctx = getAuthCtx(request);
      const body = SQLQueryAtomicPayloadSchema.parse(request.body);
      if (!container.plugins.sql_track) {
        return reply.code(503).send({ detail: "Structured SQL track is not enabled." });
      }
      let rows: Array<Record<string, unknown>>;
      try {
        rows = await container.plugins.sql_track.executeReadonly(ctx, body.sql, body.params);
      } catch (err) {
        if (err instanceof SQLGuardViolationError) {
          return reply.code(400).send({ detail: err.safePublicMessage });
        }
        throw err;
      }
      const safeRows = await Promise.all(
        rows.map(async (row) => {
          const out: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(row)) {
            out[k] = typeof v === "string" ? await redactStr(v) : v;
          }
          return out;
        }),
      );
      return { row_count: safeRows.length, rows: safeRows };
    });

    app.post("/v1/graph/global-search", async (request: FastifyRequest, reply: FastifyReply) => {
      const ctx = getAuthCtx(request);
      const body = GraphGlobalAtomicPayloadSchema.parse(request.body);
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
        return reply.code(503).send({ detail: "GraphRAG globalSearch retriever is not enabled." });
      }
      const summaries = await graphRet.globalSearch(ctx, body.query, { topK: body.top_k });
      const communities = await Promise.all(
        summaries.map(async (c) => ({
          community_id: c.community_id,
          doc_ids: [...c.doc_ids],
          entities: [...c.entities],
          summary: await redactStr(c.summary),
        })),
      );
      return { query: body.query, count: communities.length, communities };
    });
  }
}
