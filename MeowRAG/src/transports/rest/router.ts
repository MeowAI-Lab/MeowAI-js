/**
 * Thin REST API + SSE / AG-UI Router backed by shared ServiceContainer (Fastify v5).
 */

import crypto from "node:crypto";
import path from "node:path";
import { Readable } from "node:stream";

import { StandardKillSwitchLevel, normalizeKillSwitchLevel } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { RequestContext } from "../../domain/context.js";
import { MeowRAGError, TenantAccessDeniedError } from "../../domain/errors.js";
import { QueryRequestSchema, type Citation } from "../../domain/models.js";
import { classifyFailureP01P12, diagnoseLowRecallFunnel } from "../../evals/diagnostics.js";
import { safeExtractZipBytes } from "../../ingestion/security.js";
import { createIngestionJob } from "../../ingestion/worker.js";
import { runTwoStageSecurityAudit } from "../../observability/audit.js";
import {
  clusterKnowledgeBlindSpots,
  createFeedbackSignal,
} from "../../observability/flywheel.js";
import { getAllAuxRetrievers } from "../../plugins.js";
import { parseFilterGroup } from "../../retrieval/query-intelligence.js";
import {
  BearerAuthVerifier,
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

const SheddingPayloadSchema = z
  .object({
    tool_name: z.string().min(1).max(64),
    shed: z.boolean(),
  })
  .strict();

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
  },
): void {
  const { container, authVerifier } = options;
  const resourceUrl = options.resourceUrl ?? "https://meowrag.local/api";
  const maxUploadBytes = Math.max(256, Math.trunc(options.maxUploadBytes ?? 20 * 1024 * 1024));

  const getAuthCtx = (request: FastifyRequest): RequestContext => {
    const raw = request.headers["authorization"];
    const header = typeof raw === "string" ? raw : null;
    return authVerifier.verifyAuthorizationHeader(header);
  };

  const DOCUMENT_WRITE_ROLES: ReadonlySet<string> = new Set([
    "admin",
    "editor",
    "writer",
    "ops",
    "engineer",
  ]);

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
    requireAdmin(request);
    const body = KillSwitchPayloadSchema.parse(request.body ?? {});
    let resolved: StandardKillSwitchLevel;
    try {
      resolved = normalizeKillSwitchLevel({ level: body.level, active: body.active });
    } catch (err) {
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
    container.control_plane.setKillSwitchLevel(resolved, body.reason || resolved, {
      shedLanes: body.shed_lanes,
    });
    return {
      level: resolved,
      active: resolved !== StandardKillSwitchLevel.NORMAL,
      kill_switch_active: container.control_plane.kill_switch_active,
      reason: container.control_plane.kill_switch_reason,
      shedded_tools: [...container.control_plane.shedded_tools].sort(),
    };
  });

  app.post("/v1/admin/shedding", async (request: FastifyRequest) => {
    requireAdmin(request);
    const body = SheddingPayloadSchema.parse(request.body ?? {});
    if (body.shed) {
      container.control_plane.shedTool(body.tool_name);
    } else {
      container.control_plane.restoreTool(body.tool_name);
    }
    return { shedded_tools: [...container.control_plane.shedded_tools].sort() };
  });

  app.get("/v1/admin/ingestion/dlq", async (request: FastifyRequest) => {
    requireAdmin(request);
    return { dlq: container.ingestion_worker.listDlq() };
  });

  app.post(
    "/v1/admin/ingestion/dlq/:job_id/replay",
    async (request: FastifyRequest, reply: FastifyReply) => {
      requireAdmin(request);
      container.control_plane.assertWriteAllowed();
      const { job_id } = request.params as { job_id: string };
      const res = await container.ingestion_worker.replayDlqJob(job_id);
      if (res === null) {
        return reply.code(404).send({ detail: "DLQ job not found." });
      }
      return res;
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
}
