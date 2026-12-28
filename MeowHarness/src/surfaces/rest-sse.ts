/**
 * Fastify v5 REST + SSE/AG-UI + ACP + OAuth RFC 9728 router for MeowHarness.
 */

import { Readable } from "node:stream";

import {
  StandardKillSwitchLevel,
  formatSseHeartbeat,
  normalizeKillSwitchLevel,
  sseResponseHeaders,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { RewindMode } from "../core/session.js";
import {
  PolicyDeniedError,
  ReceiptVerificationError,
  RunConflictError,
  UnpricedModelError,
} from "../domain/errors.js";
import { PermissionMode, PermissionTier, type Principal } from "../domain/models.js";
import {
  KillSwitchLevel,
  SignedReceipt,
  type ReceiptType,
} from "../vehicles/governance/policy-and-receipts.js";
import type { MeowHarnessService, ResumeDecision } from "./service.js";

const StartBodySchema = z
  .object({
    prompt: z.string(),
    session_id: z.string().nullable().optional(),
    mode: z.enum(PermissionMode).optional().default(PermissionMode.PLAN),
    max_steps: z.number().int().min(1).max(64).optional(),
    trigger_source: z.string().optional().default("interactive"),
    resume_from: z.string().nullable().optional().default(null),
  })
  .strict();

const RenameSessionBodySchema = z
  .object({
    title: z.string().nullable().optional(),
    tags: z.array(z.string()).nullable().optional(),
  })
  .strict();

const ForkSessionBodySchema = z
  .object({
    up_to_message_id: z.string().nullable().optional(),
  })
  .strict();

const CronTriggerBodySchema = z
  .object({
    job_id: z.string().min(1),
    tier: z.enum(PermissionTier).optional().default(PermissionTier.L0_READ),
    dry_run: z.boolean().optional().default(true),
  })
  .strict();

const RewindBodySchema = z
  .object({
    mode: z.enum(["code_only", "conversation_only", "both", "summarize_from"]),
    target_message_id: z.string().nullable().optional(),
    checkpoint_id: z.string().nullable().optional(),
  })
  .strict();

const FeedbackBodySchema = z
  .object({
    trace_id: z.string().min(1),
    run_id: z.string().optional().default(""),
    kind: z
      .enum(["explicit_thumbs", "operator_edit_diff", "approval_rejection", "implicit_frustration"])
      .optional()
      .default("explicit_thumbs"),
    score: z.number().min(0).max(1),
    reason: z.string().optional().default(""),
  })
  .strict();

const PolicyCheckBodySchema = z
  .object({
    tool_name: z.string().min(1),
    arguments: z.record(z.string(), z.unknown()).optional().default({}),
    permission_tier: z.enum(PermissionTier).optional(),
    mutates_workspace: z.boolean().optional().default(false),
    mode: z.enum(PermissionMode).optional().default(PermissionMode.DEFAULT),
  })
  .strict();

const VerifyBodySchema = z
  .object({
    workspace_mutated: z.boolean().optional().default(true),
    check_doc_gardening: z.boolean().optional().default(false),
  })
  .strict();

const CompactBodySchema = z
  .object({
    messages: z.array(
      z.object({
        role: z.string(),
        content: z.string(),
        message_id: z.string().optional(),
        pinned: z.boolean().optional(),
      }),
    ),
    target_count: z.number().int().min(2).optional(),
    summary_id: z.string().optional(),
  })
  .strict();

const SteerBodySchema = z
  .object({
    instruction: z.string(),
  })
  .strict();

const WireReceiptSchema = z.object({
  receipt_type: z.enum(["human.approval.v1", "agent.action.v1"]),
  receipt_id: z.string().min(1),
  key_id: z.string().min(1),
  policy_version: z.string().min(1),
  action_digest: z.string().min(1),
  idempotency_key: z.string().min(1),
  issued_at_utc: z.string().min(1),
  expires_at_utc: z.string().min(1),
  parent_approval_ref: z.string().nullable().optional(),
  previous_receipt_hash: z.string().optional(),
  plan_hash: z.string().nullable().optional(),
  signature_b64: z.string().min(1),
});

const ResumeRunBodySchema = z
  .object({
    ticket_id: z.string(),
    decision: z.enum([
      "approve",
      "approved",
      "edit_and_approve",
      "reject",
      "rejected",
      "respond",
    ]),
    reason: z.string().optional().default(""),
    response_text: z.string().nullable().optional(),
    action_digest: z.string().nullable().optional(),
    edited_args: z.record(z.string(), z.unknown()).nullable().optional(),
    edited_arguments: z.record(z.string(), z.unknown()).nullable().optional(),
    receipts: z.tuple([WireReceiptSchema, WireReceiptSchema]).nullable().optional(),
  })
  .strict();

const BudgetEstimateBodySchema = z
  .object({
    model: z.string().min(1),
    input_tokens: z.number().int().min(0).optional().default(0),
    output_tokens: z.number().int().min(0).optional().default(0),
    cache_read_tokens: z.number().int().min(0).optional().default(0),
    cache_write_tokens: z.number().int().min(0).optional().default(0),
    is_batch: z.boolean().optional().default(false),
  })
  .strict();

const BrowserCheckBodySchema = z
  .object({
    url: z.string().min(1),
    allowed_domains: z.array(z.string()).nullable().optional(),
    html_or_text: z.string().nullable().optional(),
    status_code: z.number().int().min(100).max(599).optional(),
  })
  .strict();

const BrowserAxTruncateBodySchema = z
  .object({
    lines: z.array(z.string()),
    max_lines: z.number().int().min(1).max(10_000).optional(),
  })
  .strict();

const BrowserCropBodySchema = z
  .object({
    image_width: z.number().int().min(1),
    image_height: z.number().int().min(1),
    x1: z.number().int(),
    y1: z.number().int(),
    x2: z.number().int(),
    y2: z.number().int(),
    prescale: z.boolean().optional().default(false),
    max_edge: z.number().int().min(1).optional(),
    max_tokens: z.number().int().min(1).optional(),
    patch_size: z.number().int().min(1).optional(),
  })
  .strict();

const AcpCreateSessionBodySchema = z
  .object({
    title: z.string().nullable().optional(),
    mode: z.enum(PermissionMode).optional().default(PermissionMode.PLAN),
    tags: z.array(z.string()).optional().default([]),
  })
  .strict();

const AcpSessionPromptBodySchema = z
  .object({
    prompt: z.string(),
    mode: z.enum(PermissionMode).optional(),
    max_steps: z.number().int().min(1).max(64).optional(),
  })
  .strict();

const AcpSessionModeBodySchema = z
  .object({
    mode: z.enum(PermissionMode),
  })
  .strict();

const AcpSessionCancelBodySchema = z
  .object({
    run_id: z.string().nullable().optional(),
  })
  .strict();

const AcpJsonRpcBodySchema = z
  .object({
    jsonrpc: z.literal("2.0"),
    id: z.union([z.string(), z.number(), z.null()]).optional().default(null),
    method: z.string().min(1),
    params: z.record(z.string(), z.unknown()).optional().default({}),
  })
  .strict();

const KillSwitchBodySchema = z
  .object({
    level: z.string().nullable().optional(),
    active: z.boolean().nullable().optional(),
    reason: z.string().optional().default(""),
    shed_tools: z.array(z.string()).optional(),
    shed_lanes: z.array(z.string()).optional(),
    updated_by: z.string().optional(),
  })
  .strict();

const HARNESS_KS_MAP: Readonly<Record<StandardKillSwitchLevel, KillSwitchLevel>> = {
  [StandardKillSwitchLevel.NORMAL]: KillSwitchLevel.NORMAL,
  [StandardKillSwitchLevel.TOOL_SHEDDING]: KillSwitchLevel.TOOL_SHEDDING,
  [StandardKillSwitchLevel.DEGRADED_READ_ONLY]: KillSwitchLevel.HUMAN_FALLBACK,
  [StandardKillSwitchLevel.GLOBAL_KILL]: KillSwitchLevel.GLOBAL_KILL,
};

function authenticate(
  service: MeowHarnessService,
  request: FastifyRequest,
  reply: FastifyReply,
): Principal | null {
  const authHeader =
    typeof request.headers["authorization"] === "string"
      ? request.headers["authorization"]
      : undefined;
  try {
    return service.oauth.verify(authHeader);
  } catch (err) {
    if (err instanceof PolicyDeniedError) {
      const code = err.error_code === "OAUTH_AUD_MISMATCH" ? 403 : 401;
      void reply.code(code).send({ detail: err.message });
      return null;
    }
    void reply.code(401).send({ detail: "Unauthorized" });
    return null;
  }
}

export function registerHarnessRestRoutes(
  app: FastifyInstance,
  service: MeowHarnessService,
): void {
  // Capture exact raw request bytes for webhook HMAC verification before Fastify JSON parsing.
  app.addHook("preParsing", async (request, _reply, payload) => {
    const reqPath = (request.url.split("?")[0] ?? "").trim();
    if (reqPath !== "/v1/triggers/webhook") {
      return payload;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of payload) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array | string));
    }
    const rawBuf = Buffer.concat(chunks);
    (request as FastifyRequest & { rawBodyBuffer?: Buffer }).rawBodyBuffer = rawBuf;
    return Readable.from([rawBuf]);
  });

  const healthHandler = async () => ({
    status: "ok",
    service: "MeowHarness",
    kill_switch: service.control_plane.level,
    release_bundle: service.releaseBundle(),
    components: service.listComponents(),
  });
  app.get("/healthz", healthHandler);
  app.get("/health", healthHandler);

  app.get("/readyz", async (_request, reply) => {
    const isKilled = service.control_plane.level === KillSwitchLevel.GLOBAL_KILL;
    const payload = {
      status: isKilled ? "not_ready" : "ready",
      ready: !isKilled,
      service: "MeowHarness",
      kill_switch: service.control_plane.level,
    };
    if (isKilled) {
      return reply.code(503).send(payload);
    }
    return payload;
  });

  app.get("/.well-known/oauth-protected-resource", async () => service.oauth.metadata());

  app.get("/acp/manifest", async (request, reply) => {
    const authHeader =
      typeof request.headers["authorization"] === "string"
        ? request.headers["authorization"].trim()
        : "";
    if (!authHeader) {
      return service.acpManifest();
    }
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.acpManifest({ principal });
  });

  // ACP 1.0 Authenticated REST Session Endpoints
  app.post("/acp/sessions", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = AcpCreateSessionBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return reply.code(201).send(
      service.createSession({
        principal,
        title: parsed.data.title ?? null,
        mode: parsed.data.mode,
        tags: parsed.data.tags,
      }),
    );
  });

  app.post<{ Params: { sessionId: string } }>(
    "/acp/sessions/:sessionId/prompt",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = AcpSessionPromptBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      const rawTp = request.headers["traceparent"];
      const incomingTp = typeof rawTp === "string" ? rawTp : null;
      try {
        const rv = await service.astartRun({
          principal,
          prompt: parsed.data.prompt,
          sessionId: request.params.sessionId,
          mode: parsed.data.mode,
          ...(parsed.data.max_steps !== undefined ? { maxSteps: parsed.data.max_steps } : {}),
          traceparent: incomingTp,
        });
        if (rv.traceparent) {
          reply.header("traceparent", rv.traceparent);
        }
        return rv;
      } catch (err) {
        if (err instanceof PolicyDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.post<{ Params: { sessionId: string } }>(
    "/acp/sessions/:sessionId/mode",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = AcpSessionModeBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      try {
        return service.setSessionMode({
          principal,
          sessionId: request.params.sessionId,
          mode: parsed.data.mode,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.post<{ Params: { sessionId: string } }>(
    "/acp/sessions/:sessionId/cancel",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = AcpSessionCancelBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      try {
        return service.cancelSessionRun({
          principal,
          sessionId: request.params.sessionId,
          runId: parsed.data.run_id ?? null,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  // ACP 1.0 Unified JSON-RPC 2.0 Endpoint
  app.post("/acp/rpc", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = AcpJsonRpcBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request", data: parsed.error.issues },
      });
    }
    const { id, method, params } = parsed.data;
    try {
      if (method === "session/new") {
        const p = AcpCreateSessionBodySchema.safeParse(params);
        if (!p.success) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Invalid params", data: p.error.issues },
          };
        }
        const sess = service.createSession({
          principal,
          title: p.data.title ?? null,
          mode: p.data.mode,
          tags: p.data.tags,
        });
        return { jsonrpc: "2.0", id, result: sess };
      }
      if (method === "session/prompt") {
        const sessionId = typeof params["session_id"] === "string" ? params["session_id"] : "";
        if (!sessionId) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Missing required param 'session_id'" },
          };
        }
        const restParams = { ...params };
        delete restParams["session_id"];
        const p = AcpSessionPromptBodySchema.safeParse(restParams);
        if (!p.success) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Invalid params", data: p.error.issues },
          };
        }
        const rv = await service.astartRun({
          principal,
          prompt: p.data.prompt,
          sessionId,
          mode: p.data.mode,
          ...(p.data.max_steps !== undefined ? { maxSteps: p.data.max_steps } : {}),
        });
        return { jsonrpc: "2.0", id, result: rv };
      }
      if (method === "session/set_mode") {
        const sessionId = typeof params["session_id"] === "string" ? params["session_id"] : "";
        const modeVal = params["mode"];
        const p = AcpSessionModeBodySchema.safeParse({ mode: modeVal });
        if (!sessionId || !p.success) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Invalid params: session_id and valid mode required" },
          };
        }
        const updated = service.setSessionMode({
          principal,
          sessionId,
          mode: p.data.mode,
        });
        return { jsonrpc: "2.0", id, result: updated };
      }
      if (method === "session/cancel") {
        const sessionId = typeof params["session_id"] === "string" ? params["session_id"] : "";
        if (!sessionId) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Missing required param 'session_id'" },
          };
        }
        const runId = typeof params["run_id"] === "string" ? params["run_id"] : null;
        const res = service.cancelSessionRun({
          principal,
          sessionId,
          runId,
        });
        return { jsonrpc: "2.0", id, result: res };
      }
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Method '${method}' not found` },
      };
    } catch (err) {
      const code = err instanceof PolicyDeniedError ? -32003 : -32000;
      const message = err instanceof Error ? err.message : String(err);
      return { jsonrpc: "2.0", id, error: { code, message } };
    }
  });

  app.post("/v1/runs", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = StartBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    const rawTp = request.headers["traceparent"];
    const incomingTp = typeof rawTp === "string" ? rawTp : null;
    try {
      const rv = await service.astartRun({
        principal,
        prompt: parsed.data.prompt,
        sessionId: parsed.data.session_id ?? null,
        mode: parsed.data.mode,
        ...(parsed.data.max_steps !== undefined ? { maxSteps: parsed.data.max_steps } : {}),
        triggerSource: parsed.data.trigger_source,
        resumeFrom: parsed.data.resume_from,
        traceparent: incomingTp,
      });
      if (rv.traceparent) {
        reply.header("traceparent", rv.traceparent);
      }
      return rv;
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { run_id: string } }>("/v1/runs/:run_id", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    try {
      return service.getRun({ principal, runId: request.params.run_id });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.get<{ Params: { run_id: string } }>("/v1/runs/:run_id/stream", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const rawLast = request.headers["last-event-id"];
    const lastStr = typeof rawLast === "string" ? rawLast.trim() : "";
    const after = /^\d+$/.test(lastStr) ? Number.parseInt(lastStr, 10) : 0;
    try {
      const rv = service.getRun({ principal, runId: request.params.run_id });
      const evts = service.eventsAfter({
        principal,
        runId: request.params.run_id,
        lastSeq: after,
      });
      let body = formatSseHeartbeat();
      let hasApprovalEvent = false;
      let maxSeq = after;
      for (const e of evts) {
        if (e.event_type === "approval_required") hasApprovalEvent = true;
        if (e.seq > maxSeq) maxSeq = e.seq;
        const serialized = JSON.stringify({
          seq: e.seq,
          run_id: e.run_id,
          event_type: e.event_type,
          timestamp_utc: e.timestamp_utc.toISOString(),
          payload: e.payload,
        });
        body += `id: ${e.seq}\nevent: ${e.event_type}\ndata: ${serialized}\n\n`;
      }
      // On awaiting_approval / requires_action, ensure approval_required event is pushed and close current SSE stream gracefully.
      if (
        (rv.status === "requires_action" || (rv.status as string) === "awaiting_approval") &&
        !hasApprovalEvent &&
        rv.pending_ticket_id
      ) {
        const nextSeq = maxSeq + 1;
        const synth = JSON.stringify({
          seq: nextSeq,
          run_id: rv.run_id,
          event_type: "approval_required",
          timestamp_utc: new Date().toISOString(),
          payload: {
            ticket_id: rv.pending_ticket_id,
            action_digest: rv.pending_action_digest ?? "",
            status: rv.status,
          },
        });
        body += `id: ${nextSeq}\nevent: approval_required\ndata: ${synth}\n\n`;
      }
      let r = reply.code(200);
      for (const [hk, hv] of Object.entries(sseResponseHeaders())) {
        r = r.header(hk, hv);
      }
      return r.send(body);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.post<{ Params: { run_id: string } }>("/v1/runs/:run_id/steer", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = SteerBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      return service.steer({
        principal,
        runId: request.params.run_id,
        text: parsed.data.instruction,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.post<{ Params: { run_id: string } }>("/v1/runs/:run_id/abort", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    try {
      return service.abort({ principal, runId: request.params.run_id });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.post<{ Params: { run_id: string } }>("/v1/runs/:run_id/resume", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = ResumeRunBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    const wireReceipts = parsed.data.receipts;
    const receiptsTuple: readonly [SignedReceipt, SignedReceipt] | null = wireReceipts
      ? [
          new SignedReceipt({
            receipt_type: wireReceipts[0].receipt_type as ReceiptType,
            receipt_id: wireReceipts[0].receipt_id,
            key_id: wireReceipts[0].key_id,
            policy_version: wireReceipts[0].policy_version,
            action_digest: wireReceipts[0].action_digest,
            idempotency_key: wireReceipts[0].idempotency_key,
            issued_at_utc: new Date(wireReceipts[0].issued_at_utc),
            expires_at_utc: new Date(wireReceipts[0].expires_at_utc),
            parent_approval_ref: wireReceipts[0].parent_approval_ref ?? null,
            previous_receipt_hash: wireReceipts[0].previous_receipt_hash ?? "",
            plan_hash: wireReceipts[0].plan_hash ?? null,
            signature_b64: wireReceipts[0].signature_b64,
          }),
          new SignedReceipt({
            receipt_type: wireReceipts[1].receipt_type as ReceiptType,
            receipt_id: wireReceipts[1].receipt_id,
            key_id: wireReceipts[1].key_id,
            policy_version: wireReceipts[1].policy_version,
            action_digest: wireReceipts[1].action_digest,
            idempotency_key: wireReceipts[1].idempotency_key,
            issued_at_utc: new Date(wireReceipts[1].issued_at_utc),
            expires_at_utc: new Date(wireReceipts[1].expires_at_utc),
            parent_approval_ref: wireReceipts[1].parent_approval_ref ?? null,
            previous_receipt_hash: wireReceipts[1].previous_receipt_hash ?? "",
            plan_hash: wireReceipts[1].plan_hash ?? null,
            signature_b64: wireReceipts[1].signature_b64,
          }),
        ]
      : null;
    try {
      return await service.resumeRun({
        principal,
        runId: request.params.run_id,
        ticketId: parsed.data.ticket_id,
        decision: parsed.data.decision as ResumeDecision,
        reason: parsed.data.reason,
        responseText: parsed.data.response_text ?? null,
        actionDigest: parsed.data.action_digest ?? null,
        editedArgs: parsed.data.edited_args ?? parsed.data.edited_arguments ?? null,
        receipts: receiptsTuple,
      });
    } catch (err) {
      if (err instanceof RunConflictError) {
        return reply.code(409).send({ detail: err.message, code: err.error_code });
      }
      if (err instanceof PolicyDeniedError || err instanceof ReceiptVerificationError) {
        return reply.code(403).send({ detail: err.message, code: err.error_code });
      }
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.get("/v1/sessions", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.listSessions({ principal });
  });

  app.get<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/messages",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      try {
        return service.getSessionMessages({
          principal,
          sessionId: request.params.session_id,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.patch<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = RenameSessionBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      try {
        return service.renameSession({
          principal,
          sessionId: request.params.session_id,
          title: parsed.data.title ?? null,
          tags: parsed.data.tags ?? null,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.delete<{ Params: { session_id: string }; Querystring: { hard_delete?: string } }>(
    "/v1/sessions/:session_id",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const hardDelete =
        String(request.query?.hard_delete ?? "").trim().toLowerCase() === "true";
      const deleted = service.deleteSession({
        principal,
        sessionId: request.params.session_id,
        hardDelete,
      });
      return { deleted, soft_deleted: deleted && !hardDelete };
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/fork",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = ForkSessionBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      try {
        return service.forkSession({
          principal,
          sourceId: request.params.session_id,
          upToMessageId: parsed.data.up_to_message_id ?? null,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.post("/v1/triggers/webhook", async (request, reply) => {
    const rawBuf = (request as FastifyRequest & { rawBodyBuffer?: Buffer }).rawBodyBuffer;
    const rawBody: Uint8Array | string =
      rawBuf ??
      (typeof request.body === "string"
        ? request.body
        : JSON.stringify(request.body ?? {}));
    const sig = String(
      request.headers["x-meowharness-signature"] ?? request.headers["x-meow-signature"] ?? "",
    );
    const turnId = String(
      request.headers["x-meowharness-turn-id"] ?? request.headers["x-meow-turn-id"] ?? "webhook",
    );
    const callId = String(
      request.headers["x-meowharness-call-id"] ?? request.headers["x-meow-call-id"] ?? "call_0",
    );
    const rawTs =
      request.headers["x-meowharness-timestamp"] ?? request.headers["x-meow-timestamp"];
    let ts: number | null = null;
    if (rawTs !== undefined) {
      const tsStr = String(rawTs).trim();
      if (!/^\d+$/.test(tsStr)) {
        return reply.code(401).send({ detail: "WEBHOOK_TIMESTAMP_INVALID" });
      }
      ts = Number.parseInt(tsStr, 10);
    }
    try {
      const fresh = service.webhook_verifier.verifyAndDedup({
        rawBody,
        signatureHex: sig,
        turnId,
        callId,
        timestamp: ts,
      });
      return { accepted: fresh, deduplicated: !fresh };
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(401).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/v1/triggers/cron", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = CronTriggerBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      return service.daemon.triggerCronJob({
        jobId: parsed.data.job_id,
        tier: parsed.data.tier,
        dryRun: parsed.data.dry_run,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/rewind",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const parsed = RewindBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.issues });
      }
      try {
        return await service.arewindSession({
          principal,
          sessionId: request.params.session_id,
          mode: parsed.data.mode as RewindMode,
          targetMessageId: parsed.data.target_message_id ?? null,
          checkpointId: parsed.data.checkpoint_id ?? null,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  // Atomic Component Endpoints (NEVER expose CodeAct over HTTP)
  app.get("/v1/components", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.listComponents();
  });

  app.post("/v1/components/policy-check", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = PolicyCheckBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return await service.componentPolicyCheck({
      principal,
      toolName: parsed.data.tool_name,
      arguments: parsed.data.arguments,
      permissionTier: parsed.data.permission_tier,
      mutatesWorkspace: parsed.data.mutates_workspace,
      mode: parsed.data.mode,
    });
  });

  app.post("/v1/components/verify", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = VerifyBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return await service.componentVerify({
      workspaceMutated: parsed.data.workspace_mutated,
      checkDocGardening: parsed.data.check_doc_gardening,
    });
  });

  app.post("/v1/components/compact", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = CompactBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return service.componentCompact({
      messages: parsed.data.messages,
      targetCount: parsed.data.target_count,
      summaryId: parsed.data.summary_id,
    });
  });

  app.get("/v1/components/skills", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.componentListSkills();
  });

  app.post<{ Params: { name: string } }>(
    "/v1/components/skills/:name/activate",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      try {
        return service.componentActivateSkill({
          name: request.params.name,
          tenantId: principal.tenant_id,
        });
      } catch (err) {
        if (err instanceof PolicyDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.get<{ Querystring: { max_tokens?: string } }>(
    "/v1/components/repomap",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const rawMax = request.query?.max_tokens;
      const parsedMax = rawMax && /^\d+$/.test(rawMax) ? Number.parseInt(rawMax, 10) : 1024;
      return service.componentRepoMap({ maxMapTokens: Math.max(128, Math.min(parsedMax, 8192)) });
    },
  );

  app.get("/v1/components/garden", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.componentDocGardening();
  });

  app.post("/v1/components/budget-estimate", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = BudgetEstimateBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      return service.componentBudgetEstimate({
        model: parsed.data.model,
        inputTokens: parsed.data.input_tokens,
        outputTokens: parsed.data.output_tokens,
        cacheReadTokens: parsed.data.cache_read_tokens,
        cacheWriteTokens: parsed.data.cache_write_tokens,
        isBatch: parsed.data.is_batch,
      });
    } catch (err) {
      if (err instanceof UnpricedModelError) {
        return reply.code(422).send({ detail: err.message, code: err.error_code });
      }
      throw err;
    }
  });

  app.get("/v1/components/telemetry", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    return service.componentTelemetrySummary();
  });

  app.post("/v1/components/browser/check", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = BrowserCheckBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return service.componentBrowserCheckUrl({
      url: parsed.data.url,
      allowedDomains: parsed.data.allowed_domains ?? null,
      htmlOrText: parsed.data.html_or_text ?? null,
      statusCode: parsed.data.status_code,
    });
  });

  app.post("/v1/components/browser/ax-truncate", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = BrowserAxTruncateBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    return service.componentBrowserAxTruncate({
      lines: parsed.data.lines,
      maxLines: parsed.data.max_lines,
    });
  });

  app.post("/v1/components/browser/crop", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = BrowserCropBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      return service.componentBrowserCrop({
        imageWidth: parsed.data.image_width,
        imageHeight: parsed.data.image_height,
        x1: parsed.data.x1,
        y1: parsed.data.y1,
        x2: parsed.data.x2,
        y2: parsed.data.y2,
        prescale: parsed.data.prescale,
        maxEdge: parsed.data.max_edge,
        maxTokens: parsed.data.max_tokens,
        patchSize: parsed.data.patch_size,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(422).send({ detail: msg });
    }
  });

  app.get<{ Params: { run_id: string }; Querystring: { format?: string; content_mode?: string } }>(
    "/v1/runs/:run_id/replay",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      const fmt = request.query?.format === "html" ? "html" : "jsonl";
      const contentMode = request.query?.content_mode === "full" ? "full" : "metadata_only";
      try {
        const body = service.exportRunReplay({
          principal,
          runId: request.params.run_id,
          format: fmt,
          contentMode,
        });
        return reply
          .code(200)
          .type(fmt === "html" ? "text/html; charset=utf-8" : "application/x-ndjson; charset=utf-8")
          .send(body);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.post("/v1/telemetry/feedback", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = FeedbackBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      const saved = service.recordFeedback({
        principal,
        traceId: parsed.data.trace_id,
        runId: parsed.data.run_id,
        kind: parsed.data.kind,
        score: parsed.data.score,
        reason: parsed.data.reason,
      });
      return reply.code(201).send({ ok: true, feedback: saved });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(404).send({ detail: msg });
    }
  });

  app.post("/v1/admin/kill-switch", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = KillSwitchBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    let stdLv: StandardKillSwitchLevel;
    try {
      stdLv = normalizeKillSwitchLevel({
        level: parsed.data.level ?? null,
        active: parsed.data.active ?? null,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return reply.code(422).send({ detail: msg });
    }
    try {
      return service.setKillSwitch({
        principal,
        level: HARNESS_KS_MAP[stdLv],
        standardLevel: stdLv,
        reason: parsed.data.reason,
        shedTools: parsed.data.shed_tools,
        shedLanes: parsed.data.shed_lanes,
        updatedBy: parsed.data.updated_by ?? principal.user_id,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });
}
