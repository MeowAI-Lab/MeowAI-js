/**
 * Fastify v5 REST + SSE/AG-UI + A2A v1.0 + OAuth RFC 9728 discovery routes.
 */

import { PassThrough } from "node:stream";

import {
  KillSwitchPayloadSchema,
  StandardKillSwitchLevel,
  escapeSseData,
  formatAguiSse,
  formatSseHeartbeat,
  normalizeKillSwitchLevel,
  sseResponseHeaders,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { PolicyDeniedError, WorkflowBlockedError } from "../domain/errors.js";
import { PermissionTier, type Principal, type RunEvent, createMessage } from "../domain/models.js";
import { DoubleTextingStrategy } from "../graph/engine.js";
import { DegradationLevel } from "../harness/capabilities/gateway-resilience.js";
import { KillSwitchLevel } from "../harness/capabilities/policy-and-authz.js";
import { eventMatchesStreamModes, parseStreamModes } from "./event-store.js";
import { type MeowFlowService, NotFoundError } from "./service.js";

const StartRunBodySchema = z
  .object({
    query: z.string(),
    session_id: z.string().nullable().optional().default(null),
    workflow_name: z.string().nullable().optional().default(null),
    double_texting: z.enum(DoubleTextingStrategy).optional().default(DoubleTextingStrategy.REJECT),
    trigger_source: z.string().optional().default("interactive"),
    resume_from: z.string().nullable().optional().default(null),
    wait_timeout_seconds: z.number().positive().nullable().optional().default(null),
  })
  .strict();

const ComponentGuardBodySchema = z.object({ text: z.string() }).strict();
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
const ComponentPolicyBodySchema = z
  .object({
    tool_name: z.string().min(1),
    arguments: z.record(z.string(), z.unknown()).optional().default({}),
    permission_tier: z.enum(PermissionTier).optional().default(PermissionTier.L1_REVERSIBLE_WRITE),
    surface: z.enum(["tool", "ptc", "subagent", "skill", "browser"]).optional().default("tool"),
  })
  .strict();
const ComponentCompactBodySchema = z
  .object({
    messages: z.array(
      z.object({
        message_id: z.string().optional(),
        role: z.enum(["system", "developer", "user", "assistant", "tool"]),
        content: z.string(),
        pinned: z.boolean().optional(),
      }),
    ),
    target_messages: z.number().int().min(1).optional(),
  })
  .strict();
const ComponentRouteBodySchema = z
  .object({
    query: z.string(),
    degradation_level: z.enum(DegradationLevel).optional(),
  })
  .strict();
const ComponentBudgetBodySchema = z
  .object({
    model: z.string().min(1),
    estimated_input_tokens: z.number().int().min(0),
    max_output_tokens: z.number().int().min(1),
    is_batch: z.boolean().optional().default(false),
  })
  .strict();
const ComponentVerifyBodySchema = z
  .object({
    text: z.string(),
    expected_keys: z.array(z.string()).optional(),
    required_substrings: z.array(z.string()).optional(),
  })
  .strict();
const CronTriggerBodySchema = z
  .object({
    job_id: z.string().min(1),
    permission_tier: z.enum(PermissionTier).optional().default(PermissionTier.L0_READ),
    dry_run: z.boolean().optional().default(true),
  })
  .strict();

const SteerBodySchema = z.object({ instruction: z.string() }).strict();

const RenameSessionBodySchema = z
  .object({
    title: z.string().nullable().optional().default(null),
    tags: z.array(z.string()).nullable().optional().default(null),
  })
  .strict();

const ForkSessionBodySchema = z
  .object({
    up_to_message_id: z.string().nullable().optional().default(null),
    up_to_checkpoint_id: z.string().nullable().optional().default(null),
  })
  .strict();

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
    response_text: z.string().nullable().optional().default(null),
    edited_args: z.record(z.string(), z.unknown()).nullable().optional().default(null),
    edited_arguments: z.record(z.string(), z.unknown()).nullable().optional().default(null),
    action_digest: z.string().min(1).nullable().optional().default(null),
    assignment_version: z.number().int().min(1).nullable().optional().default(null),
  })
  .strict();

const A2ATaskBodySchema = z.object({ input_text: z.string() }).strict();

const DegradationBodySchema = z
  .object({
    level: z.enum(DegradationLevel),
    reason: z.string().optional().default(""),
  })
  .strict();

const SecurityAuditBodySchema = z
  .object({
    incident_id: z.string().nullable().optional().default(null),
    expected_substrings: z.array(z.string()).optional().default([]),
    forbidden_substrings: z.array(z.string()).optional().default([]),
  })
  .strict();

const FLOW_KS_MAP: Readonly<Record<StandardKillSwitchLevel, KillSwitchLevel>> = {
  [StandardKillSwitchLevel.NORMAL]: KillSwitchLevel.NORMAL,
  [StandardKillSwitchLevel.TOOL_SHEDDING]: KillSwitchLevel.TOOL_SHEDDING,
  [StandardKillSwitchLevel.DEGRADED_READ_ONLY]: KillSwitchLevel.HUMAN_FALLBACK,
  [StandardKillSwitchLevel.GLOBAL_KILL]: KillSwitchLevel.GLOBAL_KILL,
};

function requirePrincipal(
  service: MeowFlowService,
  request: FastifyRequest,
  reply: FastifyReply,
): Principal | null {
  const rawAuth = request.headers["authorization"];
  const auth = typeof rawAuth === "string" ? rawAuth : null;
  try {
    return service.oauth_config.verifyBearer(auth);
  } catch (err) {
    if (err instanceof PolicyDeniedError) {
      const status = err.error_code === "OAUTH_AUD_MISMATCH" ? 403 : 401;
      reply.code(status).send({ detail: err.message });
      return null;
    }
    reply.code(401).send({ detail: String(err) });
    return null;
  }
}

export function registerFlowRestRoutes(
  app: FastifyInstance,
  service: MeowFlowService,
): void {
  const healthHandler = async () => ({
    status: "ok",
    service: "MeowFlow",
    kill_switch: service.control_plane.level,
    kill_switch_level: service.control_plane.level,
    capabilities: service.listCapabilities(),
    release_bundle: service.releaseBundle(),
    scaling_metrics: service.runtimeScalingMetrics(),
    routing_roi: service.routingRoiMetrics(),
  });

  app.get("/healthz", healthHandler);
  app.get("/health", healthHandler);

  app.get("/readyz", async (_request, reply) => {
    if (service.control_plane.level === KillSwitchLevel.GLOBAL_KILL) {
      return reply.code(503).send({
        status: "not_ready",
        ready: false,
        service: "MeowFlow",
        kill_switch: service.control_plane.level,
      });
    }
    return {
      status: "ready",
      ready: true,
      service: "MeowFlow",
      kill_switch: service.control_plane.level,
    };
  });

  app.get("/.well-known/oauth-protected-resource", async () =>
    service.oauth_config.metadataDocument(),
  );

  app.get("/.well-known/agent-card.json", async () => service.agentCard());

  app.get("/v1/workflows", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    return { workflows: service.listWorkflows() };
  });

  app.post<{ Params: { workflow_name: string } }>(
    "/api/workflows/:workflow_name/runs",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = StartRunBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const rawTp = request.headers["traceparent"];
      const incomingTp = typeof rawTp === "string" ? rawTp : null;
      try {
        const rec = await service.astartRun({
          principal,
          query: parsed.data.query,
          sessionId: parsed.data.session_id,
          workflowName: request.params.workflow_name,
          doubleTexting: parsed.data.double_texting,
          triggerSource: parsed.data.trigger_source,
          resumeFrom: parsed.data.resume_from,
          traceparent: incomingTp,
          waitTimeoutSeconds: parsed.data.wait_timeout_seconds,
        });
        if (rec.traceparent) reply.header("traceparent", rec.traceparent);
        if (rec.status === "running" && rec.async_task_card != null) {
          return reply.code(202).send(rec);
        }
        return rec;
      } catch (err) {
        if (err instanceof WorkflowBlockedError) return reply.code(409).send({ detail: err.message });
        if (err instanceof PolicyDeniedError) return reply.code(403).send({ detail: err.message });
        if (err instanceof NotFoundError) return reply.code(404).send({ detail: err.message });
        throw err;
      }
    },
  );

  app.post("/v1/runs", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = StartRunBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const rawTp = request.headers["traceparent"];
    const incomingTp = typeof rawTp === "string" ? rawTp : null;
    try {
      const rec = await service.astartRun({
        principal,
        query: parsed.data.query,
        sessionId: parsed.data.session_id,
        workflowName: parsed.data.workflow_name,
        doubleTexting: parsed.data.double_texting,
        triggerSource: parsed.data.trigger_source,
        resumeFrom: parsed.data.resume_from,
        traceparent: incomingTp,
        waitTimeoutSeconds: parsed.data.wait_timeout_seconds,
      });
      if (rec.traceparent) reply.header("traceparent", rec.traceparent);
      if (rec.status === "running" && rec.async_task_card != null) {
        return reply.code(202).send(rec);
      }
      return rec;
    } catch (err) {
      if (err instanceof WorkflowBlockedError) {
        return reply.code(409).send({ detail: err.message });
      }
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      if (err instanceof NotFoundError) {
        return reply.code(404).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { run_id: string } }>("/v1/runs/:run_id", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    try {
      return service.getRun({ principal, runId: request.params.run_id });
    } catch (err) {
      if (err instanceof NotFoundError) return reply.code(404).send({ detail: err.message });
      throw err;
    }
  });

  app.post<{ Params: { run_id: string } }>(
    "/v1/runs/:run_id/resume",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = ResumeRunBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        const resumed = await service.aresumeRun({
          principal,
          runId: request.params.run_id,
          ticketId: parsed.data.ticket_id,
          decision: parsed.data.decision,
          reason: parsed.data.reason,
          responseText: parsed.data.response_text,
          editedArgs: parsed.data.edited_args ?? parsed.data.edited_arguments ?? null,
          actionDigest: parsed.data.action_digest,
          assignmentVersion: parsed.data.assignment_version,
        });
        const activeTicketId =
          resumed.pending_interrupt &&
          typeof resumed.pending_interrupt["ticket_id"] === "string"
            ? resumed.pending_interrupt["ticket_id"]
            : parsed.data.ticket_id;
        return {
          ...resumed,
          final_output: resumed.answer,
          ticket_id: activeTicketId,
        };
      } catch (err) {
        if (err instanceof PolicyDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.get<{ Params: { run_id: string } }>(
    "/v1/runs/:run_id/stream",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const rawLastId = request.headers["last-event-id"];
      const lastIdStr = typeof rawLastId === "string" ? rawLastId.trim() : "";
      const afterSeq = /^\d+$/.test(lastIdStr) ? Number.parseInt(lastIdStr, 10) : 0;

      const qObj = (request.query ?? {}) as Record<string, unknown>;
      const rawMode =
        typeof qObj["stream_mode"] === "string" ? qObj["stream_mode"] : "all";
      const modes = parseStreamModes(rawMode);
      const wireFormat =
        typeof qObj["format"] === "string" && qObj["format"].trim().toLowerCase() === "agui"
          ? "agui"
          : "native";
      const followInterrupt =
        qObj["follow_interrupt"] === "true" || qObj["follow_interrupt"] === true;

      let rec;
      try {
        rec = service.getRun({ principal, runId: request.params.run_id });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }

      const formatEventFrame = (evt: RunEvent): string => {
        let wireData: Record<string, unknown> = { ...evt };
        if (
          evt.event_type === "approval_required" ||
          evt.event_type === "interrupt_required"
        ) {
          const p = evt.payload;
          const nested =
            p["payload"] && typeof p["payload"] === "object" && !Array.isArray(p["payload"])
              ? (p["payload"] as Record<string, unknown>)
              : {};
          const toolName =
            typeof p["tool_name"] === "string" && p["tool_name"].trim()
              ? p["tool_name"]
              : typeof nested["tool_name"] === "string" && nested["tool_name"].trim()
                ? nested["tool_name"]
                : typeof nested["action"] === "string" && nested["action"].trim()
                  ? nested["action"]
                  : typeof p["node_name"] === "string"
                    ? p["node_name"]
                    : null;
          const argsVal =
            p["args"] && typeof p["args"] === "object" && !Array.isArray(p["args"])
              ? p["args"]
              : nested["args"] &&
                  typeof nested["args"] === "object" &&
                  !Array.isArray(nested["args"])
                ? nested["args"]
                : nested;
          wireData = {
            ...evt,
            ticket_id: typeof p["ticket_id"] === "string" ? p["ticket_id"] : null,
            tool_name: toolName,
            args: argsVal,
            action_digest: typeof p["action_digest"] === "string" ? p["action_digest"] : null,
            optimistic_update_allowed: false,
          };
        }
        if (wireFormat === "agui") {
          return formatAguiSse(evt.event_type, wireData, { seq: evt.seq });
        }
        return `id: ${evt.seq}\nevent: ${evt.event_type}\ndata: ${escapeSseData(JSON.stringify(wireData))}\n\n`;
      };

      const hdrs = sseResponseHeaders();
      for (const [k, v] of Object.entries(hdrs)) {
        reply.header(k, v);
      }

      // Subscribe BEFORE replay so zero live frames fall through the gap!
      const shouldFollow =
        rec.status === "running" || (rec.status === "interrupted" && followInterrupt);

      if (!shouldFollow) {
        const events = await service.agetEventsAfter({
          principal,
          runId: request.params.run_id,
          lastEventId: afterSeq,
        });
        const chunks: string[] = [formatSseHeartbeat()];
        for (const evt of events) {
          if (!eventMatchesStreamModes(evt.event_type, modes)) continue;
          chunks.push(formatEventFrame(evt));
        }
        return reply.send(chunks.join(""));
      }

      // Real live streaming SSE with 15s keepalive heartbeat & Subscribe-Before-Replay dedup
      const stream = new PassThrough();
      const pendingLive: Array<RunEvent | null> = [];
      let replayDone = false;
      let closed = false;
      let lastEmitted = afterSeq;

      const writeEvt = (evt: RunEvent): void => {
        if (closed || evt.seq <= lastEmitted) return;
        lastEmitted = evt.seq;
        if (!eventMatchesStreamModes(evt.event_type, modes)) return;
        stream.write(formatEventFrame(evt));
      };

      let heartbeatTimer: ReturnType<typeof setInterval> | undefined;
      let unsubscribe: (() => void) | null = null;
      const cleanup = (): void => {
        if (closed) return;
        closed = true;
        if (heartbeatTimer !== undefined) {
          clearInterval(heartbeatTimer);
          heartbeatTimer = undefined;
        }
        if (unsubscribe) {
          unsubscribe();
          unsubscribe = null;
        }
        if (!stream.writableEnded) {
          stream.end();
        }
      };

      unsubscribe = service.subscribeRunEventsWithClose(request.params.run_id, (evt) => {
        if (closed) return;
        if (!replayDone) {
          pendingLive.push(evt);
          return;
        }
        if (evt === null) {
          cleanup();
          return;
        }
        writeEvt(evt);
      });

      request.raw.once("close", cleanup);
      stream.write(formatSseHeartbeat());
      const replayEvents = await service.agetEventsAfter({
        principal,
        runId: request.params.run_id,
        lastEventId: afterSeq,
      });
      for (const evt of replayEvents) {
        writeEvt(evt);
      }
      replayDone = true;
      for (const liveEvt of pendingLive) {
        if (liveEvt === null) {
          cleanup();
          return reply.send(stream);
        }
        writeEvt(liveEvt);
      }
      pendingLive.length = 0;

      // Double-check terminal state in case run completed during replay await
      const currentRec = service.getRun({ principal, runId: request.params.run_id });
      if (currentRec.status !== "running" && !(currentRec.status === "interrupted" && followInterrupt)) {
        cleanup();
        return reply.send(stream);
      }

      heartbeatTimer = setInterval(() => {
        if (!closed && !stream.writableEnded) {
          stream.write(formatSseHeartbeat());
        }
      }, 15_000);
      heartbeatTimer.unref?.();
      return reply.send(stream);
    },
  );

  app.get<{ Params: { run_id: string } }>(
    "/v1/runs/:run_id/approval-card",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      try {
        const card = service.getApprovalCardForReviewer({
          principal,
          runId: request.params.run_id,
        });
        if (card === null) {
          return reply
            .code(404)
            .send({ detail: `Run '${request.params.run_id}' has no pending approval card` });
        }
        return card;
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.get("/v1/mcp-apps", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    return {
      host_origin: service.mcp_apps.host_origin,
      apps: service.mcp_apps.listManifests(),
    };
  });

  app.post<{ Params: { run_id: string } }>(
    "/v1/runs/:run_id/abort",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      try {
        return service.abortRun({ principal, runId: request.params.run_id });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { run_id: string } }>(
    "/v1/runs/:run_id/steer",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = SteerBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        return service.steerRun({
          principal,
          runId: request.params.run_id,
          instruction: parsed.data.instruction,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.get("/v1/sessions", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    return service.listSessions({ principal });
  });

  app.get<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/messages",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      try {
        return service.getSessionMessages({
          principal,
          sessionId: request.params.session_id,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.patch<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = RenameSessionBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        return service.renameSession({
          principal,
          sessionId: request.params.session_id,
          title: parsed.data.title,
          tags: parsed.data.tags,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/fork",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = ForkSessionBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        return await service.aforkSession({
          principal,
          sourceSessionId: request.params.session_id,
          upToMessageId: parsed.data.up_to_message_id,
          upToCheckpointId: parsed.data.up_to_checkpoint_id,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/restore",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      try {
        return service.restoreSession({
          principal,
          sessionId: request.params.session_id,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.delete<{ Params: { session_id: string }; Querystring: { hard_delete?: string } }>(
    "/v1/sessions/:session_id",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const hardDelete =
        String(request.query?.hard_delete ?? "").trim().toLowerCase() === "true";
      const deleted = service.deleteSession({
        principal,
        sessionId: request.params.session_id,
        hardDelete,
      });
      return {
        deleted,
        soft_deleted: deleted && !hardDelete,
      };
    },
  );

  app.post("/v1/admin/kill-switch", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = KillSwitchPayloadSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    let stdLv: StandardKillSwitchLevel;
    try {
      stdLv = normalizeKillSwitchLevel({
        level: parsed.data.level,
        active: parsed.data.active,
      });
    } catch (err) {
      return reply.code(422).send({ detail: err instanceof Error ? err.message : String(err) });
    }
    try {
      return service.setKillSwitch({
        principal,
        level: FLOW_KS_MAP[stdLv],
        reason: parsed.data.reason,
        shedTools: parsed.data.shed_tools ?? null,
        shedLanes: parsed.data.shed_lanes ?? null,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post("/v1/admin/degradation", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = DegradationBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    try {
      return service.setDegradationLevel({
        principal,
        level: parsed.data.level,
        reason: parsed.data.reason,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get("/v1/admin/routing/metrics", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    if (!principal.roles.includes("admin")) {
      return reply.code(403).send({ detail: "Admin role required for routing metrics." });
    }
    return service.routingRoiMetrics();
  });

  app.get("/v1/admin/routing/feedback-export", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    try {
      const body = service.exportRoutingFeedbackJsonl({ principal, redactPii: true });
      return reply.code(200).type("application/x-ndjson; charset=utf-8").send(body);
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.post<{ Params: { run_id: string } }>(
    "/v1/admin/runs/:run_id/security-audit",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      const parsed = SecurityAuditBodySchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      try {
        return service.auditRunSecurity({
          principal,
          runId: request.params.run_id,
          incidentId: parsed.data.incident_id,
          expectedSubstrings: parsed.data.expected_substrings,
          forbiddenSubstrings: parsed.data.forbidden_substrings,
        });
      } catch (err) {
        if (err instanceof PolicyDeniedError) {
          return reply.code(403).send({ detail: err.message });
        }
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  // --- Event Triggers (Webhook HMAC + Cron Dual Guard) ---
  app.post("/v1/triggers/webhook", async (request, reply) => {
    const rawSig =
      request.headers["x-meowflow-signature"] ?? request.headers["x-meow-signature"];
    const sig = typeof rawSig === "string" ? rawSig : "";
    const rawTs =
      request.headers["x-meowflow-timestamp"] ?? request.headers["x-meow-timestamp"];
    const ts =
      typeof rawTs === "string" && /^\d+$/.test(rawTs.trim())
        ? Number.parseInt(rawTs.trim(), 10)
        : null;
    const rawTurn =
      request.headers["x-meowflow-turn-id"] ?? request.headers["x-meow-turn-id"];
    const rawCall =
      request.headers["x-meowflow-call-id"] ?? request.headers["x-meow-call-id"];
    const turnId = typeof rawTurn === "string" ? rawTurn.trim() : "";
    const callId = typeof rawCall === "string" ? rawCall.trim() : "";
    if (!turnId || !callId) {
      return reply.code(400).send({
        detail:
          "Webhook request requires non-empty x-meowflow-turn-id/x-meow-turn-id and x-meowflow-call-id/x-meow-call-id headers.",
      });
    }
    const rawBodyBuf = (request as FastifyRequest & { rawBody?: Buffer }).rawBody;
    const rawPayload: Buffer | string =
      rawBodyBuf !== undefined
        ? rawBodyBuf
        : typeof request.body === "string"
          ? request.body
          : JSON.stringify(request.body ?? {});
    try {
      const accepted = await service.webhook_verifier.verifyAndDedupAsync({
        rawBody: rawPayload,
        signatureHex: sig,
        turnId,
        callId,
        timestamp: ts,
      });
      if (accepted) {
        const payloadObj: Record<string, unknown> =
          request.body && typeof request.body === "object" && !Array.isArray(request.body)
            ? (request.body as Record<string, unknown>)
            : request.body !== undefined
              ? { data: request.body }
              : { raw: Buffer.isBuffer(rawPayload) ? rawPayload.toString("utf8") : rawPayload };
        await service.stream_queue.publishAsync({
          eventId: `${turnId}:${callId}`,
          payload: payloadObj,
        });
      }
      return reply
        .code(202)
        .send({ accepted, duplicate: !accepted, turn_id: turnId, call_id: callId });
    } catch (err) {
      if (err instanceof PolicyDeniedError) return reply.code(403).send({ detail: err.message });
      throw err;
    }
  });

  app.post("/v1/triggers/cron", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = CronTriggerBodySchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      return service.cron_guard.evaluateJob({
        jobId: parsed.data.job_id,
        tier: parsed.data.permission_tier,
        dryRun: parsed.data.dry_run,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) return reply.code(403).send({ detail: err.message });
      throw err;
    }
  });

  app.get<{ Params: { run_id: string }; Querystring: { format?: string; content_mode?: string } }>(
    "/v1/runs/:run_id/replay",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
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
        if (err instanceof NotFoundError) return reply.code(404).send({ detail: err.message });
        throw err;
      }
    },
  );

  app.post("/v1/telemetry/feedback", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = FeedbackBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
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
      if (err instanceof NotFoundError) return reply.code(404).send({ detail: err.message });
      throw err;
    }
  });

  // --- Dual-Mode Atomic Component Endpoints ---
  app.get("/v1/components", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    return {
      capabilities: service.listCapabilities(),
      endpoints: [
        "/v1/components/guard",
        "/v1/components/policy-check",
        "/v1/components/compact",
        "/v1/components/route",
        "/v1/components/budget-estimate",
        "/v1/components/verify",
      ],
    };
  });

  app.post("/v1/components/guard", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentGuardBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return service.componentGuard({ text: parsed.data.text, principal });
  });

  app.post("/v1/components/policy-check", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentPolicyBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return service.componentPolicyCheck({
      toolName: parsed.data.tool_name,
      arguments: parsed.data.arguments,
      permissionTier: parsed.data.permission_tier,
      principal,
      surface: parsed.data.surface,
    });
  });

  app.post("/v1/components/compact", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentCompactBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    const msgs = parsed.data.messages.map((m, idx) =>
      createMessage({
        message_id: m.message_id ?? `m_${idx}`,
        role: m.role,
        content: m.content,
        pinned: m.pinned ?? false,
      }),
    );
    return service.componentCompact({
      messages: msgs,
      targetMessages: parsed.data.target_messages,
    });
  });

  app.post("/v1/components/route", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentRouteBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return service.componentRoute({
      query: parsed.data.query,
      degradationLevel: parsed.data.degradation_level,
    });
  });

  app.post("/v1/components/budget-estimate", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentBudgetBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return service.componentBudgetEstimate({
      model: parsed.data.model,
      estimatedInputTokens: parsed.data.estimated_input_tokens,
      maxOutputTokens: parsed.data.max_output_tokens,
      isBatch: parsed.data.is_batch,
    });
  });

  app.post("/v1/components/verify", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = ComponentVerifyBodySchema.safeParse(request.body);
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return service.componentVerify({
      text: parsed.data.text,
      expectedKeys: parsed.data.expected_keys,
      requiredSubstrings: parsed.data.required_substrings,
    });
  });

  app.post("/a2a/tasks", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = A2ATaskBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    try {
      return service.submitA2aTask({
        principal,
        inputText: parsed.data.input_text,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { task_id: string } }>(
    "/a2a/tasks/:task_id",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      try {
        return service.getA2aTask({ principal, taskId: request.params.task_id });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );
}
