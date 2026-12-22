/**
 * Fastify v5 REST + SSE/AG-UI + A2A v1.0 + OAuth RFC 9728 discovery routes.
 */

import {
  KillSwitchPayloadSchema,
  StandardKillSwitchLevel,
  normalizeKillSwitchLevel,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { PolicyDeniedError } from "../domain/errors.js";
import type { Principal } from "../domain/models.js";
import { KillSwitchLevel } from "../harness/capabilities/policy-and-authz.js";
import { type MeowFlowService, NotFoundError } from "./service.js";

const StartRunBodySchema = z
  .object({
    query: z.string(),
    session_id: z.string().nullable().optional().default(null),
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
    action_digest: z.string().min(1).nullable().optional().default(null),
  })
  .strict();

const A2ATaskBodySchema = z.object({ input_text: z.string() }).strict();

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

  app.post("/v1/runs", async (request, reply) => {
    const principal = requirePrincipal(service, request, reply);
    if (!principal) return reply;
    const parsed = StartRunBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    try {
      const rec = await service.astartRun({
        principal,
        query: parsed.data.query,
        sessionId: parsed.data.session_id,
      });
      return rec;
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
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
          editedArgs: parsed.data.edited_args,
          actionDigest: parsed.data.action_digest,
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
      let events;
      try {
        events = service.getEventsAfter({
          principal,
          runId: request.params.run_id,
          lastEventId: afterSeq,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }

      const chunks: string[] = [": ping\n\n"];
      for (const evt of events) {
        let wireData: Record<string, unknown> = { ...evt };
        if (evt.event_type === "interrupt_required") {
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
          };
        }
        chunks.push(
          `id: ${evt.seq}\nevent: ${evt.event_type}\ndata: ${JSON.stringify(wireData)}\n\n`,
        );
      }
      return reply
        .header("Content-Type", "text/event-stream; charset=utf-8")
        .header("Cache-Control", "no-cache")
        .header("X-Accel-Buffering", "no")
        .send(chunks.join(""));
    },
  );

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
        return service.forkSession({
          principal,
          sourceSessionId: request.params.session_id,
          upToMessageId: parsed.data.up_to_message_id,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return reply.code(404).send({ detail: err.message });
        }
        throw err;
      }
    },
  );

  app.delete<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id",
    async (request, reply) => {
      const principal = requirePrincipal(service, request, reply);
      if (!principal) return reply;
      return {
        deleted: service.deleteSession({
          principal,
          sessionId: request.params.session_id,
        }),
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
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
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
