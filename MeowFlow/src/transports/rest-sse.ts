/**
 * Fastify v5 REST + SSE/AG-UI + A2A v1.0 + OAuth RFC 9728 discovery routes.
 */

import {
  KillSwitchPayloadSchema,
  StandardKillSwitchLevel,
  formatSseHeartbeat,
  normalizeKillSwitchLevel,
  sseResponseHeaders,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { PolicyDeniedError } from "../domain/errors.js";
import { PermissionTier, type Principal, createMessage } from "../domain/models.js";
import { DoubleTextingStrategy } from "../graph/engine.js";
import { DegradationLevel } from "../harness/capabilities/gateway-resilience.js";
import { KillSwitchLevel } from "../harness/capabilities/policy-and-authz.js";
import { type MeowFlowService, NotFoundError } from "./service.js";

const StartRunBodySchema = z
  .object({
    query: z.string(),
    session_id: z.string().nullable().optional().default(null),
    workflow_name: z.string().nullable().optional().default(null),
    double_texting: z.enum(DoubleTextingStrategy).optional().default(DoubleTextingStrategy.REJECT),
  })
  .strict();

const ComponentGuardBodySchema = z.object({ text: z.string() }).strict();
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
    capabilities: service.listCapabilities(),
    release_bundle: service.releaseBundle(),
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
      try {
        return await service.astartRun({
          principal,
          query: parsed.data.query,
          sessionId: parsed.data.session_id,
          workflowName: request.params.workflow_name,
          doubleTexting: parsed.data.double_texting,
        });
      } catch (err) {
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
    try {
      const rec = await service.astartRun({
        principal,
        query: parsed.data.query,
        sessionId: parsed.data.session_id,
        workflowName: parsed.data.workflow_name,
        doubleTexting: parsed.data.double_texting,
      });
      return rec;
    } catch (err) {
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

      const qObj = (request.query ?? {}) as Record<string, unknown>;
      const streamMode =
        typeof qObj["stream_mode"] === "string" ? qObj["stream_mode"].trim().toLowerCase() : "events";
      const filteredEvents =
        streamMode === "messages"
          ? events.filter((e) => e.event_type === "token_delta" || e.event_type === "completed")
          : streamMode === "updates"
            ? events.filter(
                (e) =>
                  e.event_type === "node_completed" ||
                  e.event_type === "completed" ||
                  e.event_type === "interrupt_required",
              )
            : events;

      const chunks: string[] = [formatSseHeartbeat()];
      for (const evt of filteredEvents) {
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
      const hdrs = sseResponseHeaders();
      for (const [k, v] of Object.entries(hdrs)) {
        reply.header(k, v);
      }
      return reply.send(chunks.join(""));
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

  // --- Event Triggers (Webhook HMAC + Cron Dual Guard) ---
  app.post("/v1/triggers/webhook", async (request, reply) => {
    const rawSig = request.headers["x-meowflow-signature"];
    const sig = typeof rawSig === "string" ? rawSig : "";
    const rawTs = request.headers["x-meowflow-timestamp"];
    const ts =
      typeof rawTs === "string" && /^\d+$/.test(rawTs.trim())
        ? Number.parseInt(rawTs.trim(), 10)
        : null;
    const rawTurn = request.headers["x-meowflow-turn-id"];
    const rawCall = request.headers["x-meowflow-call-id"];
    const turnId = typeof rawTurn === "string" && rawTurn.trim() ? rawTurn.trim() : "webhook_turn";
    const callId = typeof rawCall === "string" && rawCall.trim() ? rawCall.trim() : "webhook_call";
    const bodyStr =
      typeof request.body === "string" ? request.body : JSON.stringify(request.body ?? {});
    try {
      const accepted = await service.webhook_verifier.verifyAndDedupAsync({
        rawBody: bodyStr,
        signatureHex: sig,
        turnId,
        callId,
        timestamp: ts,
      });
      if (accepted) {
        await service.stream_queue.publishAsync({
          eventId: `${turnId}:${callId}`,
          payload:
            request.body && typeof request.body === "object"
              ? (request.body as Record<string, unknown>)
              : { raw: bodyStr },
        });
      }
      return { accepted, duplicate: !accepted, turn_id: turnId, call_id: callId };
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
