/**
 * Fastify v5 REST + SSE/AG-UI + ACP + OAuth RFC 9728 router for MeowHarness.
 */

import { StandardKillSwitchLevel, normalizeKillSwitchLevel } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { PolicyDeniedError, RunConflictError } from "../domain/errors.js";
import { PermissionMode, type Principal } from "../domain/models.js";
import { KillSwitchLevel } from "../vehicles/governance/policy-and-receipts.js";
import type { MeowHarnessService, ResumeDecision } from "./service.js";

const StartBodySchema = z
  .object({
    prompt: z.string(),
    session_id: z.string().nullable().optional(),
    mode: z.enum(PermissionMode).optional().default(PermissionMode.PLAN),
  })
  .strict();

const SteerBodySchema = z
  .object({
    instruction: z.string(),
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
    response_text: z.string().nullable().optional(),
    action_digest: z.string().nullable().optional(),
    edited_args: z.record(z.string(), z.unknown()).nullable().optional(),
  })
  .strict();

const KillSwitchBodySchema = z
  .object({
    level: z.string().nullable().optional(),
    active: z.boolean().nullable().optional(),
    reason: z.string().optional().default(""),
  })
  .passthrough();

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
  const healthHandler = async () => ({
    status: "ok",
    service: "MeowHarness",
    kill_switch: service.control_plane.level,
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

  app.get("/acp/manifest", async () => service.acpManifest());

  app.post("/v1/runs", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const parsed = StartBodySchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.issues });
    }
    try {
      const rv = await service.astartRun({
        principal,
        prompt: parsed.data.prompt,
        sessionId: parsed.data.session_id ?? null,
        mode: parsed.data.mode,
      });
      return rv;
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });

  app.get<{ Params: { run_id: string } }>("/v1/runs/:run_id/stream", async (request, reply) => {
    const principal = authenticate(service, request, reply);
    if (!principal) return reply;
    const rawLast = request.headers["last-event-id"];
    const lastStr = typeof rawLast === "string" ? rawLast.trim() : "";
    const after = /^\d+$/.test(lastStr) ? Number.parseInt(lastStr, 10) : 0;
    try {
      const evts = service.eventsAfter({
        principal,
        runId: request.params.run_id,
        lastSeq: after,
      });
      let body = ": ping\n\n";
      for (const e of evts) {
        const serialized = JSON.stringify({
          seq: e.seq,
          run_id: e.run_id,
          event_type: e.event_type,
          timestamp_utc: e.timestamp_utc.toISOString(),
          payload: e.payload,
        });
        body += `id: ${e.seq}\nevent: ${e.event_type}\ndata: ${serialized}\n\n`;
      }
      return reply
        .code(200)
        .header("content-type", "text/event-stream; charset=utf-8")
        .header("cache-control", "no-cache")
        .header("x-accel-buffering", "no")
        .send(body);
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
    try {
      return service.resumeRun({
        principal,
        runId: request.params.run_id,
        ticketId: parsed.data.ticket_id,
        decision: parsed.data.decision as ResumeDecision,
        reason: parsed.data.reason,
        responseText: parsed.data.response_text ?? null,
        actionDigest: parsed.data.action_digest ?? null,
        editedArgs: parsed.data.edited_args ?? null,
      });
    } catch (err) {
      if (err instanceof RunConflictError) {
        return reply.code(409).send({ detail: err.message, code: err.error_code });
      }
      if (err instanceof PolicyDeniedError) {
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

  app.post<{ Params: { session_id: string } }>(
    "/v1/sessions/:session_id/fork",
    async (request, reply) => {
      const principal = authenticate(service, request, reply);
      if (!principal) return reply;
      try {
        return service.forkSession({
          principal,
          sourceId: request.params.session_id,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return reply.code(404).send({ detail: msg });
      }
    },
  );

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
        reason: parsed.data.reason,
      });
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      throw err;
    }
  });
}
