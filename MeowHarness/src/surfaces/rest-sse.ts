/**
 * Fastify v5 REST + SSE/AG-UI + ACP + OAuth RFC 9728 router for MeowHarness.
 */

import {
  StandardKillSwitchLevel,
  formatSseHeartbeat,
  normalizeKillSwitchLevel,
  sseResponseHeaders,
} from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import type { RewindMode } from "../core/session.js";
import { PolicyDeniedError, RunConflictError } from "../domain/errors.js";
import { PermissionMode, PermissionTier, type Principal } from "../domain/models.js";
import { KillSwitchLevel } from "../vehicles/governance/policy-and-receipts.js";
import type { MeowHarnessService, ResumeDecision } from "./service.js";

const StartBodySchema = z
  .object({
    prompt: z.string(),
    session_id: z.string().nullable().optional(),
    mode: z.enum(PermissionMode).optional().default(PermissionMode.PLAN),
    max_steps: z.number().int().min(1).max(64).optional(),
  })
  .strict();

const RewindBodySchema = z
  .object({
    mode: z.enum(["code_only", "conversation_only", "both", "summarize_from"]),
    target_message_id: z.string().nullable().optional(),
    checkpoint_id: z.string().nullable().optional(),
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
        ...(parsed.data.max_steps !== undefined ? { maxSteps: parsed.data.max_steps } : {}),
      });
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
      const evts = service.eventsAfter({
        principal,
        runId: request.params.run_id,
        lastSeq: after,
      });
      let body = formatSseHeartbeat();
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
        return service.componentActivateSkill({ name: request.params.name });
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
