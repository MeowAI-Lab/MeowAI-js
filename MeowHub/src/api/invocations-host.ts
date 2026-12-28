/**
 * Stage 1.2: `InvocationsHostServer` (`GET /ping` + `POST /invocations`, AWS Bedrock AgentCore & Batch compatible).
 */

import crypto from "node:crypto";
import { BudgetExceededError, SsrfBlockedError } from "@meowai/core";
import type { FastifyInstance } from "fastify";
import { z } from "zod";

import { AuthzDeniedError } from "../governance/auth-scim.js";
import { ServiceDrainingError } from "../lifecycle.js";
import { HarnessKind, KillSwitchLevel, UnifiedPermissionTier, utcNowIso } from "../models.js";
import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";
import type { DurableAsyncJobDispatcher } from "./triggers-async.js";

const InvocationSchema = z
  .object({
    prompt: z.string().nullable().optional(),
    input: z.unknown().optional(),
    payload: z.record(z.string(), z.unknown()).default({}),
    mode: z.enum(["sync", "async"]).default("sync"),
    harness_kind: z.enum(HarnessKind).default(HarnessKind.SCRIPTED),
    callback_url: z.string().nullable().optional(),
  })
  .passthrough();

export function registerInvocationsRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
  dispatcher: DurableAsyncJobDispatcher,
): void {
  app.get("/ping", async (_request, reply) => {
    const unhealthy =
      rt.shutdown.isDraining || rt.kill_switch.state.level === KillSwitchLevel.GLOBAL_KILL;
    if (unhealthy) {
      return reply.code(503).send({
        status: "Unhealthy",
        time_of_last_update: utcNowIso(),
        draining: rt.shutdown.isDraining,
        kill_switch: rt.kill_switch.state.level,
      });
    }
    return {
      status: rt.shutdown.totalInflight > 0 ? "HealthyBusy" : "Healthy",
      time_of_last_update: utcNowIso(),
      inflight: rt.shutdown.totalInflight,
    };
  });

  app.post("/invocations", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    if (rt.shutdown.isDraining) {
      return reply.code(503).send({ detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` });
    }
    const parsed = InvocationSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    auth.ensureCallerPrincipal(caller, caller.team_id);

    const promptText =
      parsed.data.prompt != null
        ? parsed.data.prompt
        : typeof parsed.data.input === "string"
          ? parsed.data.input
          : JSON.stringify(parsed.data.input !== undefined ? parsed.data.input : parsed.data.payload);

    if (parsed.data.mode === "async") {
      try {
        const accepted = dispatcher.submitAsyncRun({
          caller,
          prompt: promptText.trim() || "{}",
          harnessKind: parsed.data.harness_kind,
          callbackUrl: parsed.data.callback_url ?? null,
        });
        return reply.code(202).send(accepted);
      } catch (err) {
        if (err instanceof SsrfBlockedError) {
          return reply.code(403).send({ detail: `WEBHOOK_CALLBACK_SSRF_BLOCKED:${err.message}` });
        }
        throw err;
      }
    }

    const invocationId = `inv_${crypto.randomBytes(7).toString("hex")}`;
    let createdSessionId: string | null = null;
    try {
      const rec = await rt.createHostedSession({
        principal_id: caller.principal_id,
        org_id: caller.org_id,
        team_id: caller.team_id ?? "platform-team",
        harness_kind: parsed.data.harness_kind,
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
      });
      createdSessionId = rec.session_id;
      const turn = await rt.promptSession(rec.session_id, {
        prompt: promptText.trim() || "{}",
      });
      const pending = turn["pending_approval"] ?? null;
      if (pending === null) {
        await rt.closeSessionAsync(rec.session_id);
        createdSessionId = null;
      }
      return {
        invocation_id: invocationId,
        status: pending !== null ? "requires_action" : "completed",
        session_id: rec.session_id,
        harness_kind: parsed.data.harness_kind,
        result: turn,
      };
    } catch (err) {
      if (createdSessionId !== null) {
        await rt.closeSessionAsync(createdSessionId).catch(() => undefined);
      }
      if (err instanceof BudgetExceededError) {
        return reply.code(429).send({ detail: err.message });
      }
      if (err instanceof ServiceDrainingError) {
        return reply.code(503).send({ detail: err.message });
      }
      if (err instanceof AuthzDeniedError) {
        return reply.code(403).send({ detail: err.message });
      }
      if (err instanceof Error && (err.message.startsWith("RATE_LIMITED:") || err.message.startsWith("DRF_NOISY_NEIGHBOR_LIMIT:"))) {
        return reply.code(429).header("Retry-After", "1").send({ detail: err.message });
      }
      return reply.code(503).send({ detail: err instanceof Error ? err.message : String(err) });
    }
  });
}
