/**
 * Stage 7 Release Bundles, Canary Rollout, Shadow Diff, Human Handoff Queue & Incident Runbook Fastify Routes.
 */

import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { KillSwitchLevel } from "../models.js";
import { UnpinnedAgentVersionError } from "../release/bundles.js";
import type { MeowHubRuntime } from "../runtime.js";

const RollbackSchema = z.object({
  target_version: z.string().min(1),
  reason: z.string().default("operator_rollback"),
}).strict();

const CanarySchema = z.object({
  rollout_pct: z.number().int().min(0).max(100),
  canary_version: z.string().nullable().optional(),
  allow_custom_pct: z.boolean().default(false),
  reason: z.string().default("progressive_rollout"),
}).strict();

const HotKillSwitchSchema = z.object({
  level: z.nativeEnum(KillSwitchLevel).default(KillSwitchLevel.NORMAL),
  reason: z.string().default("hot_config_push"),
  shed_tools: z.array(z.string()).default([]),
  forced_fallback_model: z.string().nullable().optional(),
  escalate_to_human_queue: z.boolean().default(false),
}).strict();

const RemediateSchema = z.object({
  incident_id: z.string().min(1),
  session_id: z.string().default(""),
  trace_id: z.string().default(""),
  incident_prompt: z.string().default(""),
  forbidden_substrings: z.array(z.string()).default([]),
  kill_switch_level: z.nativeEnum(KillSwitchLevel).nullable().default(KillSwitchLevel.SHED_WRITES_AND_NEW_SANDBOX),
  shed_tools: z.array(z.string()).default([]),
  rollback_to_version: z.string().nullable().optional(),
  compromised_principals: z.array(z.string()).default([]),
  offending_tool_name: z.string().nullable().optional(),
}).strict();

export function registerReleaseRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  requireAdminAuth: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>,
): void {
  app.get("/v1/release/bundles", { preHandler: [requireAdminAuth] }, async () => ({
    active_version: rt.release_registry.active_version,
    bundles: rt.release_registry.listVersions(),
    rollback_history: rt.release_registry.rollback_history,
  }));

  app.post("/v1/release/rollback", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = RollbackSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      return rt.release_registry.rollbackTo(parsed.data.target_version, {
        operator_id: "usr_ops_eng",
        reason: parsed.data.reason,
        audit_trail: rt.audit,
      });
    } catch (err) {
      if (err instanceof UnpinnedAgentVersionError) {
        return reply.code(400).send({ detail: err.message });
      }
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.post("/v1/release/canary", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = CanarySchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    try {
      return rt.canary_controller.setRolloutStage(parsed.data.rollout_pct, {
        canary_version: parsed.data.canary_version ?? null,
        allow_custom_pct: parsed.data.allow_custom_pct,
        reason: parsed.data.reason,
      });
    } catch (err) {
      return reply.code(400).send({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get("/v1/release/shadow/report", { preHandler: [requireAdminAuth] }, async () =>
    rt.shadow_mirror.summary(),
  );

  app.post("/v1/ops/kill-switch/hot-config", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = HotKillSwitchSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    const st = rt.kill_switch.applyHotConfig({
      level: parsed.data.level,
      reason: parsed.data.reason,
      updated_by: "usr_ops_eng",
      shed_tools: parsed.data.shed_tools,
      forced_fallback_model: parsed.data.forced_fallback_model ?? null,
      escalate_to_human_queue: parsed.data.escalate_to_human_queue,
    });
    return {
      level: st.level,
      reason: st.reason,
      shed_tools: [...st.shed_tools].sort(),
      forced_fallback_model: st.forced_fallback_model,
      escalate_to_human_queue: st.escalate_to_human_queue,
    };
  });

  app.get("/v1/ops/human-handoff-queue", { preHandler: [requireAdminAuth] }, async () => ({
    tickets: rt.kill_switch.listHumanHandoffQueue(),
  }));

  app.post("/v1/ops/incidents/remediate", { preHandler: [requireAdminAuth] }, async (request, reply) => {
    const parsed = RemediateSchema.safeParse(request.body ?? {});
    if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
    return rt.incident_runbook.executeFourStepRunbook({
      incident_id: parsed.data.incident_id,
      operator_id: "usr_ops_eng",
      session_id: parsed.data.session_id,
      trace_id: parsed.data.trace_id,
      incident_prompt: parsed.data.incident_prompt,
      forbidden_substrings: parsed.data.forbidden_substrings,
      kill_switch_level: parsed.data.kill_switch_level,
      shed_tools: parsed.data.shed_tools,
      rollback_to_version: parsed.data.rollback_to_version ?? null,
      compromised_principals: parsed.data.compromised_principals,
      revoke_principal_fn: (pid) =>
        rt.identity.getPrincipal(pid)
          ? rt.scimOffboardUser(pid)
          : { principal_id: pid, note: "not_found_skipped" },
      offending_tool_name: parsed.data.offending_tool_name ?? null,
    });
  });
}
