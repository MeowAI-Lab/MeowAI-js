/**
 * Stage 1.4: A2A v1.0 Cross-System Horizontal Collaboration (Agent Card ACL/mTLS + Task FSM + JSON-RPC/REST).
 */

import crypto from "node:crypto";
import { BudgetExceededError } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { AuthzDeniedError } from "../governance/auth-scim.js";
import { ServiceDrainingError } from "../lifecycle.js";
import { HarnessKind, UnifiedPermissionTier, utcNowIso } from "../models.js";
import { HostedSessionNotFoundError, type MeowHubRuntime } from "../runtime.js";
import { VERSION } from "../version.js";
import type { HubCallerPrincipal } from "./mcp-server.js";
import {
  MtlsRequiredError,
  type NorthboundAuthContext,
  verifyMtlsClientHeaders,
} from "./northbound-guards.js";

const CreateA2aTaskSchema = z
  .object({
    input: z.string().min(1).max(32_000),
    contextId: z.string().nullable().optional(),
    harness_kind: z.enum(HarnessKind).default(HarnessKind.CLAUDE_CODE),
    trigger_prod_release_approval: z.boolean().default(false),
  })
  .strict();

const SubmitA2aInputSchema = z
  .object({
    ticket_id: z.string(),
    decision: z.enum(["approved", "rejected"]),
    hmac_signature: z.string(),
    presented_args: z.record(z.string(), z.unknown()).nullable().optional(),
  })
  .strict();

const A2aJsonRpcSchema = z
  .object({
    jsonrpc: z.literal("2.0").default("2.0"),
    id: z.union([z.string(), z.number()]).default(1),
    method: z.string(),
    params: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();

export function buildA2aAgentCard(rt: MeowHubRuntime): Record<string, unknown> {
  return {
    protocolVersion: "1.0",
    name: `${rt.settings.service_name} Multi-Harness Gateway`,
    version: VERSION,
    description:
      "Enterprise Multi-Harness Unified Managed Gateway supporting A2A v1.0, AG-UI, Responses, Invocations & MCP.",
    capabilities: {
      streaming: true,
      pushNotifications: true,
      stateTransitionHistory: true,
    },
    authentication: {
      schemes: ["Bearer", "mTLS"],
      mtlsRequired: rt.settings.a2a_require_mtls,
      credentialsInUrlOrBodyForbidden: true,
    },
    endpoints: {
      jsonrpc: "/a2a",
      tasks: "/a2a/tasks",
    },
    skills: Object.values(HarnessKind).map((h) => ({
      id: `hosted_harness:${h}`,
      name: `Hosted ${h} Execution`,
      tags: ["harness", "sandboxed", h],
    })),
  };
}

function hasApproverRole(caller: HubCallerPrincipal): boolean {
  return (
    caller.is_admin ||
    caller.roles.some((r) => {
      const norm = r.trim().toLowerCase();
      return norm === "admin" || norm === "approver";
    })
  );
}

export function registerA2aRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): void {
  const createTaskInternal = async (
    req: z.output<typeof CreateA2aTaskSchema>,
    caller: HubCallerPrincipal,
    request: FastifyRequest,
  ): Promise<{ statusCode: number; body: Record<string, unknown> }> => {
    if (rt.shutdown.isDraining) {
      return { statusCode: 503, body: { detail: `SERVICE_DRAINING:${rt.shutdown.drainReason}` } };
    }
    const mtlsInfo = verifyMtlsClientHeaders(request.headers, {
      required: rt.settings.a2a_require_mtls,
      remoteIp: request.ip,
      trustedProxies: rt.settings.trusted_proxies,
      isNonDev: rt.settings.is_non_dev,
    });
    auth.ensureCallerPrincipal(caller, caller.team_id);

    const taskId = `a2a_${crypto.randomBytes(7).toString("hex")}`;
    const contextId = (req.contextId ?? "").trim() || `ctx_${crypto.randomBytes(6).toString("hex")}`;
    const history: Array<Record<string, unknown>> = [
      { state: "submitted", timestamp: utcNowIso() },
    ];
    const taskDoc: Record<string, unknown> = {
      id: taskId,
      contextId,
      org_id: caller.org_id,
      principal_id: caller.principal_id,
      status: { state: "submitted", timestamp: history[0]!["timestamp"] },
      history,
      mtls: mtlsInfo,
      session_id: null,
      pending_approval: null,
      artifacts: [],
    };
    rt.state_store.saveA2aTask(taskId, caller.org_id, contextId, "submitted", taskDoc);

    history.push({ state: "working", timestamp: utcNowIso() });
    taskDoc["status"] = { state: "working", timestamp: history[history.length - 1]!["timestamp"] };
    rt.state_store.saveA2aTask(taskId, caller.org_id, contextId, "working", taskDoc);

    let turn: Record<string, unknown>;
    let createdSessionId: string | null = null;
    try {
      const rec = await rt.createHostedSession({
        principal_id: caller.principal_id,
        org_id: caller.org_id,
        team_id: caller.team_id ?? "platform-team",
        harness_kind: req.harness_kind,
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        conversation_id: contextId,
      });
      createdSessionId = rec.session_id;
      taskDoc["session_id"] = rec.session_id;
      turn = await rt.promptSession(rec.session_id, {
        prompt: req.input,
        trigger_prod_release_approval: req.trigger_prod_release_approval,
      });
    } catch (err) {
      if (createdSessionId !== null) {
        await rt.closeSessionAsync(createdSessionId).catch(() => undefined);
      }
      const msg = err instanceof Error ? err.message : String(err);
      history.push({ state: "failed", timestamp: utcNowIso(), reason: msg });
      taskDoc["status"] = { state: "failed", timestamp: history[history.length - 1]!["timestamp"], error: msg };
      rt.state_store.saveA2aTask(taskId, caller.org_id, contextId, "failed", taskDoc);
      const code =
        err instanceof BudgetExceededError
          ? 429
          : err instanceof AuthzDeniedError
            ? 403
            : err instanceof ServiceDrainingError
              ? 503
              : 503;
      return { statusCode: code, body: { detail: msg } };
    }

    const pending = (turn["pending_approval"] as Record<string, unknown> | null | undefined) ?? null;
    const finalState = pending !== null ? "input-required" : "completed";
    if (pending === null && createdSessionId !== null) {
      await rt.closeSessionAsync(createdSessionId).catch(() => undefined);
    }
    history.push({ state: finalState, timestamp: utcNowIso() });
    taskDoc["status"] = { state: finalState, timestamp: history[history.length - 1]!["timestamp"] };
    taskDoc["pending_approval"] = pending;
    taskDoc["artifacts"] = [
      {
        type: "turn_result",
        harness_kind: req.harness_kind,
        frames: turn["frames"] ?? [],
      },
    ];
    rt.state_store.saveA2aTask(taskId, caller.org_id, contextId, finalState, taskDoc);
    return { statusCode: 200, body: taskDoc };
  };

  const getTaskInternal = (
    taskId: string,
    caller: HubCallerPrincipal,
  ): Record<string, unknown> | null =>
    rt.state_store.getA2aTask(taskId, {
      orgId: caller.is_admin ? null : caller.org_id,
    });

  const provideInputInternal = async (
    taskId: string,
    req: z.output<typeof SubmitA2aInputSchema>,
    caller: HubCallerPrincipal,
  ): Promise<{ statusCode: number; body: Record<string, unknown> }> => {
    if (!hasApproverRole(caller)) {
      return { statusCode: 403, body: { detail: "APPROVER_ROLE_REQUIRED" } };
    }
    const task = getTaskInternal(taskId, caller);
    if (!task) {
      return { statusCode: 404, body: { detail: `A2A_TASK_NOT_FOUND:${taskId}` } };
    }
    const statusObj = (task["status"] as Record<string, unknown> | undefined) ?? {};
    const curState = String(statusObj["state"] ?? "");
    if (curState !== "input-required") {
      return { statusCode: 409, body: { detail: `A2A_TASK_NOT_INPUT_REQUIRED:${curState}` } };
    }
    if (String(task["principal_id"] ?? "") === caller.principal_id) {
      return { statusCode: 403, body: { detail: "SOD_SELF_APPROVAL_DENIED" } };
    }
    const sessionId = String(task["session_id"] ?? "");
    let res: Record<string, unknown>;
    try {
      res = rt.resolveHitlApproval(sessionId, {
        ticket_id: req.ticket_id,
        decision: req.decision,
        hmac_signature: req.hmac_signature,
        presented_args: req.presented_args ?? null,
        approver_principal_id: caller.principal_id,
        allow_admin_override: false,
      });
    } catch (err) {
      if (err instanceof HostedSessionNotFoundError) {
        return { statusCode: 404, body: { detail: err.message } };
      }
      throw err;
    }
    if (!res["ok"]) {
      return { statusCode: 403, body: { detail: String(res["code"] ?? "APPROVAL_DENIED") } };
    }
    if (sessionId) {
      await rt.closeSessionAsync(sessionId).catch(() => undefined);
    }
    const nextState = req.decision === "approved" ? "completed" : "canceled";
    const hist = Array.isArray(task["history"]) ? [...(task["history"] as Array<Record<string, unknown>>)] : [];
    hist.push({ state: nextState, timestamp: utcNowIso() });
    const updated: Record<string, unknown> = {
      ...task,
      status: { state: nextState, timestamp: hist[hist.length - 1]!["timestamp"] },
      history: hist,
      pending_approval: null,
      approval_settlement: res,
    };
    rt.state_store.saveA2aTask(
      taskId,
      String(task["org_id"]),
      String(task["contextId"]),
      nextState,
      updated,
    );
    return { statusCode: 200, body: updated };
  };

  const cancelTaskInternal = async (
    taskId: string,
    caller: HubCallerPrincipal,
  ): Promise<{ statusCode: number; body: Record<string, unknown> }> => {
    const task = getTaskInternal(taskId, caller);
    if (!task) {
      return { statusCode: 404, body: { detail: `A2A_TASK_NOT_FOUND:${taskId}` } };
    }
    const sid = task["session_id"];
    if (typeof sid === "string") {
      try {
        await rt.closeSessionAsync(sid);
      } catch {
        // session may already be closed or on another replica
      }
    }
    const hist = Array.isArray(task["history"]) ? [...(task["history"] as Array<Record<string, unknown>>)] : [];
    hist.push({ state: "canceled", timestamp: utcNowIso() });
    const updated: Record<string, unknown> = {
      ...task,
      status: { state: "canceled", timestamp: hist[hist.length - 1]!["timestamp"] },
      history: hist,
      pending_approval: null,
    };
    rt.state_store.saveA2aTask(
      taskId,
      String(task["org_id"]),
      String(task["contextId"]),
      "canceled",
      updated,
    );
    return { statusCode: 200, body: updated };
  };

  const handleMtlsError = (err: unknown, reply: FastifyReply) => {
    if (err instanceof MtlsRequiredError) {
      return reply.code(403).send({ detail: err.message });
    }
    throw err;
  };

  app.get("/.well-known/agent-card.json", async (request, reply) => {
    if (!rt.settings.a2a_agent_card_public) {
      const rawAuth =
        typeof request.headers["authorization"] === "string"
          ? request.headers["authorization"]
          : null;
      const caller = auth.tryAuthenticateHeader(rawAuth);
      if (!caller) {
        return reply.code(401).send({
          detail:
            "AGENT_CARD_ACL_REQUIRED: internal agent-card requires authenticated Bearer principal",
        });
      }
      try {
        verifyMtlsClientHeaders(request.headers, {
        required: rt.settings.a2a_require_mtls,
        remoteIp: request.ip,
        trustedProxies: rt.settings.trusted_proxies,
        isNonDev: rt.settings.is_non_dev,
      });
      } catch (err) {
        return handleMtlsError(err, reply);
      }
    }
    return buildA2aAgentCard(rt);
  });

  app.post("/a2a/tasks", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = CreateA2aTaskSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    try {
      const out = await createTaskInternal(parsed.data, auth.getCaller(request), request);
      return reply.code(out.statusCode).send(out.body);
    } catch (err) {
      return handleMtlsError(err, reply);
    }
  });

  app.get<{ Params: { task_id: string } }>(
    "/a2a/tasks/:task_id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      try {
        verifyMtlsClientHeaders(request.headers, {
        required: rt.settings.a2a_require_mtls,
        remoteIp: request.ip,
        trustedProxies: rt.settings.trusted_proxies,
        isNonDev: rt.settings.is_non_dev,
      });
      } catch (err) {
        return handleMtlsError(err, reply);
      }
      const task = getTaskInternal(request.params.task_id, auth.getCaller(request));
      if (!task) {
        return reply.code(404).send({ detail: `A2A_TASK_NOT_FOUND:${request.params.task_id}` });
      }
      return task;
    },
  );

  app.post<{ Params: { task_id: string } }>(
    "/a2a/tasks/:task_id/input",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      try {
        verifyMtlsClientHeaders(request.headers, {
        required: rt.settings.a2a_require_mtls,
        remoteIp: request.ip,
        trustedProxies: rt.settings.trusted_proxies,
        isNonDev: rt.settings.is_non_dev,
      });
      } catch (err) {
        return handleMtlsError(err, reply);
      }
      const parsed = SubmitA2aInputSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const out = await provideInputInternal(request.params.task_id, parsed.data, auth.getCaller(request));
      return reply.code(out.statusCode).send(out.body);
    },
  );

  app.post<{ Params: { task_id: string } }>(
    "/a2a/tasks/:task_id/cancel",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      try {
        verifyMtlsClientHeaders(request.headers, {
        required: rt.settings.a2a_require_mtls,
        remoteIp: request.ip,
        trustedProxies: rt.settings.trusted_proxies,
        isNonDev: rt.settings.is_non_dev,
      });
      } catch (err) {
        return handleMtlsError(err, reply);
      }
      const out = await cancelTaskInternal(request.params.task_id, auth.getCaller(request));
      return reply.code(out.statusCode).send(out.body);
    },
  );

  app.post("/a2a", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    try {
      verifyMtlsClientHeaders(request.headers, {
        required: rt.settings.a2a_require_mtls,
        remoteIp: request.ip,
        trustedProxies: rt.settings.trusted_proxies,
        isNonDev: rt.settings.is_non_dev,
      });
    } catch (err) {
      return handleMtlsError(err, reply);
    }
    const parsed = A2aJsonRpcSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    const rpc = parsed.data;
    if (rpc.method === "tasks/send") {
      const p = CreateA2aTaskSchema.safeParse(rpc.params);
      if (!p.success) return reply.code(422).send({ detail: p.error.message });
      const out = await createTaskInternal(p.data, caller, request);
      if (out.statusCode >= 400) return reply.code(out.statusCode).send(out.body);
      return { jsonrpc: "2.0", id: rpc.id, result: out.body };
    }
    if (rpc.method === "tasks/get") {
      const tid = String(rpc.params["id"] ?? rpc.params["task_id"] ?? "");
      const task = getTaskInternal(tid, caller);
      if (!task) return reply.code(404).send({ detail: `A2A_TASK_NOT_FOUND:${tid}` });
      return { jsonrpc: "2.0", id: rpc.id, result: task };
    }
    if (rpc.method === "tasks/input") {
      const tid = String(rpc.params["id"] ?? rpc.params["task_id"] ?? "");
      const rest: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rpc.params)) {
        if (k !== "id" && k !== "task_id") rest[k] = v;
      }
      const p = SubmitA2aInputSchema.safeParse(rest);
      if (!p.success) return reply.code(422).send({ detail: p.error.message });
      const out = await provideInputInternal(tid, p.data, caller);
      if (out.statusCode >= 400) return reply.code(out.statusCode).send(out.body);
      return { jsonrpc: "2.0", id: rpc.id, result: out.body };
    }
    if (rpc.method === "tasks/cancel") {
      const tid = String(rpc.params["id"] ?? rpc.params["task_id"] ?? "");
      const out = await cancelTaskInternal(tid, caller);
      if (out.statusCode >= 400) return reply.code(out.statusCode).send(out.body);
      return { jsonrpc: "2.0", id: rpc.id, result: out.body };
    }
    return {
      jsonrpc: "2.0",
      id: rpc.id,
      error: { code: -32601, message: `Method not found: ${rpc.method}` },
    };
  });
}
