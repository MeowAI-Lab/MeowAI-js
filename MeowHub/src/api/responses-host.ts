/**
 * Stage 1.1 & 1.2: `ResponsesHostServer` (`/v1/responses`, `/responses`, `/resume`) & High-Level `/api/agent/chat`.
 */

import crypto from "node:crypto";
import { BudgetExceededError, escapeSseData, sseResponseHeaders } from "@meowai/core";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { z } from "zod";

import { AuthzDeniedError } from "../governance/auth-scim.js";
import { HarnessCapabilityError } from "../harnesses/base.js";
import { ServiceDrainingError } from "../lifecycle.js";
import { HarnessKind, UnifiedPermissionTier, utcNowIso } from "../models.js";
import { HostedSessionNotFoundError, type MeowHubRuntime } from "../runtime.js";
import type { HubCallerPrincipal } from "./mcp-server.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const CreateResponseSchema = z
  .object({
    model: z.string().default(""),
    input: z.union([z.string(), z.array(z.record(z.string(), z.unknown()))]),
    instructions: z.string().default(""),
    conversation: z.string().nullable().optional(),
    previous_response_id: z.string().nullable().optional(),
    stream: z.boolean().default(false),
    trigger_prod_release_approval: z.boolean().default(false),
    metadata: z.record(z.string(), z.unknown()).default({}),
  })
  .strict();

const ResumeResponseSchema = z
  .object({
    ticket_id: z.string(),
    decision: z.enum(["approved", "rejected"]),
    hmac_signature: z.string(),
    presented_args: z.record(z.string(), z.unknown()).nullable().optional(),
  })
  .strict();

const AgentChatSchema = z
  .object({
    message: z.string().min(1).max(32_000),
    conversation_id: z.string().nullable().optional(),
    stream: z.boolean().default(false),
    trigger_prod_release_approval: z.boolean().default(false),
  })
  .strict();

function extractInputText(raw: string | Array<Record<string, unknown>>): string {
  if (typeof raw === "string") return raw;
  const parts: string[] = [];
  for (const item of raw) {
    const content = item["content"];
    if (typeof content === "string") {
      parts.push(content);
    } else if (Array.isArray(content)) {
      for (const blk of content) {
        if (blk && typeof blk === "object" && typeof (blk as Record<string, unknown>)["text"] === "string") {
          parts.push(String((blk as Record<string, unknown>)["text"]));
        }
      }
    } else if (typeof item["text"] === "string") {
      parts.push(String(item["text"]));
    }
  }
  return parts.filter(Boolean).join("\n").trim() || "continue";
}

function extractOutputText(frames: readonly unknown[]): string {
  const deltas: string[] = [];
  for (const raw of frames) {
    if (raw && typeof raw === "object") {
      const payload = (raw as Record<string, unknown>)["payload"];
      if (payload && typeof payload === "object") {
        const p = payload as Record<string, unknown>;
        for (const k of ["text", "delta", "message", "summary"]) {
          const v = p[k];
          if (typeof v === "string" && v.trim()) {
            deltas.push(v);
            break;
          }
        }
      }
    }
  }
  return deltas.length > 0 ? deltas.join("") : "Completed turn.";
}

function formatResponsesSse(eventName: string, data: Record<string, unknown>): string {
  return `event: ${eventName}\ndata: ${escapeSseData(JSON.stringify(data))}\n\n`;
}

export class ResponsesHostServer {
  private readonly rt: MeowHubRuntime;
  private readonly _responses = new Map<string, Record<string, unknown>>();
  private readonly _conversationSessions = new Map<string, string>();

  public constructor(rt: MeowHubRuntime) {
    this.rt = rt;
  }

  public async createResponse(
    req: z.output<typeof CreateResponseSchema>,
    caller: HubCallerPrincipal,
    auth: NorthboundAuthContext,
  ): Promise<Record<string, unknown>> {
    if (this.rt.shutdown.isDraining) {
      throw new ServiceDrainingError(`SERVICE_DRAINING:${this.rt.shutdown.drainReason}`);
    }
    auth.ensureCallerPrincipal(caller, caller.team_id);

    let sessionId: string | undefined;
    if (req.previous_response_id) {
      const prev = this._responses.get(req.previous_response_id);
      if (!prev || prev["org_id"] !== caller.org_id) {
        throw Object.assign(new Error(`RESPONSE_NOT_FOUND:${req.previous_response_id}`), {
          statusCode: 404,
        });
      }
      sessionId = String(prev["session_id"]);
    } else if (req.conversation) {
      sessionId = this._conversationSessions.get(`${caller.org_id}::${req.conversation}`);
    }

    if (!sessionId) {
      const rawKind = String(req.metadata["harness_kind"] ?? HarnessKind.CLAUDE_CODE);
      if (!(Object.values(HarnessKind) as string[]).includes(rawKind)) {
        throw Object.assign(new Error(`INVALID_HARNESS_KIND:${rawKind}`), { statusCode: 422 });
      }
      const rec = await this.rt.createHostedSession({
        principal_id: caller.principal_id,
        org_id: caller.org_id,
        team_id: caller.team_id ?? "platform-team",
        harness_kind: rawKind as HarnessKind,
        permission_tier: UnifiedPermissionTier.STRICT_ASK,
        model_id: req.model,
        trusted_rules_prompt: req.instructions,
        conversation_id: req.conversation ?? null,
      });
      sessionId = rec.session_id;
      if (req.conversation) {
        this._conversationSessions.set(`${caller.org_id}::${req.conversation}`, sessionId);
      }
    }

    const promptText = extractInputText(req.input);
    const turn = await this.rt.promptSession(sessionId, {
      prompt: promptText,
      trigger_prod_release_approval: req.trigger_prod_release_approval,
    });
    const respId = `resp_${crypto.randomBytes(8).toString("hex")}`;
    const pending = (turn["pending_approval"] as Record<string, unknown> | null | undefined) ?? null;
    const frames = Array.isArray(turn["frames"]) ? turn["frames"] : [];
    const outputText = extractOutputText(frames);
    const status = pending !== null ? "requires_action" : "completed";

    const record: Record<string, unknown> = {
      id: respId,
      object: "response",
      created_at: utcNowIso(),
      status,
      model: String(turn["model_used"] ?? (req.model || "default")),
      org_id: caller.org_id,
      session_id: sessionId,
      conversation: req.conversation || sessionId,
      previous_response_id: req.previous_response_id ?? null,
      output_text: outputText,
      output: [
        {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: outputText }],
        },
      ],
      required_action: pending !== null ? { type: "hitl_approval", approval_ticket: pending } : null,
      usage: {
        llm_usd_fraction: String(turn["turn_llm_usd_fraction"] ?? "0"),
        sandbox_tco_fraction: String(turn["turn_sandbox_tco_fraction"] ?? "0"),
      },
    };
    this._responses.set(respId, record);
    return record;
  }

  public getResponse(responseId: string, caller: HubCallerPrincipal): Record<string, unknown> | null {
    const rec = this._responses.get(responseId);
    if (!rec) return null;
    if (!caller.is_admin && rec["org_id"] !== caller.org_id) return null;
    return { ...rec };
  }

  public resumeResponse(
    responseId: string,
    req: z.output<typeof ResumeResponseSchema>,
    caller: HubCallerPrincipal,
  ): { statusCode: number; body: Record<string, unknown> } {
    const hasApprover =
      caller.is_admin ||
      caller.roles.some((r) => {
        const norm = r.trim().toLowerCase();
        return norm === "admin" || norm === "approver";
      }) ||
      Boolean(
        this.rt.identity
          .getPrincipal(caller.principal_id)
          ?.capabilities.includes("harness.approval.resolve"),
      );
    if (!hasApprover) {
      return { statusCode: 403, body: { detail: "APPROVER_ROLE_REQUIRED" } };
    }
    const rec = this.getResponse(responseId, caller);
    if (!rec) {
      return { statusCode: 404, body: { detail: `RESPONSE_NOT_FOUND:${responseId}` } };
    }
    if (rec["status"] !== "requires_action") {
      return {
        statusCode: 409,
        body: { detail: `RESPONSE_NOT_AWAITING_ACTION:${String(rec["status"])}` },
      };
    }
    const requiredAction = rec["required_action"] as Record<string, unknown> | null;
    const expectedTicket = requiredAction?.["approval_ticket"] as Record<string, unknown> | null;
    const expectedTicketId =
      typeof expectedTicket?.["ticket_id"] === "string" ? expectedTicket["ticket_id"] : null;
    if (expectedTicketId && expectedTicketId !== req.ticket_id) {
      return {
        statusCode: 403,
        body: { detail: `RESPONSE_TICKET_MISMATCH:${req.ticket_id}` },
      };
    }
    let res: Record<string, unknown>;
    try {
      res = this.rt.resolveHitlApproval(String(rec["session_id"]), {
        ticket_id: req.ticket_id,
        decision: req.decision,
        hmac_signature: req.hmac_signature,
        presented_args: req.presented_args ?? null,
        approver_principal_id: caller.principal_id,
        allow_admin_override: caller.is_admin,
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
    const updated: Record<string, unknown> = {
      ...rec,
      status: req.decision === "approved" ? "completed" : "cancelled",
      required_action: null,
      approval_settlement: res,
    };
    this._responses.set(responseId, updated);
    return { statusCode: 200, body: updated };
  }
}

export function registerResponsesRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): ResponsesHostServer {
  const host = new ResponsesHostServer(rt);

  const handleCreate = async (request: FastifyRequest, reply: FastifyReply) => {
    const parsed = CreateResponseSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    let record: Record<string, unknown>;
    try {
      record = await host.createResponse(parsed.data, caller, auth);
    } catch (err) {
      if (err instanceof ServiceDrainingError) {
        return reply.code(503).send({ detail: err.message });
      }
      if (err instanceof BudgetExceededError) {
        return reply.code(429).send({ detail: err.message });
      }
      if (err instanceof AuthzDeniedError || err instanceof HarnessCapabilityError) {
        return reply.code(403).send({ detail: err.message });
      }
      if (err instanceof Error && (err.message.startsWith("RATE_LIMITED:") || err.message.startsWith("DRF_NOISY_NEIGHBOR_LIMIT:"))) {
        return reply.code(429).header("Retry-After", "1").send({ detail: err.message });
      }
      const status = typeof (err as { statusCode?: number })?.statusCode === "number"
        ? (err as { statusCode: number }).statusCode
        : 503;
      return reply.code(status).send({ detail: err instanceof Error ? err.message : String(err) });
    }

    if (!parsed.data.stream) {
      return record;
    }

    const body = await rt.shutdown.trackStream(async () => {
      const chunks: string[] = [
        formatResponsesSse("response.created", { response: { id: record["id"], status: "in_progress" } }),
        formatResponsesSse("response.output_text.delta", {
          response_id: record["id"],
          delta: record["output_text"],
          text: record["output_text"],
          content: record["output_text"],
        }),
      ];
      if (record["required_action"] !== null) {
        chunks.push(
          formatResponsesSse("response.requires_action", {
            response_id: record["id"],
            required_action: record["required_action"],
          }),
        );
      } else {
        chunks.push(formatResponsesSse("response.completed", { response: record }));
      }
      return chunks.join("");
    });
    const hdrs = sseResponseHeaders();
    for (const [k, v] of Object.entries(hdrs)) {
      reply.header(k, v);
    }
    return reply.code(200).type("text/event-stream").send(body);
  };

  app.post("/v1/responses", { preHandler: [auth.requireApiAuth] }, handleCreate);
  app.post("/responses", { preHandler: [auth.requireApiAuth] }, handleCreate);

  app.get<{ Params: { response_id: string } }>(
    "/v1/responses/:response_id",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const rec = host.getResponse(request.params.response_id, caller);
      if (!rec) {
        return reply.code(404).send({ detail: `RESPONSE_NOT_FOUND:${request.params.response_id}` });
      }
      return rec;
    },
  );

  app.post<{ Params: { response_id: string } }>(
    "/v1/responses/:response_id/resume",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const parsed = ResumeResponseSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(422).send({ detail: parsed.error.message });
      }
      const caller = auth.getCaller(request);
      const out = host.resumeResponse(request.params.response_id, parsed.data, caller);
      return reply.code(out.statusCode).send(out.body);
    },
  );

  app.post("/api/agent/chat", { preHandler: [auth.requireApiAuth] }, async (request, reply) => {
    const parsed = AgentChatSchema.safeParse(request.body ?? {});
    if (!parsed.success) {
      return reply.code(422).send({ detail: parsed.error.message });
    }
    const caller = auth.getCaller(request);
    const mapped = CreateResponseSchema.parse({
      input: parsed.data.message,
      conversation: parsed.data.conversation_id ?? null,
      stream: parsed.data.stream,
      trigger_prod_release_approval: parsed.data.trigger_prod_release_approval,
    });
    const record = await host.createResponse(mapped, caller, auth);
    if (!parsed.data.stream) {
      return {
        conversation_id: record["conversation"],
        response_id: record["id"],
        status: record["status"],
        reply: record["output_text"],
        required_action: record["required_action"],
      };
    }
    const body = await rt.shutdown.trackStream(async () => {
      const chunks = [
        formatResponsesSse("chat.delta", {
          conversation_id: record["conversation"],
          delta: record["output_text"],
          text: record["output_text"],
          content: record["output_text"],
        }),
      ];
      if (record["required_action"] !== null) {
        chunks.push(
          formatResponsesSse(
            "chat.approval_required",
            record["required_action"] as Record<string, unknown>,
          ),
        );
      }
      chunks.push(
        formatResponsesSse("chat.completed", {
          response_id: record["id"],
          status: record["status"],
        }),
      );
      return chunks.join("");
    });
    const hdrs = sseResponseHeaders();
    for (const [k, v] of Object.entries(hdrs)) {
      reply.header(k, v);
    }
    return reply.code(200).type("text/event-stream").send(body);
  });

  return host;
}
