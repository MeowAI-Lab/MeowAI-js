/**
 * Stage 4 Enterprise MCP Gateway HTTP Control Routes (`/v1/mcp-gateway/*`).
 */

import { CircuitOpenError, TokenPassthroughError, ToolRugPullError } from "@meowai/core";
import type { FastifyInstance } from "fastify";
import { z } from "zod";

import {
  OAuthValidationError,
  VaultArchiveOrderViolationError,
} from "../gateways/mcp-gateway/index.js";
import type { MeowHubRuntime } from "../runtime.js";
import type { NorthboundAuthContext } from "./northbound-guards.js";

const McpDispatchSchema = z.object({
  arguments: z.record(z.string(), z.unknown()).default({}),
  approval_ticket_id: z.string().nullable().optional(),
  hmac_signature: z.string().nullable().optional(),
  vault_id: z.string().nullable().optional(),
  credential_id: z.string().nullable().optional(),
  target_host: z.string().nullable().optional(),
  requested_scopes: z.array(z.string()).nullable().optional(),
});

const ToolRagRetrieveSchema = z.object({
  user_intent: z.string().min(1),
  top_k: z.number().int().min(1).max(100).nullable().optional(),
});

const CreateVaultSchema = z.object({
  vault_id: z.string().nullable().optional(),
});

const AddVaultCredSchema = z.object({
  target_host: z.string().min(1),
  secret_value: z.string().min(1),
  header_name: z.string().default("Authorization"),
});

export function registerMcpGatewayRoutes(
  app: FastifyInstance,
  rt: MeowHubRuntime,
  auth: NorthboundAuthContext,
): void {
  app.post(
    "/v1/mcp-gateway/dispatch",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const parsed = McpDispatchSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      const rawAuth =
        typeof request.headers["authorization"] === "string"
          ? request.headers["authorization"].replace(/^Bearer\s+/i, "").trim()
          : "";
      const rawAudHdr = request.headers["x-audience"];
      const tokenAudience =
        typeof rawAudHdr === "string" && rawAudHdr.trim()
          ? rawAudHdr.trim()
          : rt.enterprise_mcp_proxy.resource_uri;

      // Never trust client-supplied human_approved boolean: verify server-authoritative HITL ticket!
      let serverVerifiedApproval = false;
      if (parsed.data.approval_ticket_id || parsed.data.hmac_signature) {
        if (!parsed.data.approval_ticket_id || !parsed.data.hmac_signature) {
          return reply.code(403).send({ detail: "MCP_APPROVAL_TICKET_AND_HMAC_REQUIRED" });
        }
        const rawToolName =
          typeof request.headers["mcp-name"] === "string" ? request.headers["mcp-name"].trim() : "";
        const ticket = rt.hitl.getTicket(parsed.data.approval_ticket_id);
        if (!ticket) {
          return reply.code(403).send({ detail: "MCP_APPROVAL_TICKET_NOT_FOUND" });
        }
        if (!caller.is_admin && ticket.org_id !== caller.org_id) {
          return reply.code(403).send({ detail: "MCP_APPROVAL_TICKET_ORG_MISMATCH" });
        }
        if (rawToolName && ticket.tool_name !== rawToolName) {
          return reply.code(403).send({ detail: "MCP_APPROVAL_TICKET_TOOL_MISMATCH" });
        }
        const [ok, code] = rt.hitl.claimAndSettleApproval({
          ticket_id: parsed.data.approval_ticket_id,
          decision: "approved",
          hmac_signature: parsed.data.hmac_signature,
          presented_args: parsed.data.arguments,
        });
        if (!ok) {
          return reply.code(403).send({ detail: code });
        }
        serverVerifiedApproval = true;
      }

      const parentScopes = new Set<string>(["mcp:read"]);
      if (caller.is_admin) {
        parentScopes.add("mcp:write");
      } else {
        const principalRec = rt.identity.getPrincipal(caller.principal_id);
        if (principalRec && !principalRec.disabled) {
          for (const cap of principalRec.capabilities) {
            if (cap.startsWith("mcp:")) parentScopes.add(cap);
          }
        }
      }

      try {
        return await rt.enterprise_mcp_proxy.dispatchHttpMcp({
          headers: request.headers as Record<string, string | string[] | undefined>,
          arguments: parsed.data.arguments,
          org_id: caller.org_id,
          principal_id: caller.principal_id,
          upstream_bearer_token: rawAuth,
          token_audience: tokenAudience,
          parent_scopes: parentScopes,
          requested_scopes: parsed.data.requested_scopes
            ? new Set(parsed.data.requested_scopes)
            : undefined,
          human_approved: serverVerifiedApproval,
          vault_id: parsed.data.vault_id ?? null,
          credential_id: parsed.data.credential_id ?? null,
          target_host: parsed.data.target_host ?? null,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (err instanceof CircuitOpenError) return reply.code(503).send({ detail: msg });
        if (msg.startsWith("MCP_TOOL_RATE_LIMITED:")) {
          return reply.code(429).header("Retry-After", "1").send({ detail: msg });
        }
        if (
          err instanceof OAuthValidationError ||
          err instanceof TokenPassthroughError ||
          err instanceof ToolRugPullError ||
          msg.startsWith("MCP_HOST_POLICY_") ||
          msg.startsWith("MCP_TOOL_QUARANTINED") ||
          msg.startsWith("MCP_SESSION_CROSS_ORG_") ||
          msg.startsWith("VAULT_")
        ) {
          return reply.code(403).send({ detail: msg });
        }
        if (msg.startsWith("MISSING_MCP_") || msg.startsWith("UNSUPPORTED_MCP_")) {
          return reply.code(400).send({ detail: msg });
        }
        return reply.code(500).send({ detail: msg });
      }
    },
  );

  app.post(
    "/v1/mcp-gateway/tools/retrieve",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const parsed = ToolRagRetrieveSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      return rt.tool_rag.retrieve(parsed.data);
    },
  );

  app.post(
    "/v1/mcp-gateway/vaults",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const parsed = CreateVaultSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      const vault = rt.vault_manager.createVault({
        org_id: caller.org_id,
        user_id: caller.principal_id,
        vault_id: parsed.data.vault_id ?? null,
      });
      return { ok: true, vault_id: vault.vault_id, status: vault.status };
    },
  );

  app.post<{ Params: { vault_id: string } }>(
    "/v1/mcp-gateway/vaults/:vault_id/credentials",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const parsed = AddVaultCredSchema.safeParse(request.body ?? {});
      if (!parsed.success) return reply.code(422).send({ detail: parsed.error.message });
      try {
        const cred = rt.vault_manager.addCredential({
          vault_id: request.params.vault_id,
          org_id: caller.org_id,
          user_id: caller.principal_id,
          ...parsed.data,
        });
        return {
          ok: true,
          vault_id: request.params.vault_id,
          credential_id: cred.credential_id,
          target_host: cred.target_host,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.startsWith("VAULT_NOT_FOUND:")) return reply.code(404).send({ detail: msg });
        return reply.code(403).send({ detail: msg });
      }
    },
  );

  app.post<{ Params: { vault_id: string }; Querystring: { safe_cascade?: string } }>(
    "/v1/mcp-gateway/vaults/:vault_id/archive",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const owner = {
        org_id: caller.org_id,
        user_id: caller.principal_id,
        is_admin: caller.is_admin,
      };
      const safeCascade = request.query.safe_cascade !== "false";
      try {
        if (safeCascade) {
          return {
            ok: true,
            ...rt.vault_manager.safeArchiveVault(request.params.vault_id, owner),
          };
        }
        const v = rt.vault_manager.archiveVault(request.params.vault_id, owner);
        return { ok: true, vault_id: v.vault_id, vault_status: v.status };
      } catch (err) {
        if (err instanceof VaultArchiveOrderViolationError) {
          return reply.code(409).send({ detail: err.message });
        }
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.startsWith("VAULT_ISOLATION_VIOLATION:")) {
          return reply.code(403).send({ detail: msg });
        }
        return reply.code(404).send({ detail: msg });
      }
    },
  );

  app.get<{ Params: { mcp_session_id: string } }>(
    "/v1/mcp-gateway/sessions/:mcp_session_id/events",
    { preHandler: [auth.requireApiAuth] },
    async (request, reply) => {
      const caller = auth.getCaller(request);
      const rawLast = request.headers["last-event-id"];
      const lastEventId = Array.isArray(rawLast) ? (rawLast[0] ?? null) : (rawLast ?? null);
      try {
        const events = await rt.enterprise_mcp_proxy.session_broker.replayEvents(
          request.params.mcp_session_id,
          lastEventId,
          { org_id: caller.org_id, is_admin: caller.is_admin },
        );
        return {
          mcp_session_id: request.params.mcp_session_id,
          last_event_id: lastEventId,
          events,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.startsWith("MCP_SESSION_CROSS_ORG_FORBIDDEN:")) {
          return reply.code(403).send({ detail: msg });
        }
        return reply.code(404).send({ detail: msg });
      }
    },
  );
}
