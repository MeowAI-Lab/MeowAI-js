/**
 * Standard MCP Multi-Harness Platform Control Server (read auto-allow; write explicit approval & RBAC).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { HubSettings } from "../config.js";
import { ApprovalStatus, HarnessKind, KillSwitchLevel } from "../models.js";
import { MeowHubRuntime } from "../runtime.js";
import { VERSION } from "../version.js";

export interface HubCallerPrincipal {
  readonly principal_id: string;
  readonly org_id: string;
  readonly team_id?: string | null;
  readonly roles: readonly string[];
  readonly is_admin: boolean;
  readonly auth_scheme: "admin_bearer" | "signed_bearer" | "virtual_key" | "local_stdio";
}

function getDefaultLocalStdioPrincipal(): HubCallerPrincipal {
  return Object.freeze({
    principal_id: process.env["MEOWHUB_STDIO_PRINCIPAL_ID"]?.trim() || "usr_lead_eng",
    org_id: process.env["MEOWHUB_STDIO_ORG_ID"]?.trim() || "org-default",
    team_id: process.env["MEOWHUB_STDIO_TEAM_ID"]?.trim() || "platform-team",
    roles: ["admin", "approver"],
    is_admin: true,
    auth_scheme: "local_stdio",
  });
}

function hasAdminRole(caller: HubCallerPrincipal): boolean {
  return caller.is_admin || caller.roles.some((r) => r.trim().toLowerCase() === "admin");
}

export function buildMcpServer(
  runtime?: MeowHubRuntime | null,
  callerPrincipal?: HubCallerPrincipal | null,
): McpServer {
  const rt = runtime ?? new MeowHubRuntime(new HubSettings());
  const caller = callerPrincipal ?? getDefaultLocalStdioPrincipal();
  const callerIsAdmin = hasAdminRole(caller);

  const verifyWriteApproval = (input: {
    toolName: string;
    humanApproved: boolean;
    approvalTicketId?: string;
    hmacSignature?: string;
    presentedArgs?: Record<string, unknown> | null;
  }): Record<string, unknown> | null => {
    if (rt.settings.is_non_dev || input.approvalTicketId !== undefined || input.hmacSignature !== undefined) {
      if (!input.approvalTicketId || !input.hmacSignature) {
        return {
          ok: false,
          status: "approval_signature_required",
          error: `WRITE_TOOL_SERVER_APPROVAL_REQUIRED:${input.toolName}`,
        };
      }
      const ticket = rt.hitl.getTicket(input.approvalTicketId);
      if (!ticket) {
        return {
          ok: false,
          status: "forbidden",
          error: `APPROVAL_TICKET_NOT_FOUND:${input.approvalTicketId}`,
        };
      }
      if (ticket.tool_name !== input.toolName) {
        return {
          ok: false,
          status: "forbidden",
          error: `APPROVAL_TICKET_TOOL_MISMATCH:expected=${input.toolName}:got=${ticket.tool_name}`,
        };
      }
      if (!callerIsAdmin && ticket.org_id !== caller.org_id) {
        return {
          ok: false,
          status: "forbidden",
          error: "APPROVAL_TICKET_ORG_MISMATCH",
        };
      }
      if (ticket.status !== ApprovalStatus.PENDING) {
        return {
          ok: false,
          status: "forbidden",
          error: `APPROVAL_TICKET_INVALID_STATE:${ticket.status}`,
        };
      }
      const [ok, code] = rt.hitl.claimAndSettleApproval({
        ticket_id: ticket.ticket_id,
        decision: "approved",
        hmac_signature: input.hmacSignature,
        presented_args: input.presentedArgs ?? null,
      });
      if (!ok) {
        return {
          ok: false,
          status: "forbidden",
          error: code === "HMAC_SIGNATURE_TAMPERED" ? "APPROVAL_HMAC_INVALID" : code,
        };
      }
      return null;
    }
    if (!input.humanApproved) {
      return {
        ok: false,
        status: "approval_required",
        message: `Write tool ${input.toolName} requires human_approved=true`,
      };
    }
    return null;
  };

  const mcp = new McpServer(
    { name: "meowhub-platform-gateway", version: VERSION },
    {
      instructions:
        "MeowHub Multi-Harness Hosting Gateway MCP Control Plane (read-only sessions/chargeback + governed launch & kill-switch).",
    },
  );

  mcp.registerTool(
    "hub_list_sessions",
    {
      description:
        "List hosted multi-harness sessions with sandbox isolation status and exact USD spend.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => ({
      content: [
        {
          type: "text" as const,
          text: JSON.stringify({
            sessions: callerIsAdmin
              ? rt.listSessions()
              : rt.listSessions({ org_id: caller.org_id }),
          }),
        },
      ],
    }),
  );

  mcp.registerTool(
    "hub_get_team_chargeback",
    {
      description:
        "Retrieve 7-dimensional FinOps Chargeback report (LLM tokens + Sandbox compute TCO).",
      inputSchema: {
        org_id: z.string().optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ org_id }) => {
      if (!callerIsAdmin && org_id !== undefined && org_id !== caller.org_id) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "CROSS_ORG_ACCESS_DENIED",
                message: `Cannot query chargeback for org '${org_id}' as org '${caller.org_id}'`,
              }),
            },
          ],
        };
      }
      const targetOrgId = callerIsAdmin ? (org_id ?? caller.org_id) : caller.org_id;
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify(rt.finops.chargebackReport({ orgId: targetOrgId })),
          },
        ],
      };
    },
  );

  mcp.registerTool(
    "hub_launch_hosted_session",
    {
      description:
        "Provision a zero-credential sandbox & launch a hosted HarnessV1 session (requires approval).",
      inputSchema: {
        harness_kind: z.string(),
        team_id: z.string().optional(),
        principal_id: z.string().optional(),
        org_id: z.string().optional(),
        human_approved: z.boolean().optional().default(false),
        approval_ticket_id: z.string().optional(),
        hmac_signature: z.string().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({
      harness_kind,
      team_id,
      principal_id,
      org_id,
      human_approved,
      approval_ticket_id,
      hmac_signature,
    }) => {
      const denied = verifyWriteApproval({
        toolName: "hub_launch_hosted_session",
        humanApproved: human_approved,
        ...(approval_ticket_id !== undefined ? { approvalTicketId: approval_ticket_id } : {}),
        ...(hmac_signature !== undefined ? { hmacSignature: hmac_signature } : {}),
      });
      if (denied) {
        return { content: [{ type: "text" as const, text: JSON.stringify(denied) }] };
      }
      const validKinds = Object.values(HarnessKind) as string[];
      if (!validKinds.includes(harness_kind)) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({ ok: false, error: `Invalid harness_kind: ${harness_kind}` }),
            },
          ],
        };
      }
      if (!callerIsAdmin) {
        if (principal_id !== undefined && principal_id !== caller.principal_id) {
          return {
            isError: true,
            content: [
              {
                type: "text" as const,
                text: JSON.stringify({
                  ok: false,
                  error: "PRINCIPAL_IMPERSONATION_DENIED",
                }),
              },
            ],
          };
        }
        if (org_id !== undefined && org_id !== caller.org_id) {
          return {
            isError: true,
            content: [
              {
                type: "text" as const,
                text: JSON.stringify({
                  ok: false,
                  error: "CROSS_ORG_ACCESS_DENIED",
                }),
              },
            ],
          };
        }
      }

      const boundPrincipalId = callerIsAdmin
        ? (principal_id ?? caller.principal_id)
        : caller.principal_id;
      const boundOrgId = callerIsAdmin ? (org_id ?? caller.org_id) : caller.org_id;
      const boundTeamId = callerIsAdmin
        ? (team_id ?? caller.team_id ?? "platform-team")
        : (caller.team_id ?? team_id ?? "platform-team");

      try {
        if (
          caller.auth_scheme === "signed_bearer" &&
          boundOrgId === caller.org_id &&
          boundPrincipalId === caller.principal_id
        ) {
          rt.ensureSignedBearerPrincipal({
            principal_id: caller.principal_id,
            org_id: caller.org_id,
            team_id: boundTeamId,
            roles: caller.roles,
          });
        }
        const rec = await rt.createHostedSession({
          principal_id: boundPrincipalId,
          org_id: boundOrgId,
          team_id: boundTeamId,
          harness_kind: harness_kind as HarnessKind,
        });
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({ ok: true, session: rt.summarizeSession(rec.session_id) }),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              }),
            },
          ],
        };
      }
    },
  );

  mcp.registerTool(
    "hub_set_kill_switch",
    {
      description:
        "Toggle 3-level platform Kill Switch (requires admin role and explicit human_approved=true).",
      inputSchema: {
        level: z.string(),
        reason: z.string(),
        human_approved: z.boolean().optional().default(false),
        approval_ticket_id: z.string().optional(),
        hmac_signature: z.string().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ level, reason, human_approved, approval_ticket_id, hmac_signature }) => {
      if (!callerIsAdmin) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "ADMIN_ROLE_REQUIRED",
                message: "Write tool hub_set_kill_switch requires an admin role",
              }),
            },
          ],
        };
      }
      const denied = verifyWriteApproval({
        toolName: "hub_set_kill_switch",
        humanApproved: human_approved,
        ...(approval_ticket_id !== undefined ? { approvalTicketId: approval_ticket_id } : {}),
        ...(hmac_signature !== undefined ? { hmacSignature: hmac_signature } : {}),
      });
      if (denied) {
        return { content: [{ type: "text" as const, text: JSON.stringify(denied) }] };
      }
      const validLevels = Object.values(KillSwitchLevel) as string[];
      if (!validLevels.includes(level)) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({ ok: false, error: `Invalid kill switch level: ${level}` }),
            },
          ],
        };
      }
      const st = rt.kill_switch.setLevel(level as KillSwitchLevel, reason, caller.principal_id);
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify({ ok: true, level: st.level, reason: st.reason }),
          },
        ],
      };
    },
  );

  if (rt.settings.enable_atomic_apis) {
    mcp.registerTool(
      "hub_atomic_retrieve",
      {
        description: "Low-latency atomic enterprise retrieval exposed only when ENABLE_ATOMIC_APIS=true.",
        inputSchema: {
          question: z.string(),
          top_k: z.number().int().min(1).max(50).optional().default(5),
        },
        annotations: { readOnlyHint: true, destructiveHint: false },
      },
      async ({ question, top_k }) => {
        const hits = rt.mcp_gateway.stripRevokedHistoricalEvidence(
          rt.mcp_gateway.queryEnterpriseKnowledge({ tenant_id: caller.org_id, question }),
        );
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                org_id: caller.org_id,
                hits: hits.slice(0, top_k).map((h) => ({
                  doc_id: h.doc_id,
                  source: h.source,
                  text: h.text,
                })),
              }),
            },
          ],
        };
      },
    );
  }

  return mcp;
}
