/**
 * Standard MCP Multi-Harness Platform Control Server (read auto-allow; write explicit approval & RBAC).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { HubSettings } from "../config.js";
import { HarnessKind, KillSwitchLevel } from "../models.js";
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

const DEFAULT_LOCAL_STDIO_PRINCIPAL: HubCallerPrincipal = Object.freeze({
  principal_id: "usr_lead_eng",
  org_id: "org-default",
  team_id: "platform-team",
  roles: ["admin", "approver"],
  is_admin: true,
  auth_scheme: "local_stdio",
});

function hasAdminRole(caller: HubCallerPrincipal): boolean {
  return caller.is_admin || caller.roles.some((r) => r.trim().toLowerCase() === "admin");
}

export function buildMcpServer(
  runtime?: MeowHubRuntime | null,
  callerPrincipal?: HubCallerPrincipal | null,
): McpServer {
  const rt = runtime ?? new MeowHubRuntime(new HubSettings());
  const caller = callerPrincipal ?? DEFAULT_LOCAL_STDIO_PRINCIPAL;
  const callerIsAdmin = hasAdminRole(caller);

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
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ harness_kind, team_id, principal_id, org_id, human_approved }) => {
      if (!human_approved) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                message: "Write tool hub_launch_hosted_session requires human_approved=true",
              }),
            },
          ],
        };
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
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ level, reason, human_approved }) => {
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
      if (!human_approved) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                message: "Write tool hub_set_kill_switch requires explicit human_approved=true",
              }),
            },
          ],
        };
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

  return mcp;
}
