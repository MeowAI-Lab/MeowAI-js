/**
 * Standard MCP Multi-Harness Platform Control Server (read auto-allow; write explicit approval).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { HubSettings } from "../config.js";
import { HarnessKind, KillSwitchLevel } from "../models.js";
import { MeowHubRuntime } from "../runtime.js";
import { VERSION } from "../version.js";

export function buildMcpServer(runtime?: MeowHubRuntime | null): McpServer {
  const rt = runtime ?? new MeowHubRuntime(new HubSettings());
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
        "List all hosted multi-harness sessions with sandbox isolation status and exact USD spend.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => ({
      content: [{ type: "text" as const, text: JSON.stringify({ sessions: rt.listSessions() }) }],
    }),
  );

  mcp.registerTool(
    "hub_get_team_chargeback",
    {
      description:
        "Retrieve 7-dimensional FinOps Chargeback report (LLM tokens + Sandbox compute TCO).",
      inputSchema: {
        org_id: z.string().optional().default("org-default"),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ org_id }) => ({
      content: [
        {
          type: "text" as const,
          text: JSON.stringify(rt.finops.chargebackReport({ orgId: org_id })),
        },
      ],
    }),
  );

  mcp.registerTool(
    "hub_launch_hosted_session",
    {
      description:
        "Provision a zero-credential sandbox & launch a hosted HarnessV1 session (requires approval).",
      inputSchema: {
        harness_kind: z.string(),
        team_id: z.string().optional().default("platform-team"),
        principal_id: z.string().optional().default("usr_lead_eng"),
        human_approved: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ harness_kind, team_id, principal_id, human_approved }) => {
      if (!human_approved) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                message: "Write tool hub_launch_hosted_session requires human_approved=True",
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
      const rec = await rt.createHostedSession({
        principal_id,
        team_id,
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
    },
  );

  mcp.registerTool(
    "hub_set_kill_switch",
    {
      description: "Toggle 3-level platform Kill Switch (requires explicit human_approved=true).",
      inputSchema: {
        level: z.string(),
        reason: z.string(),
        human_approved: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ level, reason, human_approved }) => {
      if (!human_approved) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                message: "Write tool hub_set_kill_switch requires explicit human_approved=True",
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
      const st = rt.kill_switch.setLevel(level as KillSwitchLevel, reason, "mcp_admin");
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
