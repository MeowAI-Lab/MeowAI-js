/**
 * Standard MCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { PolicyDeniedError } from "../domain/errors.js";
import { Principal } from "../domain/models.js";
import { MEOWFLOW_VERSION } from "../version.js";
import type { MeowFlowService } from "./service.js";

export function buildMcpServer(
  service: MeowFlowService,
  options: { defaultPrincipal?: Principal | null } = {},
): McpServer {
  const principal =
    options.defaultPrincipal ??
    new Principal({
      tenant_id: "tenant_default",
      user_id: "mcp_client",
      roles: ["sales"],
      scopes: ["read", "write"],
    });

  const mcp = new McpServer(
    { name: "meowflow", version: MEOWFLOW_VERSION },
    {
      instructions:
        "MeowFlow Orchestration + Harness MCP Server. Use flow_list_sessions and " +
        "flow_get_run_status for read-only inspection, and flow_start_run to trigger " +
        "governed durable workflows.",
    },
  );

  mcp.registerTool(
    "flow_list_sessions",
    {
      description: "List non-hidden workflow sessions scoped to the authenticated tenant.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      const sessions = service.listSessions({ principal });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(sessions) }],
      };
    },
  );

  mcp.registerTool(
    "flow_get_run_status",
    {
      description: "Inspect current durable run state and SSE event cursor.",
      inputSchema: {
        run_id: z.string(),
        after_seq: z.number().int().optional().default(0),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ run_id, after_seq }) => {
      const rec = service.getRun({ principal, runId: run_id });
      const events = service.getEventsAfter({
        principal,
        runId: run_id,
        lastEventId: after_seq,
      });
      const payload = {
        run: rec,
        events,
        next_cursor: events.length > 0 ? events[events.length - 1]!.seq : after_seq,
      };
      return {
        content: [{ type: "text" as const, text: JSON.stringify(payload) }],
      };
    },
  );

  mcp.registerTool(
    "flow_start_run",
    {
      description:
        "Start a governed MeowFlow workflow run (respects Kill Switch and tenant ACL).",
      inputSchema: {
        query: z.string(),
        session_id: z.string().nullable().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ query, session_id }) => {
      if (
        !principal.scopes.includes("write") &&
        !principal.scopes.includes("admin") &&
        !principal.roles.includes("admin")
      ) {
        throw new PolicyDeniedError("Write scope required for flow_start_run.", {
          ruleId: "OAUTH_INSUFFICIENT_SCOPE",
        });
      }
      const rec = await service.astartRun({
        principal,
        query,
        sessionId: session_id ?? null,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(rec) }],
      };
    },
  );

  mcp.registerResource(
    "flow_status",
    "flow://status",
    {
      description: "MeowFlow service status, kill switch level, and A2A agent card.",
      mimeType: "application/json",
    },
    async () => ({
      contents: [
        {
          uri: "flow://status",
          mimeType: "application/json",
          text: JSON.stringify({
            service: "MeowFlow",
            kill_switch_level: service.control_plane.level,
            agent_card: service.agentCard(),
          }),
        },
      ],
    }),
  );

  mcp.registerPrompt(
    "workflow_approval_brief",
    {
      description: "Prepare a grounded execution and approval brief for a workflow.",
      argsSchema: {
        workflow_id: z.string(),
      },
    },
    async ({ workflow_id }) => ({
      messages: [
        {
          role: "user" as const,
          content: {
            type: "text" as const,
            text:
              `Prepare a grounded execution and approval brief for workflow '${workflow_id}'. ` +
              "Verify policy rules via evidence handles before proposing L2 approval.",
          },
        },
      ],
    }),
  );

  return mcp;
}
