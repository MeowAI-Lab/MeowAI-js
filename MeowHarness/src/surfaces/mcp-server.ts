/**
 * Standard MCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { PermissionMode, Principal } from "../domain/models.js";
import { VERSION } from "../version.js";
import type { MeowHarnessService } from "./service.js";

export function buildMcpServer(
  service: MeowHarnessService,
  options: { defaultPrincipal?: Principal | null } = {},
): McpServer {
  const principal =
    options.defaultPrincipal ??
    new Principal({
      tenant_id: "tenant_default",
      user_id: "mcp_caller",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });

  const mcp = new McpServer(
    { name: "meowharness", version: VERSION },
    {
      instructions:
        "MeowHarness Pure-Harness MCP Server (read-only status/sessions + governed run trigger).",
    },
  );

  mcp.registerTool(
    "harness_list_sessions",
    {
      description: "List tenant-scoped harness sessions.",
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
    "harness_start_run",
    {
      description: "Trigger a PlanMode or governed harness run.",
      inputSchema: {
        prompt: z.string(),
        mode: z.nativeEnum(PermissionMode).optional().default(PermissionMode.PLAN),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ prompt, mode }) => {
      const rv = await service.astartRun({
        principal,
        prompt,
        mode,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(rv) }],
      };
    },
  );

  mcp.registerResource(
    "acp_manifest",
    "harness://acp-manifest",
    {
      description: "MeowHarness ACP/1.0 manifest.",
      mimeType: "application/json",
    },
    async () => ({
      contents: [
        {
          uri: "harness://acp-manifest",
          mimeType: "application/json",
          text: JSON.stringify(service.acpManifest()),
        },
      ],
    }),
  );

  return mcp;
}
