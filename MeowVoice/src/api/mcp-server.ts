/**
 * Standard MCP Control Plane Server for MeowVoice (Streamable HTTP /mcp + Stdio).
 *
 * Read tools are auto-allowed (tenant-scoped for non-admin signed tokens);
 * state-mutating write tools enforce explicit `human_approved=true`, and
 * `voice_set_kill_switch` strictly requires an authenticated `admin` role.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { EngineMode, VoiceSettings } from "../config.js";
import { KillSwitchLevel } from "../models.js";
import { MeowVoiceRuntime } from "../runtime.js";
import { VERSION } from "../version.js";

export interface McpCallerPrincipal {
  readonly principal: string;
  readonly roles: readonly string[];
  readonly tenant_id?: string | null;
  readonly user_id?: string;
  readonly is_admin?: boolean;
}

function hasAdminRole(principal?: McpCallerPrincipal | null): boolean {
  if (!principal) return false;
  if (principal.is_admin === true) return true;
  return principal.roles.some((r) => r.toLowerCase() === "admin");
}

/** Create an MCP server exposing MeowVoice session, outbound, kill-switch & SLA tools. */
export function buildMcpServer(
  runtime?: MeowVoiceRuntime | null,
  callerPrincipal?: McpCallerPrincipal | null,
): McpServer {
  const rt = runtime ?? new MeowVoiceRuntime(new VoiceSettings());
  const isAdmin = hasAdminRole(callerPrincipal);
  const callerTenant =
    !isAdmin && callerPrincipal?.tenant_id ? callerPrincipal.tenant_id : null;

  const mcp = new McpServer(
    { name: "meowvoice-control-plane", version: VERSION },
    {
      instructions:
        "MeowVoice Realtime Full-Duplex Voice MCP Control Plane (read-only SLA/sessions + governed outbound/kill-switch writes).",
    },
  );

  mcp.registerTool(
    "voice_list_sessions",
    {
      description: "List active realtime voice sessions with exact Rational USD cost.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      const sessions = await rt.listSessions({ tenant_id: callerTenant });
      return {
        content: [{ type: "text" as const, text: JSON.stringify({ sessions }) }],
      };
    },
  );

  mcp.registerTool(
    "voice_get_sla_status",
    {
      description: "Inspect p90 E2E voice latency, Kill Switch status, and Media Worker telemetry.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      const payload = {
        p90_e2e_ms: rt.sla_governor.p90E2eMs(),
        target_e2e_ms: rt.sla_governor.target_e2e_ms,
        kill_switch: rt.kill_switch.state.level,
        media_worker: rt.media_worker.stats,
        otel_billable_spans: rt.telemetry.billable_span_count,
        otel_errors: rt.telemetry.error_count,
      };
      return {
        content: [{ type: "text" as const, text: JSON.stringify(payload) }],
      };
    },
  );

  mcp.registerTool(
    "voice_start_outbound_call",
    {
      description:
        "Start a regulated outbound hybrid-funnel call (requires explicit human_approved=true).",
      inputSchema: {
        customer_name: z.string(),
        phone_masked: z.string(),
        human_approved: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ customer_name, phone_masked, human_approved }) => {
      if (!human_approved) {
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                message:
                  "MCP write tool voice_start_outbound_call requires explicit human_approved=true",
              }),
            },
          ],
        };
      }
      const ctx = await rt.createSession({
        tenant_id: callerTenant ?? undefined,
        direction: "outbound",
        engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
      });
      const opening = ctx.outbound_funnel.openingPrompt();
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify({
              ok: true,
              session_id: ctx.session_id,
              customer_name,
              phone_masked,
              opening_disclosure: opening.spoken_text,
            }),
          },
        ],
      };
    },
  );

  mcp.registerTool(
    "voice_set_kill_switch",
    {
      description:
        "Toggle 3-level voice Kill Switch (requires admin role and explicit human_approved=true).",
      inputSchema: {
        level: z.string(),
        reason: z.string(),
        human_approved: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ level, reason, human_approved }) => {
      if (!isAdmin) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "ADMIN_ROLE_REQUIRED",
                message: "MCP tool voice_set_kill_switch requires an authenticated admin principal",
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
                message:
                  "MCP write tool voice_set_kill_switch requires explicit human_approved=true",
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
      const actor = callerPrincipal?.user_id || callerPrincipal?.principal || "mcp_admin";
      const state = rt.kill_switch.setLevel(level as KillSwitchLevel, reason, actor);
      return {
        content: [
          {
            type: "text" as const,
            text: JSON.stringify({ ok: true, level: state.level, reason: state.reason }),
          },
        ],
      };
    },
  );

  return mcp;
}
