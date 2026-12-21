/**
 * Standard MCP Control Plane Server for MeowVoice (Streamable HTTP /mcp + Stdio).
 *
 * Read tools are auto-allowed; state-mutating write tools (outbound dialing, kill-switch toggle)
 * enforce explicit `human_approved=true` authorization flags and audit logging.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { EngineMode, VoiceSettings } from "../config.js";
import { KillSwitchLevel } from "../models.js";
import { MeowVoiceRuntime } from "../runtime.js";
import { VERSION } from "../version.js";

/** Create an MCP server exposing MeowVoice session, outbound, kill-switch & SLA tools. */
export function buildMcpServer(runtime?: MeowVoiceRuntime | null): McpServer {
  const rt = runtime ?? new MeowVoiceRuntime(new VoiceSettings());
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
      description: "List active and historical realtime voice sessions with exact Rational USD cost.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      const sessions = await rt.listSessions();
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
                  "MCP write tool voice_start_outbound_call requires explicit human_approved=True",
              }),
            },
          ],
        };
      }
      const ctx = await rt.createSession({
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
      description: "Toggle 3-level voice Kill Switch (requires explicit human_approved=true).",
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
                message:
                  "MCP write tool voice_set_kill_switch requires explicit human_approved=True",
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
      const state = rt.kill_switch.setLevel(level as KillSwitchLevel, reason, "mcp_operator");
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
