/**
 * Standard MCP Control Plane Server for MeowVoice (Streamable HTTP /mcp + Stdio).
 *
 * Security invariants (Wave 4 P1 Hardening):
 * - `voice_list_sessions`: enforces strict tenant isolation; non-admin callers without a bound
 *   `tenant_id` are rejected fail-closed (`TENANT_SCOPE_REQUIRED`).
 * - `voice_get_sla_status`: strictly requires an authenticated `admin` role (`ADMIN_ROLE_REQUIRED`).
 * - State-mutating write tools (`voice_start_outbound_call`, `voice_set_kill_switch`) NEVER trust
 *   self-reported `human_approved=true` alone; they require a cryptographic HMAC approval challenge
 *   (`approval_hmac` + `approval_expires_at`) verified via `@meowai/core`'s `verifyHmacUiChallenge`.
 */

import crypto from "node:crypto";
import { issueHmacUiChallenge, verifyHmacUiChallenge } from "@meowai/core";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { EngineMode, VoiceSettings } from "../config.js";
import { FailClosedPiiRedactor } from "../governance/compliance.js";
import { getRouteProfile, routeProfileToDict } from "../governance/sla.js";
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

export interface McpWriteApprovalSignature {
  readonly approval_hmac: string;
  readonly approval_expires_at: string;
  readonly action_digest: string;
}

function hasAdminRole(principal?: McpCallerPrincipal | null): boolean {
  if (!principal) return false;
  if (principal.is_admin === true) return true;
  return principal.roles.some((r) => r.toLowerCase() === "admin");
}

function computeMcpActionDigest(toolName: string, canonicalFields: readonly string[]): string {
  return crypto
    .createHash("sha256")
    .update(`${toolName}\0${canonicalFields.join("\0")}`, "utf8")
    .digest("hex");
}

/**
 * Mint a cryptographic HMAC approval challenge for a MeowVoice MCP write tool.
 * Used by supervisors / control planes after out-of-band human confirmation.
 */
export function signMcpWriteApproval(
  secret: string,
  input: {
    tool_name: "voice_start_outbound_call" | "voice_set_kill_switch";
    tenant_id: string;
    canonical_fields: readonly string[];
    ttl_seconds?: number;
    expires_at?: string;
    nonce?: string;
  },
): McpWriteApprovalSignature {
  const ttlMs = Math.max(10, Math.trunc(input.ttl_seconds ?? 300)) * 1000;
  const expiresAt = input.expires_at ?? new Date(Date.now() + ttlMs).toISOString();
  const actionDigest = computeMcpActionDigest(input.tool_name, input.canonical_fields);
  const approvalHmac = issueHmacUiChallenge(
    {
      ticketId: `mcp:${input.tool_name}`,
      tenantId: input.tenant_id,
      actionDigest,
      expectedVersion: 1,
      policyVersion: "v1",
      expiresAt,
      nonce: input.nonce ?? crypto.randomBytes(8).toString("hex"),
    },
    secret,
  );
  return {
    approval_hmac: approvalHmac,
    approval_expires_at: expiresAt,
    action_digest: actionDigest,
  };
}

function verifyMcpWriteApproval(
  secret: string,
  input: {
    tool_name: "voice_start_outbound_call" | "voice_set_kill_switch";
    tenant_id: string;
    canonical_fields: readonly string[];
    approval_hmac?: string;
    approval_expires_at?: string;
  },
): { ok: true } | { ok: false; error: string; message: string } {
  const hmac = typeof input.approval_hmac === "string" ? input.approval_hmac.trim() : "";
  const expiresAt =
    typeof input.approval_expires_at === "string" ? input.approval_expires_at.trim() : "";
  if (!hmac || !expiresAt) {
    return {
      ok: false,
      error: "CRYPTO_APPROVAL_REQUIRED",
      message: `MCP write tool ${input.tool_name} rejects self-reported human_approved; provide a verified approval_hmac and approval_expires_at`,
    };
  }
  const expiresMs = Date.parse(expiresAt);
  if (!Number.isFinite(expiresMs) || Date.now() > expiresMs) {
    return {
      ok: false,
      error: "APPROVAL_EXPIRED",
      message: `Cryptographic approval for ${input.tool_name} has expired`,
    };
  }
  const actionDigest = computeMcpActionDigest(input.tool_name, input.canonical_fields);
  const [valid, hmacCode] = verifyHmacUiChallenge(hmac, secret, {
    expectedTicketId: `mcp:${input.tool_name}`,
    expectedTenantId: input.tenant_id,
    expectedActionDigest: actionDigest,
    expectedVersion: 1,
    expectedPolicyVersion: "v1",
  });
  if (!valid) {
    return {
      ok: false,
      error: "INVALID_APPROVAL_HMAC",
      message: `Cryptographic approval HMAC verification failed for ${input.tool_name} (${hmacCode})`,
    };
  }
  return { ok: true };
}

/** Create an MCP server exposing MeowVoice session, outbound, kill-switch & SLA tools. */
export function buildMcpServer(
  runtime?: MeowVoiceRuntime | null,
  callerPrincipal?: McpCallerPrincipal | null,
): McpServer {
  const rt = runtime ?? new MeowVoiceRuntime(new VoiceSettings());
  const isAdmin = hasAdminRole(callerPrincipal);
  const callerTenant =
    typeof callerPrincipal?.tenant_id === "string" && callerPrincipal.tenant_id.trim().length > 0
      ? callerPrincipal.tenant_id.trim()
      : null;

  const mcp = new McpServer(
    { name: "meowvoice-control-plane", version: VERSION },
    {
      instructions:
        "MeowVoice Realtime Full-Duplex Voice MCP Control Plane (tenant-isolated sessions, admin-only SLA ops & cryptographically approved writes).",
    },
  );

  mcp.registerTool(
    "voice_list_sessions",
    {
      description: "List active realtime voice sessions with exact Rational USD cost (tenant-isolated).",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      if (!isAdmin && !callerTenant) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "TENANT_SCOPE_REQUIRED",
                message:
                  "Non-admin callers must present a tenant-scoped principal to list voice sessions",
              }),
            },
          ],
        };
      }
      const sessions = await rt.listSessions({ tenant_id: isAdmin ? null : callerTenant });
      return {
        content: [{ type: "text" as const, text: JSON.stringify({ sessions }) }],
      };
    },
  );

  mcp.registerTool(
    "voice_get_sla_status",
    {
      description:
        "Inspect p50/p90/p99 E2E & p90 TTFT voice latency, Stage 0 route profile, Kill Switch, and Media Worker telemetry (admin only).",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => {
      if (!isAdmin) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "ADMIN_ROLE_REQUIRED",
                message: "MCP tool voice_get_sla_status requires an authenticated admin principal",
              }),
            },
          ],
        };
      }
      const dash = rt.getVoiceOpsDashboard();
      const slaSnap = dash["sla"] as Record<string, unknown>;
      const kpis = dash["kpis"] as Record<string, unknown>;
      const payload = {
        p50_e2e_ms: slaSnap["p50_e2e_ms"],
        p90_e2e_ms: slaSnap["p90_e2e_ms"],
        p99_e2e_ms: slaSnap["p99_e2e_ms"],
        p90_ttft_ms: slaSnap["p90_ttft_ms"],
        p99_ttft_ms: slaSnap["p99_ttft_ms"],
        p90_ttfa_ms: slaSnap["p90_ttfa_ms"],
        barge_in_p90_ms: slaSnap["barge_in_p90_ms"],
        mute_glitch_rate: slaSnap["mute_glitch_rate"],
        p90_packet_loss_pct: slaSnap["p90_packet_loss_pct"],
        p90_jitter_ms: slaSnap["p90_jitter_ms"],
        stale_discard_rate: slaSnap["stale_discard_rate"],
        avg_cost_per_minute_usd: kpis["avg_cost_per_minute_usd"],
        target_e2e_ms: rt.sla_governor.target_e2e_ms,
        stage_breaches: slaSnap["stage_breaches"],
        auto_shedding_triggers: slaSnap["auto_shedding_triggers"],
        route_profile: routeProfileToDict(getRouteProfile(rt.settings.default_engine_mode)),
        thinking_mode: rt.settings.thinking_mode,
        fast_mode: rt.settings.enable_fast_mode,
        first_turn_heavy_prefetch: rt.settings.enable_first_turn_heavy_prefetch,
        kill_switch: rt.kill_switch.state.level,
        failover_breaker: dash["failover_breaker"],
        batch_qa: dash["batch_qa"],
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
        "Start a regulated outbound hybrid-funnel call (requires verified cryptographic approval_hmac).",
      inputSchema: {
        customer_name: z.string(),
        phone_masked: z.string(),
        human_approved: z.boolean().optional().default(false),
        approval_hmac: z.string().optional(),
        approval_expires_at: z.string().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ customer_name, phone_masked, approval_hmac, approval_expires_at }) => {
      const effectiveTenant = callerTenant ?? (isAdmin ? rt.domain_config.default_tenant_id : null);
      if (!effectiveTenant) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                error: "TENANT_SCOPE_REQUIRED",
                message:
                  "Non-admin callers must present a tenant-scoped principal to start outbound calls",
              }),
            },
          ],
        };
      }
      const approvalCheck = verifyMcpWriteApproval(rt.settings.hitl_hmac_secret, {
        tool_name: "voice_start_outbound_call",
        tenant_id: effectiveTenant,
        canonical_fields: [customer_name, phone_masked],
        approval_hmac,
        approval_expires_at,
      });
      if (!approvalCheck.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                error: approvalCheck.error,
                message: approvalCheck.message,
              }),
            },
          ],
        };
      }
      try {
        const ctx = await rt.createSession({
          tenant_id: effectiveTenant,
          direction: "outbound",
          engine_mode: EngineMode.OUTBOUND_HYBRID_FUNNEL,
        });
        const redactedCustomer = FailClosedPiiRedactor.redact(customer_name);
        const redactedPhone = FailClosedPiiRedactor.redact(phone_masked);
        await rt.dst_store.updateSlots(ctx.session_id, {
          slots: {
            customer_name_redacted: redactedCustomer,
            phone_masked: redactedPhone,
          },
        });
        const opening = ctx.outbound_funnel.openingPrompt();
        return {
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: true,
                session_id: ctx.session_id,
                tenant_id: ctx.tenant_id,
                customer_name: redactedCustomer,
                phone_masked: redactedPhone,
                opening_disclosure: opening.spoken_text,
              }),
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
                error: "OUTBOUND_START_FAILED",
                message: err instanceof Error ? err.message : String(err),
              }),
            },
          ],
        };
      }
    },
  );

  mcp.registerTool(
    "voice_set_kill_switch",
    {
      description:
        "Toggle 3-level voice Kill Switch (requires admin role and verified cryptographic approval_hmac).",
      inputSchema: {
        level: z.string(),
        reason: z.string(),
        human_approved: z.boolean().optional().default(false),
        approval_hmac: z.string().optional(),
        approval_expires_at: z.string().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ level, reason, approval_hmac, approval_expires_at }) => {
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
      const approvalTenant = callerTenant ?? "admin";
      const approvalCheck = verifyMcpWriteApproval(rt.settings.hitl_hmac_secret, {
        tool_name: "voice_set_kill_switch",
        tenant_id: approvalTenant,
        canonical_fields: [level, reason],
        approval_hmac,
        approval_expires_at,
      });
      if (!approvalCheck.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text" as const,
              text: JSON.stringify({
                ok: false,
                status: "approval_required",
                error: approvalCheck.error,
                message: approvalCheck.message,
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
