/**
 * Standard MCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { PolicyDeniedError } from "../domain/errors.js";
import { PermissionTier, Principal, createMessage } from "../domain/models.js";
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
        workflow_name: z.string().nullable().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ query, session_id, workflow_name }) => {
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
        workflowName: workflow_name ?? null,
      });
      return {
        content: [{ type: "text" as const, text: JSON.stringify(rec) }],
      };
    },
  );

  mcp.registerTool(
    "flow_list_workflows",
    {
      description: "List registered deterministic StateGraph workflows available to start.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => ({
      content: [{ type: "text" as const, text: JSON.stringify({ workflows: service.listWorkflows() }) }],
    }),
  );

  mcp.registerTool(
    "flow_resume_run",
    {
      description: "Resume an interrupted MeowFlow HITL workflow run with an explicit approval decision.",
      inputSchema: {
        run_id: z.string(),
        ticket_id: z.string(),
        decision: z.enum([
          "approve",
          "approved",
          "edit_and_approve",
          "reject",
          "rejected",
          "respond",
        ]),
        reason: z.string().optional().default(""),
        response_text: z.string().nullable().optional(),
        edited_args: z.record(z.string(), z.unknown()).nullable().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ run_id, ticket_id, decision, reason, response_text, edited_args }) => {
      const rec = await service.aresumeRun({
        principal,
        runId: run_id,
        ticketId: ticket_id,
        decision,
        reason,
        responseText: response_text ?? null,
        editedArgs: edited_args ?? null,
      });
      return { content: [{ type: "text" as const, text: JSON.stringify(rec) }] };
    },
  );

  mcp.registerTool(
    "flow_steer_run",
    {
      description: "Enqueue a live steer instruction into a running or interrupted MeowFlow run.",
      inputSchema: { run_id: z.string(), instruction: z.string() },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ run_id, instruction }) => {
      const rec = service.steerRun({ principal, runId: run_id, instruction });
      return { content: [{ type: "text" as const, text: JSON.stringify(rec) }] };
    },
  );

  mcp.registerTool(
    "flow_abort_run",
    {
      description: "Abort a running or interrupted MeowFlow run.",
      inputSchema: { run_id: z.string() },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ run_id }) => {
      const rec = service.abortRun({ principal, runId: run_id });
      return { content: [{ type: "text" as const, text: JSON.stringify(rec) }] };
    },
  );

  mcp.registerTool(
    "flow_component_guard",
    {
      description: "Atomic Slot-3 SecurityGuardrail check (NFKC, prompt injection, fail-closed PII, secret scrub).",
      inputSchema: { text: z.string() },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ text }) => {
      const res = await service.componentGuard({ text, principal });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerTool(
    "flow_component_policy_check",
    {
      description: "Atomic Slot-6 PolicyAuthz check (Shell AST, protected paths, RBAC/scope & trust ladder).",
      inputSchema: {
        tool_name: z.string(),
        arguments: z.record(z.string(), z.unknown()).optional().default({}),
        permission_tier: z.enum(PermissionTier).optional().default(PermissionTier.L1_REVERSIBLE_WRITE),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ tool_name, arguments: toolArgs, permission_tier }) => {
      const res = await service.componentPolicyCheck({
        toolName: tool_name,
        arguments: toolArgs,
        permissionTier: permission_tier,
        principal,
      });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerTool(
    "flow_component_compact",
    {
      description: "Atomic Slot-4 ContextCompaction check projecting tool-pair closure and token estimate.",
      inputSchema: {
        messages: z.array(
          z.object({
            role: z.enum(["system", "developer", "user", "assistant", "tool"]),
            content: z.string(),
            pinned: z.boolean().optional(),
          }),
        ),
        target_messages: z.number().int().min(1).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ messages, target_messages }) => {
      const built = messages.map((m, i) =>
        createMessage({
          message_id: `mcp_m_${i}`,
          role: m.role,
          content: m.content,
          pinned: m.pinned ?? false,
        }),
      );
      const res = service.componentCompact({ messages: built, targetMessages: target_messages });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerTool(
    "flow_component_route",
    {
      description: "Atomic Slot-5 SevenTierModelRouter routing decision for a query.",
      inputSchema: { query: z.string() },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ query }) => {
      const res = service.componentRoute({ query });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerTool(
    "flow_component_budget_estimate",
    {
      description:
        "Atomic Slot-2 Exact Rational worst-case USD budget estimation aligned with REST /v1/components/budget-estimate.",
      inputSchema: {
        model: z.string(),
        estimated_input_tokens: z.number().int().min(0),
        max_output_tokens: z.number().int().min(0),
        is_batch: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ model, estimated_input_tokens, max_output_tokens, is_batch }) => {
      const res = service.componentBudgetEstimate({
        model,
        estimatedInputTokens: estimated_input_tokens,
        maxOutputTokens: max_output_tokens,
        isBatch: is_batch,
      });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerTool(
    "flow_component_verify",
    {
      description: "Atomic Slot-7 StructuredVerifier check for JSON keys and required substrings.",
      inputSchema: {
        text: z.string(),
        expected_keys: z.array(z.string()).optional(),
        required_substrings: z.array(z.string()).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ text, expected_keys, required_substrings }) => {
      const res = service.componentVerify({
        text,
        expectedKeys: expected_keys,
        requiredSubstrings: required_substrings,
      });
      return { content: [{ type: "text" as const, text: JSON.stringify(res) }] };
    },
  );

  mcp.registerResource(
    "flow_status",
    "flow://status",
    {
      description: "MeowFlow service status, kill switch level, and A2A agent card.",
      mimeType: "application/json",
    },
    async () => {
      if (
        !principal.scopes.includes("read") &&
        !principal.scopes.includes("admin") &&
        !principal.roles.includes("admin")
      ) {
        throw new PolicyDeniedError("Read scope required for flow://status.", {
          ruleId: "OAUTH_INSUFFICIENT_SCOPE",
        });
      }
      return {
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
      };
    },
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
