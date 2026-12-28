/**
 * Standard MCP Server (Streamable HTTP /mcp + Stdio with zero stdout pollution).
 * Exposes 14 dual-mode tools (control plane + atomic vehicles).
 * NEVER exposes host-only `check_inbox`, `remove_worktree`, or `codeact`.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import type { RewindMode } from "../core/session.js";
import { PermissionMode, PermissionTier, Principal } from "../domain/models.js";
import { VERSION } from "../version.js";
import type { MeowHarnessService, ResumeDecision } from "./service.js";

export const HARNESS_MCP_TOOL_NAMES = [
  "harness_list_sessions",
  "harness_start_run",
  "harness_get_run",
  "harness_resume_run",
  "harness_steer_run",
  "harness_abort_run",
  "harness_rewind_session",
  "harness_list_components",
  "harness_policy_check",
  "harness_verify_workspace",
  "harness_compact_context",
  "harness_list_skills",
  "harness_activate_skill",
  "harness_repo_map",
  "harness_component_garden",
  "harness_component_budget_estimate",
  "harness_component_browser_check",
  "harness_component_browser_ax_truncate",
  "harness_component_browser_crop",
] as const;

export function resolveStdioPrincipal(envVars: NodeJS.ProcessEnv = process.env): Principal {
  const tenantId = (envVars["MEOWHARNESS_STDIO_TENANT_ID"] ?? "").trim() || "tenant_default";
  const userId = (envVars["MEOWHARNESS_STDIO_USER_ID"] ?? "").trim() || "mcp_caller";
  const rawRoles = (envVars["MEOWHARNESS_STDIO_ROLES"] ?? "").trim();
  const roles = rawRoles
    ? rawRoles
        .split(",")
        .map((r) => r.trim())
        .filter(Boolean)
    : ["engineer"];
  return new Principal({
    tenant_id: tenantId,
    user_id: userId,
    roles: roles.length > 0 ? roles : ["engineer"],
    scopes: ["read", "write"],
  });
}

export function buildMcpServer(
  service: MeowHarnessService,
  options: { defaultPrincipal?: Principal | null } = {},
): McpServer {
  const principal = options.defaultPrincipal ?? resolveStdioPrincipal();

  const mcp = new McpServer(
    { name: "meowharness", version: VERSION },
    {
      instructions:
        "MeowHarness Pure-Harness Dual-Mode MCP Server (19 governed run-control, atomic vehicle & browser-slot tools).",
    },
  );

  const jsonReply = (payload: unknown) => ({
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
  });

  mcp.registerTool(
    "harness_list_sessions",
    {
      description: "List tenant-scoped harness sessions.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => jsonReply(service.listSessions({ principal })),
  );

  mcp.registerTool(
    "harness_start_run",
    {
      description: "Trigger a PlanMode or governed harness run.",
      inputSchema: {
        prompt: z.string(),
        session_id: z.string().nullable().optional(),
        mode: z.enum(PermissionMode).optional().default(PermissionMode.PLAN),
        max_steps: z.number().int().min(1).max(64).optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ prompt, session_id, mode, max_steps }) =>
      jsonReply(
        await service.astartRun({
          principal,
          prompt,
          sessionId: session_id ?? null,
          mode,
          ...(max_steps !== undefined ? { maxSteps: max_steps } : {}),
        }),
      ),
  );

  mcp.registerTool(
    "harness_get_run",
    {
      description: "Fetch status and output of a tenant-scoped harness run.",
      inputSchema: { run_id: z.string() },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ run_id }) => jsonReply(service.getRun({ principal, runId: run_id })),
  );

  mcp.registerTool(
    "harness_resume_run",
    {
      description: "Resume a paused requires_action run with approve/reject/respond/edit_and_approve.",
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
        action_digest: z.string().nullable().optional(),
        edited_args: z.record(z.string(), z.unknown()).nullable().optional(),
        edited_arguments: z.record(z.string(), z.unknown()).nullable().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({
      run_id,
      ticket_id,
      decision,
      reason,
      response_text,
      action_digest,
      edited_args,
      edited_arguments,
    }) =>
      jsonReply(
        await service.resumeRun({
          principal,
          runId: run_id,
          ticketId: ticket_id,
          decision: decision as ResumeDecision,
          reason,
          responseText: response_text ?? null,
          actionDigest: action_digest ?? null,
          editedArgs: edited_args ?? edited_arguments ?? null,
        }),
      ),
  );

  mcp.registerTool(
    "harness_steer_run",
    {
      description: "Inject a mid-reasoning steering instruction into a run.",
      inputSchema: { run_id: z.string(), instruction: z.string() },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ run_id, instruction }) =>
      jsonReply(service.steer({ principal, runId: run_id, text: instruction })),
  );

  mcp.registerTool(
    "harness_abort_run",
    {
      description: "Abort a running or paused harness run.",
      inputSchema: { run_id: z.string() },
      annotations: { readOnlyHint: false, destructiveHint: true },
    },
    async ({ run_id }) => jsonReply(service.abort({ principal, runId: run_id })),
  );

  mcp.registerTool(
    "harness_rewind_session",
    {
      description: "Rewind a session using code_only, conversation_only, both, or summarize_from.",
      inputSchema: {
        session_id: z.string(),
        mode: z.enum(["code_only", "conversation_only", "both", "summarize_from"]),
        target_message_id: z.string().nullable().optional(),
        checkpoint_id: z.string().nullable().optional(),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ session_id, mode, target_message_id, checkpoint_id }) =>
      jsonReply(
        await service.arewindSession({
          principal,
          sessionId: session_id,
          mode: mode as RewindMode,
          targetMessageId: target_message_id ?? null,
          checkpointId: checkpoint_id ?? null,
        }),
      ),
  );

  mcp.registerTool(
    "harness_list_components",
    {
      description: "List available atomic harness vehicles and registered tools.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => jsonReply(service.listComponents()),
  );

  mcp.registerTool(
    "harness_policy_check",
    {
      description: "Evaluate GovernancePolicyEngine and ShellAstGuard for a candidate tool call.",
      inputSchema: {
        tool_name: z.string(),
        arguments: z.record(z.string(), z.unknown()).optional().default({}),
        permission_tier: z.enum(PermissionTier).optional(),
        mutates_workspace: z.boolean().optional().default(false),
        mode: z.enum(PermissionMode).optional().default(PermissionMode.DEFAULT),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ tool_name, arguments: args, permission_tier, mutates_workspace, mode }) =>
      jsonReply(
        await service.componentPolicyCheck({
          principal,
          toolName: tool_name,
          arguments: args,
          permissionTier: permission_tier,
          mutatesWorkspace: mutates_workspace,
          mode,
        }),
      ),
  );

  mcp.registerTool(
    "harness_verify_workspace",
    {
      description: "Run external MultiStageStopVerifier against the current workspace.",
      inputSchema: {
        workspace_mutated: z.boolean().optional().default(true),
        check_doc_gardening: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ workspace_mutated, check_doc_gardening }) =>
      jsonReply(
        await service.componentVerify({
          workspaceMutated: workspace_mutated,
          checkDocGardening: check_doc_gardening,
        }),
      ),
  );

  mcp.registerTool(
    "harness_compact_context",
    {
      description: "Run ContextCompactionEngine sidecar/closure compaction on a message list.",
      inputSchema: {
        messages: z.array(
          z.object({
            role: z.string(),
            content: z.string(),
            message_id: z.string().optional(),
            pinned: z.boolean().optional(),
          }),
        ),
        target_count: z.number().int().min(2).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ messages, target_count }) =>
      jsonReply(service.componentCompact({ messages, targetCount: target_count })),
  );

  mcp.registerTool(
    "harness_list_skills",
    {
      description: "List Level-1 progressive SKILL.md index from the workspace skills catalog.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => jsonReply(service.componentListSkills()),
  );

  mcp.registerTool(
    "harness_activate_skill",
    {
      description: "Activate a Level-2 SKILL.md instruction package by name.",
      inputSchema: { name: z.string() },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ name }) =>
      jsonReply(service.componentActivateSkill({ name, tenantId: principal.tenant_id })),
  );

  mcp.registerTool(
    "harness_repo_map",
    {
      description: "Generate zero-vector-DB AST PageRank RepoMap for the configured workspace.",
      inputSchema: {
        max_map_tokens: z.number().int().min(128).max(8192).optional().default(1024),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ max_map_tokens }) =>
      jsonReply(service.componentRepoMap({ maxMapTokens: max_map_tokens })),
  );

  mcp.registerTool(
    "harness_component_garden",
    {
      description: "Run entropy doc-gardening check against the configured workspace.",
      inputSchema: {},
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async () => jsonReply(service.componentDocGardening()),
  );

  mcp.registerTool(
    "harness_component_budget_estimate",
    {
      description: "Estimate exact Rational USD cost for a candidate model and token profile (Vehicle 7).",
      inputSchema: {
        model: z.string().min(1),
        input_tokens: z.number().int().min(0).optional().default(0),
        output_tokens: z.number().int().min(0).optional().default(0),
        cache_read_tokens: z.number().int().min(0).optional().default(0),
        cache_write_tokens: z.number().int().min(0).optional().default(0),
        is_batch: z.boolean().optional().default(false),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({
      model,
      input_tokens,
      output_tokens,
      cache_read_tokens,
      cache_write_tokens,
      is_batch,
    }) =>
      jsonReply(
        service.componentBudgetEstimate({
          model,
          inputTokens: input_tokens,
          outputTokens: output_tokens,
          cacheReadTokens: cache_read_tokens,
          cacheWriteTokens: cache_write_tokens,
          isBatch: is_batch,
        }),
      ),
  );

  mcp.registerTool(
    "harness_component_browser_check",
    {
      description: "Check a URL against the independent Dual CDP domain guard and soft-block markers.",
      inputSchema: {
        url: z.string().min(1),
        allowed_domains: z.array(z.string()).nullable().optional(),
        html_or_text: z.string().nullable().optional(),
        status_code: z.number().int().min(100).max(599).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ url, allowed_domains, html_or_text, status_code }) =>
      jsonReply(
        service.componentBrowserCheckUrl({
          url,
          allowedDomains: allowed_domains ?? null,
          htmlOrText: html_or_text ?? null,
          statusCode: status_code,
        }),
      ),
  );

  mcp.registerTool(
    "harness_component_browser_ax_truncate",
    {
      description: "Truncate Accessibility Tree (AXTree) lines with 80/20 head/tail preservation.",
      inputSchema: {
        lines: z.array(z.string()),
        max_lines: z.number().int().min(1).max(10_000).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({ lines, max_lines }) =>
      jsonReply(service.componentBrowserAxTruncate({ lines, maxLines: max_lines })),
  );

  mcp.registerTool(
    "harness_component_browser_crop",
    {
      description: "Validate and map absolute-pixel (or server-prescale) crop coordinates.",
      inputSchema: {
        image_width: z.number().int().min(1),
        image_height: z.number().int().min(1),
        x1: z.number().int(),
        y1: z.number().int(),
        x2: z.number().int(),
        y2: z.number().int(),
        prescale: z.boolean().optional().default(false),
        max_edge: z.number().int().min(1).optional(),
        max_tokens: z.number().int().min(1).optional(),
        patch_size: z.number().int().min(1).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false },
    },
    async ({
      image_width,
      image_height,
      x1,
      y1,
      x2,
      y2,
      prescale,
      max_edge,
      max_tokens,
      patch_size,
    }) =>
      jsonReply(
        service.componentBrowserCrop({
          imageWidth: image_width,
          imageHeight: image_height,
          x1,
          y1,
          x2,
          y2,
          prescale,
          maxEdge: max_edge,
          maxTokens: max_tokens,
          patchSize: patch_size,
        }),
      ),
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
