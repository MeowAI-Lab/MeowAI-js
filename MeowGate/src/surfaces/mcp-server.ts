/**
 * Stateless MCP Server (2026-07-28 Spec: stateless HTTP, structuredContent & zero-stdout Stdio).
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

import {
  FailMode,
  type Principal,
  ProviderName,
  RiskTier,
  createBatchItemRequest,
  createPrincipal,
} from "../domain/models.js";
import { MEOWGATE_VERSION } from "../version.js";
import { MeowGateSidecar } from "./sidecar-sdk.js";

// Critical rules strictly self-contained in first 512 chars to survive client truncation!
export const MCP_INSTRUCTIONS =
  "MeowGate Stateless System-1 Server (0 Agent Loop): use meowgate_route before spawning MeowFlow/MeowHarness, " +
  "meowgate_extract_compliance for 0-LLM invoice/contract checks, meowgate_guard_action for blind-to-tool-output " +
  "approval, and meowgate_judge_output for calibrated evaluation. All tools return strict structuredContent.";

const READONLY_TOOL_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
});

function toolResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

export function normalizeMcpRiskTier(raw: string | undefined): RiskTier {
  const norm = (raw ?? "medium").trim().toLowerCase();
  if (norm === "low") return RiskTier.LOW;
  if (norm === "medium") return RiskTier.MEDIUM;
  if (norm === "high") return RiskTier.HIGH;
  // Fail closed to HIGH for unknown/unrecognized risk tiers (never downgrade "critical" etc. to MEDIUM).
  return RiskTier.HIGH;
}

export function createStatelessMcpServer(
  sidecar: MeowGateSidecar,
  principal?: Principal | null,
): McpServer {
  const mcp = new McpServer(
    { name: "MeowGate", version: MEOWGATE_VERSION },
    { instructions: MCP_INSTRUCTIONS },
  );
  const effectivePrincipal: Principal =
    principal ??
    createPrincipal({
      tenant_id: "tenant_default",
      user_id: "mcp_stdio_local",
      roles: ["engineer"],
      scopes: ["read", "write"],
    });

  mcp.registerTool(
    "meowgate_route",
    {
      description:
        "7-stage deterministic-first Pre-Router deciding DIRECT_ANSWER / MEOWRAG / MEOWFLOW / MEOWHARNESS / HUMAN_REVIEW.",
      inputSchema: {
        text: z.string(),
        mime_type: z.string().optional().default("text/plain"),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ text, mime_type }) => {
      const [dec, tp] = await sidecar.preRoute({
        text,
        principal: effectivePrincipal,
        mimeType: mime_type,
      });
      return toolResult({ traceparent: tp, decision: dec });
    },
  );

  mcp.registerTool(
    "meowgate_extract_compliance",
    {
      description:
        "0-LLM invoice/contract table extraction, arithmetic reconciliation & compiled compliance rule evaluation.",
      inputSchema: {
        document_text: z.string(),
        mime_type: z.string().optional().default("text/plain"),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ document_text, mime_type }) => {
      const [out, tp] = await sidecar.extractAndCheckCompliance({
        documentText: document_text,
        principal: effectivePrincipal,
        mimeType: mime_type,
      });
      return toolResult({ traceparent: tp, ...out });
    },
  );

  mcp.registerTool(
    "meowgate_guard_action",
    {
      description:
        "Auto-Mode blind-to-tool-output gatekeeper reviewing proposed actions strictly against trusted user intent.",
      inputSchema: {
        trusted_user_intent: z.string(),
        proposed_action: z.string(),
        proposed_args: z.record(z.string(), z.unknown()),
        risk_tier: z.string().optional().default("medium"),
        run_id: z.string().min(1).max(128).optional(),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ trusted_user_intent, proposed_action, proposed_args, risk_tier, run_id }) => {
      const rt = normalizeMcpRiskTier(risk_tier);
      const [verdict, tp] = await sidecar.guardActionBlind({
        trustedUserIntent: trusted_user_intent,
        proposedAction: proposed_action,
        proposedArgs: proposed_args,
        principal: effectivePrincipal,
        riskTier: rt,
        failMode: FailMode.CLOSED,
        runId: run_id,
      });
      return toolResult({ traceparent: tp, verdict });
    },
  );

  mcp.registerTool(
    "meowgate_judge_output",
    {
      description:
        "Calibrated cheap judge evaluating candidate output against a rubric with 128-bit nonce fencing and host score recomputation.",
      inputSchema: {
        rubric: z.string(),
        candidate_output: z.string(),
        expected_reference: z.string().nullable().optional(),
        trailing_cache_prefix: z.string().nullable().optional(),
        stop_gate: z.boolean().optional().default(false),
        run_id: z.string().min(1).max(128).optional(),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({
      rubric,
      candidate_output,
      expected_reference,
      trailing_cache_prefix,
      stop_gate,
      run_id,
    }) => {
      const [verdict, tp] = await sidecar.judgeOutput({
        rubric,
        candidateOutput: candidate_output,
        principal: effectivePrincipal,
        expectedReference: expected_reference ?? null,
        trailingCachePrefix: trailing_cache_prefix ?? null,
        stopGate: stop_gate,
        runId: run_id,
      });
      return toolResult({ traceparent: tp, verdict });
    },
  );

  mcp.registerTool(
    "meowgate_batch_cost_advisor",
    {
      description:
        "Compares 50%-discount Offline Batch API vs Prompt-Cached Online Micro-Batch unit cost.",
      inputSchema: {
        item_count: z.number().int(),
        shared_prefix_tokens: z.number().int(),
        per_item_dynamic_tokens: z.number().int(),
        per_item_output_tokens: z.number().int(),
        sla_hours: z.number().optional().default(24.0),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({
      item_count,
      shared_prefix_tokens,
      per_item_dynamic_tokens,
      per_item_output_tokens,
      sla_hours,
    }) => {
      const rec = MeowGateSidecar.adviseBatchVsCached({
        itemCount: item_count,
        sharedPrefixTokens: shared_prefix_tokens,
        perItemDynamicTokens: per_item_dynamic_tokens,
        perItemOutputTokens: per_item_output_tokens,
        slaHours: sla_hours,
      });
      return toolResult({
        recommended_track: rec.recommended_track,
        online_cached_usd: rec.online_cached_usd.toString(),
        offline_batch_usd: rec.offline_batch_usd.toString(),
        reason: rec.reason,
      });
    },
  );

  mcp.registerTool(
    "meowgate_run_pipeline",
    {
      description:
        "End-to-end System-1 pipeline: ingress guard -> 7-stage pre-route -> optional 0-LLM extraction/compliance, decision & cheap judge.",
      inputSchema: {
        text: z.string(),
        mime_type: z.string().optional().default("text/plain"),
        document_text: z.string().nullable().optional(),
        decision_options: z.array(z.string()).nullable().optional(),
        predicate: z.string().nullable().optional(),
        rubric: z.string().nullable().optional(),
        candidate_output: z.string().nullable().optional(),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({
      text,
      mime_type,
      document_text,
      decision_options,
      predicate,
      rubric,
      candidate_output,
    }) => {
      const [report, tp] = await sidecar.runPipeline({
        text,
        principal: effectivePrincipal,
        mimeType: mime_type,
        documentText: document_text ?? null,
        decisionOptions: decision_options ?? null,
        predicate: predicate ?? null,
        rubric: rubric ?? null,
        candidateOutput: candidate_output ?? null,
      });
      return toolResult({ traceparent: tp, report });
    },
  );

  mcp.registerTool(
    "meowgate_guard_ingress",
    {
      description:
        "Deterministic L0 ingress guardrail checking NFKC control tokens, prompt injection, fail-closed PII, and markdown/image exfiltration.",
      inputSchema: {
        text: z.string(),
        fail_mode: z.enum(FailMode).optional().default(FailMode.CLOSED),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ text, fail_mode }) => {
      const [verdict, tp] = await sidecar.guardIngress({
        text,
        principal: effectivePrincipal,
        failMode: fail_mode,
      });
      return toolResult({ traceparent: tp, verdict });
    },
  );

  mcp.registerTool(
    "meowgate_decide",
    {
      description:
        "Calibrated System-1 non-generative choice or predicate (NOUL) decision via logprobs verbalizer & temperature scaling.",
      inputSchema: {
        state_text: z.string(),
        options: z.array(z.string()).nullable().optional(),
        predicate: z.string().nullable().optional(),
        min_confidence: z.number().min(0).max(1).optional(),
        min_margin: z.number().min(0).max(1).optional(),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ state_text, options, predicate, min_confidence, min_margin }) => {
      const [verdict, tp] = await sidecar.decideSystem1({
        stateText: state_text,
        principal: effectivePrincipal,
        options: options ?? null,
        predicate: predicate ?? null,
        minConfidence: min_confidence,
        minMargin: min_margin,
      });
      return toolResult({ traceparent: tp, verdict });
    },
  );

  mcp.registerTool(
    "meowgate_submit_batch",
    {
      description:
        "Submit a 50%-discount offline provider batch job with tenant-scoped isolation.",
      inputSchema: {
        batch_id: z.string(),
        provider: z.enum(ProviderName).optional().default(ProviderName.OPENAI),
        model: z.string().optional().default("fast-mini"),
        system_prompt: z
          .string()
          .optional()
          .default("Classify each enterprise ticket into strict JSON."),
        items: z.array(
          z.object({
            item_id: z.string(),
            payload: z.record(z.string(), z.unknown()),
            priority: z.number().int().min(0).max(2).optional().default(2),
          }),
        ),
      },
      annotations: { readOnlyHint: false, destructiveHint: false },
    },
    async ({ batch_id, provider, model, system_prompt, items }) => {
      const reqItems = items.map((it) => createBatchItemRequest(it));
      const record = await sidecar.submitOfflineBatch({
        provider,
        batchId: batch_id,
        model,
        items: reqItems,
        systemPrompt: system_prompt,
        tenantId: effectivePrincipal.tenant_id,
      });
      return toolResult({ batch: record });
    },
  );

  mcp.registerTool(
    "meowgate_get_batch_results",
    {
      description:
        "Fetch status and completed item results for a tenant-owned offline provider batch job.",
      inputSchema: {
        batch_id: z.string(),
        provider: z.enum(ProviderName).optional().default(ProviderName.OPENAI),
      },
      annotations: READONLY_TOOL_ANNOTATIONS,
    },
    async ({ batch_id, provider }) => {
      const status = await sidecar.getOfflineBatchStatus({
        provider,
        batchId: batch_id,
        tenantId: effectivePrincipal.tenant_id,
      });
      const results = await sidecar.getOfflineBatchResults({
        provider,
        batchId: batch_id,
        tenantId: effectivePrincipal.tenant_id,
      });
      return toolResult({ batch: status, results });
    },
  );

  return mcp;
}
