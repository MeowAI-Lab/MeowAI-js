/**
 * Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & MCP Server.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  BearerAuthError,
  type ChatCompletionResult,
  DegradationLevel,
  type FeedbackKind,
  type HttpTransportHandler,
  type ModelAdapterProtocol,
  type OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  PrCiResumeForbiddenError,
  type ReleaseBundle,
  SqliteTombstoneRecordStore,
  type StandardKillSwitchLevel,
  ToolArgumentValidator,
  type TraceFeedbackRecord,
  TraceFeedbackStore,
  type TrajectoryStepRecord,
  VendorAdapterConfig,
  assertNoPrincipalSpoofing,
  assertPrCiFreshSession,
  assertProductionDurableStore,
  createModelAdapter,
  createReleaseBundle,
  exportTrajectoryJsonl,
  exportTrajectoryReplayHtml,
  isDevEnvironment,
  isStickyCanaryTenant as coreIsStickyCanaryTenant,
  resolveDefaultSkillsDir,
  resolveVendorAdapterProvider,
  timingSafeEqualStr,
  validateProductionSecret,
  verifySignedBearerToken,
} from "@meowai/core";

import { HarnessSettings } from "../config.js";
import { AlwaysOnDaemon } from "../core/daemon.js";
import { dispatchGovernedTool } from "../core/dispatch.js";
import { PureHarnessLoop } from "../core/loop.js";
import { FourModeRewindController, type RewindMode } from "../core/session.js";
import {
  PolicyDeniedError,
  RunConflictError,
  ToolResultEnvelope,
  type ToolResultEnvelopeInput,
} from "../domain/errors.js";
import {
  ConfidentialityLabel,
  IntegrityLabel,
  type Message,
  type MessageRole,
  type ModelResponse,
  PermissionMode,
  PermissionTier,
  Principal,
  type ReasoningBlock,
  type RunEvent,
  StopReason,
  TaintLabels,
  type ToolCall,
  UsageMetrics,
  createMessage,
  createModelResponse,
  createReasoningBlock,
  createRunEvent,
  createToolCall,
  createToolResult,
} from "../domain/models.js";
import { type ClockPort, DeterministicEnv, SystemClock, sha256Hex } from "../domain/ports.js";
import {
  type LLMGenerateOptions,
  type LLMProviderProtocol,
  type ToolProtocol,
  ToolSpec,
  type VerifierProtocol,
} from "../domain/protocols.js";
import {
  ContextCompactionEngine,
  projectToolPairClosure,
} from "../vehicles/context/compaction.js";
import {
  type DocGardeningReport,
  runEntropyDocGardeningCheck,
} from "../vehicles/extensibility/scaffolding.js";
import { SkillCatalog } from "../vehicles/extensibility/skills-mcp-rag.js";
import { FidesGuard } from "../vehicles/governance/fides-and-pii.js";
import { HookEngine, PlanModeController } from "../vehicles/governance/hooks-and-plan.js";
import {
  GovernancePolicyEngine,
  type KillSwitchLevel,
  PolicyAction,
  RuntimeControlPlane,
  type SignedReceipt,
} from "../vehicles/governance/policy-and-receipts.js";
import { OTelGenAIRecorder } from "../vehicles/observability/otel.js";
import {
  DoomLoopDetector,
  ModelPricingRegistry,
  PerRunBudgetController,
  ToolCircuitBreaker,
} from "../vehicles/resilience/budget-and-gateway.js";
import {
  HarborIsolatedVerifier,
  MultiStageStopVerifier,
} from "../vehicles/verifier/harbor-runner.js";
import {
  RepoMapBuilder,
  WorkspaceCheckpointer,
} from "../vehicles/workspace/fs-and-repomap.js";
import { VERSION } from "../version.js";
import {
  type BrowserBackendProtocol,
  BrowserSlotTool,
  DualCdpDomainGuard,
  cropAbsolutePixelBox,
  cropWithServerPrescale,
  isRealBrowserSuccess,
  truncateAxTree8020,
} from "./browser-slot.js";

export interface SessionView {
  readonly session_id: string;
  readonly tenant_id: string;
  readonly user_id: string;
  title: string;
  mode: PermissionMode;
  tags: string[];
  messages: Message[];
}

export type RunStatus = "running" | "requires_action" | "completed" | "aborted" | "failed";

export interface RunView {
  readonly run_id: string;
  readonly session_id: string;
  readonly tenant_id: string;
  readonly initiator_user_id?: string | null;
  status: RunStatus;
  answer: string;
  steers: string[];
  steps_used: number;
  verifier_status: string | null;
  pending_ticket_id?: string | null;
  pending_action_digest?: string | null;
  trace_id?: string;
  traceparent?: string;
}

export interface ResumeRunView extends RunView {
  readonly final_output: string;
  readonly ticket_id: string;
}

interface PendingApprovalTicket {
  readonly ticket_id: string;
  readonly run_id: string;
  readonly tenant_id: string;
  readonly initiator_user_id: string;
  readonly tool_name: string;
  readonly call_id?: string | null;
  readonly tool_arguments?: Record<string, unknown>;
  readonly action_digest: string;
  readonly expires_at_utc?: Date | null;
  resolved: boolean;
}

const SAFE_TICKET_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function deserializeSessionTaint(raw: unknown): TaintLabels {
  if (!raw || typeof raw !== "object") return new TaintLabels();
  const obj = raw as Record<string, unknown>;
  return new TaintLabels({
    integrity: (obj["integrity"] as IntegrityLabel | undefined) ?? IntegrityLabel.TRUSTED,
    confidentiality:
      (obj["confidentiality"] as ConfidentialityLabel | undefined) ?? ConfidentialityLabel.PUBLIC,
    source: typeof obj["source"] === "string" ? obj["source"] : "system",
  });
}

export function serializeSessionView(s: SessionView): string {
  return JSON.stringify({
    session_id: s.session_id,
    tenant_id: s.tenant_id,
    user_id: s.user_id,
    title: s.title,
    mode: s.mode,
    tags: s.tags,
    messages: s.messages.map((m) => ({
      message_id: m.message_id,
      role: m.role,
      content: m.content,
      reasoning_blocks: m.reasoning_blocks.map((b) => ({ ...b })),
      tool_calls: m.tool_calls.map((tc) => ({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.arguments,
      })),
      tool_result: m.tool_result
        ? {
            call_id: m.tool_result.call_id,
            tool_name: m.tool_result.tool_name,
            envelope: m.tool_result.envelope.toJSON(),
            is_error: m.tool_result.is_error,
            taint: m.tool_result.taint.toJSON(),
          }
        : null,
      taint: m.taint.toJSON(),
      pinned: m.pinned,
    })),
  });
}

export function deserializeSessionView(rawJson: string): SessionView {
  const raw = JSON.parse(rawJson) as Record<string, unknown>;
  const rawMsgs = Array.isArray(raw["messages"]) ? raw["messages"] : [];
  const messages: Message[] = rawMsgs.map((item) => {
    const obj = item as Record<string, unknown>;
    const rbRaw = Array.isArray(obj["reasoning_blocks"]) ? obj["reasoning_blocks"] : [];
    const reasoningBlocks: ReasoningBlock[] = rbRaw.map((r) =>
      createReasoningBlock(r as Partial<ReasoningBlock>),
    );
    const tcRaw = Array.isArray(obj["tool_calls"]) ? obj["tool_calls"] : [];
    const toolCalls: ToolCall[] = tcRaw.map((c) => {
      const cObj = c as Record<string, unknown>;
      return createToolCall({
        call_id: String(cObj["call_id"]),
        name: String(cObj["name"]),
        arguments: (cObj["arguments"] as Record<string, unknown> | undefined) ?? {},
      });
    });
    const trRaw = obj["tool_result"] as Record<string, unknown> | null | undefined;
    const toolResult = trRaw
      ? createToolResult({
          call_id: String(trRaw["call_id"]),
          tool_name: String(trRaw["tool_name"]),
          envelope: new ToolResultEnvelope(trRaw["envelope"] as ToolResultEnvelopeInput),
          is_error: Boolean(trRaw["is_error"]),
          taint: deserializeSessionTaint(trRaw["taint"]),
        })
      : null;

    return createMessage({
      message_id: String(obj["message_id"]),
      role: String(obj["role"]) as MessageRole,
      content: typeof obj["content"] === "string" ? obj["content"] : "",
      reasoning_blocks: reasoningBlocks,
      tool_calls: toolCalls,
      tool_result: toolResult,
      taint: deserializeSessionTaint(obj["taint"]),
      pinned: Boolean(obj["pinned"]),
    });
  });
  return {
    session_id: String(raw["session_id"]),
    tenant_id: String(raw["tenant_id"]),
    user_id: String(raw["user_id"]),
    title: String(raw["title"]),
    mode: (raw["mode"] as PermissionMode | undefined) ?? PermissionMode.DEFAULT,
    tags: Array.isArray(raw["tags"]) ? raw["tags"].map((t) => String(t)) : [],
    messages,
  };
}

function serializeRunEvent(ev: RunEvent): string {
  return JSON.stringify({
    seq: ev.seq,
    run_id: ev.run_id,
    event_type: ev.event_type,
    timestamp_utc: ev.timestamp_utc.toISOString(),
    payload: ev.payload,
  });
}

function deserializeRunEvent(rawJson: string): RunEvent {
  const raw = JSON.parse(rawJson) as Record<string, unknown>;
  return createRunEvent({
    seq: Number(raw["seq"]),
    run_id: String(raw["run_id"]),
    event_type: String(raw["event_type"]),
    timestamp_utc: new Date(String(raw["timestamp_utc"])),
    payload:
      raw["payload"] && typeof raw["payload"] === "object"
        ? { ...(raw["payload"] as Record<string, unknown>) }
        : {},
  });
}

function cloneSession(s: SessionView): SessionView {
  return {
    session_id: s.session_id,
    tenant_id: s.tenant_id,
    user_id: s.user_id,
    title: s.title,
    mode: s.mode,
    tags: [...s.tags],
    messages: [...s.messages],
  };
}

function cloneRun(r: RunView): RunView {
  return {
    run_id: r.run_id,
    session_id: r.session_id,
    tenant_id: r.tenant_id,
    initiator_user_id: r.initiator_user_id ?? null,
    status: r.status,
    answer: r.answer,
    steers: [...r.steers],
    steps_used: r.steps_used,
    verifier_status: r.verifier_status,
    pending_ticket_id: r.pending_ticket_id ?? null,
    pending_action_digest: r.pending_action_digest ?? null,
    ...(r.trace_id !== undefined ? { trace_id: r.trace_id } : {}),
    ...(r.traceparent !== undefined ? { traceparent: r.traceparent } : {}),
  };
}

/**
 * Domain-neutral read-only diagnostic tool exercised by the default PureHarnessLoop.
 */
class WorkspaceProbeTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "workspace_status",
    description: "Inspect current read-only harness mode and runtime health.",
    permission_tier: PermissionTier.L0_READ,
    mutates_workspace: false,
  });

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    return ToolResultEnvelope.success({
      tenant_id: options.principal.tenant_id,
      query_echo: String(options.arguments["topic"] ?? "status"),
      status: "ready",
    });
  }
}

export interface OpenAICompatibleAdapterLike {
  complete: OpenAICompatibleChatAdapter["complete"];
  aclose?: () => Promise<void>;
}

const SYNTHETIC_MODEL_ALIASES: ReadonlySet<string> = new Set([
  "plan-reasoner",
  "act-coder",
  "frontier-default",
  "fallback-frontier",
  "small-default",
  "system1-jev",
]);

const RESERVED_OPENAI_BODY_KEYS: ReadonlySet<string> = new Set([
  "model",
  "messages",
  "tools",
  "tool_choice",
  "stream",
  "temperature",
  "max_tokens",
]);

/**
 * Real OpenAI-compatible LLMProviderProtocol adapter backed by @meowai/core.
 */
export class OpenAICompatibleHarnessLLM implements LLMProviderProtocol {
  public readonly provider_name: string;
  private readonly cfg: OpenAICompatibleConfig;
  private readonly legacyAdapter: OpenAICompatibleAdapterLike | null;
  private readonly unifiedAdapter: ModelAdapterProtocol | null;

  public constructor(
    configOrOptions?:
      | OpenAICompatibleConfig
      | VendorAdapterConfig
      | {
          config?: OpenAICompatibleConfig | VendorAdapterConfig | null;
          adapter?: OpenAICompatibleAdapterLike | null;
          unifiedAdapter?: ModelAdapterProtocol | null;
          provider?: string | null;
          transport?: HttpTransportHandler | null;
        }
      | null,
  ) {
    if (configOrOptions instanceof OpenAICompatibleConfig) {
      this.cfg = configOrOptions;
      const prov =
        configOrOptions instanceof VendorAdapterConfig
          ? configOrOptions.provider
          : "openai_compat";
      this.provider_name = prov === "openai_compat" ? "openai" : prov;
      this.legacyAdapter = null;
      this.unifiedAdapter = createModelAdapter(prov, this.cfg);
    } else if (configOrOptions?.adapter) {
      this.cfg = configOrOptions.config ?? OpenAICompatibleConfig.fromEnv();
      this.provider_name = configOrOptions.provider ?? "openai";
      this.legacyAdapter = configOrOptions.adapter;
      this.unifiedAdapter = null;
    } else {
      const explicitProv =
        configOrOptions?.provider ??
        (configOrOptions?.config instanceof VendorAdapterConfig
          ? configOrOptions.config.provider
          : null) ??
        resolveVendorAdapterProvider();
      const resolvedProv = explicitProv === "scripted" ? "openai_compat" : explicitProv;
      this.provider_name = resolvedProv === "openai_compat" ? "openai" : resolvedProv;
      this.cfg =
        configOrOptions?.config ?? VendorAdapterConfig.fromEnv({ provider: resolvedProv });
      this.legacyAdapter = null;
      this.unifiedAdapter =
        configOrOptions?.unifiedAdapter ??
        createModelAdapter(resolvedProv, this.cfg, { transport: configOrOptions?.transport ?? null });
    }
  }

  public get configured_model(): string {
    return this.cfg.model;
  }

  public async aclose(): Promise<void> {
    if (this.unifiedAdapter) {
      await this.unifiedAdapter.aclose();
    } else if (this.legacyAdapter && typeof this.legacyAdapter.aclose === "function") {
      await this.legacyAdapter.aclose();
    }
  }

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    let chars = 0;
    for (const m of options.messages) chars += m.content.length;
    return Math.max(1, Math.floor(chars / 4));
  }

  public async generate(options: LLMGenerateOptions): Promise<ModelResponse> {
    const rawModel = (options.model ?? "").trim();
    const resolvedModel =
      !rawModel || SYNTHETIC_MODEL_ALIASES.has(rawModel) ? this.cfg.model : rawModel;

    const safeExtra: Record<string, unknown> = {};
    const rawProviderOptions = options.metadata?.["provider_options"];
    if (
      rawProviderOptions &&
      typeof rawProviderOptions === "object" &&
      !Array.isArray(rawProviderOptions)
    ) {
      for (const [k, v] of Object.entries(rawProviderOptions as Record<string, unknown>)) {
        if (!RESERVED_OPENAI_BODY_KEYS.has(k) && v !== undefined) {
          safeExtra[k] = v;
        }
      }
    }

    let res: ChatCompletionResult;
    if (this.unifiedAdapter) {
      const unifiedMsgs = options.messages.map((m) => ({
        role: m.role,
        content: m.content,
        tool_calls: m.tool_calls.map((tc) => ({
          call_id: tc.call_id,
          name: tc.name,
          arguments: { ...tc.arguments },
          raw_arguments: null,
          malformed_json: false,
          repaired_json: false,
        })),
        tool_call_id: m.tool_result?.call_id ?? null,
        tool_name: m.tool_result?.tool_name ?? null,
        is_error: m.tool_result?.is_error ?? false,
        tool_references: m.tool_result?.envelope.tool_references ?? [],
        reasoning_blocks: m.reasoning_blocks.map((b) => ({
          provider: b.provider,
          kind: (b.redacted
            ? "redacted_thinking"
            : b.encrypted_content
              ? "encrypted_content"
              : "thinking") as "redacted_thinking" | "encrypted_content" | "thinking",
          text: b.text,
          signature: b.signature,
          encrypted_content: b.encrypted_content,
          redacted: b.redacted,
        })),
      }));
      const toolDefs = (options.tools ?? []).map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.input_schema,
        strict: t.strict,
        defer_loading: t.defer_loading,
      }));
      res = await this.unifiedAdapter.completeUnified({
        messages: unifiedMsgs,
        model: resolvedModel,
        tools: toolDefs,
        allowed_tools: options.allowedTools ?? null,
        tool_choice: toolDefs.length > 0 ? (options.toolChoice ?? "auto") : null,
        temperature: options.temperature !== undefined ? options.temperature : 0.0,
        max_tokens: options.maxTokens ?? 1024,
        provider_options: safeExtra,
        enforce_no_prefill: false,
      });
    } else {
      const wireMsgs: Array<Record<string, unknown>> = [];
      for (const m of options.messages) {
        const wm: Record<string, unknown> = { role: m.role, content: m.content };
        if (m.role === "assistant" && m.tool_calls.length > 0) {
          wm["tool_calls"] = m.tool_calls.map((tc) => ({
            id: tc.call_id,
            type: "function",
            function: {
              name: tc.name,
              arguments: JSON.stringify(tc.arguments),
            },
          }));
        }
        if (m.role === "tool" && m.tool_result !== null) {
          wm["tool_call_id"] = m.tool_result.call_id;
          wm["name"] = m.tool_result.tool_name;
        }
        const sameBlocks = m.reasoning_blocks.filter(
          (b) => b.provider === "openai" || b.provider === "openai_compat" || b.provider === "generic",
        );
        if (sameBlocks.length > 0) {
          const texts = sameBlocks.filter((b) => b.text).map((b) => b.text);
          if (texts.length > 0) wm["reasoning_content"] = texts.join("\n");
          const sig = sameBlocks.find((b) => b.signature)?.signature;
          if (sig) wm["thought_signature"] = sig;
        }
        wireMsgs.push(wm);
      }

      const allowedSet = options.allowedTools ? new Set(options.allowedTools) : null;
      const tools = (options.tools ?? []).filter((t) => !allowedSet || allowedSet.has(t.name));
      const wireTools = tools.map((t) => ({
        type: "function",
        function: {
          name: t.name,
          description: t.description,
          parameters: t.input_schema,
          strict: t.strict,
        },
      }));
      res = await this.legacyAdapter!.complete(wireMsgs, {
        model: resolvedModel,
        tools: wireTools.length > 0 ? wireTools : null,
        toolChoice: wireTools.length > 0 ? (options.toolChoice ?? "auto") : null,
        temperature: options.temperature ?? 0.0,
        maxTokens: options.maxTokens ?? 1024,
        ...(Object.keys(safeExtra).length > 0 ? { extraBody: safeExtra } : {}),
      });
    }

    const tcs = res.tool_calls.map((tc) =>
      createToolCall({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.malformed_json
          ? { _raw: tc.raw_arguments ?? "", _truncated: Boolean(tc.truncated) }
          : tc.arguments,
      }),
    );
    const hBlocks = res.reasoning_blocks.map((b) =>
      createReasoningBlock({
        provider: b.provider,
        text: b.text,
        signature: b.signature,
        encrypted_content: b.encrypted_content ?? null,
        redacted: Boolean(b.redacted),
      }),
    );

    let mappedStop: StopReason;
    if (res.stop_reason === "refusal" || res.stop_reason === "content_filter") {
      mappedStop = StopReason.REFUSAL;
    } else if (res.stop_reason === "max_tokens") {
      mappedStop = StopReason.MAX_TOKENS;
    } else if (res.stop_reason === "pause_turn") {
      mappedStop = StopReason.PAUSE_TURN;
    } else if (res.stop_reason === "requires_action") {
      mappedStop = StopReason.REQUIRES_ACTION;
    } else if (tcs.length > 0) {
      mappedStop = StopReason.TOOL_USE;
    } else {
      mappedStop = StopReason.COMPLETED;
    }

    const uncachedInputTokens = Math.max(0, res.prompt_tokens - res.cached_tokens);
    const provLabel = res.provider && res.provider !== "openai_compat" ? res.provider : this.provider_name;

    return createModelResponse({
      response_id: `resp_${provLabel}_${crypto.randomUUID()}`,
      provider: provLabel,
      model: res.model,
      message: createMessage({
        message_id: `msg_${provLabel}_${crypto.randomUUID()}`,
        role: "assistant",
        content: res.content,
        reasoning_blocks: hBlocks,
        tool_calls: tcs,
      }),
      stop_reason: mappedStop,
      usage: new UsageMetrics({
        input_tokens: uncachedInputTokens,
        output_tokens: res.completion_tokens,
        cache_read_tokens: res.cached_tokens,
        reasoning_tokens: res.reasoning_tokens,
      }),
    });
  }
}

/**
 * Offline zero-key LLMProviderProtocol exercising a real 2-step tool-use -> answer PureHarnessLoop.
 */
export class DeterministicLocalHarnessLLM implements LLMProviderProtocol {
  public readonly provider_name = "local_deterministic";

  public async countInputTokens(options: {
    model: string;
    messages: readonly Message[];
    tools?: readonly ToolSpec[];
  }): Promise<number> {
    let chars = 0;
    for (const m of options.messages) chars += m.content.length;
    return Math.max(1, Math.floor(chars / 4));
  }

  public async generate(options: LLMGenerateOptions): Promise<ModelResponse> {
    const userMsgs = options.messages.filter((m) => m.role === "user").map((m) => m.content);
    const lastUser = userMsgs[userMsgs.length - 1] ?? "";
    const hasToolResult = options.messages.some((m) => m.role === "tool");
    const tools = options.tools ?? [];
    if (
      !hasToolResult &&
      (options.toolChoice ?? "auto") !== "none" &&
      tools.some((t) => t.name === "workspace_status")
    ) {
      return createModelResponse({
        response_id: "resp_local_tc",
        provider: this.provider_name,
        model: options.model,
        message: createMessage({
          message_id: "msg_local_tc",
          role: "assistant",
          content: "",
          tool_calls: [
            createToolCall({
              call_id: "tc_status_1",
              name: "workspace_status",
              arguments: { topic: lastUser.slice(0, 64) },
            }),
          ],
        }),
        stop_reason: StopReason.TOOL_USE,
        usage: new UsageMetrics({ input_tokens: 48, output_tokens: 16 }),
      });
    }
    return createModelResponse({
      response_id: "resp_local_ans",
      provider: this.provider_name,
      model: options.model,
      message: createMessage({
        message_id: "msg_local_ans",
        role: "assistant",
        content: `Completed governed harness run for request: ${lastUser}`,
      }),
      stop_reason: StopReason.COMPLETED,
      usage: new UsageMetrics({ input_tokens: 64, output_tokens: 24 }),
    });
  }
}

export interface TokenClaims {
  tenant_id: string;
  user_id: string;
  roles?: readonly string[];
  scopes?: readonly string[];
  aud?: string;
}

/**
 * RFC 9728 Protected Resource Metadata + RFC 8707 audience check (forbids Token Passthrough).
 */
export class OAuthConfig {
  public readonly resource: string;
  public readonly auth_servers: readonly string[];
  public readonly expected_audience: string;
  public readonly tokens: Record<string, TokenClaims>;
  private readonly hmacSecret: string | null;

  public constructor(
    options: {
      resource?: string;
      authServers?: readonly string[];
      expectedAudience?: string;
      tokens?: Record<string, TokenClaims>;
      hmacSecret?: string | null;
    } = {},
  ) {
    this.resource = options.resource ?? "https://meowharness.local/mcp";
    this.auth_servers = [...(options.authServers ?? ["https://auth.meowharness.local"])];
    this.expected_audience = options.expectedAudience ?? "https://meowharness.local/mcp";
    this.tokens = { ...(options.tokens ?? {}) };
    this.hmacSecret = options.hmacSecret ?? null;
  }

  public metadata(): Record<string, unknown> {
    return {
      resource: this.resource,
      authorization_servers: [...this.auth_servers],
      bearer_methods_supported: ["header"],
      scopes_supported: ["read", "write", "admin"],
    };
  }

  public verify(header: string | null | undefined): Principal {
    if (!header || !header.startsWith("Bearer ")) {
      throw new PolicyDeniedError("Missing Bearer token.", { ruleId: "OAUTH_MISSING" });
    }
    const token = header.slice(7).trim();
    if (!token) {
      throw new PolicyDeniedError("Missing Bearer token.", { ruleId: "OAUTH_MISSING" });
    }

    if (token.startsWith("v1.") && this.hmacSecret) {
      try {
        const verified = verifySignedBearerToken(header, {
          secret: this.hmacSecret,
          expectedAudience: this.expected_audience,
        });
        return new Principal({
          tenant_id: verified.tenant_id,
          user_id: verified.user_id,
          roles: verified.roles,
          scopes: verified.scopes,
        });
      } catch (err) {
        if (err instanceof BearerAuthError) {
          throw new PolicyDeniedError(err.message, { ruleId: err.code });
        }
        throw new PolicyDeniedError("Invalid Bearer token.", { ruleId: "OAUTH_INVALID" });
      }
    }

    let matchedClaims: TokenClaims | undefined;
    for (const [candidateKey, candidateClaims] of Object.entries(this.tokens)) {
      if (timingSafeEqualStr(token, candidateKey)) {
        matchedClaims = candidateClaims;
      }
    }
    if (!matchedClaims) {
      throw new PolicyDeniedError("Invalid Bearer token.", { ruleId: "OAUTH_INVALID" });
    }
    if (matchedClaims.aud !== this.expected_audience) {
      throw new PolicyDeniedError("RFC 8707 audience mismatch.", {
        ruleId: "OAUTH_AUD_MISMATCH",
      });
    }
    return new Principal({
      tenant_id: matchedClaims.tenant_id,
      user_id: matchedClaims.user_id,
      roles: matchedClaims.roles ?? ["engineer"],
      scopes: matchedClaims.scopes ?? ["read", "write"],
    });
  }
}

export type ResumeDecision =
  | "approve"
  | "approved"
  | "edit_and_approve"
  | "reject"
  | "rejected"
  | "respond";

function setBoundedMap<K, V>(map: Map<K, V>, key: K, val: V, maxSize: number): void {
  if (!map.has(key) && map.size >= maxSize) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

export class HarnessWebhookVerifier {
  private readonly secret: Buffer;
  private readonly maxAgeSeconds: number;
  private readonly clock: ClockPort;
  private readonly requireTimestamp: boolean;
  private readonly seenKeys = new Map<string, boolean>();
  private readonly sqliteStore: SqliteTombstoneRecordStore | null;

  public constructor(options: {
    secret: string;
    maxAgeSeconds?: number;
    clock?: ClockPort | null;
    requireTimestamp?: boolean;
    sqlitePath?: string | null;
  }) {
    if (!options.secret || !options.secret.trim()) {
      throw new PolicyDeniedError("Webhook signing secret must be non-empty.", {
        ruleId: "WEBHOOK_SECRET_EMPTY",
      });
    }
    this.secret = Buffer.from(options.secret, "utf8");
    this.maxAgeSeconds = Math.max(1, Math.trunc(options.maxAgeSeconds ?? 300));
    this.clock = options.clock ?? new SystemClock();
    this.requireTimestamp = options.requireTimestamp ?? true;
    this.sqliteStore =
      options.sqlitePath !== undefined && options.sqlitePath !== null
        ? new SqliteTombstoneRecordStore(options.sqlitePath)
        : null;
  }

  public close(): void {
    this.sqliteStore?.close();
  }

  public sign(
    rawBody: Uint8Array | string,
    options: { timestamp?: number | null; turnId?: string | null; callId?: string | null } = {},
  ): string {
    const buf = typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
    const tsPart = options.timestamp == null ? "" : String(Math.trunc(options.timestamp));
    const turnPart = options.turnId ?? "";
    const callPart = options.callId ?? "";
    const prefix = Buffer.from(`v1:${tsPart}:${turnPart}:${callPart}:`, "utf8");
    const payload = Buffer.concat([prefix, buf]);
    return crypto.createHmac("sha256", this.secret).update(payload).digest("hex");
  }

  public verifyAndDedup(options: {
    rawBody: Uint8Array | string;
    signatureHex: string;
    turnId: string;
    callId: string;
    timestamp?: number | null;
  }): boolean {
    if (options.timestamp == null) {
      if (this.requireTimestamp) {
        throw new PolicyDeniedError("Webhook request missing required anti-replay timestamp.", {
          ruleId: "WEBHOOK_TIMESTAMP_MISSING",
        });
      }
    } else {
      if (!Number.isFinite(options.timestamp)) {
        throw new PolicyDeniedError("Webhook timestamp must be a finite integer Unix epoch.", {
          ruleId: "WEBHOOK_TIMESTAMP_INVALID",
        });
      }
      const nowUnix = Math.floor(this.clock.nowUtc().getTime() / 1000);
      if (Math.abs(nowUnix - Math.trunc(options.timestamp)) > this.maxAgeSeconds) {
        throw new PolicyDeniedError(
          `Webhook timestamp outside ±${this.maxAgeSeconds}s anti-replay window.`,
          { ruleId: "WEBHOOK_TIMESTAMP_EXPIRED" },
        );
      }
    }
    const expected = this.sign(options.rawBody, {
      timestamp: options.timestamp,
      turnId: options.turnId,
      callId: options.callId,
    });
    if (!timingSafeEqualStr(expected, options.signatureHex.trim().toLowerCase())) {
      throw new PolicyDeniedError("Webhook HMAC-SHA256 signature verification failed.", {
        ruleId: "WEBHOOK_HMAC_INVALID",
      });
    }
    const composite = `${options.turnId}:${options.callId}`;
    if (this.sqliteStore !== null) {
      return this.sqliteStore.markDedupOnce({
        namespace: "harness_webhook_dedup",
        markerId: composite,
      });
    }
    if (this.seenKeys.has(composite)) return false;
    setBoundedMap(this.seenKeys, composite, true, 10_000);
    return true;
  }
}

export class MeowHarnessService {
  public readonly settings: HarnessSettings;
  public readonly env: DeterministicEnv;
  public readonly control_plane: RuntimeControlPlane;
  public readonly in_isolated_sandbox: boolean;
  public readonly workspace_root: string;
  public readonly skills_root: string;
  public readonly policy_engine: GovernancePolicyEngine;
  public readonly compaction: ContextCompactionEngine;
  public readonly verifier: VerifierProtocol;
  public readonly rewind_controller = new FourModeRewindController();
  public readonly checkpointer: WorkspaceCheckpointer;
  private readonly llm: LLMProviderProtocol & { aclose?: () => Promise<void> };
  private readonly tools: readonly ToolProtocol[];
  public readonly oauth: OAuthConfig;
  public readonly daemon: AlwaysOnDaemon;
  public readonly webhook_verifier: HarnessWebhookVerifier;
  public readonly browser_slot_enabled: boolean;
  public readonly browser_domain_guard: DualCdpDomainGuard;
  private readonly browserBackend: BrowserBackendProtocol | null;
  private readonly activatedSkillsByTenant = new Map<string, Set<string>>();
  private readonly sessions = new Map<string, SessionView>();
  private readonly runs = new Map<string, RunView>();
  private readonly events = new Map<string, RunEvent[]>();
  private readonly eventSubscribers = new Map<string, Set<(ev: RunEvent) => void>>();
  private readonly pendingTickets = new Map<string, PendingApprovalTicket>();
  private readonly maxSessions: number;
  private readonly maxRuns: number;
  private readonly maxEventsPerRun: number;
  private db: DatabaseSync | null = null;

  public constructor(
    options: {
      settings?: HarnessSettings | null;
      envVars?: NodeJS.ProcessEnv;
      env?: DeterministicEnv | null;
      controlPlane?: RuntimeControlPlane | null;
      llm?: LLMProviderProtocol | null;
      tools?: readonly ToolProtocol[] | null;
      oauth?: OAuthConfig | null;
      inIsolatedSandbox?: boolean;
      sqlitePath?: string | null;
      workspaceRoot?: string | null;
      skillsRoot?: string | null;
      verifier?: VerifierProtocol | null;
      policyEngine?: GovernancePolicyEngine | null;
      compaction?: ContextCompactionEngine | null;
      maxSessions?: number;
      maxRuns?: number;
      maxEventsPerRun?: number;
      allowInMemoryInProd?: boolean;
      webhookSecret?: string | null;
      serverCredentialsConfigured?: boolean;
      enableBrowserSlot?: boolean;
      browserAllowedDomains?: Iterable<string> | null;
      browserBackend?: BrowserBackendProtocol | null;
    } = {},
  ) {
    const envVars = options.envVars ?? process.env;
    this.settings = options.settings ?? HarnessSettings.fromEnv(envVars);
    this.env = options.env ?? new DeterministicEnv();
    this.control_plane = options.controlPlane ?? new RuntimeControlPlane();
    this.in_isolated_sandbox = options.inIsolatedSandbox ?? false;
    this.workspace_root = path.resolve(
      options.workspaceRoot ?? this.settings.workspace_root ?? process.cwd(),
    );
    this.skills_root = path.resolve(
      options.skillsRoot ?? resolveDefaultSkillsDir(this.workspace_root),
    );
    this.policy_engine =
      options.policyEngine ?? new GovernancePolicyEngine({ controlPlane: this.control_plane });
    this.compaction = options.compaction ?? new ContextCompactionEngine();
    this.verifier =
      options.verifier ??
      new MultiStageStopVerifier({
        workspaceRoot: this.workspace_root,
        requireOnlyWhenMutated: true,
      });
    this.checkpointer = new WorkspaceCheckpointer(this.workspace_root);
    this.maxSessions = Math.max(16, options.maxSessions ?? 5_000);
    this.maxRuns = Math.max(16, options.maxRuns ?? 10_000);
    this.maxEventsPerRun = Math.max(32, options.maxEventsPerRun ?? 2_000);
    const activeVendor = resolveVendorAdapterProvider("MEOW_LLM_PROVIDER", envVars);
    this.llm =
      options.llm ??
      (activeVendor !== "scripted"
        ? new OpenAICompatibleHarnessLLM({
            provider: activeVendor,
            config: VendorAdapterConfig.fromEnv({ provider: activeVendor, env: envVars }),
          })
        : new DeterministicLocalHarnessLLM());
    this.browser_slot_enabled = options.enableBrowserSlot ?? false;
    this.browser_domain_guard = new DualCdpDomainGuard(options.browserAllowedDomains ?? []);
    this.browserBackend = options.browserBackend ?? null;
    const baseTools: ToolProtocol[] = options.tools
      ? [...options.tools]
      : [new WorkspaceProbeTool()];
    if (
      this.browser_slot_enabled &&
      !baseTools.some((t) => t.spec.name === "browser_slot")
    ) {
      baseTools.push(
        new BrowserSlotTool({
          allowedDomains: this.browser_domain_guard.allowed_domains,
          backend: this.browserBackend,
        }),
      );
    }
    this.tools = baseTools;

    const isDev = isDevEnvironment(this.settings.environment);
    const explicitEnvHmac =
      (options.envVars?.["MEOWHARNESS_HMAC_SECRET"] ?? "").trim() ||
      (options.envVars?.["MEOW_HMAC_SECRET"] ?? "").trim();
    const resolvedHmacSecret =
      explicitEnvHmac ||
      (options.settings
        ? this.settings.hmac_secret
        : (envVars["MEOWHARNESS_HMAC_SECRET"] ?? "").trim() ||
          (envVars["MEOW_HMAC_SECRET"] ?? "").trim() ||
          this.settings.hmac_secret);
    if (!isDev) {
      validateProductionSecret(resolvedHmacSecret, {
        fieldName: "MEOWHARNESS_HMAC_SECRET",
        minLength: 32,
        environment: this.settings.environment,
      });
    }

    if (options.oauth) {
      this.oauth = options.oauth;
    } else {
      const staticTokens: Record<string, TokenClaims> = {};
      if (isDev) {
        staticTokens["dev-eng-token"] = {
          tenant_id: "tenant_default",
          user_id: "eng_alice",
          roles: ["engineer"],
          scopes: ["read", "write"],
          aud: "https://meowharness.local/mcp",
        };
        staticTokens["dev-admin-token"] = {
          tenant_id: "tenant_default",
          user_id: "admin_bob",
          roles: ["admin"],
          scopes: ["read", "write", "admin"],
          aud: "https://meowharness.local/mcp",
        };
        staticTokens["bad-aud-token"] = {
          tenant_id: "tenant_default",
          user_id: "mallory",
          roles: ["engineer"],
          scopes: ["read"],
          aud: "https://wrong.example",
        };
        const envDevTok = (envVars["MEOWHARNESS_DEV_TOKEN"] ?? "").trim();
        if (envDevTok && !Object.hasOwn(staticTokens, envDevTok)) {
          staticTokens[envDevTok] = {
            tenant_id: "tenant_default",
            user_id: "eng_dev",
            roles: ["engineer"],
            scopes: ["read", "write"],
            aud: "https://meowharness.local/mcp",
          };
        }
      }
      for (const adminVar of ["MEOWHARNESS_ADMIN_BEARER_TOKEN", "MEOWHARNESS_ADMIN_TOKEN"] as const) {
        const envAdminTok = (envVars[adminVar] ?? "").trim();
        if (envAdminTok) {
          if (!isDev) {
            validateProductionSecret(envAdminTok, {
              fieldName: adminVar,
              minLength: 24,
              environment: this.settings.environment,
            });
          }
          staticTokens[envAdminTok] = {
            tenant_id: "tenant_default",
            user_id: "admin_env",
            roles: ["admin"],
            scopes: ["read", "write", "admin"],
            aud: "https://meowharness.local/mcp",
          };
        }
      }
      this.oauth = new OAuthConfig({
        tokens: staticTokens,
        hmacSecret: resolvedHmacSecret,
      });
    }

    const envDb = (this.settings.sqlite_path ?? "").trim();
    const resolvedDb =
      options.sqlitePath !== undefined ? options.sqlitePath : envDb || null;
    assertProductionDurableStore({
      environment: this.settings.environment,
      storePath: resolvedDb,
      allowInMemoryInProd: options.allowInMemoryInProd,
    });
    if (resolvedDb !== null) {
      this.initSqlite(resolvedDb);
    }
    this.daemon = new AlwaysOnDaemon({
      clock: this.env.clock,
      serverCredentialsConfigured: options.serverCredentialsConfigured ?? false,
      sqlitePath: resolvedDb,
    });
    const resolvedWebhookSecret =
      options.webhookSecret !== undefined && options.webhookSecret !== null
        ? options.webhookSecret
        : (envVars["MEOWHARNESS_WEBHOOK_SECRET"] ?? "").trim() ||
          (envVars["MEOW_WEBHOOK_SECRET"] ?? "").trim() ||
          (isDev ? (resolvedHmacSecret || "meowharness-dev-webhook") : resolvedHmacSecret);
    if (!isDev) {
      validateProductionSecret(resolvedWebhookSecret, {
        fieldName: "MEOWHARNESS_WEBHOOK_SECRET",
        minLength: 24,
        environment: this.settings.environment,
      });
    }
    this.webhook_verifier = new HarnessWebhookVerifier({
      secret: resolvedWebhookSecret,
      clock: this.env.clock,
      requireTimestamp: true,
      sqlitePath: resolvedDb,
    });
    this.feedback_store = new TraceFeedbackStore({ sqlitePath: resolvedDb });
    this.otel = new OTelGenAIRecorder({
      allowedTools: this.tools.map((t) => t.spec.name),
      feedbackStore: this.feedback_store,
    });
    this.degradation_level = DegradationLevel.L0_FRONTIER;
  }

  public readonly feedback_store: TraceFeedbackStore;
  public readonly otel: OTelGenAIRecorder;
  public degradation_level: DegradationLevel;

  public get kill_switch(): RuntimeControlPlane {
    return this.control_plane;
  }

  public async aclose(): Promise<void> {
    if (typeof this.llm.aclose === "function") {
      await this.llm.aclose();
    }
    if (this.browserBackend && typeof this.browserBackend.close === "function") {
      await this.browserBackend.close();
    }
    this.close();
  }

  public close(): void {
    this.daemon.close();
    this.webhook_verifier.close();
    this.feedback_store.close();
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.aclose();
  }

  private initSqlite(dbPath: string): void {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    const conn = new DatabaseSync(dbPath);
    conn.exec("PRAGMA busy_timeout = 5000;");
    if (dbPath !== ":memory:") {
      conn.exec("PRAGMA journal_mode = WAL;");
    }
    conn.exec(`
      CREATE TABLE IF NOT EXISTS harness_sessions (
        session_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS harness_runs (
        run_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS harness_run_events (
        run_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (run_id, seq)
      );
      CREATE TABLE IF NOT EXISTS harness_pending_tickets (
        run_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS harness_step_checkpoints (
        run_id TEXT NOT NULL,
        step INTEGER NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (run_id, step)
      );
    `);
    this.db = conn;

    for (const row of conn
      .prepare("SELECT payload FROM harness_sessions ORDER BY rowid ASC")
      .all() as Array<Record<string, unknown>>) {
      const sess = deserializeSessionView(String(row["payload"]));
      setBoundedMap(this.sessions, sess.session_id, sess, this.maxSessions);
    }
    for (const row of conn
      .prepare("SELECT payload FROM harness_runs ORDER BY rowid ASC")
      .all() as Array<Record<string, unknown>>) {
      const rv = JSON.parse(String(row["payload"])) as RunView;
      setBoundedMap(this.runs, rv.run_id, rv, this.maxRuns);
      if (rv.status === "requires_action" && rv.pending_ticket_id) {
        const inferredTool = rv.pending_ticket_id.startsWith("apv_")
          ? rv.pending_ticket_id.slice(4)
          : rv.pending_ticket_id;
        setBoundedMap(
          this.pendingTickets,
          rv.run_id,
          {
            ticket_id: rv.pending_ticket_id,
            run_id: rv.run_id,
            tenant_id: rv.tenant_id,
            initiator_user_id: rv.initiator_user_id ?? "",
            tool_name: inferredTool,
            action_digest: rv.pending_action_digest ?? "",
            resolved: false,
          },
          this.maxRuns,
        );
      }
    }
    for (const row of conn
      .prepare("SELECT run_id, payload FROM harness_pending_tickets")
      .all() as Array<Record<string, unknown>>) {
      const parsed = JSON.parse(String(row["payload"])) as {
        ticket_id: string;
        run_id: string;
        tenant_id: string;
        initiator_user_id: string;
        tool_name: string;
        call_id?: string | null;
        tool_arguments?: Record<string, unknown>;
        action_digest: string;
        expires_at_utc?: string | null;
        resolved?: boolean;
      };
      const associatedRun = this.runs.get(String(row["run_id"]));
      if (parsed.resolved || (associatedRun && associatedRun.status !== "requires_action")) {
        continue;
      }
      setBoundedMap(
        this.pendingTickets,
        String(row["run_id"]),
        {
          ticket_id: parsed.ticket_id,
          run_id: parsed.run_id,
          tenant_id: parsed.tenant_id,
          initiator_user_id: parsed.initiator_user_id,
          tool_name: parsed.tool_name,
          call_id: parsed.call_id ?? null,
          tool_arguments: parsed.tool_arguments ?? {},
          action_digest: parsed.action_digest,
          expires_at_utc: parsed.expires_at_utc ? new Date(parsed.expires_at_utc) : null,
          resolved: false,
        },
        this.maxRuns,
      );
    }
    for (const row of conn
      .prepare("SELECT run_id, payload FROM harness_run_events ORDER BY run_id, seq ASC")
      .all() as Array<Record<string, unknown>>) {
      const rid = String(row["run_id"]);
      const ev = deserializeRunEvent(String(row["payload"]));
      const bucket = this.events.get(rid) ?? [];
      bucket.push(ev);
      if (bucket.length > this.maxEventsPerRun) {
        bucket.splice(0, bucket.length - this.maxEventsPerRun);
      }
      setBoundedMap(this.events, rid, bucket, this.maxRuns);
    }
  }

  private nextUniqueId(prefix: string, existing: Map<string, unknown>): string {
    let cand = this.env.id_gen.nextId(prefix);
    while (existing.has(cand)) {
      cand = this.env.id_gen.nextId(prefix);
    }
    return cand;
  }

  private saveSession(sess: SessionView): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT INTO harness_sessions(session_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(session_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(sess.session_id, serializeSessionView(sess));
    this.db
      .prepare(
        "DELETE FROM harness_sessions WHERE rowid NOT IN (SELECT rowid FROM harness_sessions ORDER BY rowid DESC LIMIT ?)",
      )
      .run(this.maxSessions);
  }

  private saveRun(rv: RunView): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT INTO harness_runs(run_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(rv.run_id, JSON.stringify(rv));
    this.db
      .prepare(
        "DELETE FROM harness_runs WHERE rowid NOT IN (SELECT rowid FROM harness_runs ORDER BY rowid DESC LIMIT ?)",
      )
      .run(this.maxRuns);
  }

  private saveEvent(ev: RunEvent): void {
    if (this.db === null) return;
    this.db
      .prepare("INSERT OR REPLACE INTO harness_run_events(run_id, seq, payload) VALUES (?, ?, ?)")
      .run(ev.run_id, ev.seq, serializeRunEvent(ev));
  }

  private savePendingTicket(ticket: PendingApprovalTicket): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT INTO harness_pending_tickets(run_id, payload) VALUES (?, ?) " +
          "ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload",
      )
      .run(
        ticket.run_id,
        JSON.stringify({
          ticket_id: ticket.ticket_id,
          run_id: ticket.run_id,
          tenant_id: ticket.tenant_id,
          initiator_user_id: ticket.initiator_user_id,
          tool_name: ticket.tool_name,
          call_id: ticket.call_id ?? null,
          tool_arguments: ticket.tool_arguments ?? {},
          action_digest: ticket.action_digest,
          expires_at_utc: ticket.expires_at_utc ? ticket.expires_at_utc.toISOString() : null,
          resolved: ticket.resolved,
        }),
      );
  }

  private deletePendingTicket(runId: string): void {
    this.pendingTickets.delete(runId);
    if (this.db === null) return;
    this.db.prepare("DELETE FROM harness_pending_tickets WHERE run_id = ?").run(runId);
  }

  private deleteSessionRow(sessionId: string): void {
    if (this.db === null) return;
    this.db.prepare("DELETE FROM harness_sessions WHERE session_id = ?").run(sessionId);
  }

  private saveStepCheckpoint(runId: string, step: number, payload: Record<string, unknown>): void {
    if (this.db === null) return;
    this.db
      .prepare(
        "INSERT OR REPLACE INTO harness_step_checkpoints(run_id, step, payload) VALUES (?, ?, ?)",
      )
      .run(runId, step, JSON.stringify(payload));
  }

  public listStepCheckpoints(options: { runId: string }): Array<Record<string, unknown>> {
    if (this.db === null) return [];
    const rows = this.db
      .prepare("SELECT step, payload FROM harness_step_checkpoints WHERE run_id = ? ORDER BY step ASC")
      .all(options.runId) as Array<{ step: number; payload: string }>;
    return rows.map((r) => ({
      step: Number(r.step),
      ...(JSON.parse(String(r.payload)) as Record<string, unknown>),
    }));
  }

  public subscribeRunEvents(runId: string, listener: (ev: RunEvent) => void): () => void {
    let subs = this.eventSubscribers.get(runId);
    if (!subs) {
      subs = new Set();
      this.eventSubscribers.set(runId, subs);
    }
    subs.add(listener);
    return () => {
      subs?.delete(listener);
      if (subs && subs.size === 0) this.eventSubscribers.delete(runId);
    };
  }

  private emit(runId: string, kind: string, payload: Record<string, unknown>): void {
    const bucket = this.events.get(runId) ?? [];
    const lastSeq = bucket.length > 0 ? bucket[bucket.length - 1]!.seq : 0;
    const ev = createRunEvent({
      seq: lastSeq + 1,
      run_id: runId,
      event_type: kind,
      timestamp_utc: this.env.clock.nowUtc(),
      payload,
    });
    bucket.push(ev);
    if (bucket.length > this.maxEventsPerRun) {
      bucket.splice(0, bucket.length - this.maxEventsPerRun);
    }
    setBoundedMap(this.events, runId, bucket, this.maxRuns);
    this.saveEvent(ev);
    const subs = this.eventSubscribers.get(runId);
    if (subs) {
      for (const fn of subs) {
        try {
          fn(ev);
        } catch {
          // isolate subscriber failure
        }
      }
    }
  }

  public async astartRun(options: {
    principal: Principal;
    prompt: string;
    sessionId?: string | null;
    mode?: PermissionMode;
    maxSteps?: number;
    triggerSource?: string;
    resumeFrom?: string | null;
    traceparent?: string | null;
  }): Promise<RunView> {
    this.control_plane.assertModelAllowed();
    const existingSess = options.sessionId ? this.sessions.get(options.sessionId) : undefined;
    try {
      assertPrCiFreshSession({
        triggerSource: options.triggerSource ?? "interactive",
        sessionId: options.sessionId ?? null,
        resumeFrom: options.resumeFrom ?? null,
        hasPriorMessages: Boolean(existingSess && existingSess.messages.length > 0),
      });
    } catch (err) {
      if (err instanceof PrCiResumeForbiddenError) {
        throw new PolicyDeniedError(err.message, { ruleId: "PR_CI_SESSION_RESUME_FORBIDDEN" });
      }
      throw err;
    }
    const mode = options.mode ?? PermissionMode.PLAN;
    const configuredModel =
      this.llm instanceof OpenAICompatibleHarnessLLM ? this.llm.configured_model : null;
    const planCtrl = new PlanModeController({
      mode,
      inIsolatedSandbox: this.in_isolated_sandbox,
      preserveStaticToolPrefix: true,
      ...(configuredModel ? { planModel: configuredModel, actModel: configuredModel } : {}),
    });
    const sid = options.sessionId ?? this.nextUniqueId("sess", this.sessions);
    let sess = this.sessions.get(sid);
    if (!sess) {
      sess = {
        session_id: sid,
        tenant_id: options.principal.tenant_id,
        user_id: options.principal.user_id,
        title: options.prompt.slice(0, 40),
        mode,
        tags: [],
        messages: [],
      };
      setBoundedMap(this.sessions, sid, sess, this.maxSessions);
    } else if (sess.tenant_id !== options.principal.tenant_id) {
      throw new PolicyDeniedError("Cross-tenant session access denied.", {
        ruleId: "TENANT_DENY",
      });
    }

    const pricing = ModelPricingRegistry.default({
      extraModels: configuredModel ? [configuredModel] : [],
    });
    const loop = new PureHarnessLoop({
      llm: this.llm,
      tools: this.tools,
      planMode: planCtrl,
      budget: new PerRunBudgetController({ pricing }),
      policy: this.policy_engine,
      verifier: this.verifier,
      otel: this.otel,
      env: this.env,
    });
    const loopRes = await loop.arun({
      userInput: options.prompt,
      principal: options.principal,
      sessionId: sid,
      maxSteps: options.maxSteps ?? 6,
      priorMessages: sess.messages,
      traceparent: options.traceparent ?? null,
    });

    let rid = loopRes.run_id;
    if (this.runs.has(rid)) {
      rid = this.nextUniqueId("run", this.runs);
    }
    const ans = loopRes.final_answer;
    sess.messages.push(
      createMessage({
        message_id: this.env.id_gen.nextId("m"),
        role: "user",
        content: options.prompt,
      }),
      createMessage({
        message_id: this.env.id_gen.nextId("m"),
        role: "assistant",
        content: ans,
      }),
    );
    this.saveSession(sess);

    const approvalEvent = loopRes.events.find((e) => e.event_type === "approval_required");
    const pendingTicketId =
      loopRes.stop_reason === StopReason.REQUIRES_ACTION && approvalEvent
        ? String(approvalEvent.payload["ticket_id"] ?? this.env.id_gen.nextId("apv"))
        : null;
    const pendingActionDigest =
      loopRes.stop_reason === StopReason.REQUIRES_ACTION && approvalEvent
        ? String(approvalEvent.payload["action_digest"] ?? "")
        : null;

    const pendingToolName =
      loopRes.stop_reason === StopReason.REQUIRES_ACTION && approvalEvent
        ? String(
            approvalEvent.payload["tool_name"] ??
              (pendingTicketId?.startsWith("apv_") ? pendingTicketId.slice(4) : pendingTicketId ?? ""),
          )
        : "";

    const isFailedStop =
      loopRes.stop_reason === StopReason.BUDGET_EXCEEDED ||
      loopRes.stop_reason === StopReason.LOOP_DETECTED ||
      loopRes.stop_reason === StopReason.VERIFIER_LIMIT ||
      loopRes.stop_reason === StopReason.REFUSAL;

    const status: RunStatus =
      loopRes.stop_reason === StopReason.ABORTED
        ? "aborted"
        : loopRes.stop_reason === StopReason.REQUIRES_ACTION
          ? "requires_action"
          : isFailedStop
            ? "failed"
            : "completed";

    const rv: RunView = {
      run_id: rid,
      session_id: sid,
      tenant_id: options.principal.tenant_id,
      initiator_user_id: options.principal.user_id,
      status,
      answer: ans,
      steers: [],
      steps_used: loopRes.steps_used,
      verifier_status: loopRes.verifier_status,
      pending_ticket_id: pendingTicketId,
      pending_action_digest: pendingActionDigest,
      trace_id: loopRes.trace_id,
      traceparent: loopRes.traceparent,
    };
    setBoundedMap(this.runs, rid, rv, this.maxRuns);
    if (pendingTicketId !== null) {
      const rawPendingArgs = approvalEvent?.payload["tool_arguments"];
      const pendingArgs =
        rawPendingArgs && typeof rawPendingArgs === "object" && !Array.isArray(rawPendingArgs)
          ? { ...(rawPendingArgs as Record<string, unknown>) }
          : {};
      const pendingCallId =
        typeof approvalEvent?.payload["call_id"] === "string"
          ? approvalEvent.payload["call_id"]
          : null;
      const tkt: PendingApprovalTicket = {
        ticket_id: pendingTicketId,
        run_id: rid,
        tenant_id: options.principal.tenant_id,
        initiator_user_id: options.principal.user_id,
        tool_name: pendingToolName,
        call_id: pendingCallId,
        tool_arguments: pendingArgs,
        action_digest: pendingActionDigest ?? "",
        expires_at_utc: new Date(this.env.clock.nowUtc().getTime() + 900_000),
        resolved: false,
      };
      setBoundedMap(this.pendingTickets, rid, tkt, this.maxRuns);
      this.savePendingTicket(tkt);
    }
    this.saveRun(rv);
    this.saveStepCheckpoint(rid, loopRes.steps_used, {
      session_id: sid,
      status,
      final_phase: loopRes.final_phase,
      pending_ticket_id: pendingTicketId,
      message_count: sess.messages.length,
    });

    this.emit(rid, "run_started", { session_id: sid, mode });
    for (const ev of loopRes.events) {
      this.emit(rid, ev.event_type, ev.payload);
    }
    if (status === "completed") {
      this.emit(rid, "token_delta", { delta: ans });
      this.emit(rid, "completed", { answer: ans, steps_used: loopRes.steps_used });
    } else if (status === "failed") {
      this.emit(rid, "error", {
        stop_reason: loopRes.stop_reason,
        answer: ans,
        steps_used: loopRes.steps_used,
      });
    }
    return cloneRun(rv);
  }

  public createSession(options: {
    principal: Principal;
    title?: string | null;
    mode?: PermissionMode;
    tags?: readonly string[];
  }): SessionView {
    const sid = this.nextUniqueId("sess", this.sessions);
    const sess: SessionView = {
      session_id: sid,
      tenant_id: options.principal.tenant_id,
      user_id: options.principal.user_id,
      title: (options.title ?? "").trim() || "Untitled session",
      mode: options.mode ?? PermissionMode.PLAN,
      tags: [...(options.tags ?? [])],
      messages: [],
    };
    setBoundedMap(this.sessions, sid, sess, this.maxSessions);
    this.saveSession(sess);
    return cloneSession(sess);
  }

  public setSessionMode(options: {
    principal: Principal;
    sessionId: string;
    mode: PermissionMode;
  }): SessionView {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sessionId}' not found`);
    }
    sess.mode = options.mode;
    this.saveSession(sess);
    return cloneSession(sess);
  }

  public cancelSessionRun(options: {
    principal: Principal;
    sessionId: string;
    runId?: string | null;
  }): {
    readonly session_id: string;
    readonly run_id: string | null;
    readonly cancelled: boolean;
    readonly status: RunStatus | "idle";
  } {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sessionId}' not found`);
    }
    let targetRun: RunView | undefined;
    if (options.runId) {
      const candidate = this.runs.get(options.runId);
      if (
        candidate &&
        candidate.tenant_id === options.principal.tenant_id &&
        candidate.session_id === options.sessionId
      ) {
        targetRun = candidate;
      }
    } else {
      for (const r of this.runs.values()) {
        if (r.tenant_id === options.principal.tenant_id && r.session_id === options.sessionId) {
          targetRun = r;
        }
      }
    }
    if (!targetRun) {
      return {
        session_id: options.sessionId,
        run_id: options.runId ?? null,
        cancelled: false,
        status: "idle",
      };
    }
    if (
      targetRun.status === "completed" ||
      targetRun.status === "aborted" ||
      targetRun.status === "failed"
    ) {
      return {
        session_id: options.sessionId,
        run_id: targetRun.run_id,
        cancelled: false,
        status: targetRun.status,
      };
    }
    const aborted = this.abort({ principal: options.principal, runId: targetRun.run_id });
    return {
      session_id: options.sessionId,
      run_id: aborted.run_id,
      cancelled: true,
      status: aborted.status,
    };
  }

  public listSessions(options: { principal: Principal }): SessionView[] {
    const out: SessionView[] = [];
    for (const s of this.sessions.values()) {
      if (s.tenant_id === options.principal.tenant_id && !s.tags.includes("__hidden")) {
        out.push(cloneSession(s));
      }
    }
    return out;
  }

  public getSessionMessages(options: { principal: Principal; sessionId: string }): Message[] {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sessionId}' not found`);
    }
    return sess.messages.map((m) => createMessage({ ...m }));
  }

  public renameSession(options: {
    principal: Principal;
    sessionId: string;
    title?: string | null;
    tags?: readonly string[] | null;
  }): SessionView {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sessionId}' not found`);
    }
    if (options.title != null) sess.title = options.title;
    if (options.tags != null) sess.tags = [...options.tags];
    this.saveSession(sess);
    return cloneSession(sess);
  }

  public deleteSession(options: {
    principal: Principal;
    sessionId: string;
    hardDelete?: boolean;
  }): boolean {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      return false;
    }
    if (options.hardDelete) {
      this.sessions.delete(options.sessionId);
      this.deleteSessionRow(options.sessionId);
      return true;
    }
    if (!sess.tags.includes("__hidden")) {
      sess.tags.push("__hidden");
    }
    this.saveSession(sess);
    return true;
  }

  public forkSession(options: {
    principal: Principal;
    sourceId: string;
    upToMessageId?: string | null;
  }): SessionView {
    const src = this.sessions.get(options.sourceId);
    if (!src || src.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sourceId}' not found`);
    }
    const copiedMsgs: Message[] = [];
    let found = options.upToMessageId == null;
    for (const m of src.messages) {
      copiedMsgs.push(
        createMessage({
          message_id: this.env.id_gen.nextId("fm"),
          role: m.role,
          content: m.content,
          reasoning_blocks: m.reasoning_blocks,
          tool_calls: m.tool_calls,
          tool_result: m.tool_result,
          taint: m.taint,
          pinned: m.pinned,
        }),
      );
      if (options.upToMessageId != null && m.message_id === options.upToMessageId) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw new Error(
        `Message '${options.upToMessageId}' not found in session '${options.sourceId}'`,
      );
    }
    const nid = this.nextUniqueId("sess", this.sessions);
    const forked: SessionView = {
      session_id: nid,
      tenant_id: src.tenant_id,
      user_id: options.principal.user_id,
      title: `${src.title} (fork)`,
      mode: src.mode,
      tags: src.tags.filter((t) => t !== "__hidden"),
      messages: copiedMsgs,
    };
    setBoundedMap(this.sessions, nid, forked, this.maxSessions);
    this.saveSession(forked);
    return cloneSession(forked);
  }

  public eventsAfter(options: {
    principal: Principal;
    runId: string;
    lastSeq?: number;
  }): RunEvent[] {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    const lastSeq = options.lastSeq ?? 0;
    return (this.events.get(options.runId) ?? []).filter((e) => e.seq > lastSeq);
  }

  public steer(options: { principal: Principal; runId: string; text: string }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    rv.steers.push(options.text);
    this.saveRun(rv);
    this.emit(options.runId, "steer", { text: options.text });
    return cloneRun(rv);
  }

  public abort(options: { principal: Principal; runId: string }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    if (rv.status === "completed" || rv.status === "failed" || rv.status === "aborted") {
      return cloneRun(rv);
    }
    rv.status = "aborted";
    rv.pending_ticket_id = null;
    rv.pending_action_digest = null;
    this.deletePendingTicket(options.runId);
    this.saveRun(rv);
    this.emit(options.runId, "aborted", { by: options.principal.user_id });
    return cloneRun(rv);
  }

  public abortRun(options: { principal: Principal; runId: string }): RunView {
    return this.abort(options);
  }

  public registerPendingApproval(options: {
    runId: string;
    sessionId: string;
    principal: Principal;
    ticketId: string;
    toolName: string;
    actionDigest: string;
    expiresAtUtc?: Date | null;
  }): RunView {
    const rv: RunView = {
      run_id: options.runId,
      session_id: options.sessionId,
      tenant_id: options.principal.tenant_id,
      initiator_user_id: options.principal.user_id,
      status: "requires_action",
      answer: "",
      steers: [],
      steps_used: 1,
      verifier_status: null,
      pending_ticket_id: options.ticketId,
      pending_action_digest: options.actionDigest,
    };
    setBoundedMap(this.runs, options.runId, rv, this.maxRuns);
    const tkt: PendingApprovalTicket = {
      ticket_id: options.ticketId,
      run_id: options.runId,
      tenant_id: options.principal.tenant_id,
      initiator_user_id: options.principal.user_id,
      tool_name: options.toolName,
      action_digest: options.actionDigest,
      expires_at_utc:
        options.expiresAtUtc !== undefined
          ? options.expiresAtUtc
          : new Date(this.env.clock.nowUtc().getTime() + 900_000),
      resolved: false,
    };
    setBoundedMap(this.pendingTickets, options.runId, tkt, this.maxRuns);
    this.savePendingTicket(tkt);
    this.saveRun(rv);
    return cloneRun(rv);
  }

  /**
   * Wave C-06: Resume a harness run with Approve / Reject / Respond (direct human answer skipping tool).
   */
  public async resumeRun(options: {
    principal: Principal;
    runId: string;
    ticketId: string;
    decision: ResumeDecision;
    reason?: string;
    responseText?: string | null;
    actionDigest?: string | null;
    editedArgs?: Record<string, unknown> | null;
    editedArguments?: Record<string, unknown> | null;
    receipts?: readonly [SignedReceipt, SignedReceipt] | null;
    toolArguments?: Record<string, unknown> | null;
    expectedPlanHash?: string | null;
  }): Promise<ResumeRunView> {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    if (rv.status === "aborted" || rv.status === "completed" || rv.status === "failed") {
      throw new RunConflictError(
        `Run '${options.runId}' is already in terminal status '${rv.status}' and cannot be resumed.`,
        { errorCode: "RUN_ALREADY_TERMINAL" },
      );
    }
    if (!SAFE_TICKET_ID_RE.test(options.ticketId)) {
      throw new PolicyDeniedError("Invalid approval ticket_id format.", {
        ruleId: "INVALID_TICKET_ID",
      });
    }
    const pending = this.pendingTickets.get(options.runId);
    if (!pending) {
      throw new PolicyDeniedError("No pending approval ticket exists for this run.", {
        ruleId: "NO_PENDING_TICKET",
      });
    }
    if (pending.resolved) {
      throw new RunConflictError("Approval ticket has already been consumed.", {
        errorCode: "TICKET_ALREADY_CONSUMED",
      });
    }
    if (
      pending.expires_at_utc != null &&
      this.env.clock.nowUtc().getTime() >= pending.expires_at_utc.getTime()
    ) {
      pending.resolved = true;
      this.deletePendingTicket(options.runId);
      rv.pending_ticket_id = null;
      rv.pending_action_digest = null;
      rv.status = "aborted";
      rv.answer = `Approval ticket '${pending.ticket_id}' expired (Fail-Closed cancelled and lock released).`;
      this.saveRun(rv);
      this.emit(options.runId, "approval_expired", {
        ticket_id: pending.ticket_id,
        tool_name: pending.tool_name,
        expired_at_utc: pending.expires_at_utc.toISOString(),
      });
      this.emit(options.runId, "aborted", {
        reason: "approval_expired",
        ticket_id: pending.ticket_id,
      });
      throw new PolicyDeniedError(
        `Approval ticket '${pending.ticket_id}' expired; Fail-Closed cancelled and lock released.`,
        { ruleId: "APPROVAL_TICKET_EXPIRED" },
      );
    }
    if (pending.tenant_id !== options.principal.tenant_id) {
      throw new PolicyDeniedError("Cross-tenant ticket resolution denied.", {
        ruleId: "TENANT_DENY",
      });
    }
    if (!timingSafeEqualStr(pending.ticket_id, options.ticketId)) {
      throw new PolicyDeniedError("Approval ticket_id does not match pending ticket for run.", {
        ruleId: "TICKET_MISMATCH",
      });
    }

    const isAdmin = options.principal.roles.includes("admin");
    const isApprover = options.principal.roles.includes("approver");
    const isInitiator =
      Boolean(pending.initiator_user_id) &&
      pending.initiator_user_id === options.principal.user_id;

    const editedArgs = options.editedArgs ?? options.editedArguments ?? null;
    const isEditApprove = options.decision === "edit_and_approve";
    if (isEditApprove) {
      if (!editedArgs || typeof editedArgs !== "object" || Array.isArray(editedArgs)) {
        throw new PolicyDeniedError("Decision 'edit_and_approve' requires edited_args.", {
          ruleId: "EDITED_ARGS_REQUIRED",
        });
      }
      const expectedEditedDigest = sha256Hex({
        tool_name: pending.tool_name,
        arguments: editedArgs,
      });
      const providedDigest =
        typeof options.actionDigest === "string" ? options.actionDigest.trim() : "";
      if (!providedDigest) {
        throw new PolicyDeniedError(
          "Approval action_digest is required for edit_and_approve.",
          { ruleId: "TICKET_DIGEST_REQUIRED" },
        );
      }
      if (!timingSafeEqualStr(expectedEditedDigest, providedDigest)) {
        throw new PolicyDeniedError("Approval action_digest mismatch for edited_args.", {
          ruleId: "TICKET_DIGEST_MISMATCH",
        });
      }
    } else if (pending.action_digest) {
      const providedDigest =
        typeof options.actionDigest === "string" ? options.actionDigest.trim() : "";
      if (!providedDigest) {
        throw new PolicyDeniedError(
          "Approval action_digest is required for this pending ticket.",
          { ruleId: "TICKET_DIGEST_REQUIRED" },
        );
      }
      if (!timingSafeEqualStr(pending.action_digest, providedDigest)) {
        throw new PolicyDeniedError("Approval action_digest mismatch.", {
          ruleId: "TICKET_DIGEST_MISMATCH",
        });
      }
    }

    const reason = options.reason ?? "";
    if (options.decision === "respond") {
      if (!isAdmin && !isApprover && !isInitiator) {
        throw new PolicyDeniedError(
          "Only the run initiator, approver, or admin may respond to a pending ticket.",
          { ruleId: "APPROVER_OR_OWNER_REQUIRED" },
        );
      }
      const reply = (options.responseText || reason || "").trim();
      if (!reply) {
        throw new PolicyDeniedError("Decision 'respond' requires non-empty response_text.", {
          ruleId: "HUMAN_RESPONSE_REQUIRED",
        });
      }
      pending.resolved = true;
      this.deletePendingTicket(options.runId);
      rv.pending_ticket_id = null;
      rv.pending_action_digest = null;
      rv.status = "completed";
      rv.answer = reply;
      this.saveRun(rv);
      this.emit(options.runId, "approval_resolved", {
        ticket_id: options.ticketId,
        decision: "respond",
        tool_executed: false,
        by: options.principal.user_id,
      });
      this.emit(options.runId, "token_delta", { delta: reply });
      this.emit(options.runId, "completed", { answer: reply, decision: "respond" });
      return {
        ...cloneRun(rv),
        final_output: rv.answer,
        ticket_id: options.ticketId,
      };
    }
    if (options.decision === "reject" || options.decision === "rejected") {
      if (!isAdmin && !isApprover && !isInitiator) {
        throw new PolicyDeniedError(
          "Only the run initiator, approver, or admin may reject a pending ticket.",
          { ruleId: "APPROVER_OR_OWNER_REQUIRED" },
        );
      }
      pending.resolved = true;
      this.deletePendingTicket(options.runId);
      rv.pending_ticket_id = null;
      rv.pending_action_digest = null;
      rv.status = "aborted";
      rv.answer = `Tool execution rejected by ${options.principal.user_id}: ${reason || "operator rejected"}`;
      this.saveRun(rv);
      this.emit(options.runId, "approval_resolved", {
        ticket_id: options.ticketId,
        decision: "rejected",
        tool_executed: false,
        by: options.principal.user_id,
      });
      this.emit(options.runId, "aborted", {
        ticket_id: options.ticketId,
        by: options.principal.user_id,
        reason: reason || "operator rejected",
      });
      return {
        ...cloneRun(rv),
        final_output: rv.answer,
        ticket_id: options.ticketId,
      };
    }
    if (!isAdmin && !isApprover) {
      throw new PolicyDeniedError("Approver or admin role required to approve execution ticket.", {
        ruleId: "APPROVER_ROLE_REQUIRED",
      });
    }
    // Strict Separation of Duties (NO admin self-approval bypass!)
    if (isInitiator) {
      throw new PolicyDeniedError(
        "Separation of Duties violation: run initiator cannot self-approve execution ticket.",
        { ruleId: "SOD_SELF_APPROVAL_DENIED" },
      );
    }

    const effectiveArgs: Record<string, unknown> = isEditApprove
      ? editedArgs!
      : (options.toolArguments ?? pending.tool_arguments ?? {});

    // Re-validate edited/approved arguments through anti-spoofing, ShellAstGuard, FidesGuard & JSON Schema BEFORE execution
    assertNoPrincipalSpoofing(effectiveArgs, {
      authenticatedTenantId: options.principal.tenant_id,
      authenticatedUserId: options.principal.user_id,
    });
    const targetTool = this.tools.find((t) => t.spec.name === pending.tool_name) ?? null;
    if (targetTool !== null) {
      const schema = targetTool.spec.input_schema;
      const props = schema["properties"] as Record<string, unknown> | undefined;
      const req = schema["required"] as readonly unknown[] | undefined;
      const hasSchemaConstraints =
        (props && Object.keys(props).length > 0) ||
        (req && req.length > 0) ||
        schema["additionalProperties"] === false;
      if (hasSchemaConstraints) {
        const val = ToolArgumentValidator.validate(schema, effectiveArgs);
        if (!val.ok) {
          throw new PolicyDeniedError(
            `Resumed arguments failed JSON Schema validation: ${val.hint ?? val.error_code ?? "INVALID_ARGUMENTS"}`,
            { ruleId: "EDITED_ARGS_SCHEMA_INVALID" },
          );
        }
      }
      this.control_plane.assertToolAllowed(targetTool.spec.name, targetTool.spec.permission_tier);
      if (targetTool.spec.permission_tier === PermissionTier.L3_FORBIDDEN) {
        throw new PolicyDeniedError(
          `L3 tool '${targetTool.spec.name}' unconditionally denied.`,
          { ruleId: "L3_DENY" },
        );
      }
    }
    if (typeof effectiveArgs["command"] === "string") {
      const shellVerdict = this.policy_engine.shell_guard.inspectCommand(effectiveArgs["command"]);
      if (shellVerdict.action === PolicyAction.DENY) {
        throw new PolicyDeniedError(shellVerdict.reason, { ruleId: shellVerdict.rule_id });
      }
    }
    const resumeFides = new FidesGuard();
    resumeFides.assertToolSafe({
      toolName: pending.tool_name,
      arguments: effectiveArgs,
      isEgress: targetTool?.spec.is_egress ?? false,
    });

    // Fail-closed dual-authority Ed25519 receipt verification whenever receipt_verifier is configured
    if (this.policy_engine.receipt_verifier !== null) {
      if (options.receipts == null) {
        throw new PolicyDeniedError(
          "Dual-authority Ed25519 receipts are required when receipt_verifier is configured.",
          { ruleId: "RECEIPTS_REQUIRED" },
        );
      }
      this.policy_engine.receipt_verifier.verifyAndConsume({
        approval: options.receipts[0],
        action: options.receipts[1],
        toolName: pending.tool_name,
        arguments: effectiveArgs,
        expectedPlanHash: options.expectedPlanHash ?? null,
      });
    }

    pending.resolved = true;
    this.deletePendingTicket(options.runId);
    rv.pending_ticket_id = null;
    rv.pending_action_digest = null;

    const resolvedDecision = isEditApprove ? "edit_and_approve" : "approved";
    let toolExecuted = false;

    if (targetTool !== null) {
      const toolMap: Record<string, ToolProtocol> = {};
      for (const t of this.tools) toolMap[t.spec.name] = t;
      const approvedPlanCtrl = new PlanModeController({
        mode: PermissionMode.BYPASS_PERMISSIONS,
        inIsolatedSandbox: true,
      });
      const resumeHost = {
        tool_map: toolMap,
        circuit_breaker: new ToolCircuitBreaker(),
        policy: new GovernancePolicyEngine({
          controlPlane: this.control_plane,
          trustLadder: this.policy_engine.trust_ladder,
          shellGuard: this.policy_engine.shell_guard,
          opa: this.policy_engine.opa,
          receiptVerifier: null,
        }),
        plan_mode: approvedPlanCtrl,
        hooks: new HookEngine(),
        compaction: this.compaction.forkForRun(),
        fides: resumeFides,
        doom_loop: new DoomLoopDetector(),
        otel: this.otel,
      };
      const callId = pending.call_id || this.env.id_gen.nextId("res_tc");
      const toolCall = createToolCall({
        call_id: callId,
        name: targetTool.spec.name,
        arguments: effectiveArgs,
      });
      const idemKey =
        typeof effectiveArgs["idempotency_key"] === "string"
          ? effectiveArgs["idempotency_key"]
          : options.ticketId;
      const tr = await dispatchGovernedTool(
        resumeHost,
        toolCall,
        targetTool,
        options.principal,
        "tool",
        idemKey,
      );
      toolExecuted = true;
      const sess = this.sessions.get(rv.session_id);
      if (sess) {
        sess.messages.push(
          createMessage({
            message_id: this.env.id_gen.nextId("res_asst"),
            role: "assistant",
            content: "",
            tool_calls: [toolCall],
          }),
          createMessage({
            message_id: this.env.id_gen.nextId("res_tr"),
            role: "tool",
            content: JSON.stringify(tr.envelope.toJSON()),
            tool_result: tr,
            taint: tr.taint,
          }),
        );
        this.saveSession(sess);
      }
      this.emit(options.runId, "tool_executed", {
        tool: targetTool.spec.name,
        ok: tr.envelope.ok,
        call_id: callId,
        resumed: true,
      });
      rv.status = tr.envelope.ok ? "completed" : "failed";
      rv.answer = tr.envelope.ok
        ? JSON.stringify(tr.envelope.data ?? { ok: true })
        : `Tool '${targetTool.spec.name}' failed after approval: ${tr.envelope.error_code ?? "ERROR"} ${tr.envelope.hint ?? ""}`.trim();
    } else {
      rv.status = "completed";
      if (!rv.answer.trim()) {
        rv.answer = isEditApprove
          ? `Edited and approved by ${options.principal.user_id}${reason.trim() ? `: ${reason.trim()}` : "."}`
          : reason.trim()
            ? `Approved by ${options.principal.user_id}: ${reason.trim()}`
            : `Approved by ${options.principal.user_id}.`;
      }
    }

    this.saveRun(rv);
    this.emit(options.runId, "approval_resolved", {
      ticket_id: options.ticketId,
      decision: resolvedDecision,
      tool_executed: toolExecuted,
      ...(isEditApprove ? { edited_args: editedArgs } : {}),
      by: options.principal.user_id,
    });
    if (rv.status === "failed") {
      this.emit(options.runId, "error", {
        answer: rv.answer,
        decision: resolvedDecision,
        tool_executed: toolExecuted,
      });
    } else {
      this.emit(options.runId, "completed", {
        answer: rv.answer,
        decision: resolvedDecision,
        tool_executed: toolExecuted,
        ...(isEditApprove ? { edited_args: editedArgs } : {}),
      });
    }
    return {
      ...cloneRun(rv),
      final_output: rv.answer,
      ticket_id: options.ticketId,
    };
  }

  public setKillSwitch(options: {
    principal: Principal;
    level: KillSwitchLevel;
    standardLevel?: StandardKillSwitchLevel;
    reason?: string;
    shedTools?: readonly string[];
    shedLanes?: readonly string[];
    updatedBy?: string;
  }): Record<string, unknown> {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required.", { ruleId: "ADMIN_RBAC_DENY" });
    }
    const reason = options.reason ?? "";
    const updatedBy = options.updatedBy ?? options.principal.user_id;
    if (options.standardLevel !== undefined) {
      this.control_plane.applyStandard(options.standardLevel, {
        reason,
        updatedBy,
        shedTools: options.shedTools,
        shedLanes: options.shedLanes,
      });
    } else {
      this.control_plane.setLevel(options.level, {
        reason,
        updatedBy,
        shedTools: options.shedTools,
        shedLanes: options.shedLanes,
      });
    }
    return {
      ok: true,
      service: "MeowHarness",
      ...this.control_plane.standardState,
      level: options.level,
      reason,
    };
  }

  public getRun(options: { principal: Principal; runId: string }): RunView {
    const rv = this.runs.get(options.runId);
    if (!rv || rv.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Run '${options.runId}' not found`);
    }
    return cloneRun(rv);
  }

  public async arewindSession(options: {
    principal: Principal;
    sessionId: string;
    mode: RewindMode;
    targetMessageId?: string | null;
    checkpointId?: string | null;
  }): Promise<Record<string, unknown>> {
    const sess = this.sessions.get(options.sessionId);
    if (!sess || sess.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sessionId}' not found`);
    }
    const res = await this.rewind_controller.rewind({
      messages: sess.messages,
      mode: options.mode,
      targetMessageId: options.targetMessageId ?? null,
      checkpointer: options.checkpointId ? this.checkpointer : null,
      checkpointId: options.checkpointId ?? null,
    });
    sess.messages = [...res.remaining_messages];
    this.saveSession(sess);
    return {
      session_id: sess.session_id,
      mode: res.mode,
      rewound_messages: res.rewound_messages,
      checkpoint_restored: res.checkpoint_restored,
      summary_added: res.summary_added,
      remaining_count: sess.messages.length,
      redo_supported: res.redo_supported,
      git_commit_recommended: res.git_commit_recommended,
      untracked_side_effects: res.untracked_side_effects,
      warning: res.warning,
    };
  }

  public recordFeedback(options: {
    principal: Principal;
    traceId: string;
    score: number;
    kind?: FeedbackKind;
    runId?: string;
    reason?: string;
  }): TraceFeedbackRecord {
    if (options.runId) {
      this.getRun({ principal: options.principal, runId: options.runId });
    }
    return this.otel.recordFeedback({
      traceId: options.traceId,
      score: options.score,
      kind: options.kind,
      runId: options.runId,
      tenantId: options.principal.tenant_id,
      reason: options.reason,
    });
  }

  public exportRunReplay(options: {
    principal: Principal;
    runId: string;
    format?: "jsonl" | "html";
    contentMode?: "metadata_only" | "full";
  }): string {
    const rv = this.getRun({ principal: options.principal, runId: options.runId });
    const evts = this.eventsAfter({ principal: options.principal, runId: options.runId, lastSeq: 0 });
    const steps: TrajectoryStepRecord[] = evts.map((ev, i) => {
      let kind: TrajectoryStepRecord["kind"] = "decision";
      if (
        ev.event_type === "failed" ||
        ev.event_type === "policy_denied" ||
        ev.event_type === "hook_blocked" ||
        ev.event_type === "output_blocked"
      ) {
        kind = "error";
      } else if (ev.event_type.includes("retry")) {
        kind = "retry";
      } else if (ev.event_type.includes("tool")) {
        kind = "tool_call";
      } else if (ev.event_type.includes("verifier")) {
        kind = "verifier";
      } else if (ev.event_type === "completed" || ev.event_type === "token_delta") {
        kind = "assistant";
      }
      return {
        step_index: i + 1,
        kind,
        name: ev.event_type,
        status: kind === "error" ? "error" : "ok",
        trace_id: rv.trace_id ?? "",
        content: JSON.stringify(ev.payload),
        failed: kind === "error" || kind === "retry",
        timestamp: ev.timestamp_utc.toISOString(),
        metadata: { seq: ev.seq, run_id: rv.run_id, session_id: rv.session_id },
      };
    });
    const mode = options.contentMode ?? "metadata_only";
    if ((options.format ?? "jsonl") === "html") {
      return exportTrajectoryReplayHtml(steps, {
        title: `MeowHarness Replay: ${rv.run_id}`,
        runId: rv.run_id,
        contentMode: mode,
      });
    }
    return exportTrajectoryJsonl(steps, { contentMode: mode });
  }

  public static isStickyCanaryTenant(
    tenantId: string,
    options: { rolloutPct: number; salt?: string },
  ): boolean {
    return coreIsStickyCanaryTenant(tenantId, options);
  }

  public async runReadonlyShadowRun(options: {
    principal: Principal;
    prompt: string;
    shadowLlm: LLMProviderProtocol;
    shadowHasWriteSideEffects?: boolean;
    sessionId?: string | null;
  }): Promise<[RunView, Record<string, unknown>]> {
    const primary = await this.astartRun({
      principal: options.principal,
      prompt: options.prompt,
      sessionId: options.sessionId ?? null,
    });
    if (options.shadowHasWriteSideEffects) {
      return [primary, { shadow_executed: false, reason: "BLOCKED_SHADOW_WRITE_SIDE_EFFECT" }];
    }
    const readonlyTools = this.tools.filter(
      (t) => t.spec.permission_tier === PermissionTier.L0_READ && !t.spec.mutates_workspace,
    );
    const shadowLoop = new PureHarnessLoop({
      llm: options.shadowLlm,
      tools: readonlyTools,
      planMode: new PlanModeController({ mode: PermissionMode.PLAN, preserveStaticToolPrefix: true }),
      policy: this.policy_engine,
      env: this.env,
    });
    try {
      const shadowRes = await shadowLoop.arun({
        userInput: options.prompt,
        principal: options.principal,
        sessionId: `shadow_${primary.run_id}`,
        maxSteps: 4,
        unattendedReadonly: true,
      });
      return [
        primary,
        {
          shadow_executed: true,
          shadow_stop_reason: shadowRes.stop_reason,
          matched: shadowRes.final_answer === primary.answer,
        },
      ];
    } catch (err) {
      return [
        primary,
        {
          shadow_executed: true,
          matched: false,
          shadow_error: err instanceof Error ? err.message : String(err),
        },
      ];
    }
  }

  public releaseBundle(
    options: {
      policySha256?: string;
      modelSnapshots?: Record<string, string>;
      promptRegistry?: { promptBundleSha256(): string } | null;
    } = {},
  ): ReleaseBundle {
    const activeModel =
      this.llm instanceof OpenAICompatibleHarnessLLM
        ? this.llm.configured_model
        : "local_deterministic";
    const hooksPath = path.join(this.workspace_root, ".agents", "hooks", "hooks.json");
    const hooksSha = fs.existsSync(hooksPath)
      ? crypto.createHash("sha256").update(fs.readFileSync(hooksPath)).digest("hex")
      : sha256Hex("meowharness-default-hooks-v1");
    return createReleaseBundle({
      service: "MeowHarness",
      codeVersion: VERSION,
      modelSnapshots: options.modelSnapshots ?? { primary: activeModel },
      promptSha256:
        options.promptRegistry?.promptBundleSha256() ??
        sha256Hex({
          service: "MeowHarness",
          tools: this.tools.map((t) => t.spec.name).sort(),
          env: this.settings.environment,
        }),
      skillsSha256: sha256Hex(this.skills_root),
      hooksSha256: hooksSha,
      policySha256:
        options.policySha256 ||
        sha256Hex({
          kill_switch: this.control_plane.level,
          sandbox: this.in_isolated_sandbox,
          degradation: this.degradation_level,
        }),
      schemaVersion: "1.0",
    });
  }

  public listComponents(): Record<string, unknown> {
    return {
      architecture: "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
      codeact_http_exposed: false,
      browser_slot_enabled: this.browser_slot_enabled,
      components: [
        "policy-check",
        "verify",
        "compact",
        "skills",
        "repomap",
        "garden",
        "budget-estimate",
        "telemetry",
        "browser-check",
        "browser-ax-truncate",
        "browser-crop",
      ],
      tools: this.tools.map((t) => t.spec.name),
      workspace_root: this.workspace_root,
      skills_root: this.skills_root,
    };
  }

  public async componentPolicyCheck(options: {
    principal: Principal;
    toolName: string;
    arguments?: Record<string, unknown>;
    permissionTier?: PermissionTier;
    mutatesWorkspace?: boolean;
    mode?: PermissionMode;
  }): Promise<Record<string, unknown>> {
    const spec = new ToolSpec({
      name: options.toolName,
      description: `Policy probe for ${options.toolName}`,
      permission_tier: options.permissionTier ?? PermissionTier.L2_HIGH_RISK_WRITE,
      mutates_workspace: options.mutatesWorkspace ?? false,
      strict: false,
    });
    try {
      const dec = await this.policy_engine.authorizeTool({
        spec,
        arguments: options.arguments ?? {},
        principal: options.principal,
        mode: options.mode ?? PermissionMode.DEFAULT,
        consumeReceipt: false,
      });
      return {
        allowed: dec.action === "allow",
        action: dec.action,
        rule_id: dec.rule_id,
        reason: dec.reason,
      };
    } catch (err) {
      if (err instanceof PolicyDeniedError) {
        return {
          allowed: false,
          action: "deny",
          rule_id: err.error_code,
          reason: err.message,
        };
      }
      const msg = err instanceof Error ? err.message : String(err);
      const code =
        err && typeof err === "object" && "error_code" in err
          ? String((err as { error_code: unknown }).error_code)
          : "APPROVAL_REQUIRED";
      return {
        allowed: false,
        action: code === "APPROVAL_REQUIRED" ? "ask" : "deny",
        rule_id: code,
        reason: msg,
      };
    }
  }

  public async componentVerify(
    options: {
      workspaceRoot?: string | null;
      workspaceMutated?: boolean;
      checkDocGardening?: boolean;
      verifierScript?: string | null;
    } = {},
  ): Promise<Record<string, unknown>> {
    const root = path.resolve(options.workspaceRoot ?? this.workspace_root);
    const harbor = options.verifierScript
      ? new HarborIsolatedVerifier({
          verifierScript: options.verifierScript,
          workdir: root,
        })
      : null;
    const verifier = new MultiStageStopVerifier({
      workspaceRoot: root,
      harborVerifier: harbor,
      checkDocGardening: options.checkDocGardening ?? false,
      requireOnlyWhenMutated: false,
    });
    const res = await verifier.verify({
      workspaceMutated: options.workspaceMutated ?? true,
      messages: [],
      context: { workspace_root: root },
    });
    return {
      status: res.status,
      passed: res.passed,
      summary: res.summary,
      feedback_prompt: res.feedback_prompt,
      evidence: res.evidence,
    };
  }

  public componentCompact(options: {
    messages: ReadonlyArray<{ role: string; content: string; message_id?: string; pinned?: boolean }>;
    targetCount?: number;
    summaryId?: string;
  }): Record<string, unknown> {
    const msgs: Message[] = options.messages.map((m, idx) =>
      createMessage({
        message_id: m.message_id ?? `cmp_${idx + 1}`,
        role: (m.role as MessageRole) || "user",
        content: m.content,
        pinned: Boolean(m.pinned),
      }),
    );
    const beforeTokens = this.compaction.estimateTokens(msgs);
    let compacted =
      options.targetCount !== undefined
        ? projectToolPairClosure(msgs, { targetCount: Math.max(2, options.targetCount) })
        : this.compaction.compactHistorySidecar(msgs, {
            summaryId: options.summaryId ?? this.env.id_gen.nextId("sum"),
          });
    if (compacted.length > msgs.length) {
      compacted = msgs;
    }
    const afterTokens = this.compaction.estimateTokens(compacted);
    return {
      before_count: msgs.length,
      after_count: compacted.length,
      before_tokens: beforeTokens,
      after_tokens: afterTokens,
      messages: compacted.map((m) => ({
        message_id: m.message_id,
        role: m.role,
        content: m.content,
        pinned: m.pinned,
      })),
    };
  }

  public componentListSkills(options: { skillsRoot?: string | null } = {}): Record<string, unknown> {
    const root = path.resolve(options.skillsRoot ?? this.skills_root);
    const cat = new SkillCatalog(root);
    cat.discover();
    const index = cat.level1Index();
    return { skills_root: root, count: index.length, skills: index };
  }

  public componentActivateSkill(options: {
    name: string;
    skillsRoot?: string | null;
    tenantId?: string | null;
  }): Record<string, unknown> {
    const root = path.resolve(options.skillsRoot ?? this.skills_root);
    const cat = new SkillCatalog(root);
    cat.discover();
    const res = cat.activateLevel2(options.name);
    if (options.tenantId) {
      let bucket = this.activatedSkillsByTenant.get(options.tenantId);
      if (!bucket) {
        bucket = new Set();
        this.activatedSkillsByTenant.set(options.tenantId, bucket);
      }
      bucket.add(options.name);
    }
    return res;
  }

  public componentRepoMap(
    options: {
      workspaceRoot?: string | null;
      maxMapTokens?: number;
      chatFiles?: readonly string[];
      mentionedIdentifiers?: readonly string[];
    } = {},
  ): Record<string, unknown> {
    const root = path.resolve(options.workspaceRoot ?? this.workspace_root);
    const builder = new RepoMapBuilder(root, { maxMapTokens: options.maxMapTokens ?? 1024 });
    const repoMap = builder.buildMap({
      chatFiles: options.chatFiles,
      mentionedIdentifiers: options.mentionedIdentifiers,
    });
    return {
      workspace_root: root,
      max_map_tokens: builder.max_map_tokens,
      repo_map: repoMap,
    };
  }

  public componentDocGardening(
    options: { workspaceRoot?: string | null } = {},
  ): DocGardeningReport {
    return runEntropyDocGardeningCheck(options.workspaceRoot ?? this.workspace_root);
  }

  /**
   * Vehicle 7: Exact Rational USD budget estimation for a candidate model/token call.
   */
  public componentBudgetEstimate(options: {
    model: string;
    inputTokens?: number;
    outputTokens?: number;
    cacheReadTokens?: number;
    cacheWriteTokens?: number;
    isBatch?: boolean;
  }): Record<string, unknown> {
    const configuredModel =
      this.llm instanceof OpenAICompatibleHarnessLLM ? this.llm.configured_model : null;
    const pricing = ModelPricingRegistry.default({
      extraModels: configuredModel ? [configuredModel] : [],
    });
    const price = pricing.get(options.model);
    const inputTokens = Math.max(0, Math.trunc(options.inputTokens ?? 0));
    const outputTokens = Math.max(0, Math.trunc(options.outputTokens ?? 0));
    const cacheReadTokens = Math.max(0, Math.trunc(options.cacheReadTokens ?? 0));
    const cacheWriteTokens = Math.max(0, Math.trunc(options.cacheWriteTokens ?? 0));
    const isBatch = Boolean(options.isBatch);
    const usage = new UsageMetrics({
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cache_read_tokens: cacheReadTokens,
      cache_write_tokens: cacheWriteTokens,
    });
    const exactCost = price.calculateCost(usage, { isBatch });
    const worstCase = price.worstCaseCost({
      estimatedInputTokens: inputTokens + cacheReadTokens + cacheWriteTokens,
      maxOutputTokens: outputTokens,
    });
    return {
      model: options.model,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cache_read_tokens: cacheReadTokens,
      cache_write_tokens: cacheWriteTokens,
      is_batch: isBatch,
      exact_usd: exactCost.toString(),
      approx_usd: Number(exactCost.toNumber().toFixed(8)),
      worst_case_usd: worstCase.toString(),
    };
  }

  /**
   * Vehicle 8: OTel GenAI telemetry & $/completed_task summary.
   */
  public componentTelemetrySummary(): Record<string, unknown> {
    return {
      billing_side: this.otel.billing_side,
      content_mode: this.otel.content_mode,
      completed_tasks: this.otel.completed_tasks,
      total_billed_usd: this.otel.total_billed_usd.toString(),
      usd_per_completed_task: this.otel.usd_per_completed_task.toString(),
      pending_spans: this.otel.spans.length,
      flushed_spans: this.otel.flushed.length,
      allowed_tools: [...this.otel.allowed_tools].sort(),
    };
  }

  /**
   * Browser Slot: Dual CDP domain guard check & soft-block real-success evaluation.
   */
  public componentBrowserCheckUrl(options: {
    url: string;
    allowedDomains?: readonly string[] | null;
    htmlOrText?: string | null;
    statusCode?: number;
  }): Record<string, unknown> {
    let parsed: URL;
    try {
      parsed = new URL(options.url.trim());
    } catch {
      return {
        allowed: false,
        url: options.url,
        hostname: "",
        rule_id: "BROWSER_INVALID_URL",
        reason: "Invalid URL format.",
        real_success: false,
        browser_slot_enabled: this.browser_slot_enabled,
      };
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return {
        allowed: false,
        url: parsed.toString(),
        hostname: parsed.hostname,
        rule_id: "BROWSER_SCHEME_DENY",
        reason: "Only http:// and https:// URLs are permitted.",
        real_success: false,
        browser_slot_enabled: this.browser_slot_enabled,
      };
    }
    const guard =
      options.allowedDomains && options.allowedDomains.length > 0
        ? new DualCdpDomainGuard(options.allowedDomains)
        : this.browser_domain_guard;
    try {
      guard.assertNavigationAllowed(parsed.hostname);
    } catch (err) {
      const ruleId = err instanceof PolicyDeniedError ? err.error_code : "BROWSER_DOMAIN_DENY";
      const reason = err instanceof Error ? err.message : String(err);
      return {
        allowed: false,
        url: parsed.toString(),
        hostname: parsed.hostname,
        rule_id: ruleId,
        reason,
        real_success: false,
        browser_slot_enabled: this.browser_slot_enabled,
      };
    }
    const realSuccess =
      options.htmlOrText !== undefined && options.htmlOrText !== null
        ? isRealBrowserSuccess({
            htmlOrText: options.htmlOrText,
            statusCode: options.statusCode,
          })
        : (options.statusCode ?? 200) < 400;
    return {
      allowed: true,
      url: parsed.toString(),
      hostname: parsed.hostname,
      real_success: realSuccess,
      browser_slot_enabled: this.browser_slot_enabled,
    };
  }

  /**
   * Browser Slot: AXTree 80/20 truncation.
   */
  public componentBrowserAxTruncate(options: {
    lines: readonly string[];
    maxLines?: number;
  }): Record<string, unknown> {
    const out = truncateAxTree8020(options.lines, { maxLines: options.maxLines });
    return {
      before_lines: options.lines.length,
      after_lines: out.length,
      truncated: out.length < options.lines.length,
      lines: out,
    };
  }

  /**
   * Browser Slot: Absolute-pixel crop (or server-prescale mapped crop).
   */
  public componentBrowserCrop(options: {
    imageWidth: number;
    imageHeight: number;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
    prescale?: boolean;
    maxEdge?: number;
    maxTokens?: number;
    patchSize?: number;
  }): Record<string, unknown> {
    if (options.prescale) {
      return {
        mode: "prescale",
        ...cropWithServerPrescale({
          originalWidth: options.imageWidth,
          originalHeight: options.imageHeight,
          x1: options.x1,
          y1: options.y1,
          x2: options.x2,
          y2: options.y2,
          maxEdge: options.maxEdge,
          maxTokens: options.maxTokens,
          patchSize: options.patchSize,
        }),
      };
    }
    return {
      mode: "absolute",
      crop_box: cropAbsolutePixelBox({
        imageWidth: options.imageWidth,
        imageHeight: options.imageHeight,
        x1: options.x1,
        y1: options.y1,
        x2: options.x2,
        y2: options.y2,
      }),
    };
  }

  public acpManifest(options: { principal?: Principal | null } = {}): Record<string, unknown> {
    const base: Record<string, unknown> = {
      protocol: "acp/1.0",
      name: "MeowHarness",
      version: VERSION,
      modes: Object.values(PermissionMode),
      browser_slot_enabled: this.browser_slot_enabled,
      release_bundle: this.releaseBundle(),
      capabilities: {
        planMode: true,
        steer: true,
        forkSession: true,
        rewindSession: true,
        mandatoryVerifier: true,
        browserSlot: this.browser_slot_enabled,
        acpSessions: true,
        acpJsonRpc: true,
      },
    };
    if (options.principal) {
      base["activated_skills"] = [
        ...(this.activatedSkillsByTenant.get(options.principal.tenant_id) ?? []),
      ].sort();
    }
    return base;
  }
}
