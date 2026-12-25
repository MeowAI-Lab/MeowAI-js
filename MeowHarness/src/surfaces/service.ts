/**
 * Shared MeowHarnessService backing CLI, REST+SSE/AG-UI, ACP & MCP Server.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  BearerAuthError,
  OpenAICompatibleChatAdapter,
  OpenAICompatibleConfig,
  type ReleaseBundle,
  createReleaseBundle,
  isDevEnvironment,
  resolveLlmProviderMode,
  timingSafeEqualStr,
  verifySignedBearerToken,
} from "@meowai/core";

import { HarnessSettings } from "../config.js";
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
import { DeterministicEnv, sha256Hex } from "../domain/ports.js";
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
import { PlanModeController } from "../vehicles/governance/hooks-and-plan.js";
import {
  GovernancePolicyEngine,
  type KillSwitchLevel,
  RuntimeControlPlane,
} from "../vehicles/governance/policy-and-receipts.js";
import {
  ModelPricingRegistry,
  PerRunBudgetController,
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
  readonly action_digest: string;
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
  public readonly provider_name = "openai";
  private readonly cfg: OpenAICompatibleConfig;
  private readonly adapter: OpenAICompatibleAdapterLike;

  public constructor(
    configOrOptions?:
      | OpenAICompatibleConfig
      | {
          config?: OpenAICompatibleConfig | null;
          adapter?: OpenAICompatibleAdapterLike | null;
        }
      | null,
  ) {
    if (configOrOptions instanceof OpenAICompatibleConfig) {
      this.cfg = configOrOptions;
      this.adapter = new OpenAICompatibleChatAdapter(this.cfg);
    } else {
      this.cfg = configOrOptions?.config ?? OpenAICompatibleConfig.fromEnv();
      this.adapter = configOrOptions?.adapter ?? new OpenAICompatibleChatAdapter(this.cfg);
    }
  }

  public get configured_model(): string {
    return this.cfg.model;
  }

  public async aclose(): Promise<void> {
    if (typeof this.adapter.aclose === "function") {
      await this.adapter.aclose();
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
        if (texts.length > 0) {
          wm["reasoning_content"] = texts.join("\n");
        }
        const sig = sameBlocks.find((b) => b.signature)?.signature;
        if (sig) {
          wm["thought_signature"] = sig;
        }
      }
      wireMsgs.push(wm);
    }

    const tools = options.tools ?? [];
    const wireTools = tools.map((t) => ({
      type: "function",
      function: {
        name: t.name,
        description: t.description,
        parameters: t.input_schema,
        strict: t.strict,
      },
    }));

    const rawModel = (options.model ?? "").trim();
    const resolvedModel =
      !rawModel || SYNTHETIC_MODEL_ALIASES.has(rawModel) ? this.cfg.model : rawModel;

    let extraBody: Record<string, unknown> | null = null;
    const rawProviderOptions = options.metadata?.["provider_options"];
    if (
      rawProviderOptions &&
      typeof rawProviderOptions === "object" &&
      !Array.isArray(rawProviderOptions)
    ) {
      const safeExtra: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rawProviderOptions as Record<string, unknown>)) {
        if (!RESERVED_OPENAI_BODY_KEYS.has(k) && v !== undefined) {
          safeExtra[k] = v;
        }
      }
      if (Object.keys(safeExtra).length > 0) {
        extraBody = safeExtra;
      }
    }

    const res = await this.adapter.complete(wireMsgs, {
      model: resolvedModel,
      tools: wireTools.length > 0 ? wireTools : null,
      toolChoice: wireTools.length > 0 ? (options.toolChoice ?? "auto") : null,
      temperature: options.temperature ?? 0.0,
      maxTokens: options.maxTokens ?? 1024,
      ...(extraBody !== null ? { extraBody } : {}),
    });

    const tcs = res.tool_calls.map((tc) =>
      createToolCall({
        call_id: tc.call_id,
        name: tc.name,
        arguments: tc.malformed_json ? { _raw: tc.raw_arguments ?? "" } : tc.arguments,
      }),
    );
    const hBlocks = res.reasoning_blocks.map((b) =>
      createReasoningBlock({
        provider: b.provider,
        text: b.text,
        signature: b.signature,
      }),
    );

    let mappedStop: StopReason;
    if (tcs.length > 0) {
      mappedStop = StopReason.TOOL_USE;
    } else if (res.stop_reason === "max_tokens") {
      mappedStop = StopReason.MAX_TOKENS;
    } else if (res.stop_reason === "refusal" || res.stop_reason === "content_filter") {
      mappedStop = StopReason.REFUSAL;
    } else {
      mappedStop = StopReason.COMPLETED;
    }

    const uncachedInputTokens = Math.max(0, res.prompt_tokens - res.cached_tokens);

    return createModelResponse({
      response_id: `resp_oai_${crypto.randomUUID()}`,
      provider: "openai",
      model: res.model,
      message: createMessage({
        message_id: `msg_oai_${crypto.randomUUID()}`,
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
  private readonly sessions = new Map<string, SessionView>();
  private readonly runs = new Map<string, RunView>();
  private readonly events = new Map<string, RunEvent[]>();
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
      options.skillsRoot ?? path.join(this.workspace_root, ".agents", "skills"),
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
    this.llm =
      options.llm ??
      (resolveLlmProviderMode("MEOW_LLM_PROVIDER", envVars) === "openai_compat"
        ? new OpenAICompatibleHarnessLLM(OpenAICompatibleConfig.fromEnv({ env: envVars }))
        : new DeterministicLocalHarnessLLM());
    this.tools = options.tools ? [...options.tools] : [new WorkspaceProbeTool()];

    if (options.oauth) {
      this.oauth = options.oauth;
    } else {
      const staticTokens: Record<string, TokenClaims> = {};
      if (isDevEnvironment(this.settings.environment)) {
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
          staticTokens[envAdminTok] = {
            tenant_id: "tenant_default",
            user_id: "admin_env",
            roles: ["admin"],
            scopes: ["read", "write", "admin"],
            aud: "https://meowharness.local/mcp",
          };
        }
      }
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
      this.oauth = new OAuthConfig({
        tokens: staticTokens,
        hmacSecret: resolvedHmacSecret,
      });
    }

    const envDb = (this.settings.sqlite_path ?? "").trim();
    const resolvedDb =
      options.sqlitePath !== undefined ? options.sqlitePath : envDb || null;
    if (resolvedDb !== null) {
      this.initSqlite(resolvedDb);
    }
  }

  public get kill_switch(): RuntimeControlPlane {
    return this.control_plane;
  }

  public async aclose(): Promise<void> {
    if (typeof this.llm.aclose === "function") {
      await this.llm.aclose();
    }
    this.close();
  }

  public close(): void {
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
  }

  public async astartRun(options: {
    principal: Principal;
    prompt: string;
    sessionId?: string | null;
    mode?: PermissionMode;
    maxSteps?: number;
  }): Promise<RunView> {
    this.control_plane.assertModelAllowed();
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
      env: this.env,
    });
    const loopRes = await loop.arun({
      userInput: options.prompt,
      principal: options.principal,
      sessionId: sid,
      maxSteps: options.maxSteps ?? 6,
      priorMessages: sess.messages,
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
    };
    setBoundedMap(this.runs, rid, rv, this.maxRuns);
    if (pendingTicketId !== null) {
      setBoundedMap(
        this.pendingTickets,
        rid,
        {
          ticket_id: pendingTicketId,
          run_id: rid,
          tenant_id: options.principal.tenant_id,
          initiator_user_id: options.principal.user_id,
          tool_name: pendingToolName,
          action_digest: pendingActionDigest ?? "",
          resolved: false,
        },
        this.maxRuns,
      );
    }
    this.saveRun(rv);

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

  public listSessions(options: { principal: Principal }): SessionView[] {
    const out: SessionView[] = [];
    for (const s of this.sessions.values()) {
      if (s.tenant_id === options.principal.tenant_id) {
        out.push(cloneSession(s));
      }
    }
    return out;
  }

  public forkSession(options: { principal: Principal; sourceId: string }): SessionView {
    const src = this.sessions.get(options.sourceId);
    if (!src || src.tenant_id !== options.principal.tenant_id) {
      throw new Error(`Session '${options.sourceId}' not found`);
    }
    const nid = this.nextUniqueId("sess", this.sessions);
    const forked: SessionView = {
      session_id: nid,
      tenant_id: src.tenant_id,
      user_id: options.principal.user_id,
      title: `${src.title} (fork)`,
      mode: src.mode,
      tags: [...src.tags],
      messages: src.messages.map((m) =>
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
      ),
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
    this.pendingTickets.delete(options.runId);
    this.saveRun(rv);
    this.emit(options.runId, "aborted", { by: options.principal.user_id });
    return cloneRun(rv);
  }

  public abortRun(options: { principal: Principal; runId: string }): RunView {
    return this.abort(options);
  }

  /**
   * Wave C-06: Resume a harness run with Approve / Reject / Respond (direct human answer skipping tool).
   */
  public resumeRun(options: {
    principal: Principal;
    runId: string;
    ticketId: string;
    decision: ResumeDecision;
    reason?: string;
    responseText?: string | null;
    actionDigest?: string | null;
    editedArgs?: Record<string, unknown> | null;
  }): ResumeRunView {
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
    const isEditApprove = options.decision === "edit_and_approve";
    if (isEditApprove) {
      if (
        !options.editedArgs ||
        typeof options.editedArgs !== "object" ||
        Array.isArray(options.editedArgs)
      ) {
        throw new PolicyDeniedError("Decision 'edit_and_approve' requires edited_args.", {
          ruleId: "EDITED_ARGS_REQUIRED",
        });
      }
      const expectedEditedDigest = sha256Hex({
        tool_name: pending.tool_name,
        arguments: options.editedArgs,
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
      const reply = (options.responseText || reason || "").trim();
      if (!reply) {
        throw new PolicyDeniedError("Decision 'respond' requires non-empty response_text.", {
          ruleId: "HUMAN_RESPONSE_REQUIRED",
        });
      }
      pending.resolved = true;
      this.pendingTickets.delete(options.runId);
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
      pending.resolved = true;
      this.pendingTickets.delete(options.runId);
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
      return {
        ...cloneRun(rv),
        final_output: rv.answer,
        ticket_id: options.ticketId,
      };
    }
    const isAdmin = options.principal.roles.includes("admin");
    if (!isAdmin && !options.principal.roles.includes("approver")) {
      throw new PolicyDeniedError("Approver or admin role required to approve execution ticket.", {
        ruleId: "APPROVER_ROLE_REQUIRED",
      });
    }
    if (
      !isAdmin &&
      pending.initiator_user_id &&
      pending.initiator_user_id === options.principal.user_id
    ) {
      throw new PolicyDeniedError(
        "Separation of Duties violation: run initiator cannot self-approve execution ticket.",
        { ruleId: "SOD_SELF_APPROVAL_DENIED" },
      );
    }
    pending.resolved = true;
    this.pendingTickets.delete(options.runId);
    rv.pending_ticket_id = null;
    rv.pending_action_digest = null;
    rv.status = "completed";
    if (!rv.answer.trim()) {
      rv.answer = isEditApprove
        ? `Edited and approved by ${options.principal.user_id}${reason.trim() ? `: ${reason.trim()}` : "."}`
        : reason.trim()
          ? `Approved by ${options.principal.user_id}: ${reason.trim()}`
          : `Approved by ${options.principal.user_id}.`;
    }
    this.saveRun(rv);
    const resolvedDecision = isEditApprove ? "edit_and_approve" : "approved";
    this.emit(options.runId, "approval_resolved", {
      ticket_id: options.ticketId,
      decision: resolvedDecision,
      ...(isEditApprove ? { edited_args: options.editedArgs } : {}),
      by: options.principal.user_id,
    });
    this.emit(options.runId, "completed", {
      answer: rv.answer,
      decision: resolvedDecision,
      ...(isEditApprove ? { edited_args: options.editedArgs } : {}),
    });
    return {
      ...cloneRun(rv),
      final_output: rv.answer,
      ticket_id: options.ticketId,
    };
  }

  public setKillSwitch(options: {
    principal: Principal;
    level: KillSwitchLevel;
    reason?: string;
  }): Record<string, string> {
    if (!options.principal.roles.includes("admin")) {
      throw new PolicyDeniedError("Admin role required.", { ruleId: "ADMIN_RBAC_DENY" });
    }
    const reason = options.reason ?? "";
    this.control_plane.setLevel(options.level, { reason });
    return { level: options.level, reason };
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
    };
  }

  public releaseBundle(): ReleaseBundle {
    const activeModel =
      this.llm instanceof OpenAICompatibleHarnessLLM
        ? this.llm.configured_model
        : "local_deterministic";
    return createReleaseBundle({
      service: "MeowHarness",
      codeVersion: VERSION,
      modelSnapshots: { primary: activeModel },
      promptSha256: sha256Hex("MeowHarness:system_prefix:v1"),
      skillsSha256: sha256Hex(this.skills_root),
      policySha256: sha256Hex(`kill_switch=${this.control_plane.level}`),
      schemaVersion: "1.0",
    });
  }

  public listComponents(): Record<string, unknown> {
    return {
      architecture: "0-Graph-Framework Minimal While Loop + 8 Heavy Outer Vehicles",
      codeact_http_exposed: false,
      components: [
        "policy-check",
        "verify",
        "compact",
        "skills",
        "repomap",
        "garden",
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
  }): Record<string, unknown> {
    const root = path.resolve(options.skillsRoot ?? this.skills_root);
    const cat = new SkillCatalog(root);
    cat.discover();
    return cat.activateLevel2(options.name);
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

  public acpManifest(): Record<string, unknown> {
    return {
      protocol: "acp/1.0",
      name: "MeowHarness",
      version: VERSION,
      modes: Object.values(PermissionMode),
      release_bundle: this.releaseBundle(),
      capabilities: {
        planMode: true,
        steer: true,
        forkSession: true,
        rewindSession: true,
        mandatoryVerifier: true,
      },
    };
  }
}
