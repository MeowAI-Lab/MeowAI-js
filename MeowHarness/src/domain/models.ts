/**
 * Pure zero-framework canonical domain models for MeowHarness.
 */

import type { ToolResultEnvelope } from "./errors.js";

function requireInteger(value: unknown, fieldName: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new TypeError(`Field '${fieldName}' must be an integer, got ${typeof value}`);
  }
  return value;
}

export enum IntegrityLabel {
  TRUSTED = "trusted",
  UNTRUSTED = "untrusted",
}

export enum ConfidentialityLabel {
  PUBLIC = "public",
  INTERNAL = "internal",
  CONFIDENTIAL = "confidential",
}

const CONF_RANK: Readonly<Record<ConfidentialityLabel, number>> = {
  [ConfidentialityLabel.PUBLIC]: 0,
  [ConfidentialityLabel.INTERNAL]: 1,
  [ConfidentialityLabel.CONFIDENTIAL]: 2,
};

export interface TaintLabelsInput {
  integrity?: IntegrityLabel;
  confidentiality?: ConfidentialityLabel;
  source?: string;
}

export class TaintLabels {
  public readonly integrity: IntegrityLabel;
  public readonly confidentiality: ConfidentialityLabel;
  public readonly source: string;

  public constructor(input: TaintLabelsInput = {}) {
    this.integrity = input.integrity ?? IntegrityLabel.TRUSTED;
    this.confidentiality = input.confidentiality ?? ConfidentialityLabel.PUBLIC;
    this.source = input.source ?? "system";
    Object.freeze(this);
  }

  public join(other: TaintLabels): TaintLabels {
    const integrity =
      this.integrity === IntegrityLabel.UNTRUSTED || other.integrity === IntegrityLabel.UNTRUSTED
        ? IntegrityLabel.UNTRUSTED
        : IntegrityLabel.TRUSTED;
    const conf =
      CONF_RANK[this.confidentiality] >= CONF_RANK[other.confidentiality]
        ? this.confidentiality
        : other.confidentiality;
    const source = this.source === other.source ? this.source : `${this.source}+${other.source}`;
    return new TaintLabels({ integrity, confidentiality: conf, source });
  }

  public toJSON(): Record<string, unknown> {
    return {
      integrity: this.integrity,
      confidentiality: this.confidentiality,
      source: this.source,
    };
  }
}

export enum PermissionTier {
  L0_READ = "L0_READ",
  L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE",
  L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE",
  L3_FORBIDDEN = "L3_FORBIDDEN",
}

/**
 * 6 Claude-Code / Codex-aligned Harness permission modes.
 */
export enum PermissionMode {
  DEFAULT = "default",
  ACCEPT_EDITS = "acceptEdits",
  PLAN = "plan",
  AUTO = "auto",
  DONT_ASK = "dontAsk",
  BYPASS_PERMISSIONS = "bypassPermissions",
}

export enum StopReason {
  COMPLETED = "completed",
  TOOL_USE = "tool_use",
  MAX_TOKENS = "max_tokens",
  REFUSAL = "refusal",
  PAUSE_TURN = "pause_turn",
  REQUIRES_ACTION = "requires_action",
  ABORTED = "aborted",
  BUDGET_EXCEEDED = "budget_exceeded",
  LOOP_DETECTED = "loop_detected",
  VERIFIER_LIMIT = "verifier_limit",
}

/**
 * 7-state Stop / Goal verification gate outcome (never fake success on limit/error).
 */
export enum VerifierStatus {
  ALLOW = "allow",
  ACHIEVED = "achieved",
  FAILED = "failed",
  BLOCK = "block",
  DEFER = "defer",
  LIMIT = "limit",
  ERROR = "error",
}

export interface PrincipalInput {
  tenant_id: string;
  user_id: string;
  roles?: readonly string[];
  scopes?: readonly string[];
  human_sponsor?: string | null;
  delegation_depth?: number;
  trust_score?: number;
}

export class Principal {
  public readonly tenant_id: string;
  public readonly user_id: string;
  public readonly roles: readonly string[];
  public readonly scopes: readonly string[];
  public readonly human_sponsor: string | null;
  public readonly delegation_depth: number;
  public readonly trust_score: number;

  public constructor(input: PrincipalInput) {
    if (!input.tenant_id || input.tenant_id.length < 1) {
      throw new Error("Principal tenant_id must be non-empty");
    }
    if (!input.user_id || input.user_id.length < 1) {
      throw new Error("Principal user_id must be non-empty");
    }
    const depth = input.delegation_depth ?? 0;
    if (!Number.isInteger(depth) || depth < 0) {
      throw new Error("Principal delegation_depth must be a finite integer >= 0");
    }
    const trustScore = input.trust_score ?? 800;
    if (!Number.isFinite(trustScore) || trustScore < 0 || trustScore > 1000) {
      throw new Error("Principal trust_score must be a finite number in [0, 1000]");
    }
    this.tenant_id = input.tenant_id;
    this.user_id = input.user_id;
    this.roles = Object.freeze([...(input.roles ?? ["engineer"])]);
    this.scopes = Object.freeze([...(input.scopes ?? ["read", "write"])]);
    this.human_sponsor = input.human_sponsor ?? null;
    this.delegation_depth = depth;
    this.trust_score = trustScore;
    Object.freeze(this);
  }

  public narrowForSubagent(
    options: {
      allowedRoles?: readonly string[] | null;
      allowedScopes?: readonly string[] | null;
      maxDepth?: number;
    } = {},
  ): Principal {
    const maxDepth = options.maxDepth ?? 2;
    if (!Number.isInteger(maxDepth) || maxDepth < 0) {
      throw new Error("Subagent maxDepth must be a finite integer >= 0");
    }
    const nextDepth = this.delegation_depth + 1;
    if (nextDepth > maxDepth) {
      throw new Error(`Subagent delegation depth ${nextDepth} exceeds cap ${maxDepth}`);
    }
    const roleFilter = options.allowedRoles ? new Set(options.allowedRoles) : null;
    const scopeFilter = options.allowedScopes ? new Set(options.allowedScopes) : null;
    const roles = roleFilter ? this.roles.filter((r) => roleFilter.has(r)) : this.roles;
    const scopes = scopeFilter ? this.scopes.filter((s) => scopeFilter.has(s)) : this.scopes;
    return new Principal({
      tenant_id: this.tenant_id,
      user_id: this.user_id,
      roles,
      scopes,
      human_sponsor: this.human_sponsor ?? this.user_id,
      delegation_depth: nextDepth,
      trust_score: this.trust_score,
    });
  }

  public intersectOnBehalfOf(agentScopes: readonly string[]): Principal {
    const allowed = new Set(agentScopes.map((s) => s.trim()).filter(Boolean));
    return new Principal({
      tenant_id: this.tenant_id,
      user_id: this.user_id,
      roles: this.roles,
      scopes: this.scopes.filter((s) => allowed.has(s)),
      human_sponsor: this.human_sponsor,
      delegation_depth: this.delegation_depth,
      trust_score: this.trust_score,
    });
  }
}

export interface ReasoningBlock {
  readonly provider: string;
  readonly text: string;
  readonly signature: string | null;
  readonly encrypted_content: string | null;
  readonly redacted: boolean;
}

export function createReasoningBlock(input: Partial<ReasoningBlock> = {}): ReasoningBlock {
  return Object.freeze({
    provider: input.provider ?? "generic",
    text: input.text ?? "",
    signature: input.signature ?? null,
    encrypted_content: input.encrypted_content ?? null,
    redacted: input.redacted ?? false,
  });
}

export interface ToolCall {
  readonly call_id: string;
  readonly name: string;
  readonly arguments: Record<string, unknown>;
}

export function createToolCall(input: {
  call_id: string;
  name: string;
  arguments?: Record<string, unknown>;
}): ToolCall {
  if (!input.call_id) throw new Error("ToolCall call_id must be non-empty");
  if (!input.name) throw new Error("ToolCall name must be non-empty");
  return Object.freeze({
    call_id: input.call_id,
    name: input.name,
    arguments: { ...(input.arguments ?? {}) },
  });
}

export interface ToolResult {
  readonly call_id: string;
  readonly tool_name: string;
  readonly envelope: ToolResultEnvelope;
  readonly is_error: boolean;
  readonly taint: TaintLabels;
}

export function createToolResult(input: {
  call_id: string;
  tool_name: string;
  envelope: ToolResultEnvelope;
  is_error?: boolean;
  taint?: TaintLabels;
}): ToolResult {
  if (!input.call_id) throw new Error("ToolResult call_id must be non-empty");
  if (!input.tool_name) throw new Error("ToolResult tool_name must be non-empty");
  return Object.freeze({
    call_id: input.call_id,
    tool_name: input.tool_name,
    envelope: input.envelope,
    is_error: input.is_error ?? false,
    taint:
      input.taint ??
      new TaintLabels({
        integrity: IntegrityLabel.UNTRUSTED,
        confidentiality: ConfidentialityLabel.INTERNAL,
        source: "tool",
      }),
  });
}

export type MessageRole = "system" | "developer" | "user" | "assistant" | "tool";

export interface Message {
  readonly message_id: string;
  readonly role: MessageRole;
  readonly content: string;
  readonly reasoning_blocks: readonly ReasoningBlock[];
  readonly tool_calls: readonly ToolCall[];
  readonly tool_result: ToolResult | null;
  readonly taint: TaintLabels;
  readonly pinned: boolean;
}

export interface MessageInput {
  message_id: string;
  role: MessageRole;
  content?: string;
  reasoning_blocks?: readonly ReasoningBlock[];
  tool_calls?: readonly ToolCall[];
  tool_result?: ToolResult | null;
  taint?: TaintLabels;
  pinned?: boolean;
}

export function createMessage(input: MessageInput): Message {
  if (!input.message_id) throw new Error("Message message_id must be non-empty");
  const toolResult = input.tool_result ?? null;
  if (input.role === "tool" && toolResult === null) {
    throw new Error("Tool message must carry tool_result");
  }
  if (input.role !== "tool" && toolResult !== null) {
    throw new Error("Only tool messages may carry tool_result");
  }
  return Object.freeze({
    message_id: input.message_id,
    role: input.role,
    content: input.content ?? "",
    reasoning_blocks: Object.freeze([...(input.reasoning_blocks ?? [])]),
    tool_calls: Object.freeze([...(input.tool_calls ?? [])]),
    tool_result: toolResult,
    taint: input.taint ?? new TaintLabels(),
    pinned: input.pinned ?? false,
  });
}

export interface UsageMetricsInput {
  input_tokens?: unknown;
  output_tokens?: unknown;
  reasoning_tokens?: unknown;
  cache_read_tokens?: unknown;
  cache_write_tokens?: unknown;
  iterations?: unknown;
}

export class UsageMetrics {
  public readonly input_tokens: number;
  public readonly output_tokens: number;
  public readonly reasoning_tokens: number;
  public readonly cache_read_tokens: number;
  public readonly cache_write_tokens: number;
  public readonly iterations: number;

  public constructor(input: UsageMetricsInput = {}) {
    const inputTokens = requireInteger(input.input_tokens ?? 0, "input_tokens");
    const outputTokens = requireInteger(input.output_tokens ?? 0, "output_tokens");
    const reasoningTokens = requireInteger(input.reasoning_tokens ?? 0, "reasoning_tokens");
    const cacheReadTokens = requireInteger(input.cache_read_tokens ?? 0, "cache_read_tokens");
    const cacheWriteTokens = requireInteger(input.cache_write_tokens ?? 0, "cache_write_tokens");
    const iterations = requireInteger(input.iterations ?? 1, "iterations");

    if (
      inputTokens < 0 ||
      outputTokens < 0 ||
      reasoningTokens < 0 ||
      cacheReadTokens < 0 ||
      cacheWriteTokens < 0 ||
      iterations < 1
    ) {
      throw new Error("UsageMetrics token counts must be >= 0 and iterations >= 1");
    }
    if (reasoningTokens > outputTokens) {
      throw new Error(
        `reasoning_tokens (${reasoningTokens}) cannot exceed output_tokens (${outputTokens})`,
      );
    }

    this.input_tokens = inputTokens;
    this.output_tokens = outputTokens;
    this.reasoning_tokens = reasoningTokens;
    this.cache_read_tokens = cacheReadTokens;
    this.cache_write_tokens = cacheWriteTokens;
    this.iterations = iterations;
    Object.freeze(this);
  }

  public get full_context_tokens(): number {
    return this.input_tokens + this.cache_read_tokens + this.cache_write_tokens;
  }

  public get total_tokens(): number {
    return this.full_context_tokens + this.output_tokens;
  }

  public toJSON(): Record<string, number> {
    return {
      input_tokens: this.input_tokens,
      output_tokens: this.output_tokens,
      reasoning_tokens: this.reasoning_tokens,
      cache_read_tokens: this.cache_read_tokens,
      cache_write_tokens: this.cache_write_tokens,
      iterations: this.iterations,
    };
  }
}

export interface ModelResponse {
  readonly response_id: string;
  readonly model: string;
  readonly provider: string;
  readonly message: Message;
  readonly stop_reason: StopReason;
  readonly usage: UsageMetrics;
}

export function createModelResponse(input: {
  response_id: string;
  model: string;
  provider: string;
  message: Message;
  stop_reason: StopReason;
  usage?: UsageMetrics;
}): ModelResponse {
  return Object.freeze({
    response_id: input.response_id,
    model: input.model,
    provider: input.provider,
    message: input.message,
    stop_reason: input.stop_reason,
    usage: input.usage ?? new UsageMetrics(),
  });
}

/**
 * Sole continuation truth: never rely only on stop_reason == TOOL_USE.
 */
export function hasToolUse(responseOrMsg: ModelResponse | Message): boolean {
  const msg = "message" in responseOrMsg ? responseOrMsg.message : responseOrMsg;
  return msg.tool_calls.length > 0;
}

export interface RunEvent {
  readonly seq: number;
  readonly run_id: string;
  readonly event_type: string;
  readonly timestamp_utc: Date;
  readonly payload: Record<string, unknown>;
}

export function createRunEvent(input: {
  seq: number;
  run_id: string;
  event_type: string;
  timestamp_utc: Date;
  payload?: Record<string, unknown>;
}): RunEvent {
  if (!Number.isInteger(input.seq) || input.seq < 1) {
    throw new Error("RunEvent seq must be a finite integer >= 1");
  }
  return Object.freeze({
    seq: input.seq,
    run_id: input.run_id,
    event_type: input.event_type,
    timestamp_utc: input.timestamp_utc,
    payload: { ...(input.payload ?? {}) },
  });
}
