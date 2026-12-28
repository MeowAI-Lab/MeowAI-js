/**
 * Zero-framework-lock-in canonical domain models for MeowFlow.
 */

import { intersectOnBehalfOfScopes } from "@meowai/core";

import type { ToolResultEnvelope } from "./errors.js";

export function rejectBoolAsInt(value: unknown, fieldName = "value"): number {
  if (typeof value === "boolean" || typeof value !== "number" || !Number.isInteger(value)) {
    throw new Error(`Field '${fieldName}' must be an int, not ${typeof value}`);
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

export class TaintLabels {
  public readonly integrity: IntegrityLabel;
  public readonly confidentiality: ConfidentialityLabel;
  public readonly source: string;

  public constructor(
    options: {
      integrity?: IntegrityLabel;
      confidentiality?: ConfidentialityLabel;
      source?: string;
    } = {},
  ) {
    this.integrity = options.integrity ?? IntegrityLabel.TRUSTED;
    this.confidentiality = options.confidentiality ?? ConfidentialityLabel.PUBLIC;
    this.source = options.source ?? "system";
    Object.freeze(this);
  }

  public join(other: TaintLabels): TaintLabels {
    const integrity =
      this.integrity === IntegrityLabel.UNTRUSTED || other.integrity === IntegrityLabel.UNTRUSTED
        ? IntegrityLabel.UNTRUSTED
        : IntegrityLabel.TRUSTED;
    const confidentiality =
      CONF_RANK[this.confidentiality] >= CONF_RANK[other.confidentiality]
        ? this.confidentiality
        : other.confidentiality;
    const source = this.source === other.source ? this.source : `${this.source}+${other.source}`;
    return new TaintLabels({ integrity, confidentiality, source });
  }
}

export enum PermissionTier {
  L0_READ = "L0_READ",
  L1_REVERSIBLE_WRITE = "L1_REVERSIBLE_WRITE",
  L2_HIGH_RISK_WRITE = "L2_HIGH_RISK_WRITE",
  L3_FORBIDDEN = "L3_FORBIDDEN",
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
}

export enum ApprovalDecisionType {
  APPROVE = "approve",
  EDIT = "edit",
  REJECT = "reject",
  RESPOND = "respond",
}

export interface ApprovalResolution {
  readonly ticket_id: string;
  readonly decision: ApprovalDecisionType;
  readonly approver_id: string;
  readonly edited_arguments: Record<string, unknown> | null;
  readonly response_text: string | null;
  readonly reason: string;
  readonly assignment_version: number;
}

export function createApprovalResolution(input: {
  ticket_id: string;
  decision: ApprovalDecisionType;
  approver_id: string;
  edited_arguments?: Record<string, unknown> | null;
  response_text?: string | null;
  reason?: string;
  assignment_version?: number;
}): ApprovalResolution {
  return Object.freeze({
    ticket_id: input.ticket_id,
    decision: input.decision,
    approver_id: input.approver_id,
    edited_arguments: input.edited_arguments ? { ...input.edited_arguments } : null,
    response_text: input.response_text ?? null,
    reason: input.reason ?? "",
    assignment_version: input.assignment_version ?? 1,
  });
}

export class Principal {
  public readonly tenant_id: string;
  public readonly user_id: string;
  public readonly roles: readonly string[];
  public readonly scopes: readonly string[];
  public readonly human_sponsor: string | null;
  public readonly delegation_depth: number;
  public readonly trust_score: number;

  public constructor(input: {
    tenant_id: string;
    user_id: string;
    roles?: readonly string[];
    scopes?: readonly string[];
    human_sponsor?: string | null;
    delegation_depth?: number;
    trust_score?: number;
  }) {
    if (!input.tenant_id) throw new Error("tenant_id must be non-empty");
    if (!input.user_id) throw new Error("user_id must be non-empty");
    const depth = input.delegation_depth ?? 0;
    if (depth < 0) throw new Error("delegation_depth must be >= 0");
    const trust = input.trust_score ?? 800;
    if (trust < 0 || trust > 1000) throw new Error("trust_score must be within [0, 1000]");

    this.tenant_id = input.tenant_id;
    this.user_id = input.user_id;
    this.roles = Object.freeze([...(input.roles ?? ["viewer"])]);
    this.scopes = Object.freeze([...(input.scopes ?? ["read"])]);
    this.human_sponsor = input.human_sponsor ?? null;
    this.delegation_depth = depth;
    this.trust_score = trust;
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
    const nextDepth = this.delegation_depth + 1;
    if (nextDepth > maxDepth) {
      throw new Error(`Subagent delegation depth ${nextDepth} exceeds hard cap ${maxDepth}`);
    }
    const allowedRoleSet = options.allowedRoles ? new Set(options.allowedRoles) : null;
    const allowedScopeSet = options.allowedScopes ? new Set(options.allowedScopes) : null;
    const roles = allowedRoleSet
      ? this.roles.filter((r) => allowedRoleSet.has(r))
      : [...this.roles];
    const scopes = allowedScopeSet
      ? this.scopes.filter((s) => allowedScopeSet.has(s))
      : [...this.scopes];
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
    const effectiveScopes = intersectOnBehalfOfScopes(this.scopes, agentScopes);
    return new Principal({
      tenant_id: this.tenant_id,
      user_id: this.user_id,
      roles: this.roles,
      scopes: effectiveScopes,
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

export function createReasoningBlock(
  input: {
    provider?: string;
    text?: string;
    signature?: string | null;
    encrypted_content?: string | null;
    redacted?: boolean;
  } = {},
): ReasoningBlock {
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
  readonly provider_raw_args: string | null;
}

export function createToolCall(input: {
  call_id: string;
  name: string;
  arguments?: Record<string, unknown>;
  provider_raw_args?: string | null;
}): ToolCall {
  if (!input.call_id) throw new Error("ToolCall call_id must be non-empty");
  if (!input.name) throw new Error("ToolCall name must be non-empty");
  return Object.freeze({
    call_id: input.call_id,
    name: input.name,
    arguments: { ...(input.arguments ?? {}) },
    provider_raw_args: input.provider_raw_args ?? null,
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

export function createMessage(input: {
  message_id: string;
  role: MessageRole;
  content?: string;
  reasoning_blocks?: readonly ReasoningBlock[];
  tool_calls?: readonly ToolCall[];
  tool_result?: ToolResult | null;
  taint?: TaintLabels;
  pinned?: boolean;
}): Message {
  if (!input.message_id) throw new Error("message_id must be non-empty");
  const tr = input.tool_result ?? null;
  if (input.role === "tool" && tr === null) {
    throw new Error("Tool role message must carry a paired tool_result");
  }
  if (input.role !== "tool" && tr !== null) {
    throw new Error("Only tool role messages may carry tool_result");
  }
  return Object.freeze({
    message_id: input.message_id,
    role: input.role,
    content: input.content ?? "",
    reasoning_blocks: Object.freeze([...(input.reasoning_blocks ?? [])]),
    tool_calls: Object.freeze([...(input.tool_calls ?? [])]),
    tool_result: tr,
    taint: input.taint ?? new TaintLabels(),
    pinned: input.pinned ?? false,
  });
}

export class UsageMetrics {
  public readonly input_tokens: number;
  public readonly output_tokens: number;
  public readonly reasoning_tokens: number;
  public readonly cache_read_tokens: number;
  public readonly cache_write_tokens: number;
  public readonly iterations: number;

  public constructor(
    input: {
      input_tokens?: unknown;
      output_tokens?: unknown;
      reasoning_tokens?: unknown;
      cache_read_tokens?: unknown;
      cache_write_tokens?: unknown;
      iterations?: unknown;
    } = {},
  ) {
    const inp = rejectBoolAsInt(input.input_tokens ?? 0, "usage_token_field");
    const out = rejectBoolAsInt(input.output_tokens ?? 0, "usage_token_field");
    const reas = rejectBoolAsInt(input.reasoning_tokens ?? 0, "usage_token_field");
    const cr = rejectBoolAsInt(input.cache_read_tokens ?? 0, "usage_token_field");
    const cw = rejectBoolAsInt(input.cache_write_tokens ?? 0, "usage_token_field");
    const iters = rejectBoolAsInt(input.iterations ?? 1, "usage_token_field");

    if (inp < 0 || out < 0 || reas < 0 || cr < 0 || cw < 0 || iters < 1) {
      throw new Error("UsageMetrics token counts must be >= 0 and iterations >= 1");
    }
    if (reas > out) {
      throw new Error(
        `reasoning_tokens (${reas}) cannot exceed output_tokens (${out}); never double-count reasoning tokens`,
      );
    }

    this.input_tokens = inp;
    this.output_tokens = out;
    this.reasoning_tokens = reas;
    this.cache_read_tokens = cr;
    this.cache_write_tokens = cw;
    this.iterations = iters;
    Object.freeze(this);
  }

  public get full_context_tokens(): number {
    return this.input_tokens + this.cache_read_tokens + this.cache_write_tokens;
  }

  public get total_tokens(): number {
    return this.full_context_tokens + this.output_tokens;
  }
}

export interface ModelResponse {
  readonly response_id: string;
  readonly model: string;
  readonly provider: string;
  readonly message: Message;
  readonly stop_reason: StopReason;
  readonly usage: UsageMetrics;
  readonly raw_finish_reason: string | null;
}

export function createModelResponse(input: {
  response_id: string;
  model: string;
  provider: string;
  message: Message;
  stop_reason: StopReason;
  usage?: UsageMetrics;
  raw_finish_reason?: string | null;
}): ModelResponse {
  return Object.freeze({
    response_id: input.response_id,
    model: input.model,
    provider: input.provider,
    message: input.message,
    stop_reason: input.stop_reason,
    usage: input.usage ?? new UsageMetrics(),
    raw_finish_reason: input.raw_finish_reason ?? null,
  });
}

export function hasToolUse(responseOrMessage: ModelResponse | Message): boolean {
  const msg = "message" in responseOrMessage ? responseOrMessage.message : responseOrMessage;
  return msg.tool_calls.length > 0;
}

export interface RunEvent {
  readonly seq: number;
  readonly run_id: string;
  readonly event_type: string;
  readonly timestamp_utc: string;
  readonly payload: Record<string, unknown>;
}

export function createRunEvent(input: {
  seq: number;
  run_id: string;
  event_type: string;
  timestamp_utc: Date | string;
  payload?: Record<string, unknown>;
}): RunEvent {
  if (input.seq < 1) throw new Error("RunEvent seq must be >= 1");
  return Object.freeze({
    seq: input.seq,
    run_id: input.run_id,
    event_type: input.event_type,
    timestamp_utc:
      input.timestamp_utc instanceof Date
        ? input.timestamp_utc.toISOString()
        : input.timestamp_utc,
    payload: { ...(input.payload ?? {}) },
  });
}
